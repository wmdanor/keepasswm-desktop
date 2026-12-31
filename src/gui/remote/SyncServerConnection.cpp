/*
 *  Copyright (C) 2026 KeePassWM Contributors
 *
 *  This program is free software: you can redistribute it and/or modify
 *  it under the terms of the GNU General Public License as published by
 *  the Free Software Foundation, either version 2 or (at your option)
 *  version 3 of the License.
 *
 *  This program is distributed in the hope that it will be useful,
 *  but WITHOUT ANY WARRANTY; without even the implied warranty of
 *  MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 *  GNU General Public License for more details.
 *
 *  You should have received a copy of the GNU General Public License
 *  along with this program.  If not, see <http://www.gnu.org/licenses/>.
 */

#include "SyncServerConnection.h"

#include "RemoteSettings.h"
#include "SshSessionBase.h"

#include <QCryptographicHash>
#include <QFile>
#include <QSaveFile>
#include <QtEndian>

#include <botan/mem_ops.h>
#include <libssh/libssh.h>

#include <algorithm>
#include <atomic>

namespace
{
    constexpr int StreamChunkBytes = 64 * 1024;
    constexpr char ProtocolExecCommand[] = "kpwm-sync-v1";

    std::atomic<quint64> s_statCount{0};
    std::atomic<quint64> s_downloadCount{0};
    std::atomic<quint64> s_putCount{0};
} // namespace

struct SyncServerConnection::Private
{
    explicit Private(const RemoteParams& params)
        : ssh(params)
        , vaultName(params.sftpPath)
    {
    }

    SshSessionBase ssh;
    QString vaultName;
    ssh_channel channel = nullptr;
    quint64 nextRequestId = 1;
    quint64 effectiveMaxVaultBytes = KeepasswmCore::SyncMaxVaultBytes;
    QString serverVersion;
    QStringList serverFeatures;
    bool fileMissing = false;
    bool closePending = false;
    ContinuousSyncPolicy::RemoteFileStat lastRemoteStat;
    QString lastServerSha256Hex;

    void markDesync()
    {
        closePending = true;
    }

    void closeChannelAndSession()
    {
        closePending = false;
        if (channel) {
            if (ssh_channel_is_open(channel)) {
                ssh_channel_send_eof(channel);
                ssh_channel_close(channel);
            }
            ssh_channel_free(channel);
            channel = nullptr;
        }
        ssh.close();
    }

    bool writeAll(const char* data, qsizetype len, QString* error)
    {
        if (!channel || len < 0) {
            if (error) {
                *error = SyncServerConnection::tr("The sync server connection is not open.");
            }
            return false;
        }
        qsizetype offset = 0;
        while (offset < len) {
            const uint32_t chunk = static_cast<uint32_t>(std::min<qsizetype>(len - offset, StreamChunkBytes));
            const int written = ssh_channel_write(channel, data + offset, chunk);
            if (written <= 0) {
                if (!ssh_is_connected(ssh.session())) {
                    ssh.markServerUnreachable();
                }
                if (error) {
                    *error = SyncServerConnection::tr("Could not send data to %1: %2")
                                 .arg(ssh.host(), QString::fromUtf8(ssh_get_error(ssh.session())));
                }
                markDesync();
                return false;
            }
            offset += written;
            ssh.noteProgress();
        }
        return true;
    }

    bool readExact(char* dst, qsizetype len, QString* error)
    {
        if (!channel || len < 0) {
            if (error) {
                *error = SyncServerConnection::tr("The sync server connection is not open.");
            }
            return false;
        }
        qsizetype offset = 0;
        while (offset < len) {
            const uint32_t chunk = static_cast<uint32_t>(std::min<qsizetype>(len - offset, StreamChunkBytes));
            const int n = ssh_channel_read(channel, dst + offset, chunk, 0);
            if (n <= 0) {
                if (!ssh_is_connected(ssh.session()) || n == 0) {
                    ssh.markServerUnreachable();
                }
                if (error) {
                    if (n == 0) {
                        *error = SyncServerConnection::tr("The server %1 closed the sync connection unexpectedly.")
                                     .arg(ssh.host());
                    } else {
                        *error = SyncServerConnection::tr("Could not read response from %1: %2")
                                     .arg(ssh.host(), QString::fromUtf8(ssh_get_error(ssh.session())));
                    }
                }
                markDesync();
                return false;
            }
            offset += n;
            ssh.noteProgress();
        }
        return true;
    }

    bool sendRequest(const KeepasswmCore::SyncClientRequest& req, QString* error)
    {
        const auto encoded = KeepasswmCore::syncEncodeClientRequest(req);
        if (!encoded.ok()) {
            if (error) {
                const QString detail = encoded.protocolError.isEmpty() ? encoded.errorMessage : encoded.protocolError;
                *error = SyncServerConnection::tr("Could not encode sync request: %1").arg(detail);
            }
            return false;
        }
        return writeAll(encoded.frame.constData(), encoded.frame.size(), error);
    }

    bool readServerMessage(KeepasswmCore::SyncServerMessage* outMsg, QString* error)
    {
        QByteArray prefix(static_cast<int>(KeepasswmCore::SyncFramePrefixBytes), Qt::Uninitialized);
        if (!readExact(prefix.data(), prefix.size(), error)) {
            return false;
        }
        quint32 headerLen = 0;
        if (!SyncServerConnection::parseAndValidateHeaderLength(prefix, &headerLen, error)) {
            markDesync();
            return false;
        }
        QByteArray payload(static_cast<int>(headerLen), Qt::Uninitialized);
        if (!readExact(payload.data(), payload.size(), error)) {
            return false;
        }
        const auto decoded = KeepasswmCore::syncDecodeServerPayload(payload);
        if (!decoded.ok()) {
            if (error) {
                const QString detail = decoded.protocolError.isEmpty() ? decoded.errorMessage : decoded.protocolError;
                *error =
                    SyncServerConnection::tr("The server %1 sent an invalid sync frame (%2).").arg(ssh.host(), detail);
            }
            markDesync();
            return false;
        }
        if (outMsg) {
            *outMsg = decoded.message;
        }
        return true;
    }

    bool performHello(ssh_session session, QString* error)
    {
        channel = ssh_channel_new(session);
        if (!channel) {
            *error = SyncServerConnection::tr("Could not open an SSH channel to %1.").arg(ssh.host());
            markDesync();
            return false;
        }
        if (ssh_channel_open_session(channel) != SSH_OK) {
            *error = SyncServerConnection::tr("Could not open an SSH session channel on %1: %2")
                         .arg(ssh.host(), QString::fromUtf8(ssh_get_error(session)));
            markDesync();
            return false;
        }
        // Execute the protocol command without requesting a PTY (raw full-duplex binary stream).
        if (ssh_channel_request_exec(channel, ProtocolExecCommand) != SSH_OK) {
            *error = SyncServerConnection::tr("%1 refused the KeePassWM Sync Server command: %2")
                         .arg(ssh.host(), QString::fromUtf8(ssh_get_error(session)));
            markDesync();
            return false;
        }

        const quint64 reqId = nextRequestId++;
        KeepasswmCore::SyncClientRequest helloReq;
        helloReq.op = KeepasswmCore::SyncClientOp::Hello;
        helloReq.id = reqId;
        helloReq.protocolVersion = KeepasswmCore::SyncProtocolVersion;
        if (!sendRequest(helloReq, error)) {
            markDesync();
            return false;
        }

        KeepasswmCore::SyncServerMessage resp;
        if (!readServerMessage(&resp, error)) {
            markDesync();
            return false;
        }
        if (resp.kind == KeepasswmCore::SyncServerMessageKind::Error) {
            *error = SyncServerConnection::tr("The sync server on %1 rejected the connection (%2): %3")
                         .arg(ssh.host(), resp.errorCode, resp.errorMessage);
            markDesync();
            return false;
        }
        if (resp.kind != KeepasswmCore::SyncServerMessageKind::HelloOk || !resp.id.has_value() || *resp.id != reqId
            || resp.protocolVersion != KeepasswmCore::SyncProtocolVersion) {
            *error = SyncServerConnection::tr("The server %1 did not respond with a compatible KeePassWM Sync "
                                              "protocol v1 handshake.")
                         .arg(ssh.host());
            markDesync();
            return false;
        }

        effectiveMaxVaultBytes = std::min(resp.maxVaultBytes, KeepasswmCore::SyncMaxVaultBytes);
        if (effectiveMaxVaultBytes < KeepasswmCore::SyncMinKdbxBytes) {
            *error =
                SyncServerConnection::tr("The server %1 advertised an invalid maximum vault size.").arg(ssh.host());
            markDesync();
            return false;
        }
        serverVersion = resp.serverVersion;
        serverFeatures = resp.features;
        return true;
    }
};

QString SyncServerConnection::missingSetting(const RemoteParams& params)
{
    if (params.sftpHost.isEmpty()) {
        return tr("Enter the server.");
    }
    if (params.sftpPort < 1 || params.sftpPort > 65535) {
        return tr("Enter a port between 1 and 65535.");
    }
    if (params.sftpUser.isEmpty()) {
        return tr("Enter the user name.");
    }
    if (params.sftpPath.isEmpty()) {
        return tr("Enter the vault filename on the server (e.g., Passwords.kdbx).");
    }
    const auto validName = KeepasswmCore::syncValidateVaultName(params.sftpPath);
    if (!validName.ok()) {
        return tr("Enter a valid vault filename ending in .kdbx without folders (e.g., Passwords.kdbx).");
    }
    if (params.sftpKeyEntry.isNull()) {
        return tr("Select an entry with an SSH key.");
    }
    return {};
}

bool SyncServerConnection::parseAndValidateHeaderLength(const QByteArray& prefix, quint32* outLength, QString* error)
{
    if (prefix.size() != static_cast<int>(KeepasswmCore::SyncFramePrefixBytes)) {
        if (error) {
            *error = tr("Invalid sync frame length prefix.");
        }
        return false;
    }
    const quint32 headerLen = qFromBigEndian<quint32>(reinterpret_cast<const uchar*>(prefix.constData()));
    if (headerLen == 0) {
        if (error) {
            *error = tr("The sync server sent an empty frame header.");
        }
        return false;
    }
    if (headerLen > KeepasswmCore::SyncMaxHeaderBytes) {
        if (error) {
            *error =
                tr("The sync server sent a frame header larger than %1 bytes.").arg(KeepasswmCore::SyncMaxHeaderBytes);
        }
        return false;
    }
    if (outLength) {
        *outLength = headerLen;
    }
    return true;
}

bool SyncServerConnection::validateBodySize(quint64 bodyBytes, quint64 effectiveMaxVaultBytes, QString* error)
{
    const quint64 cappedMax = std::min(effectiveMaxVaultBytes, KeepasswmCore::SyncMaxVaultBytes);
    if (bodyBytes < KeepasswmCore::SyncMinKdbxBytes) {
        if (error) {
            *error = tr("The vault file is smaller than a valid KDBX header (%1 bytes).")
                         .arg(KeepasswmCore::SyncMinKdbxBytes);
        }
        return false;
    }
    if (bodyBytes > cappedMax) {
        if (error) {
            *error = tr("The vault file exceeds the maximum allowed size (%1 bytes).").arg(cappedMax);
        }
        return false;
    }
    return true;
}

bool SyncServerConnection::verifyPutResponseStat(const KeepasswmCore::SyncVaultStat& stat,
                                                 const QByteArray& uploadedSha256,
                                                 quint64 uploadedBytes,
                                                 QString* error)
{
    if (!stat.exists || uploadedSha256.size() != 32 || stat.sha256.size() != 32 || stat.size != uploadedBytes
        || !Botan::constant_time_compare(reinterpret_cast<const uint8_t*>(uploadedSha256.constData()),
                                         reinterpret_cast<const uint8_t*>(stat.sha256.constData()),
                                         32)) {
        if (error) {
            *error = tr("The sync server reported a different database checksum after upload.");
        }
        return false;
    }
    const QString expectedHex = QString::fromLatin1(uploadedSha256.toHex());
    if (stat.sha256Hex != expectedHex) {
        if (error) {
            *error = tr("The sync server reported a different database checksum after upload.");
        }
        return false;
    }
    return true;
}

quint64 SyncServerConnection::statCount()
{
    return s_statCount.load(std::memory_order_relaxed);
}

quint64 SyncServerConnection::downloadCount()
{
    return s_downloadCount.load(std::memory_order_relaxed);
}

quint64 SyncServerConnection::putCount()
{
    return s_putCount.load(std::memory_order_relaxed);
}

SyncServerConnection::SyncServerConnection(const RemoteParams& params)
    : d(std::make_unique<Private>(params))
{
}

SyncServerConnection::~SyncServerConnection()
{
    close();
}

void SyncServerConnection::close()
{
    if (d) {
        d->closeChannelAndSession();
    }
}

bool SyncServerConnection::isOpen() const
{
    return d->channel != nullptr && d->ssh.isConnected();
}

bool SyncServerConnection::isServerUnreachable() const
{
    return d->ssh.isServerUnreachable();
}

bool SyncServerConnection::isFileMissing() const
{
    return d->fileMissing;
}

bool SyncServerConnection::needsConfirmation() const
{
    return d->ssh.needsConfirmation();
}

bool SyncServerConnection::isAuthFailed() const
{
    return d->ssh.isAuthFailed();
}

bool SyncServerConnection::isHostKeyMismatch() const
{
    return d->ssh.isHostKeyMismatch();
}

quint64 SyncServerConnection::effectiveMaxVaultBytes() const
{
    return d->effectiveMaxVaultBytes;
}

QString SyncServerConnection::serverVersion() const
{
    return d->serverVersion;
}

QStringList SyncServerConnection::serverFeatures() const
{
    return d->serverFeatures;
}

ContinuousSyncPolicy::RemoteFileStat SyncServerConnection::lastRemoteStat() const
{
    return d->lastRemoteStat;
}

QString SyncServerConnection::lastServerSha256Hex() const
{
    return d->lastServerSha256Hex;
}

bool SyncServerConnection::open(QWidget* parent,
                                const QSharedPointer<Database>& db,
                                QString* error,
                                const std::function<bool()>& isSessionValid,
                                bool mayAsk)
{
    close();
    d->fileMissing = false;
    d->nextRequestId = 1;
    d->effectiveMaxVaultBytes = KeepasswmCore::SyncMaxVaultBytes;
    d->serverVersion.clear();
    d->serverFeatures.clear();

    const auto nameCheck = KeepasswmCore::syncValidateVaultName(d->vaultName);
    if (!nameCheck.ok()) {
        if (error) {
            *error = tr("The vault filename \"%1\" is not valid for KeePassWM Sync Server.").arg(d->vaultName);
        }
        return false;
    }

    const bool ok =
        d->ssh.open(parent, db, error, isSessionValid, mayAsk, [this](ssh_session session, QString* taskError) -> bool {
            return d->performHello(session, taskError);
        });
    if (!ok || d->closePending) {
        d->closeChannelAndSession();
    }
    return ok;
}

bool SyncServerConnection::stat(StatResult* outStat, QString* error)
{
    if (outStat) {
        *outStat = {};
    }
    if (!isOpen()) {
        if (error) {
            *error = tr("The sync server connection is not open.");
        }
        return false;
    }
    const bool ok = d->ssh.run(
        [&](QString* taskError) -> bool {
            d->fileMissing = false;
            s_statCount.fetch_add(1, std::memory_order_relaxed);

            const quint64 reqId = d->nextRequestId++;
            KeepasswmCore::SyncClientRequest req;
            req.op = KeepasswmCore::SyncClientOp::Stat;
            req.id = reqId;
            req.vault = d->vaultName;
            if (!d->sendRequest(req, taskError)) {
                return false;
            }

            KeepasswmCore::SyncServerMessage resp;
            if (!d->readServerMessage(&resp, taskError)) {
                return false;
            }
            if (resp.kind == KeepasswmCore::SyncServerMessageKind::Error) {
                *taskError = tr("Could not check %1 on %2 (%3): %4")
                                 .arg(d->vaultName, d->ssh.host(), resp.errorCode, resp.errorMessage);
                if (!resp.id.has_value() || *resp.id != reqId) {
                    d->markDesync();
                }
                return false;
            }
            if (resp.kind != KeepasswmCore::SyncServerMessageKind::StatOk || !resp.id.has_value()
                || *resp.id != reqId) {
                *taskError = tr("The server %1 sent an unexpected response to stat.").arg(d->ssh.host());
                d->markDesync();
                return false;
            }

            StatResult res;
            res.exists = resp.stat.exists;
            if (resp.stat.exists) {
                res.sha256 = resp.stat.sha256;
                res.sha256Hex = resp.stat.sha256Hex;
                res.stat.valid = true;
                res.stat.size = resp.stat.size;
                res.stat.mtimeSec = resp.stat.mtime;
                d->lastRemoteStat = res.stat;
                d->lastServerSha256Hex = res.sha256Hex;
            } else {
                d->fileMissing = true;
                d->lastRemoteStat = {};
                d->lastServerSha256Hex.clear();
            }
            if (outStat) {
                *outStat = res;
            }
            return true;
        },
        error,
        [this] { return d->channel != nullptr; });
    if (d->closePending || !d->ssh.isConnected()) {
        d->closeChannelAndSession();
    }
    return ok;
}

bool SyncServerConnection::get(const QString& localPath, QString* error)
{
    if (!isOpen()) {
        if (error) {
            *error = tr("The sync server connection is not open.");
        }
        return false;
    }
    const bool ok = d->ssh.run(
        [&](QString* taskError) -> bool {
            d->fileMissing = false;
            const auto action = tr("Could not download %1 from %2.").arg(d->vaultName, d->ssh.host());

            const quint64 reqId = d->nextRequestId++;
            KeepasswmCore::SyncClientRequest req;
            req.op = KeepasswmCore::SyncClientOp::Get;
            req.id = reqId;
            req.vault = d->vaultName;
            if (!d->sendRequest(req, taskError)) {
                return false;
            }

            KeepasswmCore::SyncServerMessage resp;
            if (!d->readServerMessage(&resp, taskError)) {
                return false;
            }
            if (resp.kind == KeepasswmCore::SyncServerMessageKind::Error) {
                if (resp.errorCode == QLatin1String("not_found")) {
                    d->fileMissing = true;
                }
                *taskError = QStringLiteral("%1 (%2: %3)").arg(action, resp.errorCode, resp.errorMessage);
                if (!resp.id.has_value() || *resp.id != reqId) {
                    d->markDesync();
                }
                return false;
            }
            if (resp.kind != KeepasswmCore::SyncServerMessageKind::GetOk || !resp.id.has_value() || *resp.id != reqId) {
                *taskError = tr("The server %1 sent an unexpected response to get.").arg(d->ssh.host());
                d->markDesync();
                return false;
            }
            if (resp.sha256.size() != 32 || resp.size != resp.bodyBytes
                || !validateBodySize(resp.bodyBytes, d->effectiveMaxVaultBytes, taskError)) {
                if (taskError->isEmpty()) {
                    *taskError = tr("The server %1 sent an invalid vault download header.").arg(d->ssh.host());
                }
                d->markDesync();
                return false;
            }

            s_downloadCount.fetch_add(1, std::memory_order_relaxed);

            QSaveFile saveFile(localPath);
            if (!saveFile.open(QIODevice::WriteOnly)) {
                *taskError = QStringLiteral("%1 %2").arg(action, saveFile.errorString());
                // Must close session because unread raw body bytes remain on the SSH stream.
                d->markDesync();
                return false;
            }

            QCryptographicHash hasher(QCryptographicHash::Sha256);
            QByteArray header12;
            header12.reserve(static_cast<int>(KeepasswmCore::SyncMinKdbxBytes));
            bool headerValidated = false;

            QByteArray buffer(StreamChunkBytes, Qt::Uninitialized);
            quint64 remaining = resp.bodyBytes;
            while (remaining > 0) {
                const qsizetype want = static_cast<qsizetype>(std::min<quint64>(remaining, StreamChunkBytes));
                if (!d->readExact(buffer.data(), want, taskError)) {
                    saveFile.cancelWriting();
                    return false;
                }
                if (!headerValidated) {
                    const qsizetype needHeader =
                        static_cast<qsizetype>(KeepasswmCore::SyncMinKdbxBytes) - header12.size();
                    header12.append(buffer.constData(), static_cast<int>(std::min(want, needHeader)));
                    if (header12.size() == static_cast<int>(KeepasswmCore::SyncMinKdbxBytes)) {
                        const auto hdrValid = KeepasswmCore::syncValidateKdbxHeader(header12);
                        if (!hdrValid.ok()) {
                            saveFile.cancelWriting();
                            *taskError =
                                tr("The downloaded file from %1 is not a valid KDBX database.").arg(d->ssh.host());
                            d->markDesync();
                            return false;
                        }
                        headerValidated = true;
                    }
                }
                hasher.addData(QByteArrayView(buffer.constData(), want));
                if (saveFile.write(buffer.constData(), want) != want) {
                    saveFile.cancelWriting();
                    *taskError = QStringLiteral("%1 %2").arg(action, saveFile.errorString());
                    d->markDesync();
                    return false;
                }
                remaining -= static_cast<quint64>(want);
            }

            const QByteArray actualDigest = hasher.result();
            if (actualDigest.size() != 32
                || !Botan::constant_time_compare(reinterpret_cast<const uint8_t*>(actualDigest.constData()),
                                                 reinterpret_cast<const uint8_t*>(resp.sha256.constData()),
                                                 32)) {
                saveFile.cancelWriting();
                *taskError =
                    tr("The downloaded database from %1 failed SHA-256 integrity verification.").arg(d->ssh.host());
                d->markDesync();
                return false;
            }

            if (!saveFile.commit()) {
                *taskError = QStringLiteral("%1 %2").arg(action, saveFile.errorString());
                d->markDesync();
                return false;
            }

            d->lastRemoteStat.valid = true;
            d->lastRemoteStat.size = resp.size;
            d->lastRemoteStat.mtimeSec = resp.mtime;
            d->lastServerSha256Hex = resp.sha256Hex;
            return true;
        },
        error,
        [this] { return d->channel != nullptr; });
    if (d->closePending || !d->ssh.isConnected()) {
        d->closeChannelAndSession();
    }
    return ok;
}

SyncServerConnection::ReplaceResult
SyncServerConnection::put(const QString& localPath, const std::optional<QByteArray>& expectedSha256, QString* error)
{
    if (!isOpen()) {
        if (error) {
            *error = tr("The sync server connection is not open.");
        }
        return ReplaceResult::Failed;
    }
    if (expectedSha256.has_value() && expectedSha256->size() != 32) {
        if (error) {
            *error = tr("Invalid expected SHA-256 digest length.");
        }
        return ReplaceResult::Failed;
    }

    ReplaceResult outcome = ReplaceResult::Failed;
    d->ssh.run(
        [&](QString* taskError) -> bool {
            const auto action = tr("Could not upload %1 to %2.").arg(d->vaultName, d->ssh.host());
            QFile localFile(localPath);
            if (!localFile.open(QIODevice::ReadOnly)) {
                *taskError = QStringLiteral("%1 %2").arg(action, localFile.errorString());
                return false;
            }
            const qint64 rawSize = localFile.size();
            if (rawSize < 0 || !validateBodySize(static_cast<quint64>(rawSize), d->effectiveMaxVaultBytes, taskError)) {
                if (taskError->isEmpty()) {
                    *taskError = tr("The local database size is outside protocol bounds.");
                }
                return false;
            }
            const quint64 bodyBytes = static_cast<quint64>(rawSize);

            const QByteArray header12 = localFile.read(static_cast<qint64>(KeepasswmCore::SyncMinKdbxBytes));
            if (header12.size() != static_cast<int>(KeepasswmCore::SyncMinKdbxBytes)
                || !KeepasswmCore::syncValidateKdbxHeader(header12).ok()) {
                *taskError = tr("Refusing to upload a file that does not have a valid KDBX header.");
                return false;
            }
            if (!localFile.seek(0)) {
                *taskError = QStringLiteral("%1 %2").arg(action, localFile.errorString());
                return false;
            }

            s_putCount.fetch_add(1, std::memory_order_relaxed);

            const quint64 reqId = d->nextRequestId++;
            KeepasswmCore::SyncClientRequest req;
            req.op = KeepasswmCore::SyncClientOp::Put;
            req.id = reqId;
            req.vault = d->vaultName;
            req.expectedSha256 = expectedSha256;
            req.bodyBytes = bodyBytes;
            if (!d->sendRequest(req, taskError)) {
                return false;
            }

            QCryptographicHash hasher(QCryptographicHash::Sha256);
            QByteArray buffer(StreamChunkBytes, Qt::Uninitialized);
            quint64 remaining = bodyBytes;
            while (remaining > 0) {
                const qint64 want = static_cast<qint64>(std::min<quint64>(remaining, StreamChunkBytes));
                const qint64 got = localFile.read(buffer.data(), want);
                if (got <= 0) {
                    *taskError = tr("The local database changed or could not be read during upload.");
                    // Exact body_bytes were already promised on the wire; close immediately to prevent desync.
                    d->markDesync();
                    return false;
                }
                hasher.addData(QByteArrayView(buffer.constData(), static_cast<qsizetype>(got)));
                if (!d->writeAll(buffer.constData(), static_cast<qsizetype>(got), taskError)) {
                    return false;
                }
                remaining -= static_cast<quint64>(got);
            }
            const QByteArray uploadedDigest = hasher.result();

            KeepasswmCore::SyncServerMessage resp;
            if (!d->readServerMessage(&resp, taskError)) {
                return false;
            }
            if (resp.kind == KeepasswmCore::SyncServerMessageKind::StatOk && resp.id.has_value() && *resp.id == reqId
                && resp.stat.exists) {
                if (!verifyPutResponseStat(resp.stat, uploadedDigest, bodyBytes, taskError)) {
                    d->markDesync();
                    return false;
                }
                d->lastRemoteStat.valid = true;
                d->lastRemoteStat.size = resp.stat.size;
                d->lastRemoteStat.mtimeSec = resp.stat.mtime;
                d->lastServerSha256Hex = resp.stat.sha256Hex;
                d->fileMissing = false;
                outcome = ReplaceResult::Replaced;
                return true;
            }
            if (resp.kind == KeepasswmCore::SyncServerMessageKind::Error && resp.id.has_value() && *resp.id == reqId
                && resp.errorCode == QLatin1String("conflict")) {
                if (resp.current.has_value() && resp.current->exists) {
                    d->lastRemoteStat.valid = true;
                    d->lastRemoteStat.size = resp.current->size;
                    d->lastRemoteStat.mtimeSec = resp.current->mtime;
                    d->lastServerSha256Hex = resp.current->sha256Hex;
                    d->fileMissing = false;
                } else if (resp.current.has_value() && !resp.current->exists) {
                    d->lastRemoteStat = {};
                    d->lastServerSha256Hex.clear();
                    d->fileMissing = true;
                }
                outcome = ReplaceResult::ChangedOnServer;
                return true;
            }
            if (resp.kind == KeepasswmCore::SyncServerMessageKind::Error) {
                *taskError = QStringLiteral("%1 (%2: %3)").arg(action, resp.errorCode, resp.errorMessage);
            } else {
                *taskError = tr("The server %1 sent an unexpected response to upload.").arg(d->ssh.host());
            }
            d->markDesync();
            return false;
        },
        error,
        [this] { return d->channel != nullptr; });
    if (d->closePending || !d->ssh.isConnected()) {
        d->closeChannelAndSession();
    }
    return outcome;
}
