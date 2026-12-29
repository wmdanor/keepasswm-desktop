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

#include "SyncServerSubscriber.h"

#include "SshSessionBase.h"
#include "SyncServerConnection.h"

#include "core/KeepasswmCore.h"
#include "crypto/Random.h"

#include <QElapsedTimer>
#include <QMetaObject>
#include <QScopeGuard>

#include <algorithm>
#include <array>
#include <cmath>
#include <limits>

namespace
{
    constexpr char ProtocolExecCommand[] = "kpwm-sync-v1";
    constexpr int ReadPollIntervalMs = 1000;
    constexpr int HandshakeTimeoutMs = 15 * 1000;

    std::atomic<quint64> s_changedEventCount{0};
    std::atomic<quint64> s_heartbeatCount{0};
    std::atomic<quint64> s_connectAttemptCount{0};

    enum class ReadStatus
    {
        Ok,
        Stopped,
        Eof,
        TimedOut,
        Error
    };

    bool writeAllToChannel(ssh_channel channel, const QByteArray& data, const std::atomic<bool>& stopRequested)
    {
        qsizetype offset = 0;
        while (offset < data.size()) {
            if (stopRequested.load(std::memory_order_seq_cst)) {
                return false;
            }
            const uint32_t chunk = static_cast<uint32_t>(std::min<qsizetype>(data.size() - offset, 64 * 1024));
            const int written = ssh_channel_write(channel, data.constData() + offset, chunk);
            if (written <= 0) {
                return false;
            }
            offset += written;
        }
        return true;
    }

    ReadStatus readExactWithWatchdog(ssh_session session,
                                     ssh_channel channel,
                                     char* dst,
                                     qsizetype len,
                                     const std::atomic<bool>& stopRequested,
                                     QElapsedTimer& livenessTimer,
                                     int watchdogMs)
    {
        qsizetype offset = 0;
        while (offset < len) {
            if (stopRequested.load(std::memory_order_seq_cst)) {
                return ReadStatus::Stopped;
            }
            const qint64 elapsed = livenessTimer.elapsed();
            if (elapsed >= watchdogMs) {
                return ReadStatus::TimedOut;
            }
            const int remainingMs = static_cast<int>(std::min<qint64>(ReadPollIntervalMs, watchdogMs - elapsed));
            const uint32_t want = static_cast<uint32_t>(len - offset);
            const int n = ssh_channel_read_timeout(channel, dst + offset, want, 0, std::max(1, remainingMs));
            if (stopRequested.load(std::memory_order_seq_cst)) {
                return ReadStatus::Stopped;
            }
            if (n > 0) {
                offset += n;
                continue;
            }
            if (n == SSH_AGAIN || n == 0) {
                if (ssh_channel_is_eof(channel) || !ssh_is_connected(session)) {
                    return ReadStatus::Eof;
                }
                continue;
            }
            if (n == SSH_EOF) {
                return ReadStatus::Eof;
            }
            return ReadStatus::Error;
        }
        return ReadStatus::Ok;
    }

    ReadStatus readServerMessageWithWatchdog(ssh_session session,
                                             ssh_channel channel,
                                             const std::atomic<bool>& stopRequested,
                                             QElapsedTimer& livenessTimer,
                                             int watchdogMs,
                                             KeepasswmCore::SyncServerMessage* outMessage,
                                             bool* outProtocolError,
                                             QString* error)
    {
        QByteArray prefix(static_cast<int>(KeepasswmCore::SyncFramePrefixBytes), Qt::Uninitialized);
        const ReadStatus prefixStatus = readExactWithWatchdog(
            session, channel, prefix.data(), prefix.size(), stopRequested, livenessTimer, watchdogMs);
        if (prefixStatus != ReadStatus::Ok) {
            return prefixStatus;
        }

        quint32 headerLen = 0;
        if (!SyncServerConnection::parseAndValidateHeaderLength(prefix, &headerLen, error)) {
            if (outProtocolError) {
                *outProtocolError = true;
            }
            return ReadStatus::Error;
        }

        QByteArray payload(static_cast<int>(headerLen), Qt::Uninitialized);
        const ReadStatus payloadStatus = readExactWithWatchdog(
            session, channel, payload.data(), payload.size(), stopRequested, livenessTimer, watchdogMs);
        if (payloadStatus != ReadStatus::Ok) {
            return payloadStatus;
        }

        const auto decoded = KeepasswmCore::syncDecodeServerPayload(payload);
        if (!decoded.ok()) {
            if (outProtocolError) {
                *outProtocolError = true;
            }
            if (error) {
                const QString detail = decoded.protocolError.isEmpty() ? decoded.errorMessage : decoded.protocolError;
                *error = SyncServerSubscriber::tr("Received an invalid sync event frame (%1).").arg(detail);
            }
            return ReadStatus::Error;
        }

        if (outMessage) {
            *outMessage = decoded.message;
        }
        return ReadStatus::Ok;
    }
} // namespace

int SyncServerSubscriber::nextBackoffDelayMs(int attempt, double jitterUnit)
{
    static constexpr std::array<int, 7> ScheduleMs = {1000, 2000, 4000, 8000, 16000, 30000, 60000};
    const int idx = std::clamp(attempt, 0, static_cast<int>(ScheduleMs.size() - 1));
    const double base = static_cast<double>(ScheduleMs[static_cast<size_t>(idx)]);
    const double clampedJitter = std::clamp(jitterUnit, 0.0, 1.0);
    // Apply +/- 20% jitter while honoring the 60s upper cap.
    const double factor = 0.8 + (0.4 * clampedJitter);
    const int computed = static_cast<int>(std::llround(base * factor));
    return std::clamp(computed, 500, 60000);
}

quint64 SyncServerSubscriber::changedEventCount()
{
    return s_changedEventCount.load(std::memory_order_relaxed);
}

quint64 SyncServerSubscriber::heartbeatCount()
{
    return s_heartbeatCount.load(std::memory_order_relaxed);
}

quint64 SyncServerSubscriber::connectAttemptCount()
{
    return s_connectAttemptCount.load(std::memory_order_relaxed);
}

SyncServerSubscriber::SyncServerSubscriber(QObject* parent)
    : QObject(parent)
{
    m_backoffTimer.setSingleShot(true);
    connect(&m_backoffTimer, &QTimer::timeout, this, [this] {
        if (m_state == State::Backoff && m_hasConfig) {
            launchAttempt();
        }
    });
}

SyncServerSubscriber::~SyncServerSubscriber()
{
    stop();
}

SyncServerSubscriber::State SyncServerSubscriber::state() const
{
    return m_state;
}

bool SyncServerSubscriber::isHealthy() const
{
    return m_state == State::Subscribed;
}

SyncServerSubscriber::HaltReason SyncServerSubscriber::haltReason() const
{
    return m_haltReason;
}

QString SyncServerSubscriber::activeProfile() const
{
    return m_profileName;
}

void SyncServerSubscriber::setHeartbeatTimeoutMs(int timeoutMs)
{
    m_heartbeatTimeoutMs = std::max(1000, timeoutMs);
}

void SyncServerSubscriber::updateKnownServerSha256(const QString& sha256Hex)
{
    std::lock_guard<std::mutex> lock(m_shaMutex);
    m_knownServerSha256 = sha256Hex;
}

void SyncServerSubscriber::setActiveSocket(socket_t fd)
{
    std::lock_guard<std::mutex> lock(m_socketMutex);
    m_activeSocket = fd;
    if (fd != SSH_INVALID_SOCKET && m_stopRequested.load(std::memory_order_seq_cst)) {
        SshSessionBase::shutDownSocket(fd);
    }
}

void SyncServerSubscriber::shutdownActiveSocket()
{
    std::lock_guard<std::mutex> lock(m_socketMutex);
    SshSessionBase::shutDownSocket(m_activeSocket);
}

void SyncServerSubscriber::joinWorker()
{
    if (m_worker.joinable()) {
        m_worker.join();
    }
}

void SyncServerSubscriber::start(const RemoteParams& params,
                                 const QSharedPointer<Database>& db,
                                 const QString& profileName,
                                 const QString& approval,
                                 const QString& knownServerSha256,
                                 const std::function<bool()>& isSessionValid)
{
    if (!params.usesKeepasswmServer() || !db) {
        stop();
        return;
    }

    if (m_hasConfig && m_profileName == profileName && m_approval == approval && m_db == db
        && (m_state == State::Connecting || m_state == State::Subscribed || m_state == State::Backoff
            || m_state == State::Halted)) {
        updateKnownServerSha256(knownServerSha256);
        m_isSessionValid = isSessionValid;
        return;
    }

    stop();

    const QString missing = SyncServerConnection::missingSetting(params);
    if (!missing.isEmpty()) {
        m_profileName = profileName;
        m_state = State::Halted;
        m_haltReason = HaltReason::InvalidConfig;
        emit halted(profileName, m_haltReason, missing);
        return;
    }

    m_hasConfig = true;
    m_params = params;
    m_db = db;
    m_profileName = profileName;
    m_approval = approval;
    m_isSessionValid = isSessionValid;
    m_haltReason = HaltReason::None;
    m_backoffAttempt = 0;
    updateKnownServerSha256(knownServerSha256);

    launchAttempt();
}

void SyncServerSubscriber::resetBackoffAndReconnect(bool resumeFromHalt)
{
    if (!m_hasConfig || !m_db) {
        return;
    }
    if (m_isSessionValid && !m_isSessionValid()) {
        stop();
        return;
    }
    if (m_state == State::Backoff || (resumeFromHalt && m_state == State::Halted)) {
        m_backoffTimer.stop();
        m_backoffAttempt = 0;
        m_haltReason = HaltReason::None;
        launchAttempt();
    }
}

void SyncServerSubscriber::stop()
{
    ++m_generation;
    m_backoffTimer.stop();
    m_stopRequested.store(true, std::memory_order_seq_cst);
    shutdownActiveSocket();
    joinWorker();
    setActiveSocket(SSH_INVALID_SOCKET);

    m_state = State::Stopped;
    m_haltReason = HaltReason::None;
    m_hasConfig = false;
    m_db.clear();
    m_profileName.clear();
    m_approval.clear();
    m_isSessionValid = {};
    m_backoffAttempt = 0;
    updateKnownServerSha256({});
}

void SyncServerSubscriber::launchAttempt()
{
    joinWorker();
    if (!m_hasConfig || !m_db || (m_isSessionValid && !m_isSessionValid())) {
        stop();
        return;
    }

    QString keyError;
    SshSessionBase::PreparedKey key = SshSessionBase::loadPrivateKey(m_db, m_params.sftpKeyEntry, &keyError);
    if (!key) {
        m_state = State::Halted;
        m_haltReason = HaltReason::InvalidConfig;
        emit halted(m_profileName, m_haltReason, keyError);
        return;
    }

    m_stopRequested.store(false, std::memory_order_seq_cst);
    const quint64 generation = ++m_generation;
    m_state = State::Connecting;
    s_connectAttemptCount.fetch_add(1, std::memory_order_relaxed);

    const QString host = m_params.sftpHost;
    const int port = m_params.sftpPort;
    const QByteArray user = m_params.sftpUser.toUtf8();
    const QString vaultName = m_params.sftpPath;
    const int heartbeatTimeoutMs = m_heartbeatTimeoutMs;

    m_worker = std::thread(
        [this, generation, host, port, user, vaultName, heartbeatTimeoutMs, key = std::move(key)]() mutable {
            auto finish = [this, generation](EndReason reason, const QString& errMsg) {
                QMetaObject::invokeMethod(
                    this,
                    [this, generation, reason, errMsg] {
                        onWorkerFinished(generation, static_cast<int>(reason), errMsg);
                    },
                    Qt::QueuedConnection);
            };

            ssh_init();
            ssh_session session = ssh_new();
            ssh_channel channel = nullptr;
            const auto cleanup = qScopeGuard([&] {
                setActiveSocket(SSH_INVALID_SOCKET);
                if (channel) {
                    if (ssh_channel_is_open(channel)) {
                        ssh_channel_send_eof(channel);
                        ssh_channel_close(channel);
                    }
                    ssh_channel_free(channel);
                    channel = nullptr;
                }
                if (session) {
                    ssh_disconnect(session);
                    ssh_free(session);
                    session = nullptr;
                }
            });

            if (!session) {
                key.reset();
                finish(EndReason::Disconnected, tr("Could not start an SSH connection."));
                return;
            }

            // Key is moved into connectAndAuthenticateBackground and freed immediately after ssh_userauth_publickey.
            const auto connRes = SshSessionBase::connectAndAuthenticateBackground(
                session, host, port, user, std::move(key), m_stopRequested, [this](socket_t fd) {
                    setActiveSocket(fd);
                });
            if (connRes.canceled || m_stopRequested.load(std::memory_order_seq_cst)) {
                finish(EndReason::StopRequested, {});
                return;
            }
            if (!connRes.ok) {
                if (connRes.hostKeyMismatch) {
                    finish(EndReason::HostKeyMismatch, connRes.errorMessage);
                } else if (connRes.needsConfirmation) {
                    finish(EndReason::NeedsConfirmation, connRes.errorMessage);
                } else if (connRes.authFailed) {
                    finish(EndReason::AuthFailed, connRes.errorMessage);
                } else {
                    finish(EndReason::Disconnected, connRes.errorMessage);
                }
                return;
            }

            channel = ssh_channel_new(session);
            if (!channel || ssh_channel_open_session(channel) != SSH_OK
                || ssh_channel_request_exec(channel, ProtocolExecCommand) != SSH_OK) {
                if (m_stopRequested.load(std::memory_order_seq_cst)) {
                    finish(EndReason::StopRequested, {});
                } else {
                    finish(EndReason::Disconnected,
                           tr("Could not start KeePassWM Sync Server channel on %1: %2")
                               .arg(host, QString::fromUtf8(ssh_get_error(session))));
                }
                return;
            }

            // Send Hello (id=1, v=1)
            KeepasswmCore::SyncClientRequest helloReq;
            helloReq.op = KeepasswmCore::SyncClientOp::Hello;
            helloReq.id = 1;
            helloReq.protocolVersion = KeepasswmCore::SyncProtocolVersion;
            const auto helloEncoded = KeepasswmCore::syncEncodeClientRequest(helloReq);
            if (!helloEncoded.ok() || !writeAllToChannel(channel, helloEncoded.frame, m_stopRequested)) {
                finish(m_stopRequested.load(std::memory_order_seq_cst) ? EndReason::StopRequested
                                                                       : EndReason::Disconnected,
                       tr("Could not send handshake to %1.").arg(host));
                return;
            }

            QElapsedTimer handshakeTimer;
            handshakeTimer.start();
            KeepasswmCore::SyncServerMessage helloResp;
            bool protoErr = false;
            QString readErr;
            const ReadStatus helloStatus = readServerMessageWithWatchdog(
                session, channel, m_stopRequested, handshakeTimer, HandshakeTimeoutMs, &helloResp, &protoErr, &readErr);
            if (helloStatus == ReadStatus::Stopped) {
                finish(EndReason::StopRequested, {});
                return;
            }
            if (helloStatus != ReadStatus::Ok || helloResp.kind != KeepasswmCore::SyncServerMessageKind::HelloOk
                || !helloResp.id.has_value() || *helloResp.id != 1
                || helloResp.protocolVersion != KeepasswmCore::SyncProtocolVersion) {
                finish(protoErr ? EndReason::ProtocolError : EndReason::Disconnected,
                       readErr.isEmpty() ? tr("Incompatible KeePassWM Sync Server handshake from %1.").arg(host)
                                         : readErr);
                return;
            }

            // Send Subscribe (id=2, vault)
            KeepasswmCore::SyncClientRequest subReq;
            subReq.op = KeepasswmCore::SyncClientOp::Subscribe;
            subReq.id = 2;
            subReq.vault = vaultName;
            const auto subEncoded = KeepasswmCore::syncEncodeClientRequest(subReq);
            if (!subEncoded.ok() || !writeAllToChannel(channel, subEncoded.frame, m_stopRequested)) {
                finish(m_stopRequested.load(std::memory_order_seq_cst) ? EndReason::StopRequested
                                                                       : EndReason::Disconnected,
                       tr("Could not send subscribe request to %1.").arg(host));
                return;
            }

            handshakeTimer.restart();
            KeepasswmCore::SyncServerMessage subResp;
            const ReadStatus subStatus = readServerMessageWithWatchdog(
                session, channel, m_stopRequested, handshakeTimer, HandshakeTimeoutMs, &subResp, &protoErr, &readErr);
            if (subStatus == ReadStatus::Stopped) {
                finish(EndReason::StopRequested, {});
                return;
            }
            if (subStatus != ReadStatus::Ok || subResp.kind != KeepasswmCore::SyncServerMessageKind::StatOk
                || !subResp.id.has_value() || *subResp.id != 2) {
                finish(protoErr ? EndReason::ProtocolError : EndReason::Disconnected,
                       readErr.isEmpty() ? tr("Unexpected subscribe response from %1.").arg(host) : readErr);
                return;
            }

            const bool initialExists = subResp.stat.exists;
            const QString initialSha = subResp.stat.sha256Hex;
            QMetaObject::invokeMethod(
                this,
                [this, generation, initialExists, initialSha] {
                    onWorkerSubscribed(generation, initialExists, initialSha);
                },
                Qt::QueuedConnection);

            QElapsedTimer livenessTimer;
            livenessTimer.start();
            while (!m_stopRequested.load(std::memory_order_seq_cst)) {
                KeepasswmCore::SyncServerMessage eventMsg;
                bool eventProtoErr = false;
                QString eventErr;
                const ReadStatus status = readServerMessageWithWatchdog(session,
                                                                        channel,
                                                                        m_stopRequested,
                                                                        livenessTimer,
                                                                        heartbeatTimeoutMs,
                                                                        &eventMsg,
                                                                        &eventProtoErr,
                                                                        &eventErr);
                if (status == ReadStatus::Stopped) {
                    finish(EndReason::StopRequested, {});
                    return;
                }
                if (status == ReadStatus::TimedOut) {
                    finish(EndReason::TimedOut, tr("The sync server %1 stopped sending heartbeats.").arg(host));
                    return;
                }
                if (status == ReadStatus::Eof || status == ReadStatus::Error) {
                    finish(eventProtoErr ? EndReason::ProtocolError : EndReason::Disconnected,
                           eventErr.isEmpty() ? tr("Lost push connection to %1.").arg(host) : eventErr);
                    return;
                }

                livenessTimer.restart();
                if (eventMsg.kind == KeepasswmCore::SyncServerMessageKind::Heartbeat) {
                    s_heartbeatCount.fetch_add(1, std::memory_order_relaxed);
                    continue;
                }
                if (eventMsg.kind == KeepasswmCore::SyncServerMessageKind::Changed) {
                    if (eventMsg.vault != vaultName) {
                        finish(EndReason::ProtocolError,
                               tr("The sync server %1 sent a change event for an unexpected vault.").arg(host));
                        return;
                    }
                    s_changedEventCount.fetch_add(1, std::memory_order_relaxed);
                    const bool exists = eventMsg.stat.exists;
                    const QString newSha = eventMsg.stat.sha256Hex;
                    bool differs = false;
                    {
                        std::lock_guard<std::mutex> lock(m_shaMutex);
                        if (exists) {
                            differs = !newSha.isEmpty() && newSha != m_knownServerSha256;
                        } else {
                            differs = !m_knownServerSha256.isEmpty();
                        }
                    }
                    if (differs) {
                        QMetaObject::invokeMethod(
                            this,
                            [this, generation, exists, newSha] { onWorkerChanged(generation, exists, newSha); },
                            Qt::QueuedConnection);
                    }
                    continue;
                }

                finish(EndReason::ProtocolError,
                       tr("The sync server %1 sent an unexpected message on the push channel.").arg(host));
                return;
            }

            finish(EndReason::StopRequested, {});
        });
}

void SyncServerSubscriber::onWorkerSubscribed(quint64 generation, bool exists, const QString& sha256Hex)
{
    if (generation != m_generation || !m_hasConfig) {
        return;
    }
    if (m_isSessionValid && !m_isSessionValid()) {
        stop();
        return;
    }

    m_state = State::Subscribed;
    m_backoffAttempt = 0;
    m_haltReason = HaltReason::None;
    emit subscribed(m_profileName);

    QString knownSha;
    {
        std::lock_guard<std::mutex> lock(m_shaMutex);
        knownSha = m_knownServerSha256;
    }
    if (exists && !sha256Hex.isEmpty() && sha256Hex != knownSha) {
        emit remoteVaultChanged(m_profileName, sha256Hex);
    } else if (!exists && !knownSha.isEmpty()) {
        emit remoteVaultChanged(m_profileName, {});
    }
}

void SyncServerSubscriber::onWorkerChanged(quint64 generation, bool exists, const QString& sha256Hex)
{
    if (generation != m_generation || !m_hasConfig || m_state != State::Subscribed) {
        return;
    }
    if (m_isSessionValid && !m_isSessionValid()) {
        stop();
        return;
    }
    emit remoteVaultChanged(m_profileName, exists ? sha256Hex : QString());
}

void SyncServerSubscriber::onWorkerFinished(quint64 generation, int endReasonInt, const QString& errorMessage)
{
    if (generation != m_generation) {
        return;
    }
    joinWorker();
    setActiveSocket(SSH_INVALID_SOCKET);

    const auto reason = static_cast<EndReason>(endReasonInt);
    if (reason == EndReason::StopRequested || !m_hasConfig) {
        m_state = State::Stopped;
        return;
    }
    if (m_isSessionValid && !m_isSessionValid()) {
        stop();
        return;
    }

    if (reason == EndReason::AuthFailed || reason == EndReason::HostKeyMismatch
        || reason == EndReason::NeedsConfirmation) {
        m_state = State::Halted;
        if (reason == EndReason::AuthFailed) {
            m_haltReason = HaltReason::AuthFailed;
        } else if (reason == EndReason::HostKeyMismatch) {
            m_haltReason = HaltReason::HostKeyMismatch;
        } else {
            m_haltReason = HaltReason::NeedsConfirmation;
        }
        emit halted(m_profileName, m_haltReason, errorMessage);
        return;
    }

    constexpr quint32 JitterBuckets = 10000;
    const double jitterUnit =
        static_cast<double>(randomGen()->randomUInt(JitterBuckets)) / static_cast<double>(JitterBuckets);
    const int delayMs = nextBackoffDelayMs(m_backoffAttempt, jitterUnit);
    m_backoffAttempt = std::min(m_backoffAttempt + 1, 16);
    m_state = State::Backoff;
    m_backoffTimer.start(delayMs);
    emit reconnecting(m_profileName, delayMs, errorMessage);
}
