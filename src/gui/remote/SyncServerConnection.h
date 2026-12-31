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

#ifndef KEEPASSXC_SYNCSERVERCONNECTION_H
#define KEEPASSXC_SYNCSERVERCONNECTION_H

#include "core/ContinuousSyncPolicy.h"
#include "core/KeepasswmCore.h"

#include <QByteArray>
#include <QCoreApplication>
#include <QSharedPointer>
#include <QString>
#include <QStringList>

#include <functional>
#include <memory>
#include <optional>

class Database;
class QWidget;
struct RemoteParams;

/**
 * Direct client for a KeePassWM Sync Server speaking `kpwm-sync-v1` (length-prefixed Protobuf
 * plus raw binary .kdbx bodies) over an SSH exec channel (`ForceCommand keepasswm-server`).
 *
 * Shares all SSH key handling, host-key verification, and cancellation rules via SshSessionBase.
 * Every blocking step runs inside a nested event loop watchdog so the UI stays responsive and
 * locks cancel immediately.
 */
class SyncServerConnection
{
    Q_DECLARE_TR_FUNCTIONS(SyncServerConnection)

public:
    enum class ReplaceResult
    {
        Replaced,
        ChangedOnServer,
        Failed
    };

    struct StatResult
    {
        bool exists = false;
        QByteArray sha256;
        QString sha256Hex;
        ContinuousSyncPolicy::RemoteFileStat stat;
    };

    /// Empty if all settings for a KeePassWM Sync Server target are valid, otherwise what is missing/invalid.
    static QString missingSetting(const RemoteParams& params);

    /// Validates a 4-byte big-endian frame prefix before allocating a payload buffer.
    static bool parseAndValidateHeaderLength(const QByteArray& prefix, quint32* outLength, QString* error);

    /// Validates a declared binary .kdbx body size against protocol and negotiated server bounds.
    static bool validateBodySize(quint64 bodyBytes, quint64 effectiveMaxVaultBytes, QString* error);

    /// Verifies that a server's StatOk response after Put matches the SHA-256 digest and byte size
    /// of the uploaded .kdbx bytes using constant-time comparison.
    static bool verifyPutResponseStat(const KeepasswmCore::SyncVaultStat& stat,
                                      const QByteArray& uploadedSha256,
                                      quint64 uploadedBytes,
                                      QString* error);

    explicit SyncServerConnection(const RemoteParams& params);
    ~SyncServerConnection();

    /// Opens the SSH session, launches the `kpwm-sync-v1` exec channel (without PTY), and performs Hello.
    bool open(QWidget* parent,
              const QSharedPointer<Database>& db,
              QString* error,
              const std::function<bool()>& isSessionValid = {},
              bool mayAsk = true);

    /// Immediately closes the SSH channel and session (used on any framing/desync error).
    void close();

    bool isOpen() const;
    bool isServerUnreachable() const;
    bool isFileMissing() const;
    bool needsConfirmation() const;
    bool isAuthFailed() const;
    bool isHostKeyMismatch() const;

    quint64 effectiveMaxVaultBytes() const;
    QString serverVersion() const;
    QStringList serverFeatures() const;

    /// Queries authoritative vault existence, SHA-256, size, and mtime without transferring ciphertext.
    bool stat(StatResult* outStat, QString* error);

    /// Streams the encrypted .kdbx from the server, verifying KDBX magic header and constant-time SHA-256.
    bool get(const QString& localPath, QString* error);

    /// Uploads a local .kdbx with optional 32-byte compare-and-swap expected SHA-256 (empty = initial creation).
    ReplaceResult put(const QString& localPath, const std::optional<QByteArray>& expectedSha256, QString* error);

    ContinuousSyncPolicy::RemoteFileStat lastRemoteStat() const;
    QString lastServerSha256Hex() const;

    /// Process-wide monotonic counters used by tests to verify stat-skipping and transfer counts.
    static quint64 statCount();
    static quint64 downloadCount();
    static quint64 putCount();

private:
    struct Private;
    std::unique_ptr<Private> d;

    Q_DISABLE_COPY(SyncServerConnection)
};

#endif // KEEPASSXC_SYNCSERVERCONNECTION_H
