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

#ifndef KEEPASSXC_SSHSESSIONBASE_H
#define KEEPASSXC_SSHSESSIONBASE_H

#include <QByteArray>
#include <QCoreApplication>
#include <QHostAddress>
#include <QList>
#include <QSharedPointer>
#include <QString>
#include <QUuid>

#include <libssh/libssh.h>

#include <atomic>
#include <functional>
#include <memory>

class Database;
class Entry;
class QWidget;
struct RemoteParams;

/**
 * Shared hardened libssh session foundation used by SftpConnection, SyncServerConnection, and SyncServerSubscriber.
 *
 * Centralizes vault SSH key extraction + Botan scrubbing, immediate ssh_key_free after auth,
 * SSH_OPTIONS_PROCESS_CONFIG=false, known_hosts verification/prompting, SSH_AUTH_PARTIAL rejection,
 * and socket shutdown cancellation.
 */
class SshSessionBase
{
    Q_DECLARE_TR_FUNCTIONS(SshSessionBase)

public:
    static constexpr int TimeoutSeconds = 15;
    static constexpr int MaxStepSeconds = 10 * 60;

    struct KeyDeleter
    {
        void operator()(ssh_key_struct* key) const
        {
            if (key) {
                ssh_key_free(key);
            }
        }
    };
    using PreparedKey = std::unique_ptr<ssh_key_struct, KeyDeleter>;

    struct BackgroundConnectResult
    {
        bool ok = false;
        bool canceled = false;
        bool unreachable = false;
        bool needsConfirmation = false;
        bool hostKeyMismatch = false;
        bool authFailed = false;
        QString errorMessage;
    };

    /// All non-recycled entries with an SSH key that can be used to sign in, sorted by title.
    static QList<Entry*> keyEntries(const QSharedPointer<Database>& db);

    /// Extracts and imports an SSH private key from a vault entry, scrubbing all intermediate buffers.
    static PreparedKey loadPrivateKey(const QSharedPointer<Database>& db, const QUuid& keyEntryUuid, QString* error);

    /// Shuts down an active socket to unblock any pending libssh call.
    static void shutDownSocket(socket_t socket);

    /// Closes an OS socket descriptor created outside libssh (e.g. passed via SSH_OPTIONS_FD).
    static void closeSocket(socket_t socket);

    /// Used for testing only. The default is ~/.ssh/known_hosts, which ssh uses as well.
    static void setKnownHostsFile(const QString& path);
    static QString knownHostsFile();

    /// Connects, verifies known_hosts (strictly non-interactive: mayAsk=false), authenticates with `key`,
    /// and immediately frees `key` before returning. Safe to run on a dedicated background thread.
    /// When `resolvedAddresses` and `outOwnedSocket` are provided on POSIX, connects TCP directly to the
    /// pre-resolved addresses (checking `stopRequested` throughout) and passes the socket via SSH_OPTIONS_FD
    /// while keeping `host`/`port` in SSH_OPTIONS_HOST/SSH_OPTIONS_PORT for known_hosts verification.
    /// If `*outOwnedSocket != SSH_INVALID_SOCKET` on return, the caller must close it after `ssh_disconnect()`
    /// iff `ssh_get_fd(session) == *outOwnedSocket` immediately before `ssh_disconnect()`.
    static BackgroundConnectResult
    connectAndAuthenticateBackground(ssh_session session,
                                     const QString& host,
                                     int port,
                                     const QByteArray& user,
                                     PreparedKey key,
                                     const std::atomic<bool>& stopRequested,
                                     const std::function<void(socket_t)>& onSocketReady = {},
                                     const QList<QHostAddress>& resolvedAddresses = {},
                                     socket_t* outOwnedSocket = nullptr);

    explicit SshSessionBase(const RemoteParams& params);
    ~SshSessionBase();

    /// Opens an SSH session, verifies host identity (prompting only when `mayAsk` is true),
    /// authenticates using the vault SSH key (freeing it immediately after auth), and runs
    /// optional `postAuthSetup` on the worker thread before returning.
    bool open(QWidget* parent,
              const QSharedPointer<Database>& db,
              QString* error,
              const std::function<bool()>& isSessionValid = {},
              bool mayAsk = true,
              const std::function<bool(ssh_session, QString*)>& postAuthSetup = {});

    /// Executes `task` on a worker thread while running a nested QEventLoop watchdog on the GUI thread.
    bool run(const std::function<bool(QString*)>& task,
             QString* error,
             const std::function<bool()>& markUnreachableOnDisconnect = {});

    /// Closes and frees the underlying libssh session immediately.
    void close();

    ssh_session session() const;
    const QString& host() const;
    int port() const;
    const QByteArray& user() const;

    bool isConnected() const;
    bool isServerUnreachable() const;
    bool needsConfirmation() const;
    bool isAuthFailed() const;
    bool isHostKeyMismatch() const;

    void noteProgress();
    void markServerUnreachable();

private:
    struct Private;
    std::unique_ptr<Private> d;
    static QString s_knownHostsFile;

    Q_DISABLE_COPY(SshSessionBase)
};

#endif // KEEPASSXC_SSHSESSIONBASE_H
