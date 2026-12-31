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

#include "SshSessionBase.h"

#include "RemoteSettings.h"

#include "core/Database.h"
#include "core/Entry.h"
#include "core/Group.h"
#include "gui/MessageBox.h"
#include "sshagent/KeeAgentSettings.h"
#include "sshagent/OpenSSHKey.h"

#include <QElapsedTimer>
#include <QEventLoop>
#include <QFile>
#include <QFutureWatcher>
#include <QPointer>
#include <QScopeGuard>
#include <QTimer>
#include <QtConcurrent>

#include <botan/mem_ops.h>

#include <algorithm>
#include <cerrno>
#include <cstring>
#include <mutex>
#include <system_error>

#ifdef Q_OS_WIN
#include <winsock2.h>
#else
#include <arpa/inet.h>
#include <fcntl.h>
#include <net/if.h>
#include <netinet/in.h>
#include <poll.h>
#include <sys/socket.h>
#include <unistd.h>
#endif

namespace
{
    template <typename T, void (*Free)(T*)> struct SshDeleter
    {
        void operator()(T* pointer) const
        {
            if (pointer) {
                Free(pointer);
            }
        }
    };
    using StringPtr = std::unique_ptr<char, SshDeleter<char, ssh_string_free_char>>;

    bool configureSessionOptions(ssh_session session,
                                 const QString& host,
                                 int port,
                                 const QByteArray& user,
                                 const QString& knownHostsPath,
                                 QString* error)
    {
        const auto hostUtf8 = host.toUtf8();
        const auto portUint = static_cast<unsigned int>(port);
        const long timeout = SshSessionBase::TimeoutSeconds;
        // Only the settings of the sync target count, not ~/.ssh/config
        const bool processConfig = false;
        ssh_options_set(session, SSH_OPTIONS_PROCESS_CONFIG, &processConfig);
        ssh_options_set(session, SSH_OPTIONS_TIMEOUT, &timeout);
        if (!knownHostsPath.isEmpty()) {
            ssh_options_set(session, SSH_OPTIONS_KNOWNHOSTS, QFile::encodeName(knownHostsPath).constData());
        }
        if (ssh_options_set(session, SSH_OPTIONS_PORT, &portUint) != SSH_OK
            || ssh_options_set(session, SSH_OPTIONS_HOST, hostUtf8.constData()) != SSH_OK
            || ssh_options_set(session, SSH_OPTIONS_USER, user.constData()) != SSH_OK) {
            if (error) {
                *error = SshSessionBase::tr("The server, port or user name is not valid.");
            }
            return false;
        }
        return true;
    }

    std::mutex s_knownHostsMutex;

    void waitForSessionIo(ssh_session session, int timeoutMs)
    {
        const socket_t fd = ssh_get_fd(session);
        const int flags = ssh_get_poll_flags(session);
        const bool wantRead = (flags & SSH_READ_PENDING) != 0;
        const bool wantWrite = (flags & SSH_WRITE_PENDING) != 0;
        if (fd == SSH_INVALID_SOCKET || (!wantRead && !wantWrite)) {
            QThread::msleep(static_cast<unsigned long>(std::clamp(timeoutMs, 1, 50)));
            return;
        }
#ifdef Q_OS_WIN
        fd_set readSet;
        fd_set writeSet;
        FD_ZERO(&readSet);
        FD_ZERO(&writeSet);
        if (wantRead) {
            FD_SET(fd, &readSet);
        }
        if (wantWrite) {
            FD_SET(fd, &writeSet);
        }
        timeval tv{};
        tv.tv_sec = timeoutMs / 1000;
        tv.tv_usec = (timeoutMs % 1000) * 1000;
        ::select(0, wantRead ? &readSet : nullptr, wantWrite ? &writeSet : nullptr, nullptr, &tv);
#else
        pollfd pfd{};
        pfd.fd = fd;
        pfd.events = static_cast<short>((wantRead ? POLLIN : 0) | (wantWrite ? POLLOUT : 0));
        ::poll(&pfd, 1, timeoutMs);
#endif
    }

#ifndef Q_OS_WIN
    bool connectTcpToResolvedAddresses(const QList<QHostAddress>& addresses,
                                       int port,
                                       const std::atomic<bool>& stopRequested,
                                       int totalTimeoutMs,
                                       socket_t* outFd,
                                       bool* outCanceled,
                                       QString* error)
    {
        if (outFd) {
            *outFd = SSH_INVALID_SOCKET;
        }
        if (outCanceled) {
            *outCanceled = false;
        }
        if (port <= 0 || port > 65535) {
            if (error) {
                *error = SshSessionBase::tr("The port number is not valid.");
            }
            return false;
        }

        // Keep only IPv4/IPv6 addresses from async DNS resolution before attempting TCP connects.
        QList<QHostAddress> ipAddresses;
        ipAddresses.reserve(addresses.size());
        for (const QHostAddress& addr : addresses) {
            if (addr.protocol() == QAbstractSocket::IPv4Protocol || addr.protocol() == QAbstractSocket::IPv6Protocol) {
                ipAddresses.append(addr);
            }
        }
        if (ipAddresses.isEmpty()) {
            if (error) {
                *error = SshSessionBase::tr("No IP address was found for the server.");
            }
            return false;
        }

        // Split the overall connect timeout across candidate addresses (at least 2 s per address while budget remains).
        QElapsedTimer totalTimer;
        totalTimer.start();
        int lastErrno = 0;

        for (qsizetype i = 0; i < ipAddresses.size(); ++i) {
            if (stopRequested.load(std::memory_order_seq_cst)) {
                if (outCanceled) {
                    *outCanceled = true;
                }
                return false;
            }
            const qint64 remainingTotal = totalTimeoutMs - totalTimer.elapsed();
            if (remainingTotal <= 0) {
                lastErrno = ETIMEDOUT;
                break;
            }
            const qsizetype addressesLeft = ipAddresses.size() - i;
            const qint64 perAddrBudget = std::max<qint64>(std::min<qint64>(remainingTotal, 2000),
                                                          remainingTotal / std::max<qsizetype>(1, addressesLeft));

            // Populate the protocol-specific sockaddr_storage (including IPv6 link-local scope ID if set).
            const QHostAddress& addr = ipAddresses.at(i);
            sockaddr_storage storage{};
            socklen_t addrLen = 0;
            int family = AF_UNSPEC;
            if (addr.protocol() == QAbstractSocket::IPv4Protocol) {
                auto* sin = reinterpret_cast<sockaddr_in*>(&storage);
                sin->sin_family = AF_INET;
                sin->sin_port = htons(static_cast<uint16_t>(port));
                sin->sin_addr.s_addr = htonl(addr.toIPv4Address());
                addrLen = sizeof(sockaddr_in);
                family = AF_INET;
            } else {
                auto* sin6 = reinterpret_cast<sockaddr_in6*>(&storage);
                sin6->sin6_family = AF_INET6;
                sin6->sin6_port = htons(static_cast<uint16_t>(port));
                const Q_IPV6ADDR ip6 = addr.toIPv6Address();
                std::memcpy(&sin6->sin6_addr, ip6.c, sizeof(sin6->sin6_addr));
                if (!addr.scopeId().isEmpty()) {
                    const QByteArray scope = addr.scopeId().toUtf8();
                    sin6->sin6_scope_id = ::if_nametoindex(scope.constData());
                }
                addrLen = sizeof(sockaddr_in6);
                family = AF_INET6;
            }

            // Create a close-on-exec non-blocking socket so connect() can be canceled promptly.
            const int fd = ::socket(family, SOCK_STREAM, 0);
            if (fd < 0) {
                lastErrno = errno;
                continue;
            }
            ::fcntl(fd, F_SETFD, FD_CLOEXEC);
            const int flags = ::fcntl(fd, F_GETFL, 0);
            // libssh's SSH_OPTIONS_FD truncates socket_t to 16 bits (`*x & 0xffff`).
            if (flags < 0 || ::fcntl(fd, F_SETFL, flags | O_NONBLOCK) < 0 || fd > 0xffff) {
                lastErrno = (fd > 0xffff) ? EMFILE : errno;
                ::close(fd);
                continue;
            }

            const int rc = ::connect(fd, reinterpret_cast<const sockaddr*>(&storage), addrLen);
            if (rc == 0) {
                if (outFd) {
                    *outFd = fd;
                } else {
                    ::close(fd);
                }
                return true;
            }
            if (errno != EINPROGRESS) {
                lastErrno = errno;
                ::close(fd);
                continue;
            }

            // Poll in <= 50 ms slices until writable or canceled, then verify completion via SO_ERROR.
            QElapsedTimer addrTimer;
            addrTimer.start();
            bool connected = false;
            while (!addrTimer.hasExpired(perAddrBudget)) {
                if (stopRequested.load(std::memory_order_seq_cst)) {
                    ::close(fd);
                    if (outCanceled) {
                        *outCanceled = true;
                    }
                    return false;
                }
                const int sliceMs = static_cast<int>(std::clamp<qint64>(perAddrBudget - addrTimer.elapsed(), 1, 50));
                pollfd pfd{};
                pfd.fd = fd;
                pfd.events = POLLOUT;
                const int prc = ::poll(&pfd, 1, sliceMs);
                if (stopRequested.load(std::memory_order_seq_cst)) {
                    ::close(fd);
                    if (outCanceled) {
                        *outCanceled = true;
                    }
                    return false;
                }
                if (prc == 0) {
                    continue;
                }
                if (prc < 0) {
                    if (errno == EINTR) {
                        continue;
                    }
                    lastErrno = errno;
                    break;
                }
                int soErr = 0;
                socklen_t soLen = sizeof(soErr);
                if (::getsockopt(fd, SOL_SOCKET, SO_ERROR, &soErr, &soLen) == 0 && soErr == 0) {
                    connected = true;
                    break;
                }
                lastErrno = (soErr != 0) ? soErr : errno;
                break;
            }
            if (connected) {
                if (outFd) {
                    *outFd = fd;
                } else {
                    ::close(fd);
                }
                return true;
            }
            if (lastErrno == 0) {
                lastErrno = ETIMEDOUT;
            }
            ::close(fd);
        }

        // All candidate addresses failed or timed out; report the last observed OS error.
        if (error) {
            const int errCode = lastErrno != 0 ? lastErrno : ETIMEDOUT;
            *error = QString::fromStdString(std::error_code(errCode, std::generic_category()).message());
        }
        return false;
    }
#endif

    bool extractServerFingerprintAndKnownHost(ssh_session session,
                                              const QString& host,
                                              ssh_known_hosts_e* outKnownHost,
                                              QString* outFingerprint,
                                              QString* error)
    {
        ssh_key rawServerKey = nullptr;
        if (ssh_get_server_publickey(session, &rawServerKey) != SSH_OK) {
            if (error) {
                *error = SshSessionBase::tr("Could not connect to %1: %2")
                             .arg(host, QString::fromUtf8(ssh_get_error(session)));
            }
            return false;
        }
        const SshSessionBase::PreparedKey serverKey(rawServerKey);
        unsigned char* hash = nullptr;
        size_t hashSize = 0;
        if (ssh_get_publickey_hash(serverKey.get(), SSH_PUBLICKEY_HASH_SHA256, &hash, &hashSize) == SSH_OK) {
            const StringPtr text(ssh_get_fingerprint_hash(SSH_PUBLICKEY_HASH_SHA256, hash, hashSize));
            if (outFingerprint && text) {
                *outFingerprint = QString::fromUtf8(text.get());
            }
            ssh_clean_pubkey_hash(&hash);
        }
        const auto knownHost = ssh_session_is_known_server(session);
        if (outKnownHost) {
            *outKnownHost = knownHost;
        }
        if (knownHost == SSH_KNOWN_HOSTS_ERROR || !outFingerprint || outFingerprint->isEmpty()) {
            if (error) {
                *error = SshSessionBase::tr("Could not check the identity of %1: %2")
                             .arg(host, QString::fromUtf8(ssh_get_error(session)));
            }
            return false;
        }
        return true;
    }

    bool authenticateWithKey(ssh_session session,
                             const QString& host,
                             const QByteArray& user,
                             SshSessionBase::PreparedKey& key,
                             bool* outAuthFailed,
                             QString* error,
                             const std::atomic<bool>* stopRequested = nullptr,
                             bool* outCanceled = nullptr,
                             bool* outTimedOut = nullptr)
    {
        const auto scrubKey = qScopeGuard([&key] { key.reset(); });
        if (outCanceled) {
            *outCanceled = false;
        }
        if (outTimedOut) {
            *outTimedOut = false;
        }
        int signedIn = SSH_AUTH_ERROR;
        if (stopRequested) {
            ssh_set_blocking(session, 0);
            const auto restoreBlocking = qScopeGuard([session] { ssh_set_blocking(session, 1); });
            QElapsedTimer authTimer;
            authTimer.start();
            signedIn = SSH_AUTH_AGAIN;
            while (signedIn == SSH_AUTH_AGAIN) {
                if (stopRequested->load(std::memory_order_acquire)) {
                    if (outCanceled) {
                        *outCanceled = true;
                    }
                    if (error) {
                        *error = SshSessionBase::tr("The connection was canceled.");
                    }
                    return false;
                }
                signedIn = ssh_userauth_publickey(session, nullptr, key.get());
                if (signedIn == SSH_AUTH_AGAIN) {
                    if (authTimer.hasExpired(SshSessionBase::TimeoutSeconds * 1000)) {
                        if (outTimedOut) {
                            *outTimedOut = true;
                        }
                        if (error) {
                            *error = SshSessionBase::tr("The server %1 stopped answering.").arg(host);
                        }
                        return false;
                    }
                    waitForSessionIo(session, 50);
                }
            }
        } else {
            signedIn = ssh_userauth_publickey(session, nullptr, key.get());
        }
        // Release private key material immediately after public-key authentication completes.
        key.reset();
        if (signedIn == SSH_AUTH_PARTIAL) {
            if (outAuthFailed) {
                *outAuthFailed = true;
            }
            if (error) {
                *error = SshSessionBase::tr("%1 asks for more than an SSH key, which is not supported.").arg(host);
            }
            return false;
        }
        if (signedIn != SSH_AUTH_SUCCESS) {
            if (signedIn == SSH_AUTH_DENIED && outAuthFailed) {
                *outAuthFailed = true;
            }
            if (error) {
                *error = SshSessionBase::tr("%1 did not accept the SSH key for the user \"%2\".")
                             .arg(host, QString::fromUtf8(user));
            }
            return false;
        }
        return true;
    }

    void closeRawSocket(socket_t socket)
    {
        if (socket == SSH_INVALID_SOCKET) {
            return;
        }
#ifdef Q_OS_WIN
        ::closesocket(socket);
#else
        ::close(socket);
#endif
    }
} // namespace

struct SshSessionBase::Private
{
    QString host;
    int port = 22;
    QByteArray user;
    QUuid keyEntry;

    ssh_session session = nullptr;
    std::mutex socketMutex;
    socket_t cancelFd = SSH_INVALID_SOCKET;
    std::atomic<bool> cancelRequested{false};
    std::atomic<int> progress{0};
    std::function<bool()> isSessionValid;
    bool connected = false;
    bool timedOut = false;
    bool unreachable = false;
    bool needsConfirmation = false;
    bool authFailed = false;
    bool hostKeyMismatch = false;

    bool setCancelFd(socket_t sessionFd)
    {
        std::lock_guard<std::mutex> lock(socketMutex);
#ifndef Q_OS_WIN
        // Keep a private duplicate fd so cancellation shutdown never races with libssh closing/reusing its socket.
        if (cancelFd != SSH_INVALID_SOCKET) {
            ::close(cancelFd);
            cancelFd = SSH_INVALID_SOCKET;
        }
        if (sessionFd == SSH_INVALID_SOCKET) {
            return false;
        }
        const int dupFd = ::fcntl(sessionFd, F_DUPFD_CLOEXEC, 0);
        if (dupFd < 0) {
            return false;
        }
        cancelFd = dupFd;
#else
        if (sessionFd == SSH_INVALID_SOCKET) {
            return false;
        }
        cancelFd = sessionFd;
#endif
        if (cancelRequested.load(std::memory_order_acquire)) {
            SshSessionBase::shutDownSocket(cancelFd);
        }
        return true;
    }

    void clearCancelFd()
    {
        std::lock_guard<std::mutex> lock(socketMutex);
#ifndef Q_OS_WIN
        if (cancelFd != SSH_INVALID_SOCKET) {
            ::close(cancelFd);
        }
#endif
        cancelFd = SSH_INVALID_SOCKET;
    }

    void requestCancel()
    {
        cancelRequested.store(true, std::memory_order_release);
        std::lock_guard<std::mutex> lock(socketMutex);
        SshSessionBase::shutDownSocket(cancelFd);
    }
};

QString SshSessionBase::s_knownHostsFile;

void SshSessionBase::setKnownHostsFile(const QString& path)
{
    std::lock_guard<std::mutex> lock(s_knownHostsMutex);
    s_knownHostsFile = path;
}

QString SshSessionBase::knownHostsFile()
{
    std::lock_guard<std::mutex> lock(s_knownHostsMutex);
    return s_knownHostsFile;
}

void SshSessionBase::shutDownSocket(socket_t socket)
{
    if (socket == SSH_INVALID_SOCKET) {
        return;
    }
#ifdef Q_OS_WIN
    ::shutdown(socket, SD_BOTH);
#else
    ::shutdown(socket, SHUT_RDWR);
#endif
}

void SshSessionBase::closeBackgroundSession(ssh_session session, bool usedPreconnectedFd)
{
    if (!session) {
        return;
    }
    // Sessions given a pre-connected socket via SSH_OPTIONS_FD must skip ssh_disconnect():
    // ssh_disconnect() can close s->fd on write error (e.g. EPIPE after shutdown(SHUT_RDWR))
    // while resetting s->fd to SSH_INVALID_SOCKET without closing on success, making caller-side
    // close() racy. ssh_free() calls ssh_socket_free() -> ssh_socket_close(), which atomically
    // closes s->fd iff libssh has not already closed it.
    if (!usedPreconnectedFd) {
        ssh_disconnect(session);
    }
    ssh_free(session);
}

QList<Entry*> SshSessionBase::keyEntries(const QSharedPointer<Database>& db)
{
    QList<Entry*> entries;
    if (!db || !db->rootGroup()) {
        return entries;
    }
    for (auto* entry : db->rootGroup()->entriesRecursive()) {
        KeeAgentSettings settings;
        if (!entry->isRecycled() && settings.fromEntry(entry) && settings.keyConfigured()) {
            entries << entry;
        }
    }
    std::sort(entries.begin(), entries.end(), [](const Entry* a, const Entry* b) {
        return QString::localeAwareCompare(a->title(), b->title()) < 0;
    });
    return entries;
}

SshSessionBase::PreparedKey
SshSessionBase::loadPrivateKey(const QSharedPointer<Database>& db, const QUuid& keyEntryUuid, QString* error)
{
    auto* entry = db && db->rootGroup() ? db->rootGroup()->findEntryByUuid(keyEntryUuid) : nullptr;
    KeeAgentSettings settings;
    OpenSSHKey entryKey;
    if (!entry || entry->isRecycled() || !settings.fromEntry(entry)) {
        if (error) {
            *error = tr("The entry with the SSH key for this sync target was not found. "
                        "Select it again in the Remote Sync settings.");
        }
        return nullptr;
    }
    if (!settings.toOpenSSHKey(entry, entryKey, true)) {
        if (error) {
            *error = tr("Could not read the SSH key of \"%1\": %2").arg(entry->title(), settings.errorString());
        }
        return nullptr;
    }
    ssh_key rawKey = nullptr;
    auto keyText = entryKey.privateKey();
    auto keyData = keyText.toLatin1();
    Botan::secure_scrub_memory(keyText.data(), static_cast<size_t>(keyText.size()) * sizeof(QChar));
    const auto imported = ssh_pki_import_privkey_base64(keyData.constData(), nullptr, nullptr, nullptr, &rawKey);
    Botan::secure_scrub_memory(keyData.data(), static_cast<size_t>(keyData.size()));
    if (imported != SSH_OK || !rawKey) {
        if (error) {
            *error = tr("The type of the SSH key of \"%1\" is not supported.").arg(entry->title());
        }
        return nullptr;
    }
    return PreparedKey(rawKey);
}

SshSessionBase::BackgroundConnectResult
SshSessionBase::connectAndAuthenticateBackground(ssh_session session,
                                                 const QString& host,
                                                 int port,
                                                 const QByteArray& user,
                                                 PreparedKey key,
                                                 const std::atomic<bool>& stopRequested,
                                                 const std::function<void(socket_t)>& onSocketReady,
                                                 const QList<QHostAddress>& resolvedAddresses)
{
    BackgroundConnectResult result;
    const auto scrubKey = qScopeGuard([&key] { key.reset(); });

    if (!session || !key) {
        result.errorMessage = tr("Could not start an SSH connection.");
        return result;
    }
    if (stopRequested.load(std::memory_order_seq_cst)) {
        result.canceled = true;
        return result;
    }
    if (!configureSessionOptions(session, host, port, user, knownHostsFile(), &result.errorMessage)) {
        return result;
    }

    socket_t preconnectedFd = SSH_INVALID_SOCKET;
#ifndef Q_OS_WIN
    if (!resolvedAddresses.isEmpty()) {
        bool tcpCanceled = false;
        QString tcpError;
        if (!connectTcpToResolvedAddresses(resolvedAddresses,
                                           port,
                                           stopRequested,
                                           TimeoutSeconds * 1000,
                                           &preconnectedFd,
                                           &tcpCanceled,
                                           &tcpError)) {
            if (tcpCanceled || stopRequested.load(std::memory_order_seq_cst)) {
                result.canceled = true;
            } else {
                result.unreachable = true;
                result.errorMessage = tr("Could not connect to %1: %2").arg(host, tcpError);
            }
            return result;
        }
        if (stopRequested.load(std::memory_order_seq_cst)) {
            closeRawSocket(preconnectedFd);
            result.canceled = true;
            return result;
        }
        if (ssh_options_set(session, SSH_OPTIONS_FD, &preconnectedFd) != SSH_OK) {
            closeRawSocket(preconnectedFd);
            result.errorMessage = tr("Could not start an SSH connection.");
            return result;
        }
        if (onSocketReady) {
            onSocketReady(preconnectedFd);
        }
    }
#else
    Q_UNUSED(resolvedAddresses);
#endif

    // Non-blocking SSH handshake so stopRequested can abort a slow or stalling peer within ~100 ms.
    ssh_set_blocking(session, 0);
    QElapsedTimer connectTimer;
    connectTimer.start();
    int rc = SSH_AGAIN;
    bool firstConnectCall = true;
    while (rc == SSH_AGAIN) {
        if (stopRequested.load(std::memory_order_seq_cst)) {
            if (firstConnectCall && preconnectedFd != SSH_INVALID_SOCKET) {
                if (onSocketReady) {
                    onSocketReady(SSH_INVALID_SOCKET);
                }
                closeRawSocket(preconnectedFd);
                preconnectedFd = SSH_INVALID_SOCKET;
            }
            result.canceled = true;
            return result;
        }
        const bool wasFirstConnectCall = firstConnectCall;
        firstConnectCall = false;
        rc = ssh_connect(session);
        if (wasFirstConnectCall && preconnectedFd != SSH_INVALID_SOCKET) {
            // If ssh_connect() failed before attaching SSH_OPTIONS_FD to session->socket (e.g.
            // ssh_options_apply() failed), close the fd here so it is not leaked; otherwise
            // session->socket owns it and closeBackgroundSession() will close it atomically via ssh_free().
            const bool libsshNeverAttachedFd =
                (rc != SSH_OK && rc != SSH_AGAIN && ssh_get_fd(session) == SSH_INVALID_SOCKET
                 && (ssh_get_status(session) & (SSH_CLOSED | SSH_CLOSED_ERROR)) == 0);
            if (libsshNeverAttachedFd) {
                if (onSocketReady) {
                    onSocketReady(SSH_INVALID_SOCKET);
                }
                closeRawSocket(preconnectedFd);
                preconnectedFd = SSH_INVALID_SOCKET;
            } else {
                result.usedPreconnectedFd = true;
            }
        }
        if (rc == SSH_AGAIN) {
            if (connectTimer.hasExpired(TimeoutSeconds * 1000)) {
                if (stopRequested.load(std::memory_order_seq_cst)) {
                    result.canceled = true;
                } else {
                    result.unreachable = true;
                    result.errorMessage = tr("The server %1 stopped answering.").arg(host);
                }
                return result;
            }
            waitForSessionIo(session, 100);
        }
    }
    if (rc != SSH_OK) {
        if (stopRequested.load(std::memory_order_seq_cst)) {
            result.canceled = true;
        } else {
            result.unreachable = true;
            result.errorMessage =
                tr("Could not connect to %1: %2").arg(host, QString::fromUtf8(ssh_get_error(session)));
        }
        return result;
    }
    ssh_set_blocking(session, 1);
    if (onSocketReady) {
        onSocketReady(ssh_get_fd(session));
    }
    if (stopRequested.load(std::memory_order_seq_cst)) {
        result.canceled = true;
        return result;
    }

    // Verify the server host key non-interactively against known_hosts (using original SSH_OPTIONS_HOST).
    ssh_known_hosts_e knownHost = SSH_KNOWN_HOSTS_ERROR;
    QString fingerprint;
    if (!extractServerFingerprintAndKnownHost(session, host, &knownHost, &fingerprint, &result.errorMessage)) {
        if (stopRequested.load(std::memory_order_seq_cst)) {
            result.canceled = true;
            result.errorMessage.clear();
        } else if (!ssh_is_connected(session)) {
            result.unreachable = true;
        }
        return result;
    }
    if (knownHost == SSH_KNOWN_HOSTS_CHANGED || knownHost == SSH_KNOWN_HOSTS_OTHER) {
        result.hostKeyMismatch = true;
        result.errorMessage =
            tr("The identity of %1 has changed, so nothing was synced. Someone could be impersonating the server. "
               "If you changed the server yourself, remove its old line from ~/.ssh/known_hosts and sync again.\n"
               "New fingerprint: %2")
                .arg(host, fingerprint);
        return result;
    }
    if (knownHost != SSH_KNOWN_HOSTS_OK) {
        result.needsConfirmation = true;
        result.errorMessage =
            tr("This computer does not know the server %1 yet. Sync once yourself to confirm it.").arg(host);
        return result;
    }
    if (stopRequested.load(std::memory_order_seq_cst)) {
        result.canceled = true;
        return result;
    }

    // Authenticate with the vault SSH private key; authenticateWithKey() scrubs and frees it immediately.
    bool authCanceled = false;
    if (!authenticateWithKey(
            session, host, user, key, &result.authFailed, &result.errorMessage, &stopRequested, &authCanceled)) {
        if (authCanceled || stopRequested.load(std::memory_order_seq_cst)) {
            result.canceled = true;
            result.errorMessage.clear();
        } else if (!result.authFailed && !ssh_is_connected(session)) {
            result.unreachable = true;
        }
        return result;
    }

    result.ok = true;
    return result;
}

SshSessionBase::SshSessionBase(const RemoteParams& params)
    : d(new Private)
{
    d->host = params.sftpHost;
    d->port = params.sftpPort;
    d->user = params.sftpUser.toUtf8();
    d->keyEntry = params.sftpKeyEntry;
}

SshSessionBase::~SshSessionBase()
{
    close();
}

void SshSessionBase::close()
{
    d->cancelRequested.store(true, std::memory_order_release);
    if (d->session) {
        ssh_disconnect(d->session);
        ssh_free(d->session);
        d->session = nullptr;
    }
    d->clearCancelFd();
    d->connected = false;
}

ssh_session SshSessionBase::session() const
{
    return d->session;
}

const QString& SshSessionBase::host() const
{
    return d->host;
}

int SshSessionBase::port() const
{
    return d->port;
}

const QByteArray& SshSessionBase::user() const
{
    return d->user;
}

bool SshSessionBase::isConnected() const
{
    return d->connected && d->session != nullptr;
}

bool SshSessionBase::isServerUnreachable() const
{
    return d->unreachable;
}

bool SshSessionBase::needsConfirmation() const
{
    return d->needsConfirmation;
}

bool SshSessionBase::isAuthFailed() const
{
    return d->authFailed;
}

bool SshSessionBase::isHostKeyMismatch() const
{
    return d->hostKeyMismatch;
}

bool SshSessionBase::isCancelRequested() const
{
    return d->cancelRequested.load(std::memory_order_acquire);
}

void SshSessionBase::noteProgress()
{
    ++d->progress;
}

void SshSessionBase::markServerUnreachable()
{
    d->unreachable = true;
}

bool SshSessionBase::run(const std::function<bool(QString*)>& task,
                         QString* error,
                         const std::function<bool()>& markUnreachableOnDisconnect)
{
    QString localError;
    QString* errTarget = error ? error : &localError;
    d->cancelRequested.store(false, std::memory_order_release);

    // libssh waits without a limit once it is connected, so end the connection if the server stops answering
    QTimer timer;
    QElapsedTimer silence;
    QElapsedTimer total;
    int lastProgress = d->progress.load(std::memory_order_relaxed);
    bool locked = false;
    // A dialog that the user opens meanwhile can keep this function waiting after the task is done
    std::atomic<bool> finished{false};
    silence.start();
    total.start();
    QObject::connect(&timer, &QTimer::timeout, &timer, [&] {
        if (finished.load(std::memory_order_acquire)) {
            timer.stop();
        } else if (d->isSessionValid && !d->isSessionValid()) {
            locked = true;
            timer.stop();
            d->requestCancel();
        } else if (total.hasExpired(MaxStepSeconds * 1000)) {
            d->timedOut = true;
            timer.stop();
            d->requestCancel();
        } else if (d->progress.load(std::memory_order_relaxed) != lastProgress) {
            lastProgress = d->progress.load(std::memory_order_relaxed);
            silence.restart();
        } else if (silence.hasExpired(TimeoutSeconds * 1000)) {
            d->timedOut = true;
            timer.stop();
            d->requestCancel();
        }
    });
    timer.start(100);

    const bool attachWinCancelFd = d->session != nullptr && d->connected;
    auto future = QtConcurrent::run([&, attachWinCancelFd] {
#ifdef Q_OS_WIN
        if (attachWinCancelFd && !d->setCancelFd(ssh_get_fd(d->session))) {
            *errTarget = tr("Could not connect to %1: unable to prepare connection cancellation.").arg(d->host);
            return false;
        }
#else
        Q_UNUSED(attachWinCancelFd);
#endif
        const auto markFinished = qScopeGuard([&] {
#ifdef Q_OS_WIN
            d->clearCancelFd();
#endif
            finished.store(true, std::memory_order_release);
        });
        return task(errTarget);
    });
    QEventLoop loop;
    QFutureWatcher<bool> watcher;
    QObject::connect(&watcher, &QFutureWatcher<bool>::finished, &loop, &QEventLoop::quit);
    watcher.setFuture(future);
    loop.exec();
    if (!finished.load(std::memory_order_acquire)) {
        // Quitting the app ends every event loop, and with it the timer above, but the task can still wait for the
        // server
        locked = true;
        d->requestCancel();
    }
    const bool success = future.result();
    if (!success && locked) {
        d->unreachable = false;
        *errTarget = tr("The connection was canceled.");
    } else if (!success && d->timedOut) {
        d->unreachable = true;
        *errTarget = tr("The server %1 stopped answering.").arg(d->host);
    } else if (!success && markUnreachableOnDisconnect && markUnreachableOnDisconnect() && d->session
               && !ssh_is_connected(d->session)) {
        d->unreachable = true;
    }
    return success;
}

bool SshSessionBase::open(QWidget* parent,
                          const QSharedPointer<Database>& db,
                          QString* error,
                          const std::function<bool()>& isSessionValid,
                          bool mayAsk,
                          const std::function<bool(ssh_session, QString*)>& postAuthSetup)
{
    QString localError;
    QString* errTarget = error ? error : &localError;

    close();
    d->cancelRequested.store(false, std::memory_order_release);
    d->isSessionValid = isSessionValid;
    d->timedOut = false;
    d->unreachable = false;
    d->needsConfirmation = false;
    d->authFailed = false;
    d->hostKeyMismatch = false;

    // The user can close the window that asked for the connection, or a lock closes it. The question below belongs to
    // the main window, because a window that is deleted would take an open question with it.
    const QPointer<QWidget> asking(parent);
    QPointer<QWidget> mainWindow(parent);
    while (mainWindow && mainWindow->parentWidget()) {
        mainWindow = mainWindow->parentWidget();
    }
    const auto canceled = [&] {
        if ((!parent || asking) && (!isSessionValid || isSessionValid())) {
            return false;
        }
        *errTarget = tr("The connection was canceled.");
        return true;
    };

    // Take the key first. The database could be locked while the connection starts.
    PreparedKey key = loadPrivateKey(db, d->keyEntry, errTarget);
    if (!key) {
        return false;
    }

    ssh_init();
    d->session = ssh_new();
    if (!d->session) {
        *errTarget = tr("Could not start an SSH connection.");
        return false;
    }
    if (!configureSessionOptions(d->session, d->host, d->port, d->user, knownHostsFile(), errTarget)) {
        return false;
    }

    auto knownHost = SSH_KNOWN_HOSTS_ERROR;
    QString fingerprint;
    d->connected = run(
        [&](QString* taskError) {
            // Non-blocking connect with poll() lets cancelRequested abort stalled handshakes without cross-thread
            // ssh_get_fd() or ::shutdown() calls.
            ssh_set_blocking(d->session, 0);
            QElapsedTimer connectTimer;
            connectTimer.start();
            int rc = SSH_AGAIN;
            while (rc == SSH_AGAIN) {
                if (d->cancelRequested.load(std::memory_order_acquire)) {
                    *taskError = tr("The connection was canceled.");
                    return false;
                }
                rc = ssh_connect(d->session);
                if (rc == SSH_AGAIN) {
                    if (connectTimer.hasExpired(TimeoutSeconds * 1000)) {
                        d->unreachable = true;
                        *taskError = tr("The server %1 stopped answering.").arg(d->host);
                        return false;
                    }
                    waitForSessionIo(d->session, 50);
                }
            }
            if (rc != SSH_OK) {
                if (d->cancelRequested.load(std::memory_order_acquire)) {
                    *taskError = tr("The connection was canceled.");
                } else {
                    d->unreachable = true;
                    *taskError =
                        tr("Could not connect to %1: %2").arg(d->host, QString::fromUtf8(ssh_get_error(d->session)));
                }
                return false;
            }
            ssh_set_blocking(d->session, 1);
            if (!d->setCancelFd(ssh_get_fd(d->session))) {
                if (d->cancelRequested.load(std::memory_order_acquire)) {
                    *taskError = tr("The connection was canceled.");
                } else {
                    d->unreachable = true;
                    *taskError = tr("Could not connect to %1: unable to prepare connection cancellation.").arg(d->host);
                }
                return false;
            }
            if (!extractServerFingerprintAndKnownHost(d->session, d->host, &knownHost, &fingerprint, taskError)) {
                if (!ssh_is_connected(d->session)) {
                    d->unreachable = true;
                }
                return false;
            }
            return true;
        },
        errTarget);
    if (!d->connected) {
        return false;
    }

    if (knownHost == SSH_KNOWN_HOSTS_CHANGED || knownHost == SSH_KNOWN_HOSTS_OTHER) {
        d->hostKeyMismatch = true;
        *errTarget =
            tr("The identity of %1 has changed, so nothing was synced. Someone could be impersonating the server. "
               "If you changed the server yourself, remove its old line from ~/.ssh/known_hosts and sync again.\n"
               "New fingerprint: %2")
                .arg(d->host, fingerprint);
        return false;
    }
    if (knownHost != SSH_KNOWN_HOSTS_OK) {
        if (canceled()) {
            return false;
        }
        if (!mayAsk) {
            d->needsConfirmation = true;
            *errTarget =
                tr("This computer does not know the server %1 yet. Sync once yourself to confirm it.").arg(d->host);
            return false;
        }
        const auto answer =
            MessageBox::question(mainWindow,
                                 tr("Unknown server"),
                                 tr("This computer connects to %1 for the first time.\n\n"
                                    "Fingerprint of the server:\n%2\n\n"
                                    "Trust this server? Only continue if this is the fingerprint of your server.")
                                     .arg(d->host.toHtmlEscaped(), fingerprint),
                                 MessageBox::Yes | MessageBox::Cancel,
                                 MessageBox::Cancel);
        // The vault can lock while the question is open
        if (canceled()) {
            return false;
        }
        if (answer != MessageBox::Yes) {
            *errTarget = tr("The server %1 is not trusted, so nothing was synced.").arg(d->host);
            return false;
        }
        if (ssh_session_update_known_hosts(d->session) != SSH_OK) {
            *errTarget = tr("Could not remember the identity of %1: %2")
                             .arg(d->host, QString::fromUtf8(ssh_get_error(d->session)));
            return false;
        }
    }
    if (canceled()) {
        return false;
    }

    return run(
        [&](QString* taskError) {
            bool authCanceled = false;
            bool authTimedOut = false;
            if (!authenticateWithKey(d->session,
                                     d->host,
                                     d->user,
                                     key,
                                     &d->authFailed,
                                     taskError,
                                     &d->cancelRequested,
                                     &authCanceled,
                                     &authTimedOut)) {
                if (authTimedOut) {
                    d->unreachable = true;
                }
                return false;
            }
            if (postAuthSetup) {
                if (d->cancelRequested.load(std::memory_order_acquire)) {
                    *taskError = tr("The connection was canceled.");
                    return false;
                }
                return postAuthSetup(d->session, taskError);
            }
            return true;
        },
        errTarget);
}
