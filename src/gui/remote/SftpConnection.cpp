/*
 *  Copyright (C) 2026 KeePassXC Team <team@keepassxc.org>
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

#include "SftpConnection.h"

#include "RemoteSettings.h"

#include "core/Database.h"
#include "core/Group.h"
#include "gui/MessageBox.h"
#include "sshagent/KeeAgentSettings.h"
#include "sshagent/OpenSSHKey.h"

#include <QCryptographicHash>
#include <QElapsedTimer>
#include <QEventLoop>
#include <QFile>
#include <QFutureWatcher>
#include <QPointer>
#include <QTimer>
#include <QUuid>
#include <QtConcurrent>

#include <botan/mem_ops.h>
#include <libssh/libssh.h>
#include <libssh/sftp.h>

#include <algorithm>
#include <atomic>
#include <fcntl.h>

#ifdef Q_OS_WIN
#include <winsock2.h>
#else
#include <sys/socket.h>
#endif

namespace
{
    // How long the server may stay silent
    constexpr int TimeoutSeconds = 15;
    // How long one step, such as a download, may take. A server that sends very slowly could hold a sync forever.
    constexpr int MaxStepSeconds = 10 * 60;
    constexpr int BufferSize = 128 * 1024;
    // Far more than any real database or folder needs, so that a server cannot send data without an end
    constexpr quint64 MaxDatabaseSize = 1024 * 1024 * 1024;
    constexpr int MaxFolderEntries = 100000;

    template <typename T, void (*Free)(T*)> struct Deleter
    {
        void operator()(T* pointer) const
        {
            Free(pointer);
        }
    };
    void closeFile(sftp_file_struct* file)
    {
        sftp_close(file);
    }
    void closeDir(sftp_dir_struct* dir)
    {
        sftp_closedir(dir);
    }
    using KeyPtr = std::unique_ptr<ssh_key_struct, Deleter<ssh_key_struct, ssh_key_free>>;
    using FilePtr = std::unique_ptr<sftp_file_struct, Deleter<sftp_file_struct, closeFile>>;
    using DirPtr = std::unique_ptr<sftp_dir_struct, Deleter<sftp_dir_struct, closeDir>>;
    using AttributesPtr =
        std::unique_ptr<sftp_attributes_struct, Deleter<sftp_attributes_struct, sftp_attributes_free>>;
    using StringPtr = std::unique_ptr<char, Deleter<char, ssh_string_free_char>>;

    void shutDownSocket(socket_t socket)
    {
#ifdef Q_OS_WIN
        ::shutdown(socket, SD_BOTH);
#else
        ::shutdown(socket, SHUT_RDWR);
#endif
    }

    // Ends with a random part, so that two uploads never write to the same file
    const QByteArray UploadSuffix = QByteArrayLiteral(".tmp");
    constexpr int UploadIdLength = 12;

    QByteArray newUploadPath(const QByteArray& path)
    {
        return path + '.' + QUuid::createUuid().toRfc4122().toHex().right(UploadIdLength) + UploadSuffix;
    }

    bool isUploadName(const QByteArray& name, const QByteArray& databaseName)
    {
        const auto start = databaseName + '.';
        if (name.size() != start.size() + UploadIdLength + UploadSuffix.size() || !name.startsWith(start)
            || !name.endsWith(UploadSuffix)) {
            return false;
        }
        const auto id = name.mid(start.size(), UploadIdLength);
        return std::all_of(
            id.cbegin(), id.cend(), [](char c) { return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f'); });
    }

    ContinuousSyncPolicy::RemoteFileStat extractRemoteStat(const sftp_attributes_struct* attributes)
    {
        ContinuousSyncPolicy::RemoteFileStat st;
        if (!attributes || !(attributes->flags & SSH_FILEXFER_ATTR_SIZE)) {
            return st;
        }
        if (attributes->flags & SSH_FILEXFER_ATTR_MODIFYTIME) {
            st.valid = true;
            st.size = attributes->size;
            st.mtimeSec = static_cast<qint64>(attributes->mtime64);
        } else if (attributes->flags & SSH_FILEXFER_ATTR_ACMODTIME) {
            st.valid = true;
            st.size = attributes->size;
            st.mtimeSec = static_cast<qint64>(attributes->mtime);
        }
        return st;
    }

    std::atomic<quint64> s_statCount{0};
    std::atomic<quint64> s_downloadCount{0};
} // namespace

struct SftpConnection::Private
{
    QString host;
    int port;
    QByteArray user;
    QByteArray path;
    QUuid keyEntry;

    ssh_session session = nullptr;
    sftp_session sftp = nullptr;
    // Changes with every answer from the server
    std::atomic<int> progress{0};
    std::function<bool()> isSessionValid;
    bool connected = false;
    bool timedOut = false;
    bool unreachable = false;
    bool fileMissing = false;
    bool needsConfirmation = false;
    bool authFailed = false;
    ContinuousSyncPolicy::RemoteFileStat lastRemoteStat;
};

QString SftpConnection::s_knownHostsFile;

void SftpConnection::setKnownHostsFile(const QString& path)
{
    s_knownHostsFile = path;
}

quint64 SftpConnection::statCount()
{
    return s_statCount.load(std::memory_order_relaxed);
}

quint64 SftpConnection::downloadCount()
{
    return s_downloadCount.load(std::memory_order_relaxed);
}

QList<Entry*> SftpConnection::keyEntries(const QSharedPointer<Database>& db)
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

QString SftpConnection::missingSetting(const RemoteParams& params)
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
    if (params.sftpPath.isEmpty() || params.sftpPath.endsWith(QLatin1Char('/'))) {
        return tr("Enter the path of the database file on the server.");
    }
    if (params.sftpKeyEntry.isNull()) {
        return tr("Select an entry with an SSH key.");
    }
    return {};
}

SftpConnection::SftpConnection(const RemoteParams& params)
    : d(new Private)
{
    d->host = params.sftpHost;
    d->port = params.sftpPort;
    d->user = params.sftpUser.toUtf8();
    // A relative path starts in the home folder. The server does not know "~".
    const auto path = params.sftpPath.toUtf8();
    d->path = path.startsWith("~/") ? path.mid(2) : path;
    d->keyEntry = params.sftpKeyEntry;
}

SftpConnection::~SftpConnection()
{
    if (d->sftp) {
        sftp_free(d->sftp);
    }
    if (d->session) {
        ssh_disconnect(d->session);
        ssh_free(d->session);
    }
}

bool SftpConnection::run(const std::function<bool(QString*)>& task, QString* error)
{
    // libssh waits without a limit once it is connected, so end the connection if the server stops answering
    QTimer timer;
    QElapsedTimer silence;
    QElapsedTimer total;
    int lastProgress = d->progress;
    bool locked = false;
    // A dialog that the user opens meanwhile can keep this function waiting after the task is done
    std::atomic<bool> finished{false};
    silence.start();
    total.start();
    QObject::connect(&timer, &QTimer::timeout, &timer, [&] {
        if (finished) {
            timer.stop();
        } else if (d->isSessionValid && !d->isSessionValid()) {
            locked = true;
            timer.stop();
            shutDownSocket(ssh_get_fd(d->session));
        } else if (total.hasExpired(MaxStepSeconds * 1000)) {
            d->timedOut = true;
            timer.stop();
            shutDownSocket(ssh_get_fd(d->session));
        } else if (d->progress != lastProgress) {
            lastProgress = d->progress;
            silence.restart();
        } else if (silence.hasExpired(TimeoutSeconds * 1000)) {
            d->timedOut = true;
            shutDownSocket(ssh_get_fd(d->session));
        }
    });
    if (d->connected) {
        timer.start(100);
    }

    auto future = QtConcurrent::run([&] {
        const bool result = task(error);
        finished = true;
        return result;
    });
    QEventLoop loop;
    QFutureWatcher<bool> watcher;
    QObject::connect(&watcher, &QFutureWatcher<bool>::finished, &loop, &QEventLoop::quit);
    watcher.setFuture(future);
    loop.exec();
    if (d->connected && !finished) {
        // Quitting the app ends every event loop, and with it the timer above, but the task can still wait for the
        // server
        locked = true;
        shutDownSocket(ssh_get_fd(d->session));
    }
    const bool success = future.result();
    if (!success && locked) {
        *error = tr("The connection was canceled.");
    } else if (!success && d->timedOut) {
        d->unreachable = true;
        *error = tr("The server %1 stopped answering.").arg(d->host);
    } else if (!success && d->sftp && !ssh_is_connected(d->session)) {
        d->unreachable = true;
    }
    return success;
}

bool SftpConnection::isServerUnreachable() const
{
    return d->unreachable;
}

bool SftpConnection::isFileMissing() const
{
    return d->fileMissing;
}

bool SftpConnection::needsConfirmation() const
{
    return d->needsConfirmation;
}

bool SftpConnection::isAuthFailed() const
{
    return d->authFailed;
}

ContinuousSyncPolicy::RemoteFileStat SftpConnection::lastRemoteStat() const
{
    return d->lastRemoteStat;
}

bool SftpConnection::stat(ContinuousSyncPolicy::RemoteFileStat* outStat, QString* error)
{
    if (outStat) {
        *outStat = {};
    }
    if (!d->sftp) {
        if (error) {
            *error = tr("The SFTP connection is not open.");
        }
        return false;
    }
    QString localError;
    QString* errTarget = error ? error : &localError;
    return run(
        [&](QString* taskError) {
            d->fileMissing = false;
            s_statCount.fetch_add(1, std::memory_order_relaxed);
            const AttributesPtr attributes(sftp_stat(d->sftp, d->path.constData()));
            if (!attributes) {
                if (sftp_get_error(d->sftp) == SSH_FX_NO_SUCH_FILE) {
                    d->fileMissing = true;
                }
                *taskError = sftpError(tr("Could not check %1 on %2.").arg(QString::fromUtf8(d->path), d->host));
                return false;
            }
            ++d->progress;
            const auto st = extractRemoteStat(attributes.get());
            d->lastRemoteStat = st;
            if (outStat) {
                *outStat = st;
            }
            return true;
        },
        errTarget);
}

bool SftpConnection::open(QWidget* parent,
                          const QSharedPointer<Database>& db,
                          QString* error,
                          const std::function<bool()>& isSessionValid,
                          bool mayAsk)
{
    d->isSessionValid = isSessionValid;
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
        *error = tr("The connection was canceled.");
        return true;
    };

    // Take the key first. The database could be locked while the connection starts.
    KeyPtr key;
    {
        auto* entry = db && db->rootGroup() ? db->rootGroup()->findEntryByUuid(d->keyEntry) : nullptr;
        KeeAgentSettings settings;
        OpenSSHKey entryKey;
        if (!entry || entry->isRecycled() || !settings.fromEntry(entry)) {
            *error = tr("The entry with the SSH key for this sync target was not found. "
                        "Select it again in the Remote Sync settings.");
            return false;
        }
        if (!settings.toOpenSSHKey(entry, entryKey, true)) {
            *error = tr("Could not read the SSH key of \"%1\": %2").arg(entry->title(), settings.errorString());
            return false;
        }
        ssh_key rawKey = nullptr;
        auto keyText = entryKey.privateKey();
        auto keyData = keyText.toLatin1();
        Botan::secure_scrub_memory(keyText.data(), static_cast<size_t>(keyText.size()) * sizeof(QChar));
        const auto imported = ssh_pki_import_privkey_base64(keyData.constData(), nullptr, nullptr, nullptr, &rawKey);
        Botan::secure_scrub_memory(keyData.data(), static_cast<size_t>(keyData.size()));
        if (imported != SSH_OK) {
            *error = tr("The type of the SSH key of \"%1\" is not supported.").arg(entry->title());
            return false;
        }
        key.reset(rawKey);
    }

    ssh_init();
    d->session = ssh_new();
    if (!d->session) {
        *error = tr("Could not start an SSH connection.");
        return false;
    }
    const auto host = d->host.toUtf8();
    const auto port = static_cast<unsigned int>(d->port);
    const long timeout = TimeoutSeconds;
    // Only the settings of the sync target count, not ~/.ssh/config
    const bool processConfig = false;
    ssh_options_set(d->session, SSH_OPTIONS_PROCESS_CONFIG, &processConfig);
    ssh_options_set(d->session, SSH_OPTIONS_TIMEOUT, &timeout);
    if (!s_knownHostsFile.isEmpty()) {
        ssh_options_set(d->session, SSH_OPTIONS_KNOWNHOSTS, QFile::encodeName(s_knownHostsFile).constData());
    }
    if (ssh_options_set(d->session, SSH_OPTIONS_PORT, &port) != SSH_OK
        || ssh_options_set(d->session, SSH_OPTIONS_HOST, host.constData()) != SSH_OK
        || ssh_options_set(d->session, SSH_OPTIONS_USER, d->user.constData()) != SSH_OK) {
        *error = tr("The server, port or user name is not valid.");
        return false;
    }

    auto knownHost = SSH_KNOWN_HOSTS_ERROR;
    QString fingerprint;
    d->connected = run(
        [&](QString* taskError) {
            ssh_key rawServerKey = nullptr;
            if (ssh_connect(d->session) != SSH_OK || ssh_get_server_publickey(d->session, &rawServerKey) != SSH_OK) {
                d->unreachable = true;
                *taskError =
                    tr("Could not connect to %1: %2").arg(d->host, QString::fromUtf8(ssh_get_error(d->session)));
                return false;
            }
            const KeyPtr serverKey(rawServerKey);
            unsigned char* hash = nullptr;
            size_t hashSize = 0;
            if (ssh_get_publickey_hash(serverKey.get(), SSH_PUBLICKEY_HASH_SHA256, &hash, &hashSize) == SSH_OK) {
                const StringPtr text(ssh_get_fingerprint_hash(SSH_PUBLICKEY_HASH_SHA256, hash, hashSize));
                fingerprint = QString::fromUtf8(text.get());
                ssh_clean_pubkey_hash(&hash);
            }
            knownHost = ssh_session_is_known_server(d->session);
            if (knownHost == SSH_KNOWN_HOSTS_ERROR || fingerprint.isEmpty()) {
                *taskError = tr("Could not check the identity of %1: %2")
                                 .arg(d->host, QString::fromUtf8(ssh_get_error(d->session)));
                return false;
            }
            return true;
        },
        error);
    if (!d->connected) {
        return false;
    }

    if (knownHost == SSH_KNOWN_HOSTS_CHANGED || knownHost == SSH_KNOWN_HOSTS_OTHER) {
        *error = tr("The identity of %1 has changed, so nothing was synced. Someone could be impersonating the server. "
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
            *error =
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
            *error = tr("The server %1 is not trusted, so nothing was synced.").arg(d->host);
            return false;
        }
        if (ssh_session_update_known_hosts(d->session) != SSH_OK) {
            *error = tr("Could not remember the identity of %1: %2")
                         .arg(d->host, QString::fromUtf8(ssh_get_error(d->session)));
            return false;
        }
    }
    if (canceled()) {
        return false;
    }

    return run(
        [&](QString* taskError) {
            const auto signedIn = ssh_userauth_publickey(d->session, nullptr, key.get());
            if (signedIn == SSH_AUTH_PARTIAL) {
                d->authFailed = true;
                *taskError = tr("%1 asks for more than an SSH key, which is not supported.").arg(d->host);
                return false;
            }
            if (signedIn != SSH_AUTH_SUCCESS) {
                if (signedIn == SSH_AUTH_DENIED) {
                    d->authFailed = true;
                }
                *taskError =
                    tr("%1 did not accept the SSH key for the user \"%2\".").arg(d->host, QString::fromUtf8(d->user));
                return false;
            }
            auto* sftp = sftp_new(d->session);
            if (!sftp || sftp_init(sftp) != SSH_OK) {
                if (sftp) {
                    sftp_free(sftp);
                }
                *taskError =
                    tr("%1 does not offer SFTP: %2").arg(d->host, QString::fromUtf8(ssh_get_error(d->session)));
                return false;
            }
            d->sftp = sftp;

            // Renaming over a symbolic link would replace the link and leave the real file as it was
            AttributesPtr attributes(sftp_lstat(d->sftp, d->path.constData()));
            if (attributes && attributes->type == SSH_FILEXFER_TYPE_SYMLINK) {
                const StringPtr realPath(sftp_canonicalize_path(d->sftp, d->path.constData()));
                attributes.reset(realPath ? sftp_lstat(d->sftp, realPath.get()) : nullptr);
                if (!attributes || attributes->type == SSH_FILEXFER_TYPE_SYMLINK) {
                    *taskError =
                        tr("Could not follow the symbolic link %1 on the server.").arg(QString::fromUtf8(d->path));
                    return false;
                }
                d->path = realPath.get();
            }
            return true;
        },
        error);
}

QString SftpConnection::sftpError(const QString& action) const
{
    QString reason;
    switch (sftp_get_error(d->sftp)) {
    case SSH_FX_NO_SUCH_FILE:
        reason = tr("There is no such file or folder.");
        break;
    case SSH_FX_PERMISSION_DENIED:
        reason = tr("The user \"%1\" has no permission.").arg(QString::fromUtf8(d->user));
        break;
    case SSH_FX_FAILURE:
        reason = tr("The server refused it. Its disk may be full, or it cannot replace a file in one step.");
        break;
    default:
        reason = QString::fromUtf8(ssh_get_error(d->session));
    }
    return QStringLiteral("%1 %2").arg(action, reason);
}

bool SftpConnection::fetch(const QString& localPath, QString* error)
{
    d->fileMissing = false;
    const auto action = tr("Could not download %1 from %2.").arg(QString::fromUtf8(d->path), d->host);
    const FilePtr remoteFile(sftp_open(d->sftp, d->path.constData(), O_RDONLY, 0));
    if (!remoteFile) {
        if (sftp_get_error(d->sftp) == SSH_FX_NO_SUCH_FILE) {
            d->fileMissing = true;
        }
        *error = sftpError(action);
        return false;
    }
    s_downloadCount.fetch_add(1, std::memory_order_relaxed);
    const auto tooLarge = tr("The database on %1 is larger than 1 GiB.").arg(d->host);
    const AttributesPtr attributes(sftp_fstat(remoteFile.get()));
    if (attributes && (attributes->flags & SSH_FILEXFER_ATTR_SIZE) && attributes->size > MaxDatabaseSize) {
        *error = tooLarge;
        return false;
    }
    d->lastRemoteStat = extractRemoteStat(attributes.get());
    QFile localFile(localPath);
    if (!localFile.open(QIODevice::WriteOnly | QIODevice::Truncate)) {
        *error = QStringLiteral("%1 %2").arg(action, localFile.errorString());
        return false;
    }
    QByteArray buffer(BufferSize, Qt::Uninitialized);
    ssize_t size = 0;
    while ((size = sftp_read(remoteFile.get(), buffer.data(), buffer.size())) > 0) {
        ++d->progress;
        if (localFile.write(buffer.constData(), size) != size) {
            *error = QStringLiteral("%1 %2").arg(action, localFile.errorString());
            return false;
        }
        // The size above is only what the server says
        if (static_cast<quint64>(localFile.pos()) > MaxDatabaseSize) {
            *error = tooLarge;
            return false;
        }
    }
    if (size < 0) {
        *error = sftpError(action);
        return false;
    }
    if (!localFile.flush()) {
        *error = QStringLiteral("%1 %2").arg(action, localFile.errorString());
        return false;
    }
    if (localFile.size() == 0) {
        *error = tr("The database on %1 is empty.").arg(d->host);
        return false;
    }
    return true;
}

bool SftpConnection::download(const QString& localPath, QString* error)
{
    return run([&](QString* taskError) { return fetch(localPath, taskError); }, error);
}

bool SftpConnection::upload(const QString& localPath, const QByteArray& remotePath, QString* error)
{
    const auto action =
        tr("Could not write to the folder of %1 on %2. A sync creates, renames and deletes files there.")
            .arg(QString::fromUtf8(d->path), d->host);
    QFile localFile(localPath);
    if (!localFile.open(QIODevice::ReadOnly)) {
        *error = localFile.errorString();
        return false;
    }
    FilePtr remoteFile(sftp_open(d->sftp, remotePath.constData(), O_WRONLY | O_CREAT | O_EXCL, 0600));
    if (!remoteFile) {
        *error = sftpError(action);
        return false;
    }
    while (!localFile.atEnd()) {
        const auto data = localFile.read(BufferSize);
        if (data.isEmpty()) {
            *error = localFile.errorString();
            return false;
        }
        for (qsizetype written = 0; written < data.size();) {
            const auto size = sftp_write(remoteFile.get(), data.constData() + written, data.size() - written);
            if (size <= 0) {
                *error = sftpError(action);
                return false;
            }
            written += size;
            ++d->progress;
        }
    }
    // The new file has to be on the disk of the server before it replaces the old one
    if (sftp_extension_supported(d->sftp, "fsync@openssh.com", "1") && sftp_fsync(remoteFile.get()) != 0) {
        *error = sftpError(action);
        return false;
    }
    if (sftp_close(remoteFile.release()) != SSH_NO_ERROR) {
        *error = sftpError(action);
        return false;
    }
    const AttributesPtr attributes(sftp_stat(d->sftp, d->path.constData()));
    if (attributes && (attributes->flags & SSH_FILEXFER_ATTR_PERMISSIONS)) {
        // Some servers don't support permissions. The upload itself is fine.
        sftp_chmod(d->sftp, remotePath.constData(), attributes->permissions & 0777);
    }
    ++d->progress;
    return true;
}

void SftpConnection::removeOldUploads(const QByteArray& uploadPath)
{
    // An interrupted sync leaves its upload behind. Another one could still be running, so only remove old files.
    // The time of the new upload is the current time of the server.
    constexpr uint32_t MinimumAge = 24 * 60 * 60;
    const AttributesPtr upload(sftp_stat(d->sftp, uploadPath.constData()));
    if (!upload || !(upload->flags & SSH_FILEXFER_ATTR_ACMODTIME)) {
        return;
    }
    const auto nameStart = d->path.lastIndexOf('/') + 1;
    const auto folder = d->path.left(nameStart);
    const auto databaseName = d->path.mid(nameStart);
    const DirPtr dir(sftp_opendir(d->sftp, folder.isEmpty() ? "." : folder.constData()));
    if (!dir) {
        return;
    }
    QList<QByteArray> oldUploads;
    for (int count = 0; count < MaxFolderEntries; ++count) {
        const AttributesPtr file(sftp_readdir(d->sftp, dir.get()));
        if (!file) {
            break;
        }
        ++d->progress;
        if (file->type == SSH_FILEXFER_TYPE_REGULAR && isUploadName(file->name, databaseName)
            && (file->flags & SSH_FILEXFER_ATTR_ACMODTIME) && file->mtime < upload->mtime
            && upload->mtime - file->mtime > MinimumAge) {
            oldUploads << folder + file->name;
        }
    }
    for (const auto& path : oldUploads) {
        sftp_unlink(d->sftp, path.constData());
        ++d->progress;
    }
}

SftpConnection::ReplaceResult SftpConnection::replace(const QString& localPath,
                                                      const QByteArray& expectedSha256,
                                                      const QString& currentPath,
                                                      QString* error)
{
    auto result = ReplaceResult::Failed;
    run(
        [&](QString* taskError) {
            const auto uploadPath = newUploadPath(d->path);
            bool uploaded = upload(localPath, uploadPath, taskError);
            if (uploaded) {
                removeOldUploads(uploadPath);
                // Last, so that hardly any time passes between this check and the rename
                uploaded = fetch(currentPath, taskError);
            }
            if (!uploaded) {
                sftp_unlink(d->sftp, uploadPath.constData());
                return false;
            }

            QFile currentFile(currentPath);
            QCryptographicHash hash(QCryptographicHash::Sha256);
            if (!currentFile.open(QIODevice::ReadOnly) || !hash.addData(&currentFile)
                || hash.result() != expectedSha256) {
                sftp_unlink(d->sftp, uploadPath.constData());
                result = ReplaceResult::ChangedOnServer;
                return true;
            }

            // Read the attributes of our unique temp file before renaming it into place: rename preserves
            // size and mtime, whereas stat'ing d->path afterwards could observe another device's replacement.
            const AttributesPtr uploadedAttr(sftp_stat(d->sftp, uploadPath.constData()));
            // libssh replaces the old file in one step if the server can, and fails without a change if it cannot
            if (sftp_rename(d->sftp, uploadPath.constData(), d->path.constData()) != SSH_NO_ERROR) {
                *taskError = sftpError(tr("Could not replace %1 on %2.").arg(QString::fromUtf8(d->path), d->host));
                sftp_unlink(d->sftp, uploadPath.constData());
                return false;
            }
            d->lastRemoteStat = extractRemoteStat(uploadedAttr.get());
            result = ReplaceResult::Replaced;
            return true;
        },
        error);
    return result;
}
