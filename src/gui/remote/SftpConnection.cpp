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
#include "SshSessionBase.h"

#include <QCryptographicHash>
#include <QFile>
#include <QUuid>

#include <libssh/libssh.h>
#include <libssh/sftp.h>

#include <algorithm>
#include <atomic>
#include <fcntl.h>

namespace
{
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
    using FilePtr = std::unique_ptr<sftp_file_struct, Deleter<sftp_file_struct, closeFile>>;
    using DirPtr = std::unique_ptr<sftp_dir_struct, Deleter<sftp_dir_struct, closeDir>>;
    using AttributesPtr =
        std::unique_ptr<sftp_attributes_struct, Deleter<sftp_attributes_struct, sftp_attributes_free>>;
    using StringPtr = std::unique_ptr<char, Deleter<char, ssh_string_free_char>>;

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
    explicit Private(const RemoteParams& params)
        : ssh(params)
    {
        // A relative path starts in the home folder. The server does not know "~".
        const auto rawPath = params.sftpPath.toUtf8();
        path = rawPath.startsWith("~/") ? rawPath.mid(2) : rawPath;
    }

    SshSessionBase ssh;
    QByteArray path;
    sftp_session sftp = nullptr;
    bool fileMissing = false;
    ContinuousSyncPolicy::RemoteFileStat lastRemoteStat;
};

void SftpConnection::setKnownHostsFile(const QString& path)
{
    SshSessionBase::setKnownHostsFile(path);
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
    return SshSessionBase::keyEntries(db);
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
    : d(std::make_unique<Private>(params))
{
}

SftpConnection::~SftpConnection()
{
    if (d->sftp) {
        sftp_free(d->sftp);
        d->sftp = nullptr;
    }
    d->ssh.close();
}

bool SftpConnection::isServerUnreachable() const
{
    return d->ssh.isServerUnreachable();
}

bool SftpConnection::isFileMissing() const
{
    return d->fileMissing;
}

bool SftpConnection::needsConfirmation() const
{
    return d->ssh.needsConfirmation();
}

bool SftpConnection::isAuthFailed() const
{
    return d->ssh.isAuthFailed();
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
    return d->ssh.run(
        [&](QString* taskError) {
            d->fileMissing = false;
            s_statCount.fetch_add(1, std::memory_order_relaxed);
            const AttributesPtr attributes(sftp_stat(d->sftp, d->path.constData()));
            if (!attributes) {
                if (sftp_get_error(d->sftp) == SSH_FX_NO_SUCH_FILE) {
                    d->fileMissing = true;
                }
                *taskError = sftpError(tr("Could not check %1 on %2.").arg(QString::fromUtf8(d->path), d->ssh.host()));
                return false;
            }
            d->ssh.noteProgress();
            const auto st = extractRemoteStat(attributes.get());
            d->lastRemoteStat = st;
            if (outStat) {
                *outStat = st;
            }
            return true;
        },
        error,
        [this] { return d->sftp != nullptr; });
}

bool SftpConnection::open(QWidget* parent,
                          const QSharedPointer<Database>& db,
                          QString* error,
                          const std::function<bool()>& isSessionValid,
                          bool mayAsk)
{
    if (d->sftp) {
        sftp_free(d->sftp);
        d->sftp = nullptr;
    }
    d->fileMissing = false;

    return d->ssh.open(
        parent, db, error, isSessionValid, mayAsk, [this](ssh_session session, QString* taskError) -> bool {
            auto* sftp = sftp_new(session);
            if (!sftp || sftp_init(sftp) != SSH_OK) {
                if (sftp) {
                    sftp_free(sftp);
                }
                *taskError =
                    tr("%1 does not offer SFTP: %2").arg(d->ssh.host(), QString::fromUtf8(ssh_get_error(session)));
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
        });
}

QString SftpConnection::sftpError(const QString& action) const
{
    QString reason;
    switch (sftp_get_error(d->sftp)) {
    case SSH_FX_NO_SUCH_FILE:
        reason = tr("There is no such file or folder.");
        break;
    case SSH_FX_PERMISSION_DENIED:
        reason = tr("The user \"%1\" has no permission.").arg(QString::fromUtf8(d->ssh.user()));
        break;
    case SSH_FX_FAILURE:
        reason = tr("The server refused it. Its disk may be full, or it cannot replace a file in one step.");
        break;
    default:
        reason = QString::fromUtf8(ssh_get_error(d->ssh.session()));
    }
    return QStringLiteral("%1 %2").arg(action, reason);
}

bool SftpConnection::fetch(const QString& localPath, QString* error)
{
    d->fileMissing = false;
    const auto action = tr("Could not download %1 from %2.").arg(QString::fromUtf8(d->path), d->ssh.host());
    const FilePtr remoteFile(sftp_open(d->sftp, d->path.constData(), O_RDONLY, 0));
    if (!remoteFile) {
        if (sftp_get_error(d->sftp) == SSH_FX_NO_SUCH_FILE) {
            d->fileMissing = true;
        }
        *error = sftpError(action);
        return false;
    }
    s_downloadCount.fetch_add(1, std::memory_order_relaxed);
    const auto tooLarge = tr("The database on %1 is larger than 1 GiB.").arg(d->ssh.host());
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
    while (!d->ssh.isCancelRequested() && (size = sftp_read(remoteFile.get(), buffer.data(), buffer.size())) > 0) {
        if (d->ssh.isCancelRequested()) {
            *error = tr("The connection was canceled.");
            return false;
        }
        d->ssh.noteProgress();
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
    if (d->ssh.isCancelRequested()) {
        *error = tr("The connection was canceled.");
        return false;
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
        *error = tr("The database on %1 is empty.").arg(d->ssh.host());
        return false;
    }
    return true;
}

bool SftpConnection::download(const QString& localPath, QString* error)
{
    return d->ssh.run(
        [&](QString* taskError) { return fetch(localPath, taskError); }, error, [this] { return d->sftp != nullptr; });
}

bool SftpConnection::upload(const QString& localPath, const QByteArray& remotePath, QString* error)
{
    const auto action =
        tr("Could not write to the folder of %1 on %2. A sync creates, renames and deletes files there.")
            .arg(QString::fromUtf8(d->path), d->ssh.host());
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
        if (d->ssh.isCancelRequested()) {
            *error = tr("The connection was canceled.");
            return false;
        }
        const auto data = localFile.read(BufferSize);
        if (data.isEmpty()) {
            *error = localFile.errorString();
            return false;
        }
        for (qsizetype written = 0; written < data.size();) {
            if (d->ssh.isCancelRequested()) {
                *error = tr("The connection was canceled.");
                return false;
            }
            const auto size = sftp_write(remoteFile.get(), data.constData() + written, data.size() - written);
            if (size <= 0) {
                *error = sftpError(action);
                return false;
            }
            written += size;
            d->ssh.noteProgress();
        }
    }
    if (d->ssh.isCancelRequested()) {
        *error = tr("The connection was canceled.");
        return false;
    }
    // The new file has to be on the disk of the server before it replaces the old one
    if (sftp_extension_supported(d->sftp, "fsync@openssh.com", "1") && sftp_fsync(remoteFile.get()) != 0) {
        *error = sftpError(action);
        return false;
    }
    if (d->ssh.isCancelRequested()) {
        *error = tr("The connection was canceled.");
        return false;
    }
    if (sftp_close(remoteFile.release()) != SSH_NO_ERROR) {
        *error = sftpError(action);
        return false;
    }
    if (d->ssh.isCancelRequested()) {
        *error = tr("The connection was canceled.");
        return false;
    }
    const AttributesPtr attributes(sftp_stat(d->sftp, d->path.constData()));
    if (attributes && (attributes->flags & SSH_FILEXFER_ATTR_PERMISSIONS)) {
        // Some servers don't support permissions. The upload itself is fine.
        sftp_chmod(d->sftp, remotePath.constData(), attributes->permissions & 0777);
    }
    d->ssh.noteProgress();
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
        if (d->ssh.isCancelRequested()) {
            return;
        }
        const AttributesPtr file(sftp_readdir(d->sftp, dir.get()));
        if (!file) {
            break;
        }
        d->ssh.noteProgress();
        if (file->type == SSH_FILEXFER_TYPE_REGULAR && isUploadName(file->name, databaseName)
            && (file->flags & SSH_FILEXFER_ATTR_ACMODTIME) && file->mtime < upload->mtime
            && upload->mtime - file->mtime > MinimumAge) {
            oldUploads << folder + file->name;
        }
    }
    for (const auto& path : oldUploads) {
        if (d->ssh.isCancelRequested()) {
            return;
        }
        sftp_unlink(d->sftp, path.constData());
        d->ssh.noteProgress();
    }
}

SftpConnection::ReplaceResult SftpConnection::replace(const QString& localPath,
                                                      const QByteArray& expectedSha256,
                                                      const QString& currentPath,
                                                      QString* error)
{
    auto result = ReplaceResult::Failed;
    d->ssh.run(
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
                *taskError =
                    sftpError(tr("Could not replace %1 on %2.").arg(QString::fromUtf8(d->path), d->ssh.host()));
                sftp_unlink(d->sftp, uploadPath.constData());
                return false;
            }
            d->lastRemoteStat = extractRemoteStat(uploadedAttr.get());
            result = ReplaceResult::Replaced;
            return true;
        },
        error,
        [this] { return d->sftp != nullptr; });
    return result;
}
