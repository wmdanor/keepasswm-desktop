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

#ifndef KEEPASSXC_SFTPCONNECTION_H
#define KEEPASSXC_SFTPCONNECTION_H

#include "core/ContinuousSyncPolicy.h"

#include <QCoreApplication>
#include <QSharedPointer>

#include <functional>
#include <memory>

class Database;
class Entry;
class QWidget;
struct RemoteParams;

/**
 * A direct connection to an SFTP server for one sync run. It replaces the database on the server without
 * ever leaving an incomplete file there. It checks right before that nobody else changed the file since the
 * download, but SFTP cannot check and replace in one step.
 *
 * Every call waits in a nested event loop, so the window stays responsive.
 */
class SftpConnection
{
    Q_DECLARE_TR_FUNCTIONS(SftpConnection)

public:
    enum class ReplaceResult
    {
        Replaced,
        ChangedOnServer,
        Failed
    };

    /// All entries with an SSH key that can be used to sign in, sorted by title
    static QList<Entry*> keyEntries(const QSharedPointer<Database>& db);

    /// Empty if all settings of a direct connection are filled in, otherwise what is missing
    static QString missingSetting(const RemoteParams& params);

    explicit SftpConnection(const RemoteParams& params);
    ~SftpConnection();

    /// Signs in with the key of the selected entry. Asks the user if this computer does not know the server yet,
    /// and fails if the server has another identity than before. `parent` may be deleted in the meantime.
    /// Stops before the question and before the key is used if `isSessionValid` returns false, and ends the
    /// connection if that happens later. Without `mayAsk`, an unknown server is an error.
    bool open(QWidget* parent,
              const QSharedPointer<Database>& db,
              QString* error,
              const std::function<bool()>& isSessionValid = {},
              bool mayAsk = true);

    /// Why the last step failed: the server could not be reached or stopped answering
    bool isServerUnreachable() const;
    /// Why the last step failed: the configured database file was not found on the server
    bool isFileMissing() const;
    /// Why open() failed: the user has to confirm the server first
    bool needsConfirmation() const;
    /// Why open() failed: the server refused public-key authentication
    bool isAuthFailed() const;

    /// Fetches the remote file's size and modification time via sftp_stat without downloading its contents.
    bool stat(ContinuousSyncPolicy::RemoteFileStat* outStat, QString* error);

    /// Remote (size, mtime) captured during the most recent stat(), download(), or replace() on this connection.
    ContinuousSyncPolicy::RemoteFileStat lastRemoteStat() const;

    bool download(const QString& localPath, QString* error);

    /// Uploads next to the database, downloads the server copy again to `currentPath`, and renames the
    /// upload over it only if its SHA-256 is still `expectedSha256`.
    ReplaceResult
    replace(const QString& localPath, const QByteArray& expectedSha256, const QString& currentPath, QString* error);

    // Used for testing only. The default is ~/.ssh/known_hosts, which ssh uses as well.
    static void setKnownHostsFile(const QString& path);
    // Process-wide monotonic counters used by tests to verify light sftp_stat checks skip downloads.
    static quint64 statCount();
    static quint64 downloadCount();

private:
    struct Private;

    bool run(const std::function<bool(QString*)>& task, QString* error);
    bool fetch(const QString& localPath, QString* error);
    bool upload(const QString& localPath, const QByteArray& remotePath, QString* error);
    void removeOldUploads(const QByteArray& uploadPath);
    QString sftpError(const QString& action) const;

    std::unique_ptr<Private> d;
    static QString s_knownHostsFile;

    Q_DISABLE_COPY(SftpConnection)
};

#endif // KEEPASSXC_SFTPCONNECTION_H
