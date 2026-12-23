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

#ifndef KEEPASSXC_SFTPSYNCSESSION_H
#define KEEPASSXC_SFTPSYNCSESSION_H

#include <QCoreApplication>
#include <QFile>
#include <QProcess>
#include <QStringList>

#include <optional>

struct RemoteParams;

/**
 * One sftp connection for a whole sync run. It replaces the database on the server without ever
 * leaving an incomplete file there, and only if nobody else changed it since the download.
 *
 * Every call waits in a nested event loop, so the window stays responsive.
 */
class SftpSyncSession
{
    Q_DECLARE_TR_FUNCTIONS(SftpSyncSession)

public:
    struct Target
    {
        QString program;
        QStringList options;
        QString host;
        QString path;
    };

    enum class ReplaceResult
    {
        Replaced,
        ChangedOnServer,
        Failed
    };

    /// The file that both commands of a sync target use, if they are plain `scp` or `sftp` commands.
    /// Anything else, such as a script, gives no result and has to run as it is.
    static std::optional<Target> targetFor(const RemoteParams& params);

    explicit SftpSyncSession(Target target);
    ~SftpSyncSession();

    bool download(const QString& localPath, int timeoutMsec, QString* error);

    /// Renaming over a symbolic link would replace the link and leave the real file as it was.
    bool isSymbolicLink(int timeoutMsec);

    /// Uploads next to the database, downloads the server copy again to `checkPath`, and renames the
    /// upload over it only if its SHA-256 is still `expectedSha256`.
    ReplaceResult replace(const QString& localPath,
                          const QString& expectedSha256,
                          const QString& checkPath,
                          int timeoutMsec,
                          QString* error);

private:
    bool run(const QString& command, int timeoutMsec, QString* error);
    bool fetch(const QString& localPath, int timeoutMsec, QString* error);
    bool ensureStarted(int timeoutMsec, QString* error);
    QString failureText(const QString& fallback);

    Target m_target;
    QProcess m_process;
    QString m_output;
    QFile::Permissions m_permissions;

    Q_DISABLE_COPY(SftpSyncSession)
};

#endif // KEEPASSXC_SFTPSYNCSESSION_H
