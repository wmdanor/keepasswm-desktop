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

#ifndef KEEPASSXC_CLASSICBRIDGE_H
#define KEEPASSXC_CLASSICBRIDGE_H

#include "config-keepassx.h"

#include <QSharedPointer>
#include <QString>
#include <QStringList>

#include <functional>

class Database;
class Entry;
#ifdef KPXC_FEATURE_FDOSECRETS
class FdoSecretsPlugin;
#endif
class QDialog;
class QWidget;

namespace ClassicBridge
{
    struct RemoteSyncResult
    {
        bool success = false;
        bool canceled = false;
        bool localChanged = false;
        bool remoteChanged = false;
        bool downloaded = false;
        bool uploaded = false;
        QString errorMessage;
    };

    QDialog* createApplicationSettingsDialog(QWidget* parent,
                                             std::function<void()> onSettingsApplied,
                                             std::function<void(const QString&)> onRestartRequested = {}
#ifdef KPXC_FEATURE_FDOSECRETS
                                             ,
                                             FdoSecretsPlugin* fdoSecretsPlugin = nullptr
#endif
    );

    QDialog* createDatabaseSettingsDialog(QWidget* parent,
                                          const QSharedPointer<Database>& db,
                                          int initialPage,
                                          int securityTab,
                                          std::function<void(bool)> onFinished);

    QDialog* createReportsDialog(QWidget* parent, const QSharedPointer<Database>& db, std::function<void()> onFinished);

    QSharedPointer<Database> runNewDatabaseWizard(QWidget* parent);
    QSharedPointer<Database> runImportWizard(QWidget* parent);

    QStringList remoteSyncProfileNames(const QSharedPointer<Database>& db);
    QSharedPointer<Database> promptUnlockDatabase(QWidget* parent, const QString& filePath, const QString& title = {});
    RemoteSyncResult syncWithRemote(QWidget* parent,
                                    const QSharedPointer<Database>& db,
                                    const QString& profileName,
                                    std::function<bool(QString*)> saveLocalDb,
                                    std::function<void(const QString&)> onProgress = {},
                                    std::function<bool()> isSessionValid = {});
    bool mergeDatabaseFromFile(QWidget* parent,
                               const QSharedPointer<Database>& db,
                               const QString& filePath,
                               bool* changed,
                               QString* message);

    bool exportDatabaseCsv(QWidget* parent, const QSharedPointer<Database>& db, QString* error);
    QDialog* exportDatabaseHtml(QWidget* parent,
                                const QSharedPointer<Database>& db,
                                std::function<void(const QString&)> onError);
    bool exportDatabaseXml(QWidget* parent, const QSharedPointer<Database>& db, QString* error);

    QDialog* createAboutDialog(QWidget* parent);
#ifdef KPXC_FEATURE_BROWSER
    void importPasskey(QWidget* parent, QSharedPointer<Database> db, ::Entry* entry = nullptr);
#endif
#ifdef KPXC_FEATURE_NETWORK
    bool downloadFaviconsForEntries(QWidget* parent,
                                    const QSharedPointer<Database>& db,
                                    const QList<::Entry*>& entries,
                                    std::function<void()> onFinished = {},
                                    bool force = false);
#endif
#ifdef KPXC_FEATURE_UPDATES
    QDialog* showUpdateCheckDialog(QWidget* parent);
#endif
} // namespace ClassicBridge

#endif // KEEPASSXC_CLASSICBRIDGE_H
