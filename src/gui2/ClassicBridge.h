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
#include "core/ContinuousSyncPolicy.h"
#include "gui/remote/RemoteSettings.h"

#include <QList>
#include <QSharedPointer>
#include <QString>
#include <QStringList>
#include <QUuid>

#include <functional>
#include <optional>

class Database;
class Entry;
#ifdef KPXC_FEATURE_FDOSECRETS
class FdoSecretsPlugin;
#endif
class QDialog;
class QWidget;

namespace ClassicBridge
{
    enum class SyncProblem
    {
        /// Nothing special: either no error, or one that errorMessage explains
        None,
        ServerUnreachable,
        /// The configured database file does not exist on the server
        ServerFileMissing,
        /// Another device changed the server file repeatedly during sync; retry shortly.
        ConcurrentChange,
        /// Only a sync started by the user can continue, because it has to ask something
        NeedsUser,
        /// The server refused SSH authentication
        AuthFailed,
        /// A merge would have disturbed the user, so nothing was changed. Try again later.
        Postponed
    };

    /// Safe in-memory summary of one merged entry or group change. Never persisted to config and never holds
    /// custom-data values or raw Merger::Change::details().
    struct SyncChange
    {
        enum class Action
        {
            Added,
            Changed,
            Deleted
        };

        enum class Direction
        {
            Pulled,
            Pushed,
            Both
        };

        Action action = Action::Changed;
        Direction direction = Direction::Pulled;
        bool isGroup = false;
        QString label;
        QUuid uuid;
    };

    struct RemoteTargetInfo
    {
        QString name;
        bool canDownload = false;
        bool useSftp = false;
        RemoteTransport transport = RemoteTransport::CustomCommand;
        QString approval;
    };

    struct RemoteSyncResult
    {
        bool success = false;
        bool canceled = false;
        bool localChanged = false;
        bool remoteChanged = false;
        bool localKeyUpdated = false;
        bool remoteKeyUpdated = false;
        bool downloaded = false;
        bool uploaded = false;
        /// True when a lightweight stat check verified the remote file was unchanged and skipped download.
        bool statUnchanged = false;
        QString errorMessage;
        SyncProblem problem = SyncProblem::None;
        /// The database file, if this sync saved it
        QString savedLocalSha256;
        /// The file that this sync saw or left on the server. Empty if unknown or upload-only.
        QString serverSha256;
        /// Remote (size, mtime) observed on a successful direct SSH check/sync.
        ContinuousSyncPolicy::RemoteFileStat remoteStat;
        /// Safe in-memory list of entries/groups added, changed, or deleted during this sync.
        QList<SyncChange> changes;
    };

    /// Set for a sync that the user did not start. It never asks anything.
    struct AutomaticSync
    {
        /// Returns whether the database can be changed right now without disturbing the user
        std::function<bool()> mayMerge;
        /// Files of the last sync. If both are still the same, there is nothing to merge.
        QString localSha256;
        QString serverSha256;
        /// When true for a direct SSH target, probe via stat first and skip download if unchanged.
        bool allowStatSkip = false;
        ContinuousSyncPolicy::RemoteFileStat cachedRemoteStat;
        qint64 lastFullSyncMs = -1;
        qint64 nowMs = 0;
        ContinuousSyncPolicy::Config policyConfig;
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
    QList<RemoteTargetInfo> remoteSyncTargets(const QSharedPointer<Database>& db);
    /// Returns a copy of the configured RemoteParams for `profileName`, or std::nullopt if missing.
    std::optional<RemoteParams> remoteSyncTargetParams(const QSharedPointer<Database>& db, const QString& profileName);
    /// RemoteSyncState::approvalFor() of the target with this name, or empty if there is none
    QString remoteSyncApproval(const QSharedPointer<Database>& db, const QString& profileName);
    QSharedPointer<Database> promptUnlockDatabase(QWidget* parent, const QString& filePath, const QString& title = {});
    RemoteSyncResult syncWithRemote(QWidget* parent,
                                    const QSharedPointer<Database>& db,
                                    const QString& profileName,
                                    std::function<bool(QString*)> saveLocalDb,
                                    std::function<void(const QString&)> onProgress = {},
                                    std::function<bool()> isSessionValid = {},
                                    const std::optional<AutomaticSync>& automatic = {});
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
