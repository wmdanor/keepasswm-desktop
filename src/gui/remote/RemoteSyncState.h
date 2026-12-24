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

#ifndef KEEPASSXC_REMOTESYNCSTATE_H
#define KEEPASSXC_REMOTESYNCSTATE_H

#include <QMap>
#include <QSharedPointer>
#include <QString>
#include <QStringList>
#include <QtGlobal>

class Database;
struct RemoteParams;

namespace RemoteSyncState
{
    enum class SyncVisualState
    {
        NoProfiles,
        Syncing,
        Error,
        LocalPending,
        NeverSynced,
        Synced
    };

    struct ProfileRecord
    {
        qint64 lastSyncEpochSec = 0;
        QString syncedFileSha256;
        QString lastOutcome;
        // The server file at the last sync. If neither file changed since, an automatic sync has nothing to merge.
        QString serverFileSha256;
    };

    struct DatabaseRecord
    {
        QString lastProfile;
        // The target that the Sync button uses. Chosen on each computer, like everything here.
        QString mainTarget;
        // Set while automatic sync is allowed on this computer, see approvalFor()
        QString autoSyncApproval;
        QMap<QString, ProfileRecord> profiles;
    };

    QString normalizeDatabaseKey(const QString& filePath);
    QString computeFileSha256(const QString& filePath);

    DatabaseRecord loadForDatabase(const QString& filePath);
    void saveForDatabase(const QString& filePath, const DatabaseRecord& record);

    /// The chosen main target, or the only one there is. Empty if the user has to choose.
    QString mainTarget(const DatabaseRecord& record, const QStringList& targets);

    /// Identifies the exact settings of a sync target. They come from the database, and custom commands among them can
    /// run any program. Someone else who changes the database must not start such a command, so automatic sync only
    /// runs while this value is the one that the user allowed on this computer.
    QString approvalFor(const RemoteParams& params, const QSharedPointer<Database>& db);

    QString outcomeCode(bool localChanged, bool remoteChanged, bool uploaded);
    QString formatOutcomeText(const QString& outcome);
    QString formatRelativeTime(qint64 epochSec, qint64 nowEpochSec);
    QString formatAbsoluteTime(qint64 epochSec, qint64 nowEpochSec);
} // namespace RemoteSyncState

#endif // KEEPASSXC_REMOTESYNCSTATE_H
