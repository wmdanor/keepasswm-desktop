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
class QWidget;
struct RemoteParams;

namespace RemoteSyncState
{
    enum class TargetStatus
    {
        NeverSynced,
        Synced,
        LocalChanged,
        ServerChanged,
        BothChanged,
        ServerUnreachable,
        ServerFileMissing,
        ConcurrentChange,
        NeedsApproval,
        NeedsUser,
        Error,
        Syncing
    };

    struct ProfileRecord
    {
        qint64 lastSyncEpochSec = 0;
        QString syncedFileSha256;
        QString lastOutcome;
        // The server file at the last sync. If neither file changed since, an automatic sync has nothing to merge.
        QString serverFileSha256;
    };

    struct TargetStatusInput
    {
        ProfileRecord record;
        QString currentLocalSha256;
        /// Latest SHA-256 seen on the server during this session (in-memory only; empty if unchecked or upload-only)
        QString observedServerSha256;
        bool hasUnsavedChanges = false;
        /// False for upload-only targets (custom commands without download); they never have a server state
        bool canCheckServer = true;
        bool isSyncing = false;
        bool needsApproval = false;
        bool hasError = false;
        bool serverUnreachable = false;
        bool serverFileMissing = false;
        bool concurrentChange = false;
        bool needsUser = false;
    };

    struct TargetStatusResult
    {
        TargetStatus status = TargetStatus::NeverSynced;
        bool localChanged = false;
        bool serverChanged = false;
    };

    struct DatabaseRecord
    {
        QString lastProfile;
        // The target that the Sync button uses. Chosen on each computer, like everything here.
        QString mainTarget;
        // Set while automatic sync is allowed on this computer, see approvalFor()
        QString autoSyncApproval;
        // Per-profile exact custom-command approval hashes granted on this computer, see approvalFor()
        QMap<QString, QString> approvedCommands;
        // Per-profile exact custom-command hashes allowed to access SSH_AUTH_SOCK on this computer
        QMap<QString, QString> sshAgentApprovals;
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

    /// Returns true if a custom command target has been approved on this computer (always true for direct SSH targets).
    bool
    isCommandApproved(const DatabaseRecord& record, const RemoteParams& params, const QSharedPointer<Database>& db);
    /// Returns true if the exact custom command target has been explicitly allowed to access SSH_AUTH_SOCK locally.
    bool
    isSshAgentAllowed(const DatabaseRecord& record, const RemoteParams& params, const QSharedPointer<Database>& db);
    bool isSshAgentAllowed(const QSharedPointer<Database>& db, const RemoteParams& params);
    /// Persists local approval (and optional SSH agent forwarding opt-in) for the exact custom command settings.
    void approveCommand(const QString& filePath,
                        const RemoteParams& params,
                        const QSharedPointer<Database>& db,
                        bool allowSshAgent = false);
    /// Centralized choke-point before running any custom sync command. Prompts with exact plain-text commands when
    /// `allowPrompt` is true and the command is not yet locally approved (Cancel is the default button).
    bool ensureCustomCommandApproved(QWidget* parent,
                                     const QSharedPointer<Database>& db,
                                     const RemoteParams& params,
                                     bool allowPrompt,
                                     bool* canceled = nullptr,
                                     bool* allowSshAgent = nullptr,
                                     bool defaultAllowSshAgent = false);

    /// Single source of truth for sync target status across button, status card, and target rows.
    TargetStatusResult evaluateTargetStatus(const TargetStatusInput& input);
    QString statusStateProperty(TargetStatus status);
    QString statusTitle(TargetStatus status);

    QString outcomeCode(bool localChanged, bool remoteChanged, bool uploaded);
    QString formatOutcomeText(const QString& outcome);
    QString formatRelativeTime(qint64 epochSec, qint64 nowEpochSec);
    QString formatCompactRelativeTime(qint64 epochSec, qint64 nowEpochSec);
    QString formatAbsoluteTime(qint64 epochSec, qint64 nowEpochSec);
} // namespace RemoteSyncState

#endif // KEEPASSXC_REMOTESYNCSTATE_H
