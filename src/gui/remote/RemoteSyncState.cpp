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

#include "RemoteSyncState.h"

#include "core/Config.h"
#include "core/Database.h"
#include "core/Group.h"
#include "gui/MessageBox.h"
#include "gui/remote/RemoteSettings.h"

#include <QCheckBox>
#include <QCoreApplication>
#include <QCryptographicHash>
#include <QDate>
#include <QDateTime>
#include <QFile>
#include <QFileInfo>
#include <QJsonDocument>
#include <QJsonObject>
#include <QLocale>
#include <QPair>
#include <QPointer>
#include <QScopeGuard>
#include <QWidget>

#include <algorithm>
#include <vector>

namespace
{
    constexpr int MaxStoredDatabaseKeys = 32;

    inline QString syncTr(const char* text)
    {
        return QCoreApplication::translate("RemoteSyncState", text);
    }

    qint64 maxTimestampForDatabaseObject(const QJsonObject& dbObj)
    {
        qint64 newest = 0;
        const QJsonObject profilesObj = dbObj.value(QStringLiteral("profiles")).toObject();
        for (auto it = profilesObj.constBegin(); it != profilesObj.constEnd(); ++it) {
            const qint64 ts = it.value().toObject().value(QStringLiteral("lastSync")).toInteger(0);
            newest = std::max(newest, ts);
        }
        return newest;
    }
} // namespace

namespace RemoteSyncState
{
    QString normalizeDatabaseKey(const QString& filePath)
    {
        const QString trimmed = filePath.trimmed();
        if (trimmed.isEmpty()) {
            return {};
        }
        const QFileInfo fi(trimmed);
        const QString canonical = fi.canonicalFilePath();
        return canonical.isEmpty() ? fi.absoluteFilePath() : canonical;
    }

    QString computeFileSha256(const QString& filePath)
    {
        if (filePath.isEmpty()) {
            return {};
        }
        QFile file(filePath);
        if (!file.open(QIODevice::ReadOnly)) {
            return {};
        }
        QCryptographicHash hash(QCryptographicHash::Sha256);
        if (!hash.addData(&file)) {
            return {};
        }
        return QString::fromLatin1(hash.result().toHex());
    }

    DatabaseRecord loadForDatabase(const QString& filePath)
    {
        DatabaseRecord record;
        const QString dbKey = normalizeDatabaseKey(filePath);
        if (dbKey.isEmpty() || !config()) {
            return record;
        }

        const QString raw = config()->get(Config::GUI_RemoteSyncState).toString();
        if (raw.isEmpty()) {
            return record;
        }

        const QJsonDocument doc = QJsonDocument::fromJson(raw.toUtf8());
        if (!doc.isObject()) {
            return record;
        }

        const QJsonObject dbObj = doc.object().value(dbKey).toObject();
        if (dbObj.isEmpty()) {
            return record;
        }

        record.lastProfile = dbObj.value(QStringLiteral("lastProfile")).toString();
        record.mainTarget = dbObj.value(QStringLiteral("mainTarget")).toString();
        record.autoSyncApproval = dbObj.value(QStringLiteral("autoSyncApproval")).toString();
        const QJsonObject approvedCmdsObj = dbObj.value(QStringLiteral("approvedCommands")).toObject();
        for (auto it = approvedCmdsObj.constBegin(); it != approvedCmdsObj.constEnd(); ++it) {
            const QString hash = it.value().toString();
            if (!it.key().isEmpty() && !hash.isEmpty()) {
                record.approvedCommands.insert(it.key(), hash);
            }
        }
        const QJsonObject sshAgentObj = dbObj.value(QStringLiteral("sshAgentApprovals")).toObject();
        for (auto it = sshAgentObj.constBegin(); it != sshAgentObj.constEnd(); ++it) {
            const QString hash = it.value().toString();
            if (!it.key().isEmpty() && !hash.isEmpty()) {
                record.sshAgentApprovals.insert(it.key(), hash);
            }
        }
        const QJsonObject profilesObj = dbObj.value(QStringLiteral("profiles")).toObject();
        for (auto it = profilesObj.constBegin(); it != profilesObj.constEnd(); ++it) {
            const QJsonObject pObj = it.value().toObject();
            ProfileRecord pRec;
            pRec.lastSyncEpochSec = pObj.value(QStringLiteral("lastSync")).toInteger(0);
            pRec.syncedFileSha256 = pObj.value(QStringLiteral("sha256")).toString();
            pRec.serverFileSha256 = pObj.value(QStringLiteral("serverSha256")).toString();
            pRec.lastOutcome = pObj.value(QStringLiteral("outcome")).toString();
            if (!it.key().isEmpty()) {
                record.profiles.insert(it.key(), pRec);
            }
        }
        return record;
    }

    void saveForDatabase(const QString& filePath, const DatabaseRecord& record)
    {
        const QString dbKey = normalizeDatabaseKey(filePath);
        if (dbKey.isEmpty() || !config()) {
            return;
        }

        QJsonObject rootObj;
        const QString raw = config()->get(Config::GUI_RemoteSyncState).toString();
        if (!raw.isEmpty()) {
            const QJsonDocument doc = QJsonDocument::fromJson(raw.toUtf8());
            if (doc.isObject()) {
                rootObj = doc.object();
            }
        }

        QJsonObject profilesObj;
        for (auto it = record.profiles.constBegin(); it != record.profiles.constEnd(); ++it) {
            if (it.key().isEmpty()) {
                continue;
            }
            QJsonObject pObj;
            pObj.insert(QStringLiteral("lastSync"), static_cast<qint64>(it.value().lastSyncEpochSec));
            pObj.insert(QStringLiteral("sha256"), it.value().syncedFileSha256);
            pObj.insert(QStringLiteral("serverSha256"), it.value().serverFileSha256);
            pObj.insert(QStringLiteral("outcome"), it.value().lastOutcome);
            profilesObj.insert(it.key(), pObj);
        }

        QJsonObject approvedCmdsObj;
        for (auto it = record.approvedCommands.constBegin(); it != record.approvedCommands.constEnd(); ++it) {
            if (!it.key().isEmpty() && !it.value().isEmpty()) {
                approvedCmdsObj.insert(it.key(), it.value());
            }
        }

        QJsonObject sshAgentObj;
        for (auto it = record.sshAgentApprovals.constBegin(); it != record.sshAgentApprovals.constEnd(); ++it) {
            if (!it.key().isEmpty() && !it.value().isEmpty()) {
                sshAgentObj.insert(it.key(), it.value());
            }
        }

        QJsonObject dbObj;
        dbObj.insert(QStringLiteral("lastProfile"), record.lastProfile);
        dbObj.insert(QStringLiteral("mainTarget"), record.mainTarget);
        dbObj.insert(QStringLiteral("autoSyncApproval"), record.autoSyncApproval);
        dbObj.insert(QStringLiteral("approvedCommands"), approvedCmdsObj);
        dbObj.insert(QStringLiteral("sshAgentApprovals"), sshAgentObj);
        dbObj.insert(QStringLiteral("profiles"), profilesObj);
        rootObj.insert(dbKey, dbObj);

        if (rootObj.size() > MaxStoredDatabaseKeys) {
            std::vector<QPair<qint64, QString>> candidates;
            candidates.reserve(rootObj.size());
            for (auto it = rootObj.constBegin(); it != rootObj.constEnd(); ++it) {
                if (it.key() == dbKey) {
                    continue;
                }
                candidates.push_back({maxTimestampForDatabaseObject(it.value().toObject()), it.key()});
            }
            std::sort(
                candidates.begin(),
                candidates.end(),
                [](const QPair<qint64, QString>& a, const QPair<qint64, QString>& b) { return a.first < b.first; });
            for (const auto& candidate : candidates) {
                if (rootObj.size() <= MaxStoredDatabaseKeys) {
                    break;
                }
                rootObj.remove(candidate.second);
            }
        }

        config()->set(Config::GUI_RemoteSyncState,
                      QString::fromUtf8(QJsonDocument(rootObj).toJson(QJsonDocument::Compact)));
        config()->sync();
    }

    QString mainTarget(const DatabaseRecord& record, const QStringList& targets)
    {
        if (targets.size() == 1) {
            return targets.first();
        }
        return targets.contains(record.mainTarget) ? record.mainTarget : QString();
    }

    QString approvalFor(const RemoteParams& params, const QSharedPointer<Database>& db)
    {
        if (!db || !db->rootGroup()) {
            return {};
        }
        const RemoteTransport transport = params.effectiveTransport();
        const bool directSsh = transport != RemoteTransport::CustomCommand;
        QJsonObject object;
        // Only known to someone who can open the database, so the stored value does not help to guess the settings
        object["database"] = db->rootGroup()->uuid().toString(QUuid::WithoutBraces);
        object["useSftp"] = directSsh;
        if (directSsh) {
            object["protocol"] = (transport == RemoteTransport::KeepasswmServer) ? QStringLiteral("kpwm-sync-v1")
                                                                                 : QStringLiteral("sftp");
            object["host"] = params.sftpHost;
            object["port"] = params.sftpPort;
            object["user"] = params.sftpUser;
            object["path"] = params.sftpPath;
            object["keyEntry"] = params.sftpKeyEntry.toString(QUuid::WithoutBraces);
        } else {
            object["downloadCommand"] = params.downloadCommand;
            object["downloadInput"] = params.downloadInput;
            object["downloadTimeoutMsec"] = params.downloadTimeoutMsec;
            object["uploadCommand"] = params.uploadCommand;
            object["uploadInput"] = params.uploadInput;
            object["uploadTimeoutMsec"] = params.uploadTimeoutMsec;
        }
        const auto json = QJsonDocument(object).toJson(QJsonDocument::Compact);
        return QString::fromLatin1(QCryptographicHash::hash(json, QCryptographicHash::Sha256).toHex());
    }

    bool isCommandApproved(const DatabaseRecord& record, const RemoteParams& params, const QSharedPointer<Database>& db)
    {
        if (params.usesDirectSsh()) {
            return true;
        }
        const QString expected = approvalFor(params, db);
        if (expected.isEmpty()) {
            return false;
        }
        if (!params.name.isEmpty() && record.approvedCommands.value(params.name) == expected) {
            return true;
        }
        return !record.autoSyncApproval.isEmpty() && record.autoSyncApproval == expected;
    }

    bool isSshAgentAllowed(const DatabaseRecord& record, const RemoteParams& params, const QSharedPointer<Database>& db)
    {
        if (params.usesDirectSsh() || params.name.isEmpty()) {
            return false;
        }
        const QString expected = approvalFor(params, db);
        return !expected.isEmpty() && record.sshAgentApprovals.value(params.name) == expected;
    }

    bool isSshAgentAllowed(const QSharedPointer<Database>& db, const RemoteParams& params)
    {
        if (!db || db->filePath().isEmpty() || params.usesDirectSsh()) {
            return false;
        }
        const DatabaseRecord record = loadForDatabase(db->filePath());
        return isSshAgentAllowed(record, params, db);
    }

    void approveCommand(const QString& filePath,
                        const RemoteParams& params,
                        const QSharedPointer<Database>& db,
                        bool allowSshAgent)
    {
        if (params.usesDirectSsh() || params.name.isEmpty() || filePath.isEmpty()) {
            return;
        }
        const QString approval = approvalFor(params, db);
        if (approval.isEmpty()) {
            return;
        }
        DatabaseRecord record = loadForDatabase(filePath);
        record.approvedCommands.insert(params.name, approval);
        if (allowSshAgent) {
            record.sshAgentApprovals.insert(params.name, approval);
        } else {
            record.sshAgentApprovals.remove(params.name);
        }
        saveForDatabase(filePath, record);
    }

    bool ensureCustomCommandApproved(QWidget* parent,
                                     const QSharedPointer<Database>& db,
                                     const RemoteParams& params,
                                     bool allowPrompt,
                                     bool* canceled,
                                     bool* allowSshAgent,
                                     bool defaultAllowSshAgent)
    {
        if (canceled) {
            *canceled = false;
        }
        if (allowSshAgent) {
            *allowSshAgent = false;
        }
        if (params.usesDirectSsh()) {
            return true;
        }
        // Keep a local refcount because a vault lock during the modal can destroy the caller's widget and its m_db
        const QSharedPointer<Database> dbRef = db;
        if (!dbRef) {
            return false;
        }

        const DatabaseRecord record = loadForDatabase(dbRef->filePath());
        if (isCommandApproved(record, params, dbRef)) {
            if (allowSshAgent) {
                *allowSshAgent = isSshAgentAllowed(record, params, dbRef);
            }
            return true;
        }
        if (!allowPrompt) {
            return false;
        }

        QStringList commandLines;
        if (!params.downloadCommand.isEmpty()) {
            commandLines << syncTr("Download command: %1").arg(params.downloadCommand.toHtmlEscaped());
        }
        if (!params.downloadInput.isEmpty()) {
            commandLines << syncTr("Download input:\n%1").arg(params.downloadInput.toHtmlEscaped());
        }
        if (!params.uploadCommand.isEmpty()) {
            commandLines << syncTr("Upload command: %1").arg(params.uploadCommand.toHtmlEscaped());
        }
        if (!params.uploadInput.isEmpty()) {
            commandLines << syncTr("Upload input:\n%1").arg(params.uploadInput.toHtmlEscaped());
        }

        const QString prompt =
            syncTr("The Remote Sync target \"%1\" runs custom command(s) stored inside the database that have not "
                   "been approved on this computer:\n\n%2\n\nOnly allow this if you trust the exact command(s) and "
                   "input(s) above.")
                .arg(params.name.toHtmlEscaped(), commandLines.join(QStringLiteral("\n")));

        // Parent the prompt to the top-level window rather than a child settings dialog: a vault lock deletes
        // tracked settings dialogs synchronously after rejecting open modals, which would free a stack QMessageBox.
        const QPointer<QWidget> asking(parent);
        QPointer<QWidget> promptParent(parent);
        while (promptParent && promptParent->parentWidget()) {
            promptParent = promptParent->parentWidget();
        }

        bool sshAgentChecked = false;
#if !defined(Q_OS_WIN)
        sshAgentChecked = defaultAllowSshAgent;
        auto* sshAgentCheckBox =
            new QCheckBox(syncTr("Allow this command to access the SSH agent (SSH_AUTH_SOCK) on this computer"));
        sshAgentCheckBox->setObjectName(QStringLiteral("allowSshAgentCheckBox"));
        sshAgentCheckBox->setChecked(sshAgentChecked);
        sshAgentCheckBox->setToolTip(
            syncTr("Needed only for custom ssh, scp, or rsync commands that authenticate through an SSH agent. "
                   "Stored only on this computer and cleared if the command changes."));
        QObject::connect(
            sshAgentCheckBox, &QCheckBox::toggled, [&sshAgentChecked](bool checked) { sshAgentChecked = checked; });
        // MessageBox takes ownership when it shows a QMessageBox, but not when MessageBox::setNextAnswer short-circuits
        const auto cleanupCheckBox =
            qScopeGuard([guard = QPointer<QCheckBox>(sshAgentCheckBox)] { delete guard.data(); });
        const auto answer = MessageBox::warning(promptParent,
                                                syncTr("Approve Remote Sync Command"),
                                                prompt,
                                                MessageBox::Yes | MessageBox::Cancel,
                                                MessageBox::Cancel,
                                                MessageBox::None,
                                                sshAgentCheckBox);
#else
        Q_UNUSED(defaultAllowSshAgent);
        const auto answer = MessageBox::warning(promptParent,
                                                syncTr("Approve Remote Sync Command"),
                                                prompt,
                                                MessageBox::Yes | MessageBox::Cancel,
                                                MessageBox::Cancel);
#endif
        if ((parent && !asking) || answer != MessageBox::Yes) {
            if (canceled) {
                *canceled = true;
            }
            return false;
        }

        approveCommand(dbRef->filePath(), params, dbRef, sshAgentChecked);
        if (allowSshAgent) {
            *allowSshAgent = sshAgentChecked;
        }
        return true;
    }

    TargetStatusResult evaluateTargetStatus(const TargetStatusInput& input)
    {
        TargetStatusResult result;
        const bool hasBaseline = input.record.lastSyncEpochSec > 0;
        result.localChanged =
            hasBaseline
            && (input.hasUnsavedChanges || input.currentLocalSha256.isEmpty() || input.record.syncedFileSha256.isEmpty()
                || input.currentLocalSha256 != input.record.syncedFileSha256);
        result.serverChanged = hasBaseline && input.canCheckServer && !input.observedServerSha256.isEmpty()
                               && !input.record.serverFileSha256.isEmpty()
                               && input.observedServerSha256 != input.record.serverFileSha256;

        if (input.isSyncing) {
            result.status = TargetStatus::Syncing;
        } else if (input.needsApproval) {
            result.status = TargetStatus::NeedsApproval;
        } else if (input.hasError) {
            if (input.serverUnreachable) {
                result.status = TargetStatus::ServerUnreachable;
            } else if (input.serverFileMissing) {
                result.status = TargetStatus::ServerFileMissing;
            } else if (input.concurrentChange) {
                result.status = TargetStatus::ConcurrentChange;
            } else if (input.needsUser) {
                result.status = TargetStatus::NeedsUser;
            } else {
                result.status = TargetStatus::Error;
            }
        } else if (!hasBaseline) {
            result.status = TargetStatus::NeverSynced;
        } else if (result.serverChanged && result.localChanged) {
            result.status = TargetStatus::BothChanged;
        } else if (result.serverChanged) {
            result.status = TargetStatus::ServerChanged;
        } else if (result.localChanged) {
            result.status = TargetStatus::LocalChanged;
        } else {
            result.status = TargetStatus::Synced;
        }
        return result;
    }

    QString statusStateProperty(TargetStatus status)
    {
        switch (status) {
        case TargetStatus::Syncing:
            return QStringLiteral("syncing");
        case TargetStatus::Synced:
            return QStringLiteral("synced");
        case TargetStatus::LocalChanged:
        case TargetStatus::ServerChanged:
        case TargetStatus::BothChanged:
        case TargetStatus::ConcurrentChange:
            return QStringLiteral("pending");
        case TargetStatus::NeedsApproval:
        case TargetStatus::NeedsUser:
            return QStringLiteral("attention");
        case TargetStatus::ServerUnreachable:
            return QStringLiteral("offline");
        case TargetStatus::ServerFileMissing:
        case TargetStatus::Error:
            return QStringLiteral("error");
        case TargetStatus::NeverSynced:
            return QStringLiteral("never");
        }
        return QStringLiteral("never");
    }

    QString statusTitle(TargetStatus status)
    {
        switch (status) {
        case TargetStatus::Syncing:
            return syncTr("Sync in progress…");
        case TargetStatus::Synced:
            return syncTr("Synced");
        case TargetStatus::LocalChanged:
            return syncTr("Changes here to upload");
        case TargetStatus::ServerChanged:
            return syncTr("Newer version on the server");
        case TargetStatus::BothChanged:
            return syncTr("Changes on both sides, will be merged");
        case TargetStatus::ServerUnreachable:
            return syncTr("Server not reachable");
        case TargetStatus::ServerFileMissing:
            return syncTr("Server file missing");
        case TargetStatus::ConcurrentChange:
            return syncTr("Server busy");
        case TargetStatus::NeedsApproval:
            return syncTr("Needs approval");
        case TargetStatus::NeedsUser:
            return syncTr("Action needed");
        case TargetStatus::Error:
            return syncTr("Sync failed");
        case TargetStatus::NeverSynced:
            return syncTr("Not synced yet");
        }
        return syncTr("Not synced yet");
    }

    QString outcomeCode(bool localChanged, bool remoteChanged, bool uploaded)
    {
        Q_UNUSED(uploaded);
        if (localChanged && remoteChanged) {
            return QStringLiteral("pulled_pushed");
        }
        if (localChanged) {
            return QStringLiteral("pulled");
        }
        if (remoteChanged) {
            return QStringLiteral("pushed");
        }
        return QStringLiteral("up_to_date");
    }

    QString formatOutcomeText(const QString& outcome)
    {
        if (outcome == QLatin1String("pulled_pushed")) {
            return syncTr("Pulled & pushed changes");
        }
        if (outcome == QLatin1String("pulled")) {
            return syncTr("Pulled remote changes");
        }
        if (outcome == QLatin1String("pushed")) {
            return syncTr("Pushed local changes");
        }
        if (outcome == QLatin1String("up_to_date")) {
            return syncTr("Already up to date");
        }
        return {};
    }

    QString formatRelativeTime(qint64 epochSec, qint64 nowEpochSec)
    {
        if (epochSec <= 0) {
            return {};
        }
        const qint64 diff = std::max<qint64>(0, nowEpochSec - epochSec);
        if (diff < 45) {
            return syncTr("just now");
        }
        if (diff < 3600) {
            return syncTr("%1m ago").arg(std::max<qint64>(1, diff / 60));
        }
        if (diff < 86400) {
            return syncTr("%1h ago").arg(diff / 3600);
        }
        if (diff < 7 * 86400) {
            return syncTr("%1d ago").arg(diff / 86400);
        }
        const QDate syncDate = QDateTime::fromSecsSinceEpoch(epochSec, Qt::UTC).toLocalTime().date();
        return QLocale().toString(syncDate, QLocale::ShortFormat);
    }

    QString formatCompactRelativeTime(qint64 epochSec, qint64 nowEpochSec)
    {
        if (epochSec <= 0) {
            return {};
        }
        const qint64 diff = std::max<qint64>(0, nowEpochSec - epochSec);
        if (diff < 45) {
            return syncTr("Now");
        }
        if (diff < 3600) {
            return syncTr("%1m").arg(std::max<qint64>(1, diff / 60));
        }
        if (diff < 86400) {
            return syncTr("%1h").arg(diff / 3600);
        }
        if (diff < 7 * 86400) {
            return syncTr("%1d").arg(diff / 86400);
        }
        const QDate syncDate = QDateTime::fromSecsSinceEpoch(epochSec, Qt::UTC).toLocalTime().date();
        return QLocale().toString(syncDate, QStringLiteral("d MMM"));
    }

    QString formatAbsoluteTime(qint64 epochSec, qint64 nowEpochSec)
    {
        if (epochSec <= 0) {
            return {};
        }
        const QDateTime syncDt = QDateTime::fromSecsSinceEpoch(epochSec, Qt::UTC).toLocalTime();
        const QDateTime nowDt = QDateTime::fromSecsSinceEpoch(nowEpochSec, Qt::UTC).toLocalTime();
        const QLocale locale;
        const QString timeStr = locale.toString(syncDt.time(), QLocale::ShortFormat);
        if (syncDt.date() == nowDt.date()) {
            return syncTr("Today, %1").arg(timeStr);
        }
        if (syncDt.date().addDays(1) == nowDt.date()) {
            return syncTr("Yesterday, %1").arg(timeStr);
        }
        return locale.toString(syncDt, QLocale::ShortFormat);
    }
} // namespace RemoteSyncState
