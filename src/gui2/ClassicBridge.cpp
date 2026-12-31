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

#include "ClassicBridge.h"

#include "config-keepassx.h"
#ifdef KPXC_FEATURE_BROWSER
#include "gui/passkeys/PasskeyImporter.h"
#endif
#include "core/Compare.h"
#include "core/Config.h"
#include "core/Database.h"
#include "core/Group.h"
#include "core/MergeShadowCheck.h"
#include "core/Merger.h"
#include "core/Metadata.h"
#include "crypto/Random.h"
#include "format/CsvExporter.h"
#include "gui/AboutDialog.h"
#include "gui/ApplicationSettingsWidget.h"
#include "gui/DatabaseOpenWidget.h"
#include "gui/FileDialog.h"
#ifdef KPXC_FEATURE_NETWORK
#include "gui/IconDownloaderDialog.h"
#endif
#include "gui/Icons.h"
#include "gui/MergeDialog.h"
#include "gui/MessageBox.h"
#include "gui/dbsettings/DatabaseSettingsDialog.h"
#include "gui/export/ExportDialog.h"
#include "gui/remote/RemoteHandler.h"
#include "gui/remote/RemoteSettings.h"
#include "gui/remote/RemoteSyncState.h"
#ifdef KPXC_FEATURE_SSHAGENT
#include "gui/remote/SftpConnection.h"
#include "gui/remote/SyncServerConnection.h"
#endif
#include "gui/reports/ReportsDialog.h"
#include "gui/wizard/ImportWizard.h"
#include "gui/wizard/NewDatabaseWizard.h"
#include "keeshare/SettingsWidgetKeeShare.h"
#ifdef KPXC_FEATURE_FDOSECRETS
#include "fdosecrets/FdoSecretsPlugin.h"
#endif
#ifdef KPXC_FEATURE_SSHAGENT
#include "sshagent/AgentSettingsPage.h"
#endif
#ifdef KPXC_FEATURE_UPDATES
#include "gui/UpdateCheckDialog.h"
#include "networking/UpdateChecker.h"
#endif

#include <botan/mem_ops.h>

#include <QCoreApplication>
#include <QDialog>
#include <QEventLoop>
#include <QFile>
#include <QFileInfo>
#include <QHash>
#include <QMessageBox>
#include <QPointer>
#include <QSaveFile>
#include <QScopeGuard>
#include <QSet>
#include <QTemporaryDir>
#include <QTimer>
#include <QVBoxLayout>

#include <algorithm>
#include <memory>

namespace
{
#ifdef KPXC_FEATURE_FDOSECRETS
    class BridgeFdoSecretsSettingsPage final : public ISettingsPage
    {
    public:
        explicit BridgeFdoSecretsSettingsPage(FdoSecretsPlugin* plugin)
            : m_plugin(plugin)
        {
        }

        QString name() override
        {
            return m_plugin ? m_plugin->name() : QObject::tr("Secret Service Integration");
        }

        QIcon icon() override
        {
            return m_plugin ? m_plugin->icon() : icons()->icon(QStringLiteral("freedesktop"));
        }

        QWidget* createWidget() override
        {
            return m_plugin ? m_plugin->createWidget() : new QWidget();
        }

        void loadSettings(QWidget* widget) override
        {
            if (m_plugin && widget) {
                m_plugin->loadSettings(widget);
            }
        }

        void saveSettings(QWidget* widget) override
        {
            if (m_plugin && widget) {
                m_plugin->saveSettings(widget);
            }
        }

    private:
        QPointer<FdoSecretsPlugin> m_plugin;
    };
#endif

    class BridgeKeeShareSettingsPage final : public ISettingsPage
    {
    public:
        QString name() override
        {
            return QObject::tr("KeeShare");
        }

        QIcon icon() override
        {
            return icons()->icon(QStringLiteral("preferences-system-network-sharing"));
        }

        QWidget* createWidget() override
        {
            return new SettingsWidgetKeeShare();
        }

        void loadSettings(QWidget* widget) override
        {
            if (auto* settingsWidget = qobject_cast<SettingsWidgetKeeShare*>(widget)) {
                settingsWidget->loadSettings();
            }
        }

        void saveSettings(QWidget* widget) override
        {
            if (auto* settingsWidget = qobject_cast<SettingsWidgetKeeShare*>(widget)) {
                settingsWidget->saveSettings();
            }
        }
    };

    bool confirmPlaintextExport(QWidget* parent)
    {
        const auto ans = MessageBox::question(
            parent,
            QObject::tr("Export Confirmation"),
            QObject::tr("You are about to export your database to an unencrypted file. This will leave your "
                        "passwords and sensitive information vulnerable! Are you sure you want to continue?"),
            MessageBox::Yes | MessageBox::No,
            MessageBox::No);
        return ans == MessageBox::Yes;
    }

    void collectGroupUuids(const Group* root, QSet<QUuid>& out)
    {
        if (!root) {
            return;
        }
        const auto groups = root->groupsRecursive(true);
        for (const auto* group : groups) {
            if (group && !group->uuid().isNull()) {
                out.insert(group->uuid());
            }
        }
    }

    QString groupLeafName(const QString& fullPath)
    {
        const QString trimmed = fullPath.trimmed();
        if (trimmed.isEmpty()) {
            return {};
        }
        const int slash = trimmed.lastIndexOf(QLatin1Char('/'));
        if (slash >= 0 && slash + 1 < trimmed.size()) {
            return trimmed.mid(slash + 1);
        }
        return trimmed;
    }

    bool isInRecycleBin(const Group* group, const QSet<QUuid>& recycleBinUuids)
    {
        for (const auto* current = group; current; current = current->parentGroup()) {
            if (current->isRecycled() || (!current->uuid().isNull() && recycleBinUuids.contains(current->uuid()))) {
                return true;
            }
        }
        return false;
    }

    void collectEntryNewerSides(const Group* localRoot,
                                const Group* remoteRoot,
                                QSet<QUuid>& localNewerOut,
                                QSet<QUuid>& remoteNewerOut)
    {
        if (!localRoot || !remoteRoot) {
            return;
        }
        QHash<QUuid, QDateTime> localModTimes;
        const auto localEntries = localRoot->entriesRecursive(false);
        localModTimes.reserve(localEntries.size());
        for (const auto* entry : localEntries) {
            if (entry && !entry->uuid().isNull()) {
                localModTimes.insert(entry->uuid(), entry->timeInfo().lastModificationTime());
            }
        }
        const auto remoteEntries = remoteRoot->entriesRecursive(false);
        for (const auto* remoteEntry : remoteEntries) {
            if (!remoteEntry || remoteEntry->uuid().isNull()) {
                continue;
            }
            const auto it = localModTimes.constFind(remoteEntry->uuid());
            if (it == localModTimes.constEnd()) {
                continue;
            }
            const int cmp =
                compare(it.value(), remoteEntry->timeInfo().lastModificationTime(), CompareItemIgnoreMilliseconds);
            if (cmp < 0) {
                remoteNewerOut.insert(remoteEntry->uuid());
            } else if (cmp > 0) {
                localNewerOut.insert(remoteEntry->uuid());
            }
        }
    }

    // Extracts only entry titles and group names from Merger::ChangeList.
    // Metadata changes (including database custom data values in details()) are strictly skipped.
    void collectSafeSyncChanges(const Merger::ChangeList& mergeChanges,
                                ClassicBridge::SyncChange::Direction direction,
                                const QSet<QUuid>& groupUuids,
                                const QSet<QUuid>& recycleBinUuids,
                                const QSet<QUuid>& suppressModifiedEntries,
                                const Database* currentDb,
                                QList<ClassicBridge::SyncChange>& out)
    {
        using Action = ClassicBridge::SyncChange::Action;
        using Direction = ClassicBridge::SyncChange::Direction;

        // Merger::merge() adds items missing from the target before mergeDeletions() removes them again.
        // Skip UUIDs that were both added and deleted in the same pass so server deletions are not echoed as "both".
        QSet<QUuid> addedInPass;
        QSet<QUuid> deletedInPass;
        for (const auto& change : mergeChanges) {
            const QUuid uuid = change.uuid();
            if (uuid.isNull()) {
                continue;
            }
            if (change.type() == Merger::Change::Type::Added) {
                addedInPass.insert(uuid);
            } else if (change.type() == Merger::Change::Type::Deleted) {
                deletedInPass.insert(uuid);
            }
        }
        const QSet<QUuid> transientUuids = addedInPass & deletedInPass;

        for (const auto& change : mergeChanges) {
            Action action = Action::Changed;
            bool isMoved = false;
            switch (change.type()) {
            case Merger::Change::Type::Added:
                action = Action::Added;
                break;
            case Merger::Change::Type::Moved:
                isMoved = true;
                action = Action::Changed;
                break;
            case Merger::Change::Type::Modified:
                action = Action::Changed;
                break;
            case Merger::Change::Type::Deleted:
                action = Action::Deleted;
                break;
            case Merger::Change::Type::Metadata:
            case Merger::Change::Type::Unspecified:
                continue;
            }

            const QUuid uuid = change.uuid();
            if (!uuid.isNull() && transientUuids.contains(uuid)) {
                continue;
            }
            // Skip history-backfill Modified events emitted in the losing direction when one side is strictly newer,
            // so edits and recycles report "received" or "sent" rather than "both".
            if (change.type() == Merger::Change::Type::Modified && !uuid.isNull()
                && suppressModifiedEntries.contains(uuid)) {
                continue;
            }
            const bool isGroup = change.title().isEmpty() && !uuid.isNull() && groupUuids.contains(uuid);
            if (isGroup && recycleBinUuids.contains(uuid)) {
                continue;
            }

            QString label;
            const Group* root = currentDb ? currentDb->rootGroup() : nullptr;
            if (isGroup) {
                const Group* group = (action != Action::Deleted && root) ? root->findGroupByUuid(uuid) : nullptr;
                if (group) {
                    if (isMoved && isInRecycleBin(group, recycleBinUuids)) {
                        action = Action::Deleted;
                    }
                    label = group->name();
                }
                if (label.isEmpty()) {
                    label = groupLeafName(change.group());
                }
                if (label.isEmpty()) {
                    label = QObject::tr("(Untitled group)");
                }
            } else {
                const Entry* entry =
                    (action != Action::Deleted && root && !uuid.isNull()) ? root->findEntryByUuid(uuid) : nullptr;
                if (entry) {
                    if (isMoved && (entry->isRecycled() || isInRecycleBin(entry->group(), recycleBinUuids))) {
                        action = Action::Deleted;
                    }
                    label = entry->title();
                }
                if (label.isEmpty()) {
                    label = change.title();
                }
                if (label.isEmpty()) {
                    label = QObject::tr("(Untitled entry)");
                }
            }

            if (!uuid.isNull()) {
                const auto existing =
                    std::find_if(out.begin(), out.end(), [&uuid](const ClassicBridge::SyncChange& item) {
                        return item.uuid == uuid;
                    });
                if (existing != out.end()) {
                    if (existing->direction != direction) {
                        existing->direction = Direction::Both;
                    }
                    if (action == Action::Deleted) {
                        existing->action = Action::Deleted;
                    } else if (existing->action != Action::Added && existing->action != Action::Deleted) {
                        existing->action = action;
                    }
                    if (!label.isEmpty()) {
                        existing->label = label;
                    }
                    continue;
                }
            }

            ClassicBridge::SyncChange item;
            item.action = action;
            item.direction = direction;
            item.isGroup = isGroup;
            item.label = label;
            item.uuid = uuid;
            out.append(item);
        }
    }
} // namespace

namespace ClassicBridge
{
    QDialog* createApplicationSettingsDialog(QWidget* parent,
                                             std::function<void()> onSettingsApplied,
                                             std::function<void(const QString&)> onRestartRequested
#ifdef KPXC_FEATURE_FDOSECRETS
                                             ,
                                             FdoSecretsPlugin* fdoSecretsPlugin
#endif
    )
    {
        auto* dialog = new QDialog(parent);
        dialog->setObjectName(QStringLiteral("classicAppSettingsDialog"));
        dialog->setAttribute(Qt::WA_DeleteOnClose);
        dialog->setWindowTitle(QObject::tr("Application Settings"));
        dialog->resize(920, 660);
        QObject::connect(dialog, &QDialog::finished, dialog, &QObject::deleteLater);

        auto* layout = new QVBoxLayout(dialog);
        layout->setContentsMargins(0, 0, 0, 0);

        auto* widget = new ApplicationSettingsWidget(dialog);
#ifdef KPXC_FEATURE_SSHAGENT
        widget->addSettingsPage(new AgentSettingsPage());
#endif
        widget->addSettingsPage(new BridgeKeeShareSettingsPage());
#ifdef KPXC_FEATURE_FDOSECRETS
        if (fdoSecretsPlugin) {
            widget->addSettingsPage(new BridgeFdoSecretsSettingsPage(fdoSecretsPlugin));
        }
#endif
        widget->loadSettings();
        layout->addWidget(widget);

        QObject::connect(widget, &ApplicationSettingsWidget::accepted, dialog, [dialog, onSettingsApplied] {
            if (config()->hasAccessError()) {
                return;
            }
            if (onSettingsApplied) {
                onSettingsApplied();
            }
            dialog->accept();
        });
        QObject::connect(widget, &ApplicationSettingsWidget::settingsReset, dialog, [onSettingsApplied] {
            if (onSettingsApplied) {
                onSettingsApplied();
            }
        });
        QObject::connect(widget,
                         &ApplicationSettingsWidget::restartRequested,
                         parent,
                         [parent, onRestartRequested](const QString& message) {
                             QTimer::singleShot(0, parent, [onRestartRequested, message] {
                                 if (onRestartRequested) {
                                     onRestartRequested(message);
                                 }
                             });
                         });
        QObject::connect(widget, &ApplicationSettingsWidget::rejected, dialog, &QDialog::reject);
        return dialog;
    }

    QDialog* createDatabaseSettingsDialog(QWidget* parent,
                                          const QSharedPointer<Database>& db,
                                          int initialPage,
                                          int securityTab,
                                          std::function<void(bool)> onFinished)
    {
        if (!db) {
            return nullptr;
        }
        auto* dialog = new QDialog(parent);
        dialog->setAttribute(Qt::WA_DeleteOnClose);
        dialog->setWindowTitle(QObject::tr("Database Settings"));
        dialog->resize(940, 680);
        QObject::connect(dialog, &QDialog::finished, dialog, &QObject::deleteLater);

        auto* layout = new QVBoxLayout(dialog);
        layout->setContentsMargins(0, 0, 0, 0);

        auto* settings = new DatabaseSettingsDialog(dialog);
        settings->enableSftpSync();
        settings->load(db);
        if (initialPage == 1) {
            settings->showDatabaseKeySettings(securityTab);
        } else if (initialPage == 2) {
            settings->showRemoteSettings();
        }
        layout->addWidget(settings);

        QObject::connect(settings, &DatabaseSettingsDialog::editFinished, dialog, [dialog, onFinished](bool accepted) {
            if (onFinished) {
                onFinished(accepted);
            }
            if (accepted) {
                dialog->accept();
            } else {
                dialog->reject();
            }
        });
        return dialog;
    }

    QDialog* createReportsDialog(QWidget* parent, const QSharedPointer<Database>& db, std::function<void()> onFinished)
    {
        if (!db) {
            return nullptr;
        }
        auto* dialog = new QDialog(parent);
        dialog->setAttribute(Qt::WA_DeleteOnClose);
        dialog->setWindowTitle(QObject::tr("Database Reports"));
        dialog->resize(960, 680);
        QObject::connect(dialog, &QDialog::finished, dialog, &QObject::deleteLater);

        auto* layout = new QVBoxLayout(dialog);
        layout->setContentsMargins(0, 0, 0, 0);

        auto* reports = new ReportsDialog(dialog);
        reports->load(db);
        layout->addWidget(reports);

        QObject::connect(reports, &ReportsDialog::editFinished, dialog, &QDialog::accept);
        if (onFinished) {
            QObject::connect(dialog, &QDialog::finished, dialog, [onFinished](int) { onFinished(); });
        }
        return dialog;
    }

    QSharedPointer<Database> runNewDatabaseWizard(QWidget* parent)
    {
        NewDatabaseWizard wizard(parent);
        if (wizard.exec() != QDialog::Accepted) {
            return {};
        }

        auto db = wizard.takeDatabase();
        if (!db || !db->key() || !db->kdf()) {
            MessageBox::critical(parent,
                                 QObject::tr("Database creation error"),
                                 QObject::tr("The created database has no key or KDF, refusing to save it."));
            return {};
        }
        return db;
    }

    QSharedPointer<Database> runImportWizard(QWidget* parent)
    {
        ImportWizard wizard(parent);
        if (wizard.exec() != QDialog::Accepted) {
            return {};
        }

        auto db = wizard.database();
        if (!db) {
            return {};
        }

        if (wizard.importIntoType() == ImportWizard::TEMPORARY_DATABASE) {
            db->markAsModified();
            return db;
        }

        auto newDb = runNewDatabaseWizard(parent);
        if (!newDb) {
            return {};
        }

        Merger merger(db.data(), newDb.data());
        merger.setSkipDatabaseCustomData(true);
        merger.merge();
        if (merger.hasError()) {
            MessageBox::warning(parent,
                                QObject::tr("Import failed"),
                                QObject::tr("Unable to import database: %1").arg(merger.lastError()));
            return {};
        }
        newDb->rootGroup()->setName(db->rootGroup()->name());
        newDb->rootGroup()->setNotes(db->rootGroup()->notes());
        newDb->markAsModified();
        return newDb;
    }

    QStringList remoteSyncProfileNames(const QSharedPointer<Database>& db)
    {
        if (!db) {
            return {};
        }
        RemoteSettings settings(db);
        const auto params = settings.getAllRemoteParams();
        const auto cleanup = qScopeGuard([&params] { qDeleteAll(params); });
        QStringList names;
        names.reserve(params.size());
        for (const auto* item : params) {
            if (item && !item->name.isEmpty()) {
                names.append(item->name);
            }
        }
        std::sort(names.begin(), names.end(), [](const QString& a, const QString& b) {
            return QString::compare(a, b, Qt::CaseInsensitive) < 0;
        });
        return names;
    }

    QList<RemoteTargetInfo> remoteSyncTargets(const QSharedPointer<Database>& db)
    {
        if (!db) {
            return {};
        }
        RemoteSettings settings(db);
        const auto params = settings.getAllRemoteParams();
        const auto cleanup = qScopeGuard([&params] { qDeleteAll(params); });
        QList<RemoteTargetInfo> targets;
        targets.reserve(params.size());
        for (const auto* item : params) {
            if (item && !item->name.isEmpty()) {
                RemoteTargetInfo info;
                info.name = item->name;
                info.transport = item->effectiveTransport();
                info.useSftp = item->usesDirectSsh();
                info.canDownload = item->usesDirectSsh() || !item->downloadCommand.isEmpty();
                info.approval = RemoteSyncState::approvalFor(*item, db);
                targets.append(info);
            }
        }
        std::sort(targets.begin(), targets.end(), [](const RemoteTargetInfo& a, const RemoteTargetInfo& b) {
            return QString::compare(a.name, b.name, Qt::CaseInsensitive) < 0;
        });
        return targets;
    }

    std::optional<RemoteParams> remoteSyncTargetParams(const QSharedPointer<Database>& db, const QString& profileName)
    {
        if (!db || profileName.isEmpty()) {
            return std::nullopt;
        }
        RemoteSettings settings(db);
        const auto params = settings.getAllRemoteParams();
        const auto cleanup = qScopeGuard([&params] { qDeleteAll(params); });
        const auto* target = settings.getRemoteParams(profileName);
        if (!target) {
            return std::nullopt;
        }
        return *target;
    }

    QString remoteSyncApproval(const QSharedPointer<Database>& db, const QString& profileName)
    {
        RemoteSettings settings(db);
        const auto params = settings.getAllRemoteParams();
        const auto cleanup = qScopeGuard([&params] { qDeleteAll(params); });
        const auto* target = settings.getRemoteParams(profileName);
        return target ? RemoteSyncState::approvalFor(*target, db) : QString();
    }

    QSharedPointer<Database> promptUnlockDatabase(QWidget* parent, const QString& filePath, const QString& title)
    {
        if (filePath.isEmpty()) {
            return {};
        }
        QDialog dialog(parent);
        dialog.setObjectName(QStringLiteral("classicUnlockDialog"));
        dialog.setWindowTitle(title.isEmpty() ? QObject::tr("Unlock database") : title);
        dialog.resize(620, 460);

        auto* layout = new QVBoxLayout(&dialog);
        layout->setContentsMargins(0, 0, 0, 0);
        auto* openWidget = new DatabaseOpenWidget(&dialog);
        openWidget->load(filePath);
        layout->addWidget(openWidget);

        QSharedPointer<Database> unlockedDb;
        QObject::connect(openWidget, &DatabaseOpenWidget::dialogFinished, &dialog, [&](bool accepted) {
            if (accepted) {
                unlockedDb = openWidget->database();
                dialog.accept();
            } else {
                dialog.reject();
            }
        });

        if (dialog.exec() != QDialog::Accepted) {
            openWidget->clearForms();
            return {};
        }
        return unlockedDb;
    }

    RemoteSyncResult syncWithRemote(QWidget* parent,
                                    const QSharedPointer<Database>& db,
                                    const QString& profileName,
                                    std::function<bool(QString*)> saveLocalDb,
                                    std::function<void(const QString&)> onProgress,
                                    std::function<bool()> isSessionValid,
                                    const std::optional<AutomaticSync>& automatic)
    {
        RemoteSyncResult result;
        // Every stage below can run a nested event loop, during which the vault may lock.
        const auto sessionEnded = [&result, &isSessionValid] {
            if (!isSessionValid || isSessionValid()) {
                return false;
            }
            result.canceled = true;
            result.errorMessage = QObject::tr("The database was locked during Remote Sync.");
            return true;
        };
        if (!db) {
            result.errorMessage = QObject::tr("No current database.");
            return result;
        }

        RemoteSettings settings(db);
        const auto allParams = settings.getAllRemoteParams();
        const auto paramsCleanup = qScopeGuard([&allParams] { qDeleteAll(allParams); });
        const auto* params = settings.getRemoteParams(profileName);
        if (!params) {
            result.errorMessage = QObject::tr("Remote Sync profile '%1' was not found.").arg(profileName);
            return result;
        }
        const RemoteTransport transport = params->effectiveTransport();
        const bool directSsh = transport != RemoteTransport::CustomCommand;
        const bool useSyncServer = transport == RemoteTransport::KeepasswmServer;
#ifndef KPXC_FEATURE_SSHAGENT
        if (directSsh) {
            result.errorMessage = QObject::tr("This build cannot connect to an SSH sync server.");
            return result;
        }
#endif
        if (!directSsh && params->downloadCommand.isEmpty() && params->uploadCommand.isEmpty()) {
            result.errorMessage = QObject::tr("Remote Sync did not contain any download or upload commands.");
            return result;
        }

        bool forwardSshAgent = false;
        if (!directSsh) {
            bool approvalCanceled = false;
            if (!RemoteSyncState::ensureCustomCommandApproved(
                    parent, db, *params, !automatic.has_value(), &approvalCanceled, &forwardSshAgent)) {
                result.canceled = approvalCanceled;
                result.problem = automatic ? SyncProblem::NeedsUser : SyncProblem::None;
                result.errorMessage =
                    approvalCanceled ? QObject::tr("Custom Remote Sync command was not approved.")
                                     : QObject::tr("Custom Remote Sync command requires approval on this computer.");
                return result;
            }
            if (sessionEnded()) {
                return result;
            }
        }

        const auto progress = [&onProgress](const QString& stage) {
            if (onProgress) {
                onProgress(stage);
            }
        };
        // True if this file is still the one that the last sync left on this computer
        const auto localUnchanged = [&db, &automatic] {
            return automatic && !automatic->localSha256.isEmpty() && !db->isModified()
                   && RemoteSyncState::computeFileSha256(db->filePath()) == automatic->localSha256;
        };
        const auto postponed = [&result, &automatic] {
            if (!automatic || !automatic->mayMerge || automatic->mayMerge()) {
                return false;
            }
            result.problem = SyncProblem::Postponed;
            return true;
        };
        RemoteHandler remoteHandler(parent);
        remoteHandler.setForwardSshAgent(forwardSshAgent);

        if (!directSsh && params->downloadCommand.isEmpty()) {
            if (localUnchanged()) {
                result.success = true;
                return result;
            }
            if (postponed()) {
                return result;
            }
            if (db->filePath().isEmpty() || db->isModified()) {
                QString saveError;
                if (saveLocalDb && !saveLocalDb(&saveError)) {
                    result.errorMessage = QObject::tr("Error while saving local database: %1").arg(saveError);
                    return result;
                }
                // Before the upload, because the user can save more changes meanwhile
                result.savedLocalSha256 = RemoteSyncState::computeFileSha256(db->filePath());
            }
            if (db->filePath().isEmpty()) {
                result.errorMessage = QObject::tr("Save the database to a file before uploading.");
                return result;
            }
            progress(QObject::tr("Uploading…"));
            if (sessionEnded()) {
                return result;
            }
            const auto ul = remoteHandler.upload(db->filePath(), params);
            if (!ul.success) {
                result.errorMessage = ul.errorMessage;
                return result;
            }
            result.uploaded = true;
            result.remoteChanged = true;
            result.success = true;
            return result;
        }

        QStringList tempFiles;
        const auto tempCleanup = qScopeGuard([&tempFiles] {
            for (const auto& file : asConst(tempFiles)) {
                RemoteHandler::removeDownload(file);
            }
        });

        const bool tryLightStat =
            (transport == RemoteTransport::Sftp && automatic && automatic->allowStatSkip
             && automatic->cachedRemoteStat.valid && localUnchanged())
            || (useSyncServer && automatic && localUnchanged() && !automatic->serverSha256.isEmpty());
        if (!tryLightStat) {
            progress(QObject::tr("Downloading…"));
        }
        if (sessionEnded()) {
            return result;
        }
        QString remotePath;
#ifdef KPXC_FEATURE_SSHAGENT
        QTemporaryDir sftpDir;
        int sftpFileCount = 0;
        const auto nextSftpFile = [&] {
            return sftpDir.filePath(QStringLiteral("RemoteDatabase-%1.kdbx").arg(++sftpFileCount));
        };
        std::unique_ptr<SftpConnection> sftp;
        std::unique_ptr<SyncServerConnection> syncServer;
        const auto noteSftpProblem = [&result, &sftp] {
            if (sftp->isServerUnreachable()) {
                result.problem = SyncProblem::ServerUnreachable;
            } else if (sftp->isFileMissing()) {
                result.problem = SyncProblem::ServerFileMissing;
            } else if (sftp->needsConfirmation()) {
                result.problem = SyncProblem::NeedsUser;
            } else if (sftp->isAuthFailed()) {
                result.problem = SyncProblem::AuthFailed;
            }
        };
        const auto noteSyncServerProblem = [&result, &syncServer] {
            if (syncServer->isServerUnreachable()) {
                result.problem = SyncProblem::ServerUnreachable;
            } else if (syncServer->isFileMissing()) {
                result.problem = SyncProblem::ServerFileMissing;
            } else if (syncServer->needsConfirmation()) {
                result.problem = SyncProblem::NeedsUser;
            } else if (syncServer->isAuthFailed()) {
                result.problem = SyncProblem::AuthFailed;
            }
        };
        if (useSyncServer) {
            if (!sftpDir.isValid()) {
                result.errorMessage = QObject::tr("Unable to create a temporary folder for the download.");
                return result;
            }
            result.errorMessage = SyncServerConnection::missingSetting(*params);
            if (!result.errorMessage.isEmpty()) {
                return result;
            }
            syncServer = std::make_unique<SyncServerConnection>(*params);
            const bool opened = syncServer->open(parent, db, &result.errorMessage, isSessionValid, !automatic);
            if (sessionEnded()) {
                return result;
            }
            if (!opened) {
                noteSyncServerProblem();
                return result;
            }
            SyncServerConnection::StatResult remoteStat;
            if (!syncServer->stat(&remoteStat, &result.errorMessage)) {
                if (sessionEnded()) {
                    return result;
                }
                noteSyncServerProblem();
                return result;
            }
            if (sessionEnded()) {
                return result;
            }
            if (!remoteStat.exists) {
                if (automatic) {
                    result.problem = SyncProblem::ServerFileMissing;
                    result.errorMessage =
                        QObject::tr("The vault \"%1\" does not exist on %2.").arg(params->sftpPath, params->sftpHost);
                    return result;
                }
                if (db->filePath().isEmpty() || db->isModified()) {
                    QString saveError;
                    if (saveLocalDb && !saveLocalDb(&saveError)) {
                        result.errorMessage = QObject::tr("Error while saving local database: %1").arg(saveError);
                        return result;
                    }
                    result.savedLocalSha256 = RemoteSyncState::computeFileSha256(db->filePath());
                }
                if (db->filePath().isEmpty()) {
                    result.errorMessage = QObject::tr("Save the database to a file before uploading.");
                    return result;
                }
                progress(QObject::tr("Uploading…"));
                if (sessionEnded()) {
                    return result;
                }
                const auto created = syncServer->put(db->filePath(), std::nullopt, &result.errorMessage);
                if (sessionEnded()) {
                    return result;
                }
                if (created == SyncServerConnection::ReplaceResult::Replaced) {
                    result.uploaded = true;
                    result.remoteChanged = true;
                    result.serverSha256 = syncServer->lastServerSha256Hex();
                    result.remoteStat = syncServer->lastRemoteStat();
                    result.success = true;
                    return result;
                }
                if (created == SyncServerConnection::ReplaceResult::Failed) {
                    noteSyncServerProblem();
                    return result;
                }
                // Another client created the vault simultaneously; fall through to download and merge.
            } else if (automatic && localUnchanged() && !automatic->serverSha256.isEmpty()
                       && remoteStat.sha256Hex == automatic->serverSha256) {
                result.remoteStat = remoteStat.stat;
                result.statUnchanged = true;
                result.serverSha256 = remoteStat.sha256Hex;
                result.success = true;
                return result;
            }
            progress(QObject::tr("Downloading…"));
            if (sessionEnded()) {
                return result;
            }
            remotePath = nextSftpFile();
            if (!syncServer->get(remotePath, &result.errorMessage)) {
                if (sessionEnded()) {
                    return result;
                }
                noteSyncServerProblem();
                return result;
            }
        } else if (transport == RemoteTransport::Sftp) {
            if (!sftpDir.isValid()) {
                result.errorMessage = QObject::tr("Unable to create a temporary folder for the download.");
                return result;
            }
            result.errorMessage = SftpConnection::missingSetting(*params);
            if (!result.errorMessage.isEmpty()) {
                return result;
            }
            sftp = std::make_unique<SftpConnection>(*params);
            const bool opened = sftp->open(parent, db, &result.errorMessage, isSessionValid, !automatic);
            if (sessionEnded()) {
                return result;
            }
            if (!opened) {
                noteSftpProblem();
                return result;
            }
            if (tryLightStat) {
                ContinuousSyncPolicy::RemoteFileStat currentStat;
                if (!sftp->stat(&currentStat, &result.errorMessage)) {
                    if (sessionEnded()) {
                        return result;
                    }
                    noteSftpProblem();
                    return result;
                }
                if (sessionEnded()) {
                    return result;
                }
                if (ContinuousSyncPolicy::shouldSkipDownload(automatic->cachedRemoteStat,
                                                             currentStat,
                                                             !localUnchanged(),
                                                             automatic->lastFullSyncMs,
                                                             automatic->nowMs,
                                                             automatic->policyConfig)) {
                    result.remoteStat = currentStat;
                    result.statUnchanged = true;
                    result.serverSha256 = automatic->serverSha256;
                    result.success = true;
                    return result;
                }
                progress(QObject::tr("Downloading…"));
                if (sessionEnded()) {
                    return result;
                }
            }
            remotePath = nextSftpFile();
            if (!sftp->download(remotePath, &result.errorMessage)) {
                if (sessionEnded()) {
                    return result;
                }
                noteSftpProblem();
                return result;
            }
        } else
#endif
        {
            const auto dl = remoteHandler.download(params);
            if (!dl.success) {
                result.errorMessage = dl.errorMessage;
                return result;
            }
            remotePath = dl.filePath;
            tempFiles << remotePath;
        }
        result.downloaded = true;

        // Another device can change the server copy at any time. Then merge again with the newer copy.
        constexpr int MaxAttempts = 5;
        const bool canUpload = directSsh || !params->uploadCommand.isEmpty();
        QList<ClassicBridge::SyncChange> pulledChanges;
        QSharedPointer<const CompositeKey> fallbackRemoteKey;
        bool confirmedKeySync = false;
        for (int attempt = 0; attempt < MaxAttempts; ++attempt) {
            if (sessionEnded()) {
                return result;
            }
            const auto downloadedSha256 = RemoteSyncState::computeFileSha256(remotePath);
            if (downloadedSha256.isEmpty()) {
                // Without it, a change on the server would go unnoticed
                result.errorMessage = QObject::tr("Could not read the downloaded database %1.").arg(remotePath);
                return result;
            }
            result.serverSha256 = downloadedSha256;

            if (localUnchanged() && downloadedSha256 == automatic->serverSha256) {
#ifdef KPXC_FEATURE_SSHAGENT
                if (syncServer) {
                    result.remoteStat = syncServer->lastRemoteStat();
                } else if (sftp) {
                    result.remoteStat = sftp->lastRemoteStat();
                }
#endif
                result.success = true;
                return result;
            }

            QString openError;
            auto remoteDb = QSharedPointer<Database>::create();
            bool openedWithDifferentKey = false;
            if (!remoteDb->open(remotePath, db->key(), &openError)) {
                if (fallbackRemoteKey && remoteDb->open(remotePath, fallbackRemoteKey, &openError)) {
                    openedWithDifferentKey = true;
                } else {
                    if (automatic) {
                        result.problem = SyncProblem::NeedsUser;
                        result.errorMessage =
                            QObject::tr("The database on the server could not be opened with the key of "
                                        "this database. Sync yourself to unlock it.\n%1")
                                .arg(openError);
                        return result;
                    }
                    remoteDb = promptUnlockDatabase(parent, remotePath, QObject::tr("Unlock remote database"));
                    if (!remoteDb) {
                        result.canceled = true;
                        result.errorMessage = QObject::tr("Remote database unlock canceled.");
                        return result;
                    }
                    fallbackRemoteKey = remoteDb->key();
                    openedWithDifferentKey = true;
                }
            }
            if (sessionEnded()) {
                return result;
            }
            remoteDb->markAsTemporaryDatabase();

            const auto keyDecision = Merger::planMasterKeySync(db.data(), remoteDb.data(), openedWithDifferentKey);
            if (keyDecision != Merger::MasterKeySyncDecision::KeepSame && !confirmedKeySync) {
                if (automatic) {
                    result.problem = SyncProblem::NeedsUser;
                    result.errorMessage =
                        QObject::tr("The database on the server uses a different master key. Sync yourself to "
                                    "confirm updating it.");
                    return result;
                }
                const bool updatingRemote = (keyDecision == Merger::MasterKeySyncDecision::UseLocal);
                const QString text =
                    updatingRemote
                        ? QObject::tr("This database and the remote server copy use different master keys.\n\n"
                                      "Continuing will replace the master key on the remote server copy with "
                                      "the master key of this local database. Other devices will need the new "
                                      "master key to open the server copy.")
                        : QObject::tr("This database and the remote server copy use different master keys.\n\n"
                                      "Continuing will replace the master key of this local database with "
                                      "the master key from the remote server copy.");
                QMessageBox msgBox(QMessageBox::Warning,
                                   QObject::tr("Update master key?"),
                                   text,
                                   QMessageBox::Ok | QMessageBox::Cancel,
                                   parent);
                msgBox.setTextFormat(Qt::PlainText);
                msgBox.setDefaultButton(QMessageBox::Cancel);
                const bool acceptedKeyUpdate = (msgBox.exec() == QMessageBox::Ok);
                if (sessionEnded() || postponed()) {
                    return result;
                }
                if (!acceptedKeyUpdate) {
                    result.canceled = true;
                    result.errorMessage = QObject::tr("Master key update canceled.");
                    return result;
                }
                confirmedKeySync = true;
            }

            progress(QObject::tr("Merging…"));
            // Nothing may run an event loop between this check and the merge
            if (sessionEnded() || postponed()) {
                return result;
            }
            QSet<QUuid> groupUuids;
            collectGroupUuids(db->rootGroup(), groupUuids);
            collectGroupUuids(remoteDb->rootGroup(), groupUuids);
            QSet<QUuid> recycleBinUuids;
            if (const auto* bin = db->metadata()->recycleBin();
                bin && bin != db->rootGroup() && !bin->uuid().isNull()) {
                recycleBinUuids.insert(bin->uuid());
            }
            if (const auto* bin = remoteDb->metadata()->recycleBin(); bin && bin != remoteDb->rootGroup()
                                                                      && !bin->uuid().isNull()
                                                                      && bin->uuid() != db->rootGroup()->uuid()) {
                recycleBinUuids.insert(bin->uuid());
            }
            QSet<QUuid> localNewerEntries;
            QSet<QUuid> remoteNewerEntries;
            collectEntryNewerSides(db->rootGroup(), remoteDb->rootGroup(), localNewerEntries, remoteNewerEntries);

            const auto shadowPre =
                MergeShadowCheck::capturePreMerge(db.data(), remoteDb.data(), MergeShadowCheck::SyncMode::Synchronize);

            Merger localToRemote(db.data(), remoteDb.data());
            Merger remoteToLocal(remoteDb.data(), db.data());
            localToRemote.setSyncMerge(true);
            remoteToLocal.setSyncMerge(true);
            localToRemote.setForcedMergeMode(Group::Synchronize);
            remoteToLocal.setForcedMergeMode(Group::Synchronize);
            const auto remoteChanges = localToRemote.merge();
            if (localToRemote.hasError()) {
                result.errorMessage = QObject::tr("Sync merge failed: %1").arg(localToRemote.lastError());
                return result;
            }
            const auto localChanges = remoteToLocal.merge();
            if (remoteToLocal.hasError()) {
                result.errorMessage = QObject::tr("Sync merge failed: %1").arg(remoteToLocal.lastError());
                return result;
            }
            bool localKeyUpdated = false;
            bool remoteKeyUpdated = false;
            QString keySyncError;
            if (!Merger::synchronizeMasterKeys(db.data(),
                                               remoteDb.data(),
                                               openedWithDifferentKey,
                                               localKeyUpdated,
                                               remoteKeyUpdated,
                                               &keySyncError)) {
                result.errorMessage = QObject::tr("Sync key update failed: %1").arg(keySyncError);
                return result;
            }
            result.localKeyUpdated |= localKeyUpdated;
            result.remoteKeyUpdated |= remoteKeyUpdated;
            // Step 8 side-by-side shadow check: C++ Merger stays authoritative; Rust plan is only compared.
            const auto shadowResult = MergeShadowCheck::runShadowCheck(shadowPre, db.data(), remoteDb.data());
            const bool remoteChanged = !remoteChanges.isEmpty() || remoteKeyUpdated;
            const bool localChanged = !localChanges.isEmpty() || localKeyUpdated;
            result.localChanged |= localChanged;
            collectSafeSyncChanges(localChanges,
                                   SyncChange::Direction::Pulled,
                                   groupUuids,
                                   recycleBinUuids,
                                   localNewerEntries,
                                   db.data(),
                                   pulledChanges);
            result.changes = pulledChanges;

            QString saveError;
            if (localChanged || remoteChanged || db->isModified()) {
                const bool modified = db->isModified();
                if (saveLocalDb && !saveLocalDb(&saveError)) {
                    result.errorMessage = QObject::tr("Error while saving local database: %1").arg(saveError);
                    return result;
                }
                // Before the upload, because the user can save more changes meanwhile
                if (modified) {
                    result.savedLocalSha256 = RemoteSyncState::computeFileSha256(db->filePath());
                }
                if (sessionEnded()) {
                    return result;
                }
            }
            if (!remoteChanged || !canUpload) {
                // The server already has everything, or this target only downloads
                if (MergeShadowCheck::shouldRecordSyncResult(shadowResult, localChanged || remoteChanged)) {
                    MergeShadowCheck::recordSyncResult(shadowResult);
                }
                result.serverSha256 = downloadedSha256;
#ifdef KPXC_FEATURE_SSHAGENT
                if (syncServer) {
                    result.remoteStat = syncServer->lastRemoteStat();
                } else if (sftp) {
                    result.remoteStat = sftp->lastRemoteStat();
                }
#endif
                result.remoteChanged = false;
                result.success = true;
                return result;
            }
            if (!remoteDb->save(Database::Atomic, {}, &saveError)) {
                result.errorMessage =
                    QObject::tr("Error while saving remote database %1: %2").arg(remotePath, saveError);
                return result;
            }

            progress(QObject::tr("Uploading…"));
            if (sessionEnded()) {
                return result;
            }
            QString currentPath;
#ifdef KPXC_FEATURE_SSHAGENT
            if (syncServer) {
                const auto replaced =
                    syncServer->put(remotePath, QByteArray::fromHex(downloadedSha256.toLatin1()), &result.errorMessage);
                if (replaced == SyncServerConnection::ReplaceResult::Failed) {
                    if (sessionEnded()) {
                        return result;
                    }
                    noteSyncServerProblem();
                    return result;
                }
                result.uploaded = (replaced == SyncServerConnection::ReplaceResult::Replaced);
                if (!result.uploaded && attempt + 1 < MaxAttempts) {
                    // Server rejected CAS with conflict; download the winning vault on the same session and re-merge.
                    currentPath = nextSftpFile();
                    if (!syncServer->get(currentPath, &result.errorMessage)) {
                        if (sessionEnded()) {
                            return result;
                        }
                        noteSyncServerProblem();
                        return result;
                    }
                }
            } else if (sftp) {
                currentPath = nextSftpFile();
                const auto replaced = sftp->replace(
                    remotePath, QByteArray::fromHex(downloadedSha256.toLatin1()), currentPath, &result.errorMessage);
                if (replaced == SftpConnection::ReplaceResult::Failed) {
                    if (sessionEnded()) {
                        return result;
                    }
                    noteSftpProblem();
                    return result;
                }
                result.uploaded = replaced == SftpConnection::ReplaceResult::Replaced;
            } else
#endif
            {
                // These commands cannot check and replace in one step, so check right before the upload
                const auto current = remoteHandler.download(params);
                if (!current.success) {
                    result.errorMessage = current.errorMessage;
                    return result;
                }
                currentPath = current.filePath;
                tempFiles << currentPath;
                if (sessionEnded()) {
                    return result;
                }
                if (RemoteSyncState::computeFileSha256(currentPath) == downloadedSha256) {
                    const auto ul = remoteHandler.upload(remotePath, params);
                    if (!ul.success) {
                        result.errorMessage = ul.errorMessage;
                        return result;
                    }
                    result.uploaded = true;
                }
            }
            if (result.uploaded) {
                if (MergeShadowCheck::shouldRecordSyncResult(shadowResult, localChanged || remoteChanged)) {
                    MergeShadowCheck::recordSyncResult(shadowResult);
                }
                collectSafeSyncChanges(remoteChanges,
                                       SyncChange::Direction::Pushed,
                                       groupUuids,
                                       recycleBinUuids,
                                       remoteNewerEntries,
                                       db.data(),
                                       result.changes);
#ifdef KPXC_FEATURE_SSHAGENT
                if (syncServer) {
                    const QString authoritativeSha = syncServer->lastServerSha256Hex();
                    result.serverSha256 =
                        authoritativeSha.isEmpty() ? RemoteSyncState::computeFileSha256(remotePath) : authoritativeSha;
                    result.remoteStat = syncServer->lastRemoteStat();
                } else {
                    result.serverSha256 = RemoteSyncState::computeFileSha256(remotePath);
                    if (sftp) {
                        result.remoteStat = sftp->lastRemoteStat();
                    }
                }
#else
                result.serverSha256 = RemoteSyncState::computeFileSha256(remotePath);
#endif
                result.remoteChanged = true;
                result.success = true;
                return result;
            }
            remotePath = currentPath;
            if (attempt + 1 < MaxAttempts) {
                // Randomize retry spacing so two devices uploading simultaneously do not collide in lockstep.
                const int backoffMs = static_cast<int>(randomGen()->randomUIntRange(150, 601));
                QEventLoop loop;
                if (auto* app = QCoreApplication::instance()) {
                    QObject::connect(app, &QCoreApplication::aboutToQuit, &loop, &QEventLoop::quit);
                }
                QTimer::singleShot(backoffMs, &loop, &QEventLoop::quit);
                loop.exec();
                if (sessionEnded()) {
                    return result;
                }
            }
        }

        if (!remotePath.isEmpty()) {
            const QString latestServerSha256 = RemoteSyncState::computeFileSha256(remotePath);
            if (!latestServerSha256.isEmpty()) {
                result.serverSha256 = latestServerSha256;
            }
        }
#ifdef KPXC_FEATURE_SSHAGENT
        else if (syncServer && !syncServer->lastServerSha256Hex().isEmpty()) {
            result.serverSha256 = syncServer->lastServerSha256Hex();
        }
#endif
        result.problem = SyncProblem::ConcurrentChange;
        result.errorMessage = QObject::tr("The database on the server kept changing during the sync. "
                                          "Your changes are saved on this computer. Sync again to upload them.");
        return result;
    }

    bool mergeDatabaseFromFile(QWidget* parent,
                               const QSharedPointer<Database>& db,
                               const QString& filePath,
                               bool* changed,
                               QString* message)
    {
        if (changed) {
            *changed = false;
        }
        if (message) {
            message->clear();
        }
        if (!db) {
            if (message) {
                *message = QObject::tr("No current database.");
            }
            return false;
        }

        QString chosenPath = filePath;
        if (chosenPath.isEmpty()) {
            chosenPath = fileDialog()->getOpenFileName(
                parent,
                QObject::tr("Select KeePass database to merge"),
                FileDialog::getLastDir(QStringLiteral("database")),
                QStringLiteral("%1 (*.kdbx);;%2 (*)").arg(QObject::tr("KeePass 2 database"), QObject::tr("All files")));
            if (chosenPath.isEmpty()) {
                return false;
            }
            FileDialog::saveLastDir(QStringLiteral("database"), chosenPath, true);
        }

        auto srcDb = QSharedPointer<Database>::create();
        QString openError;
        if (!srcDb->open(chosenPath, db->key(), &openError)) {
            srcDb = promptUnlockDatabase(parent, chosenPath, QObject::tr("Unlock database to merge"));
            if (!srcDb) {
                return false;
            }
        }

        QPointer<MergeDialog> mergeDialog = new MergeDialog(srcDb, db, parent);
        bool mergedChanges = false;
        bool mergeCompleted = false;
        QObject::connect(mergeDialog, &MergeDialog::databaseMerged, mergeDialog, [&](bool dbChanged) {
            mergedChanges = dbChanged;
            mergeCompleted = true;
        });

        const int mergeRc = mergeDialog->exec();
        const QString mergeError = mergeDialog ? mergeDialog->errorMessage() : QString();
        if (mergeDialog) {
            mergeDialog->close();
        }
        if (!mergeError.isEmpty()) {
            if (message) {
                *message = QObject::tr("Unable to merge databases: %1").arg(mergeError);
            }
            return false;
        }
        if (!db->isInitialized() || (mergeRc != QDialog::Accepted && !mergeCompleted)) {
            return false;
        }
        if (changed) {
            *changed = mergedChanges;
        }
        if (message) {
            *message = mergedChanges ? QObject::tr("Successfully merged the selected database.")
                                     : QObject::tr("No changes were made by the merge operation.");
        }
        return true;
    }

#ifdef KPXC_FEATURE_BROWSER
    void importPasskey(QWidget* parent, QSharedPointer<Database> db, Entry* entry)
    {
        if (!db) {
            return;
        }
        PasskeyImporter importer(parent);
        importer.importPasskey(db, entry);
    }
#endif

    bool exportDatabaseCsv(QWidget* parent, const QSharedPointer<Database>& db, QString* error)
    {
        if (error) {
            error->clear();
        }
        if (!db || !db->isInitialized() || !confirmPlaintextExport(parent) || !db->isInitialized()) {
            return false;
        }

        const auto fileName = fileDialog()->getSaveFileName(parent,
                                                            QObject::tr("Export database to CSV file"),
                                                            FileDialog::getLastDir(QStringLiteral("csv")),
                                                            QStringLiteral("%1 (*.csv)").arg(QObject::tr("CSV file")));
        if (fileName.isEmpty() || !db->isInitialized()) {
            return false;
        }

        FileDialog::saveLastDir(QStringLiteral("csv"), fileName, true);
        QSaveFile saveFile(fileName);
        saveFile.setDirectWriteFallback(!config()->get(Config::UseAtomicSaves).toBool());
        if (!saveFile.open(QIODevice::WriteOnly)) {
            if (error) {
                *error = QObject::tr("Writing the CSV file failed: %1").arg(saveFile.errorString());
            }
            return false;
        }
        saveFile.setPermissions(QFileDevice::ReadOwner | QFileDevice::WriteOwner);

        CsvExporter csvExporter;
        if (!csvExporter.exportDatabase(&saveFile, db)) {
            saveFile.cancelWriting();
            if (error) {
                *error = QObject::tr("Writing the CSV file failed: %1").arg(csvExporter.errorString());
            }
            return false;
        }
        if (!saveFile.commit()) {
            if (error) {
                *error = QObject::tr("Writing the CSV file failed: %1").arg(saveFile.errorString());
            }
            return false;
        }
        QFile::setPermissions(fileName, QFileDevice::ReadOwner | QFileDevice::WriteOwner);
        return true;
    }

    QDialog*
    exportDatabaseHtml(QWidget* parent, const QSharedPointer<Database>& db, std::function<void(const QString&)> onError)
    {
        if (!db || !db->isInitialized()) {
            return nullptr;
        }
        auto* exportDialog = new ExportDialog(db, parent);
        exportDialog->setObjectName(QStringLiteral("classicHtmlExportDialog"));
        if (onError) {
            QObject::connect(exportDialog, &ExportDialog::exportFailed, exportDialog, [onError](const QString& reason) {
                onError(reason);
            });
        }
        exportDialog->open();
        return exportDialog;
    }

    bool exportDatabaseXml(QWidget* parent, const QSharedPointer<Database>& db, QString* error)
    {
        if (error) {
            error->clear();
        }
        if (!db || !db->isInitialized() || !confirmPlaintextExport(parent) || !db->isInitialized()) {
            return false;
        }

        const auto fileName = fileDialog()->getSaveFileName(parent,
                                                            QObject::tr("Export database to XML file"),
                                                            FileDialog::getLastDir(QStringLiteral("xml")),
                                                            QStringLiteral("%1 (*.xml)").arg(QObject::tr("XML file")));
        if (fileName.isEmpty() || !db->isInitialized()) {
            return false;
        }

        FileDialog::saveLastDir(QStringLiteral("xml"), fileName, true);
        QByteArray xmlData;
        const auto scrubXml = qScopeGuard([&xmlData] {
            if (!xmlData.isEmpty()) {
                Botan::secure_scrub_memory(xmlData.data(), static_cast<size_t>(xmlData.size()));
                xmlData.clear();
            }
        });

        QString extractError;
        if (!db->extract(xmlData, &extractError)) {
            if (error) {
                *error = QObject::tr("Writing the XML file failed: %1").arg(extractError);
            }
            return false;
        }

        QSaveFile saveFile(fileName);
        saveFile.setDirectWriteFallback(!config()->get(Config::UseAtomicSaves).toBool());
        if (!saveFile.open(QIODevice::WriteOnly)) {
            if (error) {
                *error = QObject::tr("Writing the XML file failed: %1").arg(saveFile.errorString());
            }
            return false;
        }
        saveFile.setPermissions(QFileDevice::ReadOwner | QFileDevice::WriteOwner);

        if (saveFile.write(xmlData) != xmlData.size()) {
            const QString writeErr = saveFile.errorString();
            saveFile.cancelWriting();
            if (error) {
                *error = QObject::tr("Writing the XML file failed: %1").arg(writeErr);
            }
            return false;
        }
        if (!saveFile.commit()) {
            if (error) {
                *error = QObject::tr("Writing the XML file failed: %1").arg(saveFile.errorString());
            }
            return false;
        }
        QFile::setPermissions(fileName, QFileDevice::ReadOwner | QFileDevice::WriteOwner);
        return true;
    }

    QDialog* createAboutDialog(QWidget* parent)
    {
        auto* dialog = new AboutDialog(parent);
        dialog->setAttribute(Qt::WA_DeleteOnClose);
        return dialog;
    }

#ifdef KPXC_FEATURE_NETWORK
    bool downloadFaviconsForEntries(QWidget* parent,
                                    const QSharedPointer<Database>& db,
                                    const QList<Entry*>& entries,
                                    std::function<void()> onFinished,
                                    bool force)
    {
        if (!db || entries.isEmpty()) {
            return false;
        }
        auto* dlg = new IconDownloaderDialog(parent);
        dlg->setAttribute(Qt::WA_DeleteOnClose);
        if (onFinished) {
            QObject::connect(dlg, &QDialog::finished, dlg, [onFinished](int) { onFinished(); });
        }
        dlg->downloadFavicons(db, entries, force);
        if (!dlg->isVisible()) {
            dlg->deleteLater();
            return false;
        }
        return true;
    }
#endif

#ifdef KPXC_FEATURE_UPDATES
    QDialog* showUpdateCheckDialog(QWidget* parent)
    {
        updateCheck()->checkForUpdates(true);
        auto* dialog = new UpdateCheckDialog(parent);
        dialog->setObjectName(QStringLiteral("updateCheckDialog"));
        dialog->show();
        return dialog;
    }
#endif
} // namespace ClassicBridge
