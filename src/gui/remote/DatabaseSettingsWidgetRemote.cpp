/*
 *  Copyright (C) 2025 KeePassXC Team <team@keepassxc.org>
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

#include "DatabaseSettingsWidgetRemote.h"
#include "ui_DatabaseSettingsWidgetRemote.h"

#include "core/Database.h"
#include "core/Entry.h"
#include "core/Global.h"
#include "core/Metadata.h"

#include "RemoteHandler.h"
#include "RemoteSettings.h"
#include "config-keepassx.h"
#ifdef KPXC_FEATURE_SSHAGENT
#include "SftpConnection.h"
#include "SyncServerConnection.h"
#endif
#include "RemoteSyncState.h"
#include "gui/MessageBox.h"

#include <QFile>
#include <QTemporaryDir>

namespace
{
    // Errors can contain text from the server, which must not be shown as HTML
    QString plainText(const QString& text)
    {
        return QStringLiteral("<span>%1</span>").arg(text.toHtmlEscaped().replace('\n', QStringLiteral("<br>")));
    }
} // namespace

DatabaseSettingsWidgetRemote::DatabaseSettingsWidgetRemote(QWidget* parent)
    : DatabaseSettingsWidget(parent)
    , m_remoteSettings(new RemoteSettings(nullptr, this))
    , m_ui(new Ui::DatabaseSettingsWidgetRemote())
{
    m_ui->setupUi(this);
    m_ui->messageWidget->setHidden(true);

    connect(m_ui->saveSettingsButton, &QPushButton::clicked, this, &DatabaseSettingsWidgetRemote::saveCurrentSettings);
    connect(
        m_ui->removeSettingsButton, &QPushButton::clicked, this, &DatabaseSettingsWidgetRemote::removeCurrentSettings);
    connect(m_ui->settingsListWidget,
            &QListWidget::itemSelectionChanged,
            this,
            &DatabaseSettingsWidgetRemote::editCurrentSettings);
    connect(m_ui->testDownloadCommandButton, &QPushButton::clicked, this, &DatabaseSettingsWidgetRemote::testDownload);

    connect(m_ui->testSftpButton, &QPushButton::clicked, this, &DatabaseSettingsWidgetRemote::testSftp);
    connect(m_ui->connectionComboBox,
            &QComboBox::currentIndexChanged,
            this,
            &DatabaseSettingsWidgetRemote::updateConnectionType);
    updateConnectionType();

    m_ui->autoSyncWidget->setVisible(false);
    connect(m_ui->nameLineEdit, &QLineEdit::textChanged, this, [this](const QString& name) {
        // Keep the choices for a new target while its name is typed
        if (m_autoSyncFieldsKnown || m_remoteSettings->getRemoteParams(name)) {
            updateAutoSyncFields();
        }
    });
    connect(m_ui->mainTargetCheckBox, &QCheckBox::toggled, this, [this](bool checked) {
        m_ui->autoSyncCheckBox->setEnabled(checked);
        if (!checked) {
            m_ui->autoSyncCheckBox->setChecked(false);
        }
    });

    auto setModified = [this]() { m_modified = true; };
    connect(m_ui->nameLineEdit, &QLineEdit::textChanged, setModified);
    connect(m_ui->downloadCommand, &QLineEdit::textChanged, setModified);
    connect(m_ui->inputForDownload, &QPlainTextEdit::textChanged, setModified);
    connect(m_ui->downloadTimeoutSec, QOverload<int>::of(&QSpinBox::valueChanged), setModified);
    connect(m_ui->uploadCommand, &QLineEdit::textChanged, setModified);
    connect(m_ui->inputForUpload, &QPlainTextEdit::textChanged, setModified);
    connect(m_ui->uploadTimeoutSec, QOverload<int>::of(&QSpinBox::valueChanged), setModified);
    connect(m_ui->connectionComboBox, &QComboBox::currentIndexChanged, setModified);
    connect(m_ui->sftpHost, &QLineEdit::textChanged, setModified);
    connect(m_ui->sftpPort, &QSpinBox::valueChanged, setModified);
    connect(m_ui->sftpUser, &QLineEdit::textChanged, setModified);
    connect(m_ui->sftpPath, &QLineEdit::textChanged, setModified);
    connect(m_ui->sftpKey, &QComboBox::currentIndexChanged, setModified);
    connect(m_ui->allowSshAgentCheckBox, &QCheckBox::clicked, setModified);
    connect(m_ui->mainTargetCheckBox, &QCheckBox::clicked, setModified);
    connect(m_ui->autoSyncCheckBox, &QCheckBox::clicked, setModified);
}

DatabaseSettingsWidgetRemote::~DatabaseSettingsWidgetRemote() = default;

void DatabaseSettingsWidgetRemote::enableSftp()
{
#ifdef KPXC_FEATURE_SSHAGENT
    m_sftpEnabled = true;
    updateConnectionType();
#endif
}

/**
 * Offer the settings of automatic sync, which only the Modern interface has.
 */
void DatabaseSettingsWidgetRemote::enableAutoSync()
{
    m_autoSyncEnabled = true;
}

// Falls back to the only target, if there is just one
void DatabaseSettingsWidgetRemote::chooseMainTarget(const QString& name)
{
    RemoteSyncState::DatabaseRecord record;
    record.mainTarget = name;
    QStringList names;
    for (const auto* params : m_remoteSettings->getAllRemoteParams()) {
        names << params->name;
    }
    m_mainTarget = RemoteSyncState::mainTarget(record, names);
}

// Shows what applies to the target with the entered name
void DatabaseSettingsWidgetRemote::updateAutoSyncFields()
{
    const auto name = m_ui->nameLineEdit->text();
    const auto* params = m_remoteSettings->getRemoteParams(name);
    m_autoSyncFieldsKnown = params != nullptr;
    const bool isMain = m_remoteSettings->getAllRemoteParams().isEmpty() || (params && name == m_mainTarget);
    m_ui->mainTargetCheckBox->setChecked(isMain);
    // Another target takes over this role when it is chosen
    m_ui->mainTargetCheckBox->setEnabled(!isMain);
    m_ui->autoSyncCheckBox->setEnabled(isMain);
    m_ui->autoSyncCheckBox->setChecked(isMain && params && !m_autoSyncApproval.isEmpty()
                                       && m_autoSyncApproval == RemoteSyncState::approvalFor(*params, m_db));
}

RemoteTransport DatabaseSettingsWidgetRemote::selectedTransport() const
{
    if (!m_sftpEnabled) {
        return RemoteTransport::CustomCommand;
    }
    switch (m_ui->connectionComboBox->currentIndex()) {
    case 0:
        return RemoteTransport::Sftp;
    case 1:
        return RemoteTransport::KeepasswmServer;
    default:
        return RemoteTransport::CustomCommand;
    }
}

bool DatabaseSettingsWidgetRemote::usesDirectSsh() const
{
    return selectedTransport() != RemoteTransport::CustomCommand;
}

void DatabaseSettingsWidgetRemote::updateConnectionType()
{
    const RemoteTransport transport = selectedTransport();
    const bool directSsh = transport != RemoteTransport::CustomCommand;
    m_ui->connectionLabel->setVisible(m_sftpEnabled);
    m_ui->connectionComboBox->setVisible(m_sftpEnabled);
    m_ui->sftpWidget->setVisible(directSsh);
    m_ui->commandTabWidget->setVisible(!directSsh);
#if !defined(Q_OS_WIN)
    m_ui->allowSshAgentCheckBox->setVisible(!directSsh);
#else
    m_ui->allowSshAgentCheckBox->setVisible(false);
#endif
    if (transport == RemoteTransport::KeepasswmServer) {
        m_ui->sftpPathLabel->setText(tr("Vault filename:"));
        m_ui->sftpPath->setPlaceholderText(tr("e.g.: Passwords.kdbx"));
        m_ui->sftpPath->setAccessibleName(tr("Vault filename on the server"));
    } else {
        m_ui->sftpPathLabel->setText(tr("Path:"));
        m_ui->sftpPath->setPlaceholderText(tr("e.g.: /keepass/Passwords.kdbx"));
        m_ui->sftpPath->setAccessibleName(tr("Path of the database on the server"));
    }
}

RemoteParams* DatabaseSettingsWidgetRemote::sftpParams() const
{
    auto* params = new RemoteParams();
    params->name = m_ui->nameLineEdit->text();
    params->transport = selectedTransport();
    params->useSftp = params->usesDirectSsh();
    params->sftpHost = m_ui->sftpHost->text().trimmed();
    params->sftpPort = m_ui->sftpPort->value();
    params->sftpUser = m_ui->sftpUser->text().trimmed();
    params->sftpPath = m_ui->sftpPath->text().trimmed();
    params->sftpKeyEntry = m_ui->sftpKey->currentData().toUuid();
    return params;
}

void DatabaseSettingsWidgetRemote::loadSftpFields(const RemoteParams& params)
{
    m_ui->sftpHost->setText(params.sftpHost);
    m_ui->sftpPort->setValue(params.sftpPort);
    m_ui->sftpUser->setText(params.sftpUser);
    m_ui->sftpPath->setText(params.sftpPath);

    m_ui->sftpKey->clear();
#ifdef KPXC_FEATURE_SSHAGENT
    const auto entries = SftpConnection::keyEntries(m_db);
    m_ui->sftpKey->addItem(entries.isEmpty() ? tr("No entry with an SSH key in this database") : tr("Select an entry…"),
                           QUuid());
    for (const auto* entry : entries) {
        m_ui->sftpKey->addItem(entry->username().isEmpty() ? entry->title()
                                                           : tr("%1 (%2)").arg(entry->title(), entry->username()),
                               entry->uuid());
    }
    m_ui->sftpKey->setCurrentIndex(qMax(0, m_ui->sftpKey->findData(params.sftpKeyEntry)));
#endif
}

void DatabaseSettingsWidgetRemote::initialize()
{
    clearFields();
    m_locallySavedCommands.clear();
    m_sshAgentApprovals.clear();
    m_pendingSshAgentChoice.clear();
    m_remoteSettings->setDatabase(m_db);
    // Without a file there is nothing on this computer that the settings could belong to
    const bool showAutoSync = m_autoSyncEnabled && m_db && !m_db->filePath().isEmpty();
    m_ui->autoSyncWidget->setVisible(showAutoSync);
    if (m_db && !m_db->filePath().isEmpty()) {
        const auto record = RemoteSyncState::loadForDatabase(m_db->filePath());
        m_sshAgentApprovals = record.sshAgentApprovals;
        if (showAutoSync) {
            chooseMainTarget(record.mainTarget);
            m_autoSyncApproval = record.autoSyncApproval;
        }
    }
    updateSettingsList();
    if (m_ui->settingsListWidget->count() > 0) {
        const auto mainItems = m_ui->settingsListWidget->findItems(m_mainTarget, Qt::MatchExactly);
        m_ui->settingsListWidget->setCurrentRow(mainItems.isEmpty() ? 0
                                                                    : m_ui->settingsListWidget->row(mainItems.first()));
        m_ui->removeSettingsButton->setEnabled(true);
    } else {
        m_ui->removeSettingsButton->setDisabled(true);
    }
    if (showAutoSync && !m_autoSyncApproval.isEmpty() && !m_ui->autoSyncCheckBox->isChecked()) {
        m_ui->messageWidget->showMessage(
            tr("Automatic sync is paused, because the sync target changed since you allowed it on this computer. "
               "Check the settings below. Then tick \"Sync automatically\" to allow them, or leave it off, and click "
               "Save below."),
            MessageWidget::Warning,
            MessageWidget::DisableAutoHide);
    }
}

void DatabaseSettingsWidgetRemote::uninitialize()
{
}

bool DatabaseSettingsWidgetRemote::saveSettings()
{
    if (m_modified) {
        auto ans = MessageBox::question(this,
                                        tr("Save Remote Settings"),
                                        tr("You have unsaved changes. Do you want to save them?"),
                                        MessageBox::Save | MessageBox::Discard | MessageBox::Cancel,
                                        MessageBox::Save);
        if (ans == MessageBox::Save) {
            saveCurrentSettings();
            if (m_modified) {
                // Something is missing, and a message says what
                return false;
            }
        } else if (ans == MessageBox::Cancel) {
            return false;
        }
    }

    m_remoteSettings->saveSettings();
    if (m_db && !m_db->filePath().isEmpty()) {
        auto record = RemoteSyncState::loadForDatabase(m_db->filePath());
        bool recordChanged = false;
        if (!m_ui->autoSyncWidget->isHidden()
            && (record.mainTarget != m_mainTarget || record.autoSyncApproval != m_autoSyncApproval)) {
            record.mainTarget = m_mainTarget;
            record.autoSyncApproval = m_autoSyncApproval;
            recordChanged = true;
        }
        for (const auto& savedName : asConst(m_locallySavedCommands)) {
            if (const auto* savedParams = m_remoteSettings->getRemoteParams(savedName)) {
                if (!savedParams->usesDirectSsh()) {
                    const QString hash = RemoteSyncState::approvalFor(*savedParams, m_db);
                    if (!hash.isEmpty() && record.approvedCommands.value(savedName) != hash) {
                        record.approvedCommands.insert(savedName, hash);
                        recordChanged = true;
                    }
                    if (!hash.isEmpty() && m_pendingSshAgentChoice.value(savedName, false)) {
                        if (record.sshAgentApprovals.value(savedName) != hash) {
                            record.sshAgentApprovals.insert(savedName, hash);
                            recordChanged = true;
                        }
                    } else if (record.sshAgentApprovals.remove(savedName) > 0) {
                        recordChanged = true;
                    }
                }
            }
        }
        const auto pruneStale = [&](QMap<QString, QString>& approvals) {
            for (auto it = approvals.begin(); it != approvals.end();) {
                const auto* existing = m_remoteSettings->getRemoteParams(it.key());
                if (!existing || existing->usesDirectSsh()) {
                    it = approvals.erase(it);
                    recordChanged = true;
                } else {
                    ++it;
                }
            }
        };
        pruneStale(record.approvedCommands);
        pruneStale(record.sshAgentApprovals);
        if (recordChanged) {
            RemoteSyncState::saveForDatabase(m_db->filePath(), record);
        }
    }
    return true;
}

void DatabaseSettingsWidgetRemote::saveCurrentSettings()
{
    QString name = m_ui->nameLineEdit->text();
    if (name.isEmpty()) {
        m_ui->messageWidget->showMessage(tr("Name cannot be empty."), MessageWidget::Warning);
        return;
    }
    // Saving replaces the target with this name, so it has to be the selected one
    const auto* selected = m_ui->settingsListWidget->currentItem();
    if (m_remoteSettings->getRemoteParams(name) && (!selected || selected->text() != name)) {
        m_ui->messageWidget->showMessage(tr("Another sync target already has this name."), MessageWidget::Warning);
        return;
    }

    if (usesDirectSsh()) {
#ifdef KPXC_FEATURE_SSHAGENT
        QScopedPointer<RemoteParams> sftp(sftpParams());
        const auto missing = sftp->usesKeepasswmServer() ? SyncServerConnection::missingSetting(*sftp)
                                                         : SftpConnection::missingSetting(*sftp);
        if (!missing.isEmpty()) {
            m_ui->messageWidget->showMessage(missing, MessageWidget::Warning);
            return;
        }
        m_remoteSettings->addRemoteParams(sftp.take());
        m_locallySavedCommands.remove(name);
        m_pendingSshAgentChoice.remove(name);
        finishSaving(name);
#endif
        return;
    }

    auto* params = new RemoteParams();
    params->name = m_ui->nameLineEdit->text();
    params->downloadCommand = m_ui->downloadCommand->text();
    params->downloadInput = m_ui->inputForDownload->toPlainText();
    params->downloadTimeoutMsec = m_ui->downloadTimeoutSec->value() * 1000;
    params->uploadCommand = m_ui->uploadCommand->text();
    params->uploadInput = m_ui->inputForUpload->toPlainText();
    params->uploadTimeoutMsec = m_ui->uploadTimeoutSec->value() * 1000;

    m_remoteSettings->addRemoteParams(params);
    m_locallySavedCommands.insert(name);
    m_pendingSshAgentChoice.insert(name, m_ui->allowSshAgentCheckBox->isChecked());
    finishSaving(name);
}

void DatabaseSettingsWidgetRemote::finishSaving(const QString& name)
{
    if (m_ui->mainTargetCheckBox->isChecked()) {
        m_mainTarget = name;
        m_autoSyncApproval = m_ui->autoSyncCheckBox->isChecked()
                                 ? RemoteSyncState::approvalFor(*m_remoteSettings->getRemoteParams(name), m_db)
                                 : QString();
    } else if (m_mainTarget.isEmpty()) {
        // The approved target is gone
        m_autoSyncApproval.clear();
    }
    updateSettingsList();

    auto item = findItemByName(name);
    m_ui->settingsListWidget->setCurrentItem(item);
    m_ui->removeSettingsButton->setEnabled(true);
    m_modified = false;
}

QListWidgetItem* DatabaseSettingsWidgetRemote::findItemByName(const QString& name)
{
    return m_ui->settingsListWidget->findItems(name, Qt::MatchExactly).first();
}

void DatabaseSettingsWidgetRemote::removeCurrentSettings()
{
    // The name field can hold the name of another target, also of one that is not listed
    const auto* selected = m_ui->settingsListWidget->currentItem();
    if (!selected) {
        return;
    }
    const QString removedName = selected->text();
    m_remoteSettings->removeRemoteParams(removedName);
    m_locallySavedCommands.remove(removedName);
    m_pendingSshAgentChoice.remove(removedName);
    if (removedName == m_mainTarget) {
        m_mainTarget.clear();
        m_autoSyncApproval.clear();
    }
    chooseMainTarget(m_mainTarget);
    updateSettingsList();
    if (m_ui->settingsListWidget->count() > 0) {
        m_ui->settingsListWidget->setCurrentRow(0);
        m_ui->removeSettingsButton->setEnabled(true);
    } else {
        clearFields();
        m_ui->removeSettingsButton->setDisabled(true);
    }
}

void DatabaseSettingsWidgetRemote::editCurrentSettings()
{
    if (!m_ui->settingsListWidget->currentItem()) {
        return;
    }

    QString name = m_ui->settingsListWidget->currentItem()->text();
    auto* params = m_remoteSettings->getRemoteParams(name);
    if (!params) {
        return;
    }

    m_ui->nameLineEdit->setText(params->name);
    switch (params->effectiveTransport()) {
    case RemoteTransport::Sftp:
        m_ui->connectionComboBox->setCurrentIndex(0);
        break;
    case RemoteTransport::KeepasswmServer:
        m_ui->connectionComboBox->setCurrentIndex(1);
        break;
    case RemoteTransport::CustomCommand:
        m_ui->connectionComboBox->setCurrentIndex(2);
        break;
    }
    loadSftpFields(*params);
    m_ui->downloadCommand->setText(params->downloadCommand);
    m_ui->inputForDownload->setPlainText(params->downloadInput);
    m_ui->downloadTimeoutSec->setValue(params->downloadTimeoutMsec / 1000);
    m_ui->uploadCommand->setText(params->uploadCommand);
    m_ui->inputForUpload->setPlainText(params->uploadInput);
    m_ui->uploadTimeoutSec->setValue(params->uploadTimeoutMsec / 1000);
    const bool allowSshAgent =
        m_pendingSshAgentChoice.contains(params->name)
            ? m_pendingSshAgentChoice.value(params->name)
            : (!params->usesDirectSsh() && !m_sshAgentApprovals.value(params->name).isEmpty()
               && m_sshAgentApprovals.value(params->name) == RemoteSyncState::approvalFor(*params, m_db));
    m_ui->allowSshAgentCheckBox->setChecked(allowSshAgent);
    updateAutoSyncFields();
    m_modified = false;
}

void DatabaseSettingsWidgetRemote::updateSettingsList()
{
    m_ui->settingsListWidget->clear();
    for (auto params : m_remoteSettings->getAllRemoteParams()) {
        if (params->usesDirectSsh() && !m_sftpEnabled) {
            continue;
        }
        auto* item = new QListWidgetItem(m_ui->settingsListWidget);
        item->setText(params->name);
        m_ui->settingsListWidget->addItem(item);
    }
}

void DatabaseSettingsWidgetRemote::clearFields()
{
    m_ui->nameLineEdit->setText("");
    m_ui->connectionComboBox->setCurrentIndex(0);
    loadSftpFields({});
    m_ui->downloadCommand->setText("");
    m_ui->inputForDownload->setPlainText("");
    m_ui->downloadTimeoutSec->setValue(10);
    m_ui->uploadCommand->setText("");
    m_ui->inputForUpload->setPlainText("");
    m_ui->uploadTimeoutSec->setValue(10);
    m_ui->allowSshAgentCheckBox->setChecked(false);
    updateAutoSyncFields();
    m_modified = false;
}

void DatabaseSettingsWidgetRemote::testDownload()
{
    QScopedPointer<RemoteParams> params(new RemoteParams());
    params->name = m_ui->nameLineEdit->text();
    params->downloadCommand = m_ui->downloadCommand->text();
    params->downloadInput = m_ui->inputForDownload->toPlainText();
    params->downloadTimeoutMsec = m_ui->downloadTimeoutSec->value() * 1000;
    params->uploadCommand = m_ui->uploadCommand->text();
    params->uploadInput = m_ui->inputForUpload->toPlainText();
    params->uploadTimeoutMsec = m_ui->uploadTimeoutSec->value() * 1000;

    if (params->downloadCommand.isEmpty()) {
        m_ui->messageWidget->showMessage(tr("Download command cannot be empty."), MessageWidget::Warning);
        return;
    }

    const bool requestedSshAgent = m_ui->allowSshAgentCheckBox->isChecked();
    QPointer<DatabaseSettingsWidgetRemote> self(this);
    const auto db = m_db;
    const bool wasApproved =
        db && !db->filePath().isEmpty()
        && RemoteSyncState::isCommandApproved(RemoteSyncState::loadForDatabase(db->filePath()), *params, db);
    bool forwardSshAgent = false;
    if (!RemoteSyncState::ensureCustomCommandApproved(
            this, db, *params, true, nullptr, &forwardSshAgent, requestedSshAgent)) {
        return;
    }
    // The database may have been locked while the approval prompt was open, which closes this window
    if (!self) {
        return;
    }
    if (wasApproved) {
        forwardSshAgent = requestedSshAgent;
    } else {
        m_ui->allowSshAgentCheckBox->setChecked(forwardSshAgent);
        if (!params->name.isEmpty() && db) {
            const QString hash = RemoteSyncState::approvalFor(*params, db);
            if (forwardSshAgent && !hash.isEmpty()) {
                m_sshAgentApprovals.insert(params->name, hash);
            } else {
                m_sshAgentApprovals.remove(params->name);
            }
            if (m_pendingSshAgentChoice.contains(params->name)) {
                const auto* saved = m_remoteSettings->getRemoteParams(params->name);
                if (saved && !saved->usesDirectSsh() && RemoteSyncState::approvalFor(*saved, db) == hash) {
                    m_pendingSshAgentChoice.insert(params->name, forwardSshAgent);
                }
            }
        }
    }

    RemoteHandler remoteHandler;
    remoteHandler.setForwardSshAgent(forwardSshAgent);
    RemoteHandler::RemoteResult result = remoteHandler.download(params.data());
    const auto cleanupDownload = qScopeGuard([filePath = result.filePath] {
        if (!filePath.isEmpty()) {
            RemoteHandler::removeDownload(filePath);
        }
    });
    // The database may have been locked in the meantime, which closes this window
    if (!self) {
        return;
    }
    if (!result.success) {
        m_ui->messageWidget->showMessage(plainText(tr("Download failed with error: %1").arg(result.errorMessage)),
                                         MessageWidget::Error);
        return;
    }

    if (!QFile::exists(result.filePath)) {
        m_ui->messageWidget->showMessage(
            plainText(tr("Download finished, but file %1 could not be found.").arg(result.filePath)),
            MessageWidget::Error);
        return;
    }

    m_ui->messageWidget->showMessage(tr("Download successful."), MessageWidget::Positive);
}

void DatabaseSettingsWidgetRemote::testSftp()
{
#ifdef KPXC_FEATURE_SSHAGENT
    QScopedPointer<RemoteParams> params(sftpParams());
    auto error = params->usesKeepasswmServer() ? SyncServerConnection::missingSetting(*params)
                                               : SftpConnection::missingSetting(*params);
    if (!error.isEmpty()) {
        m_ui->messageWidget->showMessage(error, MessageWidget::Warning);
        return;
    }

    m_ui->testSftpButton->setEnabled(false);
    QPointer<DatabaseSettingsWidgetRemote> self(this);
    const auto db = m_db;
    bool success = false;
    bool vaultExists = true;
    if (params->usesKeepasswmServer()) {
        SyncServerConnection connection(*params);
        SyncServerConnection::StatResult statRes;
        success = connection.open(this, db, &error) && connection.stat(&statRes, &error);
        vaultExists = statRes.exists;
    } else {
        QTemporaryDir tempDir;
        SftpConnection connection(*params);
        success = connection.open(this, db, &error)
                  && connection.download(tempDir.filePath(QStringLiteral("RemoteDatabase.kdbx")), &error);
    }
    // The database may have been locked in the meantime, which closes this window
    if (!self) {
        return;
    }
    m_ui->testSftpButton->setEnabled(true);
    if (success) {
        const QString okMsg =
            vaultExists
                ? tr("The connection works and the database was found.")
                : tr("The connection works. The vault does not exist on the server yet and will be uploaded on first "
                     "sync.");
        m_ui->messageWidget->showMessage(okMsg, MessageWidget::Positive);
    } else {
        m_ui->messageWidget->showMessage(plainText(error), MessageWidget::Error);
    }
#endif
}
