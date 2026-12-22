/*
 *  Copyright (C) 2017 Toni Spets <toni.spets@iki.fi>
 *  Copyright (C) 2017 KeePassXC Team <team@keepassxc.org>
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

#include "AgentSettingsWidget.h"
#include "SSHAgent.h"
#include "core/Config.h"
#include "ui_AgentSettingsWidget.h"

#include <QApplication>
#include <QClipboard>
#include <QPointer>
#include <QTimer>

AgentSettingsWidget::AgentSettingsWidget(QWidget* parent)
    : QWidget(parent)
    , m_ui(new Ui::AgentSettingsWidget())
{
    m_ui->setupUi(this);
#ifndef Q_OS_WIN
    m_ui->usePageantRadioButton->setVisible(false);
    m_ui->useOpenSSHRadioButton->setVisible(false);
    m_ui->useBothRadioButton->setVisible(false);
    connect(m_ui->useManagedAgentCheckBox, &QCheckBox::toggled, this, &AgentSettingsWidget::toggleSettingsEnabled);
    connect(m_ui->copyManagedAgentConfigButton, &QPushButton::clicked, this, [this] {
        const QString snippet =
            QStringLiteral("Host *\n    IdentityAgent \"%1\"\n").arg(sshAgent()->managedIdentityAgentConfigValue());
        if (auto* cb = QApplication::clipboard()) {
            cb->setText(snippet);
        }
        m_ui->copyManagedAgentConfigButton->setText(tr("Copied"));
        const QPointer<QPushButton> btn(m_ui->copyManagedAgentConfigButton);
        QTimer::singleShot(1500, this, [btn] {
            if (btn) {
                btn->setText(tr("Copy"));
            }
        });
    });
#else
    m_ui->sshAuthSockWidget->setVisible(false);
    m_ui->useManagedAgentCheckBox->setVisible(false);
    m_ui->managedAgentWidget->setVisible(false);
#endif
    m_ui->sshAuthSockMessageWidget->setVisible(sshAgent()->isEnabled());
    m_ui->sshAuthSockMessageWidget->setCloseButtonVisible(false);
    m_ui->sshAuthSockMessageWidget->setAutoHideTimeout(-1);
    connect(m_ui->enableSSHAgentCheckBox, SIGNAL(toggled(bool)), SLOT(toggleSettingsEnabled()));
}

AgentSettingsWidget::~AgentSettingsWidget()
{
}

void AgentSettingsWidget::loadSettings()
{
    auto sshAgentEnabled = sshAgent()->isEnabled();

    m_ui->enableSSHAgentCheckBox->setChecked(sshAgentEnabled);
    m_ui->enableSSHAgentCheckBox->setEnabled(!config()->isManaged(Config::SSHAgent_Enabled));
#ifdef Q_OS_WIN
    m_ui->usePageantRadioButton->setChecked(sshAgent()->usePageant());
    m_ui->useOpenSSHRadioButton->setChecked(sshAgent()->useOpenSSH());
    m_ui->useBothRadioButton->setChecked(sshAgent()->usePageant() && sshAgent()->useOpenSSH());
    sshAgentEnabled = sshAgentEnabled && (sshAgent()->usePageant() || sshAgent()->useOpenSSH());
#else
    const bool managedAgent = sshAgent()->useManagedAgent();
    m_ui->useManagedAgentCheckBox->setChecked(managedAgent);
    m_ui->managedAgentConfigEdit->setText(
        QStringLiteral("IdentityAgent \"%1\"").arg(sshAgent()->managedIdentityAgentConfigValue()));

    const auto sshAuthSock = managedAgent ? sshAgent()->managedSocketPath() : sshAgent()->socketPath(false);
    const auto sshAuthSockOverride = sshAgent()->authSockOverride();
    m_ui->sshAuthSockLabel->setText(sshAuthSock.isEmpty() ? tr("(empty)") : sshAuthSock);
    m_ui->sshAuthSockOverrideEdit->setText(sshAuthSockOverride);
    const auto sshSecurityKeyProvider = sshAgent()->securityKeyProvider(false);
    const auto sshSecurityKeyProviderOverride = sshAgent()->securityKeyProviderOverride();
    m_ui->sshSecurityKeyProviderLabel->setText(sshSecurityKeyProvider.isEmpty() ? tr("(empty)")
                                                                                : sshSecurityKeyProvider);
    m_ui->sshSecurityKeyProviderOverrideEdit->setText(sshSecurityKeyProviderOverride);
#endif

    m_ui->sshAuthSockMessageWidget->setVisible(sshAgentEnabled);

    if (sshAgentEnabled) {
#ifndef Q_OS_WIN
        if (!managedAgent && sshAuthSock.isEmpty() && sshAuthSockOverride.isEmpty()) {
            m_ui->sshAuthSockMessageWidget->showMessage(
                tr("No SSH Agent socket available. Either make sure SSH_AUTH_SOCK environment variable exists or set "
                   "an override."),
                MessageWidget::Warning);
            toggleSettingsEnabled();
            return;
        }
        if (managedAgent && !sshAgent()->ensureManagedAgentRunning()) {
            m_ui->sshAuthSockMessageWidget->showMessage(sshAgent()->errorString(), MessageWidget::Error);
            toggleSettingsEnabled();
            return;
        }
#endif
        QList<QSharedPointer<OpenSSHKey>> keys;
        if (sshAgent()->listIdentities(keys)) {
#ifndef Q_OS_WIN
            m_ui->sshAuthSockMessageWidget->showMessage(managedAgent ? tr("KeePassXC-managed SSH Agent is running!")
                                                                     : tr("SSH Agent connection is working!"),
                                                        MessageWidget::Positive);
#else
            m_ui->sshAuthSockMessageWidget->showMessage(tr("SSH Agent connection is working!"),
                                                        MessageWidget::Positive);
#endif
        } else {
            m_ui->sshAuthSockMessageWidget->showMessage(sshAgent()->errorString(), MessageWidget::Error);
        }
    }

    toggleSettingsEnabled();
}

void AgentSettingsWidget::saveSettings()
{
    auto sshAuthSockOverride = m_ui->sshAuthSockOverrideEdit->text().trimmed();
    sshAgent()->setAuthSockOverride(sshAuthSockOverride);
    auto sshSecurityKeyProviderOverride = m_ui->sshSecurityKeyProviderOverrideEdit->text().trimmed();
    sshAgent()->setSecurityKeyProviderOverride(sshSecurityKeyProviderOverride);
    const bool enableChecked = m_ui->enableSSHAgentCheckBox->isChecked();
#ifdef Q_OS_WIN
    sshAgent()->setUsePageant(m_ui->usePageantRadioButton->isChecked() || m_ui->useBothRadioButton->isChecked());
    sshAgent()->setUseOpenSSH(m_ui->useOpenSSHRadioButton->isChecked() || m_ui->useBothRadioButton->isChecked());
    sshAgent()->setEnabled(enableChecked);
#else
    const bool managedChecked = m_ui->useManagedAgentCheckBox->isChecked();
    if (!enableChecked) {
        sshAgent()->setEnabled(false);
        sshAgent()->setUseManagedAgent(managedChecked);
    } else if (!sshAgent()->isEnabled()) {
        sshAgent()->setUseManagedAgent(managedChecked);
        sshAgent()->setEnabled(true);
    } else if (managedChecked != sshAgent()->useManagedAgent()) {
        sshAgent()->setUseManagedAgent(managedChecked);
    }
#endif
}

void AgentSettingsWidget::toggleSettingsEnabled()
{
    const bool enabled = m_ui->enableSSHAgentCheckBox->isChecked();
    m_ui->agentConfigPageBody->setEnabled(enabled);
#ifndef Q_OS_WIN
    const bool managed = m_ui->useManagedAgentCheckBox->isChecked();
    m_ui->managedAgentWidget->setVisible(managed);
    m_ui->sshAuthSockOverrideLabel->setEnabled(enabled && !managed);
    m_ui->sshAuthSockOverrideEdit->setEnabled(enabled && !managed);

    const QString previewSock = managed ? sshAgent()->managedSocketPath() : sshAgent()->socketPath(false);
    m_ui->sshAuthSockLabel->setText(previewSock.isEmpty() ? tr("(empty)") : previewSock);
    if (enabled && managed && !sshAgent()->isManagedAgentRunning()) {
        m_ui->sshAuthSockMessageWidget->setVisible(true);
        m_ui->sshAuthSockMessageWidget->showMessage(tr("Click OK to start the KeePassXC-managed SSH Agent."),
                                                    MessageWidget::Information);
    }
#endif
}
