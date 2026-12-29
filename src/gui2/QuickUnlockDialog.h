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

#ifndef KEEPASSXC_QUICKUNLOCKDIALOG_H
#define KEEPASSXC_QUICKUNLOCKDIALOG_H

#include <QDialog>
#include <QSharedPointer>

#include "keys/drivers/YubiKey.h"

#include <optional>

class ChallengeResponseKey;
class QAction;
class QCheckBox;
class QComboBox;
class QLabel;
class QLineEdit;
class QProgressBar;
class QPushButton;

class QuickUnlockDialog final : public QDialog
{
    Q_OBJECT

public:
    explicit QuickUnlockDialog(bool allowScreenCapture, QWidget* parent = nullptr);
    ~QuickUnlockDialog() override;

    void configure(const QString& databasePath,
                   const QString& subtitle,
                   const QString& keyFile,
                   const YubiKey::KeyMap& hardwareKeys,
                   const std::optional<YubiKeySlot>& selectedSlot,
                   bool useHardwareKey);
    void setHardwareKeys(const YubiKey::KeyMap& hardwareKeys, const std::optional<YubiKeySlot>& preferredSlot);
    void setBusy(bool busy, const QString& status = {});
    void setStatus(const QString& text, bool isError = false);
    void setError(const QString& error);
    void focusPasswordInput(bool selectAll = false);
    void clearSensitiveInputs();
    void reject() override;

signals:
    void
    unlockRequested(const QString& password, const QString& keyFile, const QSharedPointer<ChallengeResponseKey>& crKey);
    void refreshHardwareKeysRequested();
    void openMainWindowRequested();

protected:
    void keyPressEvent(QKeyEvent* event) override;
    void changeEvent(QEvent* event) override;
    void showEvent(QShowEvent* event) override;
    void hideEvent(QHideEvent* event) override;
    void closeEvent(QCloseEvent* event) override;

private:
    void applyTheme();
    void updateAuthSummary();
    void submit();

    bool m_allowScreenCapture = false;
    bool m_busy = false;
    bool m_applyingTheme = false;
    bool m_suppressClearOnHide = false;
    bool m_hardwareKeyUserOverride = false;
    QString m_databasePath;
    std::optional<YubiKeySlot> m_preferredSlot;

    QLabel* m_titleLabel = nullptr;
    QLabel* m_dbLabel = nullptr;
    QPushButton* m_openAppButton = nullptr;
    QLabel* m_subtitleLabel = nullptr;
    QLineEdit* m_passwordInput = nullptr;
    QAction* m_togglePasswordAction = nullptr;
    QLabel* m_authSummaryLabel = nullptr;
    QPushButton* m_optionsToggle = nullptr;
    QWidget* m_advancedContainer = nullptr;
    QLineEdit* m_keyFileInput = nullptr;
    QPushButton* m_keyFileBrowseButton = nullptr;
    QCheckBox* m_useHardwareKeyCheck = nullptr;
    QComboBox* m_hardwareKeyCombo = nullptr;
    QPushButton* m_refreshHardwareKeysButton = nullptr;
    QProgressBar* m_progressBar = nullptr;
    QLabel* m_statusLabel = nullptr;
    QLabel* m_hintLabel = nullptr;
    QPushButton* m_cancelButton = nullptr;
    QPushButton* m_submitButton = nullptr;
};

#endif // KEEPASSXC_QUICKUNLOCKDIALOG_H
