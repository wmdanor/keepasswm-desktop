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

#include "QuickUnlockDialog.h"
#include "ModernTheme.h"

#include "gui/Icons.h"
#include "gui/osutils/OSUtils.h"
#include "keys/ChallengeResponseKey.h"

#include <QAction>
#include <QApplication>
#include <QCheckBox>
#include <QCloseEvent>
#include <QComboBox>
#include <QCursor>
#include <QDir>
#include <QFileDialog>
#include <QFileInfo>
#include <QFontMetrics>
#include <QFrame>
#include <QHBoxLayout>
#include <QKeyEvent>
#include <QLabel>
#include <QLayout>
#include <QLineEdit>
#include <QProgressBar>
#include <QPushButton>
#include <QScreen>
#include <QSignalBlocker>
#include <QSizePolicy>
#include <QStyle>
#include <QTimer>
#include <QVBoxLayout>

#include <algorithm>

QuickUnlockDialog::QuickUnlockDialog(bool allowScreenCapture, QWidget* parent)
    : QDialog(parent)
    , m_allowScreenCapture(allowScreenCapture)
{
    setObjectName(QStringLiteral("modernQuickUnlockDialog"));
    setAttribute(Qt::WA_DeleteOnClose);
    setAttribute(Qt::WA_X11BypassTransientForHint);
    setWindowFlags((windowFlags() | Qt::Dialog | Qt::WindowStaysOnTopHint) & ~Qt::WindowContextHelpButtonHint);
    setWindowTitle(tr("Unlock for Auto-Type — KeePassWM"));
    setWindowIcon(icons()->applicationIcon());
    setMinimumWidth(450);
    setMaximumWidth(560);

    auto* outerLayout = new QVBoxLayout(this);
    outerLayout->setContentsMargins(14, 14, 14, 14);
    outerLayout->setSpacing(10);

    auto* card = new QFrame(this);
    card->setObjectName(QStringLiteral("quickUnlockCard"));
    auto* cardLayout = new QVBoxLayout(card);
    cardLayout->setContentsMargins(16, 14, 16, 14);
    cardLayout->setSpacing(10);

    // Header row: vault lock icon + title / db name + Open App button
    auto* headerRow = new QHBoxLayout();
    headerRow->setSpacing(10);

    auto* iconLabel = new QLabel(card);
    iconLabel->setPixmap(icons()->icon(QStringLiteral("database-lock")).pixmap(22, 22));
    iconLabel->setFixedSize(24, 24);
    iconLabel->setAlignment(Qt::AlignCenter);
    headerRow->addWidget(iconLabel, 0, Qt::AlignTop);

    auto* titleBox = new QVBoxLayout();
    titleBox->setContentsMargins(0, 0, 0, 0);
    titleBox->setSpacing(2);

    m_titleLabel = new QLabel(tr("Unlock to Auto-Type"), card);
    m_titleLabel->setObjectName(QStringLiteral("quickUnlockTitle"));
    m_titleLabel->setTextFormat(Qt::PlainText);
    m_titleLabel->setWordWrap(true);
    titleBox->addWidget(m_titleLabel);

    m_dbLabel = new QLabel(card);
    m_dbLabel->setObjectName(QStringLiteral("quickUnlockDbLabel"));
    m_dbLabel->setTextFormat(Qt::PlainText);
    titleBox->addWidget(m_dbLabel);

    headerRow->addLayout(titleBox, 1);

    m_openAppButton = new QPushButton(tr("Open App"), card);
    m_openAppButton->setObjectName(QStringLiteral("quickUnlockOpenAppButton"));
    m_openAppButton->setProperty("role", QStringLiteral("subtleAction"));
    m_openAppButton->setAutoDefault(false);
    m_openAppButton->setToolTip(tr("Open the full KeePassWM window instead"));
    headerRow->addWidget(m_openAppButton, 0, Qt::AlignTop);

    cardLayout->addLayout(headerRow);

    // Context subtitle
    m_subtitleLabel = new QLabel(card);
    m_subtitleLabel->setObjectName(QStringLiteral("quickUnlockSubtitleLabel"));
    m_subtitleLabel->setTextFormat(Qt::PlainText);
    m_subtitleLabel->setWordWrap(true);
    m_subtitleLabel->hide();
    cardLayout->addWidget(m_subtitleLabel);

    // Password input with eye toggle action
    m_passwordInput = new QLineEdit(card);
    m_passwordInput->setObjectName(QStringLiteral("quickUnlockPasswordInput"));
    m_passwordInput->setEchoMode(QLineEdit::Password);
    m_passwordInput->setFixedHeight(38);
    m_passwordInput->setSizePolicy(QSizePolicy::Expanding, QSizePolicy::Fixed);
    m_passwordInput->setPlaceholderText(tr("Enter master password…"));
    m_togglePasswordAction = m_passwordInput->addAction(icons()->onOffIcon(QStringLiteral("password-show"), false),
                                                        QLineEdit::TrailingPosition);
    m_togglePasswordAction->setCheckable(true);
    m_togglePasswordAction->setToolTip(tr("Show or hide password"));
    cardLayout->addWidget(m_passwordInput);

    // Active extra factor summary + expandable keyfile / YubiKey toggle
    auto* optionsRow = new QHBoxLayout();
    optionsRow->setSpacing(8);

    m_authSummaryLabel = new QLabel(card);
    m_authSummaryLabel->setObjectName(QStringLiteral("quickUnlockAuthSummaryLabel"));
    m_authSummaryLabel->setTextFormat(Qt::PlainText);
    m_authSummaryLabel->setWordWrap(true);
    m_authSummaryLabel->setSizePolicy(QSizePolicy::Expanding, QSizePolicy::Preferred);
    m_authSummaryLabel->hide();
    optionsRow->addWidget(m_authSummaryLabel, 1);

    m_optionsToggle = new QPushButton(tr("Key file / Hardware key"), card);
    m_optionsToggle->setObjectName(QStringLiteral("quickUnlockOptionsToggle"));
    m_optionsToggle->setCheckable(true);
    m_optionsToggle->setAutoDefault(false);
    m_optionsToggle->setProperty("role", QStringLiteral("subtleAction"));
    optionsRow->addWidget(m_optionsToggle, 0, Qt::AlignRight);

    cardLayout->addLayout(optionsRow);

    // Collapsible key file + hardware key section (collapsed by default)
    m_advancedContainer = new QWidget(card);
    m_advancedContainer->setObjectName(QStringLiteral("quickUnlockAdvancedContainer"));
    m_advancedContainer->hide();
    auto* advLayout = new QVBoxLayout(m_advancedContainer);
    advLayout->setContentsMargins(0, 2, 0, 2);
    advLayout->setSpacing(8);

    auto* keyFileCaption = new QLabel(tr("Key file"), m_advancedContainer);
    keyFileCaption->setTextFormat(Qt::PlainText);
    keyFileCaption->setProperty("role", QStringLiteral("fieldLabel"));
    advLayout->addWidget(keyFileCaption);

    auto* keyFileRow = new QHBoxLayout();
    keyFileRow->setSpacing(6);
    m_keyFileInput = new QLineEdit(m_advancedContainer);
    m_keyFileInput->setObjectName(QStringLiteral("quickUnlockKeyFileInput"));
    m_keyFileInput->setFixedHeight(34);
    m_keyFileInput->setPlaceholderText(tr("Optional key file path…"));
    m_keyFileBrowseButton = new QPushButton(tr("Browse…"), m_advancedContainer);
    m_keyFileBrowseButton->setObjectName(QStringLiteral("quickUnlockKeyFileBrowseButton"));
    m_keyFileBrowseButton->setProperty("role", QStringLiteral("subtleAction"));
    m_keyFileBrowseButton->setAutoDefault(false);
    m_keyFileBrowseButton->setFixedHeight(34);
    keyFileRow->addWidget(m_keyFileInput, 1);
    keyFileRow->addWidget(m_keyFileBrowseButton);
    advLayout->addLayout(keyFileRow);

    m_useHardwareKeyCheck = new QCheckBox(tr("Use hardware key (YubiKey)"), m_advancedContainer);
    m_useHardwareKeyCheck->setObjectName(QStringLiteral("quickUnlockUseHardwareKey"));
    m_useHardwareKeyCheck->setEnabled(false);
    advLayout->addWidget(m_useHardwareKeyCheck);

    auto* hwRow = new QHBoxLayout();
    hwRow->setSpacing(6);
    m_hardwareKeyCombo = new QComboBox(m_advancedContainer);
    m_hardwareKeyCombo->setObjectName(QStringLiteral("quickUnlockHardwareKeyCombo"));
    m_hardwareKeyCombo->setFixedHeight(34);
    m_hardwareKeyCombo->addItem(tr("No hardware keys detected"));
    m_hardwareKeyCombo->setEnabled(false);
    m_refreshHardwareKeysButton = new QPushButton(tr("Refresh"), m_advancedContainer);
    m_refreshHardwareKeysButton->setObjectName(QStringLiteral("quickUnlockRefreshHardwareKeys"));
    m_refreshHardwareKeysButton->setProperty("role", QStringLiteral("subtleAction"));
    m_refreshHardwareKeysButton->setAutoDefault(false);
    m_refreshHardwareKeysButton->setFixedHeight(34);
    hwRow->addWidget(m_hardwareKeyCombo, 1);
    hwRow->addWidget(m_refreshHardwareKeysButton);
    advLayout->addLayout(hwRow);

    cardLayout->addWidget(m_advancedContainer);

    m_progressBar = new QProgressBar(card);
    m_progressBar->setObjectName(QStringLiteral("quickUnlockProgressBar"));
    m_progressBar->setRange(0, 0);
    m_progressBar->setTextVisible(false);
    m_progressBar->setFixedHeight(4);
    m_progressBar->hide();
    cardLayout->addWidget(m_progressBar);

    m_statusLabel = new QLabel(card);
    m_statusLabel->setObjectName(QStringLiteral("quickUnlockStatusLabel"));
    m_statusLabel->setTextFormat(Qt::PlainText);
    m_statusLabel->setWordWrap(true);
    m_statusLabel->setProperty("role", QStringLiteral("infoText"));
    m_statusLabel->hide();
    cardLayout->addWidget(m_statusLabel);

    // Footer: hint + Cancel + Unlock
    auto* footerRow = new QHBoxLayout();
    footerRow->setSpacing(8);

    m_hintLabel = new QLabel(tr("Enter unlock · Esc cancel"), card);
    m_hintLabel->setObjectName(QStringLiteral("quickUnlockHintLabel"));
    m_hintLabel->setTextFormat(Qt::PlainText);
    footerRow->addWidget(m_hintLabel);
    footerRow->addStretch(1);

    m_cancelButton = new QPushButton(tr("Cancel"), card);
    m_cancelButton->setObjectName(QStringLiteral("quickUnlockCancelButton"));
    m_cancelButton->setProperty("role", QStringLiteral("subtleAction"));
    m_cancelButton->setAutoDefault(false);
    footerRow->addWidget(m_cancelButton);

    m_submitButton = new QPushButton(tr("Unlock"), card);
    m_submitButton->setObjectName(QStringLiteral("quickUnlockSubmitButton"));
    m_submitButton->setProperty("role", QStringLiteral("primaryAction"));
    m_submitButton->setDefault(false);
    m_submitButton->setAutoDefault(false);
    ModernTheme::lockButtonWidthForLabels(m_submitButton, {tr("Unlock"), tr("Unlocking…")});
    footerRow->addWidget(m_submitButton);

    cardLayout->addLayout(footerRow);
    outerLayout->addWidget(card);

    connect(m_togglePasswordAction, &QAction::toggled, this, [this](bool visible) {
        m_passwordInput->setEchoMode(visible ? QLineEdit::Normal : QLineEdit::Password);
        m_togglePasswordAction->setIcon(icons()->onOffIcon(QStringLiteral("password-show"), visible));
    });
    connect(m_optionsToggle, &QPushButton::toggled, this, [this](bool expanded) {
        m_advancedContainer->setVisible(expanded);
        updateAuthSummary();
        adjustSize();
    });
    connect(m_keyFileInput, &QLineEdit::textChanged, this, [this] { updateAuthSummary(); });
    connect(m_keyFileInput, &QLineEdit::returnPressed, this, &QuickUnlockDialog::submit);
    connect(m_keyFileBrowseButton, &QPushButton::clicked, this, [this] {
        if (m_busy) {
            return;
        }
        const auto startDir = !m_keyFileInput->text().trimmed().isEmpty()
                                  ? QFileInfo(m_keyFileInput->text().trimmed()).absolutePath()
                                  : QFileInfo(m_databasePath).absolutePath();
        const auto path = QFileDialog::getOpenFileName(this, tr("Select key file"), startDir);
        if (!path.isEmpty()) {
            m_keyFileInput->setText(path);
        }
    });
    connect(m_useHardwareKeyCheck, &QCheckBox::toggled, this, [this](bool checked) {
        const bool hasValid = m_hardwareKeyCombo && m_hardwareKeyCombo->currentData().canConvert<YubiKeySlot>();
        m_hardwareKeyUserOverride = true;
        if (checked && hasValid) {
            m_preferredSlot = m_hardwareKeyCombo->currentData().value<YubiKeySlot>();
        } else {
            m_preferredSlot.reset();
        }
        m_hardwareKeyCombo->setEnabled(!m_busy && checked && hasValid);
        updateAuthSummary();
    });
    connect(m_hardwareKeyCombo, &QComboBox::currentIndexChanged, this, [this] {
        if (m_useHardwareKeyCheck && m_useHardwareKeyCheck->isChecked() && m_hardwareKeyCombo
            && m_hardwareKeyCombo->currentData().canConvert<YubiKeySlot>()) {
            m_hardwareKeyUserOverride = true;
            m_preferredSlot = m_hardwareKeyCombo->currentData().value<YubiKeySlot>();
        }
        updateAuthSummary();
    });
    connect(m_refreshHardwareKeysButton, &QPushButton::clicked, this, [this] {
        if (!m_busy) {
            emit refreshHardwareKeysRequested();
        }
    });
    connect(m_openAppButton, &QPushButton::clicked, this, [this] {
        if (!m_busy) {
            m_suppressClearOnHide = false;
            clearSensitiveInputs();
            emit openMainWindowRequested();
        }
    });
    connect(m_passwordInput, &QLineEdit::returnPressed, this, &QuickUnlockDialog::submit);
    connect(m_submitButton, &QPushButton::clicked, this, &QuickUnlockDialog::submit);
    connect(m_cancelButton, &QPushButton::clicked, this, &QuickUnlockDialog::reject);

    applyTheme();
}

QuickUnlockDialog::~QuickUnlockDialog()
{
    clearSensitiveInputs();
}

void QuickUnlockDialog::configure(const QString& databasePath,
                                  const QString& subtitle,
                                  const QString& keyFile,
                                  const YubiKey::KeyMap& hardwareKeys,
                                  const std::optional<YubiKeySlot>& selectedSlot,
                                  bool useHardwareKey)
{
    m_databasePath = databasePath;
    const QFileInfo fi(databasePath);
    const QString fileName = fi.fileName().isEmpty() ? databasePath : fi.fileName();
    const QString elidedName = QFontMetrics(m_dbLabel->font()).elidedText(fileName, Qt::ElideMiddle, 320);
    m_dbLabel->setText(elidedName);
    const QString nativePath = QDir::toNativeSeparators(databasePath);
    m_dbLabel->setToolTip(ModernTheme::plainToolTip(nativePath));

    const QString trimmedSubtitle = subtitle.trimmed();
    m_subtitleLabel->setText(trimmedSubtitle);
    m_subtitleLabel->setVisible(!trimmedSubtitle.isEmpty());

    {
        const QSignalBlocker keyBlock(m_keyFileInput);
        m_keyFileInput->setText(keyFile);
    }

    m_hardwareKeyUserOverride = false;
    std::optional<YubiKeySlot> effectivePreferredSlot;
    if (useHardwareKey) {
        if (selectedSlot) {
            effectivePreferredSlot = selectedSlot;
        } else if (!hardwareKeys.isEmpty()) {
            effectivePreferredSlot = hardwareKeys.firstKey();
        }
    } else if (hardwareKeys.isEmpty()) {
        // Keep a remembered slot pending only until async key detection completes.
        effectivePreferredSlot = selectedSlot;
    }

    m_preferredSlot = effectivePreferredSlot;
    setHardwareKeys(hardwareKeys, effectivePreferredSlot);

    const bool hasValid = m_hardwareKeyCombo && m_hardwareKeyCombo->currentData().canConvert<YubiKeySlot>();
    const bool shouldCheck = useHardwareKey && hasValid && m_useHardwareKeyCheck->isEnabled();
    {
        const QSignalBlocker checkBlock(m_useHardwareKeyCheck);
        const QSignalBlocker comboBlock(m_hardwareKeyCombo);
        m_useHardwareKeyCheck->setChecked(shouldCheck);
        m_hardwareKeyCombo->setEnabled(!m_busy && shouldCheck);
    }

    clearSensitiveInputs();
    setStatus({});
    updateAuthSummary();
    adjustSize();
}

void QuickUnlockDialog::setHardwareKeys(const YubiKey::KeyMap& hardwareKeys,
                                        const std::optional<YubiKeySlot>& preferredSlot)
{
    if (!m_hardwareKeyUserOverride) {
        m_preferredSlot = preferredSlot;
    }

    std::optional<YubiKeySlot> comboSlot;
    if (m_hardwareKeyCombo->currentData().canConvert<YubiKeySlot>()) {
        comboSlot = m_hardwareKeyCombo->currentData().value<YubiKeySlot>();
    }

    const QSignalBlocker comboBlock(m_hardwareKeyCombo);
    const QSignalBlocker checkBlock(m_useHardwareKeyCheck);
    m_hardwareKeyCombo->clear();

    if (hardwareKeys.isEmpty()) {
        m_hardwareKeyCombo->addItem(tr("No hardware keys detected"));
        m_hardwareKeyCombo->setEnabled(false);
        m_useHardwareKeyCheck->setChecked(false);
        m_useHardwareKeyCheck->setEnabled(false);
        updateAuthSummary();
        return;
    }

    int selectIndex = 0;
    int previousComboIndex = -1;
    bool matchedPreferred = false;
    for (auto it = hardwareKeys.cbegin(); it != hardwareKeys.cend(); ++it) {
        m_hardwareKeyCombo->addItem(it.value(), QVariant::fromValue(it.key()));
        const int idx = m_hardwareKeyCombo->count() - 1;
        if (m_preferredSlot && *m_preferredSlot == it.key()) {
            selectIndex = idx;
            matchedPreferred = true;
        }
        if (comboSlot && *comboSlot == it.key()) {
            previousComboIndex = idx;
        }
    }
    if (!matchedPreferred && previousComboIndex >= 0) {
        selectIndex = previousComboIndex;
    }

    const bool shouldEnableCheck = !m_busy;
    const bool shouldCheck = shouldEnableCheck && matchedPreferred;
    m_hardwareKeyCombo->setCurrentIndex(selectIndex);
    m_useHardwareKeyCheck->setEnabled(shouldEnableCheck);
    m_useHardwareKeyCheck->setChecked(shouldCheck);
    m_hardwareKeyCombo->setEnabled(shouldEnableCheck && shouldCheck);
    updateAuthSummary();
}

void QuickUnlockDialog::setBusy(bool busy, const QString& status)
{
    m_busy = busy;
    const bool interactive = !busy;
    const bool hasValidHardware = m_hardwareKeyCombo && m_hardwareKeyCombo->currentData().canConvert<YubiKeySlot>();

    m_passwordInput->setEnabled(interactive);
    m_togglePasswordAction->setEnabled(interactive);
    m_openAppButton->setEnabled(interactive);
    m_optionsToggle->setEnabled(interactive);
    m_keyFileInput->setEnabled(interactive);
    m_keyFileBrowseButton->setEnabled(interactive);
    m_useHardwareKeyCheck->setEnabled(interactive && hasValidHardware);
    m_hardwareKeyCombo->setEnabled(interactive && hasValidHardware && m_useHardwareKeyCheck->isChecked());
    m_refreshHardwareKeysButton->setEnabled(interactive);
    m_cancelButton->setEnabled(interactive);
    m_submitButton->setEnabled(interactive);
    m_submitButton->setText(busy ? tr("Unlocking…") : tr("Unlock"));
    m_progressBar->setVisible(busy);

    if (busy || !status.trimmed().isEmpty()) {
        setStatus(status, false);
    }
    adjustSize();
}

void QuickUnlockDialog::setStatus(const QString& text, bool isError)
{
    const auto trimmed = text.trimmed();
    m_statusLabel->setText(trimmed);
    m_statusLabel->setProperty("role", isError ? QStringLiteral("errorText") : QStringLiteral("infoText"));
    m_statusLabel->style()->unpolish(m_statusLabel);
    m_statusLabel->style()->polish(m_statusLabel);
    m_statusLabel->setVisible(!trimmed.isEmpty());
    m_statusLabel->updateGeometry();
    if (auto* parent = m_statusLabel->parentWidget(); parent && parent->layout()) {
        parent->layout()->invalidate();
        parent->layout()->activate();
    }
}

void QuickUnlockDialog::setError(const QString& error)
{
    setBusy(false);
    setStatus(error.trimmed().isEmpty() ? tr("Unable to unlock database.") : error, true);
    adjustSize();
    focusPasswordInput(true);
}

void QuickUnlockDialog::focusPasswordInput(bool selectAll)
{
    if (!m_passwordInput) {
        return;
    }
    m_passwordInput->setFocus(Qt::ActiveWindowFocusReason);
    if (selectAll && !m_passwordInput->text().isEmpty()) {
        m_passwordInput->selectAll();
    }
}

void QuickUnlockDialog::clearSensitiveInputs()
{
    if (m_passwordInput) {
        m_passwordInput->clear();
        m_passwordInput->setEchoMode(QLineEdit::Password);
    }
    if (m_togglePasswordAction) {
        const QSignalBlocker blocker(m_togglePasswordAction);
        m_togglePasswordAction->setChecked(false);
        m_togglePasswordAction->setIcon(icons()->onOffIcon(QStringLiteral("password-show"), false));
    }
}

void QuickUnlockDialog::reject()
{
    if (m_busy) {
        return;
    }
    clearSensitiveInputs();
    QDialog::reject();
}

void QuickUnlockDialog::keyPressEvent(QKeyEvent* event)
{
    if (event && event->key() == Qt::Key_Escape && m_busy) {
        event->ignore();
        return;
    }
    QDialog::keyPressEvent(event);
}

void QuickUnlockDialog::changeEvent(QEvent* event)
{
    QDialog::changeEvent(event);
    if (event && event->type() == QEvent::ApplicationPaletteChange) {
        applyTheme();
    }
}

void QuickUnlockDialog::showEvent(QShowEvent* event)
{
    QDialog::showEvent(event);
    applyTheme();
    adjustSize();

    auto* screen = QApplication::screenAt(QCursor::pos());
    if (!screen) {
        screen = QApplication::primaryScreen();
    }
    if (screen) {
        const QRect avail = screen->availableGeometry();
        const int maxWidth = std::max(450, std::min(560, avail.width() - 32));
        if (width() > maxWidth) {
            resize(maxWidth, height());
        }
        const int x = avail.left() + (avail.width() - width()) / 2;
        const int y = avail.top() + std::max(32, (avail.height() - height()) / 3);
        move(x, y);
    }

    if (windowHandle()) {
        osUtils->setPreventScreenCapture(windowHandle(), !m_allowScreenCapture);
    }

    focusPasswordInput(!m_passwordInput->text().isEmpty());
    QTimer::singleShot(0, this, [this] {
        if (isVisible()) {
            focusPasswordInput(!m_passwordInput->text().isEmpty());
        }
    });
}

void QuickUnlockDialog::hideEvent(QHideEvent* event)
{
    if (!m_suppressClearOnHide && !m_busy) {
        clearSensitiveInputs();
    }
    QDialog::hideEvent(event);
}

void QuickUnlockDialog::closeEvent(QCloseEvent* event)
{
    if (m_busy) {
        event->ignore();
        return;
    }
    clearSensitiveInputs();
    QDialog::closeEvent(event);
}

void QuickUnlockDialog::applyTheme()
{
    if (m_applyingTheme) {
        return;
    }
    m_applyingTheme = true;
    const auto colors = ModernTheme::colors(QApplication::palette());
    const auto css = ModernTheme::buildStylesheet(colors);
    if (styleSheet() != css) {
        setStyleSheet(css);
    }
    m_applyingTheme = false;
}

void QuickUnlockDialog::updateAuthSummary()
{
    QStringList parts;
    const QString keyFile = m_keyFileInput->text().trimmed();
    if (!keyFile.isEmpty()) {
        const QFileInfo fi(keyFile);
        parts << tr("Key file: %1").arg(fi.fileName().isEmpty() ? keyFile : fi.fileName());
    }
    if (m_useHardwareKeyCheck->isChecked() && m_hardwareKeyCombo->currentData().canConvert<YubiKeySlot>()) {
        parts << m_hardwareKeyCombo->currentText();
    }
    const QString summary = parts.join(QStringLiteral(" · "));
    m_authSummaryLabel->setText(summary);
    m_authSummaryLabel->setVisible(!summary.isEmpty());
}

void QuickUnlockDialog::submit()
{
    if (m_busy) {
        return;
    }
    QSharedPointer<ChallengeResponseKey> crKey;
    if (m_useHardwareKeyCheck->isChecked() && m_hardwareKeyCombo->currentData().canConvert<YubiKeySlot>()) {
        crKey = QSharedPointer<ChallengeResponseKey>::create(m_hardwareKeyCombo->currentData().value<YubiKeySlot>());
    }
    emit unlockRequested(m_passwordInput->text(), m_keyFileInput->text().trimmed(), crKey);
}
