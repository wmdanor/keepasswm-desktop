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

#include "PasswordGeneratorPanel.h"

#include "FlowLayout.h"
#include "ModernTheme.h"
#include "core/Config.h"
#include "core/Resources.h"
#include "gui/Clipboard.h"
#include "gui/Icons.h"
#include "gui/MessageBox.h"

#include <QButtonGroup>
#include <QCheckBox>
#include <QComboBox>
#include <QFileDialog>
#include <QFileInfo>
#include <QFontDatabase>
#include <QFormLayout>
#include <QHBoxLayout>
#include <QLabel>
#include <QLineEdit>
#include <QProgressBar>
#include <QPushButton>
#include <QRadioButton>
#include <QShowEvent>
#include <QSignalBlocker>
#include <QSlider>
#include <QSpinBox>
#include <QStackedWidget>
#include <QStyle>
#include <QVBoxLayout>

#include <algorithm>

PasswordGeneratorPanel::PasswordGeneratorPanel(Mode mode, QWidget* parent)
    : QWidget(parent)
    , m_mode(mode)
{
    auto* layout = new QVBoxLayout(this);
    if (mode == Mode::Inline) {
        setProperty("role", QStringLiteral("generatorDrawer"));
        setAttribute(Qt::WA_StyledBackground, true);
        layout->setContentsMargins(12, 10, 12, 12);
    }

    auto* modeRow = new QHBoxLayout;
    m_passwordMode = new QRadioButton(tr("Password"), this);
    m_passphraseMode = new QRadioButton(tr("Passphrase"), this);
    m_passphraseMode->setObjectName(QStringLiteral("generatorPassphraseMode"));
    m_passwordMode->setChecked(true);
    m_passphraseMode->setEnabled(true);
    auto* modeGroup = new QButtonGroup(this);
    modeGroup->addButton(m_passwordMode);
    modeGroup->addButton(m_passphraseMode);
    modeRow->addWidget(m_passwordMode);
    modeRow->addWidget(m_passphraseMode);
    modeRow->addStretch();
    layout->addLayout(modeRow);

    m_preview = new QLineEdit(this);
    m_preview->setObjectName(QStringLiteral("generatorPreview"));
    m_preview->setMinimumWidth(60);
    m_preview->setReadOnly(true);
    m_preview->setFont(QFontDatabase::systemFont(QFontDatabase::FixedFont));
    m_preview->setAccessibleName(tr("Generated password"));
    layout->addWidget(m_preview);

    auto* strengthRow = new QHBoxLayout;
    m_strengthBar = new QProgressBar(this);
    m_strengthBar->setObjectName(QStringLiteral("strengthProgressBar"));
    m_strengthBar->setRange(0, 100);
    m_strengthBar->setTextVisible(false);
    m_strengthBar->setFixedHeight(6);
    m_strengthLabel = new QLabel(this);
    m_strengthLabel->setTextFormat(Qt::PlainText);
    strengthRow->addWidget(m_strengthBar, 1);
    strengthRow->addWidget(m_strengthLabel);
    layout->addLayout(strengthRow);

    m_errorLabel = new QLabel(this);
    m_errorLabel->setProperty("role", QStringLiteral("errorText"));
    m_errorLabel->setTextFormat(Qt::PlainText);
    m_errorLabel->setWordWrap(true);
    m_errorLabel->setVisible(false);
    layout->addWidget(m_errorLabel);

    m_optionPages = new QStackedWidget(this);
    layout->addWidget(m_optionPages);

    const auto defaults = VaultSession::defaultPasswordOptions();

    auto* passwordPage = new QWidget(m_optionPages);
    auto* passwordLayout = new QVBoxLayout(passwordPage);
    passwordLayout->setContentsMargins(0, 0, 0, 0);

    auto* lengthRow = new QHBoxLayout;
    lengthRow->addWidget(new QLabel(tr("Length"), passwordPage));
    m_lengthSlider = new QSlider(Qt::Horizontal, passwordPage);
    m_lengthSlider->setMinimumWidth(40);
    m_lengthSlider->setRange(8, 128);
    m_lengthSlider->setValue(defaults.length);
    m_lengthSpin = new QSpinBox(passwordPage);
    m_lengthSpin->setObjectName(QStringLiteral("generatorLengthSpin"));
    m_lengthSpin->setRange(8, 128);
    m_lengthSpin->setValue(defaults.length);
    lengthRow->addWidget(m_lengthSlider, 1);
    lengthRow->addWidget(m_lengthSpin);
    passwordLayout->addLayout(lengthRow);

    auto* classHost = new QWidget(passwordPage);
    auto* classRow = new FlowLayout(10, 4, classHost);
    classRow->setContentsMargins(0, 0, 0, 0);
    m_lower = new QCheckBox(QStringLiteral("a-z"), classHost);
    m_lower->setChecked(defaults.lower);
    m_upper = new QCheckBox(QStringLiteral("A-Z"), classHost);
    m_upper->setChecked(defaults.upper);
    m_numbers = new QCheckBox(QStringLiteral("0-9"), classHost);
    m_numbers->setChecked(defaults.numbers);
    m_symbols = new QCheckBox(tr("Symbols"), classHost);
    m_symbols->setObjectName(QStringLiteral("generatorSymbols"));
    m_symbols->setChecked(defaults.symbols);
    m_excludeLookAlike = new QCheckBox(tr("Exclude look-alikes"), passwordPage);
    m_excludeLookAlike->setObjectName(QStringLiteral("generatorExcludeLookAlike"));
    m_excludeLookAlike->setChecked(defaults.excludeLookAlike);
    classRow->addWidget(m_lower);
    classRow->addWidget(m_upper);
    classRow->addWidget(m_numbers);
    classRow->addWidget(m_symbols);
    passwordLayout->addWidget(classHost);
    passwordLayout->addWidget(m_excludeLookAlike);
    passwordLayout->addStretch(1);
    m_optionPages->addWidget(passwordPage);

    const auto passphraseDefaults = VaultSession::defaultPassphraseOptions();

    auto* passphrasePage = new QWidget(m_optionPages);
    auto* passphraseForm = new QFormLayout(passphrasePage);
    passphraseForm->setContentsMargins(0, 0, 0, 0);
    passphraseForm->setFieldGrowthPolicy(QFormLayout::AllNonFixedFieldsGrow);
    m_wordCount = new QSpinBox(passphrasePage);
    m_wordCount->setObjectName(QStringLiteral("generatorWordCount"));
    m_wordCount->setRange(4, 20);
    m_wordCount->setValue(passphraseDefaults.wordCount);
    m_separator = new QComboBox(passphrasePage);
    m_separator->setSizeAdjustPolicy(QComboBox::AdjustToMinimumContentsLengthWithIcon);
    m_separator->setMinimumContentsLength(8);
    m_separator->addItem(tr("Hyphen (-)"), QStringLiteral("-"));
    m_separator->addItem(tr("Space"), QStringLiteral(" "));
    m_separator->addItem(tr("Period (.)"), QStringLiteral("."));
    m_separator->addItem(tr("Underscore (_)"), QStringLiteral("_"));
    m_separator->addItem(tr("Comma (,)"), QStringLiteral(","));
    {
        int sepIndex = m_separator->findData(passphraseDefaults.separator);
        if (sepIndex < 0 && !passphraseDefaults.separator.isNull()) {
            const auto label = passphraseDefaults.separator.isEmpty()
                                   ? tr("None")
                                   : tr("Custom (%1)").arg(passphraseDefaults.separator);
            m_separator->addItem(label, passphraseDefaults.separator);
            sepIndex = m_separator->count() - 1;
        }
        if (sepIndex >= 0) {
            m_separator->setCurrentIndex(sepIndex);
        }
    }
    m_wordCase = new QComboBox(passphrasePage);
    m_wordCase->setSizeAdjustPolicy(QComboBox::AdjustToMinimumContentsLengthWithIcon);
    m_wordCase->setMinimumContentsLength(8);
    m_wordCase->addItem(tr("lowercase"), 0);
    m_wordCase->addItem(tr("Title Case"), 1);
    m_wordCase->addItem(tr("UPPERCASE"), 2);
    m_wordCase->addItem(tr("MiXeD Case"), 3);
    if (const int caseIdx = m_wordCase->findData(passphraseDefaults.wordCase); caseIdx >= 0) {
        m_wordCase->setCurrentIndex(caseIdx);
    }

    m_wordListCombo = new QComboBox(passphrasePage);
    m_wordListCombo->setObjectName(QStringLiteral("generatorWordListCombo"));
    m_wordListCombo->setSizeAdjustPolicy(QComboBox::AdjustToMinimumContentsLengthWithIcon);
    m_wordListCombo->setMinimumContentsLength(mode == Mode::Inline ? 8 : 18);
    m_wordListCombo->setSizePolicy(QSizePolicy::Expanding, QSizePolicy::Fixed);
    m_addWordListButton = new QPushButton(tr("Add…"), passphrasePage);
    m_addWordListButton->setObjectName(QStringLiteral("generatorAddWordList"));
    m_addWordListButton->setProperty("role", QStringLiteral("subtleAction"));
    m_addWordListButton->setAutoDefault(false);
    m_removeWordListButton = new QPushButton(tr("Remove"), passphrasePage);
    m_removeWordListButton->setObjectName(QStringLiteral("generatorRemoveWordList"));
    m_removeWordListButton->setProperty("role", QStringLiteral("subtleAction"));
    m_removeWordListButton->setAutoDefault(false);
    m_initialWordList = passphraseDefaults.wordList;

    passphraseForm->addRow(tr("Words"), m_wordCount);
    passphraseForm->addRow(tr("Separator"), m_separator);
    passphraseForm->addRow(tr("Case"), m_wordCase);
    if (mode == Mode::Inline) {
        auto* wordListHost = new QWidget(passphrasePage);
        auto* wordListCol = new QVBoxLayout(wordListHost);
        wordListCol->setContentsMargins(0, 0, 0, 0);
        wordListCol->setSpacing(6);
        wordListCol->addWidget(m_wordListCombo);
        auto* wordListButtons = new QHBoxLayout;
        wordListButtons->setContentsMargins(0, 0, 0, 0);
        wordListButtons->setSpacing(6);
        wordListButtons->addWidget(m_addWordListButton);
        wordListButtons->addWidget(m_removeWordListButton);
        wordListButtons->addStretch();
        wordListCol->addLayout(wordListButtons);
        passphraseForm->addRow(tr("Word list"), wordListHost);
    } else {
        auto* wordListRow = new QHBoxLayout;
        wordListRow->setSpacing(6);
        wordListRow->addWidget(m_wordListCombo, 1);
        wordListRow->addWidget(m_addWordListButton);
        wordListRow->addWidget(m_removeWordListButton);
        passphraseForm->addRow(tr("Word list"), wordListRow);
    }
    m_optionPages->addWidget(passphrasePage);
    if (mode == Mode::Inline) {
        const auto syncOptionPagePolicies = [this](int currentIndex) {
            for (int i = 0; i < m_optionPages->count(); ++i) {
                if (auto* page = m_optionPages->widget(i)) {
                    const auto policy = (i == currentIndex) ? QSizePolicy::Preferred : QSizePolicy::Ignored;
                    page->setSizePolicy(policy, policy);
                }
            }
            m_optionPages->updateGeometry();
        };
        syncOptionPagePolicies(m_optionPages->currentIndex());
        connect(m_optionPages, &QStackedWidget::currentChanged, this, syncOptionPagePolicies);
    }

    auto* regenerateButton = new QPushButton(tr("Regenerate"), this);
    regenerateButton->setObjectName(QStringLiteral("generatorRegenerate"));
    regenerateButton->setProperty("role", QStringLiteral("subtleAction"));
    regenerateButton->setAutoDefault(false);
    regenerateButton->setIcon(icons()->icon(QStringLiteral("refresh")));
    m_copyButton = new QPushButton(tr("Copy"), this);
    m_copyButton->setObjectName(QStringLiteral("generatorCopy"));
    m_copyButton->setProperty(
        "role", mode == Mode::Standalone ? QStringLiteral("primaryAction") : QStringLiteral("subtleAction"));
    m_copyButton->setIcon(icons()->icon(QStringLiteral("password-copy")));
    if (mode == Mode::Inline) {
        auto* actionsHost = new QWidget(this);
        auto* actionsFlow = new FlowLayout(6, 6, actionsHost);
        actionsFlow->setContentsMargins(0, 0, 0, 0);
        actionsFlow->setSingleRowMode(FlowLayout::SingleRowMode::RightAlignLast);

        auto* leftActions = new QWidget(actionsHost);
        auto* leftRow = new QHBoxLayout(leftActions);
        leftRow->setContentsMargins(0, 0, 0, 0);
        leftRow->setSpacing(6);
        leftRow->addWidget(regenerateButton);
        leftRow->addWidget(m_copyButton);

        m_useButton = new QPushButton(tr("Use password"), actionsHost);
        m_useButton->setObjectName(QStringLiteral("generatorUsePassword"));
        m_useButton->setProperty("role", QStringLiteral("primaryAction"));
        m_useButton->setIcon(icons()->icon(QStringLiteral("dialog-ok")));

        actionsFlow->addWidget(leftActions);
        actionsFlow->addWidget(m_useButton);
        layout->addWidget(actionsHost);

        connect(m_useButton, &QPushButton::clicked, this, [this] {
            if (!m_preview->text().isEmpty()) {
                emit passwordAccepted(m_preview->text());
            }
        });
    } else {
        auto* actions = new QHBoxLayout;
        actions->addWidget(regenerateButton);
        actions->addWidget(m_copyButton);
        actions->addStretch();
        auto* closeButton = new QPushButton(tr("Close"), this);
        closeButton->setObjectName(QStringLiteral("generatorClose"));
        closeButton->setProperty("role", QStringLiteral("subtleAction"));
        closeButton->setIcon(icons()->icon(QStringLiteral("dialog-close")));
        actions->addWidget(closeButton);
        layout->addLayout(actions);
        connect(closeButton, &QPushButton::clicked, this, &PasswordGeneratorPanel::closeRequested);
    }

    connect(m_passwordMode, &QRadioButton::toggled, this, [this](bool checked) {
        m_optionPages->setCurrentIndex(checked ? 0 : 1);
        regenerate();
    });
    connect(m_lengthSlider, &QSlider::valueChanged, this, [this](int value) {
        {
            const QSignalBlocker block(m_lengthSpin);
            m_lengthSpin->setValue(value);
        }
        regenerate();
    });
    connect(m_lengthSpin, &QSpinBox::valueChanged, this, [this](int value) {
        {
            const QSignalBlocker block(m_lengthSlider);
            m_lengthSlider->setValue(value);
        }
        regenerate();
    });

    const auto onOptionChanged = [this] { regenerate(); };
    const auto onPassphraseOptionChanged = [this] {
        saveGeneratorSettings();
        regenerate();
    };
    connect(m_lower, &QCheckBox::toggled, this, onOptionChanged);
    connect(m_upper, &QCheckBox::toggled, this, onOptionChanged);
    connect(m_numbers, &QCheckBox::toggled, this, onOptionChanged);
    connect(m_symbols, &QCheckBox::toggled, this, onOptionChanged);
    connect(m_excludeLookAlike, &QCheckBox::toggled, this, onOptionChanged);
    connect(m_wordCount, &QSpinBox::valueChanged, this, onPassphraseOptionChanged);
    connect(m_separator, &QComboBox::currentIndexChanged, this, onPassphraseOptionChanged);
    connect(m_wordCase, &QComboBox::currentIndexChanged, this, onPassphraseOptionChanged);
    connect(m_wordListCombo, &QComboBox::currentIndexChanged, this, [this] {
        updateWordListButtons();
        saveGeneratorSettings();
        regenerate();
    });
    connect(m_addWordListButton, &QPushButton::clicked, this, [this] {
        const auto filter = QStringLiteral("%1 (*.txt *.asc *.wordlist);;%2 (*)").arg(tr("Wordlists"), tr("All files"));
        const auto filePath = QFileDialog::getOpenFileName(this, tr("Select Custom Wordlist"), QString(), filter);
        if (filePath.isEmpty()) {
            return;
        }

        bool overwrite = false;
        const auto targetPath = resources()->userWordlistPath(QFileInfo(filePath).fileName());
        if (QFileInfo::exists(targetPath)) {
            const auto ans = MessageBox::warning(
                this,
                tr("Overwrite Wordlist?"),
                tr("Word list \"%1\" already exists as a custom word list.\nDo you want to overwrite it?")
                    .arg(QFileInfo(filePath).fileName().toHtmlEscaped()),
                MessageBox::Overwrite | MessageBox::Cancel,
                MessageBox::Cancel);
            if (ans != MessageBox::Overwrite) {
                return;
            }
            overwrite = true;
        }

        QString error;
        if (!addCustomWordListFromFile(filePath, &error, overwrite)) {
            m_errorLabel->setText(error);
            m_errorLabel->setVisible(!error.isEmpty());
        }
    });
    connect(m_removeWordListButton, &QPushButton::clicked, this, [this] {
        if (!m_wordListCombo || m_wordListCombo->currentIndex() < 0
            || !m_wordListCombo->currentData(Qt::UserRole + 1).toBool()) {
            return;
        }
        const auto name = m_wordListCombo->currentText();
        const auto value = m_wordListCombo->currentData().toString();
        const auto ans = MessageBox::question(
            this,
            tr("Confirm Remove Wordlist"),
            tr("Do you really want to remove the custom word list \"%1\"?").arg(name.toHtmlEscaped()),
            MessageBox::Remove | MessageBox::Cancel,
            MessageBox::Cancel);
        if (ans != MessageBox::Remove) {
            return;
        }

        QString error;
        if (!VaultSession::removeCustomWordList(value, &error)) {
            m_errorLabel->setText(error);
            m_errorLabel->setVisible(!error.isEmpty());
            return;
        }
        reloadWordLists();
        saveGeneratorSettings();
        regenerate();
    });
    connect(regenerateButton, &QPushButton::clicked, this, onOptionChanged);
    connect(m_copyButton, &QPushButton::clicked, this, [this] {
        if (!m_preview->text().isEmpty()) {
            clipboard()->setText(m_preview->text());
        }
    });

    if (m_mode == Mode::Standalone) {
        ensureInitialized();
    }
}

bool PasswordGeneratorPanel::isInitialized() const
{
    return m_initialized;
}

void PasswordGeneratorPanel::ensureInitialized()
{
    if (m_initialized) {
        return;
    }
    m_initialized = true;
    reloadWordLists(m_initialWordList);
    regenerate();
}

void PasswordGeneratorPanel::showEvent(QShowEvent* event)
{
    QWidget::showEvent(event);
    ensureInitialized();
}

void PasswordGeneratorPanel::regenerate()
{
    if (!m_initialized) {
        m_initialized = true;
        reloadWordLists(m_initialWordList);
    }
    QString generated;
    QString error;
    if (m_passwordMode->isChecked()) {
        VaultSession::PasswordOptions options;
        options.length = m_lengthSpin->value();
        options.lower = m_lower->isChecked();
        options.upper = m_upper->isChecked();
        options.numbers = m_numbers->isChecked();
        options.symbols = m_symbols->isChecked();
        options.excludeLookAlike = m_excludeLookAlike->isChecked();
        generated = VaultSession::generatePassword(options, &error);
    } else {
        generated = VaultSession::generatePassphrase(currentPassphraseOptions(), &error);
    }

    m_preview->setText(generated);
    m_errorLabel->setText(error);
    m_errorLabel->setVisible(!error.isEmpty());
    const bool valid = !generated.isEmpty();
    m_copyButton->setEnabled(valid);
    if (m_useButton) {
        m_useButton->setEnabled(valid);
    }
    updateStrength(generated);
}

void PasswordGeneratorPanel::clearSecrets()
{
    m_preview->clear();
    m_errorLabel->clear();
    m_errorLabel->setVisible(false);
    m_copyButton->setEnabled(false);
    if (m_useButton) {
        m_useButton->setEnabled(false);
    }
    updateStrength({});
}

QString PasswordGeneratorPanel::currentPassword() const
{
    return m_preview->text();
}

bool PasswordGeneratorPanel::addCustomWordListFromFile(const QString& filePath, QString* error, bool overwrite)
{
    QString importedValue;
    QString localError;
    if (!VaultSession::importCustomWordList(filePath, &importedValue, &localError, overwrite)) {
        if (error) {
            *error = localError;
        }
        return false;
    }

    m_initialized = true;
    reloadWordLists(importedValue);
    if (m_passphraseMode && !m_passphraseMode->isChecked()) {
        const QSignalBlocker block(m_passwordMode);
        m_passphraseMode->setChecked(true);
        m_optionPages->setCurrentIndex(1);
    }
    saveGeneratorSettings();
    regenerate();
    return true;
}

void PasswordGeneratorPanel::reloadWordLists(const QString& preferredValue)
{
    if (!m_wordListCombo) {
        return;
    }
    const QSignalBlocker block(m_wordListCombo);
    const auto previous = preferredValue.isEmpty() ? m_wordListCombo->currentData().toString() : preferredValue;
    m_wordListCombo->clear();

    const auto lists = VaultSession::availableWordLists();
    for (const auto& item : lists) {
        const auto label = item.isCustom ? item.name : tr("(System) %1").arg(item.name);
        m_wordListCombo->addItem(label, item.value);
        const int idx = m_wordListCombo->count() - 1;
        m_wordListCombo->setItemData(idx, item.isCustom, Qt::UserRole + 1);
    }

    if (lists.isEmpty()) {
        m_wordListCombo->addItem(tr("No word lists available"), QString());
        m_wordListCombo->setEnabled(false);
    } else {
        m_wordListCombo->setEnabled(true);
        int selectedIdx = m_wordListCombo->findData(previous);
        if (selectedIdx < 0 && !previous.isEmpty()) {
            const auto prevFile = QFileInfo(previous).fileName();
            for (int i = 0; i < m_wordListCombo->count(); ++i) {
                if (QFileInfo(m_wordListCombo->itemData(i).toString()).fileName() == prevFile) {
                    selectedIdx = i;
                    break;
                }
            }
        }
        if (selectedIdx < 0) {
            selectedIdx = 0;
        }
        m_wordListCombo->setCurrentIndex(selectedIdx);
    }
    updateWordListButtons();
}

VaultSession::PassphraseOptions PasswordGeneratorPanel::currentPassphraseOptions() const
{
    VaultSession::PassphraseOptions options;
    options.wordCount = m_wordCount ? m_wordCount->value() : 6;
    options.separator = m_separator ? m_separator->currentData().toString() : QStringLiteral("-");
    options.wordCase = m_wordCase ? m_wordCase->currentData().toInt() : 0;
    options.wordList = m_wordListCombo ? m_wordListCombo->currentData().toString() : QString();
    return options;
}

void PasswordGeneratorPanel::saveGeneratorSettings() const
{
    if (!config()) {
        return;
    }
    const auto options = currentPassphraseOptions();
    config()->set(Config::PasswordGenerator_WordCount, options.wordCount);
    config()->set(Config::PasswordGenerator_WordSeparator, options.separator);
    config()->set(Config::PasswordGenerator_WordCase, options.wordCase);
    if (!options.wordList.isEmpty()) {
        config()->set(Config::PasswordGenerator_WordList, options.wordList);
    }
}

void PasswordGeneratorPanel::updateWordListButtons()
{
    const bool isCustom = m_wordListCombo && m_wordListCombo->currentIndex() >= 0
                          && m_wordListCombo->currentData(Qt::UserRole + 1).toBool();
    if (m_removeWordListButton) {
        m_removeWordListButton->setEnabled(isCustom);
    }
}

void PasswordGeneratorPanel::updateStrength(const QString& password)
{
    const auto strength = (m_passphraseMode && m_passphraseMode->isChecked() && !password.isEmpty())
                              ? VaultSession::evaluatePassphrase(currentPassphraseOptions())
                              : VaultSession::evaluatePassword(password);
    m_strengthBar->setValue(strengthPercent(strength));
    const auto qualityName = ModernTheme::strengthQualityName(strength.quality);
    if (m_lastStrengthQuality != qualityName) {
        m_lastStrengthQuality = qualityName;
        m_strengthBar->setProperty("strengthQuality", qualityName);
        if (auto* widgetStyle = m_strengthBar->style()) {
            widgetStyle->unpolish(m_strengthBar);
            widgetStyle->polish(m_strengthBar);
        }
    }
    m_strengthLabel->setText(strengthText(strength));
}

QString PasswordGeneratorPanel::strengthText(const VaultSession::PasswordStrength& strength)
{
    if (strength.quality == VaultSession::PasswordStrength::Quality::Empty) {
        return tr("Empty");
    }

    QString label;
    switch (strength.quality) {
    case VaultSession::PasswordStrength::Quality::Bad:
        label = tr("Bad");
        break;
    case VaultSession::PasswordStrength::Quality::Poor:
        label = tr("Poor");
        break;
    case VaultSession::PasswordStrength::Quality::Weak:
        label = tr("Weak");
        break;
    case VaultSession::PasswordStrength::Quality::Good:
        label = tr("Good");
        break;
    case VaultSession::PasswordStrength::Quality::Excellent:
        label = tr("Excellent");
        break;
    case VaultSession::PasswordStrength::Quality::Empty:
        label = tr("Empty");
        break;
    }
    return tr("%1 · %2 bits").arg(label).arg(qRound(strength.entropy));
}

int PasswordGeneratorPanel::strengthPercent(const VaultSession::PasswordStrength& strength)
{
    if (strength.quality == VaultSession::PasswordStrength::Quality::Empty) {
        return 0;
    }
    return std::clamp(qRound(strength.entropy), 5, 100);
}
