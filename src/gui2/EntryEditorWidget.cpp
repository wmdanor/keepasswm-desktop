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

#include "EntryEditorWidget.h"

#include "CustomFieldsEditor.h"
#include "DateFieldEditors.h"
#include "FlowLayout.h"
#include "ModernTheme.h"
#include "PasswordGeneratorPanel.h"
#include "autotype/AutoType.h"
#include "core/Clock.h"
#include "core/DateFieldUtils.h"
#include "core/EntryAttributes.h"
#include "core/Tools.h"
#include "gui/DatabaseIcons.h"
#include "gui/Icons.h"
#ifdef KPXC_FEATURE_SSHAGENT
#include "sshagent/OpenSSHKey.h"
#include "sshagent/OpenSSHKeyGen.h"
#endif

#include <QApplication>
#include <QCheckBox>
#include <QClipboard>
#include <QComboBox>
#include <QDateEdit>
#include <QDir>
#include <QFile>
#include <QFileDialog>
#include <QFileInfo>
#include <QFontDatabase>
#include <QFormLayout>
#include <QFrame>
#include <QHBoxLayout>
#include <QLabel>
#include <QLayout>
#include <QLineEdit>
#include <QListWidget>
#include <QLocale>
#include <QPlainTextEdit>
#include <QProgressBar>
#include <QPushButton>
#include <QRadioButton>
#include <QRegularExpression>
#include <QScrollArea>
#include <QSet>
#include <QShortcut>
#include <QSignalBlocker>
#include <QSpinBox>
#include <QStyle>
#include <QVBoxLayout>

#include <algorithm>

namespace
{
    QLabel* makeLabel(const QString& text, QWidget* parent, const QString& role = {})
    {
        auto* widget = new QLabel(text, parent);
        widget->setTextFormat(Qt::PlainText);
        widget->setWordWrap(true);
        if (!role.isEmpty()) {
            widget->setProperty("role", role);
        }
        return widget;
    }

    QStringList parseTagsText(const QString& raw)
    {
        static const QRegularExpression splitter(QStringLiteral("[,;\\t]"));
        QStringList result;
        for (const auto& part : raw.split(splitter, Qt::SkipEmptyParts)) {
            const auto trimmed = part.trimmed();
            if (!trimmed.isEmpty() && !result.contains(trimmed)) {
                result.append(trimmed);
            }
        }
        return result;
    }

    bool templateIncludesKey(const VaultSession::TemplateInfo* tmpl, const QString& key)
    {
        if (!tmpl) {
            return false;
        }
        return std::any_of(
            tmpl->fields.cbegin(), tmpl->fields.cend(), [&key](const VaultSession::TemplateField& field) {
                return field.type != VaultSession::FieldType::Divider && field.key == key;
            });
    }

    const VaultSession::TemplateInfo* findTemplateById(const QList<VaultSession::TemplateInfo>& templates,
                                                       const QString& id)
    {
        if (id.isEmpty()) {
            return nullptr;
        }
        for (const auto& tmpl : templates) {
            if (tmpl.id == id) {
                return &tmpl;
            }
        }
        return nullptr;
    }

    QList<VaultSession::Field> defaultNewFields(const QString& defaultUserName)
    {
        return {
            {EntryAttributes::TitleKey, EntryAttributes::TitleKey, {}, false, false, false, false},
            {EntryAttributes::UserNameKey,
             EntryEditorWidget::tr("Username"),
             defaultUserName,
             false,
             !defaultUserName.isEmpty(),
             false,
             false},
            {EntryAttributes::PasswordKey, EntryAttributes::PasswordKey, {}, true, false, false, false},
            {EntryAttributes::URLKey, EntryAttributes::URLKey, {}, false, false, false, false},
            {EntryAttributes::NotesKey, EntryAttributes::NotesKey, {}, false, false, false, false},
        };
    }

    QString totpSummary(const VaultSession::TotpInfo& totp)
    {
        if (!totp.valid) {
            return EntryEditorWidget::tr("Configured (invalid)");
        }
        if (totp.steam) {
            return EntryEditorWidget::tr("Configured (Steam, %1s)").arg(totp.step);
        }
        return EntryEditorWidget::tr("Configured (%1 digits, %2s)").arg(totp.digits).arg(totp.step);
    }

    void wipeString(QString& value)
    {
        VaultSession::scrubSecret(value);
    }

    void wipeSecretMap(QHash<QString, QString>& map)
    {
        for (auto it = map.begin(); it != map.end(); ++it) {
            wipeString(it.value());
        }
        map.clear();
    }

    void wipeLineEdit(QLineEdit* edit)
    {
        if (!edit) {
            return;
        }
        const QSignalBlocker block(edit);
        const int len = edit->text().size();
        if (len > 0) {
            edit->setText(QString(len, QChar(0)));
        }
        edit->clear();
        edit->setEchoMode(QLineEdit::Password);
    }

    void wipePlainTextEdit(QPlainTextEdit* edit)
    {
        if (!edit) {
            return;
        }
        const QSignalBlocker block(edit);
        const int len = edit->toPlainText().size();
        if (len > 0) {
            edit->setPlainText(QString(len, QChar(0)));
        }
        edit->clear();
    }

    QString multilineMaskText(const QString& value)
    {
        const int lines = value.isEmpty() ? 0 : (value.count(QLatin1Char('\n')) + 1);
        return EntryEditorWidget::tr("•••••••• (%n line(s))", "", lines);
    }
} // namespace

EntryEditorWidget::EntryEditorWidget(const VaultSession::EntryDetails& details,
                                     const QList<VaultSession::GroupItem>& groups,
                                     const QStringList& vaultTags,
                                     const QList<VaultSession::TemplateInfo>& templates,
                                     bool autoSave,
                                     QWidget* parent,
                                     const QHash<QString, QString>& initialSecrets)
    : QWidget(parent)
    , m_isNew(false)
    , m_initialSecrets(initialSecrets)
    , m_initialStrength(details.passwordStrength)
    , m_initialTags(details.tags)
{
    const auto initialTemplateId =
        details.templateId.isNull() ? QString() : Tools::uuidToHex(details.templateId).toUpper();
    const auto subtitle = details.templateName.isEmpty() ? QString() : tr("Template · %1").arg(details.templateName);
    initUi(tr("Edit entry"),
           subtitle,
           details.fields,
           details.attachments,
           details.passwordStrength,
           details.totp,
           details.tags,
           vaultTags,
           groups,
           details.groupId,
           !details.recycled,
           templates,
           initialTemplateId,
           details.iconNumber,
           details.iconUuid,
           details.expires,
           details.expiryTime,
           details.autoTypeEnabled,
           details.defaultAutoTypeSequence,
           details.effectiveAutoTypeSequence,
           details.autoTypeAssociations,
           details.browserHideEntry,
           details.browserSkipAutoSubmit,
           details.browserOnlyHttpAuth,
           details.browserNotHttpAuth,
           details.links,
           autoSave);
}

EntryEditorWidget::EntryEditorWidget(const QUuid& targetGroupId,
                                     const QString& targetGroupName,
                                     const QList<VaultSession::GroupItem>& groups,
                                     const QString& defaultUserName,
                                     const QStringList& vaultTags,
                                     const QList<VaultSession::TemplateInfo>& templates,
                                     const QString& initialTemplateId,
                                     bool autoSave,
                                     QWidget* parent)
    : QWidget(parent)
    , m_isNew(true)
    , m_defaultUserName(defaultUserName)
{
    const auto* initialTemplate = findTemplateById(templates, initialTemplateId);
    const QString effectiveUserName =
        (!initialTemplate || templateIncludesKey(initialTemplate, EntryAttributes::UserNameKey)) ? defaultUserName
                                                                                                 : QString();
    QString subtitle = targetGroupName.isEmpty() ? QString() : tr("Group · %1").arg(targetGroupName);
    if (initialTemplate) {
        subtitle = subtitle.isEmpty() ? tr("Template · %1").arg(initialTemplate->name)
                                      : tr("%1 · %2").arg(subtitle, initialTemplate->name);
    }
    const int initialIconNumber = initialTemplate ? initialTemplate->iconNumber : 0;
    const QUuid initialIconUuid = initialTemplate ? initialTemplate->iconUuid : QUuid();
    initUi(tr("New entry"),
           subtitle,
           defaultNewFields(effectiveUserName),
           {},
           {},
           {},
           {},
           vaultTags,
           groups,
           targetGroupId,
           true,
           templates,
           initialTemplateId,
           initialIconNumber,
           initialIconUuid,
           false,
           {},
           true,
           {},
           QStringLiteral("{USERNAME}{TAB}{PASSWORD}{ENTER}"),
           {},
           false,
           false,
           false,
           false,
           {},
           autoSave);
}

EntryEditorWidget::~EntryEditorWidget()
{
    clearSecrets();
}

void EntryEditorWidget::initUi(const QString& heading,
                               const QString& subtitle,
                               const QList<VaultSession::Field>& fields,
                               const QList<VaultSession::AttachmentInfo>& attachments,
                               const VaultSession::PasswordStrength& initialStrength,
                               const VaultSession::TotpInfo& totp,
                               const QStringList& entryTags,
                               const QStringList& vaultTags,
                               const QList<VaultSession::GroupItem>& groups,
                               const QUuid& initialGroupId,
                               bool canChangeGroup,
                               const QList<VaultSession::TemplateInfo>& templates,
                               const QString& initialTemplateId,
                               int initialIconNumber,
                               const QUuid& initialIconUuid,
                               bool initialExpires,
                               const QDateTime& initialExpiryTime,
                               bool initialAutoTypeEnabled,
                               const QString& initialAutoTypeSequence,
                               const QString& effectiveAutoTypeSequence,
                               const QList<VaultSession::AutoTypeAssociationItem>& autoTypeAssociations,
                               bool browserHideEntry,
                               bool browserSkipAutoSubmit,
                               bool browserOnlyHttpAuth,
                               bool browserNotHttpAuth,
                               const QList<VaultSession::LinkItem>& links,
                               bool autoSave)
{
    m_iconNumber = initialIconNumber;
    m_iconUuid = initialIconUuid;
    m_initialStrength = initialStrength;
    m_initialGroupId = initialGroupId;
    m_templates = templates;
    m_selectedTemplateId = initialTemplateId;
    m_existingAttachments = attachments;
    m_autoTypeAssociations = autoTypeAssociations;
    m_links = links;

    m_strengthTimer.setSingleShot(true);
    m_strengthTimer.setInterval(60);
    connect(&m_strengthTimer, &QTimer::timeout, this, &EntryEditorWidget::updatePasswordStrengthDisplay);

    if (!m_isNew) {
        m_initialTotpConfigured = totp.configured;
        m_hasLoginValues = totp.configured;
        for (const auto& field : fields) {
            if ((field.key == EntryAttributes::UserNameKey || field.key == EntryAttributes::PasswordKey
                 || field.key == EntryAttributes::URLKey)
                && field.hasValue) {
                m_hasLoginValues = true;
            }
            if (field.custom && field.existsOnEntry) {
                m_initialCustomFields.insert(field.key, field);
            }
            if (field.fromTemplate) {
                m_initialTemplateFields.insert(field.key, field);
            }
        }
    }

    auto* root = new QVBoxLayout(this);
    root->setContentsMargins(0, 0, 0, 0);
    root->setSpacing(8);

    auto* headerPanel = new QWidget(this);
    auto* headerLayout = new QHBoxLayout(headerPanel);
    headerLayout->setContentsMargins(4, 0, 2, 4);
    headerLayout->setSpacing(10);

    m_iconButton = new QPushButton(headerPanel);
    m_iconButton->setObjectName(QStringLiteral("editorIconButton"));
    m_iconButton->setFixedSize(44, 44);
    m_iconButton->setIconSize(QSize(28, 28));
    m_iconButton->setToolTip(tr("Choose icon"));
    m_iconButton->setAccessibleName(tr("Choose icon"));
    m_iconButton->setIcon(QIcon(databaseIcons()->icon(std::max(0, m_iconNumber), IconSize::Large)));
    headerLayout->addWidget(m_iconButton, 0, Qt::AlignVCenter);

    auto* titleBlock = new QVBoxLayout;
    titleBlock->setSpacing(2);
    titleBlock->addWidget(makeLabel(heading, headerPanel, QStringLiteral("entryTitle")));
    if (!subtitle.isEmpty()) {
        auto* subtitleLabel = makeLabel(subtitle, headerPanel, QStringLiteral("infoText"));
        subtitleLabel->setSizePolicy(QSizePolicy::Ignored, QSizePolicy::Preferred);
        titleBlock->addWidget(subtitleLabel);
    }
    headerLayout->addLayout(titleBlock, 1);

    auto* cancelButton = new QPushButton(tr("Cancel"), headerPanel);
    cancelButton->setObjectName(QStringLiteral("editorCancel"));
    cancelButton->setIcon(icons()->icon(QStringLiteral("dialog-close")));
    cancelButton->setProperty("role", QStringLiteral("subtleAction"));
    auto* saveButton = new QPushButton(autoSave ? tr("Save") : tr("Apply"), headerPanel);
    saveButton->setObjectName(QStringLiteral("editorSave"));
    saveButton->setIcon(icons()->icon(QStringLiteral("document-save")));
    saveButton->setProperty("role", QStringLiteral("primaryAction"));
    saveButton->setDefault(true);
    headerLayout->addWidget(cancelButton);
    headerLayout->addWidget(saveButton);
    root->addWidget(headerPanel);

    m_errorLabel = makeLabel({}, this);
    m_errorLabel->setObjectName(QStringLiteral("editorError"));
    m_errorLabel->setContentsMargins(4, 0, 2, 0);
    m_errorLabel->setVisible(false);
    root->addWidget(m_errorLabel);

    m_scroll = new QScrollArea(this);
    m_scroll->setObjectName(QStringLiteral("detailScroll"));
    m_scroll->setWidgetResizable(true);
    m_scroll->setFrameShape(QFrame::NoFrame);
    m_scroll->setHorizontalScrollBarPolicy(Qt::ScrollBarAlwaysOff);
    if (m_scroll->viewport()) {
        m_scroll->viewport()->setObjectName(QStringLiteral("detailViewport"));
    }
    auto* panel = new QWidget(m_scroll);
    panel->setObjectName(QStringLiteral("entryDetails"));
    panel->setMinimumWidth(0);
    auto* body = new QVBoxLayout(panel);
    body->setContentsMargins(4, 4, 2, 12);
    body->setSpacing(12);

    auto* fieldsCard = new QFrame(panel);
    fieldsCard->setObjectName(QStringLiteral("fieldCard"));
    fieldsCard->setMinimumWidth(0);
    auto* fieldsCardLayout = new QVBoxLayout(fieldsCard);
    fieldsCardLayout->setContentsMargins(14, 12, 14, 12);
    fieldsCardLayout->setSpacing(10);
    fieldsCardLayout->addWidget(makeLabel(tr("ENTRY FIELDS"), fieldsCard, QStringLiteral("sectionHeader")));

    auto* topFormHost = new QWidget(fieldsCard);
    auto* topForm = new QFormLayout(topFormHost);
    topForm->setContentsMargins(0, 0, 0, 0);
    topForm->setFormAlignment(Qt::AlignTop);
    topForm->setRowWrapPolicy(QFormLayout::WrapAllRows);
    topForm->setFieldGrowthPolicy(QFormLayout::AllNonFixedFieldsGrow);

    for (const auto& field : fields) {
        if (field.key == EntryAttributes::TitleKey) {
            addStandardRow(topForm, field);
            break;
        }
    }

    m_groupCombo = new QComboBox(topFormHost);
    m_groupCombo->setObjectName(QStringLiteral("editorGroupCombo"));
    m_groupCombo->setSizeAdjustPolicy(QComboBox::AdjustToMinimumContentsLengthWithIcon);
    m_groupCombo->setMinimumContentsLength(10);
    m_groupCombo->setSizePolicy(QSizePolicy::Expanding, QSizePolicy::Fixed);
    QHash<QUuid, QString> pathById;
    for (const auto& group : groups) {
        if (group.isRecycleBin || group.isRecycled) {
            continue;
        }
        const auto parentPath = pathById.value(group.parent);
        const auto fullPath = parentPath.isEmpty() ? group.name : QStringLiteral("%1 / %2").arg(parentPath, group.name);
        pathById.insert(group.id, fullPath);
        m_groupCombo->addItem(fullPath, group.id);
    }
    if (!initialGroupId.isNull()) {
        const int groupIdx = m_groupCombo->findData(initialGroupId);
        if (groupIdx >= 0) {
            m_groupCombo->setCurrentIndex(groupIdx);
        } else if (!canChangeGroup) {
            m_groupCombo->addItem(tr("Recycle Bin"), initialGroupId);
            m_groupCombo->setCurrentIndex(m_groupCombo->count() - 1);
        }
    }
    m_groupCombo->setEnabled(canChangeGroup && m_groupCombo->count() > 0);
    if (!canChangeGroup) {
        m_groupCombo->setToolTip(tr("Restore entry from Recycle Bin to change its group."));
    }
    topForm->addRow(makeLabel(tr("Group"), topFormHost, QStringLiteral("fieldLabel")), m_groupCombo);

    m_templateCombo = new QComboBox(topFormHost);
    m_templateCombo->setObjectName(QStringLiteral("editorTemplateCombo"));
    m_templateCombo->setSizeAdjustPolicy(QComboBox::AdjustToMinimumContentsLengthWithIcon);
    m_templateCombo->setMinimumContentsLength(10);
    m_templateCombo->setSizePolicy(QSizePolicy::Expanding, QSizePolicy::Fixed);
    m_templateCombo->addItem(tr("Login (Default)"), QString());
    for (const auto& tmpl : m_templates) {
        m_templateCombo->addItem(tmpl.name, tmpl.id);
    }
    if (!m_selectedTemplateId.isEmpty()) {
        const int idx = m_templateCombo->findData(m_selectedTemplateId);
        if (idx >= 0) {
            m_templateCombo->setCurrentIndex(idx);
        }
    }
    topForm->addRow(makeLabel(tr("Template"), topFormHost, QStringLiteral("fieldLabel")), m_templateCombo);
    fieldsCardLayout->addWidget(topFormHost);

#ifdef KPXC_FEATURE_SSHAGENT
    m_sshKeyPanel = buildSshKeyPanel(fieldsCard);
    m_sshKeyPanel->setVisible(false);
    fieldsCardLayout->addWidget(m_sshKeyPanel);
#endif

    m_templateFieldsHost = new QWidget(fieldsCard);
    m_templateFieldsHost->setObjectName(QStringLiteral("editorTemplateFields"));
    m_templateFieldsLayout = new QFormLayout(m_templateFieldsHost);
    m_templateFieldsLayout->setContentsMargins(0, 0, 0, 0);
    m_templateFieldsLayout->setFormAlignment(Qt::AlignTop);
    m_templateFieldsLayout->setRowWrapPolicy(QFormLayout::WrapAllRows);
    m_templateFieldsLayout->setFieldGrowthPolicy(QFormLayout::AllNonFixedFieldsGrow);
    fieldsCardLayout->addWidget(m_templateFieldsHost);

    m_showLoginFields = new QCheckBox(tr("Show login fields"), fieldsCard);
    m_showLoginFields->setObjectName(QStringLiteral("editorShowLoginFields"));
    m_showLoginFields->setToolTip(tr("Show Username, Password, URL, and one-time password fields"));
    fieldsCardLayout->addWidget(m_showLoginFields);

    m_loginContainer = new QWidget(fieldsCard);
    auto* form = new QFormLayout(m_loginContainer);
    form->setContentsMargins(0, 0, 0, 0);
    form->setFormAlignment(Qt::AlignTop);
    form->setRowWrapPolicy(QFormLayout::WrapAllRows);
    form->setFieldGrowthPolicy(QFormLayout::AllNonFixedFieldsGrow);

    for (const auto& field : fields) {
        if (!field.custom && field.key != EntryAttributes::TitleKey && field.key != EntryAttributes::NotesKey) {
            addStandardRow(form, field);
        }
    }

    // One-time password (TOTP) section
    auto* totpContainer = new QWidget(m_loginContainer);
    auto* totpLayout = new QVBoxLayout(totpContainer);
    totpLayout->setContentsMargins(0, 0, 0, 0);
    totpLayout->setSpacing(6);

    auto* totpControls = new QHBoxLayout;
    if (!m_isNew && totp.configured) {
        totpControls->addWidget(makeLabel(totpSummary(totp), totpContainer, QStringLiteral("infoText")), 1);
        m_replaceTotp = new QCheckBox(tr("Replace"), totpContainer);
        m_replaceTotp->setObjectName(QStringLiteral("editorReplaceTotp"));
        m_removeTotp = new QCheckBox(tr("Remove"), totpContainer);
        m_removeTotp->setObjectName(QStringLiteral("editorRemoveTotp"));
        totpControls->addWidget(m_replaceTotp);
        totpControls->addWidget(m_removeTotp);
    } else {
        m_addTotp = new QCheckBox(tr("Add one-time password"), totpContainer);
        m_addTotp->setObjectName(QStringLiteral("editorAddTotp"));
        totpControls->addWidget(m_addTotp);
        totpControls->addStretch();
    }
    totpLayout->addLayout(totpControls);

    m_totpDrawer = new QWidget(totpContainer);
    auto* totpForm = new QFormLayout(m_totpDrawer);
    totpForm->setContentsMargins(0, 4, 0, 0);
    totpForm->setRowWrapPolicy(QFormLayout::WrapAllRows);
    totpForm->setFieldGrowthPolicy(QFormLayout::AllNonFixedFieldsGrow);

    auto* secretRow = new QHBoxLayout;
    m_totpSecret = new QLineEdit(m_totpDrawer);
    m_totpSecret->setObjectName(QStringLiteral("editorTotpSecret"));
    m_totpSecret->setMinimumWidth(60);
    m_totpSecret->setEchoMode(QLineEdit::Password);
    m_totpSecret->setFont(QFontDatabase::systemFont(QFontDatabase::FixedFont));
    m_totpSecret->setPlaceholderText(tr("Base32 secret or otpauth:// URI"));
    m_totpSecret->setAccessibleName(tr("TOTP secret"));
    m_showTotpSecret = new QPushButton(tr("Show"), m_totpDrawer);
    m_showTotpSecret->setObjectName(QStringLiteral("editorShowTotpSecret"));
    m_showTotpSecret->setIcon(icons()->icon(QStringLiteral("password-show-on")));
    m_showTotpSecret->setProperty("role", QStringLiteral("subtleAction"));
    m_showTotpSecret->setCheckable(true);
    ModernTheme::lockButtonWidthForLabels(m_showTotpSecret, {tr("Show"), tr("Hide")});
    m_pasteTotpUri = new QPushButton(tr("Paste URI"), m_totpDrawer);
    m_pasteTotpUri->setObjectName(QStringLiteral("editorTotpPasteUri"));
    m_pasteTotpUri->setProperty("role", QStringLiteral("subtleAction"));
    secretRow->addWidget(m_totpSecret, 1);
    secretRow->addWidget(m_showTotpSecret);
    secretRow->addWidget(m_pasteTotpUri);
    totpForm->addRow(makeLabel(tr("Secret / URI"), m_totpDrawer, QStringLiteral("fieldLabel")), secretRow);

    m_totpType = new QComboBox(m_totpDrawer);
    m_totpType->setObjectName(QStringLiteral("editorTotpType"));
    m_totpType->addItem(tr("Default (6 digits, 30s)"), 0);
    m_totpType->addItem(tr("Steam (5 chars)"), 1);
    m_totpType->addItem(tr("Custom"), 2);
    totpForm->addRow(makeLabel(tr("Format"), m_totpDrawer, QStringLiteral("fieldLabel")), m_totpType);

    m_totpCustomGroup = new QWidget(m_totpDrawer);
    auto* customFlow = new FlowLayout(8, 6, m_totpCustomGroup);
    customFlow->setContentsMargins(0, 0, 0, 0);

    auto* digitsGroup = new QWidget(m_totpCustomGroup);
    auto* digitsRow = new QHBoxLayout(digitsGroup);
    digitsRow->setContentsMargins(0, 0, 0, 0);
    digitsRow->setSpacing(6);
    m_totpDigits = new QSpinBox(digitsGroup);
    m_totpDigits->setObjectName(QStringLiteral("editorTotpDigits"));
    m_totpDigits->setRange(1, 10);
    m_totpDigits->setValue(totp.configured ? static_cast<int>(totp.digits) : 6);
    digitsRow->addWidget(new QLabel(tr("Digits"), digitsGroup));
    digitsRow->addWidget(m_totpDigits);

    auto* periodGroup = new QWidget(m_totpCustomGroup);
    auto* periodRow = new QHBoxLayout(periodGroup);
    periodRow->setContentsMargins(0, 0, 0, 0);
    periodRow->setSpacing(6);
    m_totpStep = new QSpinBox(periodGroup);
    m_totpStep->setObjectName(QStringLiteral("editorTotpStep"));
    m_totpStep->setRange(1, 86400);
    m_totpStep->setValue(totp.configured ? static_cast<int>(totp.step) : 30);
    m_totpStep->setSuffix(tr(" s"));
    periodRow->addWidget(new QLabel(tr("Period"), periodGroup));
    periodRow->addWidget(m_totpStep);

    m_totpAlgorithm = new QComboBox(m_totpCustomGroup);
    m_totpAlgorithm->setObjectName(QStringLiteral("editorTotpAlgorithm"));
    m_totpAlgorithm->addItem(QStringLiteral("SHA-1"), 0);
    m_totpAlgorithm->addItem(QStringLiteral("SHA-256"), 1);
    m_totpAlgorithm->addItem(QStringLiteral("SHA-512"), 2);

    customFlow->addWidget(digitsGroup);
    customFlow->addWidget(periodGroup);
    customFlow->addWidget(m_totpAlgorithm);
    totpForm->addRow(makeLabel(tr("Custom"), m_totpDrawer, QStringLiteral("fieldLabel")), m_totpCustomGroup);

    m_totpUriHint =
        makeLabel(tr("Parameters will be imported from the otpauth:// URI."), m_totpDrawer, QStringLiteral("infoText"));
    m_totpUriHint->setVisible(false);
    totpForm->addRow(m_totpUriHint);

    m_totpSection = totpContainer;
    totpLayout->addWidget(m_totpDrawer);
    m_totpDrawer->setVisible(false);
    m_totpLabel = makeLabel(tr("One-time password"), m_loginContainer, QStringLiteral("fieldLabel"));
    form->addRow(m_totpLabel, m_totpSection);
    fieldsCardLayout->addWidget(m_loginContainer);

    auto* bottomFormHost = new QWidget(fieldsCard);
    auto* bottomForm = new QFormLayout(bottomFormHost);
    bottomForm->setContentsMargins(0, 0, 0, 0);
    bottomForm->setFormAlignment(Qt::AlignTop);
    bottomForm->setRowWrapPolicy(QFormLayout::WrapAllRows);
    bottomForm->setFieldGrowthPolicy(QFormLayout::AllNonFixedFieldsGrow);

    // Tags section
    auto* tagsContainer = new QWidget(bottomFormHost);
    auto* tagsLayout = new QVBoxLayout(tagsContainer);
    tagsLayout->setContentsMargins(0, 0, 0, 0);
    tagsLayout->setSpacing(6);
    m_tagsEdit = new QLineEdit(entryTags.join(QStringLiteral(", ")), tagsContainer);
    m_tagsEdit->setObjectName(QStringLiteral("editorTags"));
    m_tagsEdit->setPlaceholderText(tr("Comma-separated tags"));
    m_tagsEdit->setAccessibleName(tr("Tags"));
    tagsLayout->addWidget(m_tagsEdit);
    if (!vaultTags.isEmpty()) {
        auto* tagsWrap = new QWidget(tagsContainer);
        auto* tagSuggestions = new FlowLayout(6, 6, tagsWrap);
        tagSuggestions->setContentsMargins(0, 0, 0, 0);
        const auto limit = std::min<int>(vaultTags.size(), 12);
        for (int i = 0; i < limit; ++i) {
            const auto& tag = vaultTags.at(i);
            auto* button = new QPushButton(ModernTheme::plainActionText(tag), tagsWrap);
            button->setCheckable(true);
            button->setChecked(entryTags.contains(tag));
            button->setProperty("role", QStringLiteral("filterChip"));
            tagSuggestions->addWidget(button);
            m_tagButtons.insert(tag, button);
            connect(button, &QPushButton::clicked, this, [this, tag](bool checked) {
                auto current = parseTagsText(m_tagsEdit->text());
                if (checked) {
                    if (!current.contains(tag)) {
                        current.append(tag);
                    }
                } else {
                    current.removeAll(tag);
                }
                m_tagsEdit->setText(current.join(QStringLiteral(", ")));
                m_tagsChanged = true;
                markDirty();
                syncTagButtons();
            });
        }
        tagsLayout->addWidget(tagsWrap);
    }
    bottomForm->addRow(makeLabel(tr("Tags"), bottomFormHost, QStringLiteral("fieldLabel")), tagsContainer);

    auto* expiryContainer = new QWidget(bottomFormHost);
    auto* expiryFlow = new FlowLayout(6, 6, expiryContainer);
    expiryFlow->setContentsMargins(0, 0, 0, 0);
    expiryFlow->setSingleRowMode(FlowLayout::SingleRowMode::StretchFirst);

    auto* expiryDateHost = new QWidget(expiryContainer);
    auto* expiryDateRow = new QHBoxLayout(expiryDateHost);
    expiryDateRow->setContentsMargins(0, 0, 0, 0);
    expiryDateRow->setSpacing(6);

    m_expiresCheck = new QCheckBox(tr("Expires"), expiryDateHost);
    m_expiresCheck->setObjectName(QStringLiteral("editorExpiresCheck"));
    m_expiresCheck->setChecked(initialExpires);

    m_expiryDateTime = new QDateEdit(expiryDateHost);
    m_expiryDateTime->setObjectName(QStringLiteral("editorExpiryDateTime"));
    m_expiryDateTime->setCalendarPopup(true);
    m_expiryDateTime->setDisplayFormat(QStringLiteral("yyyy-MM-dd"));
    m_expiryDateTime->setMinimumDate(QDate(DateFieldUtils::MinYear, 1, 1));
    m_expiryDateTime->setMaximumDate(QDate(DateFieldUtils::MaxYear, 12, 31));
    const QDate initialExpiryDate = (initialExpires && initialExpiryTime.isValid())
                                        ? initialExpiryTime.toLocalTime().date()
                                        : Clock::currentDateTime().date().addDays(90);
    m_expiryDateTime->setDate(
        std::clamp(initialExpiryDate, QDate(DateFieldUtils::MinYear, 1, 1), QDate(DateFieldUtils::MaxYear, 12, 31)));
    m_expiryDateTime->setMinimumWidth(115);
    m_expiryDateTime->setSizePolicy(QSizePolicy::Expanding, QSizePolicy::Fixed);
    m_expiryDateTime->setEnabled(initialExpires);
    ModernTheme::configureDateEditCalendar(m_expiryDateTime);
    DateFieldEditors::installUnfocusedWheelGuard(m_expiryDateTime);

    expiryDateRow->addWidget(m_expiresCheck);
    expiryDateRow->addWidget(m_expiryDateTime, 1);

    auto* expiryPresetsHost = new QWidget(expiryContainer);
    auto* expiryPresetsRow = new QHBoxLayout(expiryPresetsHost);
    expiryPresetsRow->setContentsMargins(0, 0, 0, 0);
    expiryPresetsRow->setSpacing(6);

    auto* preset30 = new QPushButton(tr("+30d"), expiryPresetsHost);
    preset30->setObjectName(QStringLiteral("editorExpiryPreset30d"));
    preset30->setProperty("role", QStringLiteral("subtleAction"));
    auto* preset90 = new QPushButton(tr("+90d"), expiryPresetsHost);
    preset90->setObjectName(QStringLiteral("editorExpiryPreset90d"));
    preset90->setProperty("role", QStringLiteral("subtleAction"));
    auto* preset1y = new QPushButton(tr("+1y"), expiryPresetsHost);
    preset1y->setObjectName(QStringLiteral("editorExpiryPreset1y"));
    preset1y->setProperty("role", QStringLiteral("subtleAction"));

    expiryPresetsRow->addWidget(preset30);
    expiryPresetsRow->addWidget(preset90);
    expiryPresetsRow->addWidget(preset1y);

    expiryFlow->addWidget(expiryDateHost);
    expiryFlow->addWidget(expiryPresetsHost);
    bottomForm->addRow(makeLabel(tr("Expiration"), bottomFormHost, QStringLiteral("fieldLabel")), expiryContainer);

    connect(m_expiresCheck, &QCheckBox::toggled, this, [this](bool checked) {
        m_expiryDateTime->setEnabled(checked);
        m_expiryChanged = true;
        markDirty();
    });
    connect(m_expiryDateTime, &QDateEdit::dateChanged, this, [this] {
        m_expiryChanged = true;
        markDirty();
    });
    const auto applyExpiryPreset = [this](const QDate& date) {
        m_expiresCheck->setChecked(true);
        m_expiryDateTime->setDate(
            std::clamp(date, QDate(DateFieldUtils::MinYear, 1, 1), QDate(DateFieldUtils::MaxYear, 12, 31)));
        m_expiryChanged = true;
        markDirty();
    };
    connect(preset30, &QPushButton::clicked, this, [applyExpiryPreset] {
        applyExpiryPreset(Clock::currentDateTime().date().addDays(30));
    });
    connect(preset90, &QPushButton::clicked, this, [applyExpiryPreset] {
        applyExpiryPreset(Clock::currentDateTime().date().addDays(90));
    });
    connect(preset1y, &QPushButton::clicked, this, [applyExpiryPreset] {
        applyExpiryPreset(Clock::currentDateTime().date().addYears(1));
    });

    for (const auto& field : fields) {
        if (field.key == EntryAttributes::NotesKey) {
            addStandardRow(bottomForm, field);
        }
    }

    fieldsCardLayout->addWidget(bottomFormHost);
    body->addWidget(fieldsCard);
    body->addWidget(createLinksCard(panel));

    QList<VaultSession::Field> extraCustomFields;
    for (const auto& field : fields) {
        if (field.custom && !field.fromTemplate) {
            extraCustomFields.append(field);
        }
    }

    auto* customCard = new QFrame(panel);
    customCard->setObjectName(QStringLiteral("fieldCard"));
    auto* customCardLayout = new QVBoxLayout(customCard);
    customCardLayout->setContentsMargins(14, 12, 14, 12);
    customCardLayout->setSpacing(8);
    customCardLayout->addWidget(makeLabel(tr("CUSTOM FIELDS"), customCard, QStringLiteral("sectionHeader")));

    m_customFields = new CustomFieldsEditor(extraCustomFields, customCard, m_initialSecrets);
    m_customFields->setObjectName(QStringLiteral("editorCustomFields"));
    customCardLayout->addWidget(m_customFields);
    body->addWidget(customCard);

    auto* attachmentsCard = new QFrame(panel);
    attachmentsCard->setObjectName(QStringLiteral("fieldCard"));
    auto* attachmentsCardLayout = new QVBoxLayout(attachmentsCard);
    attachmentsCardLayout->setContentsMargins(14, 12, 14, 12);
    attachmentsCardLayout->setSpacing(8);
    auto* attHeader = new QHBoxLayout;
    attHeader->addWidget(makeLabel(tr("ATTACHMENTS"), attachmentsCard, QStringLiteral("sectionHeader")), 1);
    m_addAttachmentButton = new QPushButton(tr("Add file…"), attachmentsCard);
    m_addAttachmentButton->setObjectName(QStringLiteral("editorAddAttachment"));
    m_addAttachmentButton->setProperty("role", QStringLiteral("subtleAction"));
    attHeader->addWidget(m_addAttachmentButton);
    attachmentsCardLayout->addLayout(attHeader);

    m_attachmentsListHost = new QWidget(attachmentsCard);
    m_attachmentsListHost->setObjectName(QStringLiteral("editorAttachmentsCard"));
    m_attachmentsListLayout = new QVBoxLayout(m_attachmentsListHost);
    m_attachmentsListLayout->setContentsMargins(0, 0, 0, 0);
    m_attachmentsListLayout->setSpacing(6);
    attachmentsCardLayout->addWidget(m_attachmentsListHost);
    rebuildAttachmentsUi();
    body->addWidget(attachmentsCard);

    auto* autoTypeCard = new QFrame(panel);
    autoTypeCard->setObjectName(QStringLiteral("fieldCard"));
    auto* autoTypeCardLayout = new QVBoxLayout(autoTypeCard);
    autoTypeCardLayout->setContentsMargins(14, 12, 14, 12);
    autoTypeCardLayout->setSpacing(8);

    auto* autoTypeHeader = new QHBoxLayout;
    autoTypeHeader->setSpacing(8);
    autoTypeHeader->addWidget(makeLabel(tr("AUTO-TYPE"), autoTypeCard, QStringLiteral("sectionHeader")), 1);
    m_autoTypeAssocToggle = new QPushButton(tr("Window Associations"), autoTypeCard);
    m_autoTypeAssocToggle->setObjectName(QStringLiteral("editorAutoTypeAssocToggle"));
    m_autoTypeAssocToggle->setProperty("role", QStringLiteral("subtleAction"));
    m_autoTypeAssocToggle->setCheckable(true);
    m_autoTypeAssocToggle->setChecked(!m_autoTypeAssociations.isEmpty());
    autoTypeHeader->addWidget(m_autoTypeAssocToggle);
    autoTypeCardLayout->addLayout(autoTypeHeader);

    m_autoTypeEnabled = new QCheckBox(tr("Enable Auto-Type for this entry"), autoTypeCard);
    m_autoTypeEnabled->setObjectName(QStringLiteral("editorAutoTypeEnabled"));
    m_autoTypeEnabled->setChecked(initialAutoTypeEnabled);
    autoTypeCardLayout->addWidget(m_autoTypeEnabled);

    auto* autoTypeFormHost = new QWidget(autoTypeCard);
    auto* autoTypeForm = new QFormLayout(autoTypeFormHost);
    autoTypeForm->setContentsMargins(0, 0, 0, 0);
    autoTypeForm->setHorizontalSpacing(14);
    autoTypeForm->setVerticalSpacing(8);

    m_autoTypeSequence = new QLineEdit(initialAutoTypeSequence, autoTypeFormHost);
    m_autoTypeSequence->setObjectName(QStringLiteral("editorAutoTypeSequence"));
    m_autoTypeSequence->setFont(QFontDatabase::systemFont(QFontDatabase::FixedFont));
    m_autoTypeSequence->setPlaceholderText(effectiveAutoTypeSequence.isEmpty()
                                               ? tr("Inherit default")
                                               : tr("Inherit default (%1)").arg(effectiveAutoTypeSequence));
    m_autoTypeSequence->setEnabled(initialAutoTypeEnabled);
    autoTypeForm->addRow(makeLabel(tr("Sequence"), autoTypeFormHost, QStringLiteral("fieldLabel")), m_autoTypeSequence);
    autoTypeCardLayout->addWidget(autoTypeFormHost);

    m_autoTypeAssocContainer = new QWidget(autoTypeCard);
    m_autoTypeAssocContainer->setObjectName(QStringLiteral("editorAutoTypeAssocContainer"));
    m_autoTypeAssocContainer->setVisible(!m_autoTypeAssociations.isEmpty());
    auto* assocLayout = new QVBoxLayout(m_autoTypeAssocContainer);
    assocLayout->setContentsMargins(0, 6, 0, 0);
    assocLayout->setSpacing(6);

    assocLayout->addWidget(makeLabel(tr("Match target window titles (supports * wildcards):"),
                                     m_autoTypeAssocContainer,
                                     QStringLiteral("infoText")));
    m_autoTypeAssocList = new QListWidget(m_autoTypeAssocContainer);
    m_autoTypeAssocList->setObjectName(QStringLiteral("editorAutoTypeAssocList"));
    m_autoTypeAssocList->setMaximumHeight(110);
    m_autoTypeAssocList->setEnabled(initialAutoTypeEnabled);
    assocLayout->addWidget(m_autoTypeAssocList);

    auto* assocInputRow = new QHBoxLayout;
    assocInputRow->setSpacing(6);
    m_autoTypeWindowCombo = new QComboBox(m_autoTypeAssocContainer);
    m_autoTypeWindowCombo->setObjectName(QStringLiteral("editorAutoTypeWindowCombo"));
    m_autoTypeWindowCombo->setSizeAdjustPolicy(QComboBox::AdjustToMinimumContentsLengthWithIcon);
    m_autoTypeWindowCombo->setMinimumContentsLength(8);
    m_autoTypeWindowCombo->setEditable(true);
    if (m_autoTypeWindowCombo->lineEdit()) {
        m_autoTypeWindowCombo->lineEdit()->setMinimumWidth(60);
        m_autoTypeWindowCombo->lineEdit()->setPlaceholderText(tr("Window title pattern (e.g. *GitHub*)"));
    }
    if (autoType()->isAvailable() && autoType()->hasWindowAccess()) {
        m_autoTypeWindowCombo->addItems(autoType()->windowTitles());
        m_autoTypeWindowCombo->setCurrentIndex(-1);
    }
    m_autoTypeWindowCombo->setEnabled(initialAutoTypeEnabled);
    assocInputRow->addWidget(m_autoTypeWindowCombo, 1);

    m_autoTypeAssocSequenceEdit = new QLineEdit(m_autoTypeAssocContainer);
    m_autoTypeAssocSequenceEdit->setObjectName(QStringLiteral("editorAutoTypeAssocSequenceEdit"));
    m_autoTypeAssocSequenceEdit->setMinimumWidth(60);
    m_autoTypeAssocSequenceEdit->setFont(QFontDatabase::systemFont(QFontDatabase::FixedFont));
    m_autoTypeAssocSequenceEdit->setPlaceholderText(tr("Optional custom sequence"));
    m_autoTypeAssocSequenceEdit->setEnabled(initialAutoTypeEnabled);
    assocInputRow->addWidget(m_autoTypeAssocSequenceEdit, 1);
    assocLayout->addLayout(assocInputRow);

    auto* assocButtonsRow = new QHBoxLayout;
    assocButtonsRow->setSpacing(6);
    m_autoTypeAddAssoc = new QPushButton(tr("Add"), m_autoTypeAssocContainer);
    m_autoTypeAddAssoc->setObjectName(QStringLiteral("editorAutoTypeAddAssoc"));
    m_autoTypeAddAssoc->setProperty("role", QStringLiteral("subtleAction"));
    m_autoTypeAddAssoc->setEnabled(initialAutoTypeEnabled);
    assocButtonsRow->addWidget(m_autoTypeAddAssoc);

    m_autoTypeRemoveAssoc = new QPushButton(tr("Remove"), m_autoTypeAssocContainer);
    m_autoTypeRemoveAssoc->setObjectName(QStringLiteral("editorAutoTypeRemoveAssoc"));
    m_autoTypeRemoveAssoc->setProperty("role", QStringLiteral("subtleAction"));
    m_autoTypeRemoveAssoc->setEnabled(false);
    assocButtonsRow->addWidget(m_autoTypeRemoveAssoc);
    assocButtonsRow->addStretch();

    assocLayout->addLayout(assocButtonsRow);
    autoTypeCardLayout->addWidget(m_autoTypeAssocContainer);
    rebuildAutoTypeAssociationsUi();
    body->addWidget(autoTypeCard);

    connect(m_autoTypeAssocToggle, &QPushButton::toggled, this, [this](bool expanded) {
        if (m_autoTypeAssocContainer) {
            m_autoTypeAssocContainer->setVisible(expanded);
        }
    });
    connect(m_autoTypeEnabled, &QCheckBox::toggled, this, [this](bool checked) {
        if (m_autoTypeSequence) {
            m_autoTypeSequence->setEnabled(checked);
        }
        if (m_autoTypeAssocList) {
            m_autoTypeAssocList->setEnabled(checked);
            m_autoTypeWindowCombo->setEnabled(checked);
            m_autoTypeAssocSequenceEdit->setEnabled(checked);
            m_autoTypeAddAssoc->setEnabled(checked);
            m_autoTypeRemoveAssoc->setEnabled(checked && m_autoTypeAssocList->currentRow() >= 0);
        }
        m_autoTypeChanged = true;
        markDirty();
    });
    connect(m_autoTypeSequence, &QLineEdit::textEdited, this, [this] {
        m_autoTypeChanged = true;
        markDirty();
    });
    connect(m_autoTypeAssocList, &QListWidget::currentRowChanged, this, [this](int row) {
        if (m_autoTypeRemoveAssoc) {
            m_autoTypeRemoveAssoc->setEnabled(m_autoTypeEnabled->isChecked() && row >= 0);
        }
    });
    connect(m_autoTypeAddAssoc, &QPushButton::clicked, this, [this] {
        const auto windowText = m_autoTypeWindowCombo->currentText().trimmed();
        const auto seqText = m_autoTypeAssocSequenceEdit->text().trimmed();
        if (windowText.isEmpty() && seqText.isEmpty()) {
            return;
        }
        m_autoTypeAssociations.append({windowText, seqText});
        if (m_autoTypeWindowCombo->lineEdit()) {
            m_autoTypeWindowCombo->lineEdit()->clear();
        }
        m_autoTypeAssocSequenceEdit->clear();
        m_autoTypeAssocsChanged = true;
        markDirty();
        rebuildAutoTypeAssociationsUi();
    });
    connect(m_autoTypeRemoveAssoc, &QPushButton::clicked, this, [this] {
        const int row = m_autoTypeAssocList ? m_autoTypeAssocList->currentRow() : -1;
        if (row < 0 || row >= m_autoTypeAssociations.size()) {
            return;
        }
        m_autoTypeAssociations.removeAt(row);
        m_autoTypeAssocsChanged = true;
        markDirty();
        rebuildAutoTypeAssociationsUi();
    });

#ifdef KPXC_FEATURE_BROWSER
    {
        const bool hasBrowserCustom =
            browserHideEntry || browserSkipAutoSubmit || browserOnlyHttpAuth || browserNotHttpAuth;
        auto* browserCard = new QFrame(panel);
        browserCard->setObjectName(QStringLiteral("editorBrowserCard"));
        browserCard->setProperty("card", true);
        auto* cardFrame = browserCard;
        // Match ModernTheme's #fieldCard appearance cleanly
        cardFrame->setObjectName(QStringLiteral("fieldCard"));
        auto* cardLayout = new QVBoxLayout(cardFrame);
        cardLayout->setContentsMargins(14, 12, 14, 12);
        cardLayout->setSpacing(8);

        auto* browserHeader = new QHBoxLayout;
        browserHeader->setSpacing(8);
        browserHeader->addWidget(makeLabel(tr("BROWSER INTEGRATION"), cardFrame, QStringLiteral("sectionHeader")), 1);
        m_browserToggle = new QPushButton(hasBrowserCustom ? tr("Hide") : tr("Configure"), cardFrame);
        m_browserToggle->setObjectName(QStringLiteral("editorBrowserToggle"));
        m_browserToggle->setProperty("role", QStringLiteral("subtleAction"));
        m_browserToggle->setCheckable(true);
        m_browserToggle->setChecked(hasBrowserCustom);
        ModernTheme::lockButtonWidthForLabels(m_browserToggle, {tr("Configure"), tr("Hide")});
        browserHeader->addWidget(m_browserToggle);
        cardLayout->addLayout(browserHeader);

        m_browserContainer = new QWidget(cardFrame);
        m_browserContainer->setObjectName(QStringLiteral("editorBrowserContainer"));
        m_browserContainer->setVisible(hasBrowserCustom);
        auto* browserLayout = new QVBoxLayout(m_browserContainer);
        browserLayout->setContentsMargins(0, 4, 0, 0);
        browserLayout->setSpacing(6);

        m_browserHideCheck = new QCheckBox(tr("Hide this entry from the browser extension"), m_browserContainer);
        m_browserHideCheck->setObjectName(QStringLiteral("editorBrowserHideCheck"));
        m_browserHideCheck->setChecked(browserHideEntry);
        browserLayout->addWidget(m_browserHideCheck);

        m_browserSkipAutoSubmitCheck = new QCheckBox(tr("Skip Auto-Submit for this entry"), m_browserContainer);
        m_browserSkipAutoSubmitCheck->setObjectName(QStringLiteral("editorBrowserSkipAutoSubmitCheck"));
        m_browserSkipAutoSubmitCheck->setChecked(browserSkipAutoSubmit);
        browserLayout->addWidget(m_browserSkipAutoSubmitCheck);

        m_browserOnlyHttpAuthCheck = new QCheckBox(tr("Use this entry only with HTTP Basic Auth"), m_browserContainer);
        m_browserOnlyHttpAuthCheck->setObjectName(QStringLiteral("editorBrowserOnlyHttpAuthCheck"));
        m_browserOnlyHttpAuthCheck->setChecked(browserOnlyHttpAuth);
        browserLayout->addWidget(m_browserOnlyHttpAuthCheck);

        m_browserNotHttpAuthCheck = new QCheckBox(tr("Do not use this entry with HTTP Basic Auth"), m_browserContainer);
        m_browserNotHttpAuthCheck->setObjectName(QStringLiteral("editorBrowserNotHttpAuthCheck"));
        m_browserNotHttpAuthCheck->setChecked(browserNotHttpAuth);
        browserLayout->addWidget(m_browserNotHttpAuthCheck);

        cardLayout->addWidget(m_browserContainer);
        body->addWidget(cardFrame);

        connect(m_browserToggle, &QPushButton::toggled, this, [this](bool expanded) {
            m_browserContainer->setVisible(expanded);
            m_browserToggle->setText(expanded ? tr("Hide") : tr("Configure"));
        });
        const auto onBrowserFlagToggled = [this] {
            m_browserChanged = true;
            markDirty();
        };
        connect(m_browserHideCheck, &QCheckBox::toggled, this, onBrowserFlagToggled);
        connect(m_browserSkipAutoSubmitCheck, &QCheckBox::toggled, this, onBrowserFlagToggled);
        connect(m_browserOnlyHttpAuthCheck, &QCheckBox::toggled, this, [this](bool checked) {
            if (checked && m_browserNotHttpAuthCheck->isChecked()) {
                const QSignalBlocker block(m_browserNotHttpAuthCheck);
                m_browserNotHttpAuthCheck->setChecked(false);
            }
            m_browserChanged = true;
            markDirty();
        });
        connect(m_browserNotHttpAuthCheck, &QCheckBox::toggled, this, [this](bool checked) {
            if (checked && m_browserOnlyHttpAuthCheck->isChecked()) {
                const QSignalBlocker block(m_browserOnlyHttpAuthCheck);
                m_browserOnlyHttpAuthCheck->setChecked(false);
            }
            m_browserChanged = true;
            markDirty();
        });
    }
#else
    Q_UNUSED(browserHideEntry)
    Q_UNUSED(browserSkipAutoSubmit)
    Q_UNUSED(browserOnlyHttpAuth)
    Q_UNUSED(browserNotHttpAuth)
#endif

#ifdef KPXC_FEATURE_SSHAGENT
    {
        auto* sshFrame = new QFrame(panel);
        sshFrame->setObjectName(QStringLiteral("fieldCard"));
        auto* sshCardLayout = new QVBoxLayout(sshFrame);
        sshCardLayout->setContentsMargins(14, 12, 14, 12);
        sshCardLayout->setSpacing(8);

        auto* sshHeader = new QHBoxLayout;
        sshHeader->setSpacing(8);
        sshHeader->addWidget(makeLabel(tr("SSH AGENT"), sshFrame, QStringLiteral("sectionHeader")), 1);
        m_sshToggle = new QPushButton(tr("Configure"), sshFrame);
        m_sshToggle->setObjectName(QStringLiteral("editorSshToggle"));
        m_sshToggle->setProperty("role", QStringLiteral("subtleAction"));
        m_sshToggle->setCheckable(true);
        ModernTheme::lockButtonWidthForLabels(m_sshToggle, {tr("Configure"), tr("Hide")});
        sshHeader->addWidget(m_sshToggle);
        sshCardLayout->addLayout(sshHeader);

        m_sshContainer = new QWidget(sshFrame);
        m_sshContainer->setObjectName(QStringLiteral("editorSshContainer"));
        m_sshContainer->setVisible(false);
        auto* sshLayout = new QVBoxLayout(m_sshContainer);
        sshLayout->setContentsMargins(0, 4, 0, 0);
        sshLayout->setSpacing(6);

        m_sshEnableCheck = new QCheckBox(tr("Allow use of SSH key for this entry"), m_sshContainer);
        m_sshEnableCheck->setObjectName(QStringLiteral("editorSshEnableCheck"));
        sshLayout->addWidget(m_sshEnableCheck);

        m_sshAddOnOpenCheck = new QCheckBox(tr("Add key to agent on unlock"), m_sshContainer);
        m_sshAddOnOpenCheck->setObjectName(QStringLiteral("editorSshAddOnOpenCheck"));
        m_sshAddOnOpenCheck->setToolTip(tr("Add key to agent when database is opened/unlocked"));
        sshLayout->addWidget(m_sshAddOnOpenCheck);

        m_sshRemoveOnCloseCheck = new QCheckBox(tr("Remove key from agent on lock"), m_sshContainer);
        m_sshRemoveOnCloseCheck->setObjectName(QStringLiteral("editorSshRemoveOnCloseCheck"));
        m_sshRemoveOnCloseCheck->setToolTip(tr("Remove key from agent when database is closed/locked"));
        sshLayout->addWidget(m_sshRemoveOnCloseCheck);

        m_sshConfirmCheck = new QCheckBox(tr("Require confirmation on use"), m_sshContainer);
        m_sshConfirmCheck->setObjectName(QStringLiteral("editorSshConfirmCheck"));
        m_sshConfirmCheck->setToolTip(tr("Require user confirmation when this key is used"));
        sshLayout->addWidget(m_sshConfirmCheck);

        auto* lifetimeHost = new QWidget(m_sshContainer);
        auto* lifetimeFlow = new FlowLayout(8, 4, lifetimeHost);
        lifetimeFlow->setContentsMargins(0, 0, 0, 0);
        m_sshLifetimeCheck = new QCheckBox(tr("Remove from agent after"), lifetimeHost);
        m_sshLifetimeCheck->setObjectName(QStringLiteral("editorSshLifetimeCheck"));
        m_sshLifetimeCheck->setToolTip(tr("Remove key from agent after specified seconds"));
        lifetimeFlow->addWidget(m_sshLifetimeCheck);
        m_sshLifetimeSpin = new QSpinBox(lifetimeHost);
        m_sshLifetimeSpin->setObjectName(QStringLiteral("editorSshLifetimeSpin"));
        m_sshLifetimeSpin->setRange(1, 86400);
        m_sshLifetimeSpin->setValue(600);
        m_sshLifetimeSpin->setSuffix(tr(" s"));
        lifetimeFlow->addWidget(m_sshLifetimeSpin);
        sshLayout->addWidget(lifetimeHost);

        auto* sourceForm = new QFormLayout;
        sourceForm->setContentsMargins(0, 4, 0, 0);
        sourceForm->setHorizontalSpacing(10);
        sourceForm->setVerticalSpacing(6);
        sourceForm->setRowWrapPolicy(QFormLayout::WrapLongRows);
        sourceForm->setFieldGrowthPolicy(QFormLayout::AllNonFixedFieldsGrow);

        m_sshAttachmentRadio = new QRadioButton(tr("Attachment"), m_sshContainer);
        m_sshAttachmentRadio->setObjectName(QStringLiteral("editorSshAttachmentRadio"));
        m_sshAttachmentCombo = new QComboBox(m_sshContainer);
        m_sshAttachmentCombo->setObjectName(QStringLiteral("editorSshAttachmentCombo"));
        m_sshAttachmentCombo->setSizeAdjustPolicy(QComboBox::AdjustToMinimumContentsLengthWithIcon);
        m_sshAttachmentCombo->setMinimumContentsLength(10);
        m_sshAttachmentCombo->setSizePolicy(QSizePolicy::Expanding, QSizePolicy::Fixed);
        sourceForm->addRow(m_sshAttachmentRadio, m_sshAttachmentCombo);

        m_sshFileRadio = new QRadioButton(tr("External file"), m_sshContainer);
        m_sshFileRadio->setObjectName(QStringLiteral("editorSshFileRadio"));
        m_sshFileRowHost = new QWidget(m_sshContainer);
        auto* fileRow = new QHBoxLayout(m_sshFileRowHost);
        fileRow->setContentsMargins(0, 0, 0, 0);
        fileRow->setSpacing(6);
        m_sshFileEdit = new QLineEdit(m_sshFileRowHost);
        m_sshFileEdit->setObjectName(QStringLiteral("editorSshFileEdit"));
        m_sshFileEdit->setMinimumWidth(60);
        m_sshFileEdit->setPlaceholderText(tr("~/.ssh/id_ed25519"));
        fileRow->addWidget(m_sshFileEdit, 1);
        m_sshBrowseButton = new QPushButton(tr("Browse…"), m_sshFileRowHost);
        m_sshBrowseButton->setObjectName(QStringLiteral("editorSshBrowseButton"));
        m_sshBrowseButton->setProperty("role", QStringLiteral("subtleAction"));
        fileRow->addWidget(m_sshBrowseButton);
        sourceForm->addRow(m_sshFileRadio, m_sshFileRowHost);

        sshLayout->addLayout(sourceForm);
        sshCardLayout->addWidget(m_sshContainer);
        body->addWidget(sshFrame);

        connect(m_sshToggle, &QPushButton::toggled, this, [this](bool expanded) {
            m_sshContainer->setVisible(expanded);
            m_sshToggle->setText(expanded ? tr("Hide") : tr("Configure"));
        });
        const auto onSshEdited = [this] {
            m_sshDraft.modified = true;
            markDirty();
            syncSshControls();
            updateSshKeyUi();
        };
        connect(m_sshEnableCheck, &QCheckBox::toggled, this, onSshEdited);
        connect(m_sshAddOnOpenCheck, &QCheckBox::toggled, this, onSshEdited);
        connect(m_sshRemoveOnCloseCheck, &QCheckBox::toggled, this, onSshEdited);
        connect(m_sshConfirmCheck, &QCheckBox::toggled, this, onSshEdited);
        connect(m_sshLifetimeCheck, &QCheckBox::toggled, this, onSshEdited);
        connect(m_sshLifetimeSpin, &QSpinBox::valueChanged, this, onSshEdited);
        connect(m_sshAttachmentRadio, &QRadioButton::toggled, this, onSshEdited);
        connect(m_sshFileRadio, &QRadioButton::toggled, this, onSshEdited);
        connect(m_sshAttachmentCombo, &QComboBox::currentIndexChanged, this, onSshEdited);
        connect(m_sshFileEdit, &QLineEdit::textEdited, this, onSshEdited);
        connect(m_sshBrowseButton, &QPushButton::clicked, this, [this] {
            const auto path = QFileDialog::getOpenFileName(this, tr("Select SSH private key file"));
            if (!path.isEmpty()) {
                m_sshFileEdit->setText(path);
                m_sshFileRadio->setChecked(true);
                m_sshDraft.modified = true;
                markDirty();
                syncSshControls();
                updateSshKeyUi();
            }
        });

        syncSshAttachmentChoices();
        syncSshControls();
        updateSshKeyUi();
    }
#endif

    body->addStretch();

    m_scroll->setWidget(panel);
    root->addWidget(m_scroll, 1);

    connect(m_addAttachmentButton, &QPushButton::clicked, this, [this] {
        const auto path = QFileDialog::getOpenFileName(this, tr("Attach file"));
        if (path.isEmpty()) {
            return;
        }
        QFile file(path);
        if (!file.open(QIODevice::ReadOnly)) {
            setError(tr("Failed to read file: %1").arg(file.errorString()));
            return;
        }
        addAttachmentData(QFileInfo(path).fileName(), file.readAll());
    });

    connect(cancelButton, &QPushButton::clicked, this, &EntryEditorWidget::cancelRequested);
    connect(saveButton, &QPushButton::clicked, this, &EntryEditorWidget::saveRequested);

    auto* escapeShortcut = new QShortcut(QKeySequence(Qt::Key_Escape), this);
    escapeShortcut->setContext(Qt::WidgetWithChildrenShortcut);
    connect(escapeShortcut, &QShortcut::activated, this, &EntryEditorWidget::cancelRequested);

    auto* saveShortcut = new QShortcut(QKeySequence(Qt::CTRL | Qt::Key_Return), this);
    saveShortcut->setContext(Qt::WidgetWithChildrenShortcut);
    connect(saveShortcut, &QShortcut::activated, this, &EntryEditorWidget::saveRequested);

    connect(m_groupCombo, &QComboBox::currentIndexChanged, this, [this] {
        if (m_groupCombo->currentData().toUuid() != m_initialGroupId) {
            markDirty();
        }
    });
    connect(m_templateCombo, &QComboBox::currentIndexChanged, this, [this] {
        for (const auto& row : m_templateRows) {
            if (row.type == VaultSession::FieldType::Divider) {
                continue;
            }
            const bool edited = m_editedTemplateKeys.contains(row.key);
            if (!edited && row.isProtected) {
                continue;
            }
            if (row.text) {
                m_draftTemplateValues.insert(row.key, row.text->toPlainText());
            } else if (row.yearMonthPicker) {
                m_draftTemplateValues.insert(row.key, row.yearMonthPicker->rawValue());
            } else if (row.datePicker) {
                m_draftTemplateValues.insert(row.key, row.datePicker->rawValue());
            } else if (row.line) {
                m_draftTemplateValues.insert(row.key, row.line->text());
            }
        }
        m_selectedTemplateId = m_templateCombo->currentData().toString();
        m_templateChanged = true;
        markDirty();
        const auto* active = findTemplateById(m_templates, m_selectedTemplateId);
        if (m_isNew && !m_iconChanged) {
            setSelectedIcon(active ? active->iconNumber : 0, active ? active->iconUuid : QUuid(), {}, false);
        }
        if (m_isNew && m_userName && !m_userName->isModified()) {
            if (active && !templateIncludesKey(active, EntryAttributes::UserNameKey)) {
                m_userName->clear();
            } else if (!active && m_userName->text().isEmpty() && !m_defaultUserName.isEmpty()) {
                m_userName->setText(m_defaultUserName);
            }
        }
        rebuildTemplateFields();
        updateLoginFieldsVisibility();
#ifdef KPXC_FEATURE_SSHAGENT
        updateSshKeyUi();
#endif
    });
    connect(m_showLoginFields, &QCheckBox::toggled, this, [this] { updateLoginFieldsVisibility(); });

    connect(m_showTotpSecret, &QPushButton::toggled, this, [this](bool show) {
        m_totpSecret->setEchoMode(show ? QLineEdit::Normal : QLineEdit::Password);
        m_showTotpSecret->setText(show ? tr("Hide") : tr("Show"));
        m_showTotpSecret->setIcon(
            icons()->icon(show ? QStringLiteral("password-show-off") : QStringLiteral("password-show-on")));
    });
    if (m_addTotp) {
        connect(m_addTotp, &QCheckBox::toggled, this, [this] {
            markDirty();
            updateTotpState();
        });
    }
    if (m_replaceTotp) {
        connect(m_replaceTotp, &QCheckBox::toggled, this, [this](bool checked) {
            if (checked && m_removeTotp) {
                const QSignalBlocker block(m_removeTotp);
                m_removeTotp->setChecked(false);
            }
            markDirty();
            updateTotpState();
        });
    }
    if (m_removeTotp) {
        connect(m_removeTotp, &QCheckBox::toggled, this, [this](bool checked) {
            if (checked && m_replaceTotp) {
                const QSignalBlocker block(m_replaceTotp);
                m_replaceTotp->setChecked(false);
            }
            if (checked) {
                m_totpSecret->clear();
            }
            markDirty();
            updateTotpState();
        });
    }
    connect(m_iconButton, &QPushButton::clicked, this, &EntryEditorWidget::iconPickRequested);
    connect(m_pasteTotpUri, &QPushButton::clicked, this, [this] {
        if (const auto* cb = QApplication::clipboard()) {
            const auto text = cb->text().trimmed();
            if (!text.isEmpty()) {
                m_totpSecret->setText(text);
                markDirty();
                updateTotpState();
            }
        }
    });
    connect(m_totpSecret, &QLineEdit::textEdited, this, [this] {
        markDirty();
        updateTotpState();
    });
    connect(m_totpType, &QComboBox::currentIndexChanged, this, [this] {
        markDirty();
        updateTotpState();
    });
    connect(m_totpDigits, &QSpinBox::valueChanged, this, &EntryEditorWidget::markDirty);
    connect(m_totpStep, &QSpinBox::valueChanged, this, &EntryEditorWidget::markDirty);
    connect(m_totpAlgorithm, &QComboBox::currentIndexChanged, this, &EntryEditorWidget::markDirty);

    connect(m_tagsEdit, &QLineEdit::textEdited, this, [this] {
        m_tagsChanged = true;
        markDirty();
        syncTagButtons();
    });
    connect(m_customFields, &CustomFieldsEditor::modified, this, &EntryEditorWidget::markDirty);

    rebuildTemplateFields();
    updateLoginFieldsVisibility();
    updatePasswordStrengthDisplay();
    updateTotpState();
}

void EntryEditorWidget::addStandardRow(QFormLayout* form, const VaultSession::Field& field)
{
    auto* parent = form->parentWidget();
    StandardRow row;
    row.key = field.key;
    row.protectedValue = field.protectedValue;
    row.hasValue = field.hasValue;

    if (field.key == EntryAttributes::PasswordKey) {
        auto* container = new QWidget(parent);
        auto* vbox = new QVBoxLayout(container);
        vbox->setContentsMargins(0, 0, 0, 0);
        vbox->setSpacing(6);

        auto* controls = new QHBoxLayout;
        m_password = new QLineEdit(container);
        m_password->setObjectName(QStringLiteral("editorPassword"));
        m_password->setMinimumWidth(60);
        m_password->setSizePolicy(QSizePolicy::Expanding, QSizePolicy::Fixed);
        m_password->setEchoMode(QLineEdit::Password);
        m_password->setFont(QFontDatabase::systemFont(QFontDatabase::FixedFont));
        m_password->setPlaceholderText(tr("Enter password"));
        m_password->setAccessibleName(field.label);
        if (!m_isNew && field.hasValue) {
            m_password->setText(m_initialSecrets.value(EntryAttributes::PasswordKey));
        }
        controls->addWidget(m_password, 1);

        m_showPassword = new QPushButton(tr("Show"), container);
        m_showPassword->setObjectName(QStringLiteral("editorShowPassword"));
        m_showPassword->setIcon(icons()->icon(QStringLiteral("password-show-on")));
        m_showPassword->setProperty("role", QStringLiteral("subtleAction"));
        m_showPassword->setCheckable(true);
        ModernTheme::lockButtonWidthForLabels(m_showPassword, {tr("Show"), tr("Hide")});
        controls->addWidget(m_showPassword);

        m_generateToggle = new QPushButton(tr("Generate"), container);
        m_generateToggle->setObjectName(QStringLiteral("editorGenerateToggle"));
        m_generateToggle->setIcon(icons()->icon(QStringLiteral("password-generator")));
        m_generateToggle->setProperty("role", QStringLiteral("subtleAction"));
        m_generateToggle->setCheckable(true);
        controls->addWidget(m_generateToggle);
        vbox->addLayout(controls);

        auto* strengthRow = new QHBoxLayout;
        m_strengthBar = new QProgressBar(container);
        m_strengthBar->setObjectName(QStringLiteral("strengthProgressBar"));
        m_strengthBar->setRange(0, 100);
        m_strengthBar->setTextVisible(false);
        m_strengthBar->setFixedHeight(6);
        m_strengthLabel = makeLabel({}, container, QStringLiteral("infoText"));
        m_strengthLabel->setWordWrap(false);
        strengthRow->addWidget(m_strengthBar, 1);
        strengthRow->addWidget(m_strengthLabel);
        vbox->addLayout(strengthRow);

        m_generator = new PasswordGeneratorPanel(PasswordGeneratorPanel::Mode::Inline, container);
        m_generator->setObjectName(QStringLiteral("editorPasswordGenerator"));
        m_generator->setVisible(false);
        vbox->addWidget(m_generator);

        m_passwordLabel = makeLabel(field.label, parent, QStringLiteral("fieldLabel"));
        form->addRow(m_passwordLabel, container);

        row.line = m_password;
        row.show = m_showPassword;
        m_standardRows.append(row);

        connect(m_showPassword, &QPushButton::toggled, this, [this](bool show) {
            m_password->setEchoMode(show ? QLineEdit::Normal : QLineEdit::Password);
            m_showPassword->setText(show ? tr("Hide") : tr("Show"));
            m_showPassword->setIcon(
                icons()->icon(show ? QStringLiteral("password-show-off") : QStringLiteral("password-show-on")));
        });
        connect(m_generateToggle, &QPushButton::toggled, this, [this](bool visible) {
            if (visible && m_generator) {
                m_generator->ensureInitialized();
            }
            if (m_generator) {
                m_generator->setVisible(visible);
            }
        });
        connect(m_password, &QLineEdit::textChanged, this, [this] {
            m_passwordChanged = true;
            m_editedStandardKeys.insert(EntryAttributes::PasswordKey);
            markDirty();
            m_strengthTimer.start();
#ifdef KPXC_FEATURE_SSHAGENT
            updateSshKeyUi();
#endif
        });
        connect(m_generator, &PasswordGeneratorPanel::passwordAccepted, this, [this](const QString& generated) {
            {
                const QSignalBlocker block(m_password);
                m_password->setText(generated);
            }
            m_passwordChanged = true;
            m_editedStandardKeys.insert(EntryAttributes::PasswordKey);
            markDirty();
            m_strengthTimer.stop();
            updatePasswordStrengthDisplay();
            m_generateToggle->setChecked(false);
        });
        return;
    }

    const QString initialValue = field.protectedValue
                                     ? ((!m_isNew && field.hasValue) ? m_initialSecrets.value(field.key) : QString())
                                     : field.value;
    const bool isNotes = (field.key == EntryAttributes::NotesKey);
    const bool isMultiline = isNotes || initialValue.contains(QLatin1Char('\n'));
    const QString fieldKey = field.key;

    if (isMultiline) {
        if (field.protectedValue && !m_isNew && field.hasValue && !initialValue.isEmpty()) {
            auto* container = new QWidget(parent);
            auto* vbox = new QVBoxLayout(container);
            vbox->setContentsMargins(0, 0, 0, 0);
            vbox->setSpacing(6);

            auto* controls = new QHBoxLayout;
            controls->setSpacing(8);
            auto* maskLabel = makeLabel(multilineMaskText(initialValue), container, QStringLiteral("infoText"));
            controls->addWidget(maskLabel, 1);

            row.show = new QPushButton(tr("Show"), container);
            row.show->setObjectName(isNotes ? QStringLiteral("editorShowNotes")
                                            : QStringLiteral("editorShowStandard_%1").arg(field.key));
            row.show->setProperty("role", QStringLiteral("subtleAction"));
            row.show->setIcon(icons()->icon(QStringLiteral("password-show-on")));
            row.show->setCheckable(true);
            row.show->setAccessibleName(tr("Show %1").arg(field.label));
            ModernTheme::lockButtonWidthForLabels(row.show, {tr("Show"), tr("Hide")});
            controls->addWidget(row.show);
            vbox->addLayout(controls);

            row.text = new QPlainTextEdit(container);
            row.text->setPlainText(initialValue);
            if (isNotes) {
                row.text->setObjectName(QStringLiteral("editorNotes"));
            }
            row.text->setMinimumHeight(row.text->fontMetrics().lineSpacing() * 5 + 14);
            row.text->setAccessibleName(field.label);
            row.text->setVisible(false);
            vbox->addWidget(row.text);
            form->addRow(makeLabel(field.label, parent, QStringLiteral("fieldLabel")), container);

            connect(row.show,
                    &QPushButton::toggled,
                    row.text,
                    [text = row.text, showBtn = row.show, maskLabel, isNotes](bool show) {
                        text->setVisible(show);
                        showBtn->setText(show ? tr("Hide") : tr("Show"));
                        showBtn->setIcon(icons()->icon(show ? QStringLiteral("password-show-off")
                                                            : QStringLiteral("password-show-on")));
                        maskLabel->setText(show ? (isNotes ? tr("Protected notes") : tr("Protected value"))
                                                : multilineMaskText(text->toPlainText()));
                        if (show) {
                            text->setFocus();
                        }
                    });
            connect(row.text, &QPlainTextEdit::textChanged, this, [this, fieldKey] {
                m_editedStandardKeys.insert(fieldKey);
                markDirty();
            });
        } else {
            row.text = new QPlainTextEdit(parent);
            row.text->setPlainText(initialValue);
            if (isNotes) {
                row.text->setObjectName(QStringLiteral("editorNotes"));
            }
            row.text->setMinimumHeight(row.text->fontMetrics().lineSpacing() * 5 + 14);
            row.text->setAccessibleName(field.label);
            form->addRow(makeLabel(field.label, parent, QStringLiteral("fieldLabel")), row.text);
            connect(row.text, &QPlainTextEdit::textChanged, this, [this, fieldKey] {
                m_editedStandardKeys.insert(fieldKey);
                markDirty();
            });
        }
    } else {
        row.line = new QLineEdit(parent);
        row.line->setText(initialValue);
        row.line->setAccessibleName(field.label);
        if (field.key == EntryAttributes::TitleKey) {
            row.line->setObjectName(QStringLiteral("editorTitle"));
            m_title = row.line;
        } else if (field.key == EntryAttributes::UserNameKey) {
            row.line->setObjectName(QStringLiteral("editorUsername"));
            m_userName = row.line;
        } else if (field.key == EntryAttributes::URLKey) {
            row.line->setObjectName(QStringLiteral("editorUrl"));
            row.line->setPlaceholderText(QStringLiteral("https://example.com"));
            m_url = row.line;
        }

        if (field.protectedValue) {
            row.line->setEchoMode(QLineEdit::Password);
            row.line->setFont(QFontDatabase::systemFont(QFontDatabase::FixedFont));
            auto* controls = new QHBoxLayout;
            controls->setSpacing(6);
            controls->addWidget(row.line, 1);

            row.show = new QPushButton(tr("Show"), parent);
            row.show->setObjectName(QStringLiteral("editorShowStandard_%1").arg(field.key));
            row.show->setProperty("role", QStringLiteral("subtleAction"));
            row.show->setIcon(icons()->icon(QStringLiteral("password-show-on")));
            row.show->setCheckable(true);
            row.show->setAccessibleName(tr("Show %1").arg(field.label));
            ModernTheme::lockButtonWidthForLabels(row.show, {tr("Show"), tr("Hide")});
            controls->addWidget(row.show);
            auto* rowLabel = makeLabel(field.label, parent, QStringLiteral("fieldLabel"));
            if (field.key == EntryAttributes::UserNameKey) {
                m_userNameLabel = rowLabel;
            } else if (field.key == EntryAttributes::URLKey) {
                m_urlLabel = rowLabel;
            }
            form->addRow(rowLabel, controls);

            connect(row.show, &QPushButton::toggled, row.line, [line = row.line, showBtn = row.show](bool show) {
                line->setEchoMode(show ? QLineEdit::Normal : QLineEdit::Password);
                showBtn->setText(show ? tr("Hide") : tr("Show"));
                showBtn->setIcon(
                    icons()->icon(show ? QStringLiteral("password-show-off") : QStringLiteral("password-show-on")));
            });
        } else {
            auto* rowLabel = makeLabel(field.label, parent, QStringLiteral("fieldLabel"));
            if (field.key == EntryAttributes::UserNameKey) {
                m_userNameLabel = rowLabel;
            } else if (field.key == EntryAttributes::URLKey) {
                m_urlLabel = rowLabel;
            }
            form->addRow(rowLabel, row.line);
        }

        connect(row.line, &QLineEdit::textChanged, this, [this, fieldKey] {
            m_editedStandardKeys.insert(fieldKey);
            markDirty();
        });
    }

    m_standardRows.append(row);
}

void EntryEditorWidget::rebuildTemplateFields()
{
    m_templateRows.clear();
    while (m_templateFieldsLayout->rowCount() > 0) {
        m_templateFieldsLayout->removeRow(0);
    }

    QList<VaultSession::TemplateField> schema;
    QString activeTemplateName;
    if (const auto* active = findTemplateById(m_templates, m_selectedTemplateId)) {
        schema = active->fields;
        activeTemplateName = active->name;
    } else if (!m_isNew && !m_templateChanged && !m_initialTemplateFields.isEmpty()) {
        auto existingList = m_initialTemplateFields.values();
        std::sort(
            existingList.begin(), existingList.end(), [](const VaultSession::Field& a, const VaultSession::Field& b) {
                if (a.templatePosition != b.templatePosition) {
                    return a.templatePosition < b.templatePosition;
                }
                return QString::compare(a.key, b.key, Qt::CaseInsensitive) < 0;
            });
        for (const auto& f : existingList) {
            schema.append({f.key, f.label, f.fieldType, f.protectedValue, f.custom, f.templatePosition, {}});
        }
    }

    for (const auto& sf : schema) {
        if (!sf.custom) {
            continue;
        }

        if (sf.type == VaultSession::FieldType::Divider) {
            auto* dividerWidget = new QWidget(m_templateFieldsHost);
            auto* divLayout = new QVBoxLayout(dividerWidget);
            divLayout->setContentsMargins(0, 6, 0, 2);
            divLayout->setSpacing(4);
            auto* line = new QFrame(dividerWidget);
            line->setObjectName(QStringLiteral("fieldDivider"));
            line->setFrameShape(QFrame::HLine);
            line->setFixedHeight(1);
            divLayout->addWidget(line);
            if (!sf.label.isEmpty()) {
                auto* lbl = makeLabel(sf.label.toUpper(), dividerWidget, QStringLiteral("sectionHeader"));
                lbl->setObjectName(QStringLiteral("editorTemplateDivider_%1").arg(sf.key));
                divLayout->addWidget(lbl);
            }
            m_templateFieldsLayout->addRow(dividerWidget);
            continue;
        }

        TemplateRow row;
        row.key = sf.key;
        row.label = sf.label;
        row.type = sf.type;
        const auto existingIt = m_initialCustomFields.constFind(sf.key);
        const bool existed = (existingIt != m_initialCustomFields.constEnd());
        row.existsOnEntry = existed;
        row.originallyProtected = existed && existingIt->protectedValue;
        row.hasValue = existed && existingIt->hasValue;

        QString initialValue;
        if (m_draftTemplateValues.contains(sf.key)) {
            initialValue = m_draftTemplateValues.value(sf.key);
        } else if (existed && row.originallyProtected) {
            initialValue = row.hasValue ? m_initialSecrets.value(sf.key) : QString();
        } else if (existed && !row.originallyProtected) {
            initialValue = existingIt->value;
        } else if (m_isNew && !sf.defaultValue.isEmpty()) {
            initialValue = sf.defaultValue;
        }

        const bool isProtected = row.originallyProtected
                                 || (sf.type == VaultSession::FieldType::ProtectedInline
                                     || sf.type == VaultSession::FieldType::ProtectedMultiline);
        row.isProtected = isProtected;
        QString baselineValue;
        if (existed && !row.originallyProtected) {
            baselineValue = existingIt->value;
        } else if (!existed && m_isNew && !sf.defaultValue.isEmpty()) {
            baselineValue = sf.defaultValue;
        }
        const auto effectiveType = VaultSession::resolveEffectiveFieldType(
            sf.type, isProtected, sf.key, sf.label, activeTemplateName, baselineValue);
        row.type = effectiveType;
        const QString fieldKey = sf.key;

        if (isProtected) {
            const bool isMultiline =
                (sf.type == VaultSession::FieldType::ProtectedMultiline) || initialValue.contains(QLatin1Char('\n'));
            if (isMultiline) {
                auto* container = new QWidget(m_templateFieldsHost);
                auto* vbox = new QVBoxLayout(container);
                vbox->setContentsMargins(0, 0, 0, 0);
                vbox->setSpacing(6);

                const bool startMasked = !initialValue.isEmpty();
                auto* controls = new QHBoxLayout;
                controls->setSpacing(8);
                auto* maskLabel =
                    makeLabel(startMasked ? multilineMaskText(initialValue) : tr("Protected multiline value"),
                              container,
                              QStringLiteral("infoText"));
                controls->addWidget(maskLabel, 1);

                row.show = new QPushButton(startMasked ? tr("Show") : tr("Hide"), container);
                row.show->setObjectName(QStringLiteral("editorTemplateShow_%1").arg(sf.key));
                row.show->setProperty("role", QStringLiteral("subtleAction"));
                row.show->setIcon(icons()->icon(startMasked ? QStringLiteral("password-show-on")
                                                            : QStringLiteral("password-show-off")));
                row.show->setCheckable(true);
                row.show->setChecked(!startMasked);
                row.show->setAccessibleName(tr("Show %1").arg(sf.label));
                ModernTheme::lockButtonWidthForLabels(row.show, {tr("Show"), tr("Hide")});
                controls->addWidget(row.show);
                vbox->addLayout(controls);

                row.text = new QPlainTextEdit(container);
                row.text->setObjectName(QStringLiteral("editorTemplateField_%1").arg(sf.key));
                row.text->setPlainText(initialValue);
                row.text->setMinimumHeight(row.text->fontMetrics().lineSpacing() * 4 + 12);
                row.text->setAccessibleName(sf.label);
                row.text->setVisible(!startMasked);
                vbox->addWidget(row.text);

                connect(row.show,
                        &QPushButton::toggled,
                        row.text,
                        [text = row.text, showBtn = row.show, maskLabel](bool show) {
                            text->setVisible(show);
                            showBtn->setText(show ? tr("Hide") : tr("Show"));
                            showBtn->setIcon(icons()->icon(show ? QStringLiteral("password-show-off")
                                                                : QStringLiteral("password-show-on")));
                            maskLabel->setText(show ? tr("Protected multiline value")
                                                    : multilineMaskText(text->toPlainText()));
                            if (show) {
                                text->setFocus();
                            }
                        });
                connect(row.text, &QPlainTextEdit::textChanged, this, [this, fieldKey] {
                    m_editedTemplateKeys.insert(fieldKey);
                    markDirty();
                });
                m_templateFieldsLayout->addRow(makeLabel(sf.label, m_templateFieldsHost, QStringLiteral("fieldLabel")),
                                               container);
            } else {
                auto* controls = new QHBoxLayout;
                controls->setSpacing(6);
                row.line = new QLineEdit(m_templateFieldsHost);
                row.line->setObjectName(QStringLiteral("editorTemplateField_%1").arg(sf.key));
                row.line->setMinimumWidth(60);
                row.line->setSizePolicy(QSizePolicy::Expanding, QSizePolicy::Fixed);
                row.line->setEchoMode(QLineEdit::Password);
                row.line->setFont(QFontDatabase::systemFont(QFontDatabase::FixedFont));
                row.line->setPlaceholderText(tr("Enter value"));
                row.line->setAccessibleName(sf.label);
                if (!initialValue.isEmpty()) {
                    row.line->setText(initialValue);
                }
                controls->addWidget(row.line, 1);

                row.show = new QPushButton(tr("Show"), m_templateFieldsHost);
                row.show->setObjectName(QStringLiteral("editorTemplateShow_%1").arg(sf.key));
                row.show->setProperty("role", QStringLiteral("subtleAction"));
                row.show->setIcon(icons()->icon(QStringLiteral("password-show-on")));
                row.show->setCheckable(true);
                row.show->setAccessibleName(tr("Show %1").arg(sf.label));
                ModernTheme::lockButtonWidthForLabels(row.show, {tr("Show"), tr("Hide")});
                controls->addWidget(row.show);

                connect(row.show, &QPushButton::toggled, row.line, [line = row.line, showBtn = row.show](bool show) {
                    line->setEchoMode(show ? QLineEdit::Normal : QLineEdit::Password);
                    showBtn->setText(show ? tr("Hide") : tr("Show"));
                    showBtn->setIcon(
                        icons()->icon(show ? QStringLiteral("password-show-off") : QStringLiteral("password-show-on")));
                });
                connect(row.line, &QLineEdit::textChanged, this, [this, fieldKey] {
                    m_editedTemplateKeys.insert(fieldKey);
                    markDirty();
                });
                m_templateFieldsLayout->addRow(makeLabel(sf.label, m_templateFieldsHost, QStringLiteral("fieldLabel")),
                                               controls);
            }
        } else if (effectiveType == VaultSession::FieldType::YearMonth) {
            row.yearMonthPicker = new YearMonthPickerWidget(m_templateFieldsHost);
            row.yearMonthPicker->setObjectName(QStringLiteral("editorTemplateField_%1").arg(sf.key));
            row.yearMonthPicker->setFieldAccessibleName(sf.label);
            row.yearMonthPicker->setRawValue(initialValue);
            m_templateFieldsLayout->addRow(makeLabel(sf.label, m_templateFieldsHost, QStringLiteral("fieldLabel")),
                                           row.yearMonthPicker);
            connect(row.yearMonthPicker, &YearMonthPickerWidget::valueChanged, this, [this, fieldKey] {
                m_editedTemplateKeys.insert(fieldKey);
                markDirty();
            });
        } else if (effectiveType == VaultSession::FieldType::Date) {
            row.datePicker = new IsoDatePickerWidget(m_templateFieldsHost);
            row.datePicker->setObjectName(QStringLiteral("editorTemplateField_%1").arg(sf.key));
            row.datePicker->setFieldAccessibleName(sf.label);
            row.datePicker->setRawValue(initialValue);
            m_templateFieldsLayout->addRow(makeLabel(sf.label, m_templateFieldsHost, QStringLiteral("fieldLabel")),
                                           row.datePicker);
            connect(row.datePicker, &IsoDatePickerWidget::valueChanged, this, [this, fieldKey] {
                m_editedTemplateKeys.insert(fieldKey);
                markDirty();
            });
        } else if (effectiveType == VaultSession::FieldType::Multiline || initialValue.contains(QLatin1Char('\n'))) {
            row.text = new QPlainTextEdit(m_templateFieldsHost);
            row.text->setObjectName(QStringLiteral("editorTemplateField_%1").arg(sf.key));
            row.text->setPlainText(initialValue);
            row.text->setMinimumHeight(row.text->fontMetrics().lineSpacing() * 4 + 12);
            row.text->setAccessibleName(sf.label);
            if (sf.key == QLatin1String("Public Key")) {
                row.text->setFont(QFontDatabase::systemFont(QFontDatabase::FixedFont));
            }
            m_templateFieldsLayout->addRow(makeLabel(sf.label, m_templateFieldsHost, QStringLiteral("fieldLabel")),
                                           row.text);
            connect(row.text, &QPlainTextEdit::textChanged, this, [this, fieldKey] {
                m_editedTemplateKeys.insert(fieldKey);
                markDirty();
            });
        } else {
            row.line = new QLineEdit(m_templateFieldsHost);
            row.line->setObjectName(QStringLiteral("editorTemplateField_%1").arg(sf.key));
            row.line->setText(initialValue);
            row.line->setAccessibleName(sf.label);
            if (sf.key == QLatin1String("Key Type") || sf.key == QLatin1String("Fingerprint")) {
                row.line->setFont(QFontDatabase::systemFont(QFontDatabase::FixedFont));
            }
            if (sf.type == VaultSession::FieldType::Url) {
                row.line->setPlaceholderText(QStringLiteral("https://example.com"));
            }
            m_templateFieldsLayout->addRow(makeLabel(sf.label, m_templateFieldsHost, QStringLiteral("fieldLabel")),
                                           row.line);
            connect(row.line, &QLineEdit::textChanged, this, [this, fieldKey] {
                m_editedTemplateKeys.insert(fieldKey);
                markDirty();
            });
        }

        m_templateRows.append(row);
    }

    m_templateFieldsHost->setVisible(m_templateFieldsLayout->rowCount() > 0);
}

void EntryEditorWidget::updateLoginFieldsVisibility()
{
    const auto* active = findTemplateById(m_templates, m_selectedTemplateId);
    const bool hasSelectedTemplate = !m_selectedTemplateId.isEmpty();
    const bool isSshKey = isSshKeyTemplateActive();
    const bool templateHasLogin = !hasSelectedTemplate || !active
                                  || templateIncludesKey(active, EntryAttributes::UserNameKey)
                                  || templateIncludesKey(active, EntryAttributes::PasswordKey)
                                  || templateIncludesKey(active, EntryAttributes::URLKey);
    const bool hasUserName = m_userName && !m_userName->text().trimmed().isEmpty();
    const bool hasUrl = m_url && !m_url->text().trimmed().isEmpty();
    const bool hasTotpAction = (m_addTotp && m_addTotp->isChecked()) || (m_replaceTotp && m_replaceTotp->isChecked());
    const bool hasTotp = (!m_isNew && m_initialTotpConfigured) || hasTotpAction;
    const bool hasExtraLoginValues = hasUserName || hasUrl || hasTotp;
    const bool hasEnteredLogin =
        m_hasLoginValues || hasExtraLoginValues || (m_password && !m_password->text().isEmpty()) || m_passwordChanged;

    if (m_passwordLabel && m_password) {
        m_passwordLabel->setText(isSshKey ? tr("Passphrase (optional)") : tr("Password"));
        m_password->setPlaceholderText(isSshKey ? tr("Optional — required only if private key is encrypted")
                                                : tr("Enter password"));
    }

    const auto setLoginExtrasVisible = [this](bool visible) {
        if (m_userNameLabel) {
            m_userNameLabel->setVisible(visible);
        }
        if (m_userName) {
            m_userName->setVisible(visible);
        }
        if (m_urlLabel) {
            m_urlLabel->setVisible(visible);
        }
        if (m_url) {
            m_url->setVisible(visible);
        }
        if (m_totpLabel) {
            m_totpLabel->setVisible(visible);
        }
        if (m_totpSection) {
            m_totpSection->setVisible(visible);
        }
    };

    if (isSshKey) {
        // Keep Passphrase accessible on SSH Key entries while tucking Username/URL/TOTP behind the toggle unless
        // populated.
        m_showLoginFields->setText(tr("Show extra login fields"));
        m_showLoginFields->setToolTip(tr("Show Username, URL, and one-time password fields"));
        m_loginContainer->setVisible(true);
        const bool showExtras = hasExtraLoginValues || m_showLoginFields->isChecked();
        m_showLoginFields->setVisible(!hasExtraLoginValues);
        setLoginExtrasVisible(showExtras);
        return;
    }

    m_showLoginFields->setText(tr("Show login fields"));
    m_showLoginFields->setToolTip(tr("Show Username, Password, URL, and one-time password fields"));
    setLoginExtrasVisible(true);
    if (templateHasLogin || hasEnteredLogin) {
        m_showLoginFields->setVisible(false);
        m_loginContainer->setVisible(true);
    } else {
        m_showLoginFields->setVisible(true);
        m_loginContainer->setVisible(m_showLoginFields->isChecked());
    }
}

bool EntryEditorWidget::isNewEntry() const
{
    return m_isNew;
}

bool EntryEditorWidget::isDirty() const
{
    return m_dirty || m_customFields->isDirty();
}

QUuid EntryEditorWidget::selectedGroupId() const
{
    return m_groupCombo ? m_groupCombo->currentData().toUuid() : m_initialGroupId;
}

int EntryEditorWidget::selectedIconNumber() const
{
    return m_iconNumber;
}

QUuid EntryEditorWidget::selectedIconUuid() const
{
    return m_iconUuid;
}

QString EntryEditorWidget::currentUrl() const
{
    return m_url ? m_url->text().trimmed() : QString();
}

void EntryEditorWidget::setSelectedIcon(int iconNumber,
                                        const QUuid& iconUuid,
                                        const QPixmap& preview,
                                        bool markModified)
{
    m_iconNumber = iconNumber;
    m_iconUuid = iconUuid;
    if (m_iconButton) {
        auto pix = preview;
        if (pix.isNull()) {
            pix = databaseIcons()->icon(std::max(0, iconNumber), IconSize::Large);
        }
        m_iconButton->setIcon(QIcon(pix));
    }
    if (markModified) {
        m_iconChanged = true;
        markDirty();
    }
}

void EntryEditorWidget::addAttachmentData(const QString& name, const QByteArray& data)
{
    const auto trimmed = name.trimmed();
    if (trimmed.isEmpty()) {
        return;
    }
    m_stagedAttachmentsRemove.removeAll(trimmed);
    m_stagedAttachmentsAdd.insert(trimmed, data);
    markDirty();
    rebuildAttachmentsUi();
}

void EntryEditorWidget::rebuildAttachmentsUi()
{
    if (!m_attachmentsListLayout || !m_attachmentsListHost) {
        return;
    }
    while (auto* item = m_attachmentsListLayout->takeAt(0)) {
        if (auto* w = item->widget()) {
            w->deleteLater();
        }
        delete item;
    }

    const auto locale = QLocale::system();
    QSet<QString> existingKeys;
    for (const auto& att : m_existingAttachments) {
        existingKeys.insert(att.key);
    }

    auto addRow = [&](const QString& key, int sizeBytes, bool isExisting, bool isStaged) {
        auto* rowHost = new QWidget(m_attachmentsListHost);
        auto* row = new QHBoxLayout(rowHost);
        row->setContentsMargins(0, 2, 0, 2);
        row->setSpacing(8);

        const QString metaText = isStaged ? tr("%1 (%2 · staged)").arg(key, locale.formattedDataSize(sizeBytes))
                                          : tr("%1 (%2)").arg(key, locale.formattedDataSize(sizeBytes));
        auto* titleLbl = makeLabel(metaText, rowHost, QStringLiteral("fieldValue"));
        titleLbl->setSizePolicy(QSizePolicy::Ignored, QSizePolicy::Preferred);
        row->addWidget(titleLbl, 1);

        auto* removeBtn = new QPushButton(tr("Remove"), rowHost);
        removeBtn->setObjectName(QStringLiteral("editorRemoveAttachment_%1").arg(key));
        removeBtn->setProperty("role", QStringLiteral("subtleAction"));
        row->addWidget(removeBtn);

        connect(removeBtn, &QPushButton::clicked, this, [this, key, isExisting]() {
            if (m_stagedAttachmentsAdd.contains(key)) {
                VaultSession::scrubSecret(m_stagedAttachmentsAdd[key]);
                m_stagedAttachmentsAdd.remove(key);
            }
            if (isExisting && !m_stagedAttachmentsRemove.contains(key)) {
                m_stagedAttachmentsRemove.append(key);
            }
            markDirty();
            rebuildAttachmentsUi();
        });
        m_attachmentsListLayout->addWidget(rowHost);
    };

    bool anyShown = false;
    for (const auto& att : m_existingAttachments) {
        if (att.key == QLatin1String("KeeAgent.settings") || m_stagedAttachmentsRemove.contains(att.key)
            || m_stagedAttachmentsAdd.contains(att.key)) {
            continue;
        }
        anyShown = true;
        addRow(att.key, att.size, true, false);
    }
    for (auto it = m_stagedAttachmentsAdd.cbegin(); it != m_stagedAttachmentsAdd.cend(); ++it) {
        if (it.key() == QLatin1String("KeeAgent.settings")) {
            continue;
        }
        anyShown = true;
        addRow(it.key(), it.value().size(), existingKeys.contains(it.key()), true);
    }
    if (!anyShown) {
        m_attachmentsListLayout->addWidget(
            makeLabel(tr("No attachments."), m_attachmentsListHost, QStringLiteral("infoText")));
    }
    syncSshAttachmentChoices();
#ifdef KPXC_FEATURE_SSHAGENT
    updateSshKeyUi();
#endif
}

bool EntryEditorWidget::validate(QString* errorOut) const
{
    for (const auto& row : m_templateRows) {
        if (row.yearMonthPicker && row.yearMonthPicker->isIncomplete()) {
            if (errorOut) {
                const QString display = row.label.isEmpty() ? row.key : row.label;
                *errorOut = tr("%1: select both month and year, or click Clear.").arg(display);
            }
            return false;
        }
    }
    if (m_customFields && !m_customFields->validate(errorOut)) {
        return false;
    }
    return true;
}

VaultSession::EntryEdit EntryEditorWidget::buildEdit() const
{
    VaultSession::EntryEdit edit;
    if ((m_isNew && !m_selectedTemplateId.isEmpty()) || m_templateChanged) {
        edit.templateId = m_selectedTemplateId;
    }
    if (!m_isNew && m_groupCombo && m_groupCombo->isEnabled()) {
        const auto chosenGroup = m_groupCombo->currentData().toUuid();
        if (!chosenGroup.isNull() && chosenGroup != m_initialGroupId) {
            edit.groupId = chosenGroup;
        }
    }

    for (const auto& row : m_standardRows) {
        if (row.key == EntryAttributes::PasswordKey) {
            if (m_isNew || m_passwordChanged) {
                edit.standardFields.insert(row.key, m_password->text());
            }
            continue;
        }

        const bool edited = m_editedStandardKeys.contains(row.key);
        if (row.text) {
            if (m_isNew || edited || row.text->document()->isModified()) {
                edit.standardFields.insert(row.key, row.text->toPlainText());
            }
        } else if (row.line) {
            if (m_isNew || edited || row.line->isModified()) {
                edit.standardFields.insert(row.key, row.line->text());
            }
        }
    }

    const auto parsedTags = parseTagsText(m_tagsEdit->text());
    if (m_isNew || m_tagsChanged || parsedTags != m_initialTags) {
        edit.tags = parsedTags;
    }

    if (m_removeTotp && m_removeTotp->isChecked()) {
        edit.totp.action = VaultSession::TotpEdit::Action::Remove;
    } else if ((m_addTotp && m_addTotp->isChecked()) || (m_replaceTotp && m_replaceTotp->isChecked())) {
        edit.totp.action = VaultSession::TotpEdit::Action::Set;
        edit.totp.secretOrUri = m_totpSecret->text();
        const auto kind = m_totpType->currentData().toInt();
        edit.totp.steam = (kind == 1);
        edit.totp.custom = (kind == 2);
        edit.totp.digits = static_cast<uint>(m_totpDigits->value());
        edit.totp.step = static_cast<uint>(m_totpStep->value());
        edit.totp.algorithm = m_totpAlgorithm->currentData().toInt();
    }

    QSet<QString> handledKeys;
    for (const auto& row : m_templateRows) {
        handledKeys.insert(row.key);
        const auto existingIt = m_initialCustomFields.constFind(row.key);
        const bool existed = (existingIt != m_initialCustomFields.constEnd());

        VaultSession::CustomFieldEdit cf;
        cf.key = row.key;
        if (existed) {
            cf.originalKey = row.key;
        }
        cf.protect = (row.type == VaultSession::FieldType::ProtectedInline
                      || row.type == VaultSession::FieldType::ProtectedMultiline)
                     || (existed && existingIt->protectedValue);

        const bool edited = m_editedTemplateKeys.contains(row.key);
        QString value;
        if (row.text) {
            value = row.text->toPlainText();
        } else if (row.yearMonthPicker) {
            value = row.yearMonthPicker->rawValue();
        } else if (row.datePicker) {
            value = row.datePicker->rawValue();
        } else if (row.line) {
            value = row.line->text();
        }
        if (!existed && value.isEmpty()) {
            continue;
        }
        if (!existed || edited) {
            cf.value = value;
        }

        edit.customFields.append(std::move(cf));
    }

    for (const auto& extra : m_customFields->edits()) {
        if (!handledKeys.contains(extra.key)) {
            handledKeys.insert(extra.key);
            if (extra.originalKey) {
                handledKeys.insert(*extra.originalKey);
            }
            edit.customFields.append(extra);
        }
    }

    if (!m_isNew) {
        for (const auto& prevField : m_initialTemplateFields) {
            if (prevField.existsOnEntry && prevField.custom && !handledKeys.contains(prevField.key)) {
                edit.customFields.append({prevField.key, prevField.key, std::nullopt, prevField.protectedValue});
            }
        }
    }

    if (m_iconChanged) {
        if (!m_iconUuid.isNull()) {
            edit.iconUuid = m_iconUuid;
        } else {
            edit.iconNumber = m_iconNumber;
        }
    }
    if (m_expiryChanged || (m_isNew && m_expiresCheck && m_expiresCheck->isChecked())) {
        const bool expires = m_expiresCheck && m_expiresCheck->isChecked();
        edit.expires = expires;
        if (expires && m_expiryDateTime) {
            edit.expiryTime = QDateTime(m_expiryDateTime->date(), QTime(23, 59, 59)).toUTC();
        }
    }
    if (m_autoTypeChanged
        || (m_isNew
            && ((m_autoTypeEnabled && !m_autoTypeEnabled->isChecked())
                || (m_autoTypeSequence && !m_autoTypeSequence->text().trimmed().isEmpty())))) {
        if (m_autoTypeEnabled) {
            edit.autoTypeEnabled = m_autoTypeEnabled->isChecked();
        }
        if (m_autoTypeSequence) {
            edit.defaultAutoTypeSequence = m_autoTypeSequence->text().trimmed();
        }
    }
    if (m_autoTypeAssocsChanged || (m_isNew && !m_autoTypeAssociations.isEmpty())) {
        edit.updateAutoTypeAssociations = true;
        edit.autoTypeAssociations = m_autoTypeAssociations;
    }
#ifdef KPXC_FEATURE_BROWSER
    if (m_browserChanged
        || (m_isNew
            && ((m_browserHideCheck && m_browserHideCheck->isChecked())
                || (m_browserSkipAutoSubmitCheck && m_browserSkipAutoSubmitCheck->isChecked())
                || (m_browserOnlyHttpAuthCheck && m_browserOnlyHttpAuthCheck->isChecked())
                || (m_browserNotHttpAuthCheck && m_browserNotHttpAuthCheck->isChecked())))) {
        edit.updateBrowserSettings = true;
        edit.browserHideEntry = m_browserHideCheck && m_browserHideCheck->isChecked();
        edit.browserSkipAutoSubmit = m_browserSkipAutoSubmitCheck && m_browserSkipAutoSubmitCheck->isChecked();
        edit.browserOnlyHttpAuth = m_browserOnlyHttpAuthCheck && m_browserOnlyHttpAuthCheck->isChecked();
        edit.browserNotHttpAuth = m_browserNotHttpAuthCheck && m_browserNotHttpAuthCheck->isChecked();
    }
#endif
    // A link that was typed but not added yet would otherwise be lost on save
    auto links = m_links;
    const auto pendingLink = VaultSession::parseLink(m_linkInput->text());
    if (!pendingLink.value.isEmpty()) {
        links.append(pendingLink);
    }
    if (m_linksChanged || !pendingLink.value.isEmpty()) {
        edit.updateLinks = true;
        edit.links = links;
    }
    edit.attachmentsToAdd = m_stagedAttachmentsAdd;
    edit.attachmentsToRemove = m_stagedAttachmentsRemove;
    edit.rememberCustomFieldOrder = m_customFields->orderChanged();
    return edit;
}

void EntryEditorWidget::focusTitle()
{
    if (m_title) {
        m_title->setFocus();
    }
}

void EntryEditorWidget::focusCustomFields()
{
    m_scroll->ensureWidgetVisible(m_customFields);
    m_customFields->setFocus();
}

void EntryEditorWidget::setError(const QString& message)
{
    m_errorLabel->setText(message);
    m_errorLabel->setVisible(!message.isEmpty());
}

void EntryEditorWidget::clearSecrets()
{
    m_strengthTimer.stop();
    wipeSecretMap(m_initialSecrets);
    wipeSecretMap(m_draftTemplateValues);
    wipeLineEdit(m_password);
    if (m_showPassword) {
        const QSignalBlocker block(m_showPassword);
        m_showPassword->setChecked(false);
    }
    wipeLineEdit(m_totpSecret);
    if (m_showTotpSecret) {
        const QSignalBlocker block(m_showTotpSecret);
        m_showTotpSecret->setChecked(false);
    }
    for (const auto& row : m_standardRows) {
        if (row.protectedValue) {
            wipeLineEdit(row.line);
            wipePlainTextEdit(row.text);
            if (row.show) {
                const QSignalBlocker block(row.show);
                row.show->setChecked(false);
            }
            if (row.text) {
                row.text->setVisible(false);
            }
        }
    }
    for (const auto& row : m_templateRows) {
        if (row.isProtected) {
            wipeLineEdit(row.line);
            wipePlainTextEdit(row.text);
            if (row.show) {
                const QSignalBlocker block(row.show);
                row.show->setChecked(false);
            }
            if (row.text) {
                row.text->setVisible(false);
            }
        }
    }
    if (m_generator) {
        m_generator->clearSecrets();
    }
    if (m_customFields) {
        m_customFields->clearSecrets();
    }
#ifdef KPXC_FEATURE_SSHAGENT
    wipePlainTextEdit(m_sshPasteEdit);
    if (m_sshPasteName) {
        m_sshPasteName->clear();
    }
    if (m_sshPasteDrawer) {
        m_sshPasteDrawer->setVisible(false);
    }
    if (m_sshGenDrawer) {
        m_sshGenDrawer->setVisible(false);
    }
#endif
    for (auto it = m_stagedAttachmentsAdd.begin(); it != m_stagedAttachmentsAdd.end(); ++it) {
        VaultSession::scrubSecret(it.value());
    }
    m_stagedAttachmentsAdd.clear();
}

void EntryEditorWidget::updatePasswordStrengthDisplay()
{
    if (!m_strengthBar || !m_strengthLabel) {
        return;
    }
    const bool useExisting = !m_isNew && !m_passwordChanged;
    const auto strength = useExisting ? m_initialStrength : VaultSession::evaluatePassword(m_password->text());
    m_strengthBar->setValue(PasswordGeneratorPanel::strengthPercent(strength));
    const auto qualityName = ModernTheme::strengthQualityName(strength.quality);
    if (m_lastStrengthQuality != qualityName) {
        m_lastStrengthQuality = qualityName;
        m_strengthBar->setProperty("strengthQuality", qualityName);
        if (auto* widgetStyle = m_strengthBar->style()) {
            widgetStyle->unpolish(m_strengthBar);
            widgetStyle->polish(m_strengthBar);
        }
    }
    m_strengthLabel->setText(PasswordGeneratorPanel::strengthText(strength));
}

void EntryEditorWidget::updateTotpState()
{
    const bool active = (m_addTotp && m_addTotp->isChecked()) || (m_replaceTotp && m_replaceTotp->isChecked());
    m_totpDrawer->setVisible(active);
    if (!active) {
        return;
    }

    const auto trimmed = m_totpSecret->text().trimmed();
    const bool isUri = trimmed.startsWith(QStringLiteral("otpauth://"), Qt::CaseInsensitive);
    if (isUri) {
        QString parseError;
        const auto parsed = VaultSession::parseTotpInput(trimmed, &parseError);
        if (parsed.valid) {
            QString algorithm = QStringLiteral("SHA-1");
            if (parsed.algorithm == 1) {
                algorithm = QStringLiteral("SHA-256");
            } else if (parsed.algorithm == 2) {
                algorithm = QStringLiteral("SHA-512");
            }
            const auto summary =
                parsed.steam
                    ? tr("otpauth:// URI · Steam, %1s").arg(parsed.step)
                    : tr("otpauth:// URI · %1 digits, %2s, %3").arg(parsed.digits).arg(parsed.step).arg(algorithm);
            m_totpUriHint->setText(summary);
        } else {
            m_totpUriHint->setText(parseError.isEmpty() ? tr("The otpauth:// URI is invalid.") : parseError);
        }
    }
    m_totpUriHint->setVisible(isUri);
    m_totpType->setEnabled(!isUri);
    const bool isCustom = !isUri && m_totpType->currentData().toInt() == 2;
    m_totpCustomGroup->setVisible(isCustom);
    m_totpCustomGroup->setEnabled(isCustom);
}

void EntryEditorWidget::syncTagButtons()
{
    const auto current = parseTagsText(m_tagsEdit->text());
    for (auto it = m_tagButtons.cbegin(); it != m_tagButtons.cend(); ++it) {
        const QSignalBlocker block(it.value());
        it.value()->setChecked(current.contains(it.key()));
    }
}

void EntryEditorWidget::rebuildAutoTypeAssociationsUi()
{
    if (!m_autoTypeAssocList) {
        return;
    }
    m_autoTypeAssocList->clear();
    for (const auto& assoc : m_autoTypeAssociations) {
        const QString win = assoc.window.isEmpty() ? QStringLiteral("*") : assoc.window;
        const QString label =
            assoc.sequence.isEmpty() ? tr("%1  (Default sequence)").arg(win) : tr("%1  →  %2").arg(win, assoc.sequence);
        m_autoTypeAssocList->addItem(label);
    }
    if (m_autoTypeAssocToggle) {
        m_autoTypeAssocToggle->setText(m_autoTypeAssociations.isEmpty()
                                           ? tr("Window Associations")
                                           : tr("Window Associations (%1)").arg(m_autoTypeAssociations.size()));
    }
    if (m_autoTypeRemoveAssoc) {
        m_autoTypeRemoveAssoc->setEnabled(m_autoTypeEnabled && m_autoTypeEnabled->isChecked()
                                          && m_autoTypeAssocList->currentRow() >= 0);
    }
}

QWidget* EntryEditorWidget::createLinksCard(QWidget* parent)
{
    auto* card = new QFrame(parent);
    card->setObjectName(QStringLiteral("fieldCard"));
    auto* cardLayout = new QVBoxLayout(card);
    cardLayout->setContentsMargins(14, 12, 14, 12);
    cardLayout->setSpacing(8);
    cardLayout->addWidget(makeLabel(tr("WEBSITES & APPS"), card, QStringLiteral("sectionHeader")));

    auto* hint = makeLabel(tr("Other websites and Android apps that use this login. Apps are filled on Android only."),
                           card,
                           QStringLiteral("infoText"));
    cardLayout->addWidget(hint);

    m_linksHost = new QWidget(card);
    m_linksHost->setObjectName(QStringLiteral("editorLinksHost"));
    m_linksLayout = new QVBoxLayout(m_linksHost);
    m_linksLayout->setContentsMargins(0, 0, 0, 0);
    m_linksLayout->setSpacing(6);
    cardLayout->addWidget(m_linksHost);

    auto* inputRow = new QHBoxLayout;
    inputRow->setSpacing(6);
    m_linkInput = new QLineEdit(card);
    m_linkInput->setObjectName(QStringLiteral("editorLinkInput"));
    m_linkInput->setMinimumWidth(60);
    m_linkInput->setPlaceholderText(tr("https://example.com or androidapp://com.example.app"));
    m_linkInput->setAccessibleName(tr("Website or app to add"));
    inputRow->addWidget(m_linkInput, 1);
    auto* add = new QPushButton(tr("Add"), card);
    add->setObjectName(QStringLiteral("editorLinkAdd"));
    add->setProperty("role", QStringLiteral("subtleAction"));
    inputRow->addWidget(add);
    cardLayout->addLayout(inputRow);

    connect(m_linkInput, &QLineEdit::textEdited, this, [this] { markDirty(); });
    connect(add, &QPushButton::clicked, this, &EntryEditorWidget::addLinkFromInput);
    connect(m_linkInput, &QLineEdit::returnPressed, this, &EntryEditorWidget::addLinkFromInput);

    rebuildLinksUi();
    return card;
}

void EntryEditorWidget::addLinkFromInput()
{
    const auto link = VaultSession::parseLink(m_linkInput->text());
    if (link.value.isEmpty()) {
        return;
    }
    m_links.append(link);
    m_linksChanged = true;
    m_linkInput->clear();
    markDirty();
    rebuildLinksUi();
}

void EntryEditorWidget::rebuildLinksUi()
{
    while (auto* item = m_linksLayout->takeAt(0)) {
        if (auto* widget = item->widget()) {
            widget->hide();
            widget->deleteLater();
        }
        delete item;
    }

    for (int i = 0; i < m_links.size(); ++i) {
        const auto& link = m_links.at(i);
        auto* row = new QWidget(m_linksHost);
        auto* rowLayout = new QHBoxLayout(row);
        rowLayout->setContentsMargins(0, 0, 0, 0);
        rowLayout->setSpacing(8);

        auto* kind = makeLabel(link.app ? tr("Android app") : tr("Website"), row, QStringLiteral("fieldLabel"));
        kind->setFixedWidth(90);
        rowLayout->addWidget(kind);

        // A read-only input, because a label can't wrap long URLs and would widen the whole editor
        auto* value = new QLineEdit(link.value, row);
        value->setObjectName(QStringLiteral("editorLinkValue"));
        value->setMinimumWidth(60);
        value->setReadOnly(true);
        value->setCursorPosition(0);
        value->setAccessibleName(kind->text());
        rowLayout->addWidget(value, 1);

        auto* remove = new QPushButton(tr("Remove"), row);
        remove->setObjectName(QStringLiteral("editorLinkRemove"));
        remove->setProperty("role", QStringLiteral("subtleAction"));
        remove->setAccessibleName(tr("Remove %1").arg(link.value));
        rowLayout->addWidget(remove);
        connect(remove, &QPushButton::clicked, this, [this, i] {
            m_links.removeAt(i);
            m_linksChanged = true;
            markDirty();
            rebuildLinksUi();
        });
        m_linksLayout->addWidget(row);
    }
    m_linksHost->setVisible(!m_links.isEmpty());
}

#ifdef KPXC_FEATURE_SSHAGENT
void EntryEditorWidget::setSshAgentDraft(const SshAgentDraft& draft)
{
    m_sshDraft = draft;
    m_sshDraft.modified = false;
    if (!m_sshEnableCheck) {
        return;
    }
    const QSignalBlocker b1(m_sshEnableCheck);
    const QSignalBlocker b2(m_sshAddOnOpenCheck);
    const QSignalBlocker b3(m_sshRemoveOnCloseCheck);
    const QSignalBlocker b4(m_sshConfirmCheck);
    const QSignalBlocker b5(m_sshLifetimeCheck);
    const QSignalBlocker b6(m_sshLifetimeSpin);
    const QSignalBlocker b7(m_sshAttachmentRadio);
    const QSignalBlocker b8(m_sshFileRadio);
    const QSignalBlocker b9(m_sshAttachmentCombo);
    const QSignalBlocker b10(m_sshFileEdit);

    m_sshEnableCheck->setChecked(draft.allowUse);
    m_sshAddOnOpenCheck->setChecked(draft.addAtOpen);
    m_sshRemoveOnCloseCheck->setChecked(draft.removeAtClose);
    m_sshConfirmCheck->setChecked(draft.confirmUse);
    m_sshLifetimeCheck->setChecked(draft.useLifetime);
    m_sshLifetimeSpin->setValue(draft.lifetimeSeconds > 0 ? draft.lifetimeSeconds : 600);
    const bool useFile = (draft.selectedType == QLatin1String("file"));
    m_sshFileRadio->setChecked(useFile);
    m_sshAttachmentRadio->setChecked(!useFile);
    m_sshFileEdit->setText(draft.fileName);

    syncSshAttachmentChoices();
    if (!draft.attachmentName.isEmpty()) {
        const int idx = m_sshAttachmentCombo->findText(draft.attachmentName);
        if (idx >= 0) {
            m_sshAttachmentCombo->setCurrentIndex(idx);
        }
    }
    if (m_sshToggle) {
        const QSignalBlocker bt(m_sshToggle);
        m_sshToggle->setChecked(draft.allowUse);
        m_sshToggle->setText(draft.allowUse ? tr("Hide") : tr("Configure"));
    }
    if (m_sshContainer) {
        m_sshContainer->setVisible(draft.allowUse);
    }
    syncSshControls();
    updateSshKeyUi();
}

EntryEditorWidget::SshAgentDraft EntryEditorWidget::sshAgentDraft() const
{
    auto draft = m_sshDraft;
    if (!m_sshEnableCheck) {
        return draft;
    }
    draft.allowUse = m_sshEnableCheck->isChecked();
    draft.addAtOpen = m_sshAddOnOpenCheck->isChecked();
    draft.removeAtClose = m_sshRemoveOnCloseCheck->isChecked();
    draft.confirmUse = m_sshConfirmCheck->isChecked();
    draft.useLifetime = m_sshLifetimeCheck->isChecked();
    draft.lifetimeSeconds = m_sshLifetimeSpin->value();
    draft.selectedType = m_sshFileRadio->isChecked() ? QStringLiteral("file") : QStringLiteral("attachment");
    draft.attachmentName = m_sshAttachmentCombo->currentText();
    draft.fileName = m_sshFileEdit->text().trimmed();
    return draft;
}
#endif

void EntryEditorWidget::syncSshControls()
{
#ifdef KPXC_FEATURE_SSHAGENT
    if (!m_sshEnableCheck) {
        return;
    }
    const bool enabled = m_sshEnableCheck->isChecked();
    m_sshAddOnOpenCheck->setEnabled(enabled);
    m_sshRemoveOnCloseCheck->setEnabled(enabled);
    m_sshConfirmCheck->setEnabled(enabled);
    m_sshLifetimeCheck->setEnabled(enabled);
    m_sshLifetimeSpin->setEnabled(enabled && m_sshLifetimeCheck->isChecked());
    m_sshAttachmentRadio->setEnabled(enabled);
    m_sshFileRadio->setEnabled(enabled);
    const bool useFile = m_sshFileRadio->isChecked();
    m_sshAttachmentCombo->setEnabled(enabled && !useFile && m_sshAttachmentCombo->count() > 0);
    m_sshFileEdit->setEnabled(enabled && useFile);
    m_sshBrowseButton->setEnabled(enabled && useFile);
#endif
}

void EntryEditorWidget::syncSshAttachmentChoices()
{
#ifdef KPXC_FEATURE_SSHAGENT
    if (!m_sshAttachmentCombo) {
        return;
    }
    const QSignalBlocker block(m_sshAttachmentCombo);
    const QString prevSelection =
        m_sshAttachmentCombo->currentText().isEmpty() ? m_sshDraft.attachmentName : m_sshAttachmentCombo->currentText();
    m_sshAttachmentCombo->clear();

    QStringList names;
    for (const auto& att : m_existingAttachments) {
        if (!m_stagedAttachmentsRemove.contains(att.key) && att.key != QLatin1String("KeeAgent.settings")
            && !names.contains(att.key)) {
            names.append(att.key);
        }
    }
    for (auto it = m_stagedAttachmentsAdd.cbegin(); it != m_stagedAttachmentsAdd.cend(); ++it) {
        if (it.key() != QLatin1String("KeeAgent.settings") && !names.contains(it.key())) {
            names.append(it.key());
        }
    }
    m_sshAttachmentCombo->addItems(names);
    if (!prevSelection.isEmpty()) {
        const int idx = m_sshAttachmentCombo->findText(prevSelection);
        if (idx >= 0) {
            m_sshAttachmentCombo->setCurrentIndex(idx);
        }
    }
    syncSshControls();
#endif
}

bool EntryEditorWidget::isSshKeyTemplateActive() const
{
    if (m_selectedTemplateId == QLatin1String("builtin:ssh-key")) {
        return true;
    }
    if (const auto* active = findTemplateById(m_templates, m_selectedTemplateId)) {
        return active->name.compare(QLatin1String("SSH Key"), Qt::CaseInsensitive) == 0;
    }
    if (m_templateCombo) {
        return m_templateCombo->currentText().compare(QLatin1String("SSH Key"), Qt::CaseInsensitive) == 0;
    }
    return false;
}

void EntryEditorWidget::setTemplateFieldValue(const QString& key, const QString& value)
{
    m_draftTemplateValues.insert(key, value);
    m_editedTemplateKeys.insert(key);
    for (const auto& row : m_templateRows) {
        if (row.key != key) {
            continue;
        }
        if (row.text) {
            const QSignalBlocker block(row.text);
            row.text->setPlainText(value);
        } else if (row.yearMonthPicker) {
            const QSignalBlocker block(row.yearMonthPicker);
            row.yearMonthPicker->setRawValue(value);
        } else if (row.datePicker) {
            const QSignalBlocker block(row.datePicker);
            row.datePicker->setRawValue(value);
        } else if (row.line) {
            const QSignalBlocker block(row.line);
            row.line->setText(value);
        }
    }
    markDirty();
}

#ifdef KPXC_FEATURE_SSHAGENT
QWidget* EntryEditorWidget::buildSshKeyPanel(QWidget* parent)
{
    // Card-styled private key action bar + collapsible Generate / Paste drawers for SSH Key entries.
    auto* panel = new QWidget(parent);
    panel->setObjectName(QStringLiteral("editorSshKeyPanel"));
    panel->setProperty("role", QStringLiteral("generatorDrawer"));
    auto* layout = new QVBoxLayout(panel);
    layout->setContentsMargins(12, 10, 12, 10);
    layout->setSpacing(8);

    // Header + live private-key status summary
    layout->addWidget(makeLabel(tr("PRIVATE KEY"), panel, QStringLiteral("sectionHeader")));
    m_sshKeyStatus = makeLabel(tr("No private key attached yet — generate a new key, import a file, or paste PEM."),
                               panel,
                               QStringLiteral("infoText"));
    m_sshKeyStatus->setObjectName(QStringLiteral("editorSshKeyStatus"));
    m_sshKeyStatus->setSizePolicy(QSizePolicy::Ignored, QSizePolicy::Preferred);
    layout->addWidget(m_sshKeyStatus);

    // Responsive wrapping action buttons
    auto* actionsHost = new QWidget(panel);
    auto* actionsLayout = new FlowLayout(6, 6, actionsHost);
    actionsLayout->setContentsMargins(0, 0, 0, 0);

    m_sshGenToggle = new QPushButton(tr("Generate Key…"), actionsHost);
    m_sshGenToggle->setObjectName(QStringLiteral("editorSshGenerateButton"));
    m_sshGenToggle->setProperty("role", QStringLiteral("primaryAction"));
    m_sshGenToggle->setCheckable(true);
    actionsLayout->addWidget(m_sshGenToggle);

    m_sshImportBtn = new QPushButton(tr("Import File…"), actionsHost);
    m_sshImportBtn->setObjectName(QStringLiteral("editorSshImportButton"));
    m_sshImportBtn->setProperty("role", QStringLiteral("subtleAction"));
    actionsLayout->addWidget(m_sshImportBtn);

    m_sshPasteToggle = new QPushButton(tr("Paste Key"), actionsHost);
    m_sshPasteToggle->setObjectName(QStringLiteral("editorSshPasteToggle"));
    m_sshPasteToggle->setProperty("role", QStringLiteral("subtleAction"));
    m_sshPasteToggle->setCheckable(true);
    actionsLayout->addWidget(m_sshPasteToggle);

    m_sshClearKeyBtn = new QPushButton(tr("Remove Key"), actionsHost);
    m_sshClearKeyBtn->setObjectName(QStringLiteral("editorSshClearKeyButton"));
    m_sshClearKeyBtn->setProperty("role", QStringLiteral("subtleAction"));
    m_sshClearKeyBtn->setEnabled(false);
    actionsLayout->addWidget(m_sshClearKeyBtn);
    layout->addWidget(actionsHost);

    // Inline Generate Key drawer
    m_sshGenDrawer = new QWidget(panel);
    m_sshGenDrawer->setObjectName(QStringLiteral("editorSshGenDrawer"));
    m_sshGenDrawer->setVisible(false);
    auto* genForm = new QFormLayout(m_sshGenDrawer);
    genForm->setContentsMargins(0, 4, 0, 0);
    genForm->setRowWrapPolicy(QFormLayout::WrapAllRows);
    genForm->setFieldGrowthPolicy(QFormLayout::AllNonFixedFieldsGrow);

    m_sshGenType = new QComboBox(m_sshGenDrawer);
    m_sshGenType->setObjectName(QStringLiteral("editorSshGenType"));
    m_sshGenType->setSizeAdjustPolicy(QComboBox::AdjustToMinimumContentsLengthWithIcon);
    m_sshGenType->setMinimumContentsLength(10);
    m_sshGenType->addItem(tr("Ed25519 (Recommended)"), QStringLiteral("ed25519"));
    m_sshGenType->addItem(tr("RSA 4096-bit"), QStringLiteral("rsa-4096"));
    m_sshGenType->addItem(tr("RSA 3072-bit"), QStringLiteral("rsa-3072"));
    m_sshGenType->addItem(tr("ECDSA P-256"), QStringLiteral("ecdsa-256"));
    m_sshGenType->addItem(tr("ECDSA P-384"), QStringLiteral("ecdsa-384"));
    m_sshGenType->addItem(tr("ECDSA P-521"), QStringLiteral("ecdsa-521"));
    genForm->addRow(makeLabel(tr("Algorithm"), m_sshGenDrawer, QStringLiteral("fieldLabel")), m_sshGenType);

    m_sshGenComment = new QLineEdit(m_sshGenDrawer);
    m_sshGenComment->setObjectName(QStringLiteral("editorSshGenComment"));
    m_sshGenComment->setPlaceholderText(tr("Key comment (defaults to title)"));
    genForm->addRow(makeLabel(tr("Comment"), m_sshGenDrawer, QStringLiteral("fieldLabel")), m_sshGenComment);

    auto* genActions = new QHBoxLayout;
    genActions->setSpacing(6);
    auto* genConfirm = new QPushButton(tr("Generate && Attach"), m_sshGenDrawer);
    genConfirm->setObjectName(QStringLiteral("editorSshGenConfirmButton"));
    genConfirm->setProperty("role", QStringLiteral("primaryAction"));
    auto* genCancel = new QPushButton(tr("Cancel"), m_sshGenDrawer);
    genCancel->setObjectName(QStringLiteral("editorSshGenCancelButton"));
    genCancel->setProperty("role", QStringLiteral("subtleAction"));
    genActions->addWidget(genConfirm);
    genActions->addWidget(genCancel);
    genActions->addStretch(1);
    genForm->addRow(genActions);
    layout->addWidget(m_sshGenDrawer);

    // Inline Paste PEM drawer
    m_sshPasteDrawer = new QWidget(panel);
    m_sshPasteDrawer->setObjectName(QStringLiteral("editorSshPasteDrawer"));
    m_sshPasteDrawer->setVisible(false);
    auto* pasteForm = new QFormLayout(m_sshPasteDrawer);
    pasteForm->setContentsMargins(0, 4, 0, 0);
    pasteForm->setRowWrapPolicy(QFormLayout::WrapAllRows);
    pasteForm->setFieldGrowthPolicy(QFormLayout::AllNonFixedFieldsGrow);

    m_sshPasteName = new QLineEdit(m_sshPasteDrawer);
    m_sshPasteName->setObjectName(QStringLiteral("editorSshPasteName"));
    m_sshPasteName->setPlaceholderText(tr("Auto (e.g. id_ed25519)"));
    pasteForm->addRow(makeLabel(tr("Attachment filename"), m_sshPasteDrawer, QStringLiteral("fieldLabel")),
                      m_sshPasteName);

    m_sshPasteEdit = new QPlainTextEdit(m_sshPasteDrawer);
    m_sshPasteEdit->setObjectName(QStringLiteral("editorSshPasteEdit"));
    m_sshPasteEdit->setFont(QFontDatabase::systemFont(QFontDatabase::FixedFont));
    m_sshPasteEdit->setMinimumHeight(m_sshPasteEdit->fontMetrics().lineSpacing() * 5 + 14);
    m_sshPasteEdit->setPlaceholderText(QStringLiteral("-----BEGIN OPENSSH PRIVATE KEY-----\n..."));
    pasteForm->addRow(makeLabel(tr("Private Key (PEM)"), m_sshPasteDrawer, QStringLiteral("fieldLabel")),
                      m_sshPasteEdit);

    auto* pasteActions = new QHBoxLayout;
    pasteActions->setSpacing(6);
    auto* pasteConfirm = new QPushButton(tr("Use Pasted Key"), m_sshPasteDrawer);
    pasteConfirm->setObjectName(QStringLiteral("editorSshPasteConfirmButton"));
    pasteConfirm->setProperty("role", QStringLiteral("primaryAction"));
    auto* pasteCancel = new QPushButton(tr("Cancel"), m_sshPasteDrawer);
    pasteCancel->setObjectName(QStringLiteral("editorSshPasteCancelButton"));
    pasteCancel->setProperty("role", QStringLiteral("subtleAction"));
    pasteActions->addWidget(pasteConfirm);
    pasteActions->addWidget(pasteCancel);
    pasteActions->addStretch(1);
    pasteForm->addRow(pasteActions);
    layout->addWidget(m_sshPasteDrawer);

    // Wire mutual drawer visibility and key lifecycle actions
    connect(m_sshGenToggle, &QPushButton::toggled, this, [this](bool visible) {
        m_sshGenDrawer->setVisible(visible);
        if (visible && m_sshPasteToggle && m_sshPasteToggle->isChecked()) {
            m_sshPasteToggle->setChecked(false);
        }
    });
    connect(m_sshPasteToggle, &QPushButton::toggled, this, [this](bool visible) {
        m_sshPasteDrawer->setVisible(visible);
        if (visible && m_sshGenToggle && m_sshGenToggle->isChecked()) {
            m_sshGenToggle->setChecked(false);
        }
        if (visible && m_sshPasteEdit) {
            m_sshPasteEdit->setFocus();
        } else if (!visible) {
            wipePlainTextEdit(m_sshPasteEdit);
            if (m_sshPasteName) {
                m_sshPasteName->clear();
            }
        }
    });
    connect(genCancel, &QPushButton::clicked, this, [this] { m_sshGenToggle->setChecked(false); });
    connect(pasteCancel, &QPushButton::clicked, this, [this] { m_sshPasteToggle->setChecked(false); });
    connect(genConfirm, &QPushButton::clicked, this, &EntryEditorWidget::generateAndAttachSshKey);
    connect(m_sshImportBtn, &QPushButton::clicked, this, &EntryEditorWidget::importSshKeyFile);
    connect(pasteConfirm, &QPushButton::clicked, this, &EntryEditorWidget::applyPastedSshKey);
    connect(m_sshClearKeyBtn, &QPushButton::clicked, this, &EntryEditorWidget::clearAttachedSshKey);
    return panel;
}

QString EntryEditorWidget::activeSshAttachmentName() const
{
    if (!m_sshAttachmentCombo) {
        return {};
    }
    const QString comboText = m_sshAttachmentCombo->currentText().trimmed();
    if (!comboText.isEmpty()) {
        return comboText;
    }
    const QString candidate = m_sshDraft.attachmentName.trimmed();
    if (candidate.isEmpty() || m_stagedAttachmentsRemove.contains(candidate)) {
        return {};
    }
    if (m_stagedAttachmentsAdd.contains(candidate)) {
        return candidate;
    }
    for (const auto& att : m_existingAttachments) {
        if (att.key == candidate) {
            return candidate;
        }
    }
    return {};
}

bool EntryEditorWidget::applyPrivateKeyData(const QByteArray& rawPem, const QString& preferredName, QString* errorOut)
{
    if (rawPem.isEmpty()) {
        if (errorOut) {
            *errorOut = tr("Private key data is empty.");
        }
        return false;
    }
    if (rawPem.size() > 1024 * 1024) {
        if (errorOut) {
            *errorOut = tr("Private key exceeds the 1 MiB size limit.");
        }
        return false;
    }

    OpenSSHKey key;
    if (!key.parsePKCS1PEM(rawPem)) {
        if (errorOut) {
            *errorOut = key.errorString().isEmpty() ? tr("Invalid OpenSSH / PEM private key.") : key.errorString();
        }
        return false;
    }

    // Attempt in-memory decryption if key is encrypted and a Passphrase was already provided.
    const QString passphrase = m_password ? m_password->text() : QString();
    if (key.encrypted() && !passphrase.isEmpty()) {
        if (!key.openKey(passphrase) && key.publicKey().isEmpty()) {
            if (errorOut) {
                *errorOut =
                    key.errorString().isEmpty() ? tr("Passphrase could not decrypt private key.") : key.errorString();
            }
            key.clearPrivate();
            return false;
        }
    }

    // Derive clean non-colliding attachment filename.
    const QString prevKeyName = activeSshAttachmentName();
    QString keyName = QFileInfo(preferredName.trimmed()).fileName();
    if (keyName.isEmpty()) {
        const QString kType = key.type();
        if (kType.startsWith(QLatin1String("ecdsa"))) {
            keyName = QStringLiteral("id_ecdsa");
        } else if (kType.startsWith(QLatin1String("ssh-")) && kType.size() > 4) {
            keyName = QStringLiteral("id_") + kType.mid(4);
        } else {
            keyName = QStringLiteral("id_ssh");
        }
    }
    if (keyName == QLatin1String("KeeAgent.settings")) {
        keyName = QStringLiteral("id_ssh");
    }

    const auto hasAttachmentNamed = [this](const QString& candidate) {
        if (m_stagedAttachmentsAdd.contains(candidate)) {
            return true;
        }
        for (const auto& att : m_existingAttachments) {
            if (att.key == candidate && !m_stagedAttachmentsRemove.contains(candidate)) {
                return true;
            }
        }
        return false;
    };
    if (preferredName.trimmed().isEmpty() && keyName != prevKeyName && hasAttachmentNamed(keyName)) {
        for (int i = 1; i < 100; ++i) {
            const QString candidate = QStringLiteral("%1.%2").arg(keyName).arg(i);
            if (!hasAttachmentNamed(candidate) || candidate == prevKeyName) {
                keyName = candidate;
                break;
            }
        }
    }

    // Remove superseded SSH key attachment cleanly when filename changes.
    if (!prevKeyName.isEmpty() && prevKeyName != keyName) {
        if (m_stagedAttachmentsAdd.contains(prevKeyName)) {
            VaultSession::scrubSecret(m_stagedAttachmentsAdd[prevKeyName]);
            m_stagedAttachmentsAdd.remove(prevKeyName);
        }
        for (const auto& att : m_existingAttachments) {
            if (att.key == prevKeyName && !m_stagedAttachmentsRemove.contains(prevKeyName)) {
                m_stagedAttachmentsRemove.append(prevKeyName);
                break;
            }
        }
    }

    m_sshDraft.attachmentName = keyName;
    m_sshDraft.selectedType = QStringLiteral("attachment");
    m_sshDraft.keyType = key.type();
    m_sshDraft.keyFingerprint = key.fingerprint();
    m_sshDraft.keyEncrypted = key.encrypted();
    m_sshDraft.modified = true;

    // Enable SSH Agent defaults on attachment even when adding to a fresh entry.
    const bool autoAgentSetup = !m_sshDraft.presentOnEntry || (m_sshEnableCheck && !m_sshEnableCheck->isChecked());
    if (m_sshEnableCheck) {
        const QSignalBlocker b1(m_sshEnableCheck);
        const QSignalBlocker b2(m_sshAddOnOpenCheck);
        const QSignalBlocker b3(m_sshRemoveOnCloseCheck);
        const QSignalBlocker b4(m_sshAttachmentRadio);
        const QSignalBlocker b5(m_sshFileRadio);
        m_sshEnableCheck->setChecked(true);
        if (autoAgentSetup) {
            m_sshAddOnOpenCheck->setChecked(true);
            m_sshRemoveOnCloseCheck->setChecked(true);
        }
        m_sshAttachmentRadio->setChecked(true);
        m_sshFileRadio->setChecked(false);
        m_sshDraft.presentOnEntry = true;
    }

    addAttachmentData(keyName, rawPem);
    if (m_sshAttachmentCombo) {
        const QSignalBlocker block(m_sshAttachmentCombo);
        const int idx = m_sshAttachmentCombo->findText(keyName);
        if (idx >= 0) {
            m_sshAttachmentCombo->setCurrentIndex(idx);
        }
    }

    // Mirror non-secret public metadata into SSH Key template fields for cross-platform display.
    if (!key.type().isEmpty()) {
        setTemplateFieldValue(QStringLiteral("Key Type"), key.type());
    }
    if (!key.fingerprint().isEmpty()) {
        setTemplateFieldValue(QStringLiteral("Fingerprint"), key.fingerprint());
    }
    if (!key.publicKey().isEmpty()) {
        setTemplateFieldValue(QStringLiteral("Public Key"), key.publicKey().trimmed());
    }

    setError({});
    key.clearPrivate();
    syncSshControls();
    updateSshKeyUi();
    return true;
}

void EntryEditorWidget::generateAndAttachSshKey()
{
    OpenSSHKey key;
    const QString kind = m_sshGenType ? m_sshGenType->currentData().toString() : QStringLiteral("ed25519");
    bool ok = false;
    if (kind == QLatin1String("rsa-4096")) {
        ok = OpenSSHKeyGen::generateRSA(key, 4096);
    } else if (kind == QLatin1String("rsa-3072")) {
        ok = OpenSSHKeyGen::generateRSA(key, 3072);
    } else if (kind == QLatin1String("ecdsa-256")) {
        ok = OpenSSHKeyGen::generateECDSA(key, 256);
    } else if (kind == QLatin1String("ecdsa-384")) {
        ok = OpenSSHKeyGen::generateECDSA(key, 384);
    } else if (kind == QLatin1String("ecdsa-521")) {
        ok = OpenSSHKeyGen::generateECDSA(key, 521);
    } else {
        ok = OpenSSHKeyGen::generateEd25519(key);
    }
    if (!ok) {
        key.clearPrivate();
        setError(tr("Failed to generate SSH key."));
        return;
    }

    QString comment = m_sshGenComment ? m_sshGenComment->text().trimmed() : QString();
    if (comment.isEmpty() && m_title && !m_title->text().trimmed().isEmpty()) {
        comment = m_title->text().trimmed().toLower().replace(QLatin1Char(' '), QLatin1Char('-'));
    }
    if (!comment.isEmpty()) {
        key.setComment(comment);
    }

    QString privText = key.privateKey();
    key.clearPrivate();
    QByteArray pem = privText.toUtf8();
    wipeString(privText);

    QString err;
    const bool applied = applyPrivateKeyData(pem, QString(), &err);
    VaultSession::scrubSecret(pem);
    if (!applied) {
        setError(err);
        return;
    }
    if (m_sshGenToggle) {
        m_sshGenToggle->setChecked(false);
    }
}

void EntryEditorWidget::importSshKeyFile()
{
    const QString sshDir = QDir::home().filePath(QStringLiteral(".ssh"));
    const QString startDir = QDir(sshDir).exists() ? sshDir : QDir::homePath();
    const QString path = QFileDialog::getOpenFileName(this, tr("Import SSH private key"), startDir);
    if (path.isEmpty()) {
        return;
    }
    QFile file(path);
    if (file.size() > 1024 * 1024) {
        setError(tr("Private key file exceeds the 1 MiB size limit."));
        return;
    }
    if (!file.open(QIODevice::ReadOnly)) {
        setError(tr("Failed to read file: %1").arg(file.errorString()));
        return;
    }
    QByteArray raw = file.readAll();
    QString err;
    const bool applied = applyPrivateKeyData(raw, QFileInfo(path).fileName(), &err);
    VaultSession::scrubSecret(raw);
    if (!applied) {
        setError(err);
    }
}

void EntryEditorWidget::applyPastedSshKey()
{
    QString text = m_sshPasteEdit ? m_sshPasteEdit->toPlainText().trimmed() : QString();
    if (!text.isEmpty() && !text.endsWith(QLatin1Char('\n'))) {
        text.append(QLatin1Char('\n'));
    }
    QByteArray raw = text.toUtf8();
    wipeString(text);

    const QString preferredName = m_sshPasteName ? m_sshPasteName->text().trimmed() : QString();
    QString err;
    const bool applied = applyPrivateKeyData(raw, preferredName, &err);
    VaultSession::scrubSecret(raw);
    if (!applied) {
        setError(err);
        return;
    }
    if (m_sshPasteToggle) {
        m_sshPasteToggle->setChecked(false);
    }
}

void EntryEditorWidget::clearAttachedSshKey()
{
    const QString activeAtt = activeSshAttachmentName();
    if (!activeAtt.isEmpty()) {
        if (m_stagedAttachmentsAdd.contains(activeAtt)) {
            VaultSession::scrubSecret(m_stagedAttachmentsAdd[activeAtt]);
            m_stagedAttachmentsAdd.remove(activeAtt);
        }
        for (const auto& att : m_existingAttachments) {
            if (att.key == activeAtt && !m_stagedAttachmentsRemove.contains(activeAtt)) {
                m_stagedAttachmentsRemove.append(activeAtt);
                break;
            }
        }
    }
    m_sshDraft.attachmentName.clear();
    m_sshDraft.keyType.clear();
    m_sshDraft.keyFingerprint.clear();
    m_sshDraft.keyEncrypted = false;
    m_sshDraft.modified = true;

    if (m_sshEnableCheck) {
        const QSignalBlocker block(m_sshEnableCheck);
        m_sshEnableCheck->setChecked(false);
    }
    markDirty();
    rebuildAttachmentsUi();
    syncSshControls();
    updateSshKeyUi();
}

void EntryEditorWidget::updateSshKeyUi()
{
    const bool isSshKey = isSshKeyTemplateActive();
    if (m_sshKeyPanel) {
        m_sshKeyPanel->setVisible(isSshKey);
    }

    // Seed 1Password-style defaults cleanly on fresh SSH Key entries without marking draft dirty prematurely.
    if (m_isNew && m_sshEnableCheck && !m_sshDraft.modified) {
        const QSignalBlocker b1(m_sshEnableCheck);
        const QSignalBlocker b2(m_sshAddOnOpenCheck);
        const QSignalBlocker b3(m_sshRemoveOnCloseCheck);
        const QSignalBlocker b4(m_sshAttachmentRadio);
        const QSignalBlocker b5(m_sshFileRadio);
        m_sshEnableCheck->setChecked(isSshKey);
        m_sshAddOnOpenCheck->setChecked(isSshKey);
        m_sshRemoveOnCloseCheck->setChecked(isSshKey);
        m_sshAttachmentRadio->setChecked(true);
        m_sshFileRadio->setChecked(false);
        syncSshControls();
        if (m_sshContainer && m_sshToggle && isSshKey) {
            const QSignalBlocker bt(m_sshToggle);
            m_sshToggle->setChecked(true);
            m_sshToggle->setText(tr("Hide"));
            m_sshContainer->setVisible(true);
        }
    }

    // Hide duplicate Attachment / External file radio controls inside SSH AGENT when managed by SSH Key panel.
    const bool hideSourceRows = isSshKey && m_sshFileRadio && !m_sshFileRadio->isChecked();
    if (m_sshAttachmentRadio && m_sshAttachmentCombo && m_sshFileRadio && m_sshFileRowHost) {
        m_sshAttachmentRadio->setVisible(!hideSourceRows);
        m_sshAttachmentCombo->setVisible(!hideSourceRows);
        m_sshFileRadio->setVisible(!hideSourceRows);
        m_sshFileRowHost->setVisible(!hideSourceRows);
    }

    if (!isSshKey || !m_sshKeyStatus) {
        return;
    }

    const QString activeAtt = activeSshAttachmentName();
    const bool hasExternalFile =
        m_sshFileRadio && m_sshFileRadio->isChecked() && m_sshFileEdit && !m_sshFileEdit->text().trimmed().isEmpty();
    const bool hasKey = !activeAtt.isEmpty() || hasExternalFile;

    if (m_sshClearKeyBtn) {
        m_sshClearKeyBtn->setEnabled(!activeAtt.isEmpty());
    }
    if (m_sshGenToggle) {
        const QString nextRole = hasKey ? QStringLiteral("subtleAction") : QStringLiteral("primaryAction");
        if (m_sshGenToggle->property("role").toString() != nextRole) {
            m_sshGenToggle->setProperty("role", nextRole);
            if (auto* st = m_sshGenToggle->style()) {
                st->unpolish(m_sshGenToggle);
                st->polish(m_sshGenToggle);
            }
        }
    }

    if (hasExternalFile && activeAtt.isEmpty()) {
        m_sshKeyStatus->setText(tr("Using external key file · %1").arg(m_sshFileEdit->text().trimmed()));
        return;
    }
    if (activeAtt.isEmpty()) {
        m_sshKeyStatus->setText(tr("No private key attached yet — generate a new key, import a file, or paste PEM."));
        return;
    }

    QString status = tr("Private key attached · %1").arg(activeAtt);
    QStringList metaParts;
    if (!m_sshDraft.keyType.isEmpty()) {
        metaParts.append(m_sshDraft.keyType);
    }
    if (!m_sshDraft.keyFingerprint.isEmpty()) {
        const auto& fp = m_sshDraft.keyFingerprint;
        metaParts.append(fp.size() > 22 ? fp.left(18) + QStringLiteral("…") : fp);
    }
    if (!metaParts.isEmpty()) {
        status += QStringLiteral(" (%1)").arg(metaParts.join(QStringLiteral(" · ")));
    }
    if (m_sshDraft.keyEncrypted) {
        const bool hasPass = m_password && !m_password->text().isEmpty();
        status += hasPass ? tr(" · Encrypted (Passphrase set)") : tr(" · Encrypted (enter Passphrase below)");
    }
    m_sshKeyStatus->setText(status);
}
#endif

void EntryEditorWidget::markDirty()
{
    m_dirty = true;
}
