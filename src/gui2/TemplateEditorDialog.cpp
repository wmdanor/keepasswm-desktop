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

#include "TemplateEditorDialog.h"

#include "core/DateFieldUtils.h"
#include "core/EntryAttributes.h"
#include "core/Tools.h"
#include "core/Totp.h"
#include "gui/DatabaseIcons.h"
#include "gui/Icons.h"
#include "gui/MessageBox.h"
#include "gui2/IconPickerDialog.h"
#include "gui2/ModernTheme.h"

#include <QAction>
#include <QApplication>
#include <QComboBox>
#include <QEvent>
#include <QFormLayout>
#include <QFrame>
#include <QHBoxLayout>
#include <QImage>
#include <QLabel>
#include <QLineEdit>
#include <QListWidget>
#include <QMenu>
#include <QPainter>
#include <QPixmap>
#include <QPlainTextEdit>
#include <QPushButton>
#include <QScrollArea>
#include <QSet>
#include <QStyledItemDelegate>
#include <QToolButton>
#include <QVBoxLayout>

#include <algorithm>

namespace
{
    enum TemplateListRole
    {
        TemplateNameRole = Qt::UserRole + 1,
        TemplateFieldCountRole,
        TemplateBuiltInRole,
        TemplatePixmapRole
    };

    QColor blendColor(const QColor& a, const QColor& b, qreal weightA)
    {
        const qreal t = std::clamp(weightA, 0.0, 1.0);
        return QColor::fromRgbF(a.redF() * t + b.redF() * (1.0 - t),
                                a.greenF() * t + b.greenF() * (1.0 - t),
                                a.blueF() * t + b.blueF() * (1.0 - t),
                                a.alphaF() * t + b.alphaF() * (1.0 - t));
    }

    QLabel* makeSectionLabel(const QString& text, QWidget* parent, const QString& role)
    {
        auto* label = new QLabel(text, parent);
        label->setTextFormat(Qt::PlainText);
        label->setWordWrap(true);
        if (!role.isEmpty()) {
            label->setProperty("role", role);
        }
        return label;
    }

    QPixmap templatePreviewPixmap(VaultSession* session, int iconNumber, const QUuid& iconUuid)
    {
        if (session && !iconUuid.isNull()) {
            const QByteArray bytes = session->customIconData(iconUuid);
            if (!bytes.isEmpty()) {
                const QImage image = QImage::fromData(bytes);
                if (!image.isNull()) {
                    return QPixmap::fromImage(image);
                }
            }
        }
        return databaseIcons()->icon(std::max(0, iconNumber), IconSize::Large);
    }

    bool isProtectedFieldType(VaultSession::FieldType type)
    {
        return type == VaultSession::FieldType::ProtectedInline || type == VaultSession::FieldType::ProtectedMultiline;
    }

    QString standardFieldDisplayTitle(const QString& key)
    {
        if (key == EntryAttributes::UserNameKey) {
            return TemplateEditorDialog::tr("Username");
        }
        if (key == EntryAttributes::PasswordKey) {
            return TemplateEditorDialog::tr("Password");
        }
        if (key == EntryAttributes::URLKey) {
            return TemplateEditorDialog::tr("Website URL");
        }
        if (key == EntryAttributes::NotesKey) {
            return TemplateEditorDialog::tr("Notes");
        }
        return key;
    }

    bool isReservedFieldKey(const QString& key)
    {
        return key == EntryAttributes::TitleKey || key.startsWith(QLatin1String("_etm_")) || key == Totp::ATTRIBUTE_OTP
               || key == Totp::ATTRIBUTE_SEED || key == Totp::ATTRIBUTE_SETTINGS || key == Totp::KP2_TOTP_SECRET
               || key == Totp::KP2_TOTP_ALGORITHM || key == Totp::KP2_TOTP_LENGTH || key == Totp::KP2_TOTP_PERIOD
               || EntryAttributes::isPasskeyAttribute(key) || key == EntryAttributes::RememberCmdExecAttr
               || key == EntryAttributes::AdditionalUrlAttribute;
    }

    int countSelectableFields(const QList<VaultSession::TemplateField>& fields)
    {
        int count = 0;
        for (const auto& field : fields) {
            if (field.type != VaultSession::FieldType::Divider) {
                ++count;
            }
        }
        return count;
    }

    class TemplateListDelegate final : public QStyledItemDelegate
    {
    public:
        explicit TemplateListDelegate(QObject* parent = nullptr)
            : QStyledItemDelegate(parent)
        {
        }

        void paint(QPainter* painter, const QStyleOptionViewItem& option, const QModelIndex& index) const override
        {
            painter->save();
            painter->setRenderHint(QPainter::Antialiasing, true);

            const auto c = ModernTheme::colors(QApplication::palette());
            const bool selected = option.state.testFlag(QStyle::State_Selected);
            const bool hovered = option.state.testFlag(QStyle::State_MouseOver);
            const QRect itemRect = option.rect.adjusted(2, 2, -2, -2);

            if (selected) {
                const QColor fill = blendColor(c.accent, c.cardBg, c.dark ? 0.24 : 0.14);
                const QColor border = blendColor(c.accent, c.cardBorder, 0.55);
                painter->setPen(border);
                painter->setBrush(fill);
                painter->drawRoundedRect(itemRect, ModernTheme::RadiusControl, ModernTheme::RadiusControl);
            } else if (hovered) {
                painter->setPen(Qt::NoPen);
                painter->setBrush(c.hoverBg);
                painter->drawRoundedRect(itemRect, ModernTheme::RadiusControl, ModernTheme::RadiusControl);
            }

            const QRect contentRect = itemRect.adjusted(10, 6, -10, -6);

            const int tileSize = 30;
            const QRect tileRect(contentRect.left(), contentRect.center().y() - tileSize / 2, tileSize, tileSize);
            painter->setPen(selected ? blendColor(c.accent, c.cardBorder, 0.45) : c.cardBorder);
            painter->setBrush(c.pillBg);
            painter->drawRoundedRect(tileRect, ModernTheme::RadiusControl, ModernTheme::RadiusControl);

            const auto pixmap = index.data(TemplatePixmapRole).value<QPixmap>();
            if (!pixmap.isNull()) {
                const QPixmap scaled = pixmap.scaled(20, 20, Qt::KeepAspectRatio, Qt::SmoothTransformation);
                const QPoint topLeft(tileRect.center().x() - scaled.width() / 2,
                                     tileRect.center().y() - scaled.height() / 2);
                painter->drawPixmap(topLeft, scaled);
            }

            const bool builtIn = index.data(TemplateBuiltInRole).toBool();
            const QString originText =
                builtIn ? TemplateManagerDialog::tr("Built-in") : TemplateManagerDialog::tr("Vault template");
            auto badgeFont = option.font;
            badgeFont.setPointSizeF(std::max(7.5, badgeFont.pointSizeF() - 1.2));
            badgeFont.setWeight(QFont::DemiBold);
            const QFontMetrics badgeFm(badgeFont);
            const int badgeW = badgeFm.horizontalAdvance(originText) + 14;
            const int badgeH = badgeFm.height() + 6;
            const QRect badgeRect(contentRect.right() - badgeW, contentRect.center().y() - badgeH / 2, badgeW, badgeH);
            painter->setPen(builtIn ? c.cardBorder : blendColor(c.accent, c.cardBorder, 0.45));
            painter->setBrush(builtIn ? c.pillBg : blendColor(c.accent, c.pillBg, c.dark ? 0.22 : 0.12));
            painter->drawRoundedRect(badgeRect, ModernTheme::RadiusControl, ModernTheme::RadiusControl);
            painter->setFont(badgeFont);
            painter->setPen(builtIn ? c.infoText : c.primaryText);
            painter->drawText(badgeRect, Qt::AlignCenter, originText);

            const int textLeft = tileRect.right() + 10;
            const int textRight = badgeRect.left() - 10;
            const int textWidth = std::max(0, textRight - textLeft);

            const QString name = index.data(TemplateNameRole).toString();
            const int fieldCount = index.data(TemplateFieldCountRole).toInt();
            const QString subtitle = TemplateManagerDialog::tr("%1 field(s)").arg(fieldCount);

            auto nameFont = option.font;
            nameFont.setWeight(QFont::DemiBold);
            const QFontMetrics nameFm(nameFont);

            auto subFont = option.font;
            subFont.setPointSizeF(std::max(7.5, subFont.pointSizeF() - 0.8));
            const QFontMetrics subFm(subFont);

            const int subtitleW = subFm.horizontalAdvance(subtitle);
            const int nameMaxW = std::max(0, textWidth - subtitleW - 10);

            painter->setFont(nameFont);
            painter->setPen(c.primaryText);
            const QString elidedName = nameFm.elidedText(name, Qt::ElideRight, nameMaxW);
            const QRect nameRect(textLeft, contentRect.top(), nameMaxW, contentRect.height());
            painter->drawText(nameRect, Qt::AlignLeft | Qt::AlignVCenter, elidedName);

            const int usedNameW = std::min(nameMaxW, nameFm.horizontalAdvance(elidedName));
            const int subLeft = textLeft + usedNameW + 10;
            const int subWidth = std::max(0, textRight - subLeft);
            if (subWidth > 0) {
                painter->setFont(subFont);
                painter->setPen(c.infoText);
                const QRect subRect(subLeft, contentRect.top(), subWidth, contentRect.height());
                painter->drawText(
                    subRect, Qt::AlignLeft | Qt::AlignVCenter, subFm.elidedText(subtitle, Qt::ElideRight, subWidth));
            }

            painter->restore();
        }

        QSize sizeHint(const QStyleOptionViewItem& option, const QModelIndex& /*index*/) const override
        {
            return QSize(option.rect.width(), std::max(44, option.fontMetrics.height() + 24));
        }
    };
} // namespace

TemplateEditorDialog::TemplateEditorDialog(VaultSession* session,
                                           const VaultSession::TemplateDefinitionEdit& initialEdit,
                                           const QString& heading,
                                           const QString& subtitle,
                                           const QString& saveButtonText,
                                           QWidget* parent)
    : QDialog(parent)
    , m_session(session)
    , m_iconNumber(std::clamp(initialEdit.iconNumber, 0, std::max(0, databaseIcons()->count() - 1)))
    , m_iconUuid(initialEdit.iconUuid ? *initialEdit.iconUuid : QUuid())
    , m_result(initialEdit)
{
    setObjectName(QStringLiteral("templateEditorDialog"));
    setProperty("modernDialog", true);
    setWindowTitle(heading);
    setMinimumSize(640, 560);
    resize(680, 620);

    auto* root = new QVBoxLayout(this);
    root->setContentsMargins(16, 16, 16, 16);
    root->setSpacing(12);

    auto* headerRow = new QHBoxLayout;
    headerRow->setSpacing(12);

    m_iconButton = new QPushButton(this);
    m_iconButton->setObjectName(QStringLiteral("templateEditorIconButton"));
    m_iconButton->setFixedSize(44, 44);
    m_iconButton->setIconSize(QSize(28, 28));
    m_iconButton->setToolTip(tr("Choose template icon"));
    m_iconButton->setAccessibleName(tr("Choose template icon"));
    headerRow->addWidget(m_iconButton, 0, Qt::AlignTop);

    auto* titleCol = new QVBoxLayout;
    titleCol->setSpacing(2);
    titleCol->addWidget(makeSectionLabel(heading, this, QStringLiteral("entryTitle")));
    if (!subtitle.isEmpty()) {
        titleCol->addWidget(makeSectionLabel(subtitle, this, QStringLiteral("infoText")));
    }
    headerRow->addLayout(titleCol, 1);
    root->addLayout(headerRow);

    auto* metaCard = new QFrame(this);
    metaCard->setObjectName(QStringLiteral("fieldCard"));
    auto* metaForm = new QFormLayout(metaCard);
    metaForm->setContentsMargins(14, 12, 14, 12);
    metaForm->setSpacing(8);
    metaForm->setRowWrapPolicy(QFormLayout::WrapAllRows);
    metaForm->setFieldGrowthPolicy(QFormLayout::AllNonFixedFieldsGrow);

    m_nameEdit = new QLineEdit(initialEdit.name, metaCard);
    m_nameEdit->setObjectName(QStringLiteral("templateNameEdit"));
    m_nameEdit->setPlaceholderText(tr("e.g., API Credential, Software License, Server Login"));
    m_nameEdit->setAccessibleName(tr("Template name"));
    metaForm->addRow(makeSectionLabel(tr("Template Name"), metaCard, QStringLiteral("fieldLabel")), m_nameEdit);

    m_notesEdit = new QPlainTextEdit(initialEdit.notes, metaCard);
    m_notesEdit->setObjectName(QStringLiteral("templateNotesEdit"));
    m_notesEdit->setPlaceholderText(tr("Optional description or usage notes"));
    m_notesEdit->setAccessibleName(tr("Template notes"));
    m_notesEdit->setFixedHeight(m_notesEdit->fontMetrics().lineSpacing() * 2 + 18);
    metaForm->addRow(makeSectionLabel(tr("Notes (optional)"), metaCard, QStringLiteral("fieldLabel")), m_notesEdit);

    root->addWidget(metaCard);

    m_errorLabel = new QLabel(this);
    m_errorLabel->setObjectName(QStringLiteral("templateEditorError"));
    m_errorLabel->setTextFormat(Qt::PlainText);
    m_errorLabel->setWordWrap(true);
    m_errorLabel->setVisible(false);
    root->addWidget(m_errorLabel);

    auto* fieldsToolbar = new QHBoxLayout;
    fieldsToolbar->setSpacing(8);
    fieldsToolbar->addWidget(makeSectionLabel(tr("TEMPLATE FIELDS"), this, QStringLiteral("sectionHeader")));
    m_fieldCountLabel = makeSectionLabel({}, this, QStringLiteral("infoText"));
    m_fieldCountLabel->setWordWrap(false);
    fieldsToolbar->addWidget(m_fieldCountLabel, 1);

    auto* addFieldBtn = new QPushButton(tr("+ Field"), this);
    addFieldBtn->setObjectName(QStringLiteral("templateAddFieldButton"));
    addFieldBtn->setProperty("role", QStringLiteral("subtleAction"));
    fieldsToolbar->addWidget(addFieldBtn);

    auto* addDividerBtn = new QPushButton(tr("+ Divider"), this);
    addDividerBtn->setObjectName(QStringLiteral("templateAddDividerButton"));
    addDividerBtn->setProperty("role", QStringLiteral("subtleAction"));
    fieldsToolbar->addWidget(addDividerBtn);

    m_addStandardButton = new QPushButton(tr("+ Standard"), this);
    m_addStandardButton->setObjectName(QStringLiteral("templateAddStandardButton"));
    m_addStandardButton->setProperty("role", QStringLiteral("subtleAction"));
    m_addStandardButton->setProperty("hasMenu", true);
    m_standardMenu = new QMenu(m_addStandardButton);
    m_standardMenu->setObjectName(QStringLiteral("templateStandardFieldsMenu"));
    ModernTheme::attachButtonMenu(m_addStandardButton, m_standardMenu, m_addStandardButton, true);
    fieldsToolbar->addWidget(m_addStandardButton);

    root->addLayout(fieldsToolbar);

    auto* fieldsCard = new QFrame(this);
    fieldsCard->setObjectName(QStringLiteral("fieldCard"));
    auto* fieldsCardLayout = new QVBoxLayout(fieldsCard);
    fieldsCardLayout->setContentsMargins(10, 10, 10, 10);
    fieldsCardLayout->setSpacing(8);

    m_fieldsScroll = new QScrollArea(fieldsCard);
    m_fieldsScroll->setObjectName(QStringLiteral("detailScroll"));
    m_fieldsScroll->setWidgetResizable(true);
    m_fieldsScroll->setFrameShape(QFrame::NoFrame);
    m_fieldsScroll->setHorizontalScrollBarPolicy(Qt::ScrollBarAlwaysOff);
    if (m_fieldsScroll->viewport()) {
        m_fieldsScroll->viewport()->setObjectName(QStringLiteral("detailViewport"));
    }

    m_fieldsHost = new QWidget(m_fieldsScroll);
    m_fieldsLayout = new QVBoxLayout(m_fieldsHost);
    m_fieldsLayout->setContentsMargins(2, 2, 2, 2);
    m_fieldsLayout->setSpacing(8);

    m_emptyFieldsHint = makeSectionLabel(
        tr("No custom fields yet. Standard login fields still work automatically, or add fields above."),
        m_fieldsHost,
        QStringLiteral("infoText"));
    m_emptyFieldsHint->setContentsMargins(6, 12, 6, 12);
    m_fieldsLayout->addWidget(m_emptyFieldsHint);
    m_fieldsLayout->addStretch(1);

    m_fieldsScroll->setWidget(m_fieldsHost);
    fieldsCardLayout->addWidget(m_fieldsScroll, 1);
    root->addWidget(fieldsCard, 1);

    auto* footerRow = new QHBoxLayout;
    footerRow->setSpacing(8);
    footerRow->addStretch(1);

    m_cancelButton = new QPushButton(tr("Cancel"), this);
    m_cancelButton->setObjectName(QStringLiteral("templateEditorCancel"));
    m_cancelButton->setProperty("role", QStringLiteral("subtleAction"));
    m_saveButton = new QPushButton(saveButtonText.isEmpty() ? tr("Save Template") : saveButtonText, this);
    m_saveButton->setObjectName(QStringLiteral("templateEditorSave"));
    m_saveButton->setProperty("role", QStringLiteral("primaryAction"));
    m_saveButton->setDefault(true);

    footerRow->addWidget(m_cancelButton);
    footerRow->addWidget(m_saveButton);
    root->addLayout(footerRow);

    connect(m_iconButton, &QPushButton::clicked, this, &TemplateEditorDialog::chooseIcon);
    connect(addFieldBtn, &QPushButton::clicked, this, [this] {
        VaultSession::TemplateField field;
        field.type = VaultSession::FieldType::Inline;
        field.custom = true;
        addFieldRow(field, true);
    });
    connect(addDividerBtn, &QPushButton::clicked, this, [this] {
        VaultSession::TemplateField field;
        field.type = VaultSession::FieldType::Divider;
        field.custom = true;
        addFieldRow(field, true);
    });
    connect(m_standardMenu, &QMenu::aboutToShow, this, &TemplateEditorDialog::rebuildStandardMenu);
    connect(m_cancelButton, &QPushButton::clicked, this, &QDialog::reject);
    connect(m_saveButton, &QPushButton::clicked, this, &TemplateEditorDialog::saveClicked);
    connect(m_nameEdit, &QLineEdit::textEdited, this, [this] { m_errorLabel->setVisible(false); });

    for (const auto& field : initialEdit.fields) {
        addFieldRow(field, false);
    }

    refreshRowControls();
    updateIconPreview();
    applyThemeStyles();
    m_nameEdit->setFocus();
}

VaultSession::TemplateDefinitionEdit TemplateEditorDialog::templateEdit() const
{
    return m_result;
}

bool TemplateEditorDialog::customIconsModified() const
{
    return m_customIconsModified;
}

void TemplateEditorDialog::changeEvent(QEvent* event)
{
    QDialog::changeEvent(event);
    if (event->type() == QEvent::ApplicationPaletteChange) {
        applyThemeStyles();
        updateIconPreview();
    }
}

void TemplateEditorDialog::chooseIcon()
{
    IconPickerDialog picker(m_session, m_iconNumber, m_iconUuid, {}, this);
    if (picker.exec() == QDialog::Accepted) {
        if (picker.customIconsModified()) {
            m_customIconsModified = true;
        }
        if (picker.isCustomIcon()) {
            m_iconUuid = picker.selectedIconUuid();
        } else {
            m_iconUuid = QUuid();
            m_iconNumber = picker.selectedIconNumber();
        }
        updateIconPreview();
    } else if (picker.customIconsModified()) {
        m_customIconsModified = true;
    }
}

void TemplateEditorDialog::updateIconPreview()
{
    if (!m_iconButton) {
        return;
    }
    m_iconButton->setIcon(QIcon(templatePreviewPixmap(m_session, m_iconNumber, m_iconUuid)));
}

void TemplateEditorDialog::rebuildStandardMenu()
{
    if (!m_standardMenu) {
        return;
    }
    m_standardMenu->clear();

    QSet<QString> presentStandard;
    for (const auto& row : m_rows) {
        if (!row.custom && !row.originalKey.isEmpty()) {
            presentStandard.insert(row.originalKey);
        }
    }

    struct StandardOption
    {
        QString key;
        QString label;
        VaultSession::FieldType type;
        bool protectedValue;
    };
    const QList<StandardOption> options = {
        {EntryAttributes::UserNameKey, tr("Username"), VaultSession::FieldType::Inline, false},
        {EntryAttributes::PasswordKey, tr("Password"), VaultSession::FieldType::ProtectedInline, true},
        {EntryAttributes::URLKey, tr("Website URL"), VaultSession::FieldType::Url, false},
        {EntryAttributes::NotesKey, tr("Notes"), VaultSession::FieldType::Multiline, false},
    };

    for (const auto& opt : options) {
        auto* action = m_standardMenu->addAction(opt.label);
        action->setObjectName(QStringLiteral("actionAddStandardField_%1").arg(opt.key));
        action->setEnabled(!presentStandard.contains(opt.key));
        connect(action, &QAction::triggered, this, [this, opt] {
            VaultSession::TemplateField field;
            field.key = opt.key;
            field.label = opt.label;
            field.type = opt.type;
            field.protectedValue = opt.protectedValue;
            field.custom = false;
            addFieldRow(field, true);
        });
    }
}

void TemplateEditorDialog::addFieldRow(const VaultSession::TemplateField& field, bool focusLabel)
{
    FieldRowWidgets row;
    row.isDivider = (field.type == VaultSession::FieldType::Divider);
    row.custom = field.custom && !EntryAttributes::isDefaultAttribute(field.key);
    row.originalKey = field.key.trimmed();

    row.frame = new QFrame(m_fieldsHost);
    row.frame->setObjectName(QStringLiteral("templateFieldRow"));
    auto* outerLayout = new QVBoxLayout(row.frame);
    outerLayout->setContentsMargins(10, 8, 10, 8);
    outerLayout->setSpacing(6);

    auto* topRow = new QHBoxLayout;
    topRow->setSpacing(6);

    row.upButton = new QToolButton(row.frame);
    row.upButton->setObjectName(QStringLiteral("templateRowUp"));
    row.upButton->setProperty("role", QStringLiteral("templateRowIconBtn"));
    row.upButton->setText(QStringLiteral("↑"));
    row.upButton->setToolTip(tr("Move up"));
    row.upButton->setAccessibleName(tr("Move field up"));
    row.upButton->setFixedSize(26, 28);

    row.downButton = new QToolButton(row.frame);
    row.downButton->setObjectName(QStringLiteral("templateRowDown"));
    row.downButton->setProperty("role", QStringLiteral("templateRowIconBtn"));
    row.downButton->setText(QStringLiteral("↓"));
    row.downButton->setToolTip(tr("Move down"));
    row.downButton->setAccessibleName(tr("Move field down"));
    row.downButton->setFixedSize(26, 28);

    const QString initialLabel = !field.label.trimmed().isEmpty() ? field.label : field.key;
    row.labelEdit = new QLineEdit(initialLabel, row.frame);
    row.labelEdit->setObjectName(QStringLiteral("templateFieldLabelEdit"));
    row.labelEdit->setPlaceholderText(row.isDivider ? tr("Section heading (optional)")
                                                    : tr("Field label (e.g. Account ID)"));
    row.labelEdit->setAccessibleName(row.isDivider ? tr("Section heading") : tr("Field label"));
    row.labelEdit->setMinimumWidth(140);

    topRow->addWidget(row.upButton);
    topRow->addWidget(row.downButton);
    topRow->addWidget(row.labelEdit, 2);

    if (row.isDivider) {
        auto* divBadge = makeSectionLabel(tr("Section Divider"), row.frame, QStringLiteral("infoText"));
        divBadge->setWordWrap(false);
        topRow->addWidget(divBadge);
    } else if (!row.custom) {
        auto* stdBadge = makeSectionLabel(
            tr("Standard · %1").arg(standardFieldDisplayTitle(row.originalKey)), row.frame, QStringLiteral("infoText"));
        stdBadge->setWordWrap(false);
        topRow->addWidget(stdBadge);
    } else {
        row.typeCombo = new QComboBox(row.frame);
        row.typeCombo->setObjectName(QStringLiteral("templateFieldTypeCombo"));
        row.typeCombo->setAccessibleName(tr("Field type"));
        row.typeCombo->addItem(tr("Text"), static_cast<int>(VaultSession::FieldType::Inline));
        row.typeCombo->addItem(tr("Protected"), static_cast<int>(VaultSession::FieldType::ProtectedInline));
        row.typeCombo->addItem(tr("Multiline"), static_cast<int>(VaultSession::FieldType::Multiline));
        row.typeCombo->addItem(tr("Protected Multiline"),
                               static_cast<int>(VaultSession::FieldType::ProtectedMultiline));
        row.typeCombo->addItem(tr("URL"), static_cast<int>(VaultSession::FieldType::Url));
        row.typeCombo->addItem(tr("Date (YYYY-MM-DD)"), static_cast<int>(VaultSession::FieldType::Date));
        row.typeCombo->addItem(tr("Card Expiry (MM / YYYY)"), static_cast<int>(VaultSession::FieldType::YearMonth));
        const int typeIdx = row.typeCombo->findData(static_cast<int>(field.type));
        row.typeCombo->setCurrentIndex(typeIdx >= 0 ? typeIdx : 0);
        row.typeCombo->setMinimumWidth(188);
        topRow->addWidget(row.typeCombo);
    }

    row.removeButton = new QToolButton(row.frame);
    row.removeButton->setObjectName(QStringLiteral("templateRowRemove"));
    row.removeButton->setProperty("role", QStringLiteral("templateRowIconBtn"));
    row.removeButton->setText(QStringLiteral("×"));
    row.removeButton->setToolTip(tr("Remove field"));
    row.removeButton->setAccessibleName(tr("Remove field"));
    row.removeButton->setFixedSize(26, 28);
    topRow->addWidget(row.removeButton);

    outerLayout->addLayout(topRow);

    if (!row.isDivider && row.custom) {
        auto* detailRow = new QHBoxLayout;
        detailRow->setContentsMargins(64, 0, 32, 0);
        detailRow->setSpacing(8);

        row.defaultEdit = new QLineEdit(field.defaultValue, row.frame);
        row.defaultEdit->setObjectName(QStringLiteral("templateFieldDefaultEdit"));
        if (field.type == VaultSession::FieldType::Date) {
            row.defaultEdit->setPlaceholderText(tr("Default date (YYYY-MM-DD, optional)"));
        } else if (field.type == VaultSession::FieldType::YearMonth) {
            row.defaultEdit->setPlaceholderText(tr("Default expiry (YYYY-MM, optional)"));
        } else {
            row.defaultEdit->setPlaceholderText(tr("Default value for new entries (optional)"));
        }
        row.defaultEdit->setAccessibleName(tr("Default value"));
        if (isProtectedFieldType(field.type)) {
            row.defaultEdit->setEchoMode(QLineEdit::Password);
        }
        detailRow->addWidget(row.defaultEdit, 1);

        if (!row.originalKey.isEmpty()) {
            row.metaLabel = makeSectionLabel(tr("Key: %1").arg(row.originalKey), row.frame, QStringLiteral("infoText"));
            row.metaLabel->setWordWrap(false);
            detailRow->addWidget(row.metaLabel);
        }

        outerLayout->addLayout(detailRow);
    }

    // Insert before bottom stretch (and optional empty hint is index 0)
    const int insertAt = std::max(0, m_fieldsLayout->count() - 1);
    m_fieldsLayout->insertWidget(insertAt, row.frame);
    m_rows.append(row);

    QFrame* framePtr = row.frame;
    connect(row.upButton, &QToolButton::clicked, this, [this, framePtr] { moveRow(framePtr, -1); });
    connect(row.downButton, &QToolButton::clicked, this, [this, framePtr] { moveRow(framePtr, 1); });
    connect(row.removeButton, &QToolButton::clicked, this, [this, framePtr] { removeRow(framePtr); });
    connect(row.labelEdit, &QLineEdit::textEdited, this, [this] { m_errorLabel->setVisible(false); });
    if (row.typeCombo) {
        connect(row.typeCombo, QOverload<int>::of(&QComboBox::currentIndexChanged), this, [this, framePtr](int) {
            for (int i = 0; i < m_rows.size(); ++i) {
                if (m_rows.at(i).frame == framePtr) {
                    updateTypeDependentUi(i);
                    break;
                }
            }
        });
    }

    refreshRowControls();
    if (focusLabel && row.labelEdit) {
        row.labelEdit->setFocus();
        row.labelEdit->selectAll();
        m_fieldsScroll->ensureWidgetVisible(row.frame);
    }
}

void TemplateEditorDialog::moveRow(QFrame* frame, int delta)
{
    int index = -1;
    for (int i = 0; i < m_rows.size(); ++i) {
        if (m_rows.at(i).frame == frame) {
            index = i;
            break;
        }
    }
    const int targetIndex = index + delta;
    if (index < 0 || targetIndex < 0 || targetIndex >= m_rows.size()) {
        return;
    }

    m_rows.swapItemsAt(index, targetIndex);
    for (const auto& row : m_rows) {
        m_fieldsLayout->removeWidget(row.frame);
    }
    // Keep m_emptyFieldsHint at index 0, stretch at end
    int insertPos = 1;
    for (const auto& row : m_rows) {
        m_fieldsLayout->insertWidget(insertPos++, row.frame);
    }
    refreshRowControls();
}

void TemplateEditorDialog::removeRow(QFrame* frame)
{
    for (int i = 0; i < m_rows.size(); ++i) {
        if (m_rows.at(i).frame == frame) {
            auto row = m_rows.takeAt(i);
            m_fieldsLayout->removeWidget(row.frame);
            row.frame->deleteLater();
            break;
        }
    }
    m_errorLabel->setVisible(false);
    refreshRowControls();
}

void TemplateEditorDialog::refreshRowControls()
{
    m_emptyFieldsHint->setVisible(m_rows.isEmpty());
    int realFieldCount = 0;
    for (int i = 0; i < m_rows.size(); ++i) {
        const auto& row = m_rows.at(i);
        if (!row.isDivider) {
            ++realFieldCount;
        }
        if (row.upButton) {
            row.upButton->setEnabled(i > 0);
        }
        if (row.downButton) {
            row.downButton->setEnabled(i + 1 < m_rows.size());
        }
    }
    if (m_fieldCountLabel) {
        m_fieldCountLabel->setText(tr("· %1 field(s)").arg(realFieldCount));
    }
}

void TemplateEditorDialog::updateTypeDependentUi(int index)
{
    if (index < 0 || index >= m_rows.size()) {
        return;
    }
    const auto& row = m_rows.at(index);
    if (!row.typeCombo || !row.defaultEdit) {
        return;
    }
    const auto type = static_cast<VaultSession::FieldType>(row.typeCombo->currentData().toInt());
    row.defaultEdit->setEchoMode(isProtectedFieldType(type) ? QLineEdit::Password : QLineEdit::Normal);
    if (type == VaultSession::FieldType::Date) {
        row.defaultEdit->setPlaceholderText(tr("Default date (YYYY-MM-DD, optional)"));
    } else if (type == VaultSession::FieldType::YearMonth) {
        row.defaultEdit->setPlaceholderText(tr("Default expiry (YYYY-MM, optional)"));
    } else {
        row.defaultEdit->setPlaceholderText(tr("Default value for new entries (optional)"));
    }
}

bool TemplateEditorDialog::validateInput(VaultSession::TemplateDefinitionEdit& outEdit, QString* error) const
{
    const QString name = m_nameEdit->text().trimmed();
    if (name.isEmpty()) {
        if (error) {
            *error = tr("Enter a template name.");
        }
        return false;
    }

    VaultSession::TemplateDefinitionEdit edit;
    edit.name = name;
    edit.iconNumber = std::max(0, m_iconNumber);
    if (!m_iconUuid.isNull()) {
        edit.iconUuid = m_iconUuid;
    }
    edit.notes = m_notesEdit->toPlainText();

    QSet<QString> usedKeys;
    int pos = 0;
    for (const auto& row : m_rows) {
        VaultSession::TemplateField field;
        field.position = pos++;
        if (row.isDivider) {
            field.type = VaultSession::FieldType::Divider;
            field.label = row.labelEdit->text().trimmed();
            field.key = row.originalKey;
            field.custom = true;
            field.protectedValue = false;
            edit.fields.append(field);
            continue;
        }

        const QString label = row.labelEdit->text().trimmed();
        if (label.isEmpty()) {
            if (error) {
                *error = tr("Enter a label for each field (or remove unused rows).");
            }
            return false;
        }

        QString key = row.originalKey.trimmed();
        if (key.isEmpty()) {
            key = label;
        }
        if (isReservedFieldKey(key)) {
            if (error) {
                *error = tr("The field key \"%1\" is reserved.").arg(key);
            }
            return false;
        }
        if (usedKeys.contains(key)) {
            if (error) {
                *error = tr("Duplicate field key \"%1\". Use distinct field names.").arg(key);
            }
            return false;
        }

        usedKeys.insert(key);
        field.key = key;
        field.label = label;
        field.custom = row.custom && !EntryAttributes::isDefaultAttribute(key);
        if (!field.custom) {
            if (key == EntryAttributes::PasswordKey) {
                field.type = VaultSession::FieldType::ProtectedInline;
            } else if (key == EntryAttributes::URLKey) {
                field.type = VaultSession::FieldType::Url;
            } else if (key == EntryAttributes::NotesKey) {
                field.type = VaultSession::FieldType::Multiline;
            } else {
                field.type = VaultSession::FieldType::Inline;
            }
        } else {
            field.type = row.typeCombo ? static_cast<VaultSession::FieldType>(row.typeCombo->currentData().toInt())
                                       : VaultSession::FieldType::Inline;
        }
        field.protectedValue = isProtectedFieldType(field.type);
        field.defaultValue = row.defaultEdit ? row.defaultEdit->text() : QString();
        if (!field.defaultValue.trimmed().isEmpty()) {
            if (field.type == VaultSession::FieldType::Date) {
                const auto parsed = DateFieldUtils::parseLegacyDate(field.defaultValue);
                if (!parsed) {
                    if (error) {
                        *error = tr("Default value for \"%1\" must be a valid date (YYYY-MM-DD).").arg(field.label);
                    }
                    return false;
                }
                field.defaultValue = DateFieldUtils::formatCanonicalDate(*parsed);
            } else if (field.type == VaultSession::FieldType::YearMonth) {
                const auto parsed = DateFieldUtils::parseLegacyYearMonth(field.defaultValue);
                if (!parsed) {
                    if (error) {
                        *error = tr("Default value for \"%1\" must be a valid card expiry (YYYY-MM or MM/YY).")
                                     .arg(field.label);
                    }
                    return false;
                }
                field.defaultValue = DateFieldUtils::formatCanonicalYearMonth(*parsed);
            }
        } else if (field.type == VaultSession::FieldType::Date || field.type == VaultSession::FieldType::YearMonth) {
            field.defaultValue.clear();
        }
        edit.fields.append(field);
    }

    outEdit = std::move(edit);
    return true;
}

void TemplateEditorDialog::saveClicked()
{
    VaultSession::TemplateDefinitionEdit candidate;
    QString error;
    if (!validateInput(candidate, &error)) {
        m_errorLabel->setText(error);
        m_errorLabel->setVisible(true);
        return;
    }

    m_result = std::move(candidate);
    accept();
}

void TemplateEditorDialog::applyThemeStyles()
{
    const auto colors = ModernTheme::colors(palette());
    setStyleSheet(ModernTheme::buildStylesheet(colors));
    if (m_errorLabel) {
        m_errorLabel->setStyleSheet(
            QStringLiteral("QLabel { color: %1; font-weight: 600; padding: 2px 4px; }").arg(colors.dangerText.name()));
    }
}

TemplateManagerDialog::TemplateManagerDialog(VaultSession* session, QWidget* parent)
    : QDialog(parent)
    , m_session(session)
{
    setObjectName(QStringLiteral("templateManagerDialog"));
    setProperty("modernDialog", true);
    setWindowTitle(tr("Manage Templates"));
    setMinimumSize(620, 480);
    resize(660, 520);

    auto* root = new QVBoxLayout(this);
    root->setContentsMargins(16, 16, 16, 16);
    root->setSpacing(12);

    auto* headerRow = new QHBoxLayout;
    headerRow->setSpacing(10);
    auto* titleCol = new QVBoxLayout;
    titleCol->setSpacing(2);
    titleCol->addWidget(makeSectionLabel(tr("Entry Templates"), this, QStringLiteral("entryTitle")));
    m_hintLabel = makeSectionLabel(
        tr("Create reusable templates, customize built-in layouts, or choose one to start a new entry."),
        this,
        QStringLiteral("infoText"));
    titleCol->addWidget(m_hintLabel);
    headerRow->addLayout(titleCol, 1);

    m_newButton = new QPushButton(tr("New Template…"), this);
    m_newButton->setObjectName(QStringLiteral("templateManagerNewButton"));
    m_newButton->setProperty("role", QStringLiteral("primaryAction"));
    m_newButton->setIcon(icons()->icon(QStringLiteral("entry-new")));
    headerRow->addWidget(m_newButton, 0, Qt::AlignTop);
    root->addLayout(headerRow);

    auto* listCard = new QFrame(this);
    listCard->setObjectName(QStringLiteral("fieldCard"));
    auto* listLayout = new QVBoxLayout(listCard);
    listLayout->setContentsMargins(8, 8, 8, 8);

    m_list = new QListWidget(listCard);
    m_list->setObjectName(QStringLiteral("templateManagerList"));
    m_list->setItemDelegate(new TemplateListDelegate(m_list));
    m_list->setUniformItemSizes(true);
    m_list->setSpacing(2);
    m_list->viewport()->setMouseTracking(true);
    m_list->setHorizontalScrollBarPolicy(Qt::ScrollBarAlwaysOff);
    m_list->setSelectionMode(QAbstractItemView::SingleSelection);
    listLayout->addWidget(m_list);
    root->addWidget(listCard, 1);

    auto* footer = new QHBoxLayout;
    footer->setSpacing(8);

    m_useButton = new QPushButton(tr("New Entry"), this);
    m_useButton->setObjectName(QStringLiteral("templateManagerUseButton"));
    m_useButton->setProperty("role", QStringLiteral("subtleAction"));

    m_editButton = new QPushButton(tr("Edit…"), this);
    m_editButton->setObjectName(QStringLiteral("templateManagerEditButton"));
    m_editButton->setProperty("role", QStringLiteral("subtleAction"));
    ModernTheme::lockButtonWidthForLabels(m_editButton, {tr("Edit…"), tr("Customize…")});

    m_duplicateButton = new QPushButton(tr("Duplicate…"), this);
    m_duplicateButton->setObjectName(QStringLiteral("templateManagerDuplicateButton"));
    m_duplicateButton->setProperty("role", QStringLiteral("subtleAction"));

    m_deleteButton = new QPushButton(tr("Delete"), this);
    m_deleteButton->setObjectName(QStringLiteral("templateManagerDeleteButton"));
    m_deleteButton->setProperty("role", QStringLiteral("dangerAction"));

    m_closeButton = new QPushButton(tr("Close"), this);
    m_closeButton->setObjectName(QStringLiteral("templateManagerCloseButton"));
    m_closeButton->setProperty("role", QStringLiteral("subtleAction"));
    m_closeButton->setDefault(true);

    footer->addWidget(m_useButton);
    footer->addWidget(m_editButton);
    footer->addWidget(m_duplicateButton);
    footer->addWidget(m_deleteButton);
    footer->addStretch(1);
    footer->addWidget(m_closeButton);
    root->addLayout(footer);

    connect(m_list, &QListWidget::currentRowChanged, this, [this](int) { updateButtons(); });
    connect(m_list, &QListWidget::itemDoubleClicked, this, [this](QListWidgetItem*) { editSelectedTemplate(); });
    connect(m_newButton, &QPushButton::clicked, this, &TemplateManagerDialog::createNewTemplate);
    connect(m_useButton, &QPushButton::clicked, this, &TemplateManagerDialog::useSelectedTemplate);
    connect(m_editButton, &QPushButton::clicked, this, &TemplateManagerDialog::editSelectedTemplate);
    connect(m_duplicateButton, &QPushButton::clicked, this, &TemplateManagerDialog::duplicateSelectedTemplate);
    connect(m_deleteButton, &QPushButton::clicked, this, &TemplateManagerDialog::deleteSelectedTemplate);
    connect(m_closeButton, &QPushButton::clicked, this, &QDialog::accept);

    refreshTemplates();
    applyThemeStyles();
}

bool TemplateManagerDialog::customIconsModified() const
{
    return m_customIconsModified;
}

QString TemplateManagerDialog::selectedTemplateId() const
{
    const auto* item = m_list ? m_list->currentItem() : nullptr;
    return item ? item->data(Qt::UserRole).toString() : QString();
}

void TemplateManagerDialog::changeEvent(QEvent* event)
{
    QDialog::changeEvent(event);
    if (event->type() == QEvent::ApplicationPaletteChange) {
        applyThemeStyles();
        refreshTemplates(selectedTemplateId());
    }
}

std::optional<VaultSession::TemplateInfo> TemplateManagerDialog::currentTemplate() const
{
    const int row = m_list ? m_list->currentRow() : -1;
    if (row < 0 || row >= m_templates.size()) {
        return std::nullopt;
    }
    return m_templates.at(row);
}

void TemplateManagerDialog::refreshTemplates(const QString& selectTemplateId)
{
    m_templates = m_session ? m_session->templates() : QList<VaultSession::TemplateInfo>{};
    m_list->clear();

    int selectRow = m_templates.isEmpty() ? -1 : 0;
    for (int i = 0; i < m_templates.size(); ++i) {
        const auto& tmpl = m_templates.at(i);
        const int fieldCount = countSelectableFields(tmpl.fields);
        const QString origin = tmpl.builtIn ? tr("Built-in default") : tr("Vault template");
        const QString text = QStringLiteral("%1  —  %2 (%3)").arg(tmpl.name, tr("%1 field(s)").arg(fieldCount), origin);
        auto* item = new QListWidgetItem(text, m_list);
        item->setData(Qt::UserRole, tmpl.id);
        item->setData(TemplateNameRole, tmpl.name);
        item->setData(TemplateFieldCountRole, fieldCount);
        item->setData(TemplateBuiltInRole, tmpl.builtIn);
        item->setData(TemplatePixmapRole, templatePreviewPixmap(m_session, tmpl.iconNumber, tmpl.iconUuid));
        if (!selectTemplateId.isEmpty() && tmpl.id == selectTemplateId) {
            selectRow = i;
        }
    }

    if (selectRow >= 0 && selectRow < m_list->count()) {
        m_list->setCurrentRow(selectRow);
    }
    updateButtons();
}

void TemplateManagerDialog::updateButtons()
{
    const bool editable = m_session && m_session->canEdit() && !m_session->isBusy();
    const auto tmpl = currentTemplate();
    const bool hasSelection = tmpl.has_value();

    m_newButton->setEnabled(editable);
    m_useButton->setEnabled(editable && hasSelection);
    m_editButton->setEnabled(editable && hasSelection);
    m_duplicateButton->setEnabled(editable && hasSelection);
    m_deleteButton->setEnabled(editable && hasSelection && !tmpl->builtIn && !tmpl->entryUuid.isNull());

    if (hasSelection && tmpl->builtIn) {
        m_editButton->setText(tr("Customize…"));
    } else {
        m_editButton->setText(tr("Edit…"));
    }
}

void TemplateManagerDialog::createNewTemplate()
{
    if (!m_session || !m_session->canEdit() || m_session->isBusy()) {
        return;
    }

    VaultSession::TemplateDefinitionEdit initial;
    initial.iconNumber = 0;
    TemplateEditorDialog dlg(m_session,
                             initial,
                             tr("New Template"),
                             tr("Stored in your database's Templates group"),
                             tr("Create Template"),
                             this);
    const int rc = dlg.exec();
    if (dlg.customIconsModified()) {
        m_customIconsModified = true;
    }
    if (rc != QDialog::Accepted) {
        return;
    }

    QString error;
    const auto createdId = m_session->createTemplate(dlg.templateEdit(), &error);
    if (createdId.isNull()) {
        MessageBox::warning(this, tr("Unable to Create Template"), error.toHtmlEscaped());
        return;
    }

    emit templatesChanged();
    refreshTemplates(Tools::uuidToHex(createdId).toUpper());
}

void TemplateManagerDialog::editSelectedTemplate()
{
    if (!m_session || !m_session->canEdit() || m_session->isBusy()) {
        return;
    }
    const auto tmpl = currentTemplate();
    if (!tmpl) {
        return;
    }
    const auto initial = m_session->templateDetails(tmpl->id);
    if (!initial) {
        return;
    }

    const QString heading = tmpl->builtIn ? tr("Customize %1 Template").arg(tmpl->name) : tr("Edit %1").arg(tmpl->name);
    const QString subtitle = tmpl->builtIn ? tr("Creates an editable copy inside your database's Templates group")
                                           : tr("Updates all entries linked to this template");
    TemplateEditorDialog dlg(m_session, *initial, heading, subtitle, tr("Save Template"), this);
    const int rc = dlg.exec();
    if (dlg.customIconsModified()) {
        m_customIconsModified = true;
    }
    if (rc != QDialog::Accepted) {
        return;
    }

    QString error;
    QUuid targetUuid = tmpl->entryUuid;
    if (tmpl->builtIn || targetUuid.isNull()) {
        targetUuid = m_session->materializeBuiltInTemplate(tmpl->id, &error);
        if (targetUuid.isNull()) {
            MessageBox::warning(this, tr("Unable to Customize Template"), error.toHtmlEscaped());
            return;
        }
    }

    if (!m_session->updateTemplate(targetUuid, dlg.templateEdit(), &error)) {
        MessageBox::warning(this, tr("Unable to Update Template"), error.toHtmlEscaped());
        return;
    }

    emit templatesChanged();
    refreshTemplates(Tools::uuidToHex(targetUuid).toUpper());
}

void TemplateManagerDialog::duplicateSelectedTemplate()
{
    if (!m_session || !m_session->canEdit() || m_session->isBusy()) {
        return;
    }
    const auto tmpl = currentTemplate();
    if (!tmpl) {
        return;
    }
    auto copyEdit = m_session->templateDetails(tmpl->id);
    if (!copyEdit) {
        return;
    }
    copyEdit->name = tr("%1 Copy").arg(copyEdit->name.trimmed());

    TemplateEditorDialog dlg(m_session,
                             *copyEdit,
                             tr("Duplicate Template"),
                             tr("Create a new template based on \"%1\"").arg(tmpl->name),
                             tr("Create Template"),
                             this);
    const int rc = dlg.exec();
    if (dlg.customIconsModified()) {
        m_customIconsModified = true;
    }
    if (rc != QDialog::Accepted) {
        return;
    }

    QString error;
    const auto createdId = m_session->createTemplate(dlg.templateEdit(), &error);
    if (createdId.isNull()) {
        MessageBox::warning(this, tr("Unable to Duplicate Template"), error.toHtmlEscaped());
        return;
    }

    emit templatesChanged();
    refreshTemplates(Tools::uuidToHex(createdId).toUpper());
}

void TemplateManagerDialog::deleteSelectedTemplate()
{
    if (!m_session || !m_session->canEdit() || m_session->isBusy()) {
        return;
    }
    const auto tmpl = currentTemplate();
    if (!tmpl || tmpl->builtIn || tmpl->entryUuid.isNull()) {
        return;
    }

    const int answer = MessageBox::question(
        this,
        tr("Delete Template"),
        tr("Delete template \"%1\"?\nExisting entries keep their values but lose their linked schema.")
            .arg(tmpl->name.toHtmlEscaped()),
        MessageBox::Yes | MessageBox::No,
        MessageBox::No);
    if (answer != MessageBox::Yes) {
        return;
    }

    QString error;
    const bool ok =
        m_session->recycleBinEnabled()
            ? m_session->recycleEntry(tmpl->entryUuid, &error)
            : m_session->deleteEntryPermanently(tmpl->entryUuid, VaultSession::ReferenceHandling::Keep, &error);
    if (!ok) {
        MessageBox::warning(this, tr("Unable to Delete Template"), error.toHtmlEscaped());
        return;
    }

    emit templatesChanged();
    refreshTemplates();
}

void TemplateManagerDialog::useSelectedTemplate()
{
    const auto tmpl = currentTemplate();
    if (!tmpl) {
        return;
    }
    const QString id = tmpl->id;
    accept();
    emit useTemplateRequested(id);
}

void TemplateManagerDialog::applyThemeStyles()
{
    const auto colors = ModernTheme::colors(palette());
    setStyleSheet(ModernTheme::buildStylesheet(colors));
    if (m_newButton) {
        m_newButton->setIcon(icons()->icon(QStringLiteral("entry-new")));
    }
}
