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

#include "CustomFieldsEditor.h"

#include "gui/Icons.h"
#include "gui2/ModernTheme.h"

#include <QApplication>
#include <QCheckBox>
#include <QFontMetrics>
#include <QFormLayout>
#include <QFrame>
#include <QLabel>
#include <QLineEdit>
#include <QListWidget>
#include <QPainter>
#include <QPlainTextEdit>
#include <QPushButton>
#include <QSignalBlocker>
#include <QStackedWidget>
#include <QStyledItemDelegate>

#include <algorithm>

namespace
{
    QColor blendColor(const QColor& a, const QColor& b, qreal weightA)
    {
        const qreal t = std::clamp(weightA, 0.0, 1.0);
        return QColor::fromRgbF(a.redF() * t + b.redF() * (1.0 - t),
                                a.greenF() * t + b.greenF() * (1.0 - t),
                                a.blueF() * t + b.blueF() * (1.0 - t),
                                a.alphaF() * t + b.alphaF() * (1.0 - t));
    }

    class CustomFieldListDelegate final : public QStyledItemDelegate
    {
    public:
        explicit CustomFieldListDelegate(QObject* parent = nullptr)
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
            const QRect pillRect = option.rect.adjusted(2, 1, -2, -1);

            if (selected) {
                const auto fill =
                    option.state.testFlag(QStyle::State_Active) ? c.accent : blendColor(c.accent, c.paneBg, 0.72);
                painter->setPen(Qt::NoPen);
                painter->setBrush(fill);
                painter->drawRoundedRect(pillRect, ModernTheme::RadiusControl, ModernTheme::RadiusControl);
            } else if (hovered) {
                painter->setPen(Qt::NoPen);
                painter->setBrush(c.hoverBg);
                painter->drawRoundedRect(pillRect, ModernTheme::RadiusControl, ModernTheme::RadiusControl);
            }

            const QRect textRect = pillRect.adjusted(8, 0, -8, 0);
            auto textFont = option.font;
            if (selected) {
                textFont.setWeight(QFont::DemiBold);
            }
            painter->setFont(textFont);
            painter->setPen(selected ? c.accentText : c.primaryText);
            const auto elided = QFontMetrics(textFont).elidedText(
                index.data(Qt::DisplayRole).toString(), Qt::ElideRight, std::max(0, textRect.width()));
            painter->drawText(textRect, Qt::AlignLeft | Qt::AlignVCenter, elided);

            painter->restore();
        }

        QSize sizeHint(const QStyleOptionViewItem& option, const QModelIndex& /*index*/) const override
        {
            return QSize(option.rect.width(), std::max(30, option.fontMetrics.height() + 12));
        }
    };

    class FieldForm : public QWidget
    {
    public:
        FieldForm(const VaultSession::Field* field, QWidget* parent)
            : QWidget(parent)
            , m_originalKey(field ? std::optional<QString>(field->key) : std::nullopt)
            , m_originallyProtected(field && field->protectedValue)
        {
            auto* form = new QFormLayout(this);
            form->setRowWrapPolicy(QFormLayout::WrapAllRows);
            form->setFieldGrowthPolicy(QFormLayout::AllNonFixedFieldsGrow);
            m_name = new QLineEdit(field ? field->key : QString(), this);
            m_name->setReadOnly(field && !field->canRename);
            form->addRow(CustomFieldsEditor::tr("&Name"), m_name);
            if (m_name->isReadOnly()) {
                form->addRow(new QLabel(CustomFieldsEditor::tr("The template defines this field name."), this));
            }

            m_protect = new QCheckBox(CustomFieldsEditor::tr("&Protect value"), this);
            m_protect->setChecked(m_originallyProtected);
            form->addRow(m_protect);

            m_replace = new QCheckBox(CustomFieldsEditor::tr("&Replace existing value"), this);
            m_replace->setVisible(m_originallyProtected);
            form->addRow(m_replace);

            m_values = new QStackedWidget(this);
            m_plain = new QPlainTextEdit(field ? field->value : QString(), m_values);
            m_plain->setAccessibleName(CustomFieldsEditor::tr("Value"));
            auto* secretPage = new QWidget(m_values);
            auto* secretLayout = new QVBoxLayout(secretPage);
            secretLayout->setContentsMargins(0, 0, 0, 0);
            m_secret = new QLineEdit(secretPage);
            m_secret->setAccessibleName(CustomFieldsEditor::tr("Protected value"));
            m_secret->setEchoMode(QLineEdit::Password);
            secretLayout->addWidget(m_secret);
            secretLayout->addStretch();
            m_values->addWidget(m_plain);
            m_values->addWidget(secretPage);
            m_values->setCurrentWidget(m_originallyProtected ? secretPage : m_plain);
            m_values->setEnabled(!m_originallyProtected);
            form->addRow(CustomFieldsEditor::tr("Value"), m_values);
            form->setFormAlignment(Qt::AlignTop);

            connect(m_protect, &QCheckBox::toggled, this, [this, secretPage](bool protect) {
                const QSignalBlocker blockPlain(m_plain);
                const QSignalBlocker blockSecret(m_secret);
                if (protect) {
                    m_secret->setText(m_plain->toPlainText());
                    m_plain->clear();
                    m_values->setCurrentWidget(secretPage);
                } else {
                    m_plain->setPlainText(m_secret->text());
                    m_secret->clear();
                    m_values->setCurrentWidget(m_plain);
                }
            });
            connect(m_replace, &QCheckBox::toggled, this, [this](bool replace) {
                m_values->setEnabled(replace);
                if (!replace) {
                    m_plain->clear();
                    m_secret->clear();
                    m_draftValue.reset();
                }
            });
            connect(m_plain, &QPlainTextEdit::textChanged, this, [this] { m_draftValue = m_plain->toPlainText(); });
            connect(m_secret, &QLineEdit::textChanged, this, [this] { m_draftValue = m_secret->text(); });
        }

        QLineEdit* nameEditor() const
        {
            return m_name;
        }

        QCheckBox* protectCheckBox() const
        {
            return m_protect;
        }

        QCheckBox* replaceCheckBox() const
        {
            return m_replace;
        }

        QPlainTextEdit* plainEditor() const
        {
            return m_plain;
        }

        QLineEdit* secretEditor() const
        {
            return m_secret;
        }

        void clearSecrets()
        {
            const QSignalBlocker blockPlain(m_plain);
            const QSignalBlocker blockSecret(m_secret);
            m_plain->clear();
            m_secret->clear();
            m_draftValue.reset();
        }

        VaultSession::CustomFieldEdit edit() const
        {
            VaultSession::CustomFieldEdit draft;
            draft.originalKey = m_originalKey;
            const auto name = m_name->text();
            draft.key = m_originalKey && *m_originalKey == name ? name : name.trimmed();
            draft.protect = m_protect->isChecked();
            if (m_originallyProtected && m_replace->isChecked()) {
                draft.value = m_draftValue.value_or(QString());
            } else if (!m_originallyProtected) {
                draft.value = m_draftValue;
            }
            return draft;
        }

    private:
        std::optional<QString> m_originalKey;
        bool m_originallyProtected;
        std::optional<QString> m_draftValue;
        QLineEdit* m_name;
        QCheckBox* m_protect;
        QCheckBox* m_replace;
        QStackedWidget* m_values;
        QPlainTextEdit* m_plain;
        QLineEdit* m_secret;
    };

    FieldForm* fieldForm(const QListWidgetItem* item)
    {
        return static_cast<FieldForm*>(item->data(Qt::UserRole).value<QWidget*>());
    }
} // namespace

CustomFieldsEditor::CustomFieldsEditor(const QList<VaultSession::Field>& fields, QWidget* parent)
    : QWidget(parent)
{
    setMinimumHeight(240);

    auto* layout = new QVBoxLayout(this);
    layout->setContentsMargins(0, 0, 0, 0);
    auto* controls = new QHBoxLayout;
    auto* add = new QPushButton(tr("Add field"), this);
    add->setIcon(icons()->icon(QStringLiteral("entry-new")));
    add->setProperty("role", QStringLiteral("subtleAction"));
    m_remove = new QPushButton(tr("Remove"), this);
    m_remove->setIcon(icons()->icon(QStringLiteral("entry-delete")));
    m_remove->setProperty("role", QStringLiteral("subtleAction"));
    m_up = new QPushButton(tr("Move up"), this);
    m_up->setIcon(icons()->icon(QStringLiteral("move-up")));
    m_up->setProperty("role", QStringLiteral("subtleAction"));
    m_down = new QPushButton(tr("Move down"), this);
    m_down->setIcon(icons()->icon(QStringLiteral("move-down")));
    m_down->setProperty("role", QStringLiteral("subtleAction"));
    controls->addWidget(add);
    controls->addWidget(m_remove);
    controls->addStretch();
    controls->addWidget(m_up);
    controls->addWidget(m_down);
    layout->addLayout(controls);

    auto* body = new QHBoxLayout;
    auto* listFrame = new QFrame(this);
    listFrame->setObjectName(QStringLiteral("customFieldsListFrame"));
    listFrame->setMinimumWidth(160);
    listFrame->setMaximumWidth(230);
    auto* listFrameLayout = new QVBoxLayout(listFrame);
    listFrameLayout->setContentsMargins(4, 4, 4, 4);
    listFrameLayout->setSpacing(0);

    m_fields = new QListWidget(listFrame);
    m_fields->setObjectName(QStringLiteral("customFieldsList"));
    m_fields->setFrameShape(QFrame::NoFrame);
    m_fields->viewport()->setAutoFillBackground(false);
    m_fields->setItemDelegate(new CustomFieldListDelegate(m_fields));
    m_fields->setUniformItemSizes(true);
    m_fields->setSpacing(2);
    m_fields->setMouseTracking(true);
    m_fields->viewport()->setMouseTracking(true);
    m_fields->setTextElideMode(Qt::ElideRight);
    m_fields->setHorizontalScrollBarPolicy(Qt::ScrollBarAlwaysOff);
    m_fields->setAccessibleName(tr("Custom fields"));
    listFrameLayout->addWidget(m_fields);
    setFocusProxy(m_fields);
    body->addWidget(listFrame, 2);
    m_forms = new QStackedWidget(this);
    auto* empty = new QLabel(tr("Add a field to store another value on this entry."), m_forms);
    empty->setWordWrap(true);
    empty->setAlignment(Qt::AlignTop);
    m_forms->addWidget(empty);
    body->addWidget(m_forms, 3);
    layout->addLayout(body, 1);

    for (const auto& field : fields) {
        if (field.custom) {
            appendField(&field);
        }
    }

    connect(add, &QPushButton::clicked, this, [this] { appendField(); });
    connect(m_remove, &QPushButton::clicked, this, &CustomFieldsEditor::removeField);
    connect(m_up, &QPushButton::clicked, this, [this] { moveField(-1); });
    connect(m_down, &QPushButton::clicked, this, [this] { moveField(1); });
    connect(m_fields, &QListWidget::currentItemChanged, this, &CustomFieldsEditor::updateSelection);
    m_fields->setCurrentRow(0);
    updateSelection();
}

void CustomFieldsEditor::appendField(const VaultSession::Field* field)
{
    const auto untitled = tr("Unnamed field");
    auto* form = new FieldForm(field, m_forms);
    m_forms->addWidget(form);
    const QString displayText = field && !field->label.isEmpty() ? field->label : untitled;
    auto* item = new QListWidgetItem(displayText, m_fields);
    item->setToolTip(displayText);
    item->setData(Qt::UserRole, QVariant::fromValue(static_cast<QWidget*>(form)));
    connect(form->nameEditor(), &QLineEdit::textEdited, form, [this, item, untitled](const QString& name) {
        const QString nextLabel = name.trimmed().isEmpty() ? untitled : name;
        item->setText(nextLabel);
        item->setToolTip(nextLabel);
        markDirty();
    });
    connect(form->protectCheckBox(), &QCheckBox::toggled, this, [this] { markDirty(); });
    connect(form->replaceCheckBox(), &QCheckBox::toggled, this, [this] { markDirty(); });
    connect(form->plainEditor(), &QPlainTextEdit::textChanged, this, [this] { markDirty(); });
    connect(form->secretEditor(), &QLineEdit::textChanged, this, [this] { markDirty(); });
    if (!field) {
        m_fields->setCurrentItem(item);
        form->nameEditor()->setFocus();
        markDirty();
    }
}

void CustomFieldsEditor::removeField()
{
    const auto row = m_fields->currentRow();
    if (row < 0) {
        return;
    }
    auto* item = m_fields->takeItem(row);
    delete fieldForm(item);
    delete item;
    markDirty();
    updateSelection();
}

void CustomFieldsEditor::moveField(int offset)
{
    const auto row = m_fields->currentRow();
    const auto destination = row + offset;
    if (row < 0 || destination < 0 || destination >= m_fields->count()) {
        return;
    }
    auto* item = m_fields->takeItem(row);
    m_fields->insertItem(destination, item);
    m_fields->setCurrentItem(item);
    m_orderChanged = true;
    markDirty();
    updateSelection();
}

void CustomFieldsEditor::updateSelection()
{
    const auto* item = m_fields->currentItem();
    const auto row = m_fields->currentRow();
    m_remove->setEnabled(item);
    m_up->setEnabled(row > 0);
    m_down->setEnabled(item && row + 1 < m_fields->count());
    m_forms->setCurrentWidget(item ? fieldForm(item) : m_forms->widget(0));
}

void CustomFieldsEditor::markDirty()
{
    m_dirty = true;
    emit modified();
}

QList<VaultSession::CustomFieldEdit> CustomFieldsEditor::edits() const
{
    QList<VaultSession::CustomFieldEdit> result;
    for (int row = 0; row < m_fields->count(); ++row) {
        result.append(fieldForm(m_fields->item(row))->edit());
    }
    return result;
}

bool CustomFieldsEditor::orderChanged() const
{
    return m_orderChanged;
}

bool CustomFieldsEditor::isDirty() const
{
    return m_dirty;
}

void CustomFieldsEditor::clearSecrets()
{
    for (int row = 0; row < m_fields->count(); ++row) {
        fieldForm(m_fields->item(row))->clearSecrets();
    }
}
