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

#include "DateFieldEditors.h"
#include "FlowLayout.h"
#include "gui/Icons.h"
#include "gui2/ModernTheme.h"

#include <QApplication>
#include <QCheckBox>
#include <QFontDatabase>
#include <QFontMetrics>
#include <QFormLayout>
#include <QFrame>
#include <QHBoxLayout>
#include <QLabel>
#include <QLineEdit>
#include <QListWidget>
#include <QPainter>
#include <QPlainTextEdit>
#include <QPushButton>
#include <QSignalBlocker>
#include <QStackedWidget>
#include <QStyledItemDelegate>
#include <QVBoxLayout>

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
        return CustomFieldsEditor::tr("•••••••• (%n line(s))", "", lines);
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
        FieldForm(const VaultSession::Field* field, const QString& initialSecretValue, QWidget* parent)
            : QWidget(parent)
            , m_originalKey(field ? std::optional<QString>(field->key) : std::nullopt)
            , m_fieldType(field ? field->fieldType : VaultSession::FieldType::Inline)
        {
            auto* form = new QFormLayout(this);
            form->setContentsMargins(6, 0, 0, 0);
            form->setRowWrapPolicy(QFormLayout::WrapAllRows);
            form->setFieldGrowthPolicy(QFormLayout::AllNonFixedFieldsGrow);
            form->setVerticalSpacing(8);

            m_name = new QLineEdit(field ? field->key : QString(), this);
            m_name->setObjectName(QStringLiteral("customFieldName"));
            m_name->setMinimumWidth(60);
            m_name->setReadOnly(field && !field->canRename);
            form->addRow(makeLabel(CustomFieldsEditor::tr("Name"), this, QStringLiteral("fieldLabel")), m_name);
            if (m_name->isReadOnly()) {
                form->addRow(makeLabel(
                    CustomFieldsEditor::tr("The template defines this field name."), this, QStringLiteral("infoText")));
            }

            const bool isProtected = field && field->protectedValue;
            m_protect = new QCheckBox(CustomFieldsEditor::tr("&Protect value"), this);
            m_protect->setObjectName(QStringLiteral("customFieldProtect"));
            m_protect->setChecked(isProtected);
            form->addRow(m_protect);

            m_values = new QStackedWidget(this);
            m_values->setMinimumWidth(0);
            m_values->setSizePolicy(QSizePolicy::Expanding, QSizePolicy::Preferred);

            // Page 0: Multiline / plain editor (also used when a multiline protected value is revealed)
            m_plainPage = new QWidget(m_values);
            auto* plainLayout = new QVBoxLayout(m_plainPage);
            plainLayout->setContentsMargins(0, 0, 0, 0);
            plainLayout->setSpacing(6);

            m_multilineHeader = new QWidget(m_plainPage);
            auto* multiHeaderLayout = new QHBoxLayout(m_multilineHeader);
            multiHeaderLayout->setContentsMargins(0, 0, 0, 0);
            multiHeaderLayout->setSpacing(8);
            auto* multiHeaderLabel = makeLabel(
                CustomFieldsEditor::tr("Protected multiline value"), m_multilineHeader, QStringLiteral("infoText"));
            multiHeaderLabel->setSizePolicy(QSizePolicy::Ignored, QSizePolicy::Preferred);
            multiHeaderLayout->addWidget(multiHeaderLabel, 1);
            m_hideMultilineSecret = new QPushButton(CustomFieldsEditor::tr("Hide"), m_multilineHeader);
            m_hideMultilineSecret->setObjectName(QStringLiteral("customFieldHideMultilineSecret"));
            m_hideMultilineSecret->setIcon(icons()->icon(QStringLiteral("password-show-off")));
            m_hideMultilineSecret->setProperty("role", QStringLiteral("subtleAction"));
            m_hideMultilineSecret->setAccessibleName(CustomFieldsEditor::tr("Hide protected value"));
            multiHeaderLayout->addWidget(m_hideMultilineSecret);
            m_multilineHeader->setVisible(false);
            plainLayout->addWidget(m_multilineHeader);

            m_plain = new QPlainTextEdit(m_plainPage);
            m_plain->setObjectName(QStringLiteral("customFieldPlainValue"));
            m_plain->setMinimumHeight(m_plain->fontMetrics().lineSpacing() * 4 + 12);
            m_plain->setAccessibleName(CustomFieldsEditor::tr("Value"));
            plainLayout->addWidget(m_plain, 1);

            // Page 1: Single-line protected editor with inline Show/Hide toggle
            m_secretSinglePage = new QWidget(m_values);
            auto* secretLayout = new QVBoxLayout(m_secretSinglePage);
            secretLayout->setContentsMargins(0, 0, 0, 0);
            secretLayout->setSpacing(0);
            auto* secretRow = new QHBoxLayout;
            secretRow->setContentsMargins(0, 0, 0, 0);
            secretRow->setSpacing(6);

            m_secret = new QLineEdit(m_secretSinglePage);
            m_secret->setObjectName(QStringLiteral("customFieldSecretValue"));
            m_secret->setMinimumWidth(60);
            m_secret->setEchoMode(QLineEdit::Password);
            m_secret->setFont(QFontDatabase::systemFont(QFontDatabase::FixedFont));
            m_secret->setPlaceholderText(CustomFieldsEditor::tr("Enter protected value"));
            m_secret->setAccessibleName(CustomFieldsEditor::tr("Protected value"));
            secretRow->addWidget(m_secret, 1);

            m_showSecret = new QPushButton(CustomFieldsEditor::tr("Show"), m_secretSinglePage);
            m_showSecret->setObjectName(QStringLiteral("customFieldShowSecret"));
            m_showSecret->setIcon(icons()->icon(QStringLiteral("password-show-on")));
            m_showSecret->setProperty("role", QStringLiteral("subtleAction"));
            m_showSecret->setCheckable(true);
            ModernTheme::lockButtonWidthForLabels(m_showSecret,
                                                  {CustomFieldsEditor::tr("Show"), CustomFieldsEditor::tr("Hide")});
            m_showSecret->setAccessibleName(CustomFieldsEditor::tr("Show protected value"));
            secretRow->addWidget(m_showSecret);

            secretLayout->addLayout(secretRow);
            secretLayout->addStretch();

            // Page 2: Masked multiline protected summary with Show button
            m_secretMultilineHiddenPage = new QWidget(m_values);
            auto* multiHiddenLayout = new QVBoxLayout(m_secretMultilineHiddenPage);
            multiHiddenLayout->setContentsMargins(0, 0, 0, 0);
            multiHiddenLayout->setSpacing(0);
            auto* multiHiddenRow = new QHBoxLayout;
            multiHiddenRow->setContentsMargins(0, 0, 0, 0);
            multiHiddenRow->setSpacing(8);

            m_multilineMaskLabel = makeLabel({}, m_secretMultilineHiddenPage, QStringLiteral("infoText"));
            m_multilineMaskLabel->setSizePolicy(QSizePolicy::Ignored, QSizePolicy::Preferred);
            multiHiddenRow->addWidget(m_multilineMaskLabel, 1);

            m_showMultilineSecret = new QPushButton(CustomFieldsEditor::tr("Show"), m_secretMultilineHiddenPage);
            m_showMultilineSecret->setObjectName(QStringLiteral("customFieldShowMultilineSecret"));
            m_showMultilineSecret->setIcon(icons()->icon(QStringLiteral("password-show-on")));
            m_showMultilineSecret->setProperty("role", QStringLiteral("subtleAction"));
            m_showMultilineSecret->setAccessibleName(CustomFieldsEditor::tr("Show protected value"));
            multiHiddenRow->addWidget(m_showMultilineSecret);

            multiHiddenLayout->addLayout(multiHiddenRow);
            multiHiddenLayout->addStretch();

            // Page 3: Structured Date or YearMonth picker (for typed custom fields)
            if (m_fieldType == VaultSession::FieldType::YearMonth) {
                m_structuredPage = new QWidget(m_values);
                auto* structuredLayout = new QVBoxLayout(m_structuredPage);
                structuredLayout->setContentsMargins(0, 0, 0, 0);
                structuredLayout->setSpacing(0);
                m_yearMonthPicker = new YearMonthPickerWidget(m_structuredPage);
                m_yearMonthPicker->setObjectName(QStringLiteral("customFieldYearMonthValue"));
                m_yearMonthPicker->setFieldAccessibleName(field ? field->label : CustomFieldsEditor::tr("Card expiry"));
                structuredLayout->addWidget(m_yearMonthPicker);
                structuredLayout->addStretch();
            } else if (m_fieldType == VaultSession::FieldType::Date) {
                m_structuredPage = new QWidget(m_values);
                auto* structuredLayout = new QVBoxLayout(m_structuredPage);
                structuredLayout->setContentsMargins(0, 0, 0, 0);
                structuredLayout->setSpacing(0);
                m_datePicker = new IsoDatePickerWidget(m_structuredPage);
                m_datePicker->setObjectName(QStringLiteral("customFieldDateValue"));
                m_datePicker->setFieldAccessibleName(field ? field->label : CustomFieldsEditor::tr("Date"));
                structuredLayout->addWidget(m_datePicker);
                structuredLayout->addStretch();
            }

            m_values->addWidget(m_plainPage);
            m_values->addWidget(m_secretSinglePage);
            m_values->addWidget(m_secretMultilineHiddenPage);
            if (m_structuredPage) {
                m_values->addWidget(m_structuredPage);
            }

            const QString initialValue =
                !field ? QString() : (isProtected ? (field->hasValue ? initialSecretValue : QString()) : field->value);

            if (!isProtected) {
                if (m_yearMonthPicker) {
                    m_yearMonthPicker->setRawValue(initialValue);
                    m_multilineSecret = false;
                    m_values->setCurrentWidget(m_structuredPage);
                } else if (m_datePicker) {
                    m_datePicker->setRawValue(initialValue);
                    m_multilineSecret = false;
                    m_values->setCurrentWidget(m_structuredPage);
                } else {
                    m_plain->setPlainText(initialValue);
                    m_multilineSecret = false;
                    m_values->setCurrentWidget(m_plainPage);
                }
            } else if (!initialValue.contains(QLatin1Char('\n'))) {
                m_secret->setText(initialValue);
                m_multilineSecret = false;
                m_values->setCurrentWidget(m_secretSinglePage);
            } else {
                m_plain->setPlainText(initialValue);
                m_multilineSecret = true;
                m_multilineMaskLabel->setText(multilineMaskText(initialValue));
                m_values->setCurrentWidget(m_secretMultilineHiddenPage);
            }

            form->addRow(makeLabel(CustomFieldsEditor::tr("Value"), this, QStringLiteral("fieldLabel")), m_values);
            form->setFormAlignment(Qt::AlignTop);

            connect(m_showSecret, &QPushButton::toggled, this, [this](bool show) {
                m_secret->setEchoMode(show ? QLineEdit::Normal : QLineEdit::Password);
                m_showSecret->setText(show ? CustomFieldsEditor::tr("Hide") : CustomFieldsEditor::tr("Show"));
                m_showSecret->setIcon(
                    icons()->icon(show ? QStringLiteral("password-show-off") : QStringLiteral("password-show-on")));
            });

            connect(m_showMultilineSecret, &QPushButton::clicked, this, [this] {
                m_multilineHeader->setVisible(true);
                m_values->setCurrentWidget(m_plainPage);
                m_plain->setFocus();
            });

            connect(m_hideMultilineSecret, &QPushButton::clicked, this, [this] {
                m_multilineMaskLabel->setText(multilineMaskText(m_plain->toPlainText()));
                m_multilineHeader->setVisible(false);
                m_values->setCurrentWidget(m_secretMultilineHiddenPage);
            });

            connect(m_protect, &QCheckBox::toggled, this, [this](bool protect) {
                const QSignalBlocker blockPlain(m_plain);
                const QSignalBlocker blockSecret(m_secret);
                const QSignalBlocker blockShow(m_showSecret);

                if (protect) {
                    const QString current = m_yearMonthPicker
                                                ? m_yearMonthPicker->rawValue()
                                                : (m_datePicker ? m_datePicker->rawValue() : m_plain->toPlainText());
                    if (m_yearMonthPicker) {
                        const QSignalBlocker blockYm(m_yearMonthPicker);
                        m_yearMonthPicker->clearValue();
                    }
                    if (m_datePicker) {
                        const QSignalBlocker blockDate(m_datePicker);
                        m_datePicker->clearValue();
                    }
                    if (current.contains(QLatin1Char('\n'))) {
                        m_multilineSecret = true;
                        m_plain->setPlainText(current);
                        m_multilineMaskLabel->setText(multilineMaskText(current));
                        m_multilineHeader->setVisible(false);
                        m_values->setCurrentWidget(m_secretMultilineHiddenPage);
                    } else {
                        m_multilineSecret = false;
                        m_secret->setText(current);
                        m_secret->setEchoMode(QLineEdit::Password);
                        m_showSecret->setChecked(false);
                        m_showSecret->setText(CustomFieldsEditor::tr("Show"));
                        m_showSecret->setIcon(icons()->icon(QStringLiteral("password-show-on")));
                        m_plain->clear();
                        m_multilineHeader->setVisible(false);
                        m_values->setCurrentWidget(m_secretSinglePage);
                    }
                } else {
                    const QString current = m_multilineSecret ? m_plain->toPlainText() : m_secret->text();
                    if (!m_multilineSecret) {
                        wipeLineEdit(m_secret);
                        m_showSecret->setChecked(false);
                        m_showSecret->setText(CustomFieldsEditor::tr("Show"));
                        m_showSecret->setIcon(icons()->icon(QStringLiteral("password-show-on")));
                    }
                    m_multilineSecret = false;
                    m_multilineHeader->setVisible(false);
                    if (m_yearMonthPicker) {
                        m_plain->clear();
                        const QSignalBlocker blockYm(m_yearMonthPicker);
                        m_yearMonthPicker->setRawValue(current);
                        m_values->setCurrentWidget(m_structuredPage);
                    } else if (m_datePicker) {
                        m_plain->clear();
                        const QSignalBlocker blockDate(m_datePicker);
                        m_datePicker->setRawValue(current);
                        m_values->setCurrentWidget(m_structuredPage);
                    } else {
                        m_plain->setPlainText(current);
                        m_values->setCurrentWidget(m_plainPage);
                    }
                }
            });

            connect(m_plain, &QPlainTextEdit::textChanged, this, [this] { m_valueEdited = true; });
            connect(m_secret, &QLineEdit::textChanged, this, [this] { m_valueEdited = true; });
            if (m_yearMonthPicker) {
                connect(
                    m_yearMonthPicker, &YearMonthPickerWidget::valueChanged, this, [this] { m_valueEdited = true; });
            }
            if (m_datePicker) {
                connect(m_datePicker, &IsoDatePickerWidget::valueChanged, this, [this] { m_valueEdited = true; });
            }
        }

        ~FieldForm() override
        {
            clearSecrets();
        }

        QLineEdit* nameEditor() const
        {
            return m_name;
        }

        QCheckBox* protectCheckBox() const
        {
            return m_protect;
        }

        QPlainTextEdit* plainEditor() const
        {
            return m_plain;
        }

        QLineEdit* secretEditor() const
        {
            return m_secret;
        }

        YearMonthPickerWidget* yearMonthPicker() const
        {
            return m_yearMonthPicker;
        }

        IsoDatePickerWidget* datePicker() const
        {
            return m_datePicker;
        }

        bool validate(QString* errorOut) const
        {
            if (m_protect && !m_protect->isChecked() && m_yearMonthPicker && m_yearMonthPicker->isIncomplete()) {
                if (errorOut) {
                    const QString display = m_name && !m_name->text().trimmed().isEmpty()
                                                ? m_name->text().trimmed()
                                                : CustomFieldsEditor::tr("Card expiry");
                    *errorOut = CustomFieldsEditor::tr("%1: select both month and year, or click Clear.").arg(display);
                }
                return false;
            }
            return true;
        }

        void clearSecrets()
        {
            wipeLineEdit(m_secret);
            wipePlainTextEdit(m_plain);
            if (m_showSecret) {
                const QSignalBlocker block(m_showSecret);
                m_showSecret->setChecked(false);
                m_showSecret->setText(CustomFieldsEditor::tr("Show"));
                m_showSecret->setIcon(icons()->icon(QStringLiteral("password-show-on")));
            }
            m_multilineHeader->setVisible(false);
            if (m_protect && m_protect->isChecked()) {
                m_values->setCurrentWidget(m_secretSinglePage);
            }
            m_multilineSecret = false;
            m_valueEdited = false;
        }

        VaultSession::CustomFieldEdit edit() const
        {
            VaultSession::CustomFieldEdit draft;
            draft.originalKey = m_originalKey;
            const auto name = m_name->text();
            draft.key = m_originalKey && *m_originalKey == name ? name : name.trimmed();
            draft.protect = m_protect->isChecked();
            if (!m_originalKey || m_valueEdited) {
                draft.value = currentValue();
            }
            return draft;
        }

    private:
        QString currentValue() const
        {
            if (m_protect->isChecked()) {
                return m_multilineSecret ? m_plain->toPlainText() : m_secret->text();
            }
            if (m_yearMonthPicker) {
                return m_yearMonthPicker->rawValue();
            }
            if (m_datePicker) {
                return m_datePicker->rawValue();
            }
            return m_plain->toPlainText();
        }

        std::optional<QString> m_originalKey;
        VaultSession::FieldType m_fieldType = VaultSession::FieldType::Inline;
        bool m_multilineSecret = false;
        bool m_valueEdited = false;
        QLineEdit* m_name = nullptr;
        QCheckBox* m_protect = nullptr;
        QStackedWidget* m_values = nullptr;
        QWidget* m_plainPage = nullptr;
        QWidget* m_multilineHeader = nullptr;
        QPushButton* m_hideMultilineSecret = nullptr;
        QPlainTextEdit* m_plain = nullptr;
        QWidget* m_secretSinglePage = nullptr;
        QLineEdit* m_secret = nullptr;
        QPushButton* m_showSecret = nullptr;
        QWidget* m_secretMultilineHiddenPage = nullptr;
        QLabel* m_multilineMaskLabel = nullptr;
        QPushButton* m_showMultilineSecret = nullptr;
        QWidget* m_structuredPage = nullptr;
        YearMonthPickerWidget* m_yearMonthPicker = nullptr;
        IsoDatePickerWidget* m_datePicker = nullptr;
    };

    FieldForm* fieldForm(const QListWidgetItem* item)
    {
        return static_cast<FieldForm*>(item->data(Qt::UserRole).value<QWidget*>());
    }
} // namespace

CustomFieldsEditor::CustomFieldsEditor(const QList<VaultSession::Field>& fields,
                                       QWidget* parent,
                                       const QHash<QString, QString>& initialSecrets)
    : QWidget(parent)
{
    setMinimumHeight(240);

    auto* layout = new QVBoxLayout(this);
    layout->setContentsMargins(0, 0, 0, 0);
    auto* controlsHost = new QWidget(this);
    auto* controlsFlow = new FlowLayout(6, 6, controlsHost);
    controlsFlow->setContentsMargins(0, 0, 0, 0);
    controlsFlow->setSingleRowMode(FlowLayout::SingleRowMode::RightAlignLast);

    auto* editGroup = new QWidget(controlsHost);
    auto* editRow = new QHBoxLayout(editGroup);
    editRow->setContentsMargins(0, 0, 0, 0);
    editRow->setSpacing(6);
    auto* add = new QPushButton(tr("Add field"), editGroup);
    add->setIcon(icons()->icon(QStringLiteral("entry-new")));
    add->setProperty("role", QStringLiteral("subtleAction"));
    m_remove = new QPushButton(tr("Remove"), editGroup);
    m_remove->setIcon(icons()->icon(QStringLiteral("entry-delete")));
    m_remove->setProperty("role", QStringLiteral("subtleAction"));
    editRow->addWidget(add);
    editRow->addWidget(m_remove);

    auto* orderGroup = new QWidget(controlsHost);
    auto* orderRow = new QHBoxLayout(orderGroup);
    orderRow->setContentsMargins(0, 0, 0, 0);
    orderRow->setSpacing(6);
    m_up = new QPushButton(tr("Move up"), orderGroup);
    m_up->setIcon(icons()->icon(QStringLiteral("move-up")));
    m_up->setProperty("role", QStringLiteral("subtleAction"));
    m_down = new QPushButton(tr("Move down"), orderGroup);
    m_down->setIcon(icons()->icon(QStringLiteral("move-down")));
    m_down->setProperty("role", QStringLiteral("subtleAction"));
    orderRow->addWidget(m_up);
    orderRow->addWidget(m_down);

    controlsFlow->addWidget(editGroup);
    controlsFlow->addWidget(orderGroup);
    layout->addWidget(controlsHost);

    auto* body = new QHBoxLayout;
    auto* listFrame = new QFrame(this);
    listFrame->setObjectName(QStringLiteral("customFieldsListFrame"));
    listFrame->setMinimumWidth(110);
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
    m_forms->setMinimumWidth(0);
    auto* empty =
        makeLabel(tr("Add a field to store another value on this entry."), m_forms, QStringLiteral("infoText"));
    empty->setAlignment(Qt::AlignTop);
    m_forms->addWidget(empty);
    body->addWidget(m_forms, 3);
    layout->addLayout(body, 1);

    for (const auto& field : fields) {
        if (field.custom) {
            appendField(&field, field.protectedValue ? initialSecrets.value(field.key) : QString());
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

CustomFieldsEditor::~CustomFieldsEditor()
{
    clearSecrets();
}

void CustomFieldsEditor::appendField(const VaultSession::Field* field, const QString& initialSecretValue)
{
    const auto untitled = tr("Unnamed field");
    auto* form = new FieldForm(field, initialSecretValue, m_forms);
    m_forms->addWidget(form);
    const QString displayText = field && !field->label.isEmpty() ? field->label : untitled;
    auto* item = new QListWidgetItem(displayText, m_fields);
    item->setToolTip(ModernTheme::plainToolTip(displayText));
    item->setData(Qt::UserRole, QVariant::fromValue(static_cast<QWidget*>(form)));
    connect(form->nameEditor(), &QLineEdit::textEdited, form, [this, item, untitled](const QString& name) {
        const QString nextLabel = name.trimmed().isEmpty() ? untitled : name;
        item->setText(nextLabel);
        item->setToolTip(ModernTheme::plainToolTip(nextLabel));
        markDirty();
    });
    connect(form->protectCheckBox(), &QCheckBox::toggled, this, [this] { markDirty(); });
    connect(form->plainEditor(), &QPlainTextEdit::textChanged, this, [this] { markDirty(); });
    connect(form->secretEditor(), &QLineEdit::textChanged, this, [this] { markDirty(); });
    if (form->yearMonthPicker()) {
        connect(form->yearMonthPicker(), &YearMonthPickerWidget::valueChanged, this, [this] { markDirty(); });
    }
    if (form->datePicker()) {
        connect(form->datePicker(), &IsoDatePickerWidget::valueChanged, this, [this] { markDirty(); });
    }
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

bool CustomFieldsEditor::validate(QString* errorOut) const
{
    for (int row = 0; row < m_fields->count(); ++row) {
        if (!fieldForm(m_fields->item(row))->validate(errorOut)) {
            return false;
        }
    }
    return true;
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
