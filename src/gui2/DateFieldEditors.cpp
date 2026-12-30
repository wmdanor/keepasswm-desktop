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

#include "DateFieldEditors.h"

#include "core/Clock.h"
#include "gui2/FlowLayout.h"
#include "gui2/ModernTheme.h"

#include <QAbstractItemView>
#include <QCalendarWidget>
#include <QComboBox>
#include <QDateEdit>
#include <QEvent>
#include <QFocusEvent>
#include <QHBoxLayout>
#include <QKeyEvent>
#include <QLabel>
#include <QPushButton>
#include <QSignalBlocker>
#include <QSizePolicy>
#include <QStackedWidget>
#include <QVBoxLayout>

#include <algorithm>

namespace
{
    class UnfocusedWheelGuard final : public QObject
    {
    public:
        explicit UnfocusedWheelGuard(QWidget* target)
            : QObject(target)
            , m_target(target)
        {
            target->setFocusPolicy(Qt::StrongFocus);
            target->installEventFilter(this);
        }

    protected:
        bool eventFilter(QObject* watched, QEvent* event) override
        {
            if (watched == m_target && event->type() == QEvent::Wheel && m_target && !m_target->hasFocus()) {
                event->ignore();
                return true;
            }
            return QObject::eventFilter(watched, event);
        }

    private:
        QWidget* m_target = nullptr;
    };

    QLabel* makeNoticeLabel(QWidget* parent, const QString& objectName, const QString& role)
    {
        auto* label = new QLabel(parent);
        label->setObjectName(objectName);
        label->setProperty("role", role);
        label->setTextFormat(Qt::PlainText);
        label->setWordWrap(true);
        label->setSizePolicy(QSizePolicy::Ignored, QSizePolicy::Preferred);
        label->setVisible(false);
        return label;
    }

    QDate clampedToday()
    {
        const QDate minDate(DateFieldUtils::MinYear, 1, 1);
        const QDate maxDate(DateFieldUtils::MaxYear, 12, 31);
        const QDate today = Clock::currentDateTime().date();
        if (!today.isValid()) {
            return QDate(2026, 1, 1);
        }
        return std::clamp(today, minDate, maxDate);
    }
} // namespace

namespace DateFieldEditors
{
    void installUnfocusedWheelGuard(QWidget* widget)
    {
        if (widget) {
            new UnfocusedWheelGuard(widget);
        }
    }
} // namespace DateFieldEditors

YearMonthPickerWidget::YearMonthPickerWidget(QWidget* parent)
    : QWidget(parent)
{
    setSizePolicy(QSizePolicy::Expanding, QSizePolicy::Preferred);
    auto* root = new QVBoxLayout(this);
    root->setContentsMargins(0, 0, 0, 0);
    root->setSpacing(6);

    auto* rowHost = new QWidget(this);
    rowHost->setSizePolicy(QSizePolicy::Expanding, QSizePolicy::Preferred);
    auto* rowFlow = new FlowLayout(6, 6, rowHost);
    rowFlow->setContentsMargins(0, 0, 0, 0);

    m_monthCombo = new QComboBox(rowHost);
    m_monthCombo->setObjectName(QStringLiteral("yearMonthMonthCombo"));
    m_monthCombo->setMinimumWidth(104);
    m_monthCombo->setMaxVisibleItems(10);
    m_monthCombo->setSizeAdjustPolicy(QComboBox::AdjustToContents);
    if (auto* monthView = m_monthCombo->view()) {
        monthView->setVerticalScrollBarPolicy(Qt::ScrollBarAsNeeded);
    }
    m_monthCombo->addItem(tr("Month"), 0);
    for (int month = 1; month <= 12; ++month) {
        m_monthCombo->addItem(DateFieldUtils::monthChoiceLabel(month), month);
    }
    DateFieldEditors::installUnfocusedWheelGuard(m_monthCombo);

    m_yearCombo = new QComboBox(rowHost);
    m_yearCombo->setObjectName(QStringLiteral("yearMonthYearCombo"));
    m_yearCombo->setMinimumWidth(78);
    m_yearCombo->setMaxVisibleItems(10);
    m_yearCombo->setSizeAdjustPolicy(QComboBox::AdjustToContents);
    if (auto* yearView = m_yearCombo->view()) {
        yearView->setVerticalScrollBarPolicy(Qt::ScrollBarAsNeeded);
    }
    m_yearCombo->addItem(tr("Year"), 0);
    const int currentYear = clampedToday().year();
    const int startYear = std::max(DateFieldUtils::MinYear, currentYear - 10);
    const int endYear = std::min(DateFieldUtils::MaxYear, currentYear + 20);
    for (int year = startYear; year <= endYear; ++year) {
        m_yearCombo->addItem(QString::number(year), year);
    }
    DateFieldEditors::installUnfocusedWheelGuard(m_yearCombo);

    m_clearButton = new QPushButton(tr("Clear"), rowHost);
    m_clearButton->setObjectName(QStringLiteral("yearMonthClearButton"));
    m_clearButton->setProperty("role", QStringLiteral("subtleAction"));
    m_clearButton->setSizePolicy(QSizePolicy::Fixed, QSizePolicy::Fixed);
    m_clearButton->setAccessibleName(tr("Clear month and year"));

    rowFlow->addWidget(m_monthCombo);
    rowFlow->addWidget(m_yearCombo);
    rowFlow->addWidget(m_clearButton);
    root->addWidget(rowHost);

    m_legacyNotice = makeNoticeLabel(this, QStringLiteral("yearMonthLegacyNotice"), QStringLiteral("dateLegacyNotice"));
    root->addWidget(m_legacyNotice);

    m_incompleteHint = makeNoticeLabel(this, QStringLiteral("yearMonthIncompleteHint"), QStringLiteral("infoText"));
    m_incompleteHint->setText(tr("Select both month and year, or click Clear."));
    root->addWidget(m_incompleteHint);

    connect(m_monthCombo, QOverload<int>::of(&QComboBox::currentIndexChanged), this, [this](int) {
        handleSelectionChanged();
    });
    connect(m_yearCombo, QOverload<int>::of(&QComboBox::currentIndexChanged), this, [this](int) {
        handleSelectionChanged();
    });
    connect(m_clearButton, &QPushButton::clicked, this, &YearMonthPickerWidget::clearValue);

    setFocusProxy(m_monthCombo);
    syncControlsState();
}

void YearMonthPickerWidget::setRawValue(const QString& raw)
{
    const QSignalBlocker blockMonth(m_monthCombo);
    const QSignalBlocker blockYear(m_yearCombo);

    m_legacyRawValue.clear();
    if (raw.trimmed().isEmpty()) {
        m_monthCombo->setCurrentIndex(0);
        m_yearCombo->setCurrentIndex(0);
        syncControlsState();
        return;
    }

    if (const auto parsed = DateFieldUtils::parseLegacyYearMonth(raw)) {
        ensureYearInCombo(parsed->year);
        const int monthIdx = m_monthCombo->findData(parsed->month);
        const int yearIdx = m_yearCombo->findData(parsed->year);
        m_monthCombo->setCurrentIndex(monthIdx >= 0 ? monthIdx : 0);
        m_yearCombo->setCurrentIndex(yearIdx >= 0 ? yearIdx : 0);
    } else {
        m_legacyRawValue = raw;
        m_monthCombo->setCurrentIndex(0);
        m_yearCombo->setCurrentIndex(0);
    }
    syncControlsState();
}

void YearMonthPickerWidget::setYearMonth(const DateFieldUtils::YearMonth& ym)
{
    if (!ym.isValid()) {
        clearValue();
        return;
    }
    {
        const QSignalBlocker blockMonth(m_monthCombo);
        const QSignalBlocker blockYear(m_yearCombo);
        m_legacyRawValue.clear();
        ensureYearInCombo(ym.year);
        m_monthCombo->setCurrentIndex(m_monthCombo->findData(ym.month));
        m_yearCombo->setCurrentIndex(m_yearCombo->findData(ym.year));
    }
    syncControlsState();
    emit valueChanged();
}

void YearMonthPickerWidget::clearValue()
{
    const bool hadAnything =
        !m_legacyRawValue.isEmpty() || m_monthCombo->currentIndex() != 0 || m_yearCombo->currentIndex() != 0;
    {
        const QSignalBlocker blockMonth(m_monthCombo);
        const QSignalBlocker blockYear(m_yearCombo);
        m_legacyRawValue.clear();
        m_monthCombo->setCurrentIndex(0);
        m_yearCombo->setCurrentIndex(0);
    }
    syncControlsState();
    if (hadAnything) {
        emit valueChanged();
    }
}

QString YearMonthPickerWidget::rawValue() const
{
    if (const auto ym = selectedYearMonth()) {
        return DateFieldUtils::formatCanonicalYearMonth(*ym);
    }
    if (!m_legacyRawValue.isEmpty()) {
        return m_legacyRawValue;
    }
    return {};
}

std::optional<DateFieldUtils::YearMonth> YearMonthPickerWidget::selectedYearMonth() const
{
    const int month = m_monthCombo ? m_monthCombo->currentData().toInt() : 0;
    const int year = m_yearCombo ? m_yearCombo->currentData().toInt() : 0;
    const DateFieldUtils::YearMonth ym{year, month};
    if (!ym.isValid()) {
        return std::nullopt;
    }
    return ym;
}

bool YearMonthPickerWidget::hasLegacyUnparsedValue() const
{
    return !m_legacyRawValue.isEmpty();
}

bool YearMonthPickerWidget::isIncomplete() const
{
    const int month = m_monthCombo ? m_monthCombo->currentData().toInt() : 0;
    const int year = m_yearCombo ? m_yearCombo->currentData().toInt() : 0;
    return (month > 0) != (year > 0);
}

void YearMonthPickerWidget::setFieldAccessibleName(const QString& label)
{
    setAccessibleName(label);
    if (m_monthCombo) {
        m_monthCombo->setAccessibleName(tr("%1 month").arg(label));
    }
    if (m_yearCombo) {
        m_yearCombo->setAccessibleName(tr("%1 year").arg(label));
    }
    if (m_clearButton) {
        m_clearButton->setAccessibleName(tr("Clear %1").arg(label));
    }
}

QComboBox* YearMonthPickerWidget::monthCombo() const
{
    return m_monthCombo;
}

QComboBox* YearMonthPickerWidget::yearCombo() const
{
    return m_yearCombo;
}

QPushButton* YearMonthPickerWidget::clearButton() const
{
    return m_clearButton;
}

QLabel* YearMonthPickerWidget::legacyNoticeLabel() const
{
    return m_legacyNotice;
}

void YearMonthPickerWidget::ensureYearInCombo(int year)
{
    if (year < DateFieldUtils::MinYear || year > DateFieldUtils::MaxYear) {
        return;
    }
    if (m_yearCombo->findData(year) >= 0) {
        return;
    }
    int insertIdx = m_yearCombo->count();
    for (int i = 1; i < m_yearCombo->count(); ++i) {
        if (m_yearCombo->itemData(i).toInt() > year) {
            insertIdx = i;
            break;
        }
    }
    m_yearCombo->insertItem(insertIdx, QString::number(year), year);
}

void YearMonthPickerWidget::syncControlsState()
{
    const int month = m_monthCombo ? m_monthCombo->currentData().toInt() : 0;
    const int year = m_yearCombo ? m_yearCombo->currentData().toInt() : 0;
    const bool hasSelection = (month > 0 || year > 0);
    const bool hasLegacy = !m_legacyRawValue.isEmpty();

    if (m_clearButton) {
        m_clearButton->setEnabled(hasSelection || hasLegacy);
    }
    if (m_legacyNotice) {
        if (hasLegacy) {
            m_legacyNotice->setText(
                tr("Unrecognized value preserved: \"%1\". Pick a month and year to replace it, or click Clear.")
                    .arg(m_legacyRawValue));
            m_legacyNotice->setVisible(true);
        } else {
            m_legacyNotice->setVisible(false);
        }
    }
    if (m_incompleteHint) {
        m_incompleteHint->setVisible((month > 0) != (year > 0));
    }
}

void YearMonthPickerWidget::handleSelectionChanged()
{
    if (selectedYearMonth().has_value()) {
        m_legacyRawValue.clear();
    }
    syncControlsState();
    emit valueChanged();
}

// -----------------------------------------------------------------------------

IsoDatePickerWidget::IsoDatePickerWidget(QWidget* parent)
    : QWidget(parent)
{
    setSizePolicy(QSizePolicy::Expanding, QSizePolicy::Preferred);
    auto* root = new QVBoxLayout(this);
    root->setContentsMargins(0, 0, 0, 0);
    root->setSpacing(6);

    auto* row = new QHBoxLayout;
    row->setContentsMargins(0, 0, 0, 0);
    row->setSpacing(6);

    m_inputStack = new QStackedWidget(this);
    m_inputStack->setMinimumWidth(0);
    m_inputStack->setSizePolicy(QSizePolicy::Expanding, QSizePolicy::Fixed);

    m_setDateButton = new QPushButton(tr("Select date…"), m_inputStack);
    m_setDateButton->setObjectName(QStringLiteral("isoDateSetButton"));
    m_setDateButton->setProperty("role", QStringLiteral("datePlaceholder"));
    m_setDateButton->setToolTip(tr("Select date (YYYY-MM-DD)"));
    m_setDateButton->setAccessibleName(tr("Select date"));
    m_setDateButton->setMinimumWidth(0);
    m_setDateButton->setSizePolicy(QSizePolicy::Ignored, QSizePolicy::Fixed);

    m_dateEdit = new QDateEdit(m_inputStack);
    m_dateEdit->setObjectName(QStringLiteral("isoDateEdit"));
    m_dateEdit->setCalendarPopup(true);
    m_dateEdit->setDisplayFormat(QStringLiteral("yyyy-MM-dd"));
    m_dateEdit->setMinimumDate(QDate(DateFieldUtils::MinYear, 1, 1));
    m_dateEdit->setMaximumDate(QDate(DateFieldUtils::MaxYear, 12, 31));
    m_dateEdit->setDate(clampedToday());
    m_dateEdit->setMinimumWidth(115);
    m_dateEdit->setSizePolicy(QSizePolicy::Expanding, QSizePolicy::Fixed);
    ModernTheme::configureDateEditCalendar(m_dateEdit);
    DateFieldEditors::installUnfocusedWheelGuard(m_dateEdit);
    m_dateEdit->installEventFilter(this);

    m_inputStack->addWidget(m_setDateButton);
    m_inputStack->addWidget(m_dateEdit);

    m_clearButton = new QPushButton(tr("Clear"), this);
    m_clearButton->setObjectName(QStringLiteral("isoDateClearButton"));
    m_clearButton->setProperty("role", QStringLiteral("subtleAction"));
    m_clearButton->setSizePolicy(QSizePolicy::Fixed, QSizePolicy::Fixed);
    m_clearButton->setAccessibleName(tr("Clear date"));

    row->addWidget(m_inputStack, 1);
    row->addWidget(m_clearButton);
    root->addLayout(row);

    m_legacyNotice = makeNoticeLabel(this, QStringLiteral("isoDateLegacyNotice"), QStringLiteral("dateLegacyNotice"));
    root->addWidget(m_legacyNotice);

    connect(m_setDateButton, &QPushButton::clicked, this, &IsoDatePickerWidget::activatePickerWithDefaultDate);
    connect(m_dateEdit, &QDateEdit::dateChanged, this, [this](const QDate&) {
        if (m_hasDate || m_pickerPending) {
            m_hasDate = true;
            m_pickerPending = false;
            m_legacyRawValue.clear();
            m_preservedDateTimeRaw.clear();
            syncControlsState();
            emit valueChanged();
        }
    });
    if (auto* cal = m_dateEdit->calendarWidget()) {
        const auto commitCalendarDate = [this](const QDate& picked) {
            if (!picked.isValid()) {
                return;
            }
            if (!m_hasDate || m_pickerPending || !m_preservedDateTimeRaw.isEmpty() || m_dateEdit->date() != picked) {
                setDate(picked);
            }
        };
        connect(cal, &QCalendarWidget::clicked, this, commitCalendarDate);
        connect(cal, &QCalendarWidget::activated, this, commitCalendarDate);
    }
    connect(m_clearButton, &QPushButton::clicked, this, &IsoDatePickerWidget::clearValue);

    setFocusProxy(m_setDateButton);
    syncControlsState();
}

void IsoDatePickerWidget::setRawValue(const QString& raw)
{
    const QSignalBlocker blockEdit(m_dateEdit);
    m_legacyRawValue.clear();
    m_preservedDateTimeRaw.clear();
    m_hasDate = false;
    m_pickerPending = false;

    if (raw.trimmed().isEmpty()) {
        m_dateEdit->setDate(clampedToday());
        syncControlsState();
        return;
    }

    if (const auto parsed = DateFieldUtils::parseLegacyDate(raw)) {
        m_hasDate = true;
        m_dateEdit->setDate(*parsed);
        if (DateFieldUtils::hasIsoTimeComponent(raw)) {
            m_preservedDateTimeRaw = raw;
        }
    } else {
        m_legacyRawValue = raw;
        m_dateEdit->setDate(clampedToday());
    }
    syncControlsState();
}

void IsoDatePickerWidget::setDate(const QDate& date)
{
    if (!date.isValid() || date.year() < DateFieldUtils::MinYear || date.year() > DateFieldUtils::MaxYear) {
        clearValue();
        return;
    }
    {
        const QSignalBlocker blockEdit(m_dateEdit);
        m_legacyRawValue.clear();
        m_preservedDateTimeRaw.clear();
        m_hasDate = true;
        m_pickerPending = false;
        m_dateEdit->setDate(date);
    }
    syncControlsState();
    emit valueChanged();
}

void IsoDatePickerWidget::clearValue()
{
    const bool hadAnything = m_hasDate || !m_legacyRawValue.isEmpty() || !m_preservedDateTimeRaw.isEmpty();
    {
        const QSignalBlocker blockEdit(m_dateEdit);
        m_hasDate = false;
        m_pickerPending = false;
        m_legacyRawValue.clear();
        m_preservedDateTimeRaw.clear();
        m_dateEdit->setDate(clampedToday());
    }
    syncControlsState();
    if (hadAnything) {
        emit valueChanged();
    }
}

QString IsoDatePickerWidget::rawValue() const
{
    if (m_hasDate && m_dateEdit) {
        if (!m_preservedDateTimeRaw.isEmpty()) {
            return m_preservedDateTimeRaw;
        }
        return DateFieldUtils::formatCanonicalDate(m_dateEdit->date());
    }
    if (!m_legacyRawValue.isEmpty()) {
        return m_legacyRawValue;
    }
    return {};
}

std::optional<QDate> IsoDatePickerWidget::selectedDate() const
{
    if (!m_hasDate || !m_dateEdit) {
        return std::nullopt;
    }
    const QDate d = m_dateEdit->date();
    if (!d.isValid() || d.year() < DateFieldUtils::MinYear || d.year() > DateFieldUtils::MaxYear) {
        return std::nullopt;
    }
    return d;
}

bool IsoDatePickerWidget::hasDate() const
{
    return m_hasDate;
}

bool IsoDatePickerWidget::hasLegacyUnparsedValue() const
{
    return !m_legacyRawValue.isEmpty();
}

void IsoDatePickerWidget::setFieldAccessibleName(const QString& label)
{
    setAccessibleName(label);
    if (m_setDateButton) {
        m_setDateButton->setAccessibleName(tr("Select %1").arg(label));
    }
    if (m_dateEdit) {
        m_dateEdit->setAccessibleName(label);
    }
    if (m_clearButton) {
        m_clearButton->setAccessibleName(tr("Clear %1").arg(label));
    }
}

QDateEdit* IsoDatePickerWidget::dateEdit() const
{
    return m_dateEdit;
}

QPushButton* IsoDatePickerWidget::setDateButton() const
{
    return m_setDateButton;
}

QPushButton* IsoDatePickerWidget::clearButton() const
{
    return m_clearButton;
}

QLabel* IsoDatePickerWidget::legacyNoticeLabel() const
{
    return m_legacyNotice;
}

bool IsoDatePickerWidget::eventFilter(QObject* watched, QEvent* event)
{
    if (watched == m_dateEdit && m_pickerPending) {
        if (event->type() == QEvent::KeyPress) {
            const auto* keyEvent = static_cast<QKeyEvent*>(event);
            if (keyEvent->key() == Qt::Key_Escape) {
                m_pickerPending = false;
                syncControlsState();
                if (m_setDateButton) {
                    m_setDateButton->setFocus();
                }
                return true;
            }
        } else if (event->type() == QEvent::FocusOut) {
            const auto* focusEvent = static_cast<QFocusEvent*>(event);
            const auto* cal = m_dateEdit->calendarWidget();
            if (focusEvent->reason() != Qt::PopupFocusReason && (!cal || !cal->isVisible())) {
                m_pickerPending = false;
                syncControlsState();
            }
        }
    }
    return QWidget::eventFilter(watched, event);
}

void IsoDatePickerWidget::activatePickerWithDefaultDate()
{
    // If a preserved legacy value is present, open the date editor without overwriting it yet:
    // the legacy value stays intact until the user actually edits the date or picks a calendar day.
    if (!m_legacyRawValue.isEmpty()) {
        {
            const QSignalBlocker blockEdit(m_dateEdit);
            m_pickerPending = true;
            m_dateEdit->setDate(clampedToday());
        }
        syncControlsState();
        m_dateEdit->setFocus();
        return;
    }

    {
        const QSignalBlocker blockEdit(m_dateEdit);
        m_legacyRawValue.clear();
        m_preservedDateTimeRaw.clear();
        m_pickerPending = false;
        m_hasDate = true;
        m_dateEdit->setDate(clampedToday());
    }
    syncControlsState();
    m_dateEdit->setFocus();
    emit valueChanged();
}

void IsoDatePickerWidget::syncControlsState()
{
    const bool showDateEdit = m_hasDate || m_pickerPending;
    if (m_inputStack) {
        m_inputStack->setCurrentWidget(showDateEdit ? static_cast<QWidget*>(m_dateEdit)
                                                    : static_cast<QWidget*>(m_setDateButton));
    }
    setFocusProxy(showDateEdit ? static_cast<QWidget*>(m_dateEdit) : static_cast<QWidget*>(m_setDateButton));

    const bool hasLegacy = !m_legacyRawValue.isEmpty();
    const bool hasPreservedDateTime = !m_preservedDateTimeRaw.isEmpty();
    if (m_clearButton) {
        m_clearButton->setEnabled(m_hasDate || hasLegacy);
    }
    if (m_legacyNotice) {
        if (hasLegacy) {
            m_legacyNotice->setText(
                tr("Unrecognized or ambiguous date preserved: \"%1\". Select a date to replace it, or click Clear.")
                    .arg(m_legacyRawValue));
            m_legacyNotice->setVisible(true);
        } else if (hasPreservedDateTime) {
            m_legacyNotice->setText(
                tr("Stored timestamp preserved: \"%1\". Changing the date saves date only (YYYY-MM-DD).")
                    .arg(m_preservedDateTimeRaw.trimmed()));
            m_legacyNotice->setVisible(true);
        } else {
            m_legacyNotice->setVisible(false);
        }
    }
}
