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

#ifndef KEEPASSXC_DATEFIELDEDITORS_H
#define KEEPASSXC_DATEFIELDEDITORS_H

#include "core/DateFieldUtils.h"

#include <QDate>
#include <QWidget>

#include <optional>

class QComboBox;
class QDateEdit;
class QLabel;
class QPushButton;
class QStackedWidget;

// Dedicated Month + Year picker for card expiration / valid-from fields (zero day component).
// Stores canonical ISO "YYYY-MM" on edit, empty string when cleared, and preserves unparseable
// legacy raw values non-destructively until the user selects a valid month+year or clicks Clear.
class YearMonthPickerWidget : public QWidget
{
    Q_OBJECT

public:
    explicit YearMonthPickerWidget(QWidget* parent = nullptr);

    void setRawValue(const QString& raw);
    void setYearMonth(const DateFieldUtils::YearMonth& ym);
    void clearValue();

    QString rawValue() const;
    std::optional<DateFieldUtils::YearMonth> selectedYearMonth() const;
    bool hasLegacyUnparsedValue() const;
    bool isIncomplete() const;

    void setFieldAccessibleName(const QString& label);

    QComboBox* monthCombo() const;
    QComboBox* yearCombo() const;
    QPushButton* clearButton() const;
    QLabel* legacyNoticeLabel() const;

signals:
    void valueChanged();

private:
    void ensureYearInCombo(int year);
    void syncControlsState();
    void handleSelectionChanged();

    QComboBox* m_monthCombo = nullptr;
    QComboBox* m_yearCombo = nullptr;
    QPushButton* m_clearButton = nullptr;
    QLabel* m_legacyNotice = nullptr;
    QLabel* m_incompleteHint = nullptr;
    QString m_legacyRawValue;
};

namespace DateFieldEditors
{
    // Prevents accidental value changes when scrolling a parent QScrollArea over unfocused
    // combo boxes or date spinboxes. Sets Qt::StrongFocus and ignores wheel events while unfocused.
    void installUnfocusedWheelGuard(QWidget* widget);
} // namespace DateFieldEditors

// Dedicated ISO-8601 full-date picker ("YYYY-MM-DD") backed by QDateEdit with calendar popup
// and explicit nullable/Clear support so unset optional dates never save a sentinel date.
// Preserves unparseable or ambiguous legacy raw values non-destructively until edited or cleared.
class IsoDatePickerWidget : public QWidget
{
    Q_OBJECT

public:
    explicit IsoDatePickerWidget(QWidget* parent = nullptr);

    void setRawValue(const QString& raw);
    void setDate(const QDate& date);
    void clearValue();

    QString rawValue() const;
    std::optional<QDate> selectedDate() const;
    bool hasDate() const;
    bool hasLegacyUnparsedValue() const;

    void setFieldAccessibleName(const QString& label);

    QDateEdit* dateEdit() const;
    QPushButton* setDateButton() const;
    QPushButton* clearButton() const;
    QLabel* legacyNoticeLabel() const;

signals:
    void valueChanged();

protected:
    bool eventFilter(QObject* watched, QEvent* event) override;

private:
    void syncControlsState();
    void activatePickerWithDefaultDate();

    QStackedWidget* m_inputStack = nullptr;
    QPushButton* m_setDateButton = nullptr;
    QDateEdit* m_dateEdit = nullptr;
    QPushButton* m_clearButton = nullptr;
    QLabel* m_legacyNotice = nullptr;
    bool m_hasDate = false;
    bool m_pickerPending = false;
    QString m_legacyRawValue;
    QString m_preservedDateTimeRaw;
};

#endif // KEEPASSXC_DATEFIELDEDITORS_H
