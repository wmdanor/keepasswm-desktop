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

#ifndef KEEPASSXC_DATEFIELDUTILS_H
#define KEEPASSXC_DATEFIELDUTILS_H

#include <QDate>
#include <QString>

#include <optional>

namespace DateFieldUtils
{
    inline constexpr int MinYear = 1900;
    inline constexpr int MaxYear = 2199;
    inline constexpr int TwoDigitYearBase = 2000;

    struct YearMonth
    {
        int year = 0;
        int month = 0;

        bool isValid() const
        {
            return year >= MinYear && year <= MaxYear && QDate::isValid(year, month, 1);
        }

        bool operator==(const YearMonth& other) const
        {
            return year == other.year && month == other.month;
        }

        bool operator!=(const YearMonth& other) const
        {
            return !(*this == other);
        }
    };

    // Strict canonical validation:
    // - YearMonth: exact ASCII "YYYY-MM" within [MinYear, MaxYear] and valid calendar month 01..12
    // - Date: exact ASCII "YYYY-MM-DD" within [MinYear, MaxYear] validated via QDate::fromString(..., Qt::ISODate)
    bool isCanonicalYearMonth(const QString& raw);
    bool isCanonicalDate(const QString& raw);

    // Canonical formatting (always ASCII digits via QLocale::c()):
    // - YearMonth -> "YYYY-MM" (empty if invalid)
    // - Date -> "YYYY-MM-DD" (empty if invalid or out of [MinYear, MaxYear])
    QString formatCanonicalYearMonth(const YearMonth& ym);
    QString formatCanonicalDate(const QDate& date);

    // Non-destructive legacy parsing on open:
    // - YearMonth accepts: YYYY-MM, YYYY/MM, 6-digit YYYYMM (1Password/KDBX, e.g. 202905),
    //   MM/YY (00..99 -> 2000..2099), MM-YY, MM/YYYY, MM-YYYY, MM / YYYY, and valid calendar
    //   YYYY-MM-DD (extracts year + month).
    // - Date accepts: strict ISO YYYY-MM-DD, unambiguous YYYY/MM/DD, and valid ISO-8601
    //   timestamps starting with YYYY-MM-DD (validated via QDateTime::fromString(..., Qt::ISODate)).
    //   Ambiguous numeric dates (e.g. 03/04/2026) and invalid/control-char strings return std::nullopt.
    std::optional<YearMonth> parseLegacyYearMonth(const QString& raw);
    std::optional<QDate> parseLegacyDate(const QString& raw);

    // Returns true when a raw value is a valid ISO-8601 date-time string that includes a time
    // component (e.g. "2026-05-17T10:30:00Z" or "2026-05-17 10:30:00").
    bool hasIsoTimeComponent(const QString& raw);

    // Returns true when a non-empty raw string strictly parses as a year-month value
    // (YYYY-MM, YYYY/MM, YYYYMM, MM/YY, MM/YYYY, MM / YYYY) and NOT a full calendar date.
    bool isYearMonthOnlyValue(const QString& raw);

    // Determines whether a legacy/imported template field typed as Date should be resolved as
    // YearMonth (e.g. imported payment-card templates with _etm_type_@exp_date = Date, explicit
    // payment-card templates like Credit/Debit/Payment/Bank Card, or Date-typed fields holding a
    // year-month-only value such as 202905), while keeping genuine full-date fields (e.g. Gift
    // Card, Transit Card, ID Expiration Date, Passport Expiration Date, or full YYYY-MM-DD values)
    // as Date.
    bool shouldUpgradeDateToYearMonth(const QString& key,
                                      const QString& label = {},
                                      const QString& templateName = {},
                                      const QString& rawValue = {});

    // Human-readable display formatting (non-destructive fallback to raw on unparseable strings):
    // - YearMonth -> "MM / YYYY" (e.g. "09 / 2029")
    // - Date -> "YYYY-MM-DD" (unambiguous ISO-8601), or the original trimmed string when a valid
    //   ISO-8601 date-time includes a time component so the time part is never hidden
    QString formatDisplayYearMonth(const YearMonth& ym);
    QString formatDisplayYearMonthFromRaw(const QString& raw);
    QString formatDisplayDate(const QDate& date);
    QString formatDisplayDateFromRaw(const QString& raw);

    // Card expiry check: valid through the end of its expiry month.
    // Returns true strictly when ym is earlier than today's year/month.
    bool isYearMonthExpired(const YearMonth& ym, const QDate& today = QDate::currentDate());

    // Returns true when a YearMonth field's key or label represents an expiration/valid-thru date
    // (and NOT a start/valid-from/issue date).
    bool isExpiryFieldSemantic(const QString& key, const QString& label = {});

    // Deterministic dropdown label for month 1..12, e.g. "01 - Jan" .. "12 - Dec".
    QString monthChoiceLabel(int month);
} // namespace DateFieldUtils

#endif // KEEPASSXC_DATEFIELDUTILS_H
