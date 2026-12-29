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

#include "DateFieldUtils.h"

#include <QDateTime>
#include <QLocale>

namespace DateFieldUtils
{
    namespace
    {
        bool isAsciiDigit(QChar ch)
        {
            const ushort code = ch.unicode();
            return code >= u'0' && code <= u'9';
        }

        bool isAsciiDigits(QStringView view)
        {
            if (view.isEmpty()) {
                return false;
            }
            for (const QChar ch : view) {
                if (!isAsciiDigit(ch)) {
                    return false;
                }
            }
            return true;
        }

        bool containsControlChar(QStringView view)
        {
            for (const QChar ch : view) {
                const ushort code = ch.unicode();
                if (code < 0x20 || code == 0x7F) {
                    return true;
                }
            }
            return false;
        }

        bool isYearInBounds(int year)
        {
            return year >= MinYear && year <= MaxYear;
        }

        std::optional<QDate> parseStrictIsoDateView(QStringView view)
        {
            if (view.size() != 10 || view[4] != QLatin1Char('-') || view[7] != QLatin1Char('-')) {
                return std::nullopt;
            }
            if (!isAsciiDigits(view.sliced(0, 4)) || !isAsciiDigits(view.sliced(5, 2))
                || !isAsciiDigits(view.sliced(8, 2))) {
                return std::nullopt;
            }
            const QDate date = QDate::fromString(view.toString(), Qt::ISODate);
            if (!date.isValid() || !isYearInBounds(date.year())) {
                return std::nullopt;
            }
            return date;
        }

        std::optional<YearMonth> makeValidatedYearMonth(QStringView yearDigits, QStringView monthDigits)
        {
            if (yearDigits.size() != 4 || monthDigits.size() != 2 || !isAsciiDigits(yearDigits)
                || !isAsciiDigits(monthDigits)) {
                return std::nullopt;
            }
            const QString probe =
                yearDigits.toString() + QLatin1Char('-') + monthDigits.toString() + QLatin1String("-01");
            const QDate date = QDate::fromString(probe, Qt::ISODate);
            if (!date.isValid() || !isYearInBounds(date.year())) {
                return std::nullopt;
            }
            return YearMonth{date.year(), date.month()};
        }
    } // namespace

    bool isCanonicalYearMonth(const QString& raw)
    {
        if (raw.size() != 7 || containsControlChar(raw) || raw[4] != QLatin1Char('-')) {
            return false;
        }
        return makeValidatedYearMonth(QStringView(raw).sliced(0, 4), QStringView(raw).sliced(5, 2)).has_value();
    }

    bool isCanonicalDate(const QString& raw)
    {
        if (containsControlChar(raw)) {
            return false;
        }
        return parseStrictIsoDateView(raw).has_value();
    }

    QString formatCanonicalYearMonth(const YearMonth& ym)
    {
        if (!ym.isValid()) {
            return {};
        }
        return QLocale::c().toString(QDate(ym.year, ym.month, 1), QStringLiteral("yyyy-MM"));
    }

    QString formatCanonicalDate(const QDate& date)
    {
        if (!date.isValid() || !isYearInBounds(date.year())) {
            return {};
        }
        return date.toString(Qt::ISODate);
    }

    std::optional<YearMonth> parseLegacyYearMonth(const QString& raw)
    {
        if (containsControlChar(raw)) {
            return std::nullopt;
        }
        const QString trimmed = raw.trimmed();
        if (trimmed.isEmpty()) {
            return std::nullopt;
        }

        const QStringView view(trimmed);

        // 1. Canonical "YYYY-MM" or "YYYY/MM"
        if (view.size() == 7 && (view[4] == QLatin1Char('-') || view[4] == QLatin1Char('/'))) {
            return makeValidatedYearMonth(view.sliced(0, 4), view.sliced(5, 2));
        }

        // 2. Legacy card expiry "MM/YY" or "MM-YY" (00..99 -> 2000..2099)
        if (view.size() == 5 && (view[2] == QLatin1Char('/') || view[2] == QLatin1Char('-'))) {
            const QStringView mm = view.sliced(0, 2);
            const QStringView yy = view.sliced(3, 2);
            if (!isAsciiDigits(mm) || !isAsciiDigits(yy)) {
                return std::nullopt;
            }
            const QString fullYear = QString::number(TwoDigitYearBase + yy.toInt());
            return makeValidatedYearMonth(fullYear, mm);
        }

        // 3. Legacy "MM/YYYY" or "MM-YYYY"
        if (view.size() == 7 && (view[2] == QLatin1Char('/') || view[2] == QLatin1Char('-'))) {
            return makeValidatedYearMonth(view.sliced(3, 4), view.sliced(0, 2));
        }

        // 4. Display round-trip "MM / YYYY" (single spaces around '/')
        if (view.size() == 9 && view[2] == QLatin1Char(' ') && view[3] == QLatin1Char('/')
            && view[4] == QLatin1Char(' ')) {
            return makeValidatedYearMonth(view.sliced(5, 4), view.sliced(0, 2));
        }

        // 5. Strict ISO full date "YYYY-MM-DD" (only valid calendar dates accepted)
        if (const auto fullDate = parseStrictIsoDateView(view)) {
            return YearMonth{fullDate->year(), fullDate->month()};
        }

        return std::nullopt;
    }

    std::optional<QDate> parseLegacyDate(const QString& raw)
    {
        if (containsControlChar(raw)) {
            return std::nullopt;
        }
        const QString trimmed = raw.trimmed();
        if (trimmed.isEmpty()) {
            return std::nullopt;
        }

        const QStringView view(trimmed);

        // 1. Strict ISO "YYYY-MM-DD"
        if (const auto iso = parseStrictIsoDateView(view)) {
            return iso;
        }

        // 2. Unambiguous "YYYY/MM/DD"
        if (view.size() == 10 && view[4] == QLatin1Char('/') && view[7] == QLatin1Char('/')) {
            QString normalized = trimmed;
            normalized[4] = QLatin1Char('-');
            normalized[7] = QLatin1Char('-');
            return parseStrictIsoDateView(normalized);
        }

        // 3. Valid ISO-8601 timestamp starting with "YYYY-MM-DDT..." or "YYYY-MM-DD ..."
        if (view.size() > 10 && (view[10] == QLatin1Char('T') || view[10] == QLatin1Char(' '))) {
            const auto prefixDate = parseStrictIsoDateView(view.sliced(0, 10));
            if (!prefixDate) {
                return std::nullopt;
            }
            const QDateTime dt = QDateTime::fromString(trimmed, Qt::ISODate);
            if (!dt.isValid() || dt.date() != *prefixDate) {
                return std::nullopt;
            }
            return dt.date();
        }

        return std::nullopt;
    }

    QString formatDisplayYearMonth(const YearMonth& ym)
    {
        if (!ym.isValid()) {
            return {};
        }
        return QLocale::c().toString(QDate(ym.year, ym.month, 1), QStringLiteral("MM / yyyy"));
    }

    QString formatDisplayYearMonthFromRaw(const QString& raw)
    {
        if (const auto parsed = parseLegacyYearMonth(raw)) {
            return formatDisplayYearMonth(*parsed);
        }
        return raw;
    }

    QString formatDisplayDate(const QDate& date)
    {
        return formatCanonicalDate(date);
    }

    QString formatDisplayDateFromRaw(const QString& raw)
    {
        if (const auto parsed = parseLegacyDate(raw)) {
            return formatDisplayDate(*parsed);
        }
        return raw;
    }

    bool isYearMonthExpired(const YearMonth& ym, const QDate& today)
    {
        if (!ym.isValid() || !today.isValid()) {
            return false;
        }
        return QDate(ym.year, ym.month, 1) < QDate(today.year(), today.month(), 1);
    }

    bool isExpiryFieldSemantic(const QString& key, const QString& label)
    {
        const auto isStartLike = [](const QString& text) {
            return text.contains(QLatin1String("from"), Qt::CaseInsensitive)
                   || text.contains(QLatin1String("start"), Qt::CaseInsensitive)
                   || text.contains(QLatin1String("issue"), Qt::CaseInsensitive)
                   || text.contains(QLatin1String("since"), Qt::CaseInsensitive)
                   || text.contains(QLatin1String("birth"), Qt::CaseInsensitive)
                   || text.contains(QLatin1String("join"), Qt::CaseInsensitive);
        };
        if (isStartLike(key) || isStartLike(label)) {
            return false;
        }
        const auto isExpiryLike = [](const QString& text) {
            return text.contains(QLatin1String("expir"), Qt::CaseInsensitive)
                   || text.contains(QLatin1String("valid thru"), Qt::CaseInsensitive)
                   || text.contains(QLatin1String("valid through"), Qt::CaseInsensitive)
                   || text.contains(QLatin1String("valid until"), Qt::CaseInsensitive)
                   || text.contains(QLatin1String("valid to"), Qt::CaseInsensitive);
        };
        return isExpiryLike(key) || isExpiryLike(label);
    }

    QString monthChoiceLabel(int month)
    {
        if (!QDate::isValid(2000, month, 1)) {
            return {};
        }
        const QLocale cLocale = QLocale::c();
        const QString num = cLocale.toString(QDate(2000, month, 1), QStringLiteral("MM"));
        const QString name = cLocale.monthName(month, QLocale::ShortFormat);
        return QStringLiteral("%1 - %2").arg(num, name);
    }
} // namespace DateFieldUtils
