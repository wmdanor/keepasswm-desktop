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
#include <QSet>
#include <QStringList>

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

        QStringList tokenizeFieldName(const QString& text)
        {
            QStringList tokens;
            QString current;
            const QString trimmed = text.trimmed();
            for (const QChar ch : trimmed) {
                if (ch.isLetterOrNumber()) {
                    current.append(ch.toLower());
                } else if (!current.isEmpty()) {
                    tokens.append(current);
                    current.clear();
                }
            }
            if (!current.isEmpty()) {
                tokens.append(current);
            }
            return tokens;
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

        // 2. Compact 6-digit "YYYYMM" (1Password / KDBX imported format, e.g. "202905")
        if (view.size() == 6 && isAsciiDigits(view)) {
            return makeValidatedYearMonth(view.sliced(0, 4), view.sliced(4, 2));
        }

        // 3. Legacy card expiry "MM/YY" or "MM-YY" (00..99 -> 2000..2099)
        if (view.size() == 5 && (view[2] == QLatin1Char('/') || view[2] == QLatin1Char('-'))) {
            const QStringView mm = view.sliced(0, 2);
            const QStringView yy = view.sliced(3, 2);
            if (!isAsciiDigits(mm) || !isAsciiDigits(yy)) {
                return std::nullopt;
            }
            const QString fullYear = QString::number(TwoDigitYearBase + yy.toInt());
            return makeValidatedYearMonth(fullYear, mm);
        }

        // 4. Legacy "MM/YYYY" or "MM-YYYY"
        if (view.size() == 7 && (view[2] == QLatin1Char('/') || view[2] == QLatin1Char('-'))) {
            return makeValidatedYearMonth(view.sliced(3, 4), view.sliced(0, 2));
        }

        // 5. Display round-trip "MM / YYYY" (single spaces around '/')
        if (view.size() == 9 && view[2] == QLatin1Char(' ') && view[3] == QLatin1Char('/')
            && view[4] == QLatin1Char(' ')) {
            return makeValidatedYearMonth(view.sliced(5, 4), view.sliced(0, 2));
        }

        // 6. Strict ISO full date "YYYY-MM-DD" (only valid calendar dates accepted)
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

    bool hasIsoTimeComponent(const QString& raw)
    {
        const QString trimmed = raw.trimmed();
        return trimmed.size() > 10 && parseLegacyDate(trimmed).has_value();
    }

    bool isYearMonthOnlyValue(const QString& raw)
    {
        if (raw.trimmed().isEmpty()) {
            return false;
        }
        return !parseLegacyDate(raw).has_value() && parseLegacyYearMonth(raw).has_value();
    }

    bool shouldUpgradeDateToYearMonth(const QString& key,
                                      const QString& label,
                                      const QString& templateName,
                                      const QString& rawValue)
    {
        // 1. Keep genuine full-date document / identity / personal fields and templates as Date,
        //    even if a legacy value looks like MM/YY (e.g. Date of Birth = "05/99" must not become 2099).
        static const QSet<QString> nonCardTokens = {
            QStringLiteral("id"),           QStringLiteral("identity"), QStringLiteral("passport"),
            QStringLiteral("license"),      QStringLiteral("licence"),  QStringLiteral("driver"),
            QStringLiteral("birth"),        QStringLiteral("dob"),      QStringLiteral("warranty"),
            QStringLiteral("contract"),     QStringLiteral("lease"),    QStringLiteral("insurance"),
            QStringLiteral("subscription"), QStringLiteral("domain"),   QStringLiteral("certificate"),
            QStringLiteral("cert"),         QStringLiteral("ssl"),      QStringLiteral("document"),
            QStringLiteral("policy"),       QStringLiteral("visa"),     QStringLiteral("permit"),
            QStringLiteral("membership"),   QStringLiteral("national"), QStringLiteral("tax"),
        };

        const QStringList keyTokens = tokenizeFieldName(key);
        const QStringList labelTokens = tokenizeFieldName(label);
        for (const auto& tok : keyTokens) {
            if (nonCardTokens.contains(tok)) {
                return false;
            }
        }
        for (const auto& tok : labelTokens) {
            if (nonCardTokens.contains(tok)) {
                return false;
            }
        }

        // Only match explicit payment-card templates (credit/debit/payment/bank card), NEVER
        // arbitrary "* Card" templates such as Gift Card, Transit Card, Library Card, or Health Card.
        const QStringList templateTokens = tokenizeFieldName(templateName);
        static const QSet<QString> paymentCardCompoundTokens = {
            QStringLiteral("creditcard"),
            QStringLiteral("debitcard"),
            QStringLiteral("paymentcard"),
            QStringLiteral("bankcard"),
        };
        static const QSet<QString> paymentCardQualifierTokens = {
            QStringLiteral("credit"),
            QStringLiteral("debit"),
            QStringLiteral("payment"),
            QStringLiteral("bank"),
        };
        bool hasCardWord = false;
        bool hasPaymentQualifier = false;
        bool isPaymentCardTemplate = false;
        for (const auto& tok : templateTokens) {
            if (paymentCardCompoundTokens.contains(tok)) {
                isPaymentCardTemplate = true;
            }
            if (tok == QLatin1String("card") || tok == QLatin1String("cards")) {
                hasCardWord = true;
            }
            if (paymentCardQualifierTokens.contains(tok)) {
                hasPaymentQualifier = true;
            }
        }
        if (hasCardWord && hasPaymentQualifier) {
            isPaymentCardTemplate = true;
        }
        for (const auto& tok : templateTokens) {
            // Allow "Visa Credit Card" payment templates while keeping travel "Visa" / document templates as Date.
            if (isPaymentCardTemplate && tok == QLatin1String("visa")) {
                continue;
            }
            if (nonCardTokens.contains(tok)) {
                return false;
            }
        }

        // 2. Never discard a real day component from an existing full calendar date.
        if (!rawValue.trimmed().isEmpty() && parseLegacyDate(rawValue).has_value()) {
            return false;
        }

        const QString normKey = keyTokens.join(QLatin1Char('_'));
        const QString normLabel = labelTokens.join(QLatin1Char('_'));

        // 3. Imported 1Password/KPEntryTemplates '@' card date keys (e.g. "@exp_date").
        static const QSet<QString> cardGenericDateNames = {
            QStringLiteral("exp"),
            QStringLiteral("exp_date"),
            QStringLiteral("expdate"),
            QStringLiteral("expires"),
            QStringLiteral("expiry"),
            QStringLiteral("expiry_date"),
            QStringLiteral("expiration"),
            QStringLiteral("expiration_date"),
            QStringLiteral("valid_from"),
            QStringLiteral("validfrom"),
            QStringLiteral("valid_thru"),
            QStringLiteral("validthru"),
            QStringLiteral("valid_through"),
            QStringLiteral("valid_until"),
            QStringLiteral("valid_to"),
            QStringLiteral("start_date"),
        };
        if (key.trimmed().startsWith(QLatin1Char('@')) && cardGenericDateNames.contains(normKey)) {
            return true;
        }

        // 4. Unambiguously card-specific expiry field names regardless of template name.
        static const QSet<QString> explicitCardDateNames = {
            QStringLiteral("card_expiry"),
            QStringLiteral("card_expiry_date"),
            QStringLiteral("card_expiration"),
            QStringLiteral("card_expiration_date"),
            QStringLiteral("cc_exp"),
            QStringLiteral("cc_expiry"),
            QStringLiteral("cc_expiration"),
        };
        if (explicitCardDateNames.contains(normKey) || explicitCardDateNames.contains(normLabel)) {
            return true;
        }

        // 5. Explicit payment-card template ("Credit Card", "Debit Card", "Payment Card", "Bank Card")
        //    with a generic expiry/valid-from field name.
        if (isPaymentCardTemplate
            && (cardGenericDateNames.contains(normKey) || cardGenericDateNames.contains(normLabel))) {
            return true;
        }

        // 6. Value-based fallback for imported legacy Date fields:
        //    - Unambiguous 6-digit YYYYMM (e.g. "202905") on non-excluded fields, OR
        //    - Any year-month-only value (YYYY-MM, MM/YY, MM/YYYY, YYYYMM) when the field name
        //      itself is an expiry/valid-from field. Arbitrary non-expiry Date fields (e.g.
        //      "Issue Date" = "05/99" or "Renewal Date" = "2029-05") stay Date.
        const QString trimmedVal = rawValue.trimmed();
        if (!trimmedVal.isEmpty()) {
            const QStringView valView(trimmedVal);
            if (valView.size() == 6 && isAsciiDigits(valView) && parseLegacyYearMonth(trimmedVal).has_value()) {
                return true;
            }
            if ((cardGenericDateNames.contains(normKey) || cardGenericDateNames.contains(normLabel))
                && isYearMonthOnlyValue(trimmedVal)) {
                return true;
            }
        }

        return false;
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
        if (hasIsoTimeComponent(raw)) {
            return raw.trimmed();
        }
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
        static const QSet<QString> startTokens = {
            QStringLiteral("from"),
            QStringLiteral("validfrom"),
            QStringLiteral("start"),
            QStringLiteral("issue"),
            QStringLiteral("issued"),
            QStringLiteral("since"),
            QStringLiteral("birth"),
            QStringLiteral("join"),
            QStringLiteral("joined"),
        };
        const auto isStartLike = [](const QString& text) {
            for (const auto& tok : tokenizeFieldName(text)) {
                if (startTokens.contains(tok)) {
                    return true;
                }
            }
            return false;
        };
        if (isStartLike(key) || isStartLike(label)) {
            return false;
        }
        const auto isExpiryLike = [](const QString& text) {
            if (text.contains(QLatin1String("expir"), Qt::CaseInsensitive)
                || text.contains(QLatin1String("valid thru"), Qt::CaseInsensitive)
                || text.contains(QLatin1String("valid through"), Qt::CaseInsensitive)
                || text.contains(QLatin1String("valid until"), Qt::CaseInsensitive)
                || text.contains(QLatin1String("valid to"), Qt::CaseInsensitive)) {
                return true;
            }
            const QStringList tokens = tokenizeFieldName(text);
            const QString norm = tokens.join(QLatin1Char('_'));
            return norm == QLatin1String("exp_date") || norm == QLatin1String("expdate")
                   || norm == QLatin1String("cc_exp") || norm == QLatin1String("valid_thru")
                   || norm == QLatin1String("validthru") || norm == QLatin1String("valid_through")
                   || norm == QLatin1String("valid_until") || norm == QLatin1String("valid_to")
                   || tokens.contains(QStringLiteral("exp"));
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
