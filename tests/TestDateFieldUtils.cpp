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

#include "core/DateFieldUtils.h"

#include <QTest>

class TestDateFieldUtils : public QObject
{
    Q_OBJECT

private slots:
    void testCanonicalYearMonthValidationAndFormatting();
    void testLegacyYearMonthParsing();
    void testYearMonthDisplayAndExpiry();
    void testDateToYearMonthUpgrade();
    void testCanonicalDateValidationAndFormatting();
    void testLegacyDateParsing();
    void testMonthChoiceLabels();
};

QTEST_GUILESS_MAIN(TestDateFieldUtils)

void TestDateFieldUtils::testCanonicalYearMonthValidationAndFormatting()
{
    QVERIFY(DateFieldUtils::isCanonicalYearMonth(QStringLiteral("2029-09")));
    QVERIFY(DateFieldUtils::isCanonicalYearMonth(QStringLiteral("1900-01")));
    QVERIFY(DateFieldUtils::isCanonicalYearMonth(QStringLiteral("2199-12")));

    // Out-of-bounds years, invalid months, non-canonical formats, whitespace, control chars, non-ASCII digits
    const QStringList invalid = {
        QString(),
        QStringLiteral("   "),
        QStringLiteral("1899-12"),
        QStringLiteral("2200-01"),
        QStringLiteral("2029-00"),
        QStringLiteral("2029-13"),
        QStringLiteral("2029-9"),
        QStringLiteral("29-09"),
        QStringLiteral("09/29"),
        QStringLiteral("202905"),
        QStringLiteral("2029/09"),
        QStringLiteral("2029-09-01"),
        QStringLiteral(" 2029-09"),
        QStringLiteral("2029-09 "),
        QStringLiteral("2029-09\n"),
        QStringLiteral("2029-09") + QChar(0),
        QStringLiteral("\u0662\u0660\u0662\u0669-09"), // Arabic-Indic digits
        QStringLiteral("abcd-ef"),
    };
    for (const auto& s : invalid) {
        QVERIFY2(!DateFieldUtils::isCanonicalYearMonth(s), qPrintable(s));
    }

    QCOMPARE(DateFieldUtils::formatCanonicalYearMonth({2029, 9}), QStringLiteral("2029-09"));
    QCOMPARE(DateFieldUtils::formatCanonicalYearMonth({1900, 1}), QStringLiteral("1900-01"));
    QCOMPARE(DateFieldUtils::formatCanonicalYearMonth({2199, 12}), QStringLiteral("2199-12"));
    QVERIFY(DateFieldUtils::formatCanonicalYearMonth({1899, 12}).isEmpty());
    QVERIFY(DateFieldUtils::formatCanonicalYearMonth({2200, 1}).isEmpty());
    QVERIFY(DateFieldUtils::formatCanonicalYearMonth({2029, 0}).isEmpty());
    QVERIFY(DateFieldUtils::formatCanonicalYearMonth({2029, 13}).isEmpty());
}

void TestDateFieldUtils::testLegacyYearMonthParsing()
{
    const auto expectParsed = [](const QString& input, int year, int month) {
        const auto parsed = DateFieldUtils::parseLegacyYearMonth(input);
        QVERIFY2(parsed.has_value(), qPrintable(QStringLiteral("Expected parse success for '%1'").arg(input)));
        QCOMPARE(parsed->year, year);
        QCOMPARE(parsed->month, month);
    };

    expectParsed(QStringLiteral("2029-09"), 2029, 9);
    expectParsed(QStringLiteral(" 2029-09 "), 2029, 9);
    expectParsed(QStringLiteral("2029/09"), 2029, 9);
    // 1Password / KDBX imported 6-digit YYYYMM format
    expectParsed(QStringLiteral("202905"), 2029, 5);
    expectParsed(QStringLiteral(" 202905 "), 2029, 5);
    expectParsed(QStringLiteral("199912"), 1999, 12);
    expectParsed(QStringLiteral("190001"), 1900, 1);
    expectParsed(QStringLiteral("219912"), 2199, 12);
    expectParsed(QStringLiteral("09/29"), 2029, 9);
    expectParsed(QStringLiteral("01/00"), 2000, 1);
    expectParsed(QStringLiteral("12/99"), 2099, 12);
    expectParsed(QStringLiteral("09-29"), 2029, 9);
    expectParsed(QStringLiteral("09/2029"), 2029, 9);
    expectParsed(QStringLiteral("09-2029"), 2029, 9);
    expectParsed(QStringLiteral("09 / 2029"), 2029, 9);
    expectParsed(QStringLiteral("2024-02-29"), 2024, 2);
    expectParsed(QStringLiteral("2029-09-15"), 2029, 9);

    const QStringList rejected = {
        QString(),
        QStringLiteral("   "),
        QStringLiteral("00/29"),
        QStringLiteral("13/29"),
        QStringLiteral("9/29"),
        QStringLiteral("202900"),
        QStringLiteral("202913"),
        QStringLiteral("189905"),
        QStringLiteral("220001"),
        QStringLiteral("20295"),
        QStringLiteral("2029051"),
        QStringLiteral("2026-02-30"), // invalid calendar day must NOT silently become 2026-02
        QStringLiteral("2025-02-29"), // non-leap year
        QStringLiteral("1899-12"),
        QStringLiteral("2200-01"),
        QStringLiteral("Sep 2029"),
        QStringLiteral("Expires next year"),
        QStringLiteral("09/29\n"),
        QStringLiteral("2029-09\r"),
        QStringLiteral("2029-09") + QChar(0x7F),
    };
    for (const auto& s : rejected) {
        QVERIFY2(!DateFieldUtils::parseLegacyYearMonth(s).has_value(),
                 qPrintable(QStringLiteral("Expected rejection for '%1'").arg(s)));
    }
}

void TestDateFieldUtils::testYearMonthDisplayAndExpiry()
{
    QCOMPARE(DateFieldUtils::formatDisplayYearMonth({2029, 9}), QStringLiteral("09 / 2029"));
    QCOMPARE(DateFieldUtils::formatDisplayYearMonthFromRaw(QStringLiteral("2029-09")), QStringLiteral("09 / 2029"));
    QCOMPARE(DateFieldUtils::formatDisplayYearMonthFromRaw(QStringLiteral("202905")), QStringLiteral("05 / 2029"));
    QCOMPARE(DateFieldUtils::formatDisplayYearMonthFromRaw(QStringLiteral("09/28")), QStringLiteral("09 / 2028"));
    QCOMPARE(DateFieldUtils::formatDisplayYearMonthFromRaw(QStringLiteral("End of decade")),
             QStringLiteral("End of decade"));

    const QDate refToday(2026, 12, 15);
    QVERIFY(DateFieldUtils::isYearMonthExpired({2026, 11}, refToday));
    QVERIFY(DateFieldUtils::isYearMonthExpired({2025, 12}, refToday));
    // Current month is still valid through the end of the month
    QVERIFY(!DateFieldUtils::isYearMonthExpired({2026, 12}, refToday));
    QVERIFY(!DateFieldUtils::isYearMonthExpired({2027, 1}, refToday));
    QVERIFY(!DateFieldUtils::isYearMonthExpired({0, 0}, refToday));

    QVERIFY(DateFieldUtils::isExpiryFieldSemantic(QStringLiteral("Expiration Date")));
    QVERIFY(DateFieldUtils::isExpiryFieldSemantic(QStringLiteral("@exp_date")));
    QVERIFY(DateFieldUtils::isExpiryFieldSemantic(QStringLiteral("cc_exp")));
    QVERIFY(DateFieldUtils::isExpiryFieldSemantic(QStringLiteral("Valid Thru")));
    QVERIFY(DateFieldUtils::isExpiryFieldSemantic(QStringLiteral("valid_until")));
    QVERIFY(DateFieldUtils::isExpiryFieldSemantic(QStringLiteral("valid_through")));
    QVERIFY(DateFieldUtils::isExpiryFieldSemantic(QStringLiteral("valid_to")));
    QVERIFY(DateFieldUtils::isExpiryFieldSemantic(QStringLiteral("Reissue Expiry")));
    QVERIFY(DateFieldUtils::isExpiryFieldSemantic(QStringLiteral("Card Expiry")));
    QVERIFY(!DateFieldUtils::isExpiryFieldSemantic(QStringLiteral("Valid From")));
    QVERIFY(!DateFieldUtils::isExpiryFieldSemantic(QStringLiteral("Issue Date")));
    QVERIFY(!DateFieldUtils::isExpiryFieldSemantic(QStringLiteral("Start Date")));
    QVERIFY(!DateFieldUtils::isExpiryFieldSemantic(QStringLiteral("Expected Date")));
}

void TestDateFieldUtils::testDateToYearMonthUpgrade()
{
    // Year-month-only value detection
    QVERIFY(DateFieldUtils::isYearMonthOnlyValue(QStringLiteral("202905")));
    QVERIFY(DateFieldUtils::isYearMonthOnlyValue(QStringLiteral("2029-05")));
    QVERIFY(DateFieldUtils::isYearMonthOnlyValue(QStringLiteral("05/29")));
    QVERIFY(DateFieldUtils::isYearMonthOnlyValue(QStringLiteral("05/2029")));
    QVERIFY(DateFieldUtils::isYearMonthOnlyValue(QStringLiteral("05 / 2029")));
    QVERIFY(!DateFieldUtils::isYearMonthOnlyValue(QStringLiteral("2029-05-15")));
    QVERIFY(!DateFieldUtils::isYearMonthOnlyValue(QStringLiteral("2029/05/15")));
    QVERIFY(!DateFieldUtils::isYearMonthOnlyValue(QStringLiteral("03/04/2026")));
    QVERIFY(!DateFieldUtils::isYearMonthOnlyValue(QString()));

    // Imported payment-card fields with legacy _etm_type_* = Date upgrade to YearMonth
    QVERIFY(DateFieldUtils::shouldUpgradeDateToYearMonth(QStringLiteral("@exp_date"),
                                                         QStringLiteral("@exp_date"),
                                                         QStringLiteral("Credit card"),
                                                         QStringLiteral("202905")));
    QVERIFY(DateFieldUtils::shouldUpgradeDateToYearMonth(
        QStringLiteral("@exp_date"), QStringLiteral("@exp_date"), QStringLiteral("Credit card"), {}));
    QVERIFY(DateFieldUtils::shouldUpgradeDateToYearMonth(
        QStringLiteral("Expiration Date"), QStringLiteral("Expiration Date"), QStringLiteral("Credit Card"), {}));
    QVERIFY(DateFieldUtils::shouldUpgradeDateToYearMonth(
        QStringLiteral("Expiration Date"), QStringLiteral("Expiration Date"), QStringLiteral("Debit Card"), {}));
    QVERIFY(DateFieldUtils::shouldUpgradeDateToYearMonth(
        QStringLiteral("Expiration Date"), QStringLiteral("Expiration Date"), QStringLiteral("Payment Card"), {}));
    QVERIFY(DateFieldUtils::shouldUpgradeDateToYearMonth(
        QStringLiteral("Expiration Date"), QStringLiteral("Expiration Date"), QStringLiteral("Bank Card"), {}));
    QVERIFY(DateFieldUtils::shouldUpgradeDateToYearMonth(
        QStringLiteral("Expiration Date"), QStringLiteral("Expiration Date"), QStringLiteral("Visa Credit Card"), {}));
    QVERIFY(DateFieldUtils::shouldUpgradeDateToYearMonth(
        QStringLiteral("Valid From"), QStringLiteral("Valid From"), QStringLiteral("Credit card"), {}));
    QVERIFY(DateFieldUtils::shouldUpgradeDateToYearMonth(
        QStringLiteral("Custom Field"), QStringLiteral("Custom Field"), {}, QStringLiteral("202905")));
    QVERIFY(DateFieldUtils::shouldUpgradeDateToYearMonth(
        QStringLiteral("Expiration Date"), QStringLiteral("Expiration Date"), {}, QStringLiteral("05/29")));

    // Non-payment "* Card" templates MUST stay Date (M2: Gift/Transit/Library/Health/Visa Card can have a real day)
    for (const QString& nonPaymentCard : {QStringLiteral("Gift Card"),
                                          QStringLiteral("Transit Card"),
                                          QStringLiteral("Library Card"),
                                          QStringLiteral("Health Card"),
                                          QStringLiteral("Reward Card"),
                                          QStringLiteral("Visa Card"),
                                          QStringLiteral("Card")}) {
        QVERIFY2(!DateFieldUtils::shouldUpgradeDateToYearMonth(
                     QStringLiteral("Expiration Date"), QStringLiteral("Expiration Date"), nonPaymentCard, {}),
                 qPrintable(nonPaymentCard));
        QVERIFY2(!DateFieldUtils::shouldUpgradeDateToYearMonth(
                     QStringLiteral("Valid Until"), QStringLiteral("Valid Until"), nonPaymentCard, {}),
                 qPrintable(nonPaymentCard));
    }

    // Genuine full-date fields stay Date even if legacy value looks like MM/YY or YYYY-MM
    QVERIFY(!DateFieldUtils::shouldUpgradeDateToYearMonth(
        QStringLiteral("ID Expiration Date"), QStringLiteral("ID Expiration Date"), QStringLiteral("Identity"), {}));
    QVERIFY(!DateFieldUtils::shouldUpgradeDateToYearMonth(QStringLiteral("ID Expiration Date"),
                                                          QStringLiteral("ID Expiration Date"),
                                                          QStringLiteral("Identity"),
                                                          QStringLiteral("2029-05-15")));
    QVERIFY(!DateFieldUtils::shouldUpgradeDateToYearMonth(QStringLiteral("ID Expiration Date"),
                                                          QStringLiteral("ID Expiration Date"),
                                                          QStringLiteral("Identity"),
                                                          QStringLiteral("2029-05")));
    QVERIFY(!DateFieldUtils::shouldUpgradeDateToYearMonth(QStringLiteral("Date of Birth"),
                                                          QStringLiteral("Date of Birth"),
                                                          QStringLiteral("Identity"),
                                                          QStringLiteral("05/99")));
    QVERIFY(!DateFieldUtils::shouldUpgradeDateToYearMonth(QStringLiteral("Passport Expiration Date"),
                                                          QStringLiteral("Passport Expiration Date"),
                                                          QStringLiteral("Passport"),
                                                          {}));
    QVERIFY(!DateFieldUtils::shouldUpgradeDateToYearMonth(
        QStringLiteral("Valid From"), QStringLiteral("Valid From"), QStringLiteral("Passport"), {}));
    QVERIFY(!DateFieldUtils::shouldUpgradeDateToYearMonth(
        QStringLiteral("Valid Thru"), QStringLiteral("Valid Thru"), QStringLiteral("Lease"), {}));
    QVERIFY(!DateFieldUtils::shouldUpgradeDateToYearMonth(
        QStringLiteral("Exp Date"), QStringLiteral("Exp Date"), QStringLiteral("Contract"), {}));
    // Document/identity templates whose name contains "Card" must stay Date
    QVERIFY(!DateFieldUtils::shouldUpgradeDateToYearMonth(
        QStringLiteral("Expiration Date"), QStringLiteral("Expiration Date"), QStringLiteral("ID Card"), {}));
    QVERIFY(!DateFieldUtils::shouldUpgradeDateToYearMonth(
        QStringLiteral("Expiration Date"), QStringLiteral("Expiration Date"), QStringLiteral("Passport Card"), {}));
    QVERIFY(!DateFieldUtils::shouldUpgradeDateToYearMonth(
        QStringLiteral("Valid Thru"), QStringLiteral("Valid Thru"), QStringLiteral("Insurance Card"), {}));
    QVERIFY(!DateFieldUtils::shouldUpgradeDateToYearMonth(
        QStringLiteral("Expiration Date"), QStringLiteral("Expiration Date"), QStringLiteral("Warranty Card"), {}));
    // Arbitrary non-expiry Date fields with MM/YY or YYYY-MM must stay Date (no silent 2099 rollover)
    QVERIFY(!DateFieldUtils::shouldUpgradeDateToYearMonth(
        QStringLiteral("Issue Date"), QStringLiteral("Issue Date"), {}, QStringLiteral("05/99")));
    QVERIFY(!DateFieldUtils::shouldUpgradeDateToYearMonth(
        QStringLiteral("Renewal Date"), QStringLiteral("Renewal Date"), {}, QStringLiteral("2029-05")));
    QVERIFY(!DateFieldUtils::shouldUpgradeDateToYearMonth(
        QStringLiteral("Purchase Date"), QStringLiteral("Purchase Date"), {}, QStringLiteral("05/29")));
    QVERIFY(!DateFieldUtils::shouldUpgradeDateToYearMonth(QStringLiteral("License Expiration"),
                                                          QStringLiteral("License Expiration"),
                                                          QStringLiteral("Driver License"),
                                                          {}));
    QVERIFY(!DateFieldUtils::shouldUpgradeDateToYearMonth(
        QStringLiteral("Date of Birth"), QStringLiteral("Date of Birth"), QStringLiteral("Identity"), {}));
    // Existing full ISO date value on a Date field preserves its day component
    QVERIFY(!DateFieldUtils::shouldUpgradeDateToYearMonth(QStringLiteral("Expiration Date"),
                                                          QStringLiteral("Expiration Date"),
                                                          QStringLiteral("Credit Card"),
                                                          QStringLiteral("2029-05-15")));
}

void TestDateFieldUtils::testCanonicalDateValidationAndFormatting()
{
    QVERIFY(DateFieldUtils::isCanonicalDate(QStringLiteral("2026-12-29")));
    QVERIFY(DateFieldUtils::isCanonicalDate(QStringLiteral("2024-02-29"))); // leap year
    QVERIFY(DateFieldUtils::isCanonicalDate(QStringLiteral("2000-02-29"))); // century leap year
    QVERIFY(DateFieldUtils::isCanonicalDate(QStringLiteral("1900-01-01")));
    QVERIFY(DateFieldUtils::isCanonicalDate(QStringLiteral("2199-12-31")));

    const QStringList invalid = {
        QString(),
        QStringLiteral("2026-02-30"),
        QStringLiteral("2025-02-29"), // non-leap year
        QStringLiteral("1900-02-29"), // non-leap century year
        QStringLiteral("2100-02-29"), // non-leap century year
        QStringLiteral("2026-04-31"),
        QStringLiteral("2026-13-01"),
        QStringLiteral("2026-00-10"),
        QStringLiteral("2026-01-00"),
        QStringLiteral("1899-12-31"),
        QStringLiteral("2200-01-01"),
        QStringLiteral("2026/12/29"),
        QStringLiteral("03/04/2026"),
        QStringLiteral("2026-12-29T00:00:00Z"),
        QStringLiteral(" 2026-12-29"),
        QStringLiteral("2026-12-29\n"),
        QStringLiteral("2026-12-29") + QChar(0),
        QStringLiteral("\uFF12\uFF10\uFF12\uFF16-12-29"), // fullwidth digits
    };
    for (const auto& s : invalid) {
        QVERIFY2(!DateFieldUtils::isCanonicalDate(s), qPrintable(s));
    }

    QCOMPARE(DateFieldUtils::formatCanonicalDate(QDate(2026, 4, 3)), QStringLiteral("2026-04-03"));
    QVERIFY(DateFieldUtils::formatCanonicalDate(QDate()).isEmpty());
    QVERIFY(DateFieldUtils::formatCanonicalDate(QDate(1899, 12, 31)).isEmpty());
    QVERIFY(DateFieldUtils::formatCanonicalDate(QDate(2200, 1, 1)).isEmpty());
}

void TestDateFieldUtils::testLegacyDateParsing()
{
    const auto expectParsed = [](const QString& input, int y, int m, int d) {
        const auto parsed = DateFieldUtils::parseLegacyDate(input);
        QVERIFY2(parsed.has_value(), qPrintable(QStringLiteral("Expected parse success for '%1'").arg(input)));
        QCOMPARE(*parsed, QDate(y, m, d));
    };

    expectParsed(QStringLiteral("2026-04-03"), 2026, 4, 3);
    expectParsed(QStringLiteral(" 2026-04-03 "), 2026, 4, 3);
    expectParsed(QStringLiteral("2026/04/03"), 2026, 4, 3);
    expectParsed(QStringLiteral("2024/02/29"), 2024, 2, 29);
    expectParsed(QStringLiteral("2026-04-03T12:30:00Z"), 2026, 4, 3);
    expectParsed(QStringLiteral("2026-04-03T12:30:00.250Z"), 2026, 4, 3);
    expectParsed(QStringLiteral("2026-04-03T12:30:00+02:00"), 2026, 4, 3);
    expectParsed(QStringLiteral("2026-04-03 12:30:00"), 2026, 4, 3);

    // Ambiguous dates and invalid dates must be preserved (return std::nullopt), NEVER guessed!
    const QStringList rejected = {
        QString(),
        QStringLiteral("   "),
        QStringLiteral("03/04/2026"),
        QStringLiteral("04-03-2026"),
        QStringLiteral("03.04.2026"),
        QStringLiteral("2026-04"),
        QStringLiteral("2026-02-30"),
        QStringLiteral("2025-02-29"),
        QStringLiteral("2026-04-03Tnot-a-time"),
        QStringLiteral("2026-04-03 garbage"),
        QStringLiteral("1899-12-31"),
        QStringLiteral("2200-01-01"),
        QStringLiteral("Spring 2026"),
        QStringLiteral("2026-04-03\n"),
        QStringLiteral("2026-04-03\t"),
    };
    for (const auto& s : rejected) {
        QVERIFY2(!DateFieldUtils::parseLegacyDate(s).has_value(),
                 qPrintable(QStringLiteral("Expected rejection for '%1'").arg(s)));
    }

    QCOMPARE(DateFieldUtils::formatDisplayDateFromRaw(QStringLiteral("2026/04/03")), QStringLiteral("2026-04-03"));
    QCOMPARE(DateFieldUtils::formatDisplayDateFromRaw(QStringLiteral("03/04/2026")), QStringLiteral("03/04/2026"));
    QVERIFY(DateFieldUtils::hasIsoTimeComponent(QStringLiteral("2026-05-17T10:30:00Z")));
    QVERIFY(DateFieldUtils::hasIsoTimeComponent(QStringLiteral("2026-05-17 10:30:00")));
    QVERIFY(!DateFieldUtils::hasIsoTimeComponent(QStringLiteral("2026-05-17")));
    QVERIFY(!DateFieldUtils::hasIsoTimeComponent(QStringLiteral("2026/05/17")));
    QVERIFY(!DateFieldUtils::hasIsoTimeComponent(QStringLiteral("03/04/2026")));
    QCOMPARE(DateFieldUtils::formatDisplayDateFromRaw(QStringLiteral("2026-05-17T10:30:00Z")),
             QStringLiteral("2026-05-17T10:30:00Z"));
}

void TestDateFieldUtils::testMonthChoiceLabels()
{
    QCOMPARE(DateFieldUtils::monthChoiceLabel(1), QStringLiteral("01 - Jan"));
    QCOMPARE(DateFieldUtils::monthChoiceLabel(9), QStringLiteral("09 - Sep"));
    QCOMPARE(DateFieldUtils::monthChoiceLabel(12), QStringLiteral("12 - Dec"));
    QVERIFY(DateFieldUtils::monthChoiceLabel(0).isEmpty());
    QVERIFY(DateFieldUtils::monthChoiceLabel(13).isEmpty());
}

#include "TestDateFieldUtils.moc"
