/*
 *  Copyright (C) 2026 KeePassWM Contributors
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

#include "core/KeepasswmCore.h"
#include "core/Tools.h"

#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>
#include <QTest>
#include <QThread>

#include <atomic>
#include <thread>
#include <vector>

class TestKeepasswmCore : public QObject
{
    Q_OBJECT

private slots:
    void testVersionAndOperations();
    void testCorePingRoundTrip();
    void testPingRejectsOversizedMessage();
    void testRawCallRejectsMalformedAndInvalidInputs();
    void testRawCallRejectsUnknownOpAndBadRules();
    void testMergePlanBasicAndValidation();
    void testJsonCallValidation();
    void testRawCAbiBoundary();
    void testDiagnosticSummaryAndToolsDebugInfo();
    void testConcurrentCallsAreIndependent();
};

void TestKeepasswmCore::testVersionAndOperations()
{
    const auto res = KeepasswmCore::version();
    QVERIFY2(res.ok(), qPrintable(res.errorMessage));
    QCOMPARE(res.status, KeepasswmCore::Status::Ok);
    QCOMPARE(res.info.version, QStringLiteral("0.1.0"));
    QCOMPARE(res.info.abi, KeepasswmCore::ExpectedAbiVersion);
    QVERIFY(!res.info.operations.isEmpty());

    bool foundPing = false;
    bool foundMergePlan = false;
    for (const auto& op : res.info.operations) {
        if (op.op == QStringLiteral("core.ping")) {
            foundPing = true;
            QVERIFY(op.rules.contains(1u));
        } else if (op.op == QStringLiteral("merge.plan")) {
            foundMergePlan = true;
            QVERIFY(op.rules.contains(1u));
        }
    }
    QVERIFY2(foundPing, "keepasswm_core version operations did not advertise core.ping v1");
    QVERIFY2(foundMergePlan, "keepasswm_core version operations did not advertise merge.plan v1");
}

void TestKeepasswmCore::testCorePingRoundTrip()
{
    const QString maxLenMsg(1024, QLatin1Char('a'));
    const QStringList messages = {
        QString(),
        QStringLiteral("hello world"),
        QStringLiteral("KeePassWM 🔐 日本語 line1\nline2"),
        maxLenMsg,
    };

    for (const QString& msg : messages) {
        const auto res = KeepasswmCore::ping(msg);
        QVERIFY2(res.ok(), qPrintable(res.errorMessage));
        QCOMPARE(res.status, KeepasswmCore::Status::Ok);
        QCOMPARE(res.message, msg);
    }
}

void TestKeepasswmCore::testPingRejectsOversizedMessage()
{
    const QString tooLong(1025, QLatin1Char('x'));
    const auto res = KeepasswmCore::ping(tooLong);
    QVERIFY(!res.ok());
    QCOMPARE(res.status, KeepasswmCore::Status::BadInput);
    QVERIFY(res.message.isEmpty());
}

void TestKeepasswmCore::testRawCallRejectsMalformedAndInvalidInputs()
{
    const QList<QByteArray> badInputs = {
        QByteArray(),
        QByteArrayLiteral("not json"),
        QByteArrayLiteral("{unterminated"),
        QByteArrayLiteral("{}"),
        QByteArrayLiteral("[]"),
        QByteArrayLiteral("null"),
        QByteArrayLiteral("true"),
        QByteArrayLiteral("123"),
        QByteArrayLiteral("\"core.ping\""),
        QByteArrayLiteral("[\"core.ping\",1,{\"message\":\"hi\"}]"),
        QByteArrayLiteral("{\"op\":\"core.ping\",\"rules\":1,\"input\":[\"hi\"]}"),
        QByteArrayLiteral("{\"op\":\"core.ping\",\"rules\":1,\"input\":null}"),
        QByteArrayLiteral("{\"op\":\"core.ping\",\"rules\":1,\"input\":\"hi\"}"),
        QByteArrayLiteral("{\"op\":\"core.ping\",\"op\":\"core.ping\",\"rules\":1,\"input\":{\"message\":\"hi\"}}"),
        QByteArrayLiteral("{\"op\":\"core.ping\",\"rules\":1}"),
        QByteArrayLiteral("{\"op\":\"core.ping\",\"rules\":\"1\",\"input\":{\"message\":\"hi\"}}"),
        QByteArrayLiteral("{\"op\":\"core.ping\",\"rules\":-1,\"input\":{\"message\":\"hi\"}}"),
        QByteArrayLiteral("{\"op\":\"core.ping\",\"rules\":1,\"input\":{\"message\":\"hi\"},\"extra\":true}"),
        QByteArrayLiteral("{\"op\":\"core.ping\",\"rules\":1,\"input\":{\"message\":\"hi\",\"extra\":1}}"),
        QByteArrayLiteral("{\"op\":\"core.ping\",\"rules\":1,\"input\":{\"message\":123}}"),
        QByteArrayLiteral("{\"op\":\"core.ping\",\"rules\":1,\"input\":{}}"),
        QByteArrayLiteral("{\"op\":\"core.ping\",\"rules\":1,\"input\":{\"message\":\"hi\"}} trailing"),
        QByteArrayLiteral("{\"op\":\"merge.plan\",\"rules\":1,\"input\":{}}"),
        QByteArray("\xFF\xFE\xFD", 3),
    };

    for (const QByteArray& payload : badInputs) {
        const auto res = KeepasswmCore::callRaw(payload);
        QVERIFY2(!res.ok(), qPrintable(QString::fromUtf8(payload)));
        QCOMPARE(res.status, KeepasswmCore::Status::BadInput);
        QVERIFY(res.responseUtf8.isEmpty());
    }
}

void TestKeepasswmCore::testRawCallRejectsUnknownOpAndBadRules()
{
    const QList<QByteArray> unknownCases = {
        QByteArrayLiteral("{\"op\":\"unknown.op\",\"rules\":1,\"input\":{}}"),
        QByteArrayLiteral("{\"op\":\"merge.plan\",\"rules\":0,\"input\":{}}"),
        QByteArrayLiteral("{\"op\":\"merge.plan\",\"rules\":2,\"input\":{}}"),
        QByteArrayLiteral("{\"op\":\"core.ping\",\"rules\":0,\"input\":{\"message\":\"hi\"}}"),
        QByteArrayLiteral("{\"op\":\"core.ping\",\"rules\":2,\"input\":{\"message\":\"hi\"}}"),
    };

    for (const QByteArray& payload : unknownCases) {
        const auto res = KeepasswmCore::callRaw(payload);
        QVERIFY(!res.ok());
        QCOMPARE(res.status, KeepasswmCore::Status::UnknownOp);
        QVERIFY(res.responseUtf8.isEmpty());
    }
}

void TestKeepasswmCore::testMergePlanBasicAndValidation()
{
    const QString entryId = QStringLiteral("00112233445566778899aabbccddeeff");
    const QString digestA = QString(64, QLatin1Char('a'));
    const QString digestB = QString(64, QLatin1Char('b'));

    auto makeValidInput = [&](qint64 maxItemsLocal, qint64 maxItemsRemote, qint64 timeLocal, qint64 timeRemote) {
        QJsonObject limitsLocal;
        limitsLocal.insert(QStringLiteral("history_max_items"), maxItemsLocal);
        limitsLocal.insert(QStringLiteral("history_max_size"), -1);
        QJsonObject limitsRemote;
        limitsRemote.insert(QStringLiteral("history_max_items"), maxItemsRemote);
        limitsRemote.insert(QStringLiteral("history_max_size"), -1);

        QJsonObject localCur;
        localCur.insert(QStringLiteral("time"), timeLocal);
        localCur.insert(QStringLiteral("digest"), digestA);
        localCur.insert(QStringLiteral("size"), 100);
        QJsonObject localSide;
        localSide.insert(QStringLiteral("current"), localCur);
        localSide.insert(QStringLiteral("history"), QJsonArray());

        QJsonObject remoteCur;
        remoteCur.insert(QStringLiteral("time"), timeRemote);
        remoteCur.insert(QStringLiteral("digest"), digestB);
        remoteCur.insert(QStringLiteral("size"), 110);
        QJsonObject remoteSide;
        remoteSide.insert(QStringLiteral("current"), remoteCur);
        remoteSide.insert(QStringLiteral("history"), QJsonArray());

        QJsonObject entry;
        entry.insert(QStringLiteral("id"), entryId);
        entry.insert(QStringLiteral("local"), localSide);
        entry.insert(QStringLiteral("remote"), remoteSide);

        QJsonArray entries;
        entries.append(entry);

        QJsonObject input;
        input.insert(QStringLiteral("limits_local"), limitsLocal);
        input.insert(QStringLiteral("limits_remote"), limitsRemote);
        input.insert(QStringLiteral("entries"), entries);
        input.insert(QStringLiteral("deleted_local"), QJsonArray());
        input.insert(QStringLiteral("deleted_remote"), QJsonArray());
        return input;
    };

    // 1. Valid call: same-second tie breaks by higher unsigned digest (digestB > digestA), loser shifts to t-1.
    {
        const QJsonObject input = makeValidInput(5, 10, 1766700000, 1766700000);
        const auto res =
            KeepasswmCore::callJson(QStringLiteral("merge.plan"), KeepasswmCore::MergePlanRulesVersion, input);
        QVERIFY2(res.ok(), qPrintable(res.errorMessage));
        QCOMPARE(res.output.value(QStringLiteral("effective_limits"))
                     .toObject()
                     .value(QStringLiteral("history_max_items"))
                     .toInteger(),
                 10);
        QCOMPARE(res.output.value(QStringLiteral("local_changed")).toBool(), true);
        QCOMPARE(res.output.value(QStringLiteral("remote_changed")).toBool(), true);
        QCOMPARE(res.output.value(QStringLiteral("losing_edits_trimmed")).toInteger(), 0);
        const QJsonArray outEntries = res.output.value(QStringLiteral("entries")).toArray();
        QCOMPARE(outEntries.size(), 1);
        const QJsonObject e0 = outEntries.at(0).toObject();
        QCOMPARE(e0.value(QStringLiteral("current")).toObject().value(QStringLiteral("digest")).toString(), digestB);
        const QJsonArray hist = e0.value(QStringLiteral("history")).toArray();
        QCOMPARE(hist.size(), 1);
        QCOMPARE(hist.at(0).toObject().value(QStringLiteral("digest")).toString(), digestA);
        QCOMPARE(hist.at(0).toObject().value(QStringLiteral("time")).toInteger(), 1766699999);
    }

    // 2. history_max_items == 0 trims losing edit and increments losing_edits_trimmed.
    {
        const QJsonObject input = makeValidInput(0, 0, 1766700000, 1766700005);
        const auto res =
            KeepasswmCore::callJson(QStringLiteral("merge.plan"), KeepasswmCore::MergePlanRulesVersion, input);
        QVERIFY2(res.ok(), qPrintable(res.errorMessage));
        QCOMPARE(res.output.value(QStringLiteral("losing_edits_trimmed")).toInteger(), 1);
        QVERIFY(res.output.value(QStringLiteral("entries"))
                    .toArray()
                    .at(0)
                    .toObject()
                    .value(QStringLiteral("history"))
                    .toArray()
                    .isEmpty());
    }

    // 3. MIN_TIME clamp failure returns BAD_INPUT.
    {
        constexpr qint64 minTime = -62135596800LL;
        const QJsonObject input = makeValidInput(1, 1, minTime, minTime);
        const auto res =
            KeepasswmCore::callJson(QStringLiteral("merge.plan"), KeepasswmCore::MergePlanRulesVersion, input);
        QVERIFY(!res.ok());
        QCOMPARE(res.status, KeepasswmCore::Status::BadInput);
    }

    // 4. Invalid history limit (< -1) returns BAD_INPUT.
    {
        const QJsonObject input = makeValidInput(-2, 10, 1766700000, 1766700005);
        const auto res =
            KeepasswmCore::callJson(QStringLiteral("merge.plan"), KeepasswmCore::MergePlanRulesVersion, input);
        QVERIFY(!res.ok());
        QCOMPARE(res.status, KeepasswmCore::Status::BadInput);
    }

    // 5. Unknown rules version returns UNKNOWN_OP.
    {
        const QJsonObject input = makeValidInput(5, 5, 1766700000, 1766700005);
        const auto res = KeepasswmCore::callJson(QStringLiteral("merge.plan"), 99, input);
        QVERIFY(!res.ok());
        QCOMPARE(res.status, KeepasswmCore::Status::UnknownOp);
    }
}

void TestKeepasswmCore::testJsonCallValidation()
{
    {
        const auto res = KeepasswmCore::callJson(QString(), 1, QJsonObject());
        QVERIFY(!res.ok());
        QCOMPARE(res.status, KeepasswmCore::Status::BadInput);
    }
    {
        const auto res = KeepasswmCore::callJson(QStringLiteral("unknown.op"), 1, QJsonObject());
        QVERIFY(!res.ok());
        QCOMPARE(res.status, KeepasswmCore::Status::UnknownOp);
    }
    {
        QJsonObject input;
        input.insert(QStringLiteral("message"), QStringLiteral("hi"));
        const auto res = KeepasswmCore::callJson(QStringLiteral("core.ping"), 2, input);
        QVERIFY(!res.ok());
        QCOMPARE(res.status, KeepasswmCore::Status::UnknownOp);
    }
}

void TestKeepasswmCore::testRawCAbiBoundary()
{
    // (NULL, 0) is a documented safe no-op.
    QCOMPARE(kpwm_core_free(nullptr, 0), KPWM_STATUS_OK);
    // (NULL, non-zero) is rejected cleanly.
    QCOMPARE(kpwm_core_free(nullptr, 1), KPWM_STATUS_BAD_INPUT);

    uint8_t* outPtr = reinterpret_cast<uint8_t*>(static_cast<uintptr_t>(0x10));
    size_t outLen = 99;
    QCOMPARE(kpwm_core_call(nullptr, 10, &outPtr, &outLen), KPWM_STATUS_BAD_INPUT);
    QCOMPARE(outPtr, nullptr);
    QCOMPARE(outLen, static_cast<size_t>(0));

    const QByteArray sample = QByteArrayLiteral("{}");
    outPtr = reinterpret_cast<uint8_t*>(static_cast<uintptr_t>(0x10));
    outLen = 99;
    QCOMPARE(kpwm_core_call(reinterpret_cast<const uint8_t*>(sample.constData()), 0, &outPtr, &outLen),
             KPWM_STATUS_BAD_INPUT);
    QCOMPARE(outPtr, nullptr);
    QCOMPARE(outLen, static_cast<size_t>(0));

    outPtr = reinterpret_cast<uint8_t*>(static_cast<uintptr_t>(0x10));
    outLen = 99;
    QCOMPARE(kpwm_core_call(
                 reinterpret_cast<const uint8_t*>(sample.constData()), KPWM_MAX_INPUT_BYTES + 1, &outPtr, &outLen),
             KPWM_STATUS_BAD_INPUT);
    QCOMPARE(outPtr, nullptr);
    QCOMPARE(outLen, static_cast<size_t>(0));

    QCOMPARE(kpwm_core_version(nullptr, &outLen), KPWM_STATUS_BAD_INPUT);
    QCOMPARE(outLen, static_cast<size_t>(0));
    QCOMPARE(kpwm_core_version(&outPtr, nullptr), KPWM_STATUS_BAD_INPUT);
    QCOMPARE(outPtr, nullptr);
}

void TestKeepasswmCore::testDiagnosticSummaryAndToolsDebugInfo()
{
    QCOMPARE(KeepasswmCore::diagnosticSummary(), QStringLiteral("0.1.0 (abi 1, ping ok)"));
    const QString info = Tools::debugInfo();
    QVERIFY2(info.contains(QStringLiteral("Core: 0.1.0 (abi 1, ping ok)")), qPrintable(info));
}

void TestKeepasswmCore::testConcurrentCallsAreIndependent()
{
    std::atomic<int> failures{0};
    std::vector<std::thread> threads;
    threads.reserve(4);

    for (int t = 0; t < 4; ++t) {
        threads.emplace_back([t, &failures]() {
            for (int iter = 0; iter < 16; ++iter) {
                const QString payload = QStringLiteral("thread-%1-iter-%2").arg(t).arg(iter);
                const auto res = KeepasswmCore::ping(payload);
                if (!res.ok() || res.message != payload) {
                    failures.fetch_add(1);
                }
            }
        });
    }
    for (auto& th : threads) {
        th.join();
    }
    QCOMPARE(failures.load(), 0);
}

QTEST_GUILESS_MAIN(TestKeepasswmCore)
#include "TestKeepasswmCore.moc"
