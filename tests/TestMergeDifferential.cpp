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

#include "core/Clock.h"
#include "core/Config.h"
#include "core/CustomData.h"
#include "core/Database.h"
#include "core/Entry.h"
#include "core/EntryAttachments.h"
#include "core/EntryAttributes.h"
#include "core/Group.h"
#include "core/KeepasswmCore.h"
#include "core/MergeShadowCheck.h"
#include "core/Merger.h"
#include "core/Metadata.h"
#include "crypto/Crypto.h"
#include "mock/MockClock.h"

#include <QDateTime>
#include <QDir>
#include <QElapsedTimer>
#include <QFile>
#include <QJsonDocument>
#include <QTemporaryDir>
#include <QTest>
#include <QUuid>

#include <array>
#include <cstdint>
#include <memory>
#include <random>
#include <vector>

namespace
{
    const QUuid FIXED_ROOT_UUID = QUuid::fromRfc4122(QByteArray::fromHex("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"));
    const QUuid FIXED_CHILD_GROUP_UUID = QUuid::fromRfc4122(QByteArray::fromHex("bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"));
    const QUuid FIXED_DELETED_GROUP_UUID = QUuid::fromRfc4122(QByteArray::fromHex("cccccccccccccccccccccccccccccccc"));
    const QDateTime FIXED_ROOT_TIME = QDateTime::fromSecsSinceEpoch(1700000000, Qt::UTC);

    QUuid deterministicEntryUuid(uint32_t index)
    {
        QByteArray raw(16, '\0');
        raw[0] = static_cast<char>(0x10);
        raw[1] = static_cast<char>(0x20);
        raw[12] = static_cast<char>((index >> 24) & 0xff);
        raw[13] = static_cast<char>((index >> 16) & 0xff);
        raw[14] = static_cast<char>((index >> 8) & 0xff);
        raw[15] = static_cast<char>(index & 0xff);
        return QUuid::fromRfc4122(raw);
    }

    std::unique_ptr<Database> createEmptySyncDb(int maxItems, int maxSize, bool withChildGroup = false)
    {
        auto db = std::make_unique<Database>();
        db->rootGroup()->setUpdateTimeinfo(false);
        db->rootGroup()->setUuid(FIXED_ROOT_UUID);
        db->rootGroup()->setName(QStringLiteral("Root"));
        db->rootGroup()->setMergeMode(Group::Synchronize);
        TimeInfo rootTi;
        rootTi.setCreationTime(FIXED_ROOT_TIME);
        rootTi.setLastModificationTime(FIXED_ROOT_TIME);
        rootTi.setLastAccessTime(FIXED_ROOT_TIME);
        rootTi.setLocationChanged(FIXED_ROOT_TIME);
        db->rootGroup()->setTimeInfo(rootTi);

        db->metadata()->setHistoryMaxItems(maxItems);
        db->metadata()->setHistoryMaxSize(maxSize);

        if (withChildGroup) {
            auto* child = new Group();
            child->setUpdateTimeinfo(false);
            child->setUuid(FIXED_CHILD_GROUP_UUID);
            child->setName(QStringLiteral("Child"));
            child->setTimeInfo(rootTi);
            child->setParent(db->rootGroup());
        }
        return db;
    }

    // Small fixed pool of content variants with distinct canonical sizes (small, medium, large with binary/tags/custom)
    // so collisions, duplicates, reverted passwords, and greedy-skip size pruning happen frequently.
    Entry* buildVariantEntry(const QUuid& uuid, int variant, qint64 modTimeSec)
    {
        auto* e = new Entry();
        e->setUpdateTimeinfo(false);
        e->setUuid(uuid);

        const QDateTime dt = QDateTime::fromSecsSinceEpoch(modTimeSec, Qt::UTC);
        TimeInfo ti;
        ti.setCreationTime(dt);
        ti.setLastModificationTime(dt);
        ti.setLastAccessTime(dt);
        ti.setLocationChanged(dt);
        e->setTimeInfo(ti);

        switch (variant % 8) {
        case 0:
            e->setTitle(QStringLiteral("A"));
            e->setUsername(QStringLiteral("u0"));
            e->setPassword(QStringLiteral("p0"));
            break;
        case 1:
            e->setTitle(QStringLiteral("B"));
            e->setUsername(QStringLiteral("u1"));
            e->setPassword(QStringLiteral("p1"));
            break;
        case 2:
            e->setTitle(QStringLiteral("C-med"));
            e->setUsername(QStringLiteral("user-two"));
            e->setPassword(QStringLiteral("pass-two-123456"));
            e->setNotes(QStringLiteral("Some medium note text for canonical size variation."));
            e->setTags(QStringLiteral("work,finance"));
            break;
        case 3:
            e->setTitle(QStringLiteral("D-med"));
            e->setUsername(QStringLiteral("user-three"));
            e->setPassword(QStringLiteral("pass-three-abcdef"));
            e->setUrl(QStringLiteral("https://example.org/login"));
            e->attributes()->set(QStringLiteral("ExtraField"), QStringLiteral("val-3"));
            break;
        case 4:
            e->setTitle(QStringLiteral("E-large"));
            e->setUsername(QStringLiteral("user-four"));
            e->setPassword(QStringLiteral("pass-four-xyz"));
            e->setNotes(QString(120, QLatin1Char('N')));
            e->attachments()->set(QStringLiteral("blob.bin"), QByteArray(96, 'Z'));
            break;
        case 5:
            e->setTitle(QStringLiteral("F-large"));
            e->setUsername(QStringLiteral("user-five"));
            e->setPassword(QStringLiteral("pass-five-999"));
            e->attachments()->set(QStringLiteral("key.pem"), QByteArray(180, 'K'));
            e->customData()->setLoadedItem(QStringLiteral("CustomKey"), {QStringLiteral("CustomVal"), {}});
            break;
        case 6:
            e->setTitle(QStringLiteral("G-tiny"));
            e->setPassword(QStringLiteral("g"));
            break;
        case 7:
        default:
            e->setTitle(QStringLiteral("H-tags"));
            e->setUsername(QStringLiteral("u7"));
            e->setPassword(QStringLiteral("p7"));
            e->setTags(QStringLiteral("alpha,beta,gamma"));
            e->setOverrideUrl(QStringLiteral("cmd://open"));
            break;
        }
        return e;
    }

    std::unique_ptr<Database> createDefaultModeDb(int maxItems, int maxSize)
    {
        auto db = std::make_unique<Database>();
        db->rootGroup()->setUpdateTimeinfo(false);
        db->rootGroup()->setUuid(FIXED_ROOT_UUID);
        db->rootGroup()->setName(QStringLiteral("Root"));
        TimeInfo rootTi;
        rootTi.setCreationTime(FIXED_ROOT_TIME);
        rootTi.setLastModificationTime(FIXED_ROOT_TIME);
        rootTi.setLastAccessTime(FIXED_ROOT_TIME);
        rootTi.setLocationChanged(FIXED_ROOT_TIME);
        db->rootGroup()->setTimeInfo(rootTi);

        db->metadata()->setHistoryMaxItems(maxItems);
        db->metadata()->setHistoryMaxSize(maxSize);
        return db;
    }

    QString formatCategories(const QMap<QString, quint64>& cats)
    {
        QStringList parts;
        for (auto it = cats.constBegin(); it != cats.constEnd(); ++it) {
            parts.append(QStringLiteral("%1=%2").arg(it.key()).arg(it.value()));
        }
        return parts.join(QStringLiteral(", "));
    }
} // namespace

class TestMergeDifferential : public QObject
{
    Q_OBJECT

private slots:
    void initTestCase();
    void cleanupTestCase();
    void testDifferential3000Scenarios();
    void testDefaultKeepNewerModeMatchesActiveBehavior();
    void testSameSideLiveAndDeletedContradiction();
    void testAttachmentBudgetSkipsAndStrictInt64Parsing();
    void testBatchingAcrossMaxInputBytes();
    void testShadowStatsPersistenceAndPrivacy();
    void testShouldRecordSyncResultSkipsIdenticalNoOp();
    void testPerformanceBenchmark1000x10();

private:
    MockClock* m_clock = nullptr;
};

void TestMergeDifferential::initTestCase()
{
    QVERIFY(Crypto::init());
    QLocale::setDefault(QLocale::c());
    m_clock = new MockClock(2026, 12, 27, 0, 0, 0);
    MockClock::setup(m_clock);
}

void TestMergeDifferential::cleanupTestCase()
{
    MockClock::teardown();
    m_clock = nullptr;
}

void TestMergeDifferential::testDifferential3000Scenarios()
{
    constexpr int NumScenarios = 3000;
    constexpr qint64 BaseTime = 1766700000;
    const std::array<int, 6> itemLimits = {-1, 0, 1, 2, 3, 5};
    const std::array<int, 7> sizeLimits = {-1, 0, 50, 100, 180, 300, 512};

    std::mt19937_64 rng(0x57E8D1FF2026ULL);
    auto randInt = [&](int lo, int hi) -> int {
        std::uniform_int_distribution<int> dist(lo, hi);
        return dist(rng);
    };

    int differences = 0;
    quint64 totalLosingTrimmed = 0;
    int sameSecondTies = 0;
    int conflictingLimits = 0;
    int deleteVsEditCases = 0;
    int groupTombstoneCases = 0;
    QString firstFailure;

    for (int scenario = 0; scenario < NumScenarios; ++scenario) {
        const int localMaxItems = itemLimits[static_cast<size_t>(randInt(0, static_cast<int>(itemLimits.size()) - 1))];
        const int remoteMaxItems = itemLimits[static_cast<size_t>(randInt(0, static_cast<int>(itemLimits.size()) - 1))];
        const int localMaxSize = sizeLimits[static_cast<size_t>(randInt(0, static_cast<int>(sizeLimits.size()) - 1))];
        const int remoteMaxSize = sizeLimits[static_cast<size_t>(randInt(0, static_cast<int>(sizeLimits.size()) - 1))];

        if (localMaxItems != remoteMaxItems || localMaxSize != remoteMaxSize) {
            ++conflictingLimits;
        }

        const bool useChildGroup = (randInt(0, 4) == 0);
        auto localDb = createEmptySyncDb(localMaxItems, localMaxSize, useChildGroup);
        auto remoteDb = createEmptySyncDb(remoteMaxItems, remoteMaxSize, useChildGroup);

        // Occasionally add a group tombstone on one side to verify group tombstones don't cause false entry diffs.
        if (useChildGroup && randInt(0, 2) == 0) {
            ++groupTombstoneCases;
            DeletedObject groupDel;
            groupDel.uuid = FIXED_CHILD_GROUP_UUID;
            groupDel.deletionTime = QDateTime::fromSecsSinceEpoch(BaseTime + randInt(-10, 10), Qt::UTC);
            remoteDb->addDeletedObject(groupDel);
        }

        const int numIds = randInt(1, 6);
        const int timePoolWidth = randInt(2, 6);

        for (int idx = 0; idx < numIds; ++idx) {
            const QUuid uuid = deterministicEntryUuid(static_cast<uint32_t>(idx + 1));
            const int archetype = randInt(0, 99);
            Group* localTargetGroup =
                (useChildGroup && randInt(0, 1) == 1) ? localDb->rootGroup()->children().first() : localDb->rootGroup();
            Group* remoteTargetGroup = (useChildGroup && randInt(0, 1) == 1) ? remoteDb->rootGroup()->children().first()
                                                                             : remoteDb->rootGroup();

            auto addSideEntry = [&](Group* parentGroup, qint64 curTime) {
                const int curVariant = randInt(0, 7);
                Entry* e = buildVariantEntry(uuid, curVariant, curTime);
                const int histCount = randInt(0, 5);
                for (int h = 0; h < histCount; ++h) {
                    // Include clock-skewed history times (>= curTime) and tight collisions.
                    const qint64 hTime = BaseTime + randInt(-2, timePoolWidth + 1);
                    const int hVariant = randInt(0, 7);
                    e->addHistoryItem(buildVariantEntry(uuid, hVariant, hTime));
                }
                e->setGroup(parentGroup);
            };

            if (archetype < 55) {
                // Live on both sides.
                const qint64 tLocal = BaseTime + randInt(0, timePoolWidth);
                const qint64 tRemote = BaseTime + randInt(0, timePoolWidth);
                if (tLocal == tRemote) {
                    ++sameSecondTies;
                }
                addSideEntry(localTargetGroup, tLocal);
                addSideEntry(remoteTargetGroup, tRemote);
            } else if (archetype < 70) {
                // Live on local, deleted on remote (covering older, same-second tie, and newer deletion).
                ++deleteVsEditCases;
                const qint64 tEdit = BaseTime + randInt(0, timePoolWidth);
                addSideEntry(localTargetGroup, tEdit);
                DeletedObject del;
                del.uuid = uuid;
                del.deletionTime = QDateTime::fromSecsSinceEpoch(tEdit + randInt(-1, 1), Qt::UTC);
                remoteDb->addDeletedObject(del);
            } else if (archetype < 82) {
                // Live on remote, deleted on local.
                ++deleteVsEditCases;
                const qint64 tEdit = BaseTime + randInt(0, timePoolWidth);
                addSideEntry(remoteTargetGroup, tEdit);
                DeletedObject del;
                del.uuid = uuid;
                del.deletionTime = QDateTime::fromSecsSinceEpoch(tEdit + randInt(-1, 1), Qt::UTC);
                localDb->addDeletedObject(del);
            } else if (archetype < 90) {
                // Live on one side only.
                const qint64 tEdit = BaseTime + randInt(0, timePoolWidth);
                if (randInt(0, 1) == 0) {
                    addSideEntry(localTargetGroup, tEdit);
                } else {
                    addSideEntry(remoteTargetGroup, tEdit);
                }
            } else if (archetype < 96) {
                // Deleted on both sides.
                DeletedObject dL{uuid, QDateTime::fromSecsSinceEpoch(BaseTime + randInt(0, timePoolWidth), Qt::UTC)};
                DeletedObject dR{uuid, QDateTime::fromSecsSinceEpoch(BaseTime + randInt(0, timePoolWidth), Qt::UTC)};
                localDb->addDeletedObject(dL);
                remoteDb->addDeletedObject(dR);
            } else {
                // Orphan tombstone on one side only.
                DeletedObject del{uuid, QDateTime::fromSecsSinceEpoch(BaseTime + randInt(0, timePoolWidth), Qt::UTC)};
                if (randInt(0, 1) == 0) {
                    localDb->addDeletedObject(del);
                } else {
                    remoteDb->addDeletedObject(del);
                }
            }
        }

        const auto pre = MergeShadowCheck::capturePreMerge(localDb.get(), remoteDb.get());
        QVERIFY(pre.valid);

        // Run Desktop's exact two-way sync merge path (local -> remote, then remote -> local).
        Merger localToRemote(localDb.get(), remoteDb.get());
        Merger remoteToLocal(remoteDb.get(), localDb.get());
        localToRemote.setSyncMerge(true);
        remoteToLocal.setSyncMerge(true);
        localToRemote.setForcedMergeMode(Group::Synchronize);
        remoteToLocal.setForcedMergeMode(Group::Synchronize);

        localToRemote.merge();
        QVERIFY2(!localToRemote.hasError(), qPrintable(localToRemote.lastError()));
        remoteToLocal.merge();
        QVERIFY2(!remoteToLocal.hasError(), qPrintable(remoteToLocal.lastError()));

        const auto shadow = MergeShadowCheck::runShadowCheck(pre, localDb.get(), remoteDb.get());
        totalLosingTrimmed += shadow.losingEditsTrimmed;
        if (!shadow.matched) {
            ++differences;
            if (firstFailure.isEmpty()) {
                firstFailure = QStringLiteral("Scenario %1 mismatched: %2")
                                   .arg(scenario)
                                   .arg(formatCategories(shadow.categoryCounts));
            }
        }
    }

    qInfo().noquote()
        << QStringLiteral("Differential summary: %1/%2 PASS, %3 differences (sameSecondTies=%4, conflictingLimits=%5, "
                          "deleteVsEdit=%6, groupTombstones=%7, losingEditsTrimmed=%8)")
               .arg(NumScenarios - differences)
               .arg(NumScenarios)
               .arg(differences)
               .arg(sameSecondTies)
               .arg(conflictingLimits)
               .arg(deleteVsEditCases)
               .arg(groupTombstoneCases)
               .arg(totalLosingTrimmed);

    QVERIFY2(differences == 0, qPrintable(firstFailure));
    QVERIFY(sameSecondTies > 200);
    QVERIFY(conflictingLimits > 500);
    QVERIFY(deleteVsEditCases > 200);
    QVERIFY(groupTombstoneCases > 50);
    QVERIFY(totalLosingTrimmed > 100);
}

void TestMergeDifferential::testDefaultKeepNewerModeMatchesActiveBehavior()
{
    constexpr qint64 BaseTime = 1766700000;
    auto runKeepNewerSync = [](Database* localDb, Database* remoteDb, MergeShadowCheck::ShadowComparisonResult& out) {
        out = {};
        const auto pre = MergeShadowCheck::capturePreMerge(localDb, remoteDb);
        QVERIFY(pre.valid);
        QVERIFY(!pre.synchronizeMode);
        Merger localToRemote(localDb, remoteDb);
        Merger remoteToLocal(remoteDb, localDb);
        localToRemote.setSyncMerge(true);
        remoteToLocal.setSyncMerge(true);
        localToRemote.merge();
        QVERIFY2(!localToRemote.hasError(), qPrintable(localToRemote.lastError()));
        remoteToLocal.merge();
        QVERIFY2(!remoteToLocal.hasError(), qPrintable(remoteToLocal.lastError()));
        out = MergeShadowCheck::runShadowCheck(pre, localDb, remoteDb);
    };

    // 1. Plain edit on one side (live on both sides) matches.
    {
        auto localDb = createDefaultModeDb(10, -1);
        auto remoteDb = createDefaultModeDb(10, -1);
        const QUuid uuid = deterministicEntryUuid(1);
        buildVariantEntry(uuid, 0, BaseTime)->setGroup(localDb->rootGroup());
        buildVariantEntry(uuid, 1, BaseTime + 10)->setGroup(remoteDb->rootGroup());
        MergeShadowCheck::ShadowComparisonResult res;
        runKeepNewerSync(localDb.get(), remoteDb.get(), res);
        QVERIFY2(res.matched, qPrintable(formatCategories(res.categoryCounts)));
    }

    // 2. Deleted locally, still live on server -> Sync 1 leaves live=true and tombstone=true on local;
    //    Syncs 2 and 3 must stay matched with zero core_error/deletion_mismatch/changes_mismatch.
    {
        auto localDb = createDefaultModeDb(10, -1);
        auto remoteDb = createDefaultModeDb(10, -1);
        const QUuid uuid = deterministicEntryUuid(2);
        localDb->addDeletedObject({uuid, QDateTime::fromSecsSinceEpoch(BaseTime + 20, Qt::UTC)});
        buildVariantEntry(uuid, 2, BaseTime + 10)->setGroup(remoteDb->rootGroup());
        for (int syncNum = 1; syncNum <= 3; ++syncNum) {
            MergeShadowCheck::ShadowComparisonResult res;
            runKeepNewerSync(localDb.get(), remoteDb.get(), res);
            QVERIFY2(!res.coreError && res.matched,
                     qPrintable(QStringLiteral("Sync %1: %2").arg(syncNum).arg(formatCategories(res.categoryCounts))));
            QVERIFY(localDb->rootGroup()->findEntryByUuid(uuid) != nullptr);
            QCOMPARE(localDb->deletedObjects().size(), 1);
        }
    }

    // 3. Old tombstone on one side only across repeated syncs must stay matched.
    {
        auto localDb = createDefaultModeDb(10, -1);
        auto remoteDb = createDefaultModeDb(10, -1);
        localDb->addDeletedObject({deterministicEntryUuid(3), QDateTime::fromSecsSinceEpoch(BaseTime, Qt::UTC)});
        for (int syncNum = 1; syncNum <= 2; ++syncNum) {
            MergeShadowCheck::ShadowComparisonResult res;
            runKeepNewerSync(localDb.get(), remoteDb.get(), res);
            QVERIFY2(res.matched,
                     qPrintable(QStringLiteral("Sync %1: %2").arg(syncNum).arg(formatCategories(res.categoryCounts))));
        }
    }

    // 4. One-sided entry over history_max_items (both local-only and remote-only) must match.
    {
        auto localDb = createDefaultModeDb(1, -1);
        auto remoteDb = createDefaultModeDb(1, -1);
        const QUuid localOnlyUuid = deterministicEntryUuid(4);
        const QUuid remoteOnlyUuid = deterministicEntryUuid(5);
        Entry* l = buildVariantEntry(localOnlyUuid, 0, BaseTime + 50);
        for (int i = 0; i < 3; ++i) {
            l->addHistoryItem(buildVariantEntry(localOnlyUuid, i + 1, BaseTime + i * 10));
        }
        l->setGroup(localDb->rootGroup());
        Entry* r = buildVariantEntry(remoteOnlyUuid, 2, BaseTime + 50);
        for (int i = 0; i < 3; ++i) {
            r->addHistoryItem(buildVariantEntry(remoteOnlyUuid, i + 3, BaseTime + i * 10));
        }
        r->setGroup(remoteDb->rootGroup());

        MergeShadowCheck::ShadowComparisonResult res;
        runKeepNewerSync(localDb.get(), remoteDb.get(), res);
        QVERIFY2(res.matched, qPrintable(formatCategories(res.categoryCounts)));
    }

    // 5. Both-sides-live entry with history_max_items == 0:
    //    (a) strict winner keeps its existing history on the winning side while loser gets empty history.
    //    (b) exact (time, digest) tie keeps existing history on both sides.
    {
        auto localDb = createDefaultModeDb(0, -1);
        auto remoteDb = createDefaultModeDb(0, -1);
        const QUuid uuid = deterministicEntryUuid(6);
        Entry* l = buildVariantEntry(uuid, 0, BaseTime + 20);
        l->addHistoryItem(buildVariantEntry(uuid, 1, BaseTime));
        l->setGroup(localDb->rootGroup());
        Entry* r = buildVariantEntry(uuid, 2, BaseTime + 10);
        r->addHistoryItem(buildVariantEntry(uuid, 3, BaseTime + 1));
        r->setGroup(remoteDb->rootGroup());

        MergeShadowCheck::ShadowComparisonResult res;
        runKeepNewerSync(localDb.get(), remoteDb.get(), res);
        QVERIFY2(res.matched, qPrintable(formatCategories(res.categoryCounts)));
        QCOMPARE(localDb->rootGroup()->findEntryByUuid(uuid)->historyItems().size(), 1);
        QCOMPARE(remoteDb->rootGroup()->findEntryByUuid(uuid)->historyItems().size(), 0);
    }
    {
        auto localDb = createDefaultModeDb(0, -1);
        auto remoteDb = createDefaultModeDb(0, -1);
        const QUuid uuid = deterministicEntryUuid(7);
        Entry* l = buildVariantEntry(uuid, 0, BaseTime + 20);
        l->addHistoryItem(buildVariantEntry(uuid, 1, BaseTime));
        l->setGroup(localDb->rootGroup());
        Entry* r = buildVariantEntry(uuid, 0, BaseTime + 20);
        r->addHistoryItem(buildVariantEntry(uuid, 2, BaseTime + 1));
        r->setGroup(remoteDb->rootGroup());

        MergeShadowCheck::ShadowComparisonResult res;
        runKeepNewerSync(localDb.get(), remoteDb.get(), res);
        QVERIFY2(res.matched, qPrintable(formatCategories(res.categoryCounts)));
        QCOMPARE(localDb->rootGroup()->findEntryByUuid(uuid)->historyItems().size(), 1);
        QCOMPARE(remoteDb->rootGroup()->findEntryByUuid(uuid)->historyItems().size(), 1);
    }
}

void TestMergeDifferential::testSameSideLiveAndDeletedContradiction()
{
    constexpr qint64 BaseTime = 1766700000;
    const QUuid uuid = deterministicEntryUuid(50);

    auto runSyncCase = [&](const QString& label,
                           std::unique_ptr<Database> localDb,
                           std::unique_ptr<Database> remoteDb,
                           bool expectLive) {
        const auto pre = MergeShadowCheck::capturePreMerge(localDb.get(), remoteDb.get());
        QVERIFY2(pre.valid && pre.synchronizeMode, qPrintable(label));

        Merger localToRemote(localDb.get(), remoteDb.get());
        Merger remoteToLocal(remoteDb.get(), localDb.get());
        localToRemote.setSyncMerge(true);
        remoteToLocal.setSyncMerge(true);
        localToRemote.setForcedMergeMode(Group::Synchronize);
        remoteToLocal.setForcedMergeMode(Group::Synchronize);
        localToRemote.merge();
        QVERIFY2(!localToRemote.hasError(), qPrintable(localToRemote.lastError()));
        remoteToLocal.merge();
        QVERIFY2(!remoteToLocal.hasError(), qPrintable(remoteToLocal.lastError()));

        const auto res = MergeShadowCheck::runShadowCheck(pre, localDb.get(), remoteDb.get());
        QVERIFY2(!res.coreError && res.matched,
                 qPrintable(QStringLiteral("%1: %2").arg(label, formatCategories(res.categoryCounts))));
        QCOMPARE(localDb->rootGroup()->findEntryByUuid(uuid) != nullptr, expectLive);
        QCOMPARE(remoteDb->rootGroup()->findEntryByUuid(uuid) != nullptr, expectLive);
    };

    // 1. Same-side edit_time > deletion_time -> live survives, tombstone dropped.
    {
        auto localDb = createEmptySyncDb(10, -1);
        auto remoteDb = createEmptySyncDb(10, -1);
        buildVariantEntry(uuid, 0, BaseTime + 100)->setGroup(localDb->rootGroup());
        localDb->addDeletedObject({uuid, QDateTime::fromSecsSinceEpoch(BaseTime + 90, Qt::UTC)});
        runSyncCase(QStringLiteral("edit_after_delete"), std::move(localDb), std::move(remoteDb), true);
    }

    // 2. Same-side edit_time == deletion_time (same-second tie) -> live survives, tombstone dropped.
    {
        auto localDb = createEmptySyncDb(10, -1);
        auto remoteDb = createEmptySyncDb(10, -1);
        buildVariantEntry(uuid, 0, BaseTime + 100)->setGroup(localDb->rootGroup());
        localDb->addDeletedObject({uuid, QDateTime::fromSecsSinceEpoch(BaseTime + 100, Qt::UTC)});
        runSyncCase(QStringLiteral("edit_equals_delete"), std::move(localDb), std::move(remoteDb), true);
    }

    // 3. Same-side edit_time < deletion_time (no remote entry) -> entry erased, tombstone kept.
    {
        auto localDb = createEmptySyncDb(10, -1);
        auto remoteDb = createEmptySyncDb(10, -1);
        buildVariantEntry(uuid, 0, BaseTime + 100)->setGroup(localDb->rootGroup());
        localDb->addDeletedObject({uuid, QDateTime::fromSecsSinceEpoch(BaseTime + 110, Qt::UTC)});
        runSyncCase(QStringLiteral("edit_before_delete"), std::move(localDb), std::move(remoteDb), false);
    }

    // 4. Same-side edit_time < local deletion_time, but remote has newer live edit -> both histories preserved.
    {
        auto localDb = createEmptySyncDb(10, -1);
        auto remoteDb = createEmptySyncDb(10, -1);
        buildVariantEntry(uuid, 0, BaseTime + 100)->setGroup(localDb->rootGroup());
        localDb->addDeletedObject({uuid, QDateTime::fromSecsSinceEpoch(BaseTime + 110, Qt::UTC)});
        buildVariantEntry(uuid, 1, BaseTime + 120)->setGroup(remoteDb->rootGroup());
        const auto pre = MergeShadowCheck::capturePreMerge(localDb.get(), remoteDb.get());
        QVERIFY(pre.valid && pre.synchronizeMode);
        Merger localToRemote(localDb.get(), remoteDb.get());
        Merger remoteToLocal(remoteDb.get(), localDb.get());
        localToRemote.setSyncMerge(true);
        remoteToLocal.setSyncMerge(true);
        localToRemote.setForcedMergeMode(Group::Synchronize);
        remoteToLocal.setForcedMergeMode(Group::Synchronize);
        localToRemote.merge();
        remoteToLocal.merge();
        const auto res = MergeShadowCheck::runShadowCheck(pre, localDb.get(), remoteDb.get());
        QVERIFY2(!res.coreError && res.matched, qPrintable(formatCategories(res.categoryCounts)));
        QCOMPARE(localDb->rootGroup()->findEntryByUuid(uuid)->historyItems().size(), 1);
        QCOMPARE(remoteDb->rootGroup()->findEntryByUuid(uuid)->historyItems().size(), 1);
    }

    // 5. Same-side edit_time > local deletion_time, but remote has newer tombstone -> deleted at remote.del.
    {
        auto localDb = createEmptySyncDb(10, -1);
        auto remoteDb = createEmptySyncDb(10, -1);
        buildVariantEntry(uuid, 0, BaseTime + 100)->setGroup(localDb->rootGroup());
        localDb->addDeletedObject({uuid, QDateTime::fromSecsSinceEpoch(BaseTime + 90, Qt::UTC)});
        remoteDb->addDeletedObject({uuid, QDateTime::fromSecsSinceEpoch(BaseTime + 120, Qt::UTC)});
        runSyncCase(QStringLiteral("remote_newer_delete"), std::move(localDb), std::move(remoteDb), false);
    }

    // 6. Direct planMerge with an un-normalized same-side contradiction must still be rejected by Rust.
    {
        MergeShadowCheck::PreMergeSnapshot raw;
        raw.valid = true;
        raw.synchronizeMode = true;
        const QString idHex = QString::fromLatin1(uuid.toRfc4122().toHex());
        MergeShadowCheck::SideEntryMeta side;
        side.current.time = BaseTime + 100;
        side.current.digestHex = QString(64, QLatin1Char('a'));
        side.current.size = 10;
        raw.localEntries.insert(idHex, side);
        raw.localDeleted.insert(idHex, BaseTime + 90);
        const auto rejected = MergeShadowCheck::planMerge(raw);
        QVERIFY(!rejected.ok());
        QCOMPARE(rejected.status, KeepasswmCore::Status::BadInput);
    }
}

void TestMergeDifferential::testAttachmentBudgetSkipsAndStrictInt64Parsing()
{
    // 1. Attachment budget skip prevents hashing and does not record fake syncs/errors.
    {
        QTemporaryDir tempDir;
        QVERIFY(tempDir.isValid());
        Config::createConfigFromFile(tempDir.filePath(QStringLiteral("keepassxc.ini")),
                                     tempDir.filePath(QStringLiteral("keepassxc-local.ini")));
        const auto cleanup = qScopeGuard([] { MergeShadowCheck::clearStats(); });
        MergeShadowCheck::clearStats();

        auto localDb = createEmptySyncDb(10, -1);
        auto remoteDb = createEmptySyncDb(10, -1);
        Entry* e = buildVariantEntry(deterministicEntryUuid(90), 4, 1766700000);
        e->attachments()->set(QStringLiteral("big.bin"), QByteArray(256, 'B'));
        e->setGroup(localDb->rootGroup());

        const auto pre = MergeShadowCheck::capturePreMerge(
            localDb.get(), remoteDb.get(), MergeShadowCheck::SyncMode::Auto, /*maxTotalAttachmentBytes=*/100);
        QVERIFY(pre.skipped);
        QVERIFY(!pre.valid);

        const auto res = MergeShadowCheck::runShadowCheck(pre, localDb.get(), remoteDb.get());
        QVERIFY(res.skipped);
        MergeShadowCheck::recordSyncResult(res);
        const auto stats = MergeShadowCheck::loadStats();
        QCOMPARE(stats.syncsChecked, quint64(0));
        QCOMPARE(stats.differences, quint64(0));
    }

    // 2. Strict int64 JSON parsing rejects fractional, out-of-range, negative, and non-numeric values.
    {
        QTemporaryDir tempDir;
        QVERIFY(tempDir.isValid());
        Config::createConfigFromFile(tempDir.filePath(QStringLiteral("keepassxc.ini")),
                                     tempDir.filePath(QStringLiteral("keepassxc-local.ini")));
        const auto cleanup = qScopeGuard([] { MergeShadowCheck::clearStats(); });

        const QStringList badSyncsValues = {
            QStringLiteral("{\"syncsChecked\":1.5}"),
            QStringLiteral("{\"syncsChecked\":9223372036854775808}"),
            QStringLiteral("{\"syncsChecked\":1e30}"),
            QStringLiteral("{\"syncsChecked\":-1}"),
            QStringLiteral("{\"syncsChecked\":\"5\"}"),
            QStringLiteral("{\"syncsChecked\":true}"),
        };
        for (const QString& json : badSyncsValues) {
            config()->set(Config::GUI_MergeShadowCheckStats, json);
            QCOMPARE(MergeShadowCheck::loadStats().syncsChecked, quint64(0));
        }
        config()->set(Config::GUI_MergeShadowCheckStats, QStringLiteral("{\"syncsChecked\":42}"));
        QCOMPARE(MergeShadowCheck::loadStats().syncsChecked, quint64(42));
    }
}

void TestMergeDifferential::testBatchingAcrossMaxInputBytes()
{
    auto localDb = createEmptySyncDb(2, -1);
    auto remoteDb = createEmptySyncDb(3, -1);

    for (uint32_t i = 1; i <= 12; ++i) {
        const QUuid uuid = deterministicEntryUuid(i);
        Entry* l = buildVariantEntry(uuid, static_cast<int>(i), 1766700000 + static_cast<qint64>(i));
        l->addHistoryItem(buildVariantEntry(uuid, static_cast<int>(i + 1), 1766699900 + static_cast<qint64>(i)));
        l->setGroup(localDb->rootGroup());

        Entry* r = buildVariantEntry(uuid, static_cast<int>(i + 2), 1766700000 + static_cast<qint64>(i));
        r->addHistoryItem(buildVariantEntry(uuid, static_cast<int>(i + 3), 1766699950 + static_cast<qint64>(i)));
        r->setGroup(remoteDb->rootGroup());
    }
    for (uint32_t i = 20; i <= 23; ++i) {
        localDb->addDeletedObject({deterministicEntryUuid(i), QDateTime::fromSecsSinceEpoch(1766700500 + i, Qt::UTC)});
    }

    const auto pre = MergeShadowCheck::capturePreMerge(localDb.get(), remoteDb.get());
    QVERIFY(pre.valid);

    const auto unbatched = MergeShadowCheck::planMerge(pre);
    QVERIFY(unbatched.ok());

    // Force small batch budget so the 16 IDs split across multiple Rust calls.
    const auto batched = MergeShadowCheck::planMerge(pre, /*maxRequestBytes=*/1200);
    QVERIFY(batched.ok());

    QCOMPARE(batched.effectiveLimits, unbatched.effectiveLimits);
    QCOMPARE(batched.localChanged, unbatched.localChanged);
    QCOMPARE(batched.remoteChanged, unbatched.remoteChanged);
    QCOMPARE(batched.losingEditsTrimmed, unbatched.losingEditsTrimmed);
    QCOMPARE(batched.deleted, unbatched.deleted);
    QCOMPARE(batched.entries.size(), unbatched.entries.size());
    for (int i = 0; i < unbatched.entries.size(); ++i) {
        const auto& a = unbatched.entries.at(i);
        const auto& b = batched.entries.at(i);
        QCOMPARE(b.id, a.id);
        QCOMPARE(b.current.time, a.current.time);
        QCOMPARE(b.current.digestHex, a.current.digestHex);
        QCOMPARE(b.current.size, a.current.size);
        QCOMPARE(b.history.size(), a.history.size());
        for (int h = 0; h < a.history.size(); ++h) {
            QCOMPARE(b.history.at(h).time, a.history.at(h).time);
            QCOMPARE(b.history.at(h).digestHex, a.history.at(h).digestHex);
            QCOMPARE(b.history.at(h).size, a.history.at(h).size);
        }
    }

    // Impossibly tiny budget where even a single ID cannot fit must return BadInput cleanly.
    const auto tooSmall = MergeShadowCheck::planMerge(pre, /*maxRequestBytes=*/100);
    QVERIFY(!tooSmall.ok());
    QCOMPARE(tooSmall.status, KeepasswmCore::Status::BadInput);
}

void TestMergeDifferential::testShadowStatsPersistenceAndPrivacy()
{
    QTemporaryDir tempDir;
    QVERIFY(tempDir.isValid());
    const QString roamingPath = tempDir.filePath(QStringLiteral("keepassxc.ini"));
    const QString localPath = tempDir.filePath(QStringLiteral("keepassxc-local.ini"));
    Config::createConfigFromFile(roamingPath, localPath);
    const auto cleanup = qScopeGuard([] { MergeShadowCheck::clearStats(); });

    MergeShadowCheck::clearStats();
    auto stats = MergeShadowCheck::loadStats();
    QCOMPARE(stats.syncsChecked, quint64(0));
    QCOMPARE(stats.differences, quint64(0));
    QCOMPARE(stats.losingEditsTrimmed, quint64(0));
    QCOMPARE(MergeShadowCheck::formatMergeCheckLine(stats), QStringLiteral("Merge check: 0 syncs, 0 differences"));
    QVERIFY(MergeShadowCheck::formatTrimmedEditsLine(stats.losingEditsTrimmed).isEmpty());

    // Record 1 matching sync with 2 trimmed losing edits.
    MergeShadowCheck::ShadowComparisonResult okRes;
    okRes.matched = true;
    okRes.losingEditsTrimmed = 2;
    MergeShadowCheck::recordSyncResult(okRes);

    stats = MergeShadowCheck::loadStats();
    QCOMPARE(stats.syncsChecked, quint64(1));
    QCOMPARE(stats.differences, quint64(0));
    QCOMPARE(stats.losingEditsTrimmed, quint64(2));
    QCOMPARE(MergeShadowCheck::formatMergeCheckLine(stats), QStringLiteral("Merge check: 1 sync, 0 differences"));
    QCOMPARE(MergeShadowCheck::formatTrimmedEditsLine(stats.losingEditsTrimmed),
             QStringLiteral("Trimmed losing edits: 2"));

    // Record 1 mismatch with both allowlisted and injected bogus/sensitive category key (must be stripped!).
    MergeShadowCheck::ShadowComparisonResult diffRes;
    diffRes.matched = false;
    diffRes.losingEditsTrimmed = 1;
    diffRes.categoryCounts.insert(QString::fromLatin1(MergeShadowCheck::CategoryHistoryMismatch), 1);
    diffRes.categoryCounts.insert(QStringLiteral("SECRET_TITLE_OR_UUID_12345"), 9);
    MergeShadowCheck::recordSyncResult(diffRes);

    stats = MergeShadowCheck::loadStats();
    QCOMPARE(stats.syncsChecked, quint64(2));
    QCOMPARE(stats.differences, quint64(1));
    QCOMPARE(stats.losingEditsTrimmed, quint64(3));
    QCOMPARE(stats.categoryCounts.value(QString::fromLatin1(MergeShadowCheck::CategoryHistoryMismatch)), quint64(1));
    QVERIFY(!stats.categoryCounts.contains(QStringLiteral("SECRET_TITLE_OR_UUID_12345")));
    QCOMPARE(MergeShadowCheck::formatMergeCheckLine(stats), QStringLiteral("Merge check: 2 syncs, 1 difference"));

    // Record 24 more mismatches to verify recentDiffs is strictly bounded to MaxRecentDiffs (20).
    for (int i = 0; i < 24; ++i) {
        MergeShadowCheck::ShadowComparisonResult extraDiff;
        extraDiff.matched = false;
        extraDiff.categoryCounts.insert(QString::fromLatin1(MergeShadowCheck::CategoryDeletionMismatch), 1);
        MergeShadowCheck::recordSyncResult(extraDiff);
    }
    stats = MergeShadowCheck::loadStats();
    QCOMPARE(stats.syncsChecked, quint64(26));
    QCOMPARE(stats.differences, quint64(25));
    QCOMPARE(stats.recentDiffs.size(), MergeShadowCheck::MaxRecentDiffs);
    QCOMPARE(stats.recentDiffs.last().seq, quint64(26));

    // Verify stored strictly in keepassxc-local.ini, never in roaming keepassxc.ini, and zero sensitive strings.
    QFile localFile(localPath);
    QVERIFY(localFile.open(QIODevice::ReadOnly));
    const QString localContents = QString::fromUtf8(localFile.readAll());
    QVERIFY(localContents.contains(QStringLiteral("MergeShadowCheckStats")));
    QVERIFY(localContents.contains(QStringLiteral("MergeLosingEditsTrimmed")));
    QVERIFY(!localContents.contains(QStringLiteral("SECRET_TITLE_OR_UUID_12345")));

    QFile roamingFile(roamingPath);
    if (roamingFile.open(QIODevice::ReadOnly)) {
        const QString roamingContents = QString::fromUtf8(roamingFile.readAll());
        QVERIFY(!roamingContents.contains(QStringLiteral("MergeShadowCheckStats")));
        QVERIFY(!roamingContents.contains(QStringLiteral("MergeLosingEditsTrimmed")));
    }

    // Corrupt local JSON recovers safely without crashing.
    config()->set(Config::GUI_MergeShadowCheckStats, QStringLiteral("{broken json"));
    const auto recovered = MergeShadowCheck::loadStats();
    QCOMPARE(recovered.syncsChecked, quint64(0));
    QCOMPARE(recovered.differences, quint64(0));
    QCOMPARE(recovered.losingEditsTrimmed, quint64(3));
}

void TestMergeDifferential::testShouldRecordSyncResultSkipsIdenticalNoOp()
{
    constexpr qint64 BaseTime = 1766700000;
    const QUuid entryUuid = deterministicEntryUuid(7001);

    // 1. Identical local and remote DBs -> planChanged == false, matched == true -> shouldRecordSyncResult == false.
    {
        auto localDb = createEmptySyncDb(10, 6291456);
        auto remoteDb = createEmptySyncDb(10, 6291456);
        buildVariantEntry(entryUuid, 1, BaseTime)->setGroup(localDb->rootGroup());
        buildVariantEntry(entryUuid, 1, BaseTime)->setGroup(remoteDb->rootGroup());

        const auto pre =
            MergeShadowCheck::capturePreMerge(localDb.get(), remoteDb.get(), MergeShadowCheck::SyncMode::Synchronize);
        QVERIFY(pre.valid);
        Merger localToRemote(localDb.get(), remoteDb.get());
        Merger remoteToLocal(remoteDb.get(), localDb.get());
        localToRemote.setSyncMerge(true);
        remoteToLocal.setSyncMerge(true);
        const auto remoteChanges = localToRemote.merge();
        const auto localChanges = remoteToLocal.merge();
        QVERIFY(remoteChanges.isEmpty());
        QVERIFY(localChanges.isEmpty());

        const auto res = MergeShadowCheck::runShadowCheck(pre, localDb.get(), remoteDb.get());
        QVERIFY(res.matched);
        QVERIFY(!res.coreError);
        QVERIFY(!res.skipped);
        QVERIFY(!res.planChanged);
        QCOMPARE(res.losingEditsTrimmed, quint64(0));
        QVERIFY(!MergeShadowCheck::shouldRecordSyncResult(res, false));
        // Even if Rust had no entry diff (e.g. group/metadata-only change), mergerChanged == true must still record.
        QVERIFY(MergeShadowCheck::shouldRecordSyncResult(res, true));
    }

    // 2. Real change on one side -> planChanged == true -> shouldRecordSyncResult == true.
    {
        auto localDb = createEmptySyncDb(10, 6291456);
        auto remoteDb = createEmptySyncDb(10, 6291456);
        buildVariantEntry(entryUuid, 1, BaseTime)->setGroup(localDb->rootGroup());
        buildVariantEntry(entryUuid, 2, BaseTime + 30)->setGroup(remoteDb->rootGroup());

        const auto pre =
            MergeShadowCheck::capturePreMerge(localDb.get(), remoteDb.get(), MergeShadowCheck::SyncMode::Synchronize);
        QVERIFY(pre.valid);
        Merger localToRemote(localDb.get(), remoteDb.get());
        Merger remoteToLocal(remoteDb.get(), localDb.get());
        localToRemote.setSyncMerge(true);
        remoteToLocal.setSyncMerge(true);
        const auto remoteChanges = localToRemote.merge();
        const auto localChanges = remoteToLocal.merge();
        QVERIFY(!localChanges.isEmpty());

        const auto res = MergeShadowCheck::runShadowCheck(pre, localDb.get(), remoteDb.get());
        QVERIFY(res.matched);
        QVERIFY(res.planChanged);
        QVERIFY(MergeShadowCheck::shouldRecordSyncResult(res, !localChanges.isEmpty() || !remoteChanges.isEmpty()));
    }

    // 3. Mismatch or coreError must ALWAYS be recorded even if C++ Merger claimed no changes; skipped never records.
    MergeShadowCheck::ShadowComparisonResult mismatchRes;
    mismatchRes.matched = false;
    mismatchRes.categoryCounts.insert(QString::fromLatin1(MergeShadowCheck::CategoryChangesMismatch), 1);
    QVERIFY(MergeShadowCheck::shouldRecordSyncResult(mismatchRes, false));

    MergeShadowCheck::ShadowComparisonResult errorRes;
    errorRes.matched = false;
    errorRes.coreError = true;
    QVERIFY(MergeShadowCheck::shouldRecordSyncResult(errorRes, false));

    MergeShadowCheck::ShadowComparisonResult skippedRes;
    skippedRes.skipped = true;
    QVERIFY(!MergeShadowCheck::shouldRecordSyncResult(skippedRes, true));
}

void TestMergeDifferential::testPerformanceBenchmark1000x10()
{
    constexpr int NumEntries = 1000;
    constexpr int HistoryPerSide = 9; // 1 current + 9 history = 10 revisions per entry per side
    constexpr qint64 BaseTime = 1766700000;

    auto localDb = createEmptySyncDb(10, 6291456);
    auto remoteDb = createEmptySyncDb(10, 6291456);

    for (int i = 0; i < NumEntries; ++i) {
        const QUuid uuid = deterministicEntryUuid(static_cast<uint32_t>(i + 1));
        Entry* l = buildVariantEntry(uuid, i % 8, BaseTime + 100 + (i % 5));
        Entry* r = buildVariantEntry(uuid, (i + 1) % 8, BaseTime + 100 + ((i + 1) % 5));
        for (int h = 0; h < HistoryPerSide; ++h) {
            l->addHistoryItem(buildVariantEntry(uuid, (i + h + 2) % 8, BaseTime + h * 10));
            r->addHistoryItem(buildVariantEntry(uuid, (i + h + 3) % 8, BaseTime + h * 10 + (h % 2)));
        }
        l->setGroup(localDb->rootGroup());
        r->setGroup(remoteDb->rootGroup());
    }

    QElapsedTimer captureTimer;
    captureTimer.start();
    const auto pre = MergeShadowCheck::capturePreMerge(localDb.get(), remoteDb.get());
    const qint64 captureMs = captureTimer.elapsed();
    QVERIFY(pre.valid);

    const QJsonObject fullInput = MergeShadowCheck::buildMergePlanInput(pre, [&]() {
        QStringList ids;
        ids.reserve(pre.localEntries.size());
        for (auto it = pre.localEntries.constBegin(); it != pre.localEntries.constEnd(); ++it) {
            ids.append(it.key());
        }
        return ids;
    }());
    QJsonObject envelope;
    envelope.insert(QStringLiteral("op"), QStringLiteral("merge.plan"));
    envelope.insert(QStringLiteral("rules"), static_cast<qint64>(KeepasswmCore::MergePlanRulesVersion));
    envelope.insert(QStringLiteral("input"), fullInput);
    const QByteArray requestUtf8 = QJsonDocument(envelope).toJson(QJsonDocument::Compact);

    QElapsedTimer rustOnlyTimer;
    rustOnlyTimer.start();
    const auto rawRes = KeepasswmCore::callRaw(requestUtf8);
    const qint64 rustOnlyUs = rustOnlyTimer.nsecsElapsed() / 1000;
    QVERIFY2(rawRes.ok(), qPrintable(rawRes.errorMessage));

    const auto plan = MergeShadowCheck::planMerge(pre);
    QVERIFY(plan.ok());
    QCOMPARE(plan.entries.size(), NumEntries);

    const double rustOnlyMs = static_cast<double>(rustOnlyUs) / 1000.0;
    const double roundTripMs = static_cast<double>(plan.rustElapsedUs) / 1000.0;
    qInfo().noquote() << QStringLiteral(
                             "Benchmark (1,000 entries x 10 revisions/side, %1 KB JSON): rust_ffi=%2 ms (%3 us), "
                             "full_planMerge=%4 ms, capture=%5 ms")
                             .arg(requestUtf8.size() / 1024)
                             .arg(rustOnlyMs, 0, 'f', 2)
                             .arg(rustOnlyUs)
                             .arg(roundTripMs, 0, 'f', 2)
                             .arg(captureMs);

    // CI-safe regression bound (avoids noisy shared-runner flakes while catching pathological blowups).
    QVERIFY2(rustOnlyUs < 2000000,
             qPrintable(QStringLiteral("Rust merge.plan exceeded sanity cap: %1 ms").arg(rustOnlyMs, 0, 'f', 2)));
}

QTEST_GUILESS_MAIN(TestMergeDifferential)
#include "TestMergeDifferential.moc"
