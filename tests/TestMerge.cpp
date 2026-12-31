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

#include "TestMerge.h"
#include "mock/MockClock.h"

#include "core/CustomData.h"
#include "core/Merger.h"
#include "core/Metadata.h"
#include "crypto/Crypto.h"
#include "crypto/kdf/Kdf.h"
#include "format/KdbxXmlReader.h"
#include "format/KeePass2.h"
#include "format/KeePass2Reader.h"
#include "format/KeePass2Writer.h"
#include "keys/CompositeKey.h"
#include "keys/PasswordKey.h"

#include <QBuffer>
#include <QCryptographicHash>
#include <QJsonDocument>
#include <QJsonObject>
#include <QRandomGenerator>
#include <QSignalSpy>
#include <QTest>

#include <cstring>

QTEST_GUILESS_MAIN(TestMerge)

namespace
{
    MockClock* m_clock = nullptr;
} // namespace

void TestMerge::initTestCase()
{
    qRegisterMetaType<Entry*>("Entry*");
    qRegisterMetaType<Group*>("Group*");
    QVERIFY(Crypto::init());
    QLocale::setDefault(QLocale::c());
}

void TestMerge::init()
{
    Q_ASSERT(m_clock == nullptr);
    m_clock = new MockClock(2010, 5, 5, 10, 30, 10);
    MockClock::setup(m_clock);
}

void TestMerge::cleanup()
{
    MockClock::teardown();
    m_clock = nullptr;
}

/**
 * Merge an existing database into a new one.
 * All the entries of the existing should end
 * up in the new one.
 */
void TestMerge::testMergeIntoNew()
{
    QScopedPointer<Database> dbSource(createTestDatabase());
    QScopedPointer<Database> dbDestination(new Database());

    Merger merger(dbSource.data(), dbDestination.data());
    merger.merge();

    QCOMPARE(dbDestination->rootGroup()->children().size(), 2);
    QCOMPARE(dbDestination->rootGroup()->children().at(0)->entries().size(), 2);
    // Test for retention of history
    QCOMPARE(dbDestination->rootGroup()->children().at(0)->entries().at(0)->historyItems().isEmpty(), false);
}

/**
 * Merging when no changes occurred should not
 * have any side effect.
 */
void TestMerge::testMergeNoChanges()
{
    QScopedPointer<Database> dbDestination(createTestDatabase());
    QScopedPointer<Database> dbSource(
        createTestDatabaseStructureClone(dbDestination.data(), Entry::CloneNoFlags, Group::CloneIncludeEntries));

    QCOMPARE(dbDestination->rootGroup()->entriesRecursive().size(), 2);
    QCOMPARE(dbSource->rootGroup()->entriesRecursive().size(), 2);

    m_clock->advanceSecond(1);

    Merger merger1(dbSource.data(), dbDestination.data());
    auto changes = merger1.merge();

    QVERIFY(changes.isEmpty());
    QCOMPARE(dbDestination->rootGroup()->entriesRecursive().size(), 2);
    QCOMPARE(dbSource->rootGroup()->entriesRecursive().size(), 2);

    m_clock->advanceSecond(1);

    Merger merger2(dbSource.data(), dbDestination.data());
    changes = merger2.merge();

    QVERIFY(changes.isEmpty());
    QCOMPARE(dbDestination->rootGroup()->entriesRecursive().size(), 2);
    QCOMPARE(dbSource->rootGroup()->entriesRecursive().size(), 2);
}

/**
 * Merging without database custom data (used by imports and KeeShare)
 */
void TestMerge::testMergeCustomData()
{
    QScopedPointer<Database> dbDestination(createTestDatabase());
    QScopedPointer<Database> dbSource(
        createTestDatabaseStructureClone(dbDestination.data(), Entry::CloneNoFlags, Group::CloneIncludeEntries));

    QCOMPARE(dbDestination->rootGroup()->entriesRecursive().size(), 2);
    QCOMPARE(dbSource->rootGroup()->entriesRecursive().size(), 2);

    dbDestination->metadata()->customData()->set("TEST_CUSTOM_DATA", "OLD TESTING");

    m_clock->advanceSecond(1);

    dbSource->metadata()->customData()->set("TEST_CUSTOM_DATA", "TESTING");

    // First check that the custom data is not merged when skipped
    Merger merger1(dbSource.data(), dbDestination.data());
    merger1.setSkipDatabaseCustomData(true);
    auto changes = merger1.merge();

    QVERIFY(changes.isEmpty());
    QCOMPARE(dbDestination->metadata()->customData()->value("TEST_CUSTOM_DATA"), QString("OLD TESTING"));

    // Second check that the custom data is merged otherwise
    Merger merger2(dbSource.data(), dbDestination.data());
    changes = merger2.merge();

    QCOMPARE(changes.size(), 1);
    QCOMPARE(dbDestination->metadata()->customData()->value("TEST_CUSTOM_DATA"), QString("TESTING"));
}

/**
 * If the entry is updated in the source database, the update
 * should propagate in the destination database.
 */
void TestMerge::testResolveConflictNewer()
{
    QScopedPointer<Database> dbDestination(createTestDatabase());
    QScopedPointer<Database> dbSource(
        createTestDatabaseStructureClone(dbDestination.data(), Entry::CloneNoFlags, Group::CloneIncludeEntries));

    // sanity check
    QPointer<Group> groupSourceInitial = dbSource->rootGroup()->findChildByName("group1");
    QVERIFY(groupSourceInitial != nullptr);
    QCOMPARE(groupSourceInitial->entries().size(), 2);

    QPointer<Group> groupDestinationInitial = dbSource->rootGroup()->findChildByName("group1");
    QVERIFY(groupDestinationInitial != nullptr);
    QCOMPARE(groupDestinationInitial->entries().size(), 2);

    QPointer<Entry> entrySourceInitial = dbSource->rootGroup()->findEntryByPath("entry1");
    QVERIFY(entrySourceInitial != nullptr);
    QVERIFY(entrySourceInitial->group() == groupSourceInitial);

    const TimeInfo entrySourceInitialTimeInfo = entrySourceInitial->timeInfo();
    const TimeInfo groupSourceInitialTimeInfo = groupSourceInitial->timeInfo();
    const TimeInfo groupDestinationInitialTimeInfo = groupDestinationInitial->timeInfo();

    // Make sure the two changes have a different timestamp.
    m_clock->advanceSecond(1);
    // make this entry newer than in destination db
    entrySourceInitial->beginUpdate();
    entrySourceInitial->setPassword("password");
    entrySourceInitial->endUpdate();

    const TimeInfo entrySourceUpdatedTimeInfo = entrySourceInitial->timeInfo();
    const TimeInfo groupSourceUpdatedTimeInfo = groupSourceInitial->timeInfo();

    QVERIFY(entrySourceInitialTimeInfo != entrySourceUpdatedTimeInfo);
    QVERIFY(groupSourceInitialTimeInfo == groupSourceUpdatedTimeInfo);
    QVERIFY(groupSourceInitialTimeInfo == groupDestinationInitialTimeInfo);

    // Make sure the merge changes have a different timestamp.
    m_clock->advanceSecond(1);

    Merger merger(dbSource.data(), dbDestination.data());
    merger.merge();

    // sanity check
    QPointer<Group> groupDestinationMerged = dbDestination->rootGroup()->findChildByName("group1");
    QVERIFY(groupDestinationMerged != nullptr);
    QCOMPARE(groupDestinationMerged->entries().size(), 2);
    QCOMPARE(groupDestinationMerged->timeInfo(), groupDestinationInitialTimeInfo);

    QPointer<Entry> entryDestinationMerged = dbDestination->rootGroup()->findEntryByPath("entry1");
    QVERIFY(entryDestinationMerged != nullptr);
    QVERIFY(entryDestinationMerged->group() != nullptr);
    QCOMPARE(entryDestinationMerged->password(), QString("password"));
    QCOMPARE(entryDestinationMerged->timeInfo(), entrySourceUpdatedTimeInfo);

    // When updating an entry, it should not end up in the
    // deleted objects.
    for (DeletedObject deletedObject : dbDestination->deletedObjects()) {
        QVERIFY(deletedObject.uuid != entryDestinationMerged->uuid());
    }
}

/**
 * If the entry is updated in the source database, and the
 * destination database after, the entry should remain the
 * same.
 */
void TestMerge::testResolveConflictExisting()
{
    QScopedPointer<Database> dbDestination(createTestDatabase());
    QScopedPointer<Database> dbSource(
        createTestDatabaseStructureClone(dbDestination.data(), Entry::CloneNoFlags, Group::CloneIncludeEntries));

    // sanity check
    QPointer<Group> groupSourceInitial = dbSource->rootGroup()->findChildByName("group1");
    QVERIFY(groupSourceInitial != nullptr);
    QCOMPARE(groupSourceInitial->entries().size(), 2);

    QPointer<Group> groupDestinationInitial = dbDestination->rootGroup()->findChildByName("group1");
    QVERIFY(groupDestinationInitial != nullptr);
    QCOMPARE(groupSourceInitial->entries().size(), 2);

    QPointer<Entry> entrySourceInitial = dbSource->rootGroup()->findEntryByPath("entry1");
    QVERIFY(entrySourceInitial != nullptr);
    QVERIFY(entrySourceInitial->group() == groupSourceInitial);

    const TimeInfo entrySourceInitialTimeInfo = entrySourceInitial->timeInfo();
    const TimeInfo groupSourceInitialTimeInfo = groupSourceInitial->timeInfo();
    const TimeInfo groupDestinationInitialTimeInfo = groupDestinationInitial->timeInfo();

    // Make sure the two changes have a different timestamp.
    m_clock->advanceSecond(1);
    // make this entry older than in destination db
    entrySourceInitial->beginUpdate();
    entrySourceInitial->setPassword("password1");
    entrySourceInitial->endUpdate();

    const TimeInfo entrySourceUpdatedOlderTimeInfo = entrySourceInitial->timeInfo();
    const TimeInfo groupSourceUpdatedOlderTimeInfo = groupSourceInitial->timeInfo();

    QPointer<Group> groupDestinationUpdated = dbDestination->rootGroup()->findChildByName("group1");
    QVERIFY(groupDestinationUpdated != nullptr);
    QCOMPARE(groupDestinationUpdated->entries().size(), 2);
    QPointer<Entry> entryDestinationUpdated = dbDestination->rootGroup()->findEntryByPath("entry1");
    QVERIFY(entryDestinationUpdated != nullptr);
    QVERIFY(entryDestinationUpdated->group() == groupDestinationUpdated);

    // Make sure the two changes have a different timestamp.
    m_clock->advanceSecond(1);
    // make this entry newer than in source db
    entryDestinationUpdated->beginUpdate();
    entryDestinationUpdated->setPassword("password2");
    entryDestinationUpdated->endUpdate();

    const TimeInfo entryDestinationUpdatedNewerTimeInfo = entryDestinationUpdated->timeInfo();
    const TimeInfo groupDestinationUpdatedNewerTimeInfo = groupDestinationUpdated->timeInfo();
    QVERIFY(entrySourceUpdatedOlderTimeInfo != entrySourceInitialTimeInfo);
    QVERIFY(entrySourceUpdatedOlderTimeInfo != entryDestinationUpdatedNewerTimeInfo);
    QVERIFY(groupSourceInitialTimeInfo == groupSourceUpdatedOlderTimeInfo);
    QVERIFY(groupDestinationInitialTimeInfo == groupDestinationUpdatedNewerTimeInfo);
    QVERIFY(groupSourceInitialTimeInfo == groupDestinationInitialTimeInfo);

    // Make sure the merge changes have a different timestamp.
    m_clock->advanceSecond(1);

    Merger merger(dbSource.data(), dbDestination.data());
    merger.merge();

    // sanity check
    QPointer<Group> groupDestinationMerged = dbDestination->rootGroup()->findChildByName("group1");
    QVERIFY(groupDestinationMerged != nullptr);
    QCOMPARE(groupDestinationMerged->entries().size(), 2);
    QCOMPARE(groupDestinationMerged->timeInfo(), groupDestinationUpdatedNewerTimeInfo);

    QPointer<Entry> entryDestinationMerged = dbDestination->rootGroup()->findEntryByPath("entry1");
    QVERIFY(entryDestinationMerged != nullptr);
    QCOMPARE(entryDestinationMerged->password(), QString("password2"));
    QCOMPARE(entryDestinationMerged->timeInfo(), entryDestinationUpdatedNewerTimeInfo);

    // When updating an entry, it should not end up in the
    // deleted objects.
    for (DeletedObject deletedObject : dbDestination->deletedObjects()) {
        QVERIFY(deletedObject.uuid != entryDestinationMerged->uuid());
    }
}

void TestMerge::testResolveConflictTemplate(
    int mergeMode,
    std::function<void(Database*, const QMap<const char*, QDateTime>&)> verification)
{
    QMap<const char*, QDateTime> timestamps;
    timestamps["initialTime"] = m_clock->currentDateTimeUtc();
    QScopedPointer<Database> dbDestination(createTestDatabase());

    auto deletedEntry1 = new Entry();
    deletedEntry1->setUuid(QUuid::createUuid());

    deletedEntry1->beginUpdate();
    deletedEntry1->setGroup(dbDestination->rootGroup());
    deletedEntry1->setTitle("deletedDestination");
    deletedEntry1->endUpdate();

    auto deletedEntry2 = new Entry();
    deletedEntry2->setUuid(QUuid::createUuid());

    deletedEntry2->beginUpdate();
    deletedEntry2->setGroup(dbDestination->rootGroup());
    deletedEntry2->setTitle("deletedSource");
    deletedEntry2->endUpdate();

    QScopedPointer<Database> dbSource(
        createTestDatabaseStructureClone(dbDestination.data(), Entry::CloneIncludeHistory, Group::CloneIncludeEntries));

    timestamps["oldestCommonHistoryTime"] = m_clock->currentDateTimeUtc();

    // sanity check
    QCOMPARE(dbDestination->rootGroup()->children().at(0)->entries().size(), 2);
    QCOMPARE(dbDestination->rootGroup()->children().at(0)->entries().at(0)->historyItems().count(), 1);
    QCOMPARE(dbDestination->rootGroup()->children().at(0)->entries().at(1)->historyItems().count(), 1);
    QCOMPARE(dbSource->rootGroup()->children().at(0)->entries().size(), 2);
    QCOMPARE(dbSource->rootGroup()->children().at(0)->entries().at(0)->historyItems().count(), 1);
    QCOMPARE(dbSource->rootGroup()->children().at(0)->entries().at(1)->historyItems().count(), 1);

    // simulate some work in the dbs (manipulate the history)
    QPointer<Entry> destinationEntry1 = dbDestination->rootGroup()->children().at(0)->entries().at(0);
    QPointer<Entry> destinationEntry2 = dbDestination->rootGroup()->children().at(0)->entries().at(1);
    QPointer<Entry> sourceEntry1 = dbSource->rootGroup()->children().at(0)->entries().at(0);
    QPointer<Entry> sourceEntry2 = dbSource->rootGroup()->children().at(0)->entries().at(1);

    timestamps["newestCommonHistoryTime"] = m_clock->advanceMinute(1);

    destinationEntry1->beginUpdate();
    destinationEntry1->setNotes("1 Common");
    destinationEntry1->endUpdate();
    destinationEntry2->beginUpdate();
    destinationEntry2->setNotes("1 Common");
    destinationEntry2->endUpdate();
    sourceEntry1->beginUpdate();
    sourceEntry1->setNotes("1 Common");
    sourceEntry1->endUpdate();
    sourceEntry2->beginUpdate();
    sourceEntry2->setNotes("1 Common");
    sourceEntry2->endUpdate();

    timestamps["oldestDivergingHistoryTime"] = m_clock->advanceSecond(1);

    destinationEntry2->beginUpdate();
    destinationEntry2->setNotes("2 Destination");
    destinationEntry2->endUpdate();
    sourceEntry1->beginUpdate();
    sourceEntry1->setNotes("2 Source");
    sourceEntry1->endUpdate();

    timestamps["newestDivergingHistoryTime"] = m_clock->advanceHour(1);

    destinationEntry1->beginUpdate();
    destinationEntry1->setNotes("3 Destination");
    destinationEntry1->endUpdate();
    sourceEntry2->beginUpdate();
    sourceEntry2->setNotes("3 Source");
    sourceEntry2->endUpdate();

    // sanity check
    QCOMPARE(dbDestination->rootGroup()->children().at(0)->entries().at(0)->historyItems().count(), 3);
    QCOMPARE(dbDestination->rootGroup()->children().at(0)->entries().at(1)->historyItems().count(), 3);
    QCOMPARE(dbSource->rootGroup()->children().at(0)->entries().at(0)->historyItems().count(), 3);
    QCOMPARE(dbSource->rootGroup()->children().at(0)->entries().at(1)->historyItems().count(), 3);

    m_clock->advanceMinute(1);

    QPointer<Entry> deletedEntryDestination = dbDestination->rootGroup()->findEntryByPath("deletedDestination");
    dbDestination->recycleEntry(deletedEntryDestination);
    QPointer<Entry> deletedEntrySource = dbSource->rootGroup()->findEntryByPath("deletedSource");
    dbSource->recycleEntry(deletedEntrySource);

    m_clock->advanceMinute(1);

    auto destinationEntrySingle = new Entry();
    destinationEntrySingle->setUuid(QUuid::createUuid());

    destinationEntrySingle->beginUpdate();
    destinationEntrySingle->setGroup(dbDestination->rootGroup()->children().at(1));
    destinationEntrySingle->setTitle("entryDestination");
    destinationEntrySingle->endUpdate();

    auto sourceEntrySingle = new Entry();
    sourceEntrySingle->setUuid(QUuid::createUuid());

    sourceEntrySingle->beginUpdate();
    sourceEntrySingle->setGroup(dbSource->rootGroup()->children().at(1));
    sourceEntrySingle->setTitle("entrySource");
    sourceEntrySingle->endUpdate();

    dbDestination->rootGroup()->setMergeMode(static_cast<Group::MergeMode>(mergeMode));

    // Make sure the merge changes have a different timestamp.
    timestamps["mergeTime"] = m_clock->advanceSecond(1);

    Merger merger(dbSource.data(), dbDestination.data());
    merger.merge();

    QPointer<Group> mergedRootGroup = dbDestination->rootGroup();
    QCOMPARE(mergedRootGroup->entries().size(), 0);
    // Both databases contain their own generated recycleBin - just one is considered a real recycleBin, the other
    // exists as normal group, therefore only one entry is considered deleted
    QCOMPARE(dbDestination->metadata()->recycleBin()->entries().size(), 1);
    QPointer<Group> mergedGroup1 = mergedRootGroup->children().at(0);
    QPointer<Group> mergedGroup2 = mergedRootGroup->children().at(1);
    QVERIFY(mergedGroup1);
    QVERIFY(mergedGroup2);
    QCOMPARE(mergedGroup2->entries().size(), 2);
    QVERIFY(mergedGroup1->entries().at(0));
    QVERIFY(mergedGroup1->entries().at(1));

    verification(dbDestination.data(), timestamps);

    QVERIFY(dbDestination->rootGroup()->findEntryByPath("entryDestination"));
    QVERIFY(dbDestination->rootGroup()->findEntryByPath("entrySource"));
}

void TestMerge::testDeletionConflictTemplate(int mergeMode,
                                             std::function<void(Database*, const QMap<QString, QUuid>&)> verification)
{
    QMap<QString, QUuid> identifiers;
    m_clock->currentDateTimeUtc();
    QScopedPointer<Database> dbDestination(createTestDatabase());

    // scenarios:
    //   entry directly deleted in source before updated in target
    //   entry directly deleted in source after updated in target
    //   entry directly deleted in target before updated in source
    //   entry directly deleted in target after updated in source

    //   entry indirectly deleted in source before updated in target
    //   entry indirectly deleted in source after updated in target
    //   entry indirectly deleted in target before updated in source
    //   entry indirectly deleted in target after updated in source

    auto createGroup = [&](const char* name, Group* parent) {
        auto group = new Group();
        group->setUuid(QUuid::createUuid());
        group->setName(name);
        group->setParent(parent, 0);
        identifiers[group->name()] = group->uuid();
        return group;
    };
    auto createEntry = [&](const char* title, Group* parent) {
        auto entry = new Entry();
        entry->setUuid(QUuid::createUuid());
        entry->setTitle(title);
        entry->setGroup(parent);
        identifiers[entry->title()] = entry->uuid();
        return entry;
    };
    auto changeEntry = [](Entry* entry) {
        entry->beginUpdate();
        entry->setNotes("Change");
        entry->endUpdate();
    };

    Group* directlyDeletedEntryGroup = createGroup("DirectlyDeletedEntries", dbDestination->rootGroup());
    createEntry("EntryDeletedInSourceBeforeChangedInTarget", directlyDeletedEntryGroup);
    createEntry("EntryDeletedInSourceAfterChangedInTarget", directlyDeletedEntryGroup);
    createEntry("EntryDeletedInTargetBeforeChangedInSource", directlyDeletedEntryGroup);
    createEntry("EntryDeletedInTargetAfterChangedInSource", directlyDeletedEntryGroup);

    Group* groupDeletedInSourceBeforeEntryUpdatedInTarget =
        createGroup("GroupDeletedInSourceBeforeEntryUpdatedInTarget", dbDestination->rootGroup());
    createEntry("EntryDeletedInSourceBeforeEntryUpdatedInTarget", groupDeletedInSourceBeforeEntryUpdatedInTarget);

    Group* groupDeletedInSourceAfterEntryUpdatedInTarget =
        createGroup("GroupDeletedInSourceAfterEntryUpdatedInTarget", dbDestination->rootGroup());
    createEntry("EntryDeletedInSourceAfterEntryUpdatedInTarget", groupDeletedInSourceAfterEntryUpdatedInTarget);

    Group* groupDeletedInTargetBeforeEntryUpdatedInSource =
        createGroup("GroupDeletedInTargetBeforeEntryUpdatedInSource", dbDestination->rootGroup());
    createEntry("EntryDeletedInTargetBeforeEntryUpdatedInSource", groupDeletedInTargetBeforeEntryUpdatedInSource);

    Group* groupDeletedInTargetAfterEntryUpdatedInSource =
        createGroup("GroupDeletedInTargetAfterEntryUpdatedInSource", dbDestination->rootGroup());
    createEntry("EntryDeletedInTargetAfterEntryUpdatedInSource", groupDeletedInTargetAfterEntryUpdatedInSource);

    QScopedPointer<Database> dbSource(
        createTestDatabaseStructureClone(dbDestination.data(), Entry::CloneIncludeHistory, Group::CloneIncludeEntries));

    QPointer<Entry> sourceEntryDeletedInSourceBeforeChangedInTarget =
        dbSource->rootGroup()->findEntryByUuid(identifiers["EntryDeletedInSourceBeforeChangedInTarget"]);
    QPointer<Entry> targetEntryDeletedInSourceBeforeChangedInTarget =
        dbDestination->rootGroup()->findEntryByUuid(identifiers["EntryDeletedInSourceBeforeChangedInTarget"]);

    QPointer<Entry> sourceEntryDeletedInSourceAfterChangedInTarget =
        dbSource->rootGroup()->findEntryByUuid(identifiers["EntryDeletedInSourceAfterChangedInTarget"]);
    QPointer<Entry> targetEntryDeletedInSourceAfterChangedInTarget =
        dbDestination->rootGroup()->findEntryByUuid(identifiers["EntryDeletedInSourceAfterChangedInTarget"]);

    QPointer<Entry> sourceEntryDeletedInTargetBeforeChangedInSource =
        dbSource->rootGroup()->findEntryByUuid(identifiers["EntryDeletedInTargetBeforeChangedInSource"]);
    QPointer<Entry> targetEntryDeletedInTargetBeforeChangedInSource =
        dbDestination->rootGroup()->findEntryByUuid(identifiers["EntryDeletedInTargetBeforeChangedInSource"]);

    QPointer<Entry> sourceEntryDeletedInTargetAfterChangedInSource =
        dbSource->rootGroup()->findEntryByUuid(identifiers["EntryDeletedInTargetAfterChangedInSource"]);
    QPointer<Entry> targetEntryDeletedInTargetAfterChangedInSource =
        dbDestination->rootGroup()->findEntryByUuid(identifiers["EntryDeletedInTargetAfterChangedInSource"]);

    QPointer<Group> sourceGroupDeletedInSourceBeforeEntryUpdatedInTarget =
        dbSource->rootGroup()->findGroupByUuid(identifiers["GroupDeletedInSourceBeforeEntryUpdatedInTarget"]);
    QPointer<Entry> targetEntryDeletedInSourceBeforeEntryUpdatedInTarget =
        dbDestination->rootGroup()->findEntryByUuid(identifiers["EntryDeletedInSourceBeforeEntryUpdatedInTarget"]);

    QPointer<Group> sourceGroupDeletedInSourceAfterEntryUpdatedInTarget =
        dbSource->rootGroup()->findGroupByUuid(identifiers["GroupDeletedInSourceAfterEntryUpdatedInTarget"]);
    QPointer<Entry> targetEntryDeletedInSourceAfterEntryUpdatedInTarget =
        dbDestination->rootGroup()->findEntryByUuid(identifiers["EntryDeletedInSourceAfterEntryUpdatedInTarget"]);

    QPointer<Group> targetGroupDeletedInTargetBeforeEntryUpdatedInSource =
        dbDestination->rootGroup()->findGroupByUuid(identifiers["GroupDeletedInTargetBeforeEntryUpdatedInSource"]);
    QPointer<Entry> sourceEntryDeletedInTargetBeforeEntryUpdatedInSource =
        dbSource->rootGroup()->findEntryByUuid(identifiers["EntryDeletedInTargetBeforeEntryUpdatedInSource"]);

    QPointer<Group> targetGroupDeletedInTargetAfterEntryUpdatedInSource =
        dbDestination->rootGroup()->findGroupByUuid(identifiers["GroupDeletedInTargetAfterEntryUpdatedInSource"]);
    QPointer<Entry> sourceEntryDeletedInTargetAfterEntryUpdatedInSource =
        dbSource->rootGroup()->findEntryByUuid(identifiers["EntryDeletedInTargetAfterEntryUpdatedInSource"]);

    // simulate some work in the dbs (manipulate the history)
    m_clock->advanceMinute(1);

    delete sourceEntryDeletedInSourceBeforeChangedInTarget.data();
    changeEntry(targetEntryDeletedInSourceAfterChangedInTarget);
    delete targetEntryDeletedInTargetBeforeChangedInSource.data();
    changeEntry(sourceEntryDeletedInTargetAfterChangedInSource);

    delete sourceGroupDeletedInSourceBeforeEntryUpdatedInTarget.data();
    changeEntry(targetEntryDeletedInSourceAfterEntryUpdatedInTarget);
    delete targetGroupDeletedInTargetBeforeEntryUpdatedInSource.data();
    changeEntry(sourceEntryDeletedInTargetAfterEntryUpdatedInSource);

    m_clock->advanceMinute(1);

    changeEntry(targetEntryDeletedInSourceBeforeChangedInTarget);
    delete sourceEntryDeletedInSourceAfterChangedInTarget.data();
    changeEntry(sourceEntryDeletedInTargetBeforeChangedInSource);
    delete targetEntryDeletedInTargetAfterChangedInSource.data();

    changeEntry(targetEntryDeletedInSourceBeforeEntryUpdatedInTarget);
    delete sourceGroupDeletedInSourceAfterEntryUpdatedInTarget.data();
    changeEntry(sourceEntryDeletedInTargetBeforeEntryUpdatedInSource);
    delete targetGroupDeletedInTargetAfterEntryUpdatedInSource.data();
    m_clock->advanceMinute(1);

    dbDestination->rootGroup()->setMergeMode(static_cast<Group::MergeMode>(mergeMode));

    Merger merger(dbSource.data(), dbDestination.data());
    merger.merge();

    verification(dbDestination.data(), identifiers);
}

void TestMerge::assertDeletionNewerOnly(Database* db, const QMap<QString, QUuid>& identifiers)
{
    QPointer<Group> mergedRootGroup = db->rootGroup();
    // newer change in target prevents deletion
    QVERIFY(mergedRootGroup->findEntryByUuid(identifiers["EntryDeletedInSourceBeforeChangedInTarget"]));
    QVERIFY(!db->containsDeletedObject(identifiers["EntryDeletedInSourceBeforeChangedInTarget"]));
    // newer deletion in source forces deletion
    QVERIFY(!mergedRootGroup->findEntryByUuid(identifiers["EntryDeletedInSourceAfterChangedInTarget"]));
    QVERIFY(db->containsDeletedObject(identifiers["EntryDeletedInSourceAfterChangedInTarget"]));
    // newer change in source prevents deletion
    QVERIFY(mergedRootGroup->findEntryByUuid(identifiers["EntryDeletedInTargetBeforeChangedInSource"]));
    QVERIFY(!db->containsDeletedObject(identifiers["EntryDeletedInTargetBeforeChangedInSource"]));
    // newer deletion in target forces deletion
    QVERIFY(!mergedRootGroup->findEntryByUuid(identifiers["EntryDeletedInTargetAfterChangedInSource"]));
    QVERIFY(db->containsDeletedObject(identifiers["EntryDeletedInTargetAfterChangedInSource"]));
    // newer change in target prevents deletion
    QVERIFY(mergedRootGroup->findGroupByUuid(identifiers["GroupDeletedInSourceBeforeEntryUpdatedInTarget"]));
    QVERIFY(!db->containsDeletedObject(identifiers["GroupDeletedInSourceBeforeEntryUpdatedInTarget"]));
    QVERIFY(mergedRootGroup->findEntryByUuid(identifiers["EntryDeletedInSourceBeforeEntryUpdatedInTarget"]));
    QVERIFY(!db->containsDeletedObject(identifiers["EntryDeletedInSourceBeforeEntryUpdatedInTarget"]));
    // newer deletion in source forces deletion
    QVERIFY(!mergedRootGroup->findGroupByUuid(identifiers["GroupDeletedInSourceAfterEntryUpdatedInTarget"]));
    QVERIFY(db->containsDeletedObject(identifiers["GroupDeletedInSourceAfterEntryUpdatedInTarget"]));
    QVERIFY(!mergedRootGroup->findEntryByUuid(identifiers["EntryDeletedInSourceAfterEntryUpdatedInTarget"]));
    QVERIFY(db->containsDeletedObject(identifiers["EntryDeletedInSourceAfterEntryUpdatedInTarget"]));
    // newer change in source prevents deletion
    QVERIFY(mergedRootGroup->findGroupByUuid(identifiers["GroupDeletedInTargetBeforeEntryUpdatedInSource"]));
    QVERIFY(!db->containsDeletedObject(identifiers["GroupDeletedInTargetBeforeEntryUpdatedInSource"]));
    QVERIFY(mergedRootGroup->findEntryByUuid(identifiers["EntryDeletedInTargetBeforeEntryUpdatedInSource"]));
    QVERIFY(!db->containsDeletedObject(identifiers["EntryDeletedInTargetBeforeEntryUpdatedInSource"]));
    // newer deletion in target forces deletion
    QVERIFY(!mergedRootGroup->findGroupByUuid(identifiers["GroupDeletedInTargetAfterEntryUpdatedInSource"]));
    QVERIFY(db->containsDeletedObject(identifiers["GroupDeletedInTargetAfterEntryUpdatedInSource"]));
    QVERIFY(!mergedRootGroup->findEntryByUuid(identifiers["EntryDeletedInTargetAfterEntryUpdatedInSource"]));
    QVERIFY(db->containsDeletedObject(identifiers["EntryDeletedInTargetAfterEntryUpdatedInSource"]));
}

void TestMerge::assertDeletionLocalOnly(Database* db, const QMap<QString, QUuid>& identifiers)
{
    QPointer<Group> mergedRootGroup = db->rootGroup();

    QVERIFY(mergedRootGroup->findEntryByUuid(identifiers["EntryDeletedInSourceBeforeChangedInTarget"]));
    QVERIFY(!db->containsDeletedObject(identifiers["EntryDeletedInSourceBeforeChangedInTarget"]));

    QVERIFY(mergedRootGroup->findEntryByUuid(identifiers["EntryDeletedInSourceAfterChangedInTarget"]));
    QVERIFY(!db->containsDeletedObject(identifiers["EntryDeletedInSourceAfterChangedInTarget"]));

    // Uuids in db and deletedObjects is intended according to KeePass #1752
    QVERIFY(mergedRootGroup->findEntryByUuid(identifiers["EntryDeletedInTargetBeforeChangedInSource"]));
    QVERIFY(db->containsDeletedObject(identifiers["EntryDeletedInTargetBeforeChangedInSource"]));

    QVERIFY(mergedRootGroup->findEntryByUuid(identifiers["EntryDeletedInTargetAfterChangedInSource"]));
    QVERIFY(db->containsDeletedObject(identifiers["EntryDeletedInTargetAfterChangedInSource"]));

    QVERIFY(mergedRootGroup->findGroupByUuid(identifiers["GroupDeletedInSourceBeforeEntryUpdatedInTarget"]));
    QVERIFY(!db->containsDeletedObject(identifiers["GroupDeletedInSourceBeforeEntryUpdatedInTarget"]));
    QVERIFY(mergedRootGroup->findEntryByUuid(identifiers["EntryDeletedInSourceBeforeEntryUpdatedInTarget"]));
    QVERIFY(!db->containsDeletedObject(identifiers["EntryDeletedInSourceBeforeEntryUpdatedInTarget"]));

    QVERIFY(mergedRootGroup->findGroupByUuid(identifiers["GroupDeletedInSourceAfterEntryUpdatedInTarget"]));
    QVERIFY(!db->containsDeletedObject(identifiers["GroupDeletedInSourceAfterEntryUpdatedInTarget"]));
    QVERIFY(mergedRootGroup->findEntryByUuid(identifiers["EntryDeletedInSourceAfterEntryUpdatedInTarget"]));
    QVERIFY(!db->containsDeletedObject(identifiers["EntryDeletedInSourceAfterEntryUpdatedInTarget"]));

    QVERIFY(mergedRootGroup->findGroupByUuid(identifiers["GroupDeletedInTargetBeforeEntryUpdatedInSource"]));
    QVERIFY(db->containsDeletedObject(identifiers["GroupDeletedInTargetBeforeEntryUpdatedInSource"]));
    QVERIFY(mergedRootGroup->findEntryByUuid(identifiers["EntryDeletedInTargetBeforeEntryUpdatedInSource"]));
    QVERIFY(db->containsDeletedObject(identifiers["EntryDeletedInTargetBeforeEntryUpdatedInSource"]));

    QVERIFY(mergedRootGroup->findGroupByUuid(identifiers["GroupDeletedInTargetAfterEntryUpdatedInSource"]));
    QVERIFY(db->containsDeletedObject(identifiers["GroupDeletedInTargetAfterEntryUpdatedInSource"]));
    QVERIFY(mergedRootGroup->findEntryByUuid(identifiers["EntryDeletedInTargetAfterEntryUpdatedInSource"]));
    QVERIFY(db->containsDeletedObject(identifiers["EntryDeletedInTargetAfterEntryUpdatedInSource"]));
}

void TestMerge::assertUpdateMergedEntry1(Entry* mergedEntry1, const QMap<const char*, QDateTime>& timestamps)
{
    QCOMPARE(mergedEntry1->historyItems().count(), 4);
    QCOMPARE(mergedEntry1->historyItems().at(0)->notes(), QString(""));
    QCOMPARE(mergedEntry1->historyItems().at(0)->timeInfo().lastModificationTime(), timestamps["initialTime"]);
    QCOMPARE(mergedEntry1->historyItems().at(1)->notes(), QString(""));
    QCOMPARE(mergedEntry1->historyItems().at(1)->timeInfo().lastModificationTime(),
             timestamps["oldestCommonHistoryTime"]);
    QCOMPARE(mergedEntry1->historyItems().at(2)->notes(), QString("1 Common"));
    QCOMPARE(mergedEntry1->historyItems().at(2)->timeInfo().lastModificationTime(),
             timestamps["newestCommonHistoryTime"]);
    QCOMPARE(mergedEntry1->historyItems().at(3)->notes(), QString("2 Source"));
    QCOMPARE(mergedEntry1->historyItems().at(3)->timeInfo().lastModificationTime(),
             timestamps["oldestDivergingHistoryTime"]);
    QCOMPARE(mergedEntry1->notes(), QString("3 Destination"));
    QCOMPARE(mergedEntry1->timeInfo().lastModificationTime(), timestamps["newestDivergingHistoryTime"]);
}

void TestMerge::assertUpdateReappliedEntry2(Entry* mergedEntry2, const QMap<const char*, QDateTime>& timestamps)
{
    QCOMPARE(mergedEntry2->historyItems().count(), 5);
    QCOMPARE(mergedEntry2->historyItems().at(0)->notes(), QString(""));
    QCOMPARE(mergedEntry2->historyItems().at(0)->timeInfo().lastModificationTime(), timestamps["initialTime"]);
    QCOMPARE(mergedEntry2->historyItems().at(1)->notes(), QString(""));
    QCOMPARE(mergedEntry2->historyItems().at(1)->timeInfo().lastModificationTime(),
             timestamps["oldestCommonHistoryTime"]);
    QCOMPARE(mergedEntry2->historyItems().at(2)->notes(), QString("1 Common"));
    QCOMPARE(mergedEntry2->historyItems().at(2)->timeInfo().lastModificationTime(),
             timestamps["newestCommonHistoryTime"]);
    QCOMPARE(mergedEntry2->historyItems().at(3)->notes(), QString("2 Destination"));
    QCOMPARE(mergedEntry2->historyItems().at(3)->timeInfo().lastModificationTime(),
             timestamps["oldestDivergingHistoryTime"]);
    QCOMPARE(mergedEntry2->historyItems().at(4)->notes(), QString("3 Source"));
    QCOMPARE(mergedEntry2->historyItems().at(4)->timeInfo().lastModificationTime(),
             timestamps["newestDivergingHistoryTime"]);
    QCOMPARE(mergedEntry2->notes(), QString("2 Destination"));
    QCOMPARE(mergedEntry2->timeInfo().lastModificationTime(), timestamps["mergeTime"]);
}

void TestMerge::assertUpdateReappliedEntry1(Entry* mergedEntry1, const QMap<const char*, QDateTime>& timestamps)
{
    QCOMPARE(mergedEntry1->historyItems().count(), 5);
    QCOMPARE(mergedEntry1->historyItems().at(0)->notes(), QString(""));
    QCOMPARE(mergedEntry1->historyItems().at(0)->timeInfo().lastModificationTime(), timestamps["initialTime"]);
    QCOMPARE(mergedEntry1->historyItems().at(1)->notes(), QString(""));
    QCOMPARE(mergedEntry1->historyItems().at(1)->timeInfo().lastModificationTime(),
             timestamps["oldestCommonHistoryTime"]);
    QCOMPARE(mergedEntry1->historyItems().at(2)->notes(), QString("1 Common"));
    QCOMPARE(mergedEntry1->historyItems().at(2)->timeInfo().lastModificationTime(),
             timestamps["newestCommonHistoryTime"]);
    QCOMPARE(mergedEntry1->historyItems().at(3)->notes(), QString("2 Source"));
    QCOMPARE(mergedEntry1->historyItems().at(3)->timeInfo().lastModificationTime(),
             timestamps["oldestDivergingHistoryTime"]);
    QCOMPARE(mergedEntry1->historyItems().at(4)->notes(), QString("3 Destination"));
    QCOMPARE(mergedEntry1->historyItems().at(4)->timeInfo().lastModificationTime(),
             timestamps["newestDivergingHistoryTime"]);
    QCOMPARE(mergedEntry1->notes(), QString("2 Source"));
    QCOMPARE(mergedEntry1->timeInfo().lastModificationTime(), timestamps["mergeTime"]);
}

void TestMerge::assertUpdateMergedEntry2(Entry* mergedEntry2, const QMap<const char*, QDateTime>& timestamps)
{
    QCOMPARE(mergedEntry2->historyItems().count(), 4);
    QCOMPARE(mergedEntry2->historyItems().at(0)->notes(), QString(""));
    QCOMPARE(mergedEntry2->historyItems().at(0)->timeInfo().lastModificationTime(), timestamps["initialTime"]);
    QCOMPARE(mergedEntry2->historyItems().at(1)->notes(), QString(""));
    QCOMPARE(mergedEntry2->historyItems().at(1)->timeInfo().lastModificationTime(),
             timestamps["oldestCommonHistoryTime"]);
    QCOMPARE(mergedEntry2->historyItems().at(2)->notes(), QString("1 Common"));
    QCOMPARE(mergedEntry2->historyItems().at(2)->timeInfo().lastModificationTime(),
             timestamps["newestCommonHistoryTime"]);
    QCOMPARE(mergedEntry2->historyItems().at(3)->notes(), QString("2 Destination"));
    QCOMPARE(mergedEntry2->historyItems().at(3)->timeInfo().lastModificationTime(),
             timestamps["oldestDivergingHistoryTime"]);
    QCOMPARE(mergedEntry2->notes(), QString("3 Source"));
    QCOMPARE(mergedEntry2->timeInfo().lastModificationTime(), timestamps["newestDivergingHistoryTime"]);
}

void TestMerge::testDeletionConflictEntry_Synchronized()
{
    testDeletionConflictTemplate(Group::Synchronize, &TestMerge::assertDeletionNewerOnly);
}

void TestMerge::testDeletionConflictEntry_KeepNewer()
{
    testDeletionConflictTemplate(Group::KeepNewer, &TestMerge::assertDeletionLocalOnly);
}

/**
 * Tests the KeepNewer mode concerning history.
 */
void TestMerge::testResolveConflictEntry_Synchronize()
{
    testResolveConflictTemplate(Group::Synchronize, [](Database* db, const QMap<const char*, QDateTime>& timestamps) {
        QPointer<Group> mergedRootGroup = db->rootGroup();
        QPointer<Group> mergedGroup1 = mergedRootGroup->children().at(0);
        TestMerge::assertUpdateMergedEntry1(mergedGroup1->entries().at(0), timestamps);
        TestMerge::assertUpdateMergedEntry2(mergedGroup1->entries().at(1), timestamps);
    });
}

void TestMerge::testResolveConflictEntry_KeepNewer()
{
    testResolveConflictTemplate(Group::KeepNewer, [](Database* db, const QMap<const char*, QDateTime>& timestamps) {
        QPointer<Group> mergedRootGroup = db->rootGroup();
        QPointer<Group> mergedGroup1 = mergedRootGroup->children().at(0);
        TestMerge::assertUpdateMergedEntry1(mergedGroup1->entries().at(0), timestamps);
        TestMerge::assertUpdateMergedEntry2(mergedGroup1->entries().at(1), timestamps);
    });
}

/**
 * The location of an entry should be updated in the
 * destination database.
 */
void TestMerge::testMoveEntry()
{
    QScopedPointer<Database> dbDestination(createTestDatabase());
    QScopedPointer<Database> dbSource(
        createTestDatabaseStructureClone(dbDestination.data(), Entry::CloneNoFlags, Group::CloneIncludeEntries));

    QPointer<Entry> entrySourceInitial = dbSource->rootGroup()->findEntryByPath("entry1");
    QVERIFY(entrySourceInitial != nullptr);

    QPointer<Group> groupSourceInitial = dbSource->rootGroup()->findChildByName("group2");
    QVERIFY(groupSourceInitial != nullptr);

    // Make sure the two changes have a different timestamp.
    m_clock->advanceSecond(1);

    entrySourceInitial->setGroup(groupSourceInitial);
    QCOMPARE(entrySourceInitial->group()->name(), QString("group2"));

    m_clock->advanceSecond(1);

    Merger merger(dbSource.data(), dbDestination.data());
    merger.merge();

    QPointer<Entry> entryDestinationMerged = dbDestination->rootGroup()->findEntryByPath("entry1");
    QVERIFY(entryDestinationMerged != nullptr);
    QCOMPARE(entryDestinationMerged->group()->name(), QString("group2"));
    QCOMPARE(dbDestination->rootGroup()->entriesRecursive().size(), 2);
}

/**
 * The location of an entry should be updated in the
 * destination database, but changes from the destination
 * database should be preserved.
 */
void TestMerge::testMoveEntryPreserveChanges()
{
    QScopedPointer<Database> dbDestination(createTestDatabase());
    QScopedPointer<Database> dbSource(
        createTestDatabaseStructureClone(dbDestination.data(), Entry::CloneNoFlags, Group::CloneIncludeEntries));

    QPointer<Entry> entrySourceInitial = dbSource->rootGroup()->findEntryByPath("entry1");
    QVERIFY(entrySourceInitial != nullptr);

    QPointer<Group> group2Source = dbSource->rootGroup()->findChildByName("group2");
    QVERIFY(group2Source != nullptr);

    m_clock->advanceSecond(1);

    entrySourceInitial->setGroup(group2Source);
    QCOMPARE(entrySourceInitial->group()->name(), QString("group2"));

    QPointer<Entry> entryDestinationInitial = dbDestination->rootGroup()->findEntryByPath("entry1");
    QVERIFY(entryDestinationInitial != nullptr);

    m_clock->advanceSecond(1);

    entryDestinationInitial->beginUpdate();
    entryDestinationInitial->setPassword("password");
    entryDestinationInitial->endUpdate();

    m_clock->advanceSecond(1);

    Merger merger(dbSource.data(), dbDestination.data());
    merger.merge();

    QPointer<Entry> entryDestinationMerged = dbDestination->rootGroup()->findEntryByPath("entry1");
    QVERIFY(entryDestinationMerged != nullptr);
    QCOMPARE(entryDestinationMerged->group()->name(), QString("group2"));
    QCOMPARE(dbDestination->rootGroup()->entriesRecursive().size(), 2);
    QCOMPARE(entryDestinationMerged->password(), QString("password"));
}

void TestMerge::testCreateNewGroups()
{
    QScopedPointer<Database> dbDestination(createTestDatabase());
    QScopedPointer<Database> dbSource(
        createTestDatabaseStructureClone(dbDestination.data(), Entry::CloneNoFlags, Group::CloneIncludeEntries));

    m_clock->advanceSecond(1);

    auto groupSourceCreated = new Group();
    groupSourceCreated->setName("group3");
    groupSourceCreated->setUuid(QUuid::createUuid());
    groupSourceCreated->setParent(dbSource->rootGroup());

    m_clock->advanceSecond(1);

    Merger merger(dbSource.data(), dbDestination.data());
    merger.merge();

    QPointer<Group> groupDestinationMerged = dbDestination->rootGroup()->findChildByName("group3");
    QVERIFY(groupDestinationMerged != nullptr);
    QCOMPARE(groupDestinationMerged->name(), QString("group3"));
}

void TestMerge::testMoveEntryIntoNewGroup()
{
    QScopedPointer<Database> dbDestination(createTestDatabase());
    QScopedPointer<Database> dbSource(
        createTestDatabaseStructureClone(dbDestination.data(), Entry::CloneNoFlags, Group::CloneIncludeEntries));

    m_clock->advanceSecond(1);

    auto groupSourceCreated = new Group();
    groupSourceCreated->setName("group3");
    groupSourceCreated->setUuid(QUuid::createUuid());
    groupSourceCreated->setParent(dbSource->rootGroup());

    QPointer<Entry> entrySourceMoved = dbSource->rootGroup()->findEntryByPath("entry1");
    entrySourceMoved->setGroup(groupSourceCreated);

    m_clock->advanceSecond(1);

    Merger merger(dbSource.data(), dbDestination.data());
    merger.merge();

    QCOMPARE(dbDestination->rootGroup()->entriesRecursive().size(), 2);

    QPointer<Group> groupDestinationMerged = dbDestination->rootGroup()->findChildByName("group3");
    QVERIFY(groupDestinationMerged != nullptr);
    QCOMPARE(groupDestinationMerged->name(), QString("group3"));
    QCOMPARE(groupDestinationMerged->entries().size(), 1);

    QPointer<Entry> entryDestinationMerged = dbDestination->rootGroup()->findEntryByPath("entry1");
    QVERIFY(entryDestinationMerged != nullptr);
    QCOMPARE(entryDestinationMerged->group()->name(), QString("group3"));
}

/**
 * Even though the entries' locations are no longer
 * the same, we will keep associating them.
 */
void TestMerge::testUpdateEntryDifferentLocation()
{
    QScopedPointer<Database> dbDestination(createTestDatabase());
    QScopedPointer<Database> dbSource(
        createTestDatabaseStructureClone(dbDestination.data(), Entry::CloneNoFlags, Group::CloneIncludeEntries));

    auto groupDestinationCreated = new Group();
    groupDestinationCreated->setName("group3");
    groupDestinationCreated->setUuid(QUuid::createUuid());
    groupDestinationCreated->setParent(dbDestination->rootGroup());

    m_clock->advanceSecond(1);

    QPointer<Entry> entryDestinationMoved = dbDestination->rootGroup()->findEntryByPath("entry1");
    QVERIFY(entryDestinationMoved != nullptr);
    entryDestinationMoved->setGroup(groupDestinationCreated);
    QUuid uuidBeforeSyncing = entryDestinationMoved->uuid();
    QDateTime destinationLocationChanged = entryDestinationMoved->timeInfo().locationChanged();

    // Change the entry in the source db.
    m_clock->advanceSecond(1);

    QPointer<Entry> entrySourceMoved = dbSource->rootGroup()->findEntryByPath("entry1");
    QVERIFY(entrySourceMoved != nullptr);
    entrySourceMoved->beginUpdate();
    entrySourceMoved->setUsername("username");
    entrySourceMoved->endUpdate();
    QDateTime sourceLocationChanged = entrySourceMoved->timeInfo().locationChanged();

    QVERIFY(destinationLocationChanged > sourceLocationChanged);

    m_clock->advanceSecond(1);

    Merger merger(dbSource.data(), dbDestination.data());
    merger.merge();

    QCOMPARE(dbDestination->rootGroup()->entriesRecursive().size(), 2);

    QPointer<Entry> entryDestinationMerged = dbDestination->rootGroup()->findEntryByPath("entry1");
    QVERIFY(entryDestinationMerged != nullptr);
    QVERIFY(entryDestinationMerged->group() != nullptr);
    QCOMPARE(entryDestinationMerged->username(), QString("username"));
    QCOMPARE(entryDestinationMerged->group()->name(), QString("group3"));
    QCOMPARE(uuidBeforeSyncing, entryDestinationMerged->uuid());
    // default merge strategy is KeepNewer - therefore the older location is used!
    QCOMPARE(entryDestinationMerged->timeInfo().locationChanged(), sourceLocationChanged);
}

/**
 * Groups should be updated using the uuids.
 */
void TestMerge::testUpdateGroup()
{
    QScopedPointer<Database> dbDestination(createTestDatabase());
    QScopedPointer<Database> dbSource(
        createTestDatabaseStructureClone(dbDestination.data(), Entry::CloneNoFlags, Group::CloneIncludeEntries));

    m_clock->advanceSecond(1);

    QPointer<Group> groupSourceInitial = dbSource->rootGroup()->findChildByName("group2");
    groupSourceInitial->setName("group2 renamed");
    groupSourceInitial->setNotes("updated notes");
    QUuid customIconId = QUuid::createUuid();
    dbSource->metadata()->addCustomIcon(customIconId, QString("custom icon").toLocal8Bit());
    groupSourceInitial->setIcon(customIconId);

    QPointer<Entry> entrySourceInitial = dbSource->rootGroup()->findEntryByPath("entry1");
    QVERIFY(entrySourceInitial != nullptr);
    entrySourceInitial->setGroup(groupSourceInitial);
    entrySourceInitial->setTitle("entry1 renamed");
    QUuid uuidBeforeSyncing = entrySourceInitial->uuid();

    m_clock->advanceSecond(1);

    Merger merger(dbSource.data(), dbDestination.data());
    merger.merge();

    QCOMPARE(dbDestination->rootGroup()->entriesRecursive().size(), 2);

    QPointer<Entry> entryDestinationMerged = dbDestination->rootGroup()->findEntryByPath("entry1 renamed");
    QVERIFY(entryDestinationMerged != nullptr);
    QVERIFY(entryDestinationMerged->group() != nullptr);
    QCOMPARE(entryDestinationMerged->group()->name(), QString("group2 renamed"));
    QCOMPARE(uuidBeforeSyncing, entryDestinationMerged->uuid());

    QPointer<Group> groupMerged = dbDestination->rootGroup()->findChildByName("group2 renamed");
    QCOMPARE(groupMerged->notes(), QString("updated notes"));
    QCOMPARE(groupMerged->iconUuid(), customIconId);
}

void TestMerge::testUpdateGroupLocation()
{
    QScopedPointer<Database> dbDestination(createTestDatabase());
    auto group3DestinationCreated = new Group();
    QUuid group3Uuid = QUuid::createUuid();
    group3DestinationCreated->setUuid(group3Uuid);
    group3DestinationCreated->setName("group3");
    group3DestinationCreated->setParent(dbDestination->rootGroup()->findChildByName("group1"));

    QScopedPointer<Database> dbSource(
        createTestDatabaseStructureClone(dbDestination.data(), Entry::CloneNoFlags, Group::CloneIncludeEntries));

    // Sanity check
    QPointer<Group> group3SourceInitial = dbSource->rootGroup()->findGroupByUuid(group3Uuid);
    QVERIFY(group3DestinationCreated != nullptr);

    QDateTime initialLocationChanged = group3SourceInitial->timeInfo().locationChanged();

    m_clock->advanceSecond(1);

    QPointer<Group> group3SourceMoved = dbSource->rootGroup()->findGroupByUuid(group3Uuid);
    QVERIFY(group3SourceMoved != nullptr);
    group3SourceMoved->setParent(dbSource->rootGroup()->findChildByName("group2"));

    QDateTime movedLocationChanged = group3SourceMoved->timeInfo().locationChanged();
    QVERIFY(initialLocationChanged < movedLocationChanged);

    m_clock->advanceSecond(1);

    Merger merger1(dbSource.data(), dbDestination.data());
    merger1.merge();

    QPointer<Group> group3DestinationMerged1 = dbDestination->rootGroup()->findGroupByUuid(group3Uuid);
    QVERIFY(group3DestinationMerged1 != nullptr);
    QCOMPARE(group3DestinationMerged1->parent(), dbDestination->rootGroup()->findChildByName("group2"));
    QCOMPARE(group3DestinationMerged1->timeInfo().locationChanged(), movedLocationChanged);

    m_clock->advanceSecond(1);

    Merger merger2(dbSource.data(), dbDestination.data());
    merger2.merge();

    QPointer<Group> group3DestinationMerged2 = dbDestination->rootGroup()->findGroupByUuid(group3Uuid);
    QVERIFY(group3DestinationMerged2 != nullptr);
    QCOMPARE(group3DestinationMerged2->parent(), dbDestination->rootGroup()->findChildByName("group2"));
    QCOMPARE(group3DestinationMerged1->timeInfo().locationChanged(), movedLocationChanged);
}

/**
 * The first merge should create new entries, the
 * second should only sync them, since they have
 * been created with the same UUIDs.
 */
void TestMerge::testMergeAndSync()
{
    QScopedPointer<Database> dbDestination(new Database());
    QScopedPointer<Database> dbSource(createTestDatabase());

    QCOMPARE(dbDestination->rootGroup()->entriesRecursive().size(), 0);

    m_clock->advanceSecond(1);

    Merger merger1(dbSource.data(), dbDestination.data());
    merger1.merge();

    QCOMPARE(dbDestination->rootGroup()->entriesRecursive().size(), 2);

    m_clock->advanceSecond(1);

    Merger merger2(dbSource.data(), dbDestination.data());
    merger2.merge();

    // Still only 2 entries, since now we detect which are already present.
    QCOMPARE(dbDestination->rootGroup()->entriesRecursive().size(), 2);
}

/**
 * Custom icons should be brought over when merging.
 */
void TestMerge::testMergeCustomIcons()
{
    QScopedPointer<Database> dbDestination(new Database());
    QScopedPointer<Database> dbSource(createTestDatabase());

    m_clock->advanceSecond(1);

    QUuid customIconId = QUuid::createUuid();

    dbSource->metadata()->addCustomIcon(customIconId, QString("custom icon").toLocal8Bit());
    // Sanity check.
    QVERIFY(dbSource->metadata()->hasCustomIcon(customIconId));

    m_clock->advanceSecond(1);

    Merger merger(dbSource.data(), dbDestination.data());
    merger.merge();

    QVERIFY(dbDestination->metadata()->hasCustomIcon(customIconId));
}

/**
 * No duplicate icons should be created
 */
void TestMerge::testMergeDuplicateCustomIcons()
{
    QScopedPointer<Database> dbDestination(new Database());
    QScopedPointer<Database> dbSource(createTestDatabase());

    m_clock->advanceSecond(1);

    QUuid customIconId = QUuid::createUuid();

    QByteArray customIcon1("custom icon 1");
    QByteArray customIcon2("custom icon 2");

    dbSource->metadata()->addCustomIcon(customIconId, customIcon1);
    dbDestination->metadata()->addCustomIcon(customIconId, customIcon2);
    // Sanity check.
    QVERIFY(dbSource->metadata()->hasCustomIcon(customIconId));
    QVERIFY(dbDestination->metadata()->hasCustomIcon(customIconId));

    m_clock->advanceSecond(1);

    Merger merger(dbSource.data(), dbDestination.data());
    merger.merge();
    Merger reverseMerger(dbDestination.data(), dbSource.data());
    reverseMerger.merge();

    QVERIFY(dbDestination->metadata()->hasCustomIcon(customIconId));
    QCOMPARE(dbDestination->metadata()->customIconsOrder().count(), 1);
    QCOMPARE(dbSource->metadata()->customIconsOrder().count(), 1);
    const QByteArray winner = dbDestination->metadata()->customIcon(customIconId).data;
    QVERIFY(winner == customIcon1 || winner == customIcon2);
    QCOMPARE(dbSource->metadata()->customIcon(customIconId).data, winner);
}

void TestMerge::testMetadata()
{
    QSKIP("Sophisticated merging for Metadata not implemented");
    // TODO HNH: I think a merge of recycle bins would be nice since duplicating them
    //           is not really a good solution - the one to use as final recycle bin
    //           is determined by the merge method - if only one has a bin, this one
    //           will be used - exception is the target has no recycle bin activated
}

void TestMerge::testCustomData()
{
    QScopedPointer<Database> dbDestination(new Database());
    QScopedPointer<Database> dbSource(createTestDatabase());
    QScopedPointer<Database> dbDestination2(new Database());
    QScopedPointer<Database> dbSource2(createTestDatabase());

    m_clock->advanceSecond(1);

    dbDestination->metadata()->customData()->set("keptWithoutTombstone", "value");
    dbDestination->metadata()->customData()->set("toBeDeletedWithTombstone", "value");
    dbDestination->metadata()->customData()->set("key3", "oldValue");

    dbSource2->metadata()->customData()->set("key1", "value1");
    dbSource2->metadata()->customData()->set("key2", "value2");
    dbSource2->metadata()->customData()->set("key3", "newValue");
    dbSource2->metadata()->customData()->set("Browser", "n'8=3W@L^6d->d.]St_>]");

    m_clock->advanceSecond(1);

    dbSource->metadata()->customData()->set("key1", "value1");
    dbSource->metadata()->customData()->set("key2", "value2");
    dbSource->metadata()->customData()->set("key3", "newValue");
    dbSource->metadata()->customData()->set("Browser", "n'8=3W@L^6d->d.]St_>]");
    // Explicit deletion records a tombstone that propagates in Synchronize mode.
    dbSource->metadata()->customData()->set("toBeDeletedWithTombstone", "value");
    dbSource->metadata()->customData()->remove("toBeDeletedWithTombstone");

    dbDestination2->metadata()->customData()->set("notToBeDeleted", "value");
    dbDestination2->metadata()->customData()->set("key3", "newerTargetValue");

    QVERIFY(!dbSource->metadata()->customData()->isEmpty());
    QVERIFY(!dbSource2->metadata()->customData()->isEmpty());

    m_clock->advanceSecond(1);

    Merger merger(dbSource.data(), dbDestination.data());
    merger.setForcedMergeMode(Group::Synchronize);
    auto changes = merger.merge();

    QVERIFY(!changes.isEmpty());

    // Newer per-key values merge, explicit tombstone deletes, and absent keys without tombstones survive.
    QVERIFY(!dbDestination->metadata()->customData()->isEmpty());
    QVERIFY(dbDestination->metadata()->customData()->contains("key1"));
    QVERIFY(dbDestination->metadata()->customData()->contains("key2"));
    QVERIFY(dbDestination->metadata()->customData()->contains("Browser"));
    QVERIFY(dbDestination->metadata()->customData()->contains("keptWithoutTombstone"));
    QVERIFY(!dbDestination->metadata()->customData()->contains("toBeDeletedWithTombstone"));
    QCOMPARE(dbDestination->metadata()->customData()->value("key1"), QString("value1"));
    QCOMPARE(dbDestination->metadata()->customData()->value("key2"), QString("value2"));
    QCOMPARE(dbDestination->metadata()->customData()->value("Browser"), QString("n'8=3W@L^6d->d.]St_>]"));
    QCOMPARE(dbDestination->metadata()->customData()->value("key3"), QString("newValue"));

    // Merging again without newer changes is a no-op.
    Merger merger2(dbSource.data(), dbDestination.data());
    merger2.setForcedMergeMode(Group::Synchronize);
    QVERIFY(merger2.merge().isEmpty());

    // Per-key LWW merges disjoint keys from older source while keeping target's newer shared key value.
    Merger merger3(dbSource2.data(), dbDestination2.data());
    merger3.setForcedMergeMode(Group::Synchronize);
    merger3.merge();

    QVERIFY(dbDestination2->metadata()->customData()->contains("key1"));
    QVERIFY(dbDestination2->metadata()->customData()->contains("key2"));
    QVERIFY(dbDestination2->metadata()->customData()->contains("Browser"));
    QVERIFY(dbDestination2->metadata()->customData()->contains("notToBeDeleted"));
    QCOMPARE(dbDestination2->metadata()->customData()->value("key3"), QString("newerTargetValue"));
}

void TestMerge::testDeletedEntry()
{
    QScopedPointer<Database> dbDestination(createTestDatabase());
    QScopedPointer<Database> dbSource(
        createTestDatabaseStructureClone(dbDestination.data(), Entry::CloneNoFlags, Group::CloneIncludeEntries));

    m_clock->advanceSecond(1);

    QPointer<Entry> entry1SourceInitial = dbSource->rootGroup()->findEntryByPath("entry1");
    QVERIFY(entry1SourceInitial != nullptr);
    QUuid entry1Uuid = entry1SourceInitial->uuid();
    delete entry1SourceInitial;
    QVERIFY(dbSource->containsDeletedObject(entry1Uuid));

    m_clock->advanceSecond(1);

    QPointer<Entry> entry2DestinationInitial = dbDestination->rootGroup()->findEntryByPath("entry2");
    QVERIFY(entry2DestinationInitial != nullptr);
    QUuid entry2Uuid = entry2DestinationInitial->uuid();
    delete entry2DestinationInitial;
    QVERIFY(dbDestination->containsDeletedObject(entry2Uuid));

    m_clock->advanceSecond(1);

    Merger merger(dbSource.data(), dbDestination.data());
    merger.merge();

    QPointer<Entry> entry1DestinationMerged = dbDestination->rootGroup()->findEntryByPath("entry1");
    QVERIFY(entry1DestinationMerged);
    QVERIFY(!dbDestination->containsDeletedObject(entry1Uuid));
    QPointer<Entry> entry2DestinationMerged = dbDestination->rootGroup()->findEntryByPath("entry2");
    QVERIFY(entry2DestinationMerged);
    // Uuid in db and deletedObjects is intended according to KeePass #1752
    QVERIFY(dbDestination->containsDeletedObject(entry2Uuid));

    QCOMPARE(dbDestination->rootGroup()->entriesRecursive().size(), 2);
}

void TestMerge::testDeletedGroup()
{
    QScopedPointer<Database> dbDestination(createTestDatabase());
    QScopedPointer<Database> dbSource(
        createTestDatabaseStructureClone(dbDestination.data(), Entry::CloneNoFlags, Group::CloneIncludeEntries));

    m_clock->advanceSecond(1);

    QPointer<Group> group2DestinationInitial = dbDestination->rootGroup()->findChildByName("group2");
    QVERIFY(group2DestinationInitial != nullptr);
    auto entry3DestinationCreated = new Entry();
    entry3DestinationCreated->beginUpdate();
    entry3DestinationCreated->setUuid(QUuid::createUuid());
    entry3DestinationCreated->setGroup(group2DestinationInitial);
    entry3DestinationCreated->setTitle("entry3");
    entry3DestinationCreated->endUpdate();

    m_clock->advanceSecond(1);

    QPointer<Group> group1SourceInitial = dbSource->rootGroup()->findChildByName("group1");
    QVERIFY(group1SourceInitial != nullptr);
    QPointer<Entry> entry1SourceInitial = dbSource->rootGroup()->findEntryByPath("entry1");
    QVERIFY(entry1SourceInitial != nullptr);
    QPointer<Entry> entry2SourceInitial = dbSource->rootGroup()->findEntryByPath("entry2");
    QVERIFY(entry2SourceInitial != nullptr);
    QUuid group1Uuid = group1SourceInitial->uuid();
    QUuid entry1Uuid = entry1SourceInitial->uuid();
    QUuid entry2Uuid = entry2SourceInitial->uuid();
    delete group1SourceInitial;
    QVERIFY(dbSource->containsDeletedObject(group1Uuid));
    QVERIFY(dbSource->containsDeletedObject(entry1Uuid));
    QVERIFY(dbSource->containsDeletedObject(entry2Uuid));

    m_clock->advanceSecond(1);

    QPointer<Group> group2SourceInitial = dbSource->rootGroup()->findChildByName("group2");
    QVERIFY(group2SourceInitial != nullptr);
    QUuid group2Uuid = group2SourceInitial->uuid();
    delete group2SourceInitial;
    QVERIFY(dbSource->containsDeletedObject(group2Uuid));

    m_clock->advanceSecond(1);

    Merger merger(dbSource.data(), dbDestination.data());
    merger.merge();

    QVERIFY(!dbDestination->containsDeletedObject(group1Uuid));
    QVERIFY(!dbDestination->containsDeletedObject(entry1Uuid));
    QVERIFY(!dbDestination->containsDeletedObject(entry2Uuid));
    QVERIFY(!dbDestination->containsDeletedObject(group2Uuid));

    QPointer<Entry> entry1DestinationMerged = dbDestination->rootGroup()->findEntryByPath("entry1");
    QVERIFY(entry1DestinationMerged);
    QPointer<Entry> entry2DestinationMerged = dbDestination->rootGroup()->findEntryByPath("entry2");
    QVERIFY(entry2DestinationMerged);
    QPointer<Entry> entry3DestinationMerged = dbDestination->rootGroup()->findEntryByPath("entry3");
    QVERIFY(entry3DestinationMerged);
    QPointer<Group> group1DestinationMerged = dbDestination->rootGroup()->findChildByName("group1");
    QVERIFY(group1DestinationMerged);
    QPointer<Group> group2DestinationMerged = dbDestination->rootGroup()->findChildByName("group2");
    QVERIFY(group2DestinationMerged);

    QCOMPARE(dbDestination->rootGroup()->entriesRecursive().size(), 3);
}

void TestMerge::testDeletedRevertedEntry()
{
    QScopedPointer<Database> dbDestination(createTestDatabase());
    QScopedPointer<Database> dbSource(
        createTestDatabaseStructureClone(dbDestination.data(), Entry::CloneNoFlags, Group::CloneIncludeEntries));

    m_clock->advanceSecond(1);

    QPointer<Entry> entry1DestinationInitial = dbDestination->rootGroup()->findEntryByPath("entry1");
    QVERIFY(entry1DestinationInitial != nullptr);
    QUuid entry1Uuid = entry1DestinationInitial->uuid();
    delete entry1DestinationInitial;
    QVERIFY(dbDestination->containsDeletedObject(entry1Uuid));

    m_clock->advanceSecond(1);

    QPointer<Entry> entry2SourceInitial = dbSource->rootGroup()->findEntryByPath("entry2");
    QVERIFY(entry2SourceInitial != nullptr);
    QUuid entry2Uuid = entry2SourceInitial->uuid();
    delete entry2SourceInitial;
    QVERIFY(dbSource->containsDeletedObject(entry2Uuid));

    m_clock->advanceSecond(1);

    QPointer<Entry> entry1SourceInitial = dbSource->rootGroup()->findEntryByPath("entry1");
    QVERIFY(entry1SourceInitial != nullptr);
    entry1SourceInitial->setNotes("Updated");

    QPointer<Entry> entry2DestinationInitial = dbDestination->rootGroup()->findEntryByPath("entry2");
    QVERIFY(entry2DestinationInitial != nullptr);
    entry2DestinationInitial->setNotes("Updated");

    Merger merger(dbSource.data(), dbDestination.data());
    merger.merge();

    // Uuid in db and deletedObjects is intended according to KeePass #1752
    QVERIFY(dbDestination->containsDeletedObject(entry1Uuid));
    QVERIFY(!dbDestination->containsDeletedObject(entry2Uuid));

    QPointer<Entry> entry1DestinationMerged = dbDestination->rootGroup()->findEntryByPath("entry1");
    QVERIFY(entry1DestinationMerged);
    QVERIFY(entry1DestinationMerged->notes() == "Updated");
    QPointer<Entry> entry2DestinationMerged = dbDestination->rootGroup()->findEntryByPath("entry2");
    QVERIFY(entry2DestinationMerged);
    QVERIFY(entry2DestinationMerged->notes() == "Updated");
}

void TestMerge::testDeletedRevertedGroup()
{
    QScopedPointer<Database> dbDestination(createTestDatabase());
    QScopedPointer<Database> dbSource(
        createTestDatabaseStructureClone(dbDestination.data(), Entry::CloneNoFlags, Group::CloneIncludeEntries));

    m_clock->advanceSecond(1);

    QPointer<Group> group2SourceInitial = dbSource->rootGroup()->findChildByName("group2");
    QVERIFY(group2SourceInitial);
    QUuid group2Uuid = group2SourceInitial->uuid();
    delete group2SourceInitial;
    QVERIFY(dbSource->containsDeletedObject(group2Uuid));

    m_clock->advanceSecond(1);

    QPointer<Group> group1DestinationInitial = dbDestination->rootGroup()->findChildByName("group1");
    QVERIFY(group1DestinationInitial);
    QUuid group1Uuid = group1DestinationInitial->uuid();
    delete group1DestinationInitial;
    QVERIFY(dbDestination->containsDeletedObject(group1Uuid));

    m_clock->advanceSecond(1);

    QPointer<Group> group1SourceInitial = dbSource->rootGroup()->findChildByName("group1");
    QVERIFY(group1SourceInitial);
    group1SourceInitial->setNotes("Updated");

    m_clock->advanceSecond(1);

    QPointer<Group> group2DestinationInitial = dbDestination->rootGroup()->findChildByName("group2");
    QVERIFY(group2DestinationInitial);
    group2DestinationInitial->setNotes("Updated");

    m_clock->advanceSecond(1);

    Merger merger(dbSource.data(), dbDestination.data());
    merger.merge();

    // Uuid in db and deletedObjects is intended according to KeePass #1752
    QVERIFY(dbDestination->containsDeletedObject(group1Uuid));
    QVERIFY(!dbDestination->containsDeletedObject(group2Uuid));

    QPointer<Group> group1DestinationMerged = dbDestination->rootGroup()->findChildByName("group1");
    QVERIFY(group1DestinationMerged);
    QVERIFY(group1DestinationMerged->notes() == "Updated");
    QPointer<Group> group2DestinationMerged = dbDestination->rootGroup()->findChildByName("group2");
    QVERIFY(group2DestinationMerged);
    QVERIFY(group2DestinationMerged->notes() == "Updated");
}

/**
 * If the group is updated in the source database, and the
 * destination database after, the group should remain the
 * same.
 */
void TestMerge::testResolveGroupConflictOlder()
{
    QScopedPointer<Database> dbDestination(createTestDatabase());
    QScopedPointer<Database> dbSource(
        createTestDatabaseStructureClone(dbDestination.data(), Entry::CloneNoFlags, Group::CloneIncludeEntries));

    // sanity check
    QPointer<Group> groupSourceInitial = dbSource->rootGroup()->findChildByName("group1");
    QVERIFY(groupSourceInitial != nullptr);

    // Make sure the two changes have a different timestamp.
    m_clock->advanceSecond(1);

    groupSourceInitial->setName("group1 updated in source");

    // Make sure the two changes have a different timestamp.
    m_clock->advanceSecond(1);

    QPointer<Group> groupDestinationUpdated = dbDestination->rootGroup()->findChildByName("group1");
    groupDestinationUpdated->setName("group1 updated in destination");

    m_clock->advanceSecond(1);

    Merger merger(dbSource.data(), dbDestination.data());
    merger.merge();

    // sanity check
    QPointer<Group> groupDestinationMerged =
        dbDestination->rootGroup()->findChildByName("group1 updated in destination");
    QVERIFY(groupDestinationMerged != nullptr);
}

void TestMerge::testMergeNotModified()
{
    QScopedPointer<Database> dbDestination(createTestDatabase());
    QScopedPointer<Database> dbSource(
        createTestDatabaseStructureClone(dbDestination.data(), Entry::CloneNoFlags, Group::CloneIncludeEntries));

    QSignalSpy modifiedSignalSpy(dbDestination.data(), SIGNAL(modified()));
    Merger merger(dbSource.data(), dbDestination.data());
    merger.merge();
    QTRY_VERIFY(modifiedSignalSpy.empty());
}

void TestMerge::testMergeModified()
{
    QScopedPointer<Database> dbDestination(createTestDatabase());
    QScopedPointer<Database> dbSource(
        createTestDatabaseStructureClone(dbDestination.data(), Entry::CloneNoFlags, Group::CloneIncludeEntries));

    QSignalSpy modifiedSignalSpy(dbDestination.data(), SIGNAL(modified()));
    // Make sure the two changes have a different timestamp.
    QTest::qSleep(1);
    Entry* entry = dbSource->rootGroup()->findEntryByPath("entry1");
    entry->beginUpdate();
    entry->setTitle("new title");
    entry->endUpdate();

    Merger merger(dbSource.data(), dbDestination.data());
    merger.merge();
    QTRY_VERIFY(!modifiedSignalSpy.empty());
}

void TestMerge::testSpecCanonicalDigestGoldenVectorAndVolatileCustomData()
{
    // Specification: kpwm-entry-digest-v1 must produce the exact cross-platform SHA-256 hex digest
    // shared byte-for-byte with KeePassWM Android, ignore volatile/non-content metadata, and
    // preserve CustomData verbatim across KDBX save/load without stamping wall-clock _LAST_MODIFIED.
    const QByteArray expectedGoldenHex =
        QByteArrayLiteral("bd688e9cec8de21e2e7ff2466ee3ce920afe50dd936202ff815c45f3ee024246");

    auto makeGoldenEntry = []() {
        auto* entry = new Entry();
        entry->setUpdateTimeinfo(false);
        entry->setUuid(QUuid(QStringLiteral("{00112233-4455-6677-8899-aabbccddeeff}")));
        entry->setTitle(QStringLiteral("Alpha"));
        entry->setUsername(QStringLiteral("alice@example.test"));
        entry->setPassword(QStringLiteral("pw\r\nline2"));
        entry->setUrl(QStringLiteral("https://example.test"));
        entry->setNotes(QString());
        entry->attributes()->set(QStringLiteral("zKey"), QStringLiteral("val1"), false);
        entry->attachments()->set(QStringLiteral("note.txt"), QByteArrayLiteral("hello"));
        entry->setTags(QStringLiteral("work,sync"));
        entry->setOverrideUrl(QString());
        TimeInfo ti = entry->timeInfo();
        ti.setExpires(false);
        ti.setExpiryTime(QDateTime(QDate(2030, 1, 1), QTime(0, 0, 0), Qt::UTC));
        entry->setTimeInfo(ti);
        entry->setIcon(0);
        entry->setForegroundColor(QStringLiteral("#AABBCC"));
        entry->setBackgroundColor(QString());
        entry->setAutoTypeEnabled(true);
        entry->setAutoTypeObfuscation(0);
        entry->setDefaultAutoTypeSequence(QString());
        entry->autoTypeAssociations()->add(
            {QStringLiteral("Login*"), QStringLiteral("{USERNAME}{TAB}{PASSWORD}{ENTER}")});
        entry->customData()->setLoadedItem(CustomData::LastModified, {QStringLiteral("2026-12-26T00:00:00Z"), {}});
        entry->customData()->setLoadedItem(CustomData::RandomSlug, {QStringLiteral("abc"), {}});
        entry->customData()->setLoadedItem(QStringLiteral("kp2a_order"), {QStringLiteral("a,b"), {}});
        return entry;
    };

    QScopedPointer<Entry> golden(makeGoldenEntry());
    const QByteArray goldenDigest = Merger::entryContentDigest(golden.data());
    QCOMPARE(goldenDigest.toHex(), expectedGoldenHex);

    // Mutating volatile / non-content fields must NOT change the canonical digest.
    QScopedPointer<Entry> variant(makeGoldenEntry());
    variant->setPassword(QStringLiteral("pw\nline2")); // LF == CRLF
    variant->attributes()->set(QStringLiteral("zKey"), QStringLiteral("val1"), true); // protection flag ignored
    variant->setTags(QStringLiteral("sync; work ; ")); // tag order & ASCII whitespace ignored
    variant->setForegroundColor(QStringLiteral("#aabbcc")); // hex case ignored
    TimeInfo vti = variant->timeInfo();
    vti.setLastAccessTime(m_clock->advanceSecond(120));
    vti.setUsageCount(42);
    vti.setLastModificationTime(m_clock->advanceSecond(10));
    vti.setLocationChanged(m_clock->advanceSecond(10));
    vti.setExpires(false);
    vti.setExpiryTime(QDateTime(QDate(2099, 12, 31), QTime(23, 59, 59), Qt::UTC)); // ignored when expires == false
    variant->setTimeInfo(vti);
    variant->customData()->setLoadedItem(CustomData::LastModified, {QStringLiteral("2099-01-01T00:00:00Z"), {}});
    variant->customData()->setLoadedItem(CustomData::RandomSlug, {QStringLiteral("completely-different-slug"), {}});
    QCOMPARE(Merger::entryContentDigest(variant.data()).toHex(), expectedGoldenHex);

    // When a non-null CustomIconUuid is set, effectiveIconId is 0 so fallback iconNumber does not perturb digest.
    const QUuid customIconUuid(QStringLiteral("{11223344-5566-7788-99aa-bbccddeeff00}"));
    variant->setIcon(customIconUuid);
    const QByteArray customIconDigest = Merger::entryContentDigest(variant.data());
    QVERIFY(customIconDigest != goldenDigest);

    // KDBX save & reload at a later wall-clock time must preserve CustomData verbatim:
    // - Never overwrite an existing _LAST_MODIFIED with Clock::currentDateTimeUtc()
    // - Never synthesize _LAST_MODIFIED when the KDBX file did not contain one
    // - Preserve the exact canonical digest across save/load
    auto key = QSharedPointer<CompositeKey>::create();
    key->addKey(QSharedPointer<PasswordKey>::create(QStringLiteral("spec-pass")));

    Database db;
    QVERIFY(db.setKey(key, false, true));
    const QString originalMetaLastMod = QStringLiteral("2026-12-20T10:00:00Z");
    db.metadata()->customData()->setLoadedItem(CustomData::LastModified, {originalMetaLastMod, {}});
    db.metadata()->customData()->setLoadedItem(QStringLiteral("kp2a_meta"), {QStringLiteral("v1"), {}});

    Entry* savedGolden = makeGoldenEntry();
    savedGolden->setGroup(db.rootGroup());

    // Second entry with Android-style CustomData (no _LAST_MODIFIED key at all)
    auto* androidEntry = new Entry();
    androidEntry->setUpdateTimeinfo(false);
    androidEntry->setUuid(QUuid::createUuid());
    androidEntry->setTitle(QStringLiteral("Android Only CustomData"));
    androidEntry->customData()->setLoadedItem(QStringLiteral("kp2a_order"), {QStringLiteral("x,y"), {}});
    androidEntry->setGroup(db.rootGroup());
    const QUuid androidUuid = androidEntry->uuid();

    QBuffer buffer;
    QVERIFY(buffer.open(QIODevice::ReadWrite));
    KeePass2Writer writer;
    QVERIFY(writer.writeDatabase(&buffer, &db));

    // Advance wall clock by 1 hour before reloading!
    m_clock->advanceHour(1);

    buffer.seek(0);
    Database reloaded;
    KeePass2Reader reader;
    QVERIFY(reader.readDatabase(&buffer, key, &reloaded));

    QCOMPARE(reloaded.metadata()->customData()->value(CustomData::LastModified), originalMetaLastMod);
    QCOMPARE(reloaded.metadata()->customData()->value(QStringLiteral("kp2a_meta")), QStringLiteral("v1"));

    const Entry* reloadedGolden = reloaded.rootGroup()->findEntryByUuid(savedGolden->uuid());
    QVERIFY(reloadedGolden != nullptr);
    QCOMPARE(reloadedGolden->customData()->value(CustomData::LastModified), QStringLiteral("2026-12-26T00:00:00Z"));
    QCOMPARE(Merger::entryContentDigest(reloadedGolden).toHex(), expectedGoldenHex);

    const Entry* reloadedAndroid = reloaded.rootGroup()->findEntryByUuid(androidUuid);
    QVERIFY(reloadedAndroid != nullptr);
    QVERIFY(!reloadedAndroid->customData()->contains(CustomData::LastModified));
    QCOMPARE(reloadedAndroid->customData()->value(QStringLiteral("kp2a_order")), QStringLiteral("x,y"));
}

void TestMerge::testSpecSameSecondConvergenceAndHistoryBackups()
{
    // Specification: Same-second concurrent edits must pick the identical winner (higher unsigned
    // kpwm-entry-digest-v1 SHA-256) in both merge directions (A->B and B->A), place the loser at
    // findDistinctBackupTime(T) = T - 1s (matching Android), and reach a zero-change fixed point.
    QScopedPointer<Database> baseDb(createTestDatabase());
    const QUuid entryUuid = baseDb->rootGroup()->findEntryByPath("entry1")->uuid();

    QScopedPointer<Database> dbA1(
        createTestDatabaseStructureClone(baseDb.data(), Entry::CloneIncludeHistory, Group::CloneIncludeEntries));
    QScopedPointer<Database> dbB1(
        createTestDatabaseStructureClone(baseDb.data(), Entry::CloneIncludeHistory, Group::CloneIncludeEntries));
    QScopedPointer<Database> dbA2(
        createTestDatabaseStructureClone(baseDb.data(), Entry::CloneIncludeHistory, Group::CloneIncludeEntries));
    QScopedPointer<Database> dbB2(
        createTestDatabaseStructureClone(baseDb.data(), Entry::CloneIncludeHistory, Group::CloneIncludeEntries));

    const QDateTime conflictTime = Clock::serialized(m_clock->advanceSecond(10));

    auto applyEdit = [&](Database* db, const QString& password, const QString& notes) {
        Entry* entry = db->rootGroup()->findEntryByUuid(entryUuid);
        QVERIFY(entry != nullptr);
        entry->beginUpdate();
        entry->setPassword(password);
        entry->setNotes(notes);
        entry->endUpdate();
        QCOMPARE(Clock::serialized(entry->timeInfo().lastModificationTime()), conflictTime);
    };

    applyEdit(dbA1.data(), QStringLiteral("alpha-pass"), QStringLiteral("alpha-notes"));
    applyEdit(dbA2.data(), QStringLiteral("alpha-pass"), QStringLiteral("alpha-notes"));
    applyEdit(dbB1.data(), QStringLiteral("beta-pass"), QStringLiteral("beta-notes"));
    applyEdit(dbB2.data(), QStringLiteral("beta-pass"), QStringLiteral("beta-notes"));

    const QByteArray alphaDigest = Merger::entryContentDigest(dbA1->rootGroup()->findEntryByUuid(entryUuid));
    const QByteArray betaDigest = Merger::entryContentDigest(dbB1->rootGroup()->findEntryByUuid(entryUuid));
    const bool alphaShouldWin =
        std::memcmp(alphaDigest.constData(), betaDigest.constData(), static_cast<size_t>(alphaDigest.size())) > 0;
    const QString expectedWinnerPassword = alphaShouldWin ? QStringLiteral("alpha-pass") : QStringLiteral("beta-pass");
    const QString expectedLoserPassword = alphaShouldWin ? QStringLiteral("beta-pass") : QStringLiteral("alpha-pass");

    // Direction 1: A -> B
    Merger mergeAToB(dbA1.data(), dbB1.data());
    QVERIFY(!mergeAToB.merge().isEmpty());

    // Direction 2: B -> A
    Merger mergeBToA(dbB2.data(), dbA2.data());
    QVERIFY(!mergeBToA.merge().isEmpty());

    const Entry* merged1 = dbB1->rootGroup()->findEntryByUuid(entryUuid);
    const Entry* merged2 = dbA2->rootGroup()->findEntryByUuid(entryUuid);
    QVERIFY(merged1 && merged2);

    QCOMPARE(merged1->password(), expectedWinnerPassword);
    QCOMPARE(merged2->password(), expectedWinnerPassword);
    QCOMPARE(Clock::serialized(merged1->timeInfo().lastModificationTime()), conflictTime);
    QCOMPARE(Clock::serialized(merged2->timeInfo().lastModificationTime()), conflictTime);

    // History contains initial backup + pre-edit backup + losing same-second edit at T - 1s = 3 items
    QCOMPARE(merged1->historyItems().count(), 3);
    QCOMPARE(merged2->historyItems().count(), 3);
    for (int i = 0; i < 3; ++i) {
        QCOMPARE(Clock::serialized(merged1->historyItems().at(i)->timeInfo().lastModificationTime()),
                 Clock::serialized(merged2->historyItems().at(i)->timeInfo().lastModificationTime()));
        QCOMPARE(Merger::entryContentDigest(merged1->historyItems().at(i)),
                 Merger::entryContentDigest(merged2->historyItems().at(i)));
    }

    const Entry* loserBackup = merged1->historyItems().last();
    QCOMPARE(loserBackup->password(), expectedLoserPassword);
    QCOMPARE(Clock::serialized(loserBackup->timeInfo().lastModificationTime()), conflictTime.addSecs(-1));

    // Repeated alternating merges must produce ZERO further changes (strict fixed point).
    for (int round = 0; round < 3; ++round) {
        Merger m1(dbA2.data(), dbB1.data());
        QVERIFY(m1.merge().isEmpty());
        Merger m2(dbB1.data(), dbA2.data());
        QVERIFY(m2.merge().isEmpty());
    }

    // A third concurrent edit at the exact same second T must occupy T - 2s (not collide with T - 1s or T)
    QScopedPointer<Database> dbC(
        createTestDatabaseStructureClone(baseDb.data(), Entry::CloneIncludeHistory, Group::CloneIncludeEntries));
    applyEdit(dbC.data(), QStringLiteral("gamma-pass"), QStringLiteral("gamma-notes"));
    Merger mergeCToB1(dbC.data(), dbB1.data());
    QVERIFY(!mergeCToB1.merge().isEmpty());
    const Entry* mergedWithThird = dbB1->rootGroup()->findEntryByUuid(entryUuid);
    QVERIFY(mergedWithThird != nullptr);
    QCOMPARE(mergedWithThird->historyItems().count(), 4);
    QSet<qint64> historySeconds;
    for (const Entry* hist : mergedWithThird->historyItems()) {
        const qint64 sec = Clock::serialized(hist->timeInfo().lastModificationTime()).toSecsSinceEpoch();
        QVERIFY(sec != conflictTime.toSecsSinceEpoch());
        QVERIFY(!historySeconds.contains(sec));
        historySeconds.insert(sec);
    }

    // Statistics & volatile CustomData differences at the same second must NOT trigger a conflict
    QScopedPointer<Database> dbStatsCopy(
        createTestDatabaseStructureClone(dbA2.data(), Entry::CloneIncludeHistory, Group::CloneIncludeEntries));
    for (Group* clonedGroup : dbStatsCopy->rootGroup()->groupsRecursive(true)) {
        if (const Group* origGroup = dbA2->rootGroup()->findGroupByUuid(clonedGroup->uuid())) {
            clonedGroup->setTimeInfo(origGroup->timeInfo());
        }
    }
    for (Entry* clonedEntry : dbStatsCopy->rootGroup()->entriesRecursive(false)) {
        if (const Entry* origEntry = dbA2->rootGroup()->findEntryByUuid(clonedEntry->uuid())) {
            clonedEntry->setUpdateTimeinfo(false);
            clonedEntry->setTimeInfo(origEntry->timeInfo());
            clonedEntry->setUpdateTimeinfo(true);
        }
    }
    Entry* statsEntry = dbStatsCopy->rootGroup()->findEntryByUuid(entryUuid);
    QVERIFY(statsEntry != nullptr);
    TimeInfo statsTi = statsEntry->timeInfo();
    statsTi.setLastAccessTime(m_clock->advanceSecond(30));
    statsTi.setUsageCount(statsTi.usageCount() + 5);
    statsEntry->setTimeInfo(statsTi);
    statsEntry->customData()->setLoadedItem(CustomData::LastModified, {QStringLiteral("2099-01-01T00:00:00Z"), {}});
    statsEntry->customData()->setLoadedItem(CustomData::RandomSlug, {QStringLiteral("volatile-slug"), {}});
    Merger statsMerge(dbStatsCopy.data(), dbA2.data());
    QVERIFY(statsMerge.merge().isEmpty());
    QCOMPARE(dbA2->rootGroup()->findEntryByUuid(entryUuid)->historyItems().count(), 3);
}

void TestMerge::testSpecAlreadyDeadlockedVaultSelfHealsWithoutManualIntervention()
{
    // Specification: Apps must automatically recover from an already-deadlocked vault state
    // (split-brain D@T vs P@T, stale/differing _LAST_MODIFIED, pre-existing D@(T-1s) backup,
    // duplicate same-second history items, and reordered DeletedObjects) to a single fixed point
    // with all history preserved, zero duplicates, and zero changes on follow-up syncs.
    QScopedPointer<Database> desktopDb(createTestDatabase());
    desktopDb->rootGroup()->setMergeMode(Group::Synchronize);
    const QUuid splitUuid = desktopDb->rootGroup()->findEntryByPath("entry1")->uuid();
    const QUuid dupHistUuid = desktopDb->rootGroup()->findEntryByPath("entry2")->uuid();

    // Shared metadata CustomData with a real payload key
    desktopDb->metadata()->customData()->setLoadedItem(CustomData::LastModified,
                                                       {QStringLiteral("2026-12-20T10:00:00Z"), {}});
    desktopDb->metadata()->customData()->setLoadedItem(QStringLiteral("kp2a_meta"), {QStringLiteral("shared"), {}});

    QScopedPointer<Database> phoneDb(
        createTestDatabaseStructureClone(desktopDb.data(), Entry::CloneIncludeHistory, Group::CloneIncludeEntries));
    phoneDb->rootGroup()->setMergeMode(Group::Synchronize);
    // Simulate stale/different _LAST_MODIFIED on metadata & entries
    phoneDb->metadata()->customData()->setLoadedItem(CustomData::LastModified,
                                                     {QStringLiteral("2026-12-25T10:00:00Z"), {}});
    phoneDb->metadata()->customData()->setLoadedItem(QStringLiteral("kp2a_meta"), {QStringLiteral("shared"), {}});

    const QDateTime conflictTime = Clock::serialized(m_clock->advanceSecond(60));

    // 1. Build split-brain D@T (Desktop) vs P@T (Phone) with a pre-existing shifted backup D@(T-1s) on Phone.
    //    Ensure P has strictly higher digest than D so P wins and D@(T-1s) is already the losing revision!
    Entry* desktopSplit = desktopDb->rootGroup()->findEntryByUuid(splitUuid);
    Entry* phoneSplit = phoneDb->rootGroup()->findEntryByUuid(splitUuid);
    QVERIFY(desktopSplit && phoneSplit);

    desktopSplit->beginUpdate();
    desktopSplit->setPassword(QStringLiteral("desktop-pass-D"));
    desktopSplit->endUpdate();
    desktopSplit->customData()->setLoadedItem(QStringLiteral("kp2a_order"), {QStringLiteral("a,b"), {}});
    desktopSplit->customData()->setLoadedItem(CustomData::LastModified, {QStringLiteral("2026-12-25T11:00:00Z"), {}});

    phoneSplit->beginUpdate();
    phoneSplit->setPassword(QStringLiteral("phone-pass-P"));
    phoneSplit->endUpdate();
    phoneSplit->customData()->setLoadedItem(QStringLiteral("kp2a_order"), {QStringLiteral("a,b"), {}});
    phoneSplit->customData()->setLoadedItem(CustomData::LastModified, {QStringLiteral("2026-12-25T12:00:00Z"), {}});

    // Pick whichever password has the lower digest as the pre-existing T-1s backup on the winner side
    const QByteArray dDigest = Merger::entryContentDigest(desktopSplit);
    const QByteArray pDigest = Merger::entryContentDigest(phoneSplit);
    const bool pWins = std::memcmp(pDigest.constData(), dDigest.constData(), static_cast<size_t>(pDigest.size())) > 0;
    Entry* winnerEntry = pWins ? phoneSplit : desktopSplit;
    Entry* loserEntry = pWins ? desktopSplit : phoneSplit;
    const QString expectedWinnerPwd = winnerEntry->password();
    const QString expectedLoserPwd = loserEntry->password();
    const QByteArray expectedLoserDigest = Merger::entryContentDigest(loserEntry);

    // Pre-seed loser@(T-1s) in winner's history (simulating Android's already-created T-1s backup)
    Entry* preExistingShiftedBackup = loserEntry->clone(Entry::CloneNoFlags);
    preExistingShiftedBackup->setUpdateTimeinfo(false);
    TimeInfo shiftedTi = preExistingShiftedBackup->timeInfo();
    shiftedTi.setLastModificationTime(conflictTime.addSecs(-1));
    preExistingShiftedBackup->setTimeInfo(shiftedTi);
    winnerEntry->addHistoryItem(preExistingShiftedBackup);

    // Also pre-seed a colliding same-second backup loser@T in loser's own history (simulating old buggy Desktop)
    Entry* preExistingSameSecBackup = loserEntry->clone(Entry::CloneNoFlags);
    preExistingSameSecBackup->setUpdateTimeinfo(false);
    TimeInfo sameSecTi = preExistingSameSecBackup->timeInfo();
    sameSecTi.setLastModificationTime(conflictTime);
    preExistingSameSecBackup->setTimeInfo(sameSecTi);
    loserEntry->addHistoryItem(preExistingSameSecBackup);

    // 2. Build colliding same-second distinct-content history items on entry2 (H1@S and H2@S)
    const QDateTime histCollisionSec = conflictTime.addSecs(-30);
    Entry* desktopDup = desktopDb->rootGroup()->findEntryByUuid(dupHistUuid);
    Entry* phoneDup = phoneDb->rootGroup()->findEntryByUuid(dupHistUuid);
    QVERIFY(desktopDup && phoneDup);

    auto makeHistItem = [&](const Entry* base, const QString& pwd, const QDateTime& modSec) {
        Entry* h = base->clone(Entry::CloneNoFlags);
        h->setUpdateTimeinfo(false);
        h->setPassword(pwd);
        TimeInfo ti = h->timeInfo();
        ti.setLastModificationTime(modSec);
        h->setTimeInfo(ti);
        return h;
    };
    desktopDup->addHistoryItem(makeHistItem(desktopDup, QStringLiteral("hist-alpha"), histCollisionSec));
    phoneDup->addHistoryItem(makeHistItem(phoneDup, QStringLiteral("hist-beta"), histCollisionSec));

    // 3. Reordered DeletedObjects with differing timestamps for a shared deleted UUID
    const QUuid delUuid1 = QUuid::createUuid();
    const QUuid delUuid2 = QUuid::createUuid();
    const QDateTime delTimeEarlier = conflictTime.addSecs(-100);
    const QDateTime delTimeLater = conflictTime.addSecs(-50);
    desktopDb->setDeletedObjects({{delUuid1, delTimeEarlier}, {delUuid2, delTimeEarlier}});
    phoneDb->setDeletedObjects({{delUuid2, delTimeLater}, {delUuid1, delTimeEarlier}});

    // Run bidirectional sync (localToRemote + remoteToLocal) as ClassicBridge::syncWithRemote does
    Merger localToRemote(desktopDb.data(), phoneDb.data());
    QVERIFY(!localToRemote.merge().isEmpty());
    Merger remoteToLocal(phoneDb.data(), desktopDb.data());
    QVERIFY(!remoteToLocal.merge().isEmpty());

    // Verify self-healed split-brain entry: winner converged, loser appears EXACTLY ONCE at T - 1s
    const Entry* finalDesktopSplit = desktopDb->rootGroup()->findEntryByUuid(splitUuid);
    const Entry* finalPhoneSplit = phoneDb->rootGroup()->findEntryByUuid(splitUuid);
    QVERIFY(finalDesktopSplit && finalPhoneSplit);
    QCOMPARE(finalDesktopSplit->password(), expectedWinnerPwd);
    QCOMPARE(finalPhoneSplit->password(), expectedWinnerPwd);

    int desktopLoserCount = 0;
    int phoneLoserCount = 0;
    for (const Entry* h : finalDesktopSplit->historyItems()) {
        if (Merger::entryContentDigest(h) == expectedLoserDigest) {
            ++desktopLoserCount;
            QCOMPARE(h->password(), expectedLoserPwd);
            QCOMPARE(Clock::serialized(h->timeInfo().lastModificationTime()), conflictTime.addSecs(-1));
        }
    }
    for (const Entry* h : finalPhoneSplit->historyItems()) {
        if (Merger::entryContentDigest(h) == expectedLoserDigest) {
            ++phoneLoserCount;
            QCOMPARE(h->password(), expectedLoserPwd);
            QCOMPARE(Clock::serialized(h->timeInfo().lastModificationTime()), conflictTime.addSecs(-1));
        }
    }
    QCOMPARE(desktopLoserCount, 1);
    QCOMPARE(phoneLoserCount, 1);
    QCOMPARE(finalDesktopSplit->historyItems().count(), finalPhoneSplit->historyItems().count());

    // Verify colliding same-second distinct history items were BOTH preserved (at S and S - 1s)
    const Entry* finalDesktopDup = desktopDb->rootGroup()->findEntryByUuid(dupHistUuid);
    const Entry* finalPhoneDup = phoneDb->rootGroup()->findEntryByUuid(dupHistUuid);
    QVERIFY(finalDesktopDup && finalPhoneDup);
    auto collectPasswords = [](const Entry* e) {
        QSet<QString> pwds;
        for (const Entry* h : e->historyItems()) {
            pwds.insert(h->password());
        }
        return pwds;
    };
    QVERIFY(collectPasswords(finalDesktopDup).contains(QStringLiteral("hist-alpha")));
    QVERIFY(collectPasswords(finalDesktopDup).contains(QStringLiteral("hist-beta")));
    QCOMPARE(collectPasswords(finalDesktopDup), collectPasswords(finalPhoneDup));

    // Verify DeletedObjects converged to latest timestamp (delTimeLater) for delUuid2
    auto findDelTime = [](const Database* db, const QUuid& uuid) {
        for (const auto& d : db->deletedObjects()) {
            if (d.uuid == uuid) {
                return Clock::serialized(d.deletionTime);
            }
        }
        return QDateTime();
    };
    QCOMPARE(findDelTime(desktopDb.data(), delUuid2), delTimeLater);
    QCOMPARE(findDelTime(phoneDb.data(), delUuid2), delTimeLater);

    // Save & reload both databases after advancing the clock (simulating follow-up syncs)
    auto key = QSharedPointer<CompositeKey>::create();
    key->addKey(QSharedPointer<PasswordKey>::create(QStringLiteral("heal-pass")));
    QVERIFY(desktopDb->setKey(key, false, true));
    QVERIFY(phoneDb->setKey(key, false, true));

    auto roundTrip = [&](Database* src, Database* dst) {
        QBuffer buf;
        QVERIFY(buf.open(QIODevice::ReadWrite));
        KeePass2Writer w;
        QVERIFY(w.writeDatabase(&buf, src));
        buf.seek(0);
        KeePass2Reader r;
        QVERIFY(r.readDatabase(&buf, key, dst));
    };

    m_clock->advanceMinute(5);
    Database reloadedDesktop;
    Database reloadedPhone;
    roundTrip(desktopDb.data(), &reloadedDesktop);
    m_clock->advanceSecond(15);
    roundTrip(phoneDb.data(), &reloadedPhone);

    // Follow-up syncs in both directions must produce ZERO changes (strict fixed point, zero uploads!)
    Merger followUp1(&reloadedDesktop, &reloadedPhone);
    QVERIFY(followUp1.merge().isEmpty());
    Merger followUp2(&reloadedPhone, &reloadedDesktop);
    QVERIFY(followUp2.merge().isEmpty());
}

void TestMerge::testSpecMergeHistoryMaxItemsAndDeletedObjectsConvergence()
{
    auto makeBasePair = [this](int maxItems, QScopedPointer<Database>& targetDb, QScopedPointer<Database>& sourceDb) {
        targetDb.reset(createTestDatabase());
        targetDb->metadata()->setHistoryMaxItems(maxItems);
        sourceDb.reset(
            createTestDatabaseStructureClone(targetDb.data(), Entry::CloneIncludeHistory, Group::CloneIncludeEntries));
        sourceDb->metadata()->setHistoryMaxItems(maxItems);
        return targetDb->rootGroup()->findEntryByPath("entry1")->uuid();
    };

    // 1. historyMaxItems == -1 (unlimited): older source edit must be archived and reported as changed
    {
        QScopedPointer<Database> targetDb;
        QScopedPointer<Database> sourceDb;
        const QUuid uuid = makeBasePair(-1, targetDb, sourceDb);

        m_clock->advanceSecond(30);
        Entry* sourceEntry = sourceDb->rootGroup()->findEntryByUuid(uuid);
        sourceEntry->beginUpdate();
        sourceEntry->setPassword(QStringLiteral("older-desktop-edit"));
        sourceEntry->endUpdate();

        m_clock->advanceSecond(30);
        Entry* targetEntry = targetDb->rootGroup()->findEntryByUuid(uuid);
        targetEntry->beginUpdate();
        targetEntry->setPassword(QStringLiteral("newer-server-edit"));
        targetEntry->endUpdate();

        QCOMPARE(targetEntry->historyItems().count(), 2);
        Merger merger(sourceDb.data(), targetDb.data());
        QVERIFY(!merger.merge().isEmpty());
        QCOMPARE(targetEntry->password(), QStringLiteral("newer-server-edit"));
        QCOMPARE(targetEntry->historyItems().count(), 3);
        QCOMPARE(targetEntry->historyItems().last()->password(), QStringLiteral("older-desktop-edit"));

        Merger secondMerge(sourceDb.data(), targetDb.data());
        QVERIFY(secondMerge.merge().isEmpty());
    }

    // 2. historyMaxItems == 1: older source edit replaces the single retained history slot and reports changed
    {
        QScopedPointer<Database> targetDb;
        QScopedPointer<Database> sourceDb;
        const QUuid uuid = makeBasePair(1, targetDb, sourceDb);

        m_clock->advanceSecond(30);
        Entry* sourceEntry = sourceDb->rootGroup()->findEntryByUuid(uuid);
        sourceEntry->beginUpdate();
        sourceEntry->setPassword(QStringLiteral("older-desktop-edit"));
        sourceEntry->endUpdate();

        m_clock->advanceSecond(30);
        Entry* targetEntry = targetDb->rootGroup()->findEntryByUuid(uuid);
        targetEntry->beginUpdate();
        targetEntry->setPassword(QStringLiteral("newer-server-edit"));
        targetEntry->endUpdate();

        QCOMPARE(targetEntry->historyItems().count(), 1);
        Merger merger(sourceDb.data(), targetDb.data());
        QVERIFY(!merger.merge().isEmpty());
        QCOMPARE(targetEntry->password(), QStringLiteral("newer-server-edit"));
        QCOMPARE(targetEntry->historyItems().count(), 1);
        QCOMPARE(targetEntry->historyItems().at(0)->password(), QStringLiteral("older-desktop-edit"));

        Merger secondMerge(sourceDb.data(), targetDb.data());
        QVERIFY(secondMerge.merge().isEmpty());
    }

    // 3. historyMaxItems == 10: verify off-by-one fix at the 10th (oldest retained) history item
    {
        QScopedPointer<Database> targetDb;
        QScopedPointer<Database> sourceDb;
        const QUuid uuid = makeBasePair(10, targetDb, sourceDb);

        Entry* sourceEntry = sourceDb->rootGroup()->findEntryByUuid(uuid);
        Entry* targetEntry = targetDb->rootGroup()->findEntryByUuid(uuid);
        sourceEntry->removeHistoryItems(sourceEntry->historyItems());
        targetEntry->removeHistoryItems(targetEntry->historyItems());

        m_clock->advanceSecond(5);
        sourceEntry->beginUpdate();
        sourceEntry->setNotes(QStringLiteral("source-extra-oldest"));
        sourceEntry->endUpdate();
        for (int i = 1; i <= 9; ++i) {
            m_clock->advanceSecond(5);
            const QString note = QStringLiteral("common-%1").arg(i);
            sourceEntry->beginUpdate();
            sourceEntry->setNotes(note);
            sourceEntry->endUpdate();
            targetEntry->beginUpdate();
            targetEntry->setNotes(note);
            targetEntry->endUpdate();
        }
        QCOMPARE(targetEntry->historyItems().count(), 9);
        QCOMPARE(sourceEntry->historyItems().count(), 10);

        Merger merger(sourceDb.data(), targetDb.data());
        QVERIFY(!merger.merge().isEmpty());
        QCOMPARE(targetEntry->historyItems().count(), 10);
        QCOMPARE(targetEntry->historyItems().at(0)->notes(), QStringLiteral(""));
        QCOMPARE(targetEntry->historyItems().at(1)->notes(), QStringLiteral("source-extra-oldest"));

        Merger secondMerge(sourceDb.data(), targetDb.data());
        QVERIFY(secondMerge.merge().isEmpty());
    }

    // 4. historyMaxItems == 0: history disabled, older source edit does not mark target modified
    {
        QScopedPointer<Database> targetDb;
        QScopedPointer<Database> sourceDb;
        const QUuid uuid = makeBasePair(0, targetDb, sourceDb);

        m_clock->advanceSecond(30);
        Entry* sourceEntry = sourceDb->rootGroup()->findEntryByUuid(uuid);
        sourceEntry->beginUpdate();
        sourceEntry->setPassword(QStringLiteral("older-desktop-edit"));
        sourceEntry->endUpdate();

        m_clock->advanceSecond(30);
        Entry* targetEntry = targetDb->rootGroup()->findEntryByUuid(uuid);
        targetEntry->beginUpdate();
        targetEntry->setPassword(QStringLiteral("newer-server-edit"));
        targetEntry->endUpdate();

        QCOMPARE(targetEntry->historyItems().count(), 0);
        Merger merger(sourceDb.data(), targetDb.data());
        QVERIFY(merger.merge().isEmpty());
        QCOMPARE(targetEntry->historyItems().count(), 0);
    }

    // 5. DeletedObjects convergence: order-independent equality + latest deletion timestamp wins
    {
        QScopedPointer<Database> dbA(createTestDatabase());
        QScopedPointer<Database> dbB(
            createTestDatabaseStructureClone(dbA.data(), Entry::CloneIncludeHistory, Group::CloneIncludeEntries));
        dbA->rootGroup()->setMergeMode(Group::Synchronize);
        dbB->rootGroup()->setMergeMode(Group::Synchronize);

        const QUuid u1 = QUuid::createUuid();
        const QUuid u2 = QUuid::createUuid();
        const QDateTime t1 = Clock::serialized(m_clock->advanceSecond(10));
        const QDateTime t2 = Clock::serialized(m_clock->advanceSecond(20));

        // Same set in reversed order must NOT report any changes
        dbA->setDeletedObjects({{u1, t1}, {u2, t2}});
        dbB->setDeletedObjects({{u2, t2}, {u1, t1}});
        Merger sameOrderless(dbB.data(), dbA.data());
        QVERIFY(sameOrderless.merge().isEmpty());

        // Differing deletion timestamps for same UUID: latest timestamp (t2) must win in BOTH directions
        dbA->setDeletedObjects({{u1, t1}});
        dbB->setDeletedObjects({{u1, t2}});

        Merger bIntoA(dbB.data(), dbA.data());
        QVERIFY(!bIntoA.merge().isEmpty());
        QCOMPARE(dbA->deletedObjects().size(), 1);
        QCOMPARE(Clock::serialized(dbA->deletedObjects().first().deletionTime), t2);

        // Merging older db (or re-merging) must NOT revert t2 back to t1 (no ping-pong with Android!)
        dbA->setDeletedObjects({{u1, t2}});
        dbB->setDeletedObjects({{u1, t1}});
        Merger olderIntoNewer(dbB.data(), dbA.data());
        QVERIFY(olderIntoNewer.merge().isEmpty());
        QCOMPARE(Clock::serialized(dbA->deletedObjects().first().deletionTime), t2);
    }
}

void TestMerge::testSpecHistoryRevertAndMaxSizeAndIsoLastModified()
{
    // 1. Public static entryContentDigest must handle nullptr safely.
    QVERIFY(Merger::entryContentDigest(nullptr).isEmpty());

    // 2. Reverting to an earlier password when history is full (historyMaxItems == 10) must NOT
    //    silently drop the losing edit in either merge direction, and follow-up merges must be no-ops.
    auto makeHistoryEntry = [](const Entry* base, const QString& pwd, const QDateTime& modSec) {
        Entry* h = base->clone(Entry::CloneNoFlags);
        h->setUpdateTimeinfo(false);
        h->setPassword(pwd);
        TimeInfo ti = h->timeInfo();
        ti.setLastModificationTime(modSec);
        h->setTimeInfo(ti);
        return h;
    };
    auto setEntryState = [](Entry* entry, const QString& pwd, const QDateTime& modSec) {
        entry->setUpdateTimeinfo(false);
        entry->setPassword(pwd);
        TimeInfo ti = entry->timeInfo();
        ti.setLastModificationTime(modSec);
        entry->setTimeInfo(ti);
    };
    const QDateTime epoch = QDateTime(QDate(2026, 1, 1), QTime(0, 0, 0), Qt::UTC);
    auto buildRevertPair = [&](QScopedPointer<Database>& desktopDb, QScopedPointer<Database>& phoneDb, QUuid& uuid) {
        desktopDb.reset(createTestDatabase());
        desktopDb->metadata()->setHistoryMaxItems(10);
        phoneDb.reset(
            createTestDatabaseStructureClone(desktopDb.data(), Entry::CloneNoFlags, Group::CloneIncludeEntries));
        phoneDb->metadata()->setHistoryMaxItems(10);

        Entry* desktopEntry = desktopDb->rootGroup()->findEntryByPath("entry1");
        Entry* phoneEntry = phoneDb->rootGroup()->findEntryByPath("entry1");
        uuid = desktopEntry->uuid();
        desktopEntry->removeHistoryItems(desktopEntry->historyItems());
        phoneEntry->removeHistoryItems(phoneEntry->historyItems());

        desktopEntry->addHistoryItem(makeHistoryEntry(desktopEntry, QStringLiteral("OLD"), epoch.addSecs(1)));
        for (int i = 2; i <= 10; ++i) {
            const QString pwd = QStringLiteral("v%1").arg(i);
            const QDateTime ts = epoch.addSecs(i);
            desktopEntry->addHistoryItem(makeHistoryEntry(desktopEntry, pwd, ts));
            phoneEntry->addHistoryItem(makeHistoryEntry(phoneEntry, pwd, ts));
        }
        phoneEntry->addHistoryItem(makeHistoryEntry(phoneEntry, QStringLiteral("v11"), epoch.addSecs(150)));
        setEntryState(desktopEntry, QStringLiteral("OLD"), epoch.addSecs(100));
        setEntryState(phoneEntry, QStringLiteral("NEW"), epoch.addSecs(200));
    };
    auto verifyRevertResult = [&](const Entry* merged) {
        QVERIFY(merged != nullptr);
        QCOMPARE(merged->password(), QStringLiteral("NEW"));
        QCOMPARE(merged->historyItems().count(), 10);
        QCOMPARE(merged->historyItems().first()->password(), QStringLiteral("v3"));
        QCOMPARE(merged->historyItems().at(8)->password(), QStringLiteral("OLD"));
        QCOMPARE(Clock::serialized(merged->historyItems().at(8)->timeInfo().lastModificationTime()),
                 epoch.addSecs(100));
        QCOMPARE(merged->historyItems().last()->password(), QStringLiteral("v11"));
    };

    {
        QScopedPointer<Database> desktopDb;
        QScopedPointer<Database> phoneDb;
        QUuid uuid;
        buildRevertPair(desktopDb, phoneDb, uuid);

        // comparison > 0: desktop (OLD@100) merged into phone (NEW@200)
        Merger intoPhone(desktopDb.data(), phoneDb.data());
        QVERIFY(!intoPhone.merge().isEmpty());
        verifyRevertResult(phoneDb->rootGroup()->findEntryByUuid(uuid));

        Merger repeatIntoPhone(desktopDb.data(), phoneDb.data());
        QVERIFY(repeatIntoPhone.merge().isEmpty());
    }
    {
        QScopedPointer<Database> desktopDb;
        QScopedPointer<Database> phoneDb;
        QUuid uuid;
        buildRevertPair(desktopDb, phoneDb, uuid);

        // comparison < 0: phone (NEW@200) merged into desktop (OLD@100)
        Merger intoDesktop(phoneDb.data(), desktopDb.data());
        QVERIFY(!intoDesktop.merge().isEmpty());
        verifyRevertResult(desktopDb->rootGroup()->findEntryByUuid(uuid));

        Merger repeatIntoDesktop(phoneDb.data(), desktopDb.data());
        QVERIFY(repeatIntoDesktop.merge().isEmpty());
    }

    // 3. Repeated same-second conflict merge when loser@(T-1s) already exists must NOT drift to T-2s.
    {
        QScopedPointer<Database> baseDb(createTestDatabase());
        const QUuid uuid = baseDb->rootGroup()->findEntryByPath("entry1")->uuid();
        QScopedPointer<Database> dbA(
            createTestDatabaseStructureClone(baseDb.data(), Entry::CloneNoFlags, Group::CloneIncludeEntries));
        QScopedPointer<Database> dbB(
            createTestDatabaseStructureClone(baseDb.data(), Entry::CloneNoFlags, Group::CloneIncludeEntries));
        Entry* entryA = dbA->rootGroup()->findEntryByUuid(uuid);
        Entry* entryB = dbB->rootGroup()->findEntryByUuid(uuid);
        entryA->removeHistoryItems(entryA->historyItems());
        entryB->removeHistoryItems(entryB->historyItems());

        const QDateTime tieSec = epoch.addSecs(100);
        setEntryState(entryA, QStringLiteral("same-sec-A"), tieSec);
        setEntryState(entryB, QStringLiteral("same-sec-B"), tieSec);
        const QByteArray digestA = Merger::entryContentDigest(entryA);
        const QByteArray digestB = Merger::entryContentDigest(entryB);
        const bool aWins =
            std::memcmp(digestA.constData(), digestB.constData(), static_cast<size_t>(digestA.size())) > 0;
        Entry* winner = aWins ? entryA : entryB;
        Entry* loser = aWins ? entryB : entryA;
        Database* winnerDb = aWins ? dbA.data() : dbB.data();
        Database* loserDb = aWins ? dbB.data() : dbA.data();
        const QString loserPwd = loser->password();
        winner->addHistoryItem(makeHistoryEntry(loser, loserPwd, tieSec.addSecs(-1)));

        Merger firstMerge(loserDb, winnerDb);
        QVERIFY(firstMerge.merge().isEmpty());
        QCOMPARE(winner->historyItems().count(), 1);
        QCOMPARE(winner->historyItems().first()->password(), loserPwd);
        QCOMPARE(Clock::serialized(winner->historyItems().first()->timeInfo().lastModificationTime()),
                 tieSec.addSecs(-1));
    }

    // 4. historyMaxSize must be honored when detecting history changes and truncating the clone path
    //    so vaults trimmed by size reach a zero-change fixed point without repeated uploads.
    {
        constexpr int maxSizeBytes = 6000;
        const QByteArray payload(1500, 'x');
        auto makeSizedHist = [&](const Entry* base, const QString& pwd, const QDateTime& modSec) {
            Entry* h = makeHistoryEntry(base, pwd, modSec);
            h->attachments()->set(QStringLiteral("blob.bin"), payload);
            return h;
        };

        QScopedPointer<Database> dbA(createTestDatabase());
        dbA->metadata()->setHistoryMaxItems(10);
        dbA->metadata()->setHistoryMaxSize(maxSizeBytes);
        QScopedPointer<Database> dbB(
            createTestDatabaseStructureClone(dbA.data(), Entry::CloneNoFlags, Group::CloneIncludeEntries));
        dbB->metadata()->setHistoryMaxItems(10);
        dbB->metadata()->setHistoryMaxSize(maxSizeBytes);

        Entry* entryA = dbA->rootGroup()->findEntryByPath("entry1");
        Entry* entryB = dbB->rootGroup()->findEntryByPath("entry1");
        const QUuid uuid = entryA->uuid();
        entryA->removeHistoryItems(entryA->historyItems());
        entryB->removeHistoryItems(entryB->historyItems());

        entryB->addHistoryItem(makeSizedHist(entryB, QStringLiteral("h1"), epoch.addSecs(10)));
        entryB->addHistoryItem(makeSizedHist(entryB, QStringLiteral("h2"), epoch.addSecs(20)));
        entryB->addHistoryItem(makeSizedHist(entryB, QStringLiteral("h3"), epoch.addSecs(30)));
        entryB->addHistoryItem(makeSizedHist(entryB, QStringLiteral("h4"), epoch.addSecs(40)));
        entryB->truncateHistory();
        setEntryState(entryB, QStringLiteral("OLD"), epoch.addSecs(100));
        entryB->attachments()->set(QStringLiteral("blob.bin"), payload);

        entryA->addHistoryItem(makeSizedHist(entryA, QStringLiteral("h3"), epoch.addSecs(30)));
        entryA->addHistoryItem(makeSizedHist(entryA, QStringLiteral("h4"), epoch.addSecs(40)));
        entryA->addHistoryItem(makeSizedHist(entryA, QStringLiteral("h5"), epoch.addSecs(150)));
        entryA->truncateHistory();
        setEntryState(entryA, QStringLiteral("NEW"), epoch.addSecs(200));
        entryA->attachments()->set(QStringLiteral("blob.bin"), payload);

        const int expectedKept = entryA->historyItems().count();
        QVERIFY(expectedKept < 4);

        // comparison > 0: merge dbB into dbA, then verify repeating does NOT report spurious changes.
        Merger intoA(dbB.data(), dbA.data());
        QVERIFY(!intoA.merge().isEmpty());
        QCOMPARE(entryA->historyItems().count(), expectedKept);
        Merger repeatIntoA(dbB.data(), dbA.data());
        QVERIFY(repeatIntoA.merge().isEmpty());

        // comparison < 0: clone path must also truncate by historyMaxSize after moveEntry().
        Merger intoB(dbA.data(), dbB.data());
        QVERIFY(!intoB.merge().isEmpty());
        const Entry* updatedB = dbB->rootGroup()->findEntryByUuid(uuid);
        QVERIFY(updatedB != nullptr);
        QCOMPARE(updatedB->historyItems().count(), expectedKept);

        Merger convergeAB(dbB.data(), dbA.data());
        QVERIFY(convergeAB.merge().isEmpty());
        Merger convergeBA(dbA.data(), dbB.data());
        QVERIFY(convergeBA.merge().isEmpty());
    }

    // 5. CustomData::lastModified() parses ISO-8601 _LAST_MODIFIED and falls back to item times when invalid;
    //    merging uses per-key item timestamps (ignoring _LAST_MODIFIED) and fails safe on corrupt _LAST_MODIFIED.
    {
        QScopedPointer<Database> targetDb(createTestDatabase());
        QScopedPointer<Database> sourceDb(createTestDatabase());
        targetDb->metadata()->customData()->setLoadedItem(CustomData::LastModified,
                                                          {QStringLiteral("2026-01-01T00:00:00Z"), {}});
        targetDb->metadata()->customData()->setLoadedItem(
            QStringLiteral("sync_key"), {QStringLiteral("old"), QDateTime(QDate(2026, 1, 1), QTime(0, 0, 0), Qt::UTC)});
        sourceDb->metadata()->customData()->setLoadedItem(CustomData::LastModified,
                                                          {QStringLiteral("2026-02-01T00:00:00Z"), {}});
        sourceDb->metadata()->customData()->setLoadedItem(
            QStringLiteral("sync_key"), {QStringLiteral("new"), QDateTime(QDate(2026, 2, 1), QTime(0, 0, 0), Qt::UTC)});

        QCOMPARE(targetDb->metadata()->customData()->lastModified().toUTC(),
                 QDateTime(QDate(2026, 1, 1), QTime(0, 0, 0), Qt::UTC));
        QCOMPARE(sourceDb->metadata()->customData()->lastModified().toUTC(),
                 QDateTime(QDate(2026, 2, 1), QTime(0, 0, 0), Qt::UTC));

        Merger isoMerge(sourceDb.data(), targetDb.data());
        QVERIFY(!isoMerge.merge().isEmpty());
        QCOMPARE(targetDb->metadata()->customData()->value(QStringLiteral("sync_key")), QStringLiteral("new"));

        // Corrupt _LAST_MODIFIED falls back to item modification timestamps; valid item time beats missing time.
        QScopedPointer<Database> corruptTarget(createTestDatabase());
        QScopedPointer<Database> newerGlobalSource(createTestDatabaseStructureClone(
            corruptTarget.data(), Entry::CloneIncludeHistory, Group::CloneIncludeEntries));
        const QDateTime itemTime(QDate(2026, 1, 1), QTime(0, 0, 0), Qt::UTC);
        corruptTarget->metadata()->customData()->setLoadedItem(CustomData::LastModified,
                                                               {QStringLiteral("not-a-timestamp"), {}});
        corruptTarget->metadata()->customData()->setLoadedItem(QStringLiteral("sync_key"),
                                                               {QStringLiteral("old"), itemTime});
        corruptTarget->metadata()->customData()->setLoadedItem(QStringLiteral("target_only"),
                                                               {QStringLiteral("keep"), {}});
        newerGlobalSource->metadata()->customData()->setLoadedItem(CustomData::LastModified,
                                                                   {QStringLiteral("2026-02-01T00:00:00Z"), {}});
        newerGlobalSource->metadata()->customData()->setLoadedItem(QStringLiteral("sync_key"),
                                                                   {QStringLiteral("new"), {}});

        QCOMPARE(corruptTarget->metadata()->customData()->lastModified().toUTC(), itemTime);

        Merger fallbackMerge(newerGlobalSource.data(), corruptTarget.data());
        QVERIFY(fallbackMerge.merge().isEmpty());
        QCOMPARE(corruptTarget->metadata()->customData()->value(QStringLiteral("sync_key")), QStringLiteral("old"));
        QCOMPARE(corruptTarget->metadata()->customData()->value(QStringLiteral("target_only")), QStringLiteral("keep"));
    }
}

void TestMerge::testTransientAddedDeletedCancellation()
{
    // 1. Remote permanently deleted entry1 (tombstone newer than local entry1).
    //    Pass 1 (local -> remote) in Synchronize mode must return an EMPTY ChangeList so
    //    the net-unchanged remote DB is not needlessly saved or re-uploaded.
    {
        QScopedPointer<Database> localDb(createTestDatabase());
        QScopedPointer<Database> remoteDb(
            createTestDatabaseStructureClone(localDb.data(), Entry::CloneIncludeHistory, Group::CloneIncludeEntries));
        const QUuid entry1Uuid = localDb->rootGroup()->findEntryByPath("entry1")->uuid();

        m_clock->advanceSecond(10);
        delete remoteDb->rootGroup()->findEntryByUuid(entry1Uuid);
        QVERIFY(remoteDb->rootGroup()->findEntryByUuid(entry1Uuid) == nullptr);
        QCOMPARE(remoteDb->deletedObjects().size(), 1);

        Merger localToRemote(localDb.data(), remoteDb.data());
        localToRemote.setSyncMerge(true);
        localToRemote.setForcedMergeMode(Group::Synchronize);
        const auto remoteChanges = localToRemote.merge();
        QVERIFY2(remoteChanges.isEmpty(),
                 qPrintable(QStringLiteral("Expected empty remoteChanges, got %1").arg(remoteChanges.size())));
        QVERIFY(remoteDb->rootGroup()->findEntryByUuid(entry1Uuid) == nullptr);

        Merger remoteToLocal(remoteDb.data(), localDb.data());
        remoteToLocal.setSyncMerge(true);
        remoteToLocal.setForcedMergeMode(Group::Synchronize);
        const auto localChanges = remoteToLocal.merge();
        QVERIFY(!localChanges.isEmpty());
        QVERIFY(localDb->rootGroup()->findEntryByUuid(entry1Uuid) == nullptr);
    }

    // 2. Remote permanently deleted a group and its child entry -> Pass 1 must still be empty.
    {
        QScopedPointer<Database> localDb(createTestDatabase());
        QScopedPointer<Database> remoteDb(
            createTestDatabaseStructureClone(localDb.data(), Entry::CloneIncludeHistory, Group::CloneIncludeEntries));
        const QUuid group1Uuid = localDb->rootGroup()->findChildByName("group1")->uuid();
        const QUuid entry1Uuid = localDb->rootGroup()->findEntryByPath("entry1")->uuid();
        const QUuid entry2Uuid = localDb->rootGroup()->findEntryByPath("entry2")->uuid();

        m_clock->advanceSecond(10);
        delete remoteDb->rootGroup()->findGroupByUuid(group1Uuid);
        QVERIFY(remoteDb->rootGroup()->findGroupByUuid(group1Uuid) == nullptr);

        Merger localToRemote(localDb.data(), remoteDb.data());
        localToRemote.setSyncMerge(true);
        localToRemote.setForcedMergeMode(Group::Synchronize);
        QVERIFY(localToRemote.merge().isEmpty());
        QVERIFY(remoteDb->rootGroup()->findGroupByUuid(group1Uuid) == nullptr);
        QVERIFY(remoteDb->rootGroup()->findEntryByUuid(entry1Uuid) == nullptr);
        QVERIFY(remoteDb->rootGroup()->findEntryByUuid(entry2Uuid) == nullptr);

        Merger remoteToLocal(remoteDb.data(), localDb.data());
        remoteToLocal.setSyncMerge(true);
        remoteToLocal.setForcedMergeMode(Group::Synchronize);
        QVERIFY(!remoteToLocal.merge().isEmpty());
        QVERIFY(localDb->rootGroup()->findGroupByUuid(group1Uuid) == nullptr);
    }

    // 3. Local edited entry1 AFTER remote's deletion -> entry1 survives and remoteChanges is NOT empty.
    {
        QScopedPointer<Database> localDb(createTestDatabase());
        QScopedPointer<Database> remoteDb(
            createTestDatabaseStructureClone(localDb.data(), Entry::CloneIncludeHistory, Group::CloneIncludeEntries));
        const QUuid entry1Uuid = localDb->rootGroup()->findEntryByPath("entry1")->uuid();

        m_clock->advanceSecond(10);
        delete remoteDb->rootGroup()->findEntryByUuid(entry1Uuid);

        m_clock->advanceSecond(10);
        Entry* localEntry = localDb->rootGroup()->findEntryByUuid(entry1Uuid);
        QVERIFY(localEntry != nullptr);
        localEntry->beginUpdate();
        localEntry->setPassword(QStringLiteral("edited-after-delete"));
        localEntry->endUpdate();

        Merger localToRemote(localDb.data(), remoteDb.data());
        localToRemote.setSyncMerge(true);
        localToRemote.setForcedMergeMode(Group::Synchronize);
        QVERIFY(!localToRemote.merge().isEmpty());
        const Entry* revived = remoteDb->rootGroup()->findEntryByUuid(entry1Uuid);
        QVERIFY(revived != nullptr);
        QCOMPARE(revived->password(), QStringLiteral("edited-after-delete"));
    }
}

void TestMerge::testMergeRecycleBinMetadata()
{
    // 1. Remote creates a brand-new Recycle Bin at T2 > T1 and recycles entry1 into it.
    //    Local has no Recycle Bin initially -> adopts remote's Recycle Bin and entry1->isRecycled() becomes true.
    {
        QScopedPointer<Database> localDb(createTestDatabase());
        QScopedPointer<Database> remoteDb(
            createTestDatabaseStructureClone(localDb.data(), Entry::CloneIncludeHistory, Group::CloneIncludeEntries));
        remoteDb->metadata()->setRecycleBinChanged(localDb->metadata()->recycleBinChanged());
        const QUuid entry1Uuid = localDb->rootGroup()->findEntryByPath("entry1")->uuid();
        QVERIFY(localDb->metadata()->recycleBin() == nullptr);

        m_clock->advanceSecond(30);
        Entry* remoteEntry1 = remoteDb->rootGroup()->findEntryByUuid(entry1Uuid);
        QVERIFY(remoteEntry1 != nullptr);
        remoteDb->recycleEntry(remoteEntry1);
        const Group* remoteBin = remoteDb->metadata()->recycleBin();
        QVERIFY(remoteBin != nullptr);
        const QUuid remoteBinUuid = remoteBin->uuid();
        const QDateTime remoteBinChanged = remoteDb->metadata()->recycleBinChanged();

        // Pass 1 (local -> remote): remote is newer, must stay unchanged
        Merger localToRemote(localDb.data(), remoteDb.data());
        localToRemote.setSyncMerge(true);
        localToRemote.setForcedMergeMode(Group::Synchronize);
        QVERIFY(localToRemote.merge().isEmpty());

        // Dry run on Pass 2 must report changes without mutating local metadata
        Merger dryPass(remoteDb.data(), localDb.data());
        dryPass.setSyncMerge(true);
        dryPass.setForcedMergeMode(Group::Synchronize);
        QVERIFY(!dryPass.merge(/*dryRun=*/true).isEmpty());
        QVERIFY(localDb->metadata()->recycleBin() == nullptr);

        // Pass 2 (remote -> local): local adopts Recycle Bin metadata and entry1 is recycled
        Merger remoteToLocal(remoteDb.data(), localDb.data());
        remoteToLocal.setSyncMerge(true);
        remoteToLocal.setForcedMergeMode(Group::Synchronize);
        QVERIFY(!remoteToLocal.merge().isEmpty());

        QVERIFY(localDb->metadata()->recycleBin() != nullptr);
        QCOMPARE(localDb->metadata()->recycleBin()->uuid(), remoteBinUuid);
        QVERIFY(localDb->metadata()->recycleBinEnabled());
        QCOMPARE(Clock::serialized(localDb->metadata()->recycleBinChanged()), Clock::serialized(remoteBinChanged));

        const Entry* localEntry1 = localDb->rootGroup()->findEntryByUuid(entry1Uuid);
        QVERIFY(localEntry1 != nullptr);
        QVERIFY(localEntry1->isRecycled());

        // Follow-up sync in both directions must be a strict fixed point (0 changes)
        Merger follow1(localDb.data(), remoteDb.data());
        follow1.setSyncMerge(true);
        follow1.setForcedMergeMode(Group::Synchronize);
        QVERIFY(follow1.merge().isEmpty());

        Merger follow2(remoteDb.data(), localDb.data());
        follow2.setSyncMerge(true);
        follow2.setForcedMergeMode(Group::Synchronize);
        QVERIFY(follow2.merge().isEmpty());
    }

    // 2. Same-second tie-break: both sides create distinct Recycle Bins at the exact same second.
    //    Both merge directions must converge deterministically to the same Recycle Bin UUID.
    {
        QScopedPointer<Database> baseDb(createTestDatabase());
        QScopedPointer<Database> dbA(
            createTestDatabaseStructureClone(baseDb.data(), Entry::CloneIncludeHistory, Group::CloneIncludeEntries));
        QScopedPointer<Database> dbB(
            createTestDatabaseStructureClone(baseDb.data(), Entry::CloneIncludeHistory, Group::CloneIncludeEntries));

        const QDateTime tieTime = m_clock->advanceSecond(30);
        dbA->recycleEntry(dbA->rootGroup()->findEntryByPath("entry1"));
        dbB->recycleEntry(dbB->rootGroup()->findEntryByPath("entry2"));
        dbA->metadata()->setRecycleBinChanged(tieTime);
        dbB->metadata()->setRecycleBinChanged(tieTime);

        const QUuid binA = dbA->metadata()->recycleBin()->uuid();
        const QUuid binB = dbB->metadata()->recycleBin()->uuid();
        QVERIFY(binA != binB);

        Merger aToB(dbA.data(), dbB.data());
        aToB.setSyncMerge(true);
        aToB.setForcedMergeMode(Group::Synchronize);
        aToB.merge();

        Merger bToA(dbB.data(), dbA.data());
        bToA.setSyncMerge(true);
        bToA.setForcedMergeMode(Group::Synchronize);
        bToA.merge();

        QVERIFY(dbA->metadata()->recycleBin() != nullptr);
        QVERIFY(dbB->metadata()->recycleBin() != nullptr);
        QCOMPARE(dbA->metadata()->recycleBin()->uuid(), dbB->metadata()->recycleBin()->uuid());

        Merger settle1(dbA.data(), dbB.data());
        settle1.setSyncMerge(true);
        settle1.setForcedMergeMode(Group::Synchronize);
        QVERIFY(settle1.merge().isEmpty());

        Merger settle2(dbB.data(), dbA.data());
        settle2.setSyncMerge(true);
        settle2.setForcedMergeMode(Group::Synchronize);
        QVERIFY(settle2.merge().isEmpty());
    }

    // 3. Disabling Recycle Bin with a newer timestamp propagates and clears recycleBin.
    {
        QScopedPointer<Database> localDb(createTestDatabase());
        m_clock->advanceSecond(10);
        localDb->recycleEntry(localDb->rootGroup()->findEntryByPath("entry1"));
        QVERIFY(localDb->metadata()->recycleBin() != nullptr);

        QScopedPointer<Database> remoteDb(
            createTestDatabaseStructureClone(localDb.data(), Entry::CloneIncludeHistory, Group::CloneIncludeEntries));
        const QDateTime disableTime = m_clock->advanceSecond(20);
        remoteDb->metadata()->setRecycleBinEnabled(false);
        remoteDb->metadata()->setRecycleBin(nullptr);
        remoteDb->metadata()->setRecycleBinChanged(disableTime);

        Merger remoteToLocal(remoteDb.data(), localDb.data());
        remoteToLocal.setSyncMerge(true);
        remoteToLocal.setForcedMergeMode(Group::Synchronize);
        QVERIFY(!remoteToLocal.merge().isEmpty());
        QVERIFY(!localDb->metadata()->recycleBinEnabled());
        QVERIFY(localDb->metadata()->recycleBin() == nullptr);
        QCOMPARE(Clock::serialized(localDb->metadata()->recycleBinChanged()), Clock::serialized(disableTime));
    }

    // 4. setSkipDatabaseCustomData(true) must NOT overwrite target Recycle Bin metadata (e.g. KeeShare import).
    {
        QScopedPointer<Database> localDb(createTestDatabase());
        QScopedPointer<Database> remoteDb(
            createTestDatabaseStructureClone(localDb.data(), Entry::CloneIncludeHistory, Group::CloneIncludeEntries));
        m_clock->advanceSecond(20);
        remoteDb->recycleEntry(remoteDb->rootGroup()->findEntryByPath("entry1"));

        Merger skipMeta(remoteDb.data(), localDb.data());
        skipMeta.setSkipDatabaseCustomData(true);
        skipMeta.merge();
        QVERIFY(localDb->metadata()->recycleBin() == nullptr);
    }

    // 5. Malformed remote metadata pointing recycleBin to rootGroup must NEVER make target rootGroup the Recycle Bin.
    {
        QScopedPointer<Database> localDb(createTestDatabase());
        QScopedPointer<Database> remoteDb(
            createTestDatabaseStructureClone(localDb.data(), Entry::CloneIncludeHistory, Group::CloneIncludeEntries));
        const QDateTime later = m_clock->advanceSecond(20);
        remoteDb->metadata()->setRecycleBin(remoteDb->rootGroup());
        remoteDb->metadata()->setRecycleBinChanged(later);

        Merger merger(remoteDb.data(), localDb.data());
        merger.setSyncMerge(true);
        merger.setForcedMergeMode(Group::Synchronize);
        merger.merge();
        QVERIFY(localDb->metadata()->recycleBin() == nullptr);
        QVERIFY(!localDb->rootGroup()->isRecycled());
    }

    // 6. Disabled Recycle Bin 3-way timestamp advancement: (null, false, T2) advances (null, false, T1)
    //    so an offline device C with (BinC, true, T1.5) cannot re-enable Recycle Bin.
    {
        QScopedPointer<Database> dbB(createTestDatabase());
        QScopedPointer<Database> dbA(
            createTestDatabaseStructureClone(dbB.data(), Entry::CloneIncludeHistory, Group::CloneIncludeEntries));
        QScopedPointer<Database> dbC(
            createTestDatabaseStructureClone(dbB.data(), Entry::CloneIncludeHistory, Group::CloneIncludeEntries));

        const QDateTime t1 = m_clock->advanceSecond(10);
        dbB->metadata()->setRecycleBinEnabled(false);
        dbB->metadata()->setRecycleBin(nullptr);
        dbB->metadata()->setRecycleBinChanged(t1);

        const QDateTime t1_5 = m_clock->advanceSecond(10);
        dbC->recycleEntry(dbC->rootGroup()->findEntryByPath("entry1"));
        dbC->metadata()->setRecycleBinChanged(t1_5);

        const QDateTime t2 = m_clock->advanceSecond(10);
        dbA->metadata()->setRecycleBinEnabled(false);
        dbA->metadata()->setRecycleBin(nullptr);
        dbA->metadata()->setRecycleBinChanged(t2);

        Merger aToB(dbA.data(), dbB.data());
        aToB.setSyncMerge(true);
        aToB.setForcedMergeMode(Group::Synchronize);
        QVERIFY(!aToB.merge().isEmpty());
        QCOMPARE(Clock::serialized(dbB->metadata()->recycleBinChanged()), Clock::serialized(t2));
        QVERIFY(!dbB->metadata()->recycleBinEnabled());

        Merger cToB(dbC.data(), dbB.data());
        cToB.setSyncMerge(true);
        cToB.setForcedMergeMode(Group::Synchronize);
        cToB.merge();
        QVERIFY(!dbB->metadata()->recycleBinEnabled());
        QVERIFY(dbB->metadata()->recycleBin() == nullptr);
        QCOMPARE(Clock::serialized(dbB->metadata()->recycleBinChanged()), Clock::serialized(t2));
    }

    // 7. Tombstoned empty source Recycle Bin: dryRun and real run both ignore the erased source bin.
    {
        QScopedPointer<Database> localDb(createTestDatabase());
        QScopedPointer<Database> remoteDb(
            createTestDatabaseStructureClone(localDb.data(), Entry::CloneIncludeHistory, Group::CloneIncludeEntries));
        const QDateTime binTime = m_clock->advanceSecond(10);
        remoteDb->recycleEntry(remoteDb->rootGroup()->findEntryByPath("entry1"));
        const QUuid remoteBinUuid = remoteDb->metadata()->recycleBin()->uuid();
        // Empty the remote bin and give localDb a newer tombstone for it
        delete remoteDb->rootGroup()->findEntryByPath("entry1");
        const QDateTime delTime = m_clock->advanceSecond(20);
        localDb->setDeletedObjects({{remoteBinUuid, delTime}});
        remoteDb->metadata()->setRecycleBinChanged(binTime);

        Merger dryMerger(remoteDb.data(), localDb.data());
        dryMerger.setSyncMerge(true);
        dryMerger.setForcedMergeMode(Group::Synchronize);
        const auto dryChanges = dryMerger.merge(/*dryRun=*/true);
        for (const auto& ch : dryChanges) {
            QVERIFY(ch.details() != QStringLiteral("Updated recycle bin"));
        }

        Merger realMerger(remoteDb.data(), localDb.data());
        realMerger.setSyncMerge(true);
        realMerger.setForcedMergeMode(Group::Synchronize);
        realMerger.merge();
        QVERIFY(localDb->metadata()->recycleBin() == nullptr);
    }

    // 8. Invalid recycleBinChanged does not get replaced with wall-clock time when adopting a Recycle Bin.
    {
        QScopedPointer<Database> localDb(createTestDatabase());
        QScopedPointer<Database> remoteDb(
            createTestDatabaseStructureClone(localDb.data(), Entry::CloneIncludeHistory, Group::CloneIncludeEntries));
        remoteDb->recycleEntry(remoteDb->rootGroup()->findEntryByPath("entry1"));
        const QDateTime invalidUtc = QDateTime(QDate(), QTime(), Qt::UTC);
        QVERIFY(!invalidUtc.isValid());
        localDb->metadata()->setRecycleBinChanged(invalidUtc);
        remoteDb->metadata()->setRecycleBinChanged(invalidUtc);

        Merger merger(remoteDb.data(), localDb.data());
        merger.setSyncMerge(true);
        merger.setForcedMergeMode(Group::Synchronize);
        QVERIFY(!merger.merge().isEmpty());
        QVERIFY(localDb->metadata()->recycleBin() != nullptr);
        QVERIFY(!localDb->metadata()->recycleBinChanged().isValid());
    }

    // 9. Fresh/empty DB (recycleBin == nullptr, recycleBinEnabled == true, newer T2) synced against
    //    an existing DB with a populated Recycle Bin (BinA, true, T1 < T2) must preserve BinA on BOTH
    //    sides so recycled entries never lose isRecycled() == true.
    {
        QScopedPointer<Database> remoteDb(createTestDatabase());
        const QUuid entry1Uuid = remoteDb->rootGroup()->findEntryByPath("entry1")->uuid();
        m_clock->advanceSecond(10);
        remoteDb->recycleEntry(remoteDb->rootGroup()->findEntryByUuid(entry1Uuid));
        const QUuid remoteBinUuid = remoteDb->metadata()->recycleBin()->uuid();
        QVERIFY(remoteDb->rootGroup()->findEntryByUuid(entry1Uuid)->isRecycled());

        // Create a brand-new local DB AFTER remoteDb created its Recycle Bin (Metadata::init() gives T2 > T1)
        m_clock->advanceSecond(60);
        QScopedPointer<Database> freshLocalDb(new Database());
        QVERIFY(freshLocalDb->metadata()->recycleBin() == nullptr);
        QVERIFY(freshLocalDb->metadata()->recycleBinEnabled());
        QVERIFY(freshLocalDb->metadata()->recycleBinChanged() > remoteDb->metadata()->recycleBinChanged());

        // Bidirectional sync starting with freshLocal -> remote (exactly as ClassicBridge::syncWithRemote does):
        // remoteDb must stay completely unchanged (0 changes, timestamp stays T1) and freshLocalDb adopts (BinA, T1).
        const QDateTime remoteBinChanged = remoteDb->metadata()->recycleBinChanged();
        Merger localToRemote(freshLocalDb.data(), remoteDb.data());
        localToRemote.setSyncMerge(true);
        localToRemote.setForcedMergeMode(Group::Synchronize);
        QVERIFY(localToRemote.merge().isEmpty());

        QVERIFY(remoteDb->metadata()->recycleBin() != nullptr);
        QCOMPARE(remoteDb->metadata()->recycleBin()->uuid(), remoteBinUuid);
        QCOMPARE(Clock::serialized(remoteDb->metadata()->recycleBinChanged()), Clock::serialized(remoteBinChanged));
        QVERIFY(remoteDb->rootGroup()->findEntryByUuid(entry1Uuid)->isRecycled());

        Merger remoteToLocal(remoteDb.data(), freshLocalDb.data());
        remoteToLocal.setSyncMerge(true);
        remoteToLocal.setForcedMergeMode(Group::Synchronize);
        QVERIFY(!remoteToLocal.merge().isEmpty());

        QVERIFY(freshLocalDb->metadata()->recycleBin() != nullptr);
        QCOMPARE(freshLocalDb->metadata()->recycleBin()->uuid(), remoteBinUuid);
        QCOMPARE(Clock::serialized(freshLocalDb->metadata()->recycleBinChanged()), Clock::serialized(remoteBinChanged));
        const Entry* localEntry1 = freshLocalDb->rootGroup()->findEntryByUuid(entry1Uuid);
        QVERIFY(localEntry1 != nullptr);
        QVERIFY(localEntry1->isRecycled());

        // Follow-up sync in both directions settles with 0 changes
        Merger settle1(freshLocalDb.data(), remoteDb.data());
        settle1.setSyncMerge(true);
        settle1.setForcedMergeMode(Group::Synchronize);
        QVERIFY(settle1.merge().isEmpty());

        Merger settle2(remoteDb.data(), freshLocalDb.data());
        settle2.setSyncMerge(true);
        settle2.setForcedMergeMode(Group::Synchronize);
        QVERIFY(settle2.merge().isEmpty());
    }

    // 10. Crafted sourceDb with recycleBin == sourceRootGroup whose UUID collides with a non-root
    //     subgroup in targetDb must NOT designate that subgroup as the target Recycle Bin.
    {
        QScopedPointer<Database> targetDb(createTestDatabase());
        const QUuid group1Uuid = targetDb->rootGroup()->findChildByName("group1")->uuid();
        QScopedPointer<Database> craftedSource(new Database());
        craftedSource->rootGroup()->setUuid(group1Uuid);
        const QDateTime later = m_clock->advanceSecond(30);
        craftedSource->metadata()->setRecycleBin(craftedSource->rootGroup());
        craftedSource->metadata()->setRecycleBinChanged(later);

        Merger merger(craftedSource.data(), targetDb.data());
        merger.setSyncMerge(true);
        merger.setForcedMergeMode(Group::Synchronize);
        merger.merge();
        QVERIFY(targetDb->metadata()->recycleBin() == nullptr);
        QVERIFY(!targetDb->rootGroup()->findGroupByUuid(group1Uuid)->isRecycled());
    }
}

void TestMerge::testEntryAndGroupLocationChangedPreservationAndMsSkew()
{
    // 1. 3-step sync: A moves entry1 to group2 at T2 (without editing fields), syncs to B,
    //    then C with an older move to group3 at T1 (T0 < T1 < T2) syncs to B.
    //    Because B preserved locationChanged == T2, C's stale move must NOT pull entry1 out of group2.
    {
        QScopedPointer<Database> dbA(createTestDatabase());
        auto* group3A = new Group();
        group3A->setUuid(QUuid::createUuid());
        group3A->setName(QStringLiteral("group3"));
        group3A->setParent(dbA->rootGroup());

        const QUuid entry1Uuid = dbA->rootGroup()->findEntryByPath("entry1")->uuid();
        const QUuid group1Uuid = dbA->rootGroup()->findChildByName("group1")->uuid();
        const QUuid group2Uuid = dbA->rootGroup()->findChildByName("group2")->uuid();
        const QUuid group3Uuid = group3A->uuid();

        auto exactClone = [](Database* src) {
            auto* copy = new Database();
            auto* oldRoot =
                copy->setRootGroup(src->rootGroup()->clone(Entry::CloneIncludeHistory, Group::CloneIncludeEntries));
            delete oldRoot;
            for (Group* g : copy->rootGroup()->groupsRecursive(true)) {
                if (const Group* orig = src->rootGroup()->findGroupByUuid(g->uuid())) {
                    g->setUpdateTimeinfo(false);
                    g->setTimeInfo(orig->timeInfo());
                    g->setUpdateTimeinfo(true);
                }
            }
            for (Entry* e : copy->rootGroup()->entriesRecursive(false)) {
                if (const Entry* orig = src->rootGroup()->findEntryByUuid(e->uuid())) {
                    e->setUpdateTimeinfo(false);
                    e->setTimeInfo(orig->timeInfo());
                    e->setUpdateTimeinfo(true);
                }
            }
            return copy;
        };

        QScopedPointer<Database> dbB(exactClone(dbA.data()));
        QScopedPointer<Database> dbC(exactClone(dbA.data()));

        // C moves entry1 to group3 at T1 (earlier)
        const QDateTime t1 = m_clock->advanceSecond(10);
        dbC->rootGroup()->findEntryByUuid(entry1Uuid)->setGroup(dbC->rootGroup()->findGroupByUuid(group3Uuid));
        QCOMPARE(Clock::serialized(dbC->rootGroup()->findEntryByUuid(entry1Uuid)->timeInfo().locationChanged()),
                 Clock::serialized(t1));

        // A moves entry1 to group2 at T2 (later) WITHOUT editing entry fields
        const QDateTime t2 = m_clock->advanceSecond(20);
        dbA->rootGroup()->findEntryByUuid(entry1Uuid)->setGroup(dbA->rootGroup()->findGroupByUuid(group2Uuid));
        QCOMPARE(Clock::serialized(dbA->rootGroup()->findEntryByUuid(entry1Uuid)->timeInfo().locationChanged()),
                 Clock::serialized(t2));

        // Sync A -> B: B moves entry1 to group2 AND copies locationChanged == T2
        Merger aToB(dbA.data(), dbB.data());
        aToB.setForcedMergeMode(Group::Synchronize);
        QVERIFY(!aToB.merge().isEmpty());
        const Entry* entryB = dbB->rootGroup()->findEntryByUuid(entry1Uuid);
        QVERIFY(entryB != nullptr);
        QCOMPARE(entryB->group()->uuid(), group2Uuid);
        QCOMPARE(Clock::serialized(entryB->timeInfo().locationChanged()), Clock::serialized(t2));

        // Sync C -> B: C's older move (T1 < T2) must NOT pull entry1 to group3
        Merger cToB(dbC.data(), dbB.data());
        cToB.setForcedMergeMode(Group::Synchronize);
        const auto cToBChanges = cToB.merge();
        for (const auto& ch : cToBChanges) {
            QVERIFY(!(ch.uuid() == entry1Uuid && ch.type() == Merger::Change::Type::Moved));
        }
        QCOMPARE(dbB->rootGroup()->findEntryByUuid(entry1Uuid)->group()->uuid(), group2Uuid);
        QCOMPARE(Clock::serialized(dbB->rootGroup()->findEntryByUuid(entry1Uuid)->timeInfo().locationChanged()),
                 Clock::serialized(t2));

        // 2. Same-group locationChanged persistence for BOTH entries and groups:
        //    A has entry1 and subGroup in group1 with newer locationChanged == T3 (moved away & back).
        //    Target DB already has them in group1 at older T0 -> merge MUST emit non-empty Metadata change,
        //    mark target modified, persist T3 across KDBX save+reload, and converge with 0 changes on repeat.
        auto* subGroupA = new Group();
        const QUuid subGroupUuid = QUuid::createUuid();
        subGroupA->setUuid(subGroupUuid);
        subGroupA->setName(QStringLiteral("subGroupPersist"));
        subGroupA->setParent(dbA->rootGroup()->findGroupByUuid(group1Uuid));

        dbA->rootGroup()->findEntryByUuid(entry1Uuid)->setGroup(dbA->rootGroup()->findGroupByUuid(group1Uuid));
        QScopedPointer<Database> dbSameGroup(exactClone(dbA.data()));
        const QDateTime t0 = t1.addSecs(-5);
        auto pinLoc = [](auto* item, const QDateTime& dt) {
            item->setUpdateTimeinfo(false);
            TimeInfo ti = item->timeInfo();
            ti.setLocationChanged(dt);
            item->setTimeInfo(ti);
            item->setUpdateTimeinfo(true);
        };
        const QDateTime t3 = m_clock->advanceSecond(30);
        pinLoc(dbSameGroup->rootGroup()->findEntryByUuid(entry1Uuid), t0);
        pinLoc(dbSameGroup->rootGroup()->findGroupByUuid(subGroupUuid), t0);
        pinLoc(dbA->rootGroup()->findEntryByUuid(entry1Uuid), t3);
        pinLoc(dbA->rootGroup()->findGroupByUuid(subGroupUuid), t3);
        dbSameGroup->markAsClean();

        Merger sameGroupMerge(dbA.data(), dbSameGroup.data());
        sameGroupMerge.setForcedMergeMode(Group::Synchronize);
        const auto sameGroupChanges = sameGroupMerge.merge();
        QVERIFY(!sameGroupChanges.isEmpty());
        QVERIFY(dbSameGroup->isModified());
        for (const auto& ch : sameGroupChanges) {
            QCOMPARE(ch.type(), Merger::Change::Type::Metadata);
        }

        // Save and reload dbSameGroup through KDBX to prove T3 persists across reload
        auto key = QSharedPointer<CompositeKey>::create();
        key->addKey(QSharedPointer<PasswordKey>::create(QStringLiteral("loc-persist-pass")));
        QVERIFY(dbSameGroup->setKey(key, false, true));
        QBuffer buf;
        QVERIFY(buf.open(QIODevice::ReadWrite));
        KeePass2Writer writer;
        QVERIFY(writer.writeDatabase(&buf, dbSameGroup.data()));
        buf.seek(0);
        Database reloaded;
        KeePass2Reader reader;
        QVERIFY(reader.readDatabase(&buf, key, &reloaded));

        QCOMPARE(reloaded.rootGroup()->findEntryByUuid(entry1Uuid)->group()->uuid(), group1Uuid);
        QCOMPARE(Clock::serialized(reloaded.rootGroup()->findEntryByUuid(entry1Uuid)->timeInfo().locationChanged()),
                 Clock::serialized(t3));
        QCOMPARE(reloaded.rootGroup()->findGroupByUuid(subGroupUuid)->parentGroup()->uuid(), group1Uuid);
        QCOMPARE(Clock::serialized(reloaded.rootGroup()->findGroupByUuid(subGroupUuid)->timeInfo().locationChanged()),
                 Clock::serialized(t3));

        // Repeat merge after reload must be a strict no-op (0 changes)
        Merger repeatMerge(dbA.data(), &reloaded);
        repeatMerge.setForcedMergeMode(Group::Synchronize);
        QVERIFY(repeatMerge.merge().isEmpty());
    }

    // 3. Millisecond-insensitive comparison for BOTH entries and groups:
    //    Same whole second with different milliseconds must NOT trigger moves.
    {
        QScopedPointer<Database> dbTarget(createTestDatabase());
        auto* subGroupTarget = new Group();
        subGroupTarget->setUuid(QUuid::createUuid());
        subGroupTarget->setName(QStringLiteral("subGroup"));
        subGroupTarget->setParent(dbTarget->rootGroup()->findChildByName("group1"));

        const QUuid entry1Uuid = dbTarget->rootGroup()->findEntryByPath("entry1")->uuid();
        const QUuid group1Uuid = dbTarget->rootGroup()->findChildByName("group1")->uuid();
        const QUuid group2Uuid = dbTarget->rootGroup()->findChildByName("group2")->uuid();
        const QUuid subGroupUuid = subGroupTarget->uuid();

        QScopedPointer<Database> dbSource(new Database());
        auto* oldRoot = dbSource->setRootGroup(
            dbTarget->rootGroup()->clone(Entry::CloneIncludeHistory, Group::CloneIncludeEntries));
        delete oldRoot;
        for (Group* g : dbSource->rootGroup()->groupsRecursive(true)) {
            if (const Group* orig = dbTarget->rootGroup()->findGroupByUuid(g->uuid())) {
                g->setUpdateTimeinfo(false);
                g->setTimeInfo(orig->timeInfo());
                g->setUpdateTimeinfo(true);
            }
        }
        for (Entry* e : dbSource->rootGroup()->entriesRecursive(false)) {
            if (const Entry* orig = dbTarget->rootGroup()->findEntryByUuid(e->uuid())) {
                e->setUpdateTimeinfo(false);
                e->setTimeInfo(orig->timeInfo());
                e->setUpdateTimeinfo(true);
            }
        }

        const QDateTime baseSec(QDate(2026, 7, 10), QTime(12, 0, 0, 0), Qt::UTC);
        const QDateTime sameSecLaterMs(QDate(2026, 7, 10), QTime(12, 0, 0, 750), Qt::UTC);
        const QDateTime nextSecEarlyMs(QDate(2026, 7, 10), QTime(12, 0, 1, 100), Qt::UTC);

        auto setLoc = [](auto* item, const QDateTime& dt) {
            item->setUpdateTimeinfo(false);
            TimeInfo ti = item->timeInfo();
            ti.setLocationChanged(dt);
            item->setTimeInfo(ti);
            item->setUpdateTimeinfo(true);
        };

        // Put source entry1 and subGroup in group2, but with only millisecond difference -> must NOT move
        Entry* srcEntry = dbSource->rootGroup()->findEntryByUuid(entry1Uuid);
        Entry* tgtEntry = dbTarget->rootGroup()->findEntryByUuid(entry1Uuid);
        Group* srcSub = dbSource->rootGroup()->findGroupByUuid(subGroupUuid);
        Group* tgtSub = dbTarget->rootGroup()->findGroupByUuid(subGroupUuid);
        srcEntry->setUpdateTimeinfo(false);
        srcEntry->setGroup(dbSource->rootGroup()->findGroupByUuid(group2Uuid));
        srcEntry->setUpdateTimeinfo(true);
        srcSub->setUpdateTimeinfo(false);
        srcSub->setParent(dbSource->rootGroup()->findGroupByUuid(group2Uuid));
        srcSub->setUpdateTimeinfo(true);

        setLoc(tgtEntry, baseSec);
        setLoc(srcEntry, sameSecLaterMs);
        setLoc(tgtSub, baseSec);
        setLoc(srcSub, sameSecLaterMs);

        Merger msSkewMerge(dbSource.data(), dbTarget.data());
        msSkewMerge.setForcedMergeMode(Group::Synchronize);
        QVERIFY(msSkewMerge.merge().isEmpty());
        QCOMPARE(tgtEntry->group()->uuid(), group1Uuid);
        QCOMPARE(tgtSub->parentGroup()->uuid(), group1Uuid);

        // Advance source by 1 whole second -> MUST move both entry1 and subGroup and copy locationChanged
        setLoc(srcEntry, nextSecEarlyMs);
        setLoc(srcSub, nextSecEarlyMs);

        Merger nextSecMerge(dbSource.data(), dbTarget.data());
        nextSecMerge.setForcedMergeMode(Group::Synchronize);
        QVERIFY(!nextSecMerge.merge().isEmpty());
        QCOMPARE(tgtEntry->group()->uuid(), group2Uuid);
        QCOMPARE(Clock::serialized(tgtEntry->timeInfo().locationChanged()), Clock::serialized(nextSecEarlyMs));
        QCOMPARE(tgtSub->parentGroup()->uuid(), group2Uuid);
        QCOMPARE(Clock::serialized(tgtSub->timeInfo().locationChanged()), Clock::serialized(nextSecEarlyMs));
    }

    // 4. Concurrent recycle on B (T2) vs content edit on A (T3 > T2) in Synchronize mode:
    //    Pass 1 (A -> B, matching ClassicBridge localToRemote from editor) MUST preserve B's newer
    //    locationChanged == T2 on the winning clone so Pass 2 (B -> A) moves A into the Recycle Bin too
    //    (no permanent split-brain live vs recycled divergence).
    {
        QScopedPointer<Database> dbA(createTestDatabase());
        const QUuid entry1Uuid = dbA->rootGroup()->findEntryByPath("entry1")->uuid();
        QScopedPointer<Database> dbB(new Database());
        auto* oldRoot =
            dbB->setRootGroup(dbA->rootGroup()->clone(Entry::CloneIncludeHistory, Group::CloneIncludeEntries));
        delete oldRoot;
        for (Group* g : dbB->rootGroup()->groupsRecursive(true)) {
            if (const Group* orig = dbA->rootGroup()->findGroupByUuid(g->uuid())) {
                g->setUpdateTimeinfo(false);
                g->setTimeInfo(orig->timeInfo());
                g->setUpdateTimeinfo(true);
            }
        }
        for (Entry* e : dbB->rootGroup()->entriesRecursive(false)) {
            if (const Entry* orig = dbA->rootGroup()->findEntryByUuid(e->uuid())) {
                e->setUpdateTimeinfo(false);
                e->setTimeInfo(orig->timeInfo());
                e->setUpdateTimeinfo(true);
            }
        }
        dbB->metadata()->setRecycleBinChanged(dbA->metadata()->recycleBinChanged());

        // B recycles entry1 at T2 (without editing fields)
        const QDateTime t2 = m_clock->advanceSecond(20);
        dbB->recycleEntry(dbB->rootGroup()->findEntryByUuid(entry1Uuid));
        const QUuid binUuid = dbB->metadata()->recycleBin()->uuid();
        QVERIFY(dbB->rootGroup()->findEntryByUuid(entry1Uuid)->isRecycled());

        // A edits entry1 at T3 > T2 (still in group1, older locationChanged == T0)
        m_clock->advanceSecond(20);
        Entry* entryA = dbA->rootGroup()->findEntryByUuid(entry1Uuid);
        entryA->beginUpdate();
        entryA->setPassword(QStringLiteral("edited-while-recycled"));
        entryA->endUpdate();

        // Pass 1: A -> B (editor -> recycler)
        Merger aToB(dbA.data(), dbB.data());
        aToB.setSyncMerge(true);
        aToB.setForcedMergeMode(Group::Synchronize);
        QVERIFY(!aToB.merge().isEmpty());
        const Entry* afterPass1B = dbB->rootGroup()->findEntryByUuid(entry1Uuid);
        QVERIFY(afterPass1B != nullptr);
        QCOMPARE(afterPass1B->password(), QStringLiteral("edited-while-recycled"));
        QVERIFY(afterPass1B->isRecycled());
        QCOMPARE(Clock::serialized(afterPass1B->timeInfo().locationChanged()), Clock::serialized(t2));
        QCOMPARE(afterPass1B->timeInfo().locationChanged().timeSpec(), Qt::UTC);

        // Pass 2: B -> A (recycler -> editor)
        Merger bToA(dbB.data(), dbA.data());
        bToA.setSyncMerge(true);
        bToA.setForcedMergeMode(Group::Synchronize);
        QVERIFY(!bToA.merge().isEmpty());
        const Entry* afterPass2A = dbA->rootGroup()->findEntryByUuid(entry1Uuid);
        QVERIFY(afterPass2A != nullptr);
        QCOMPARE(afterPass2A->password(), QStringLiteral("edited-while-recycled"));
        QVERIFY(dbA->metadata()->recycleBin() != nullptr);
        QCOMPARE(dbA->metadata()->recycleBin()->uuid(), binUuid);
        QVERIFY(afterPass2A->isRecycled());
        QCOMPARE(Clock::serialized(afterPass2A->timeInfo().locationChanged()), Clock::serialized(t2));

        // Follow-up sync in both directions settles with 0 changes
        Merger settle1(dbA.data(), dbB.data());
        settle1.setSyncMerge(true);
        settle1.setForcedMergeMode(Group::Synchronize);
        QVERIFY(settle1.merge().isEmpty());

        Merger settle2(dbB.data(), dbA.data());
        settle2.setSyncMerge(true);
        settle2.setForcedMergeMode(Group::Synchronize);
        QVERIFY(settle2.merge().isEmpty());
    }
}

Database* TestMerge::createTestDatabase()
{
    auto db = new Database();

    auto group1 = new Group();
    group1->setName("group1");
    group1->setUuid(QUuid::createUuid());

    auto group2 = new Group();
    group2->setName("group2");
    group2->setUuid(QUuid::createUuid());

    auto entry1 = new Entry();
    entry1->setUuid(QUuid::createUuid());
    auto entry2 = new Entry();
    entry2->setUuid(QUuid::createUuid());

    m_clock->advanceYear(1);

    // Give Entry 1 a history
    entry1->beginUpdate();
    entry1->setGroup(group1);
    entry1->setTitle("entry1");
    entry1->endUpdate();

    // Give Entry 2 a history
    entry2->beginUpdate();
    entry2->setGroup(group1);
    entry2->setTitle("entry2");
    entry2->endUpdate();

    group1->setParent(db->rootGroup());
    group2->setParent(db->rootGroup());

    return db;
}

Database* TestMerge::createTestDatabaseStructureClone(Database* source, int entryFlags, int groupFlags)
{
    auto db = new Database();
    auto oldGroup = db->setRootGroup(source->rootGroup()->clone(static_cast<Entry::CloneFlag>(entryFlags),
                                                                static_cast<Group::CloneFlag>(groupFlags)));
    delete oldGroup;
    return db;
}

void TestMerge::testMetadataCustomDataTombstonesAndBrowserPairings()
{
    auto syncPair = [](Database* a, Database* b) {
        Merger ab(a, b);
        ab.setSyncMerge(true);
        ab.setForcedMergeMode(Group::Synchronize);
        const auto changesB = ab.merge();
        Merger ba(b, a);
        ba.setSyncMerge(true);
        ba.setForcedMergeMode(Group::Synchronize);
        const auto changesA = ba.merge();
        return changesA.size() + changesB.size();
    };

    // 1. Browser pairing deletion one-by-one (same-second and +2s later) with multi-round sync.
    for (int advanceSec : {0, 2}) {
        QScopedPointer<Database> a(createTestDatabase());
        QScopedPointer<Database> b(
            createTestDatabaseStructureClone(a.data(), Entry::CloneNoFlags, Group::CloneIncludeEntries));

        const QString p1 = CustomData::getKeyWithPrefix(CustomData::BrowserKeyPrefix, QStringLiteral("chrome1"));
        const QString c1 = CustomData::getKeyWithPrefix(CustomData::Created, QStringLiteral("chrome1"));
        const QString p2 = CustomData::getKeyWithPrefix(CustomData::BrowserKeyPrefix, QStringLiteral("firefox1"));
        const QString c2 = CustomData::getKeyWithPrefix(CustomData::Created, QStringLiteral("firefox1"));

        a->metadata()->customData()->set(p1, QStringLiteral("pub1"));
        a->metadata()->customData()->set(c1, QStringLiteral("2026-01-01T00:00:00Z"));
        a->metadata()->customData()->set(p2, QStringLiteral("pub2"));
        a->metadata()->customData()->set(c2, QStringLiteral("2026-01-01T00:00:01Z"));
        QVERIFY(syncPair(a.data(), b.data()) > 0);
        QVERIFY(b->metadata()->customData()->contains(p1));
        QVERIFY(b->metadata()->customData()->contains(p2));

        if (advanceSec > 0) {
            m_clock->advanceSecond(advanceSec);
        }
        a->metadata()->customData()->remove(p1);
        a->metadata()->customData()->remove(c1);
        QVERIFY(syncPair(a.data(), b.data()) > 0);
        QVERIFY(!a->metadata()->customData()->contains(p1));
        QVERIFY(!b->metadata()->customData()->contains(p1));
        QVERIFY(!a->metadata()->customData()->contains(c1));
        QVERIFY(!b->metadata()->customData()->contains(c1));
        QVERIFY(a->metadata()->customData()->contains(p2));
        QVERIFY(b->metadata()->customData()->contains(p2));
        // Second sync is idempotent with no resurrection.
        QCOMPARE(syncPair(a.data(), b.data()), 0);
        QCOMPARE(syncPair(b.data(), a.data()), 0);
    }

    // 2. Deleting ALL pairings one-by-one propagates cleanly with no resurrection.
    {
        QScopedPointer<Database> a(createTestDatabase());
        QScopedPointer<Database> b(
            createTestDatabaseStructureClone(a.data(), Entry::CloneNoFlags, Group::CloneIncludeEntries));
        const QString p1 = CustomData::getKeyWithPrefix(CustomData::BrowserKeyPrefix, QStringLiteral("one"));
        const QString p2 = CustomData::getKeyWithPrefix(CustomData::BrowserKeyPrefix, QStringLiteral("two"));
        a->metadata()->customData()->set(p1, QStringLiteral("v1"));
        a->metadata()->customData()->set(p2, QStringLiteral("v2"));
        QVERIFY(syncPair(a.data(), b.data()) > 0);

        m_clock->advanceSecond(1);
        a->metadata()->customData()->remove(p1);
        a->metadata()->customData()->remove(p2);
        QVERIFY(syncPair(a.data(), b.data()) > 0);
        QVERIFY(!a->metadata()->customData()->contains(p1));
        QVERIFY(!b->metadata()->customData()->contains(p1));
        QVERIFY(!a->metadata()->customData()->contains(p2));
        QVERIFY(!b->metadata()->customData()->contains(p2));
        QVERIFY(a->metadata()->customData()->contains(CustomData::DeletedCustomData));
        QCOMPARE(syncPair(a.data(), b.data()), 0);
    }

    // 3. Concurrent pair-on-B + revoke-on-A in both directions (A->B and B->A).
    for (bool aFirst : {true, false}) {
        QScopedPointer<Database> a(createTestDatabase());
        QScopedPointer<Database> b(
            createTestDatabaseStructureClone(a.data(), Entry::CloneNoFlags, Group::CloneIncludeEntries));
        const QString oldP = CustomData::getKeyWithPrefix(CustomData::BrowserKeyPrefix, QStringLiteral("old"));
        const QString newP = CustomData::getKeyWithPrefix(CustomData::BrowserKeyPrefix, QStringLiteral("new"));
        a->metadata()->customData()->set(oldP, QStringLiteral("oldPub"));
        QVERIFY(syncPair(a.data(), b.data()) > 0);

        m_clock->advanceSecond(2);
        a->metadata()->customData()->remove(oldP);
        b->metadata()->customData()->set(newP, QStringLiteral("newPub"));
        if (aFirst) {
            QVERIFY(syncPair(a.data(), b.data()) > 0);
        } else {
            QVERIFY(syncPair(b.data(), a.data()) > 0);
        }
        QVERIFY(!a->metadata()->customData()->contains(oldP));
        QVERIFY(!b->metadata()->customData()->contains(oldP));
        QCOMPARE(a->metadata()->customData()->value(newP), QStringLiteral("newPub"));
        QCOMPARE(b->metadata()->customData()->value(newP), QStringLiteral("newPub"));
        QCOMPARE(syncPair(a.data(), b.data()), 0);
    }

    // 4. Re-add pairing after deletion (including same-second monotonic bump) survives offline peer tombstone.
    {
        QScopedPointer<Database> a(createTestDatabase());
        const QString p = CustomData::getKeyWithPrefix(CustomData::BrowserKeyPrefix, QStringLiteral("readded"));
        a->metadata()->customData()->set(p, QStringLiteral("v1"));
        a->metadata()->customData()->remove(p);

        QScopedPointer<Database> offlinePeer(
            createTestDatabaseStructureClone(a.data(), Entry::CloneNoFlags, Group::CloneIncludeEntries));
        offlinePeer->metadata()->customData()->copyDataFrom(a->metadata()->customData());

        // Same clock second: re-add bumps item timestamp strictly past tombstone and clears it.
        a->metadata()->customData()->set(p, QStringLiteral("v2"));
        QVERIFY(syncPair(a.data(), offlinePeer.data()) > 0);
        QCOMPARE(a->metadata()->customData()->value(p), QStringLiteral("v2"));
        QCOMPARE(offlinePeer->metadata()->customData()->value(p), QStringLiteral("v2"));
        QVERIFY(!a->metadata()->customData()->contains(CustomData::DeletedCustomData));
        QVERIFY(!offlinePeer->metadata()->customData()->contains(CustomData::DeletedCustomData));

        // Same clock second: updating an existing live key advances its timestamp monotonically
        // so sequential local edits beat the stale copy held by the peer instead of tying.
        const qint64 v2Sec = a->metadata()->customData()->lastModified(p).toUTC().toSecsSinceEpoch();
        a->metadata()->customData()->set(p, QStringLiteral("v3"));
        const qint64 v3Sec = a->metadata()->customData()->lastModified(p).toUTC().toSecsSinceEpoch();
        QVERIFY(v3Sec > v2Sec);
        QVERIFY(syncPair(a.data(), offlinePeer.data()) > 0);
        QCOMPARE(a->metadata()->customData()->value(p), QStringLiteral("v3"));
        QCOMPARE(offlinePeer->metadata()->customData()->value(p), QStringLiteral("v3"));
    }

    // 5. Legacy keys without LastModificationTime: deleted key vanishes; untouched legacy keys survive.
    {
        QScopedPointer<Database> a(createTestDatabase());
        QScopedPointer<Database> b(
            createTestDatabaseStructureClone(a.data(), Entry::CloneNoFlags, Group::CloneIncludeEntries));
        a->metadata()->customData()->setLoadedItem(QStringLiteral("legacyDel"), {QStringLiteral("x"), {}});
        a->metadata()->customData()->setLoadedItem(QStringLiteral("legacyKeep"), {QStringLiteral("y"), {}});
        b->metadata()->customData()->setLoadedItem(QStringLiteral("legacyDel"), {QStringLiteral("x"), {}});
        b->metadata()->customData()->setLoadedItem(QStringLiteral("legacyKeep"), {QStringLiteral("y"), {}});

        a->metadata()->customData()->remove(QStringLiteral("legacyDel"));
        QVERIFY(syncPair(a.data(), b.data()) > 0);
        QVERIFY(!b->metadata()->customData()->contains(QStringLiteral("legacyDel")));
        QCOMPARE(b->metadata()->customData()->value(QStringLiteral("legacyKeep")), QStringLiteral("y"));
    }

    // 6. Missing keys WITHOUT tombstones never disappear, even if the other side has much newer timestamps.
    {
        QScopedPointer<Database> a(createTestDatabase());
        QScopedPointer<Database> b(
            createTestDatabaseStructureClone(a.data(), Entry::CloneNoFlags, Group::CloneIncludeEntries));
        a->metadata()->customData()->set(QStringLiteral("keepMe"), QStringLiteral("safe"));
        m_clock->advanceSecond(3600);
        b->metadata()->customData()->set(QStringLiteral("otherKey"), QStringLiteral("newer"));
        QVERIFY(syncPair(b.data(), a.data()) > 0);
        QCOMPARE(a->metadata()->customData()->value(QStringLiteral("keepMe")), QStringLiteral("safe"));
        QCOMPARE(b->metadata()->customData()->value(QStringLiteral("keepMe")), QStringLiteral("safe"));
        QCOMPARE(a->metadata()->customData()->value(QStringLiteral("otherKey")), QStringLiteral("newer"));
    }

    // 7. Corrupt / adversarial KEEPASSWM_DELETED_CUSTOM_DATA JSON fails safe (zero deletions, zero crashes).
    {
        const QStringList badPayloads = {
            QStringLiteral("not json"),
            QStringLiteral("[1,2,3]"),
            QStringLiteral("\"str\""),
            QStringLiteral("{\"k\":1.5,\"k2\":true,\"k3\":\"123\",\"k4\":null,\"k5\":{},\"k6\":[],\"k7\":-62135596801,"
                           "\"k8\":253402300800,\"k9\":9007199254740991,\"_LAST_MODIFIED\":1700000000,"
                           "\"KPXC_RANDOM_SLUG\":1700000000,\"KEEPASSWM_DELETED_CUSTOM_DATA\":1700000000}"),
        };
        for (const QString& bad : badPayloads) {
            QVERIFY(CustomData::parseDeletedCustomData(bad).isEmpty());
            QScopedPointer<Database> a(createTestDatabase());
            QScopedPointer<Database> b(
                createTestDatabaseStructureClone(a.data(), Entry::CloneNoFlags, Group::CloneIncludeEntries));
            a->metadata()->customData()->setLoadedItem(QStringLiteral("k"), {QStringLiteral("keep"), {}});
            a->metadata()->customData()->setLoadedItem(QStringLiteral("k2"), {QStringLiteral("keep"), {}});
            a->metadata()->customData()->setLoadedItem(QStringLiteral("k7"), {QStringLiteral("keep"), {}});
            a->metadata()->customData()->setLoadedItem(QStringLiteral("k8"), {QStringLiteral("keep"), {}});
            a->metadata()->customData()->setLoadedItem(QStringLiteral("k9"), {QStringLiteral("keep"), {}});
            b->metadata()->customData()->setLoadedItem(CustomData::DeletedCustomData, {bad, {}});
            syncPair(b.data(), a.data());
            QCOMPARE(a->metadata()->customData()->value(QStringLiteral("k")), QStringLiteral("keep"));
            QCOMPARE(a->metadata()->customData()->value(QStringLiteral("k2")), QStringLiteral("keep"));
            QCOMPARE(a->metadata()->customData()->value(QStringLiteral("k7")), QStringLiteral("keep"));
            QCOMPARE(a->metadata()->customData()->value(QStringLiteral("k8")), QStringLiteral("keep"));
            QCOMPARE(a->metadata()->customData()->value(QStringLiteral("k9")), QStringLiteral("keep"));
        }

        // Verify upper bound enforcement in serializeDeletedCustomData() and exact boundary acceptance.
        constexpr qint64 kMaxTime = 253402300799LL;
        QMap<QString, qint64> outOfRange;
        outOfRange.insert(QStringLiteral("tooHigh"), 253402300800LL);
        outOfRange.insert(QStringLiteral("maxJsonInt"), 9007199254740991LL);
        QVERIFY(CustomData::serializeDeletedCustomData(outOfRange).isEmpty());
        outOfRange.insert(QStringLiteral("atMax"), kMaxTime);
        const QString serializedMax = CustomData::serializeDeletedCustomData(outOfRange);
        const auto parsedMax = CustomData::parseDeletedCustomData(serializedMax);
        QCOMPARE(parsedMax.size(), 1);
        QCOMPARE(parsedMax.value(QStringLiteral("atMax")), kMaxTime);

        // Verify set(), remove(), and rename() saturate cleanly at kMaxTime without overflow.
        QScopedPointer<Database> satDb(createTestDatabase());
        const QDateTime maxDt = QDateTime::fromSecsSinceEpoch(kMaxTime, Qt::UTC);
        satDb->metadata()->customData()->set(QStringLiteral("satKey"), QStringLiteral("v1"), maxDt);
        satDb->metadata()->customData()->set(QStringLiteral("satKey"), QStringLiteral("v2"));
        QCOMPARE(satDb->metadata()->customData()->lastModified(QStringLiteral("satKey")).toUTC().toSecsSinceEpoch(),
                 kMaxTime);
        satDb->metadata()->customData()->remove(QStringLiteral("satKey"));
        QCOMPARE(
            CustomData::parseDeletedCustomData(satDb->metadata()->customData()->value(CustomData::DeletedCustomData))
                .value(QStringLiteral("satKey")),
            kMaxTime);
        satDb->metadata()->customData()->set(QStringLiteral("satKey"), QStringLiteral("v3"));
        QCOMPARE(satDb->metadata()->customData()->lastModified(QStringLiteral("satKey")).toUTC().toSecsSinceEpoch(),
                 kMaxTime);
        QVERIFY(!satDb->metadata()->customData()->contains(CustomData::DeletedCustomData));
        satDb->metadata()->customData()->rename(QStringLiteral("satKey"), QStringLiteral("satRenamed"));
        QCOMPARE(
            CustomData::parseDeletedCustomData(satDb->metadata()->customData()->value(CustomData::DeletedCustomData))
                .value(QStringLiteral("satKey")),
            kMaxTime);
        satDb->metadata()->customData()->set(QStringLiteral("satTarget"), QStringLiteral("v1"), maxDt);
        satDb->metadata()->customData()->remove(QStringLiteral("satTarget"));
        satDb->metadata()->customData()->rename(QStringLiteral("satRenamed"), QStringLiteral("satTarget"));
        QCOMPARE(satDb->metadata()->customData()->lastModified(QStringLiteral("satTarget")).toUTC().toSecsSinceEpoch(),
                 kMaxTime);

        // Verify rename() ignores volatile keys when deletion tracking is enabled.
        satDb->metadata()->customData()->setLoadedItem(CustomData::DeletedCustomData,
                                                       {QStringLiteral("{\"satKey\":253402300799}"), {}});
        satDb->metadata()->customData()->rename(CustomData::DeletedCustomData, QStringLiteral("stolen"));
        QVERIFY(satDb->metadata()->customData()->contains(CustomData::DeletedCustomData));
        QVERIFY(!satDb->metadata()->customData()->contains(QStringLiteral("stolen")));
        satDb->metadata()->customData()->rename(QStringLiteral("satTarget"), CustomData::LastModified);
        QVERIFY(satDb->metadata()->customData()->contains(QStringLiteral("satTarget")));

        // Verify caller-supplied non-UTC valid timestamp is normalized to Qt::UTC.
        const QDateTime nonUtc(QDate(2026, 5, 1), QTime(12, 0, 0), Qt::OffsetFromUTC, 3600);
        satDb->metadata()->customData()->set(QStringLiteral("tzKey"), QStringLiteral("tzVal"), nonUtc);
        const QDateTime storedTz = satDb->metadata()->customData()->lastModified(QStringLiteral("tzKey"));
        QCOMPARE(storedTz.timeSpec(), Qt::UTC);
        QCOMPARE(storedTz.toSecsSinceEpoch(), nonUtc.toUTC().toSecsSinceEpoch());
    }

    // 8. setSkipDatabaseCustomData(true) leaves target pairings, sync settings, and existing icons untouched.
    {
        QScopedPointer<Database> target(createTestDatabase());
        QScopedPointer<Database> source(
            createTestDatabaseStructureClone(target.data(), Entry::CloneNoFlags, Group::CloneIncludeEntries));
        const QString pairing = CustomData::getKeyWithPrefix(CustomData::BrowserKeyPrefix, QStringLiteral("stay"));
        target->metadata()->customData()->set(pairing, QStringLiteral("keepPub"));
        target->metadata()->customData()->set(CustomData::SftpSyncSettings, QStringLiteral("local-sync"));
        const QUuid iconId = QUuid::createUuid();
        target->metadata()->addCustomIcon(iconId,
                                          QByteArrayLiteral("orig-icon"),
                                          QStringLiteral("Orig"),
                                          QDateTime(QDate(2026, 1, 1), QTime(0, 0, 0), Qt::UTC));
        m_clock->advanceSecond(5);
        source->metadata()->customData()->set(pairing, QStringLiteral("replacePub"));
        source->metadata()->customData()->remove(pairing);
        source->metadata()->customData()->set(CustomData::SftpSyncSettings, QStringLiteral("remote-sync"));
        source->metadata()->addCustomIcon(iconId,
                                          QByteArrayLiteral("new-icon"),
                                          QStringLiteral("New"),
                                          QDateTime(QDate(2026, 1, 2), QTime(0, 0, 0), Qt::UTC));
        source->addDeletedObject(iconId);

        Merger skip(source.data(), target.data());
        skip.setForcedMergeMode(Group::Synchronize);
        skip.setSkipDatabaseCustomData(true);
        QVERIFY(skip.merge().isEmpty());
        QCOMPARE(target->metadata()->customData()->value(pairing), QStringLiteral("keepPub"));
        QCOMPARE(target->metadata()->customData()->value(CustomData::SftpSyncSettings), QStringLiteral("local-sync"));
        QVERIFY(target->metadata()->hasCustomIcon(iconId));
        QCOMPARE(target->metadata()->customIcon(iconId).data, QByteArrayLiteral("orig-icon"));
    }

    // 9. KDBX 4.0 -> 4.1 round-trip persists per-item LastModificationTime and tombstones.
    {
        auto key = QSharedPointer<CompositeKey>::create();
        key->addKey(QSharedPointer<PasswordKey>::create(QStringLiteral("pw")));
        QScopedPointer<Database> db(createTestDatabase());
        db->setKey(key, false, true);
        auto kdf = KeePass2::uuidToKdf(KeePass2::KDF_ARGON2D);
        kdf->setRounds(2);
        db->changeKdf(kdf);
        const QDateTime tLive(QDate(2026, 6, 1), QTime(10, 0, 0), Qt::UTC);
        db->metadata()->customData()->set(QStringLiteral("liveKey"), QStringLiteral("liveVal"), tLive);
        db->metadata()->customData()->set(QStringLiteral("deadKey"), QStringLiteral("deadVal"), tLive);
        m_clock->advanceSecond(10);
        db->metadata()->customData()->remove(QStringLiteral("deadKey"));

        QBuffer buf;
        buf.open(QBuffer::ReadWrite);
        KeePass2Writer writer;
        QVERIFY(writer.writeDatabase(&buf, db.data()));
        QCOMPARE(writer.version(), KeePass2::FILE_VERSION_4_1);

        buf.seek(0);
        KeePass2Reader reader;
        Database reloaded;
        QVERIFY(reader.readDatabase(&buf, key, &reloaded));
        QCOMPARE(reader.version(), KeePass2::FILE_VERSION_4_1);
        QCOMPARE(reloaded.metadata()->customData()->value(QStringLiteral("liveKey")), QStringLiteral("liveVal"));
        QCOMPARE(reloaded.metadata()->customData()->lastModified(QStringLiteral("liveKey")).toUTC(), tLive);
        QVERIFY(!reloaded.metadata()->customData()->contains(QStringLiteral("deadKey")));
        const auto tombstones =
            CustomData::parseDeletedCustomData(reloaded.metadata()->customData()->value(CustomData::DeletedCustomData));
        QVERIFY(tombstones.contains(QStringLiteral("deadKey")));
    }
}

void TestMerge::testMasterKeySyncPropagation()
{
    auto makeKey = [](const QString& pw) {
        auto key = QSharedPointer<CompositeKey>::create();
        key->addKey(QSharedPointer<PasswordKey>::create(pw));
        return key;
    };
    auto fastAes4 = []() {
        auto kdf = KeePass2::uuidToKdf(KeePass2::KDF_AES_KDBX4);
        kdf->setRounds(1);
        return kdf;
    };

    const auto keyOld = makeKey(QStringLiteral("old-password"));
    const auto keyNew = makeKey(QStringLiteral("new-password"));

    // Local rotation propagates to remote even with zero entry changes.
    {
        QScopedPointer<Database> localDb(createTestDatabase());
        QScopedPointer<Database> remoteDb(
            createTestDatabaseStructureClone(localDb.data(), Entry::CloneIncludeHistory, Group::CloneIncludeEntries));
        localDb->changeKdf(fastAes4());
        remoteDb->changeKdf(fastAes4());
        QVERIFY(localDb->setKey(keyOld, true, true));
        QVERIFY(remoteDb->setKey(keyOld, true, true));
        const QDateTime oldTime = localDb->metadata()->databaseKeyChanged();
        remoteDb->metadata()->setDatabaseKeyChanged(oldTime);

        m_clock->advanceSecond(5);
        QVERIFY(localDb->setKey(keyNew, true, true));
        bool localUpdated = false;
        bool remoteUpdated = false;
        QString err;
        QVERIFY(
            Merger::synchronizeMasterKeys(localDb.data(), remoteDb.data(), false, localUpdated, remoteUpdated, &err));
        QVERIFY(!localUpdated);
        QVERIFY(remoteUpdated);
        QCOMPARE(remoteDb->key()->rawKey(), keyNew->rawKey());
        QCOMPARE(remoteDb->metadata()->databaseKeyChanged().toUTC(), localDb->metadata()->databaseKeyChanged().toUTC());
    }

    // Remote rotation propagates to local.
    {
        QScopedPointer<Database> localDb(createTestDatabase());
        QScopedPointer<Database> remoteDb(
            createTestDatabaseStructureClone(localDb.data(), Entry::CloneIncludeHistory, Group::CloneIncludeEntries));
        localDb->changeKdf(fastAes4());
        remoteDb->changeKdf(fastAes4());
        QVERIFY(localDb->setKey(keyOld, true, true));
        QVERIFY(remoteDb->setKey(keyOld, true, true));
        remoteDb->metadata()->setDatabaseKeyChanged(localDb->metadata()->databaseKeyChanged());

        m_clock->advanceSecond(5);
        QVERIFY(remoteDb->setKey(keyNew, true, true));
        bool localUpdated = false;
        bool remoteUpdated = false;
        QVERIFY(Merger::synchronizeMasterKeys(localDb.data(), remoteDb.data(), false, localUpdated, remoteUpdated));
        QVERIFY(localUpdated);
        QVERIFY(!remoteUpdated);
        QCOMPARE(localDb->key()->rawKey(), keyNew->rawKey());
    }

    // Concurrent entry edits + password rotation preserve all entries and encrypt both sides with newer key.
    {
        QScopedPointer<Database> localDb(createTestDatabase());
        QScopedPointer<Database> remoteDb(
            createTestDatabaseStructureClone(localDb.data(), Entry::CloneIncludeHistory, Group::CloneIncludeEntries));
        localDb->changeKdf(fastAes4());
        remoteDb->changeKdf(fastAes4());
        QVERIFY(localDb->setKey(keyOld, true, true));
        QVERIFY(remoteDb->setKey(keyOld, true, true));
        remoteDb->metadata()->setDatabaseKeyChanged(localDb->metadata()->databaseKeyChanged());

        m_clock->advanceSecond(2);
        auto* localNewEntry = localDb->rootGroup()->addEntryWithPath(QStringLiteral("/localAdded"));
        auto* remoteNewEntry = remoteDb->rootGroup()->addEntryWithPath(QStringLiteral("/remoteAdded"));
        const QUuid localUuid = localNewEntry->uuid();
        const QUuid remoteUuid = remoteNewEntry->uuid();
        m_clock->advanceSecond(3);
        QVERIFY(remoteDb->setKey(keyNew, true, true));

        Merger lr(localDb.data(), remoteDb.data());
        lr.setSyncMerge(true);
        lr.setForcedMergeMode(Group::Synchronize);
        lr.merge();
        Merger rl(remoteDb.data(), localDb.data());
        rl.setSyncMerge(true);
        rl.setForcedMergeMode(Group::Synchronize);
        rl.merge();
        bool localUpdated = false;
        bool remoteUpdated = false;
        QVERIFY(Merger::synchronizeMasterKeys(localDb.data(), remoteDb.data(), false, localUpdated, remoteUpdated));
        QVERIFY(localUpdated);
        QVERIFY(localDb->rootGroup()->findEntryByUuid(localUuid) != nullptr);
        QVERIFY(localDb->rootGroup()->findEntryByUuid(remoteUuid) != nullptr);
        QVERIFY(remoteDb->rootGroup()->findEntryByUuid(localUuid) != nullptr);
        QVERIFY(remoteDb->rootGroup()->findEntryByUuid(remoteUuid) != nullptr);

        QBuffer buf;
        buf.open(QBuffer::ReadWrite);
        KeePass2Writer writer;
        QVERIFY(writer.writeDatabase(&buf, localDb.data()));
        buf.seek(0);
        KeePass2Reader reader;
        Database reopened;
        QVERIFY(reader.readDatabase(&buf, keyNew, &reopened));
    }

    // Rapid same-second setKey advances databaseKeyChanged monotonically.
    {
        QScopedPointer<Database> db(createTestDatabase());
        db->changeKdf(fastAes4());
        QVERIFY(db->setKey(keyOld, true, true));
        const QDateTime t1 = db->metadata()->databaseKeyChanged();
        QVERIFY(db->setKey(keyNew, true, true));
        const QDateTime t2 = db->metadata()->databaseKeyChanged();
        QVERIFY(t2.toUTC().toSecsSinceEpoch() > t1.toUTC().toSecsSinceEpoch());
    }

    // Equal-second tie picks remote.
    {
        QScopedPointer<Database> localDb(createTestDatabase());
        QScopedPointer<Database> remoteDb(
            createTestDatabaseStructureClone(localDb.data(), Entry::CloneIncludeHistory, Group::CloneIncludeEntries));
        localDb->changeKdf(fastAes4());
        remoteDb->changeKdf(fastAes4());
        QVERIFY(localDb->setKey(keyOld, false, true));
        QVERIFY(remoteDb->setKey(keyNew, false, true));
        const QDateTime sameTime = Clock::serialized(m_clock->advanceSecond(10));
        localDb->metadata()->setDatabaseKeyChanged(sameTime);
        remoteDb->metadata()->setDatabaseKeyChanged(sameTime);

        bool localUpdated = false;
        bool remoteUpdated = false;
        QVERIFY(Merger::synchronizeMasterKeys(localDb.data(), remoteDb.data(), false, localUpdated, remoteUpdated));
        QVERIFY(localUpdated);
        QVERIFY(!remoteUpdated);
        QCOMPARE(localDb->key()->rawKey(), keyNew->rawKey());
    }

    // Merger::planMasterKeySync() returns KeepSame, UseLocal, or UseRemote consistently.
    {
        QScopedPointer<Database> localDb(createTestDatabase());
        QScopedPointer<Database> remoteDb(
            createTestDatabaseStructureClone(localDb.data(), Entry::CloneIncludeHistory, Group::CloneIncludeEntries));
        localDb->changeKdf(fastAes4());
        remoteDb->changeKdf(fastAes4());
        const QDateTime tBase = Clock::serialized(m_clock->advanceSecond(10));
        QVERIFY(localDb->setKey(keyOld, false, true));
        QVERIFY(remoteDb->setKey(keyOld, false, true));
        localDb->metadata()->setDatabaseKeyChanged(tBase);
        remoteDb->metadata()->setDatabaseKeyChanged(tBase);
        QCOMPARE(Merger::planMasterKeySync(localDb.data(), remoteDb.data(), false),
                 Merger::MasterKeySyncDecision::KeepSame);
        QCOMPARE(Merger::planMasterKeySync(localDb.data(), remoteDb.data(), true),
                 Merger::MasterKeySyncDecision::UseRemote);

        const QDateTime tNewer = tBase.addSecs(5);
        localDb->metadata()->setDatabaseKeyChanged(tNewer);
        QCOMPARE(Merger::planMasterKeySync(localDb.data(), remoteDb.data(), true),
                 Merger::MasterKeySyncDecision::UseLocal);

        QVERIFY(remoteDb->setKey(keyNew, false, true));
        QCOMPARE(Merger::planMasterKeySync(localDb.data(), remoteDb.data(), false),
                 Merger::MasterKeySyncDecision::UseLocal);

        remoteDb->metadata()->setDatabaseKeyChanged(tNewer.addSecs(5));
        QCOMPARE(Merger::planMasterKeySync(localDb.data(), remoteDb.data(), false),
                 Merger::MasterKeySyncDecision::UseRemote);
    }

    // Local Argon2 KDBX 4 vault preserves its KDF and cipher when adopting a newer key from an AES-KDF KDBX 3.1 vault.
    {
        QScopedPointer<Database> localDb(createTestDatabase());
        QScopedPointer<Database> remoteDb(
            createTestDatabaseStructureClone(localDb.data(), Entry::CloneIncludeHistory, Group::CloneIncludeEntries));
        auto argon2 = KeePass2::uuidToKdf(KeePass2::KDF_ARGON2D);
        argon2->setRounds(2);
        localDb->changeKdf(argon2);
        QVERIFY(localDb->setKey(keyOld, false, true));
        localDb->setFormatVersion(KeePass2::FILE_VERSION_4);
        const QUuid localCipher = localDb->cipher();

        auto aes3 = KeePass2::uuidToKdf(KeePass2::KDF_AES_KDBX3);
        aes3->setRounds(1000);
        remoteDb->changeKdf(aes3);
        QVERIFY(remoteDb->setKey(keyNew, false, true));
        remoteDb->setFormatVersion(KeePass2::FILE_VERSION_3_1);

        const QDateTime tOld = Clock::serialized(m_clock->advanceSecond(10));
        localDb->metadata()->setDatabaseKeyChanged(tOld);
        remoteDb->metadata()->setDatabaseKeyChanged(tOld.addSecs(5));

        bool localUpdated = false;
        bool remoteUpdated = false;
        QVERIFY(Merger::synchronizeMasterKeys(localDb.data(), remoteDb.data(), false, localUpdated, remoteUpdated));
        QVERIFY(localUpdated);
        QVERIFY(!remoteUpdated);
        QCOMPARE(localDb->key()->rawKey(), keyNew->rawKey());
        QCOMPARE(localDb->kdf()->uuid(), KeePass2::KDF_ARGON2D);
        QCOMPARE(localDb->cipher(), localCipher);
    }
}

void TestMerge::testGroupConflictFullFieldSync()
{
    auto syncPair = [](Database* a, Database* b) {
        Merger ab(a, b);
        ab.setSyncMerge(true);
        ab.setForcedMergeMode(Group::Synchronize);
        const auto cb = ab.merge();
        Merger ba(b, a);
        ba.setSyncMerge(true);
        ba.setForcedMergeMode(Group::Synchronize);
        const auto ca = ba.merge();
        return ca.size() + cb.size();
    };

    QScopedPointer<Database> a(createTestDatabase());
    QScopedPointer<Database> b(
        createTestDatabaseStructureClone(a.data(), Entry::CloneNoFlags, Group::CloneIncludeEntries));
    Group* ga = a->rootGroup()->findChildByName(QStringLiteral("group1"));
    Group* gb = b->rootGroup()->findChildByName(QStringLiteral("group1"));
    QVERIFY(ga && gb);
    const QUuid customIconUuid = QUuid::createUuid();
    a->metadata()->addCustomIcon(customIconUuid, QByteArrayLiteral("g-icon"));
    b->metadata()->addCustomIcon(customIconUuid, QByteArrayLiteral("g-icon"));

    m_clock->advanceSecond(5);
    ga->setDefaultAutoTypeSequence(QStringLiteral("{USERNAME}{ENTER}"));
    ga->setAutoTypeEnabled(Group::Disable);
    ga->setSearchingEnabled(Group::Disable);
    ga->setTags(QStringLiteral("work,critical"));
    ga->setExpires(true);
    const QDateTime expiry(QDate(2030, 1, 2), QTime(3, 4, 5), Qt::UTC);
    ga->setExpiryTime(expiry);
    ga->setIcon(customIconUuid);
    ga->customData()->set(QStringLiteral("KPXC_BROWSER_HIDE"), QStringLiteral("true"));
    ga->customData()->set(QStringLiteral("KPXC_BROWSER_RESTRICT_KEY"), QStringLiteral("key1"));
    ga->customData()->set(QStringLiteral("KPXC_BROWSER_SKIP_AUTOSUBMIT"), QStringLiteral("true"));

    QVERIFY(syncPair(a.data(), b.data()) > 0);
    QCOMPARE(gb->defaultAutoTypeSequence(), QStringLiteral("{USERNAME}{ENTER}"));
    QCOMPARE(gb->autoTypeEnabled(), Group::Disable);
    QCOMPARE(gb->searchingEnabled(), Group::Disable);
    QCOMPARE(gb->tags(), QStringLiteral("work,critical"));
    QCOMPARE(gb->timeInfo().expires(), true);
    QCOMPARE(Clock::serialized(gb->timeInfo().expiryTime().toUTC()), expiry);
    QCOMPARE(gb->iconUuid(), customIconUuid);
    QCOMPARE(gb->customData()->value(QStringLiteral("KPXC_BROWSER_HIDE")), QStringLiteral("true"));
    QCOMPARE(gb->customData()->value(QStringLiteral("KPXC_BROWSER_RESTRICT_KEY")), QStringLiteral("key1"));
    QCOMPARE(gb->customData()->value(QStringLiteral("KPXC_BROWSER_SKIP_AUTOSUBMIT")), QStringLiteral("true"));
    QCOMPARE(syncPair(a.data(), b.data()), 0);

    // Removing overrides and switching back to a standard icon propagates cleanly.
    m_clock->advanceSecond(5);
    ga->setIcon(Group::DefaultIconNumber);
    ga->setExpires(false);
    ga->customData()->remove(QStringLiteral("KPXC_BROWSER_HIDE"));
    ga->customData()->remove(QStringLiteral("KPXC_BROWSER_RESTRICT_KEY"));
    QVERIFY(syncPair(a.data(), b.data()) > 0);
    QVERIFY(gb->iconUuid().isNull());
    QCOMPARE(gb->iconNumber(), Group::DefaultIconNumber);
    QCOMPARE(gb->timeInfo().expires(), false);
    QVERIFY(!gb->customData()->contains(QStringLiteral("KPXC_BROWSER_HIDE")));
    QVERIFY(!gb->customData()->contains(QStringLiteral("KPXC_BROWSER_RESTRICT_KEY")));
    QCOMPARE(gb->customData()->value(QStringLiteral("KPXC_BROWSER_SKIP_AUTOSUBMIT")), QStringLiteral("true"));

    // Same-second conflict converges symmetrically in both merge directions.
    {
        QScopedPointer<Database> x(createTestDatabase());
        QScopedPointer<Database> y(
            createTestDatabaseStructureClone(x.data(), Entry::CloneNoFlags, Group::CloneIncludeEntries));
        const QDateTime sameSec = Clock::serialized(m_clock->advanceSecond(5));
        Group* gx = x->rootGroup()->findChildByName(QStringLiteral("group1"));
        Group* gy = y->rootGroup()->findChildByName(QStringLiteral("group1"));
        gx->setTags(QStringLiteral("alpha"));
        gy->setTags(QStringLiteral("beta"));
        TimeInfo ti = gx->timeInfo();
        ti.setLastModificationTime(sameSec);
        gx->setTimeInfo(ti);
        gy->setTimeInfo(ti);

        QVERIFY(syncPair(x.data(), y.data()) > 0);
        QCOMPARE(gx->tags(), gy->tags());
        QCOMPARE(syncPair(x.data(), y.data()), 0);
    }

    // Same-second group edit vs deletion keeps the edited group; non-empty deleted group survives.
    {
        QScopedPointer<Database> x(createTestDatabase());
        QScopedPointer<Database> y(
            createTestDatabaseStructureClone(x.data(), Entry::CloneNoFlags, Group::CloneIncludeEntries));
        Group* gx = x->rootGroup()->findChildByName(QStringLiteral("group2"));
        Group* gy = y->rootGroup()->findChildByName(QStringLiteral("group2"));
        const QUuid g2Uuid = gx->uuid();
        m_clock->advanceSecond(5);
        gx->setName(QStringLiteral("group2-edited"));
        delete gy;

        syncPair(x.data(), y.data());
        QVERIFY(x->rootGroup()->findGroupByUuid(g2Uuid) != nullptr);
        QVERIFY(y->rootGroup()->findGroupByUuid(g2Uuid) != nullptr);

        // Non-empty group1 survives deletion even with an older modification time.
        Group* g1x = x->rootGroup()->findChildByName(QStringLiteral("group1"));
        const QUuid g1Uuid = g1x->uuid();
        m_clock->advanceSecond(10);
        y->addDeletedObject(g1Uuid);
        syncPair(y.data(), x.data());
        QVERIFY(x->rootGroup()->findGroupByUuid(g1Uuid) != nullptr);
    }

    // ShareImport (setSkipDatabaseCustomData(true)) preserves recipient group custom data and avoids
    // injecting KeeShare/Reference onto existing groups when the sender group wins or ties.
    {
        QScopedPointer<Database> recipient(createTestDatabase());
        QScopedPointer<Database> sender(
            createTestDatabaseStructureClone(recipient.data(), Entry::CloneNoFlags, Group::CloneIncludeEntries));
        Group* rg = recipient->rootGroup()->findChildByName(QStringLiteral("group1"));
        Group* sg = sender->rootGroup()->findChildByName(QStringLiteral("group1"));
        rg->customData()->set(QStringLiteral("KPXC_BROWSER_RESTRICT_KEY"), QStringLiteral("rec-key"));
        rg->customData()->set(QStringLiteral("KPXC_BROWSER_HIDE"), QStringLiteral("true"));
        sg->customData()->set(QStringLiteral("KeeShare/Reference"), QStringLiteral("sender-ref"));

        m_clock->advanceSecond(5);
        sg->setName(QStringLiteral("group1-renamed"));

        Merger importMerge(sender.data(), recipient.data());
        importMerge.setForcedMergeMode(Group::Synchronize);
        importMerge.setSkipDatabaseCustomData(true);
        importMerge.merge();

        QCOMPARE(rg->name(), QStringLiteral("group1-renamed"));
        QCOMPARE(rg->customData()->value(QStringLiteral("KPXC_BROWSER_RESTRICT_KEY")), QStringLiteral("rec-key"));
        QCOMPARE(rg->customData()->value(QStringLiteral("KPXC_BROWSER_HIDE")), QStringLiteral("true"));
        QVERIFY(!rg->customData()->contains(QStringLiteral("KeeShare/Reference")));
    }
}

void TestMerge::testCustomIconAndVaultMetadataSync()
{
    auto syncPair = [](Database* a, Database* b) {
        Merger ab(a, b);
        ab.setSyncMerge(true);
        ab.setForcedMergeMode(Group::Synchronize);
        const auto cb = ab.merge();
        Merger ba(b, a);
        ba.setSyncMerge(true);
        ba.setForcedMergeMode(Group::Synchronize);
        const auto ca = ba.merge();
        return ca.size() + cb.size();
    };

    // Custom icons: deletion honors DeletedObjects, concurrent distinct icons survive,
    // newer modified icon beats older tombstone and drops it, missing icon without tombstone survives.
    {
        QScopedPointer<Database> a(createTestDatabase());
        QScopedPointer<Database> b(
            createTestDatabaseStructureClone(a.data(), Entry::CloneNoFlags, Group::CloneIncludeEntries));
        const QUuid delIcon = QUuid::createUuid();
        const QUuid keepIcon = QUuid::createUuid();
        const QUuid aOnly = QUuid::createUuid();
        const QUuid bOnly = QUuid::createUuid();
        const QUuid revived = QUuid::createUuid();

        const QDateTime t0 = Clock::serialized(m_clock->advanceSecond(1));
        a->metadata()->addCustomIcon(delIcon, QByteArrayLiteral("del"), QStringLiteral("del"), t0);
        a->metadata()->addCustomIcon(revived, QByteArrayLiteral("rev0"), QStringLiteral("rev0"), t0);
        QVERIFY(syncPair(a.data(), b.data()) > 0);
        a->metadata()->addCustomIcon(keepIcon, QByteArrayLiteral("keep"), QStringLiteral("keep"), t0);

        m_clock->advanceSecond(5);
        a->metadata()->removeCustomIcon(delIcon);
        b->metadata()->removeCustomIcon(revived);
        a->metadata()->addCustomIcon(aOnly, QByteArrayLiteral("a"), QStringLiteral("a"), t0);
        b->metadata()->addCustomIcon(bOnly, QByteArrayLiteral("b"), QStringLiteral("b"), t0);

        const QDateTime tNewer = Clock::serialized(m_clock->advanceSecond(5));
        a->metadata()->removeCustomIconSilent(revived);
        a->metadata()->addCustomIcon(revived, QByteArrayLiteral("rev1"), QStringLiteral("rev1"), tNewer);

        QVERIFY(syncPair(a.data(), b.data()) > 0);
        QVERIFY(!a->metadata()->hasCustomIcon(delIcon));
        QVERIFY(!b->metadata()->hasCustomIcon(delIcon));
        QVERIFY(a->metadata()->hasCustomIcon(keepIcon));
        QVERIFY(b->metadata()->hasCustomIcon(keepIcon));
        QVERIFY(a->metadata()->hasCustomIcon(aOnly));
        QVERIFY(b->metadata()->hasCustomIcon(bOnly));
        QVERIFY(b->metadata()->hasCustomIcon(revived));
        QCOMPARE(b->metadata()->customIcon(revived).data, QByteArrayLiteral("rev1"));
        QVERIFY(!a->containsDeletedObject(revived));
        QVERIFY(!b->containsDeletedObject(revived));
        QCOMPARE(syncPair(a.data(), b.data()), 0);
    }

    // Vault name, description, defaultUserName, entryTemplatesGroup, color, and MemoryProtection flags.
    {
        QScopedPointer<Database> a(createTestDatabase());
        QScopedPointer<Database> b(
            createTestDatabaseStructureClone(a.data(), Entry::CloneNoFlags, Group::CloneIncludeEntries));
        Group* tmplA = a->rootGroup()->findChildByName(QStringLiteral("group2"));
        m_clock->advanceSecond(5);
        a->metadata()->setName(QStringLiteral("Vault A"));
        a->metadata()->setDescription(QStringLiteral("Desc A"));
        a->metadata()->setDefaultUserName(QStringLiteral("alice"));
        a->metadata()->setEntryTemplatesGroup(tmplA);
        a->metadata()->setColor(QStringLiteral("#112233"));
        a->metadata()->setProtectTitle(true);
        a->metadata()->setProtectNotes(true);

        QVERIFY(syncPair(a.data(), b.data()) > 0);
        QCOMPARE(b->metadata()->name(), QStringLiteral("Vault A"));
        QCOMPARE(b->metadata()->description(), QStringLiteral("Desc A"));
        QCOMPARE(b->metadata()->defaultUserName(), QStringLiteral("alice"));
        QVERIFY(b->metadata()->entryTemplatesGroup() != nullptr);
        QCOMPARE(b->metadata()->entryTemplatesGroup()->uuid(), tmplA->uuid());
        QCOMPARE(b->metadata()->color(), QStringLiteral("#112233"));
        QCOMPARE(b->metadata()->protectTitle(), true);
        QCOMPARE(b->metadata()->protectNotes(), true);
        QCOMPARE(syncPair(a.data(), b.data()), 0);

        // Same-second tie-break converges deterministically.
        const QDateTime tie = Clock::serialized(m_clock->advanceSecond(5));
        a->metadata()->setUpdateDatetime(false);
        b->metadata()->setUpdateDatetime(false);
        a->metadata()->setName(QStringLiteral("TieOne"));
        a->metadata()->setNameChanged(tie);
        b->metadata()->setName(QStringLiteral("TieTwo"));
        b->metadata()->setNameChanged(tie);
        a->metadata()->setColor(QStringLiteral("#aa0000"));
        a->metadata()->setSettingsChanged(tie);
        b->metadata()->setColor(QStringLiteral("#0000aa"));
        b->metadata()->setSettingsChanged(tie);
        a->metadata()->setUpdateDatetime(true);
        b->metadata()->setUpdateDatetime(true);

        QVERIFY(syncPair(a.data(), b.data()) > 0);
        QCOMPARE(a->metadata()->name(), b->metadata()->name());
        QCOMPARE(a->metadata()->color(), b->metadata()->color());
        QCOMPARE(syncPair(a.data(), b.data()), 0);
    }

    // F4: Absent SettingsChanged / MasterKeyChanged in KDBX 3.1 XML defaults to 0001-01-01T00:00:00Z so
    // local edits and explicit MasterKeyChanged timestamps are preserved even when the server copy is opened later.
    {
        const QDateTime minEpoch = QDateTime::fromSecsSinceEpoch(-62135596800LL, Qt::UTC);
        const QByteArray kdbx31Xml = QByteArrayLiteral(
            "<?xml version=\"1.0\" encoding=\"utf-8\" standalone=\"yes\"?>"
            "<KeePassFile><Meta><DatabaseName>Legacy</DatabaseName><Color>#000000</Color>"
            "<MemoryProtection><ProtectTitle>False</ProtectTitle><ProtectUserName>False</ProtectUserName>"
            "<ProtectPassword>True</ProtectPassword><ProtectURL>False</ProtectURL><ProtectNotes>False</ProtectNotes>"
            "</MemoryProtection></Meta><Root><Group><UUID>AAAAAAAAAAAAAAAAAAAAAA==</UUID><Name>Root</Name>"
            "</Group></Root></KeePassFile>");
        QBuffer xmlBuf;
        xmlBuf.setData(kdbx31Xml);
        xmlBuf.open(QIODevice::ReadOnly);
        Database serverLegacy;
        KdbxXmlReader xmlReader(KeePass2::FILE_VERSION_3_1);
        xmlReader.readDatabase(&xmlBuf, &serverLegacy);
        QVERIFY(!xmlReader.hasError());
        QCOMPARE(serverLegacy.metadata()->settingsChanged().toUTC(), minEpoch);
        QCOMPARE(serverLegacy.metadata()->databaseKeyChanged().toUTC(), minEpoch);

        QScopedPointer<Database> localEdited(
            createTestDatabaseStructureClone(&serverLegacy, Entry::CloneNoFlags, Group::CloneIncludeEntries));
        localEdited->metadata()->setColor(QStringLiteral("#224466"));
        localEdited->metadata()->setProtectNotes(true);
        localEdited->metadata()->setDatabaseKeyChanged(Clock::serialized(m_clock->advanceSecond(5)));

        QVERIFY(syncPair(localEdited.data(), &serverLegacy) > 0);
        QCOMPARE(serverLegacy.metadata()->color(), QStringLiteral("#224466"));
        QCOMPARE(serverLegacy.metadata()->protectNotes(), true);
        QCOMPARE(localEdited->metadata()->color(), QStringLiteral("#224466"));
        QCOMPARE(localEdited->metadata()->protectNotes(), true);

        auto keyOld = QSharedPointer<CompositeKey>::create();
        keyOld->addKey(QSharedPointer<PasswordKey>::create(QStringLiteral("pw-old")));
        auto keyNew = QSharedPointer<CompositeKey>::create();
        keyNew->addKey(QSharedPointer<PasswordKey>::create(QStringLiteral("pw-new")));
        auto fastAes = KeePass2::uuidToKdf(KeePass2::KDF_AES_KDBX4);
        fastAes->setRounds(1);
        localEdited->changeKdf(fastAes);
        QVERIFY(localEdited->setKey(keyOld, false, true));
        localEdited->metadata()->setDatabaseKeyChanged(Clock::serialized(m_clock->advanceSecond(5)));
        QVERIFY(serverLegacy.setKey(keyNew, false, true));
        serverLegacy.metadata()->setDatabaseKeyChanged(minEpoch);
        QCOMPARE(Merger::planMasterKeySync(localEdited.data(), &serverLegacy, false),
                 Merger::MasterKeySyncDecision::UseLocal);
    }

    // F5: Syncing a freshly created database does not blank established description, default username, or color.
    {
        QScopedPointer<Database> established(createTestDatabase());
        m_clock->advanceSecond(5);
        established->metadata()->setDescription(QStringLiteral("Established description"));
        established->metadata()->setDefaultUserName(QStringLiteral("alice"));
        established->metadata()->setColor(QStringLiteral("#336699"));

        m_clock->advanceSecond(60);
        QScopedPointer<Database> fresh(
            createTestDatabaseStructureClone(established.data(), Entry::CloneNoFlags, Group::CloneIncludeEntries));
        fresh->metadata()->clear();

        QVERIFY(syncPair(fresh.data(), established.data()) > 0);
        QCOMPARE(established->metadata()->description(), QStringLiteral("Established description"));
        QCOMPARE(established->metadata()->defaultUserName(), QStringLiteral("alice"));
        QCOMPARE(established->metadata()->color(), QStringLiteral("#336699"));
        QCOMPARE(fresh->metadata()->description(), QStringLiteral("Established description"));
        QCOMPARE(fresh->metadata()->defaultUserName(), QStringLiteral("alice"));
        QCOMPARE(fresh->metadata()->color(), QStringLiteral("#336699"));
    }
}

void TestMerge::testCrossPlatformGoldenVectors()
{
    QMap<QString, qint64> sample;
    sample.insert(QStringLiteral("zeta"), 1767218400LL);
    sample.insert(QStringLiteral("alpha"), 1767218401LL);
    sample.insert(QStringLiteral("KPXC_BROWSER_chrome"), 1767218402LL);
    sample.insert(QStringLiteral("caf\u00e9"), 1767218403LL);
    sample.insert(QStringLiteral("\u03b1"), 1767218404LL);
    const QString serialized = CustomData::serializeDeletedCustomData(sample);
    QVERIFY(!serialized.isEmpty());
    QCOMPARE(CustomData::parseDeletedCustomData(serialized), sample);

    const QString valA = QStringLiteral("value-alpha");
    const QString valB = QStringLiteral("value-beta");
    const QByteArray hashA = QCryptographicHash::hash(valA.toUtf8(), QCryptographicHash::Sha256);
    const QByteArray hashB = QCryptographicHash::hash(valB.toUtf8(), QCryptographicHash::Sha256);
    const bool bWins = std::memcmp(hashA.constData(), hashB.constData(), static_cast<size_t>(hashA.size())) < 0;
    const QString expectedWinner = bWins ? valB : valA;

    QScopedPointer<Database> a(createTestDatabase());
    QScopedPointer<Database> b(
        createTestDatabaseStructureClone(a.data(), Entry::CloneNoFlags, Group::CloneIncludeEntries));
    const QDateTime tie = QDateTime(QDate(2026, 12, 31), QTime(22, 0, 0), Qt::UTC);
    a->metadata()->customData()->setLoadedItem(QStringLiteral("tieKey"), {valA, tie});
    b->metadata()->customData()->setLoadedItem(QStringLiteral("tieKey"), {valB, tie});
    Merger ab(a.data(), b.data());
    ab.setForcedMergeMode(Group::Synchronize);
    ab.merge();
    Merger ba(b.data(), a.data());
    ba.setForcedMergeMode(Group::Synchronize);
    ba.merge();
    QCOMPARE(a->metadata()->customData()->value(QStringLiteral("tieKey")), expectedWinner);
    QCOMPARE(b->metadata()->customData()->value(QStringLiteral("tieKey")), expectedWinner);

    qInfo().noquote() << "GOLDEN_TOMBSTONE_JSON:" << serialized;
    qInfo().noquote() << "GOLDEN_SHA256_A:" << QString::fromLatin1(hashA.toHex());
    qInfo().noquote() << "GOLDEN_SHA256_B:" << QString::fromLatin1(hashB.toHex());
    qInfo().noquote() << "GOLDEN_TIE_WINNER:" << expectedWinner;

    auto addBeU32 = [](QCryptographicHash& h, quint32 v) {
        const char buf[4] = {static_cast<char>((v >> 24) & 0xff),
                             static_cast<char>((v >> 16) & 0xff),
                             static_cast<char>((v >> 8) & 0xff),
                             static_cast<char>(v & 0xff)};
        h.addData(buf, 4);
    };
    auto addBytes = [&addBeU32](QCryptographicHash& h, const QByteArray& bytes) {
        addBeU32(h, static_cast<quint32>(bytes.size()));
        if (!bytes.isEmpty()) {
            h.addData(bytes);
        }
    };
    auto addU8 = [](QCryptographicHash& h, quint8 v) {
        const char b = static_cast<char>(v);
        h.addData(&b, 1);
    };

    // Settings A/B golden vector (normalized lower hex RGB).
    {
        auto hashSettings = [&](const QByteArray& colorUtf8, bool pt, bool pu, bool pp, bool purl, bool pn) {
            QCryptographicHash h(QCryptographicHash::Sha256);
            constexpr char Domain[] = "kpwm-settings-digest-v1";
            h.addData(Domain, sizeof(Domain));
            addBytes(h, colorUtf8);
            addU8(h, pt ? 1u : 0u);
            addU8(h, pu ? 1u : 0u);
            addU8(h, pp ? 1u : 0u);
            addU8(h, purl ? 1u : 0u);
            addU8(h, pn ? 1u : 0u);
            return h.result();
        };
        const QByteArray sHashA = hashSettings(QByteArrayLiteral("#112233"), false, true, true, false, true);
        const QByteArray sHashB = hashSettings(QByteArray(), false, false, true, false, false);
        const bool settingsBWins =
            std::memcmp(sHashA.constData(), sHashB.constData(), static_cast<size_t>(sHashA.size())) < 0;

        QScopedPointer<Database> sA(createTestDatabase());
        QScopedPointer<Database> sB(
            createTestDatabaseStructureClone(sA.data(), Entry::CloneNoFlags, Group::CloneIncludeEntries));
        sA->metadata()->setUpdateDatetime(false);
        sB->metadata()->setUpdateDatetime(false);
        sA->metadata()->setColor(QStringLiteral("#112233"));
        sA->metadata()->setProtectTitle(false);
        sA->metadata()->setProtectUsername(true);
        sA->metadata()->setProtectPassword(true);
        sA->metadata()->setProtectUrl(false);
        sA->metadata()->setProtectNotes(true);
        sA->metadata()->setSettingsChanged(tie);
        sB->metadata()->setColor(QString());
        sB->metadata()->setProtectTitle(false);
        sB->metadata()->setProtectUsername(false);
        sB->metadata()->setProtectPassword(true);
        sB->metadata()->setProtectUrl(false);
        sB->metadata()->setProtectNotes(false);
        sB->metadata()->setSettingsChanged(tie);
        sA->metadata()->setUpdateDatetime(true);
        sB->metadata()->setUpdateDatetime(true);

        Merger abS(sA.data(), sB.data());
        abS.setForcedMergeMode(Group::Synchronize);
        abS.merge();
        Merger baS(sB.data(), sA.data());
        baS.setForcedMergeMode(Group::Synchronize);
        baS.merge();

        const QString expectedColor = settingsBWins ? QString() : QStringLiteral("#112233");
        QCOMPARE(sA->metadata()->color(), expectedColor);
        QCOMPARE(sB->metadata()->color(), expectedColor);
        QCOMPARE(sA->metadata()->protectUsername(), !settingsBWins);
        QCOMPARE(sA->metadata()->protectNotes(), !settingsBWins);

        qInfo().noquote() << "GOLDEN_SETTINGS_SHA256_A:" << QString::fromLatin1(sHashA.toHex());
        qInfo().noquote() << "GOLDEN_SETTINGS_SHA256_B:" << QString::fromLatin1(sHashB.toHex());
        qInfo().noquote() << "GOLDEN_SETTINGS_WINNER:" << (settingsBWins ? QStringLiteral("B") : QStringLiteral("A"));
    }

    // Icon A/B golden vector.
    {
        const QUuid iconUuid(QStringLiteral("{01020304-0506-0708-090a-0b0c0d0e0f10}"));
        const QByteArray dataA("\x01\x02\x03", 3);
        const QByteArray dataB("\x04\x05\x06", 3);
        auto hashIcon = [&](const QByteArray& nameUtf8, const QByteArray& data) {
            QCryptographicHash h(QCryptographicHash::Sha256);
            constexpr char Domain[] = "kpwm-icon-digest-v1";
            h.addData(Domain, sizeof(Domain));
            h.addData(iconUuid.toRfc4122());
            addBytes(h, nameUtf8);
            addBytes(h, data);
            return h.result();
        };
        const QByteArray iHashA = hashIcon(QByteArrayLiteral("icon-a"), dataA);
        const QByteArray iHashB = hashIcon(QByteArrayLiteral("icon-b"), dataB);
        const bool iconBWins =
            std::memcmp(iHashA.constData(), iHashB.constData(), static_cast<size_t>(iHashA.size())) < 0;

        QScopedPointer<Database> iA(createTestDatabase());
        QScopedPointer<Database> iB(
            createTestDatabaseStructureClone(iA.data(), Entry::CloneNoFlags, Group::CloneIncludeEntries));
        iA->metadata()->addCustomIcon(iconUuid, dataA, QStringLiteral("icon-a"), tie);
        iB->metadata()->addCustomIcon(iconUuid, dataB, QStringLiteral("icon-b"), tie);

        Merger abI(iA.data(), iB.data());
        abI.setForcedMergeMode(Group::Synchronize);
        abI.merge();
        Merger baI(iB.data(), iA.data());
        baI.setForcedMergeMode(Group::Synchronize);
        baI.merge();

        const QString expectedName = iconBWins ? QStringLiteral("icon-b") : QStringLiteral("icon-a");
        const QByteArray expectedData = iconBWins ? dataB : dataA;
        QCOMPARE(iA->metadata()->customIcon(iconUuid).name, expectedName);
        QCOMPARE(iB->metadata()->customIcon(iconUuid).name, expectedName);
        QCOMPARE(iA->metadata()->customIcon(iconUuid).data, expectedData);
        QCOMPARE(iB->metadata()->customIcon(iconUuid).data, expectedData);

        qInfo().noquote() << "GOLDEN_ICON_SHA256_A:" << QString::fromLatin1(iHashA.toHex());
        qInfo().noquote() << "GOLDEN_ICON_SHA256_B:" << QString::fromLatin1(iHashB.toHex());
        qInfo().noquote() << "GOLDEN_ICON_WINNER:" << (iconBWins ? QStringLiteral("B") : QStringLiteral("A"));
    }
}

void TestMerge::testRandomizedMultiDeviceSyncConvergence()
{
    auto snapshotDb = [](const Database* db) {
        QStringList parts;
        const auto* cd = db->metadata()->customData();
        QStringList cdKeys;
        for (const QString& k : cd->keys()) {
            if (!CustomData::isVolatileKey(k)) {
                cdKeys << k;
            }
        }
        cdKeys.sort();
        for (const QString& k : cdKeys) {
            parts << QStringLiteral("CD:%1=%2@%3")
                         .arg(k, cd->value(k))
                         .arg(cd->lastModified(k).isValid() ? cd->lastModified(k).toUTC().toSecsSinceEpoch() : -1);
        }
        parts << QStringLiteral("DEL_CD:%1").arg(cd->value(CustomData::DeletedCustomData));

        QStringList iconIds;
        for (const QUuid& u : db->metadata()->customIconsOrder()) {
            iconIds << u.toString();
        }
        iconIds.sort();
        for (const QString& id : iconIds) {
            const auto icon = db->metadata()->customIcon(QUuid::fromString(id));
            parts << QStringLiteral("ICON:%1=%2:%3@%4")
                         .arg(id, QString::fromLatin1(icon.data.toHex()), icon.name)
                         .arg(icon.lastModified.isValid() ? icon.lastModified.toUTC().toSecsSinceEpoch() : -1);
        }

        QStringList groupIds;
        for (const Group* g : db->rootGroup()->groupsRecursive(false)) {
            groupIds << g->uuid().toString();
        }
        groupIds.sort();
        for (const QString& id : groupIds) {
            const Group* g = db->rootGroup()->findGroupByUuid(QUuid::fromString(id));
            parts << QStringLiteral("GRP:%1=%2|%3|%4@%5")
                         .arg(id, g->name(), g->tags(), g->customData()->value(QStringLiteral("KPXC_BROWSER_HIDE")))
                         .arg(Clock::serialized(g->timeInfo().lastModificationTime()).toUTC().toSecsSinceEpoch());
        }

        QStringList entryIds;
        for (const Entry* e : db->rootGroup()->entriesRecursive(false)) {
            entryIds << e->uuid().toString();
        }
        entryIds.sort();
        for (const QString& id : entryIds) {
            const Entry* e = db->rootGroup()->findEntryByUuid(QUuid::fromString(id));
            parts << QStringLiteral("ENT:%1=%2@%3")
                         .arg(id, e->password())
                         .arg(Clock::serialized(e->timeInfo().lastModificationTime()).toUTC().toSecsSinceEpoch());
        }
        return parts.join(QLatin1Char('\n'));
    };

    auto syncTwoWay = [](Database* x, Database* y) {
        Merger xy(x, y);
        xy.setSyncMerge(true);
        xy.setForcedMergeMode(Group::Synchronize);
        const auto c1 = xy.merge();
        Merger yx(y, x);
        yx.setSyncMerge(true);
        yx.setForcedMergeMode(Group::Synchronize);
        const auto c2 = yx.merge();
        return c1.size() + c2.size();
    };

    auto cloneFullDb = [](const Database* src) {
        auto* dst = new Database();
        dst->setFormatVersion(src->formatVersion());
        auto* oldRoot =
            dst->setRootGroup(src->rootGroup()->clone(Entry::CloneIncludeHistory, Group::CloneIncludeEntries));
        delete oldRoot;
        dst->setDeletedObjects(src->deletedObjects());
        dst->metadata()->customData()->copyDataFrom(src->metadata()->customData());
        for (const QUuid& u : src->metadata()->customIconsOrder()) {
            dst->metadata()->addCustomIcon(u, src->metadata()->customIcon(u));
        }
        return dst;
    };

    const QStringList keyPool = {QStringLiteral("KPXC_BROWSER_a"),
                                 QStringLiteral("_CREATED_a"),
                                 QStringLiteral("KPXC_BROWSER_b"),
                                 QStringLiteral("custom_x")};
    const QList<QUuid> iconPool = {QUuid(QStringLiteral("{00000000-0000-0000-0000-000000000101}")),
                                   QUuid(QStringLiteral("{00000000-0000-0000-0000-000000000102}"))};

    for (quint32 seed = 1; seed <= 150; ++seed) {
        QRandomGenerator rng(seed);
        QScopedPointer<Database> d0(createTestDatabase());
        d0->setFormatVersion(KeePass2::FILE_VERSION_4_1);
        d0->rootGroup()->setMergeMode(Group::Synchronize);
        const QUuid g1Uuid = d0->rootGroup()->findChildByName(QStringLiteral("group1"))->uuid();
        const QUuid e1Uuid = d0->rootGroup()->findEntryByPath(QStringLiteral("entry1"))->uuid();

        const int deviceCount = (seed % 2 == 0) ? 2 : 3;
        std::vector<QScopedPointer<Database>> devices(static_cast<size_t>(deviceCount));
        devices[0].reset(cloneFullDb(d0.data()));
        for (int i = 1; i < deviceCount; ++i) {
            devices[static_cast<size_t>(i)].reset(cloneFullDb(d0.data()));
        }

        // Track oracle of latest CustomData mutations and deletions per key.
        QMap<QString, qint64> lastLiveSec;
        QMap<QString, qint64> lastDelSec;

        const int steps = 8;
        for (int step = 0; step < steps; ++step) {
            m_clock->advanceSecond(rng.bounded(0, 3));
            const int idx = static_cast<int>(rng.bounded(0, deviceCount));
            Database* dev = devices[static_cast<size_t>(idx)].data();
            const int op = static_cast<int>(rng.bounded(0, 5));
            if (op == 0) {
                const QString k = keyPool.at(rng.bounded(keyPool.size()));
                const QString v = QStringLiteral("v_%1_%2").arg(seed).arg(step);
                dev->metadata()->customData()->set(k, v);
                const qint64 itemSec = dev->metadata()->customData()->lastModified(k).toUTC().toSecsSinceEpoch();
                if (itemSec >= lastLiveSec.value(k, -1)) {
                    lastLiveSec.insert(k, itemSec);
                }
            } else if (op == 1) {
                const QString k = keyPool.at(rng.bounded(keyPool.size()));
                if (dev->metadata()->customData()->contains(k)) {
                    dev->metadata()->customData()->remove(k);
                    const auto delMap = CustomData::parseDeletedCustomData(
                        dev->metadata()->customData()->value(CustomData::DeletedCustomData));
                    if (delMap.contains(k) && delMap.value(k) >= lastDelSec.value(k, -1)) {
                        lastDelSec.insert(k, delMap.value(k));
                    }
                }
            } else if (op == 2) {
                const QUuid icon = iconPool.at(rng.bounded(iconPool.size()));
                const QDateTime now = Clock::serialized(Clock::currentDateTimeUtc());
                if (dev->metadata()->hasCustomIcon(icon) && rng.bounded(2) == 0) {
                    dev->metadata()->removeCustomIcon(icon);
                } else {
                    dev->metadata()->removeCustomIconSilent(icon);
                    dev->metadata()->addCustomIcon(
                        icon, QStringLiteral("i_%1_%2").arg(seed).arg(step).toUtf8(), QStringLiteral("n"), now);
                }
            } else if (op == 3) {
                if (Group* g = dev->rootGroup()->findGroupByUuid(g1Uuid)) {
                    g->setTags(QStringLiteral("t_%1").arg(step));
                    if (rng.bounded(2) == 0) {
                        g->customData()->set(QStringLiteral("KPXC_BROWSER_HIDE"), QStringLiteral("true"));
                    } else {
                        g->customData()->remove(QStringLiteral("KPXC_BROWSER_HIDE"));
                    }
                }
            } else {
                if (Entry* e = dev->rootGroup()->findEntryByUuid(e1Uuid)) {
                    e->beginUpdate();
                    e->setPassword(QStringLiteral("pw_%1_%2").arg(seed).arg(step));
                    e->endUpdate();
                }
            }
        }

        // Verify commutativity sync(A, B) == sync(B, A) on the first two devices.
        QScopedPointer<Database> abA(cloneFullDb(devices[0].data()));
        QScopedPointer<Database> abB(cloneFullDb(devices[1].data()));
        syncTwoWay(abA.data(), abB.data());
        QScopedPointer<Database> baA(cloneFullDb(devices[0].data()));
        QScopedPointer<Database> baB(cloneFullDb(devices[1].data()));
        syncTwoWay(baB.data(), baA.data());
        QCOMPARE(snapshotDb(abA.data()), snapshotDb(abB.data()));
        QCOMPARE(snapshotDb(baA.data()), snapshotDb(baB.data()));
        QCOMPARE(snapshotDb(abA.data()), snapshotDb(baA.data()));

        // Converge all devices and verify idempotence.
        for (int round = 0; round < 2; ++round) {
            for (int i = 1; i < deviceCount; ++i) {
                syncTwoWay(devices[0].data(), devices[static_cast<size_t>(i)].data());
            }
        }
        const QString settled = snapshotDb(devices[0].data());
        for (int i = 1; i < deviceCount; ++i) {
            QCOMPARE(snapshotDb(devices[static_cast<size_t>(i)].data()), settled);
            QCOMPARE(syncTwoWay(devices[0].data(), devices[static_cast<size_t>(i)].data()), 0);
        }

        // Check CustomData oracle invariants: no live item lost without strictly newer tombstone,
        // and no deleted item resurrected without a same-second-or-newer live edit.
        const auto* cd = devices[0]->metadata()->customData();
        for (const QString& k : keyPool) {
            const bool hasLive = lastLiveSec.contains(k);
            const bool hasDel = lastDelSec.contains(k);
            if (!hasLive && !hasDel) {
                continue;
            }
            if (hasLive && (!hasDel || lastLiveSec.value(k) >= lastDelSec.value(k))) {
                QVERIFY2(cd->contains(k), qPrintable(QStringLiteral("seed %1 lost live key %2").arg(seed).arg(k)));
            } else if (hasDel && (!hasLive || lastDelSec.value(k) > lastLiveSec.value(k))) {
                QVERIFY2(!cd->contains(k), qPrintable(QStringLiteral("seed %1 resurrected key %2").arg(seed).arg(k)));
            }
        }
    }
}
