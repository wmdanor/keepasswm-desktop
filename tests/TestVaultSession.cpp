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

#include "config-keepassx-tests.h"
#include "core/Config.h"
#include "core/CustomData.h"
#include "core/Database.h"
#include "core/EntryAttributes.h"
#include "core/Group.h"
#include "core/Metadata.h"
#include "core/Resources.h"
#include "core/Tools.h"
#include "core/Totp.h"
#include "core/VaultSession.h"
#include "crypto/Crypto.h"
#include "format/BitwardenReader.h"
#include "format/HtmlExporter.h"
#include "format/OPUXReader.h"
#include "keys/ChallengeResponseKey.h"
#include "keys/FileKey.h"
#include "keys/PasswordKey.h"
#include "mock/MockClock.h"

#include <QCryptographicHash>
#include <QDir>
#include <QFile>
#include <QScopeGuard>
#include <QSignalSpy>
#include <QTemporaryDir>
#include <QTest>
#include <QTextStream>

namespace
{
    struct ClockResetGuard
    {
        ~ClockResetGuard()
        {
            MockClock::teardown();
        }
    };
} // namespace

class TestVaultSession : public QObject
{
    Q_OBJECT

private slots:
    void initTestCase();
    void testTemplateRoundTrip();
    void testBatchCustomFieldEdit();
    void testImportedFields_data();
    void testImportedFields();
    void testConcurrentSave();
    void testCreateDuplicateRecycleRestoreDelete();
    void testTotpLifecycleAndPreservation();
    void testPasswordGeneratorAndStrength();
    void testLaunchUrlAndTags();
    void testSmartFiltersIconsAndSorting();
    void testAdoptDatabaseSaveAsAndLegacyBridge();
    void testTemplatesListBuiltInMaterializationAndCreditCard();
    void testGroupManagementAndMoveEntry();
    void testAttachmentsAndHistory();
    void testMetadataIconsExpiryAndTotpUri();
    void testChallengeResponseUnlock();
    void testPassphraseCustomWordList();
    void testAutoTypeMetadataAndEdit();
    void testPasskeyMetadata();
    void testReloadFromDisk();
    void testPasswordStrengthCacheAndAsyncSnapshot();
    void testBatchEntryOperations();
    void testEntryAdvancedSettings();
    void testWebsiteAndAppLinks();
    void testGroupAdvancedOperations();
    void testBackupCloneOrderAndBatchTags();
    void testCreateUpdateMaterializeAndSaveEntryAsTemplate();
    void testSecurityAndTemplateValidationRegressions();
    void testSaveBackupPreservesBlockHashWatcherAndSubsequentSave();
    void testCrossPlatformFiltersSummaryFavoritesAndSubtitles();
    void testSnapshotQueryParityAndLargeVaultPerformance();
    void testBuiltInSshKeyTemplate();
    void testSessionKeyedPasswordDigestAndSecretScrubbing();
    void testHtmlExportLinksOnlySafeSchemes();
    void testDateAndYearMonthTemplateSchemaAndValidation();

private:
    QTemporaryDir m_dir;
    QSharedPointer<CompositeKey> m_key;
};

QTEST_GUILESS_MAIN(TestVaultSession)

void TestVaultSession::initTestCase()
{
    QVERIFY(Crypto::init());
    QVERIFY(m_dir.isValid());
    Config::createConfigFromFile(m_dir.filePath("keepassxc.ini"));
    m_key = QSharedPointer<CompositeKey>::create();
    m_key->addKey(QSharedPointer<PasswordKey>::create("disposable"));
}

void TestVaultSession::testTemplateRoundTrip()
{
    const auto path = m_dir.filePath("templates.kdbx");
    Database database;
    QVERIFY(database.setKey(m_key));
    auto* templates = new Group;
    templates->setUuid(QUuid::createUuid());
    templates->setName("Templates");
    templates->setParent(database.rootGroup());
    database.metadata()->setEntryTemplatesGroup(templates);

    auto* definition = new Entry;
    definition->setUuid(QUuid::createUuid());
    definition->setGroup(templates);
    definition->setTitle("Equipment");
    definition->attributes()->set("_etm_template", "1");
    definition->attributes()->set("_etm_position_AssetID", "1");
    definition->attributes()->set("_etm_title_AssetID", "Asset ID");
    definition->attributes()->set("_etm_type_AssetID", "Inline");
    auto* child = new Group;
    child->setUuid(QUuid::createUuid());
    child->setName("Inventory");
    child->setParent(database.rootGroup());

    auto* entry = new Entry;
    entry->setUuid(QUuid::createUuid());
    entry->setGroup(child);
    entry->setTitle("Disposable item");
    const auto uuid = entry->uuid();
    const auto root = database.rootGroup()->uuid();
    const auto group = child->uuid();
    const auto link = QString::fromLatin1(definition->uuid().toRfc4122().toHex().toUpper());
    entry->attributes()->set("_etm_template_uuid", link);
    entry->attributes()->set("AssetID", "A-100");
    entry->attributes()->set("Unknown Mobile Field", "keep me", true);
    entry->customData()->set("other-client", "metadata");
    QString error;
    QVERIFY2(database.saveAs(path, Database::Atomic, {}, &error), qPrintable(error));

    VaultSession session;
    QVERIFY(!session.unlock(path, "wrong", {}, &error));
    QVERIFY(!session.isUnlocked());
    QVERIFY2(session.unlock(path, "disposable", {}, &error), qPrintable(error));
    QCOMPARE(session.groups().size(), 3);
    QVERIFY(session.entries(root).isEmpty());
    const auto browsed = session.entries(group);
    QCOMPARE(browsed.size(), 1);
    QCOMPARE(browsed.first().id, uuid);
    const auto matches = session.entries(root, "title:disposable");
    QCOMPARE(matches.size(), 1);
    QCOMPARE(matches.first().id, uuid);
    QVERIFY(session.entries(root, "title:missing").isEmpty());
    QVERIFY(session.entries(root, "attribute:\"keep me\"").isEmpty());

    const auto details = session.details(uuid);
    QCOMPARE(details.templateName, "Equipment");
    QCOMPARE(details.fields.size(), 7);
    QCOMPARE(details.fields.at(5).label, "Asset ID");
    QCOMPARE(details.fields.at(6).key, "Unknown Mobile Field");
    QVERIFY(details.fields.at(6).protectedValue);
    QVERIFY(details.fields.at(6).value.isEmpty());

    VaultSession::EntryEdit edit;
    edit.customFields = {{QString("AssetID"), "Renamed template field", QString("bad"), false},
                         {QString("Unknown Mobile Field"), "Unknown Mobile Field", std::nullopt, true}};
    QVERIFY(!session.updateEntry(uuid, edit, &error));
    QCOMPARE(session.fieldValue(uuid, "AssetID"), "A-100");
    edit.customFields[0] = {QString("AssetID"), "AssetID", QString("A-200"), false};
    edit.customFields.append({std::nullopt, "Service PIN", QString("4321"), true});
    QVERIFY2(session.updateEntry(uuid, edit, &error), qPrintable(error));
    QVERIFY2(session.save(&error), qPrintable(error));
    session.lock();
    QVERIFY(!session.isUnlocked());
    QVERIFY(session.groups().isEmpty());
    QVERIFY(session.fieldValue(uuid, "Unknown Mobile Field").isEmpty());

    Database reopened;
    QVERIFY2(reopened.open(path, m_key, &error), qPrintable(error));
    const auto* saved = reopened.rootGroup()->findEntryByUuid(uuid);
    QVERIFY(saved);
    QCOMPARE(saved->attributes()->value("AssetID"), "A-200");
    QCOMPARE(saved->attributes()->value("Unknown Mobile Field"), "keep me");
    QVERIFY(saved->attributes()->isProtected("Unknown Mobile Field"));
    QCOMPARE(saved->attributes()->value("Service PIN"), "4321");
    QVERIFY(saved->attributes()->isProtected("Service PIN"));
    QCOMPARE(saved->attributes()->value("_etm_template_uuid"), link);
    QCOMPARE(saved->customData()->value("other-client"), "metadata");
    QCOMPARE(saved->historyItems().last()->attributes()->value("AssetID"), "A-100");
    const auto* savedGroup = reopened.metadata()->entryTemplatesGroup();
    QVERIFY(savedGroup);
    QCOMPARE(savedGroup->uuid(), templates->uuid());
    QCOMPARE(savedGroup->entries().first()->attributes()->value("_etm_type_AssetID"), "Inline");
}

void TestVaultSession::testBatchCustomFieldEdit()
{
    const auto path = m_dir.filePath("field-editor.kdbx");
    Database database;
    QVERIFY(database.setKey(m_key));
    auto* entry = new Entry;
    const auto id = QUuid::createUuid();
    entry->setUuid(id);
    entry->setGroup(database.rootGroup());
    entry->attributes()->set("Old name", "fixture secret", true);
    entry->attributes()->set("Delete me", "fixture");
    entry->attributes()->set("Unchanged", "some text");
    entry->attributes()->set("_etm_unrecognized", "untouched", true);
    QString error;
    QVERIFY2(database.saveAs(path, Database::Atomic, {}, &error), qPrintable(error));

    VaultSession session;
    QVERIFY2(session.unlock(path, "disposable", {}, &error), qPrintable(error));
    VaultSession::EntryEdit edit;
    edit.standardFields.insert("Title", "Edited");
    edit.customFields = {{std::nullopt, "Z field", QString("new value"), false},
                         {QString("Old name"), "Renamed", std::nullopt, true},
                         {std::nullopt, "A field", QString("protected value"), true},
                         {QString("Unchanged"), "Unchanged", std::nullopt, false}};
    edit.rememberCustomFieldOrder = true;
    auto invalid = edit;
    invalid.customFields[2].key = "Z field";
    QVERIFY(!session.updateEntry(id, invalid, &error));
    QVERIFY(!session.hasChanges());
    QCOMPARE(session.fieldValue(id, "Delete me"), "fixture");
    invalid.customFields[2].key = "_etm_unrecognized";
    QVERIFY(!session.updateEntry(id, invalid, &error));
    QVERIFY(!session.hasChanges());

    QVERIFY2(session.updateEntry(id, edit, &error), qPrintable(error));
    QVERIFY2(session.save(&error), qPrintable(error));
    session.lock();
    QVERIFY2(session.unlock(path, "disposable", {}, &error), qPrintable(error));
    QStringList order;
    for (const auto& field : session.details(id).fields) {
        if (field.custom) {
            order.append(field.key);
        }
    }
    QCOMPARE(order, (QStringList{"Z field", "Renamed", "A field", "Unchanged"}));
    QCOMPARE(session.fieldValue(id, "Title"), "Edited");
    QCOMPARE(session.fieldValue(id, "Renamed"), "fixture secret");
    QCOMPARE(session.fieldValue(id, "A field"), "protected value");
    QCOMPARE(session.fieldValue(id, "Z field"), "new value");
    QVERIFY(session.fieldValue(id, "Delete me").isEmpty());
    QVERIFY(session.fieldValue(id, "Old name").isEmpty());

    Database reopened;
    QVERIFY2(reopened.open(path, m_key, &error), qPrintable(error));
    const auto* saved = reopened.rootGroup()->findEntryByUuid(id);
    QVERIFY(saved);
    QVERIFY(saved->attributes()->isProtected("Renamed"));
    QVERIFY(saved->attributes()->isProtected("A field"));
    QVERIFY(saved->attributes()->isProtected("_etm_unrecognized"));
    QCOMPARE(saved->attributes()->value("_etm_unrecognized"), "untouched");
    QCOMPARE(saved->historyItems().size(), 1);
    QVERIFY(saved->historyItems().first()->attributes()->hasKey("Delete me"));
}

void TestVaultSession::testImportedFields_data()
{
    QTest::addColumn<bool>("opux");
    QTest::addColumn<QString>("entryPath");
    QTest::addColumn<QString>("field");
    QTest::addColumn<QString>("originalValue");
    QTest::newRow("1Password") << true << "/Personal/Credit Card" << "Credit Card Fields_verification number" << "123";
    QTest::newRow("Bitwarden") << false << "/Second Folder/Card Name" << "card_code" << "123";
}

void TestVaultSession::testImportedFields()
{
    QFETCH(bool, opux);
    QFETCH(QString, entryPath);
    QFETCH(QString, field);
    QFETCH(QString, originalValue);
    const QDir fixtures(KEEPASSX_TEST_DATA_DIR);
    const auto path = m_dir.filePath(opux ? "opux.kdbx" : "bitwarden.kdbx");
    OPUXReader opuxReader;
    BitwardenReader bitwardenReader;
    const auto source = opux ? opuxReader.convert(fixtures.filePath("1PasswordExport.1pux"))
                             : bitwardenReader.convert(fixtures.filePath("bitwarden_export.json"));
    QVERIFY(source);
    const auto* imported = source->rootGroup()->findEntryByPath(entryPath);
    QVERIFY(imported);
    QCOMPARE(imported->attributes()->value(field), originalValue);
    QVERIFY(imported->attributes()->isProtected(field));
    const auto id = imported->uuid();
    QString error;
    QVERIFY(source->setKey(m_key));
    QVERIFY2(source->saveAs(path, Database::Atomic, {}, &error), qPrintable(error));

    VaultSession session;
    QVERIFY2(session.unlock(path, "disposable", {}, &error), qPrintable(error));
    VaultSession::EntryEdit edit;
    for (const auto& current : session.details(id).fields) {
        if (!current.custom) {
            continue;
        }
        const auto value = current.key == field ? std::optional<QString>(QString("765")) : std::nullopt;
        edit.customFields.append({current.key, current.key, value, current.protectedValue});
    }
    QVERIFY2(session.updateEntry(id, edit, &error), qPrintable(error));
    QVERIFY2(session.save(&error), qPrintable(error));
    session.lock();
    Database saved;
    QVERIFY2(saved.open(path, m_key, &error), qPrintable(error));
    const auto* entry = saved.rootGroup()->findEntryByUuid(id);
    QVERIFY(entry);
    QCOMPARE(entry->attributes()->keys(), imported->attributes()->keys());
    for (const auto& key : imported->attributes()->customKeys()) {
        QCOMPARE(entry->attributes()->value(key), key == field ? QString("765") : imported->attributes()->value(key));
        QCOMPARE(entry->attributes()->isProtected(key), imported->attributes()->isProtected(key));
    }
}

void TestVaultSession::testConcurrentSave()
{
    const auto path = m_dir.filePath("conflict.kdbx");
    Database database;
    QVERIFY(database.setKey(m_key));
    auto* entry = new Entry;
    entry->setUuid(QUuid::createUuid());
    entry->setTitle("Original");
    entry->setGroup(database.rootGroup());
    QString error;
    QVERIFY2(database.saveAs(path, Database::Atomic, {}, &error), qPrintable(error));

    VaultSession session;
    QVERIFY2(session.unlock(path, "disposable", {}, &error), qPrintable(error));
    VaultSession::EntryEdit edit;
    edit.standardFields.insert("Title", "Modern edit");
    QVERIFY2(session.updateEntry(entry->uuid(), edit, &error), qPrintable(error));
    entry->setTitle("External edit");
    QVERIFY2(database.save(Database::Atomic, {}, &error), qPrintable(error));
    QVERIFY(!session.save(&error));
    QVERIFY(session.hasChanges());
    QCOMPARE(session.fieldValue(entry->uuid(), "Title"), "Modern edit");

    Database reopened;
    QVERIFY2(reopened.open(path, m_key, &error), qPrintable(error));
    QCOMPARE(reopened.rootGroup()->findEntryByUuid(entry->uuid())->title(), "External edit");
}

void TestVaultSession::testCreateDuplicateRecycleRestoreDelete()
{
    const auto path = m_dir.filePath("crud.kdbx");
    Database database;
    QVERIFY(database.setKey(m_key));
    database.metadata()->setDefaultUserName("default-user");
    auto* workGroup = new Group;
    workGroup->setUuid(QUuid::createUuid());
    workGroup->setName("Work");
    workGroup->setParent(database.rootGroup());
    const auto workId = workGroup->uuid();
    QString error;
    QVERIFY2(database.saveAs(path, Database::Atomic, {}, &error), qPrintable(error));

    VaultSession session;
    QVERIFY2(session.unlock(path, "disposable", {}, &error), qPrintable(error));
    QCOMPARE(session.defaultUserName(), QString("default-user"));
    QCOMPARE(session.defaultCreateGroup(workId), workId);

    // Invalid creates must fail cleanly without dirtying the database.
    VaultSession::EntryEdit badEdit;
    badEdit.standardFields.insert("Title", "Should fail");
    badEdit.customFields.append({std::nullopt, "", QString("val"), false});
    QVERIFY(session.createEntry(workId, badEdit, &error).isNull());
    QVERIFY(!session.hasChanges());
    QVERIFY(session.entries(workId).isEmpty());

    VaultSession::EntryEdit createEdit;
    createEdit.standardFields.insert("Title", "Primary Account");
    createEdit.standardFields.insert("Password", "Tr0ub4dor&3!Extra");
    createEdit.standardFields.insert("URL", "https://example.org");
    createEdit.standardFields.insert("Notes", "Created in Modern");
    createEdit.customFields.append({std::nullopt, "Account ID", QString("ACC-42"), false});
    createEdit.customFields.append({std::nullopt, "Recovery Pin", QString("9876"), true});
    createEdit.tags = QStringList{"work", "sso"};
    createEdit.totp.action = VaultSession::TotpEdit::Action::Set;
    createEdit.totp.secretOrUri = QString("GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ");

    const auto createdId = session.createEntry(workId, createEdit, &error);
    QVERIFY2(!createdId.isNull(), qPrintable(error));
    QVERIFY(session.hasChanges());
    QCOMPARE(session.tags(), (QStringList{"sso", "work"}));

    const auto createdDetails = session.details(createdId);
    QCOMPARE(createdDetails.groupId, workId);
    QVERIFY(!createdDetails.recycled);
    QCOMPARE(createdDetails.tags, (QStringList{"sso", "work"}));
    QVERIFY(createdDetails.totp.configured);
    QVERIFY(createdDetails.totp.valid);
    QVERIFY(createdDetails.passwordStrength.entropy > 0.0);
    QCOMPARE(session.fieldValue(createdId, "UserName"), QString("default-user"));
    QCOMPARE(session.fieldValue(createdId, "Password"), QString("Tr0ub4dor&3!Extra"));
    QCOMPARE(session.fieldValue(createdId, "Recovery Pin"), QString("9876"));

    QVERIFY2(session.save(&error), qPrintable(error));
    {
        Database checkDb;
        QVERIFY2(checkDb.open(path, m_key, &error), qPrintable(error));
        const auto* saved = checkDb.rootGroup()->findEntryByUuid(createdId);
        QVERIFY(saved);
        QCOMPARE(saved->historyItems().size(), 0);
        QCOMPARE(saved->title(), QString("Primary Account"));
        QCOMPARE(saved->username(), QString("default-user"));
        QCOMPARE(saved->password(), QString("Tr0ub4dor&3!Extra"));
        QCOMPARE(saved->attributes()->value("Recovery Pin"), QString("9876"));
        QVERIFY(saved->attributes()->isProtected("Recovery Pin"));
        QVERIFY(saved->hasValidTotp());
    }

    // Duplicate entry
    const auto clonedId = session.duplicateEntry(createdId, &error);
    QVERIFY2(!clonedId.isNull(), qPrintable(error));
    QVERIFY(clonedId != createdId);
    QCOMPARE(session.fieldValue(clonedId, "Title"), QString("Primary Account - Clone"));
    QCOMPARE(session.fieldValue(clonedId, "Recovery Pin"), QString("9876"));
    QVERIFY(session.details(clonedId).totp.valid);

    // Create another entry referencing the primary entry's password.
    VaultSession::EntryEdit refEdit;
    refEdit.standardFields.insert("Title", "Referencing Service");
    refEdit.standardFields.insert("Password", QString("{REF:P@I:%1}").arg(Tools::uuidToHex(createdId).toUpper()));
    const auto refId = session.createEntry(workId, refEdit, &error);
    QVERIFY2(!refId.isNull(), qPrintable(error));
    QCOMPARE(session.referenceCount(createdId), 1);

    // Recycle primary entry
    QVERIFY2(session.recycleEntry(createdId, &error), qPrintable(error));
    QUuid recycleBinId;
    for (const auto& group : session.groups()) {
        if (group.isRecycleBin) {
            recycleBinId = group.id;
        }
    }
    QVERIFY(!recycleBinId.isNull());
    QCOMPARE(session.defaultCreateGroup(recycleBinId), session.groups().first().id);

    const auto recycledDetails = session.details(createdId);
    QCOMPARE(recycledDetails.groupId, recycleBinId);
    QVERIFY(recycledDetails.recycled);
    QVERIFY(recycledDetails.canRestore);

    // Creating directly inside the Recycle Bin must fail.
    QVERIFY(session.createEntry(recycleBinId, createEdit, &error).isNull());

    // Restore back to Work group
    QVERIFY2(session.restoreEntry(createdId, &error), qPrintable(error));
    const auto restoredDetails = session.details(createdId);
    QCOMPARE(restoredDetails.groupId, workId);
    QVERIFY(!restoredDetails.recycled);
    QVERIFY(!restoredDetails.canRestore);

    // Permanently delete with Overwrite reference handling
    QVERIFY2(session.deleteEntryPermanently(createdId, VaultSession::ReferenceHandling::Overwrite, &error),
             qPrintable(error));
    QCOMPARE(session.fieldValue(refId, "Password"), QString("Tr0ub4dor&3!Extra"));
    QVERIFY(session.details(createdId).groupId.isNull());

    QVERIFY2(session.save(&error), qPrintable(error));
    session.lock();

    Database reopened;
    QVERIFY2(reopened.open(path, m_key, &error), qPrintable(error));
    QVERIFY(!reopened.rootGroup()->findEntryByUuid(createdId));
    QVERIFY(reopened.containsDeletedObject(createdId));
    const auto* reopenedRef = reopened.rootGroup()->findEntryByUuid(refId);
    QVERIFY(reopenedRef);
    QCOMPARE(reopenedRef->password(), QString("Tr0ub4dor&3!Extra"));
}

void TestVaultSession::testTotpLifecycleAndPreservation()
{
    ClockResetGuard clockGuard;
    auto* clock = new MockClock(QDateTime::fromSecsSinceEpoch(59, Qt::UTC));
    MockClock::setup(clock);

    const auto path = m_dir.filePath("totp.kdbx");
    Database database;
    QVERIFY(database.setKey(m_key));
    auto* entry = new Entry;
    entry->setUuid(QUuid::createUuid());
    entry->setGroup(database.rootGroup());
    entry->setTitle("TOTP Entry");
    entry->setUsername("alice");
    const auto id = entry->uuid();

    auto* kp2Entry = new Entry;
    kp2Entry->setUuid(QUuid::createUuid());
    kp2Entry->setGroup(database.rootGroup());
    kp2Entry->setTitle("KeePass2 Entry");
    kp2Entry->attributes()->set(Totp::KP2_TOTP_SECRET, "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ", true);
    kp2Entry->attributes()->set(Totp::KP2_TOTP_ALGORITHM, "HMAC-SHA-1");
    kp2Entry->attributes()->set(Totp::KP2_TOTP_LENGTH, "6");
    kp2Entry->attributes()->set(Totp::KP2_TOTP_PERIOD, "30");
    const auto kp2Id = kp2Entry->uuid();

    QString error;
    QVERIFY2(database.saveAs(path, Database::Atomic, {}, &error), qPrintable(error));

    VaultSession session;
    QVERIFY2(session.unlock(path, "disposable", {}, &error), qPrintable(error));

    // Set RFC 6238 secret and test countdown + rollover
    VaultSession::EntryEdit edit;
    edit.totp.action = VaultSession::TotpEdit::Action::Set;
    edit.totp.secretOrUri = QString("GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ");
    QVERIFY2(session.updateEntry(id, edit, &error), qPrintable(error));

    const auto codeAt59 = session.totpCode(id);
    QVERIFY(codeAt59.valid);
    QCOMPARE(codeAt59.code, QString("287082"));
    QCOMPARE(codeAt59.remainingSeconds, 1u);
    QCOMPARE(codeAt59.stepSeconds, 30u);

    clock->advanceSecond(1); // t = 60
    const auto codeAt60 = session.totpCode(id);
    QVERIFY(codeAt60.valid);
    QVERIFY(codeAt60.code != codeAt59.code);
    QCOMPARE(codeAt60.remainingSeconds, 30u);

    // TOTP attributes must be hidden from EntryDetails::fields and fieldValue(), and blocked as custom fields
    for (const auto& field : session.details(id).fields) {
        QVERIFY(field.key != Totp::ATTRIBUTE_OTP);
        QVERIFY(field.key != Totp::ATTRIBUTE_SEED);
        QVERIFY(field.key != Totp::ATTRIBUTE_SETTINGS);
    }
    QVERIFY(session.fieldValue(id, Totp::ATTRIBUTE_OTP).isEmpty());

    VaultSession::EntryEdit reservedFieldEdit;
    reservedFieldEdit.customFields.append({std::nullopt, Totp::ATTRIBUTE_OTP, QString("hack"), true});
    QVERIFY(!session.updateEntry(id, reservedFieldEdit, &error));

    // Invalid Base32 must fail without mutating existing TOTP
    VaultSession::EntryEdit invalidTotp;
    invalidTotp.totp.action = VaultSession::TotpEdit::Action::Set;
    invalidTotp.totp.secretOrUri = QString("NOT-VALID-0189!");
    QVERIFY(!session.updateEntry(id, invalidTotp, &error));
    QCOMPARE(session.totpCode(id).code, codeAt60.code);

    // Combined standard + custom + tags + Steam TOTP update must produce exactly 1 history item (no nested beginUpdate)
    VaultSession::EntryEdit combined;
    combined.standardFields.insert("Notes", "Updated notes");
    combined.customFields.append({std::nullopt, "Note2", QString("extra"), false});
    combined.tags = QStringList{"2fa"};
    combined.totp.action = VaultSession::TotpEdit::Action::Set;
    combined.totp.secretOrUri = QString("63BEDWCQZKTQWPESARIERL5DTTQFCJTK");
    combined.totp.steam = true;
    QVERIFY2(session.updateEntry(id, combined, &error), qPrintable(error));

    const auto steamDetails = session.details(id);
    QVERIFY(steamDetails.totp.valid);
    QVERIFY(steamDetails.totp.steam);
    QCOMPARE(steamDetails.totp.digits, 5u);
    const auto steamCode = session.totpCode(id);
    QVERIFY(steamCode.valid);
    QVERIFY(steamCode.steam);
    QCOMPARE(steamCode.code.size(), 5);

    // Editing custom fields with Keep must preserve TOTP and otpauth:// import works
    VaultSession::EntryEdit keepTotp;
    keepTotp.customFields.append({std::nullopt, "Note2", QString("still extra"), false});
    QVERIFY2(session.updateEntry(id, keepTotp, &error), qPrintable(error));
    QVERIFY(session.details(id).totp.valid);
    QVERIFY(session.details(id).totp.steam);

    VaultSession::EntryEdit uriEdit;
    uriEdit.totp.action = VaultSession::TotpEdit::Action::Set;
    uriEdit.totp.secretOrUri =
        QString("otpauth://totp/"
                "Acme:alice@example.com?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&digits=8&period=30&algorithm=SHA256");
    QVERIFY2(session.updateEntry(id, uriEdit, &error), qPrintable(error));
    QCOMPARE(session.details(id).totp.digits, 8u);
    QCOMPARE(session.details(id).totp.algorithm, static_cast<int>(Totp::Sha256));

    // KeePass2 format entry must parse, preserve on Keep, and remove cleanly on Remove
    QVERIFY(session.details(kp2Id).totp.valid);
    for (const auto& field : session.details(kp2Id).fields) {
        QVERIFY(!field.key.startsWith(QStringLiteral("TimeOtp-")));
    }
    VaultSession::EntryEdit kp2Keep;
    kp2Keep.standardFields.insert("Notes", "keep kp2 totp");
    QVERIFY2(session.updateEntry(kp2Id, kp2Keep, &error), qPrintable(error));
    QVERIFY(session.details(kp2Id).totp.valid);

    VaultSession::EntryEdit removeTotp;
    removeTotp.totp.action = VaultSession::TotpEdit::Action::Remove;
    QVERIFY2(session.updateEntry(kp2Id, removeTotp, &error), qPrintable(error));
    QVERIFY(!session.details(kp2Id).totp.configured);
    QVERIFY(!session.totpCode(kp2Id).valid);

    QVERIFY2(session.save(&error), qPrintable(error));
    session.lock();

    Database reopened;
    QVERIFY2(reopened.open(path, m_key, &error), qPrintable(error));
    const auto* saved = reopened.rootGroup()->findEntryByUuid(id);
    QVERIFY(saved);
    QVERIFY(saved->hasValidTotp());
    // 4 successful updateEntry calls on `id` -> 4 history items (each update adds 1, not 2!)
    QCOMPARE(saved->historyItems().size(), 4);
    const auto* savedKp2 = reopened.rootGroup()->findEntryByUuid(kp2Id);
    QVERIFY(savedKp2);
    QVERIFY(!savedKp2->hasTotp());
    QVERIFY(!savedKp2->attributes()->contains(Totp::KP2_TOTP_SECRET));
}

void TestVaultSession::testPasswordGeneratorAndStrength()
{
    QCOMPARE(VaultSession::evaluatePassword(QString()).quality, VaultSession::PasswordStrength::Quality::Empty);
    const auto weak = VaultSession::evaluatePassword(QStringLiteral("password"));
    QVERIFY(weak.quality == VaultSession::PasswordStrength::Quality::Bad
            || weak.quality == VaultSession::PasswordStrength::Quality::Poor
            || weak.quality == VaultSession::PasswordStrength::Quality::Weak);
    const auto strong = VaultSession::evaluatePassword(QStringLiteral("cV9$mK2!pL8@qR4#zW7^xN5&"));
    QCOMPARE(strong.quality, VaultSession::PasswordStrength::Quality::Excellent);
    QVERIFY(strong.entropy > 80.0);

    VaultSession::PasswordOptions opts;
    opts.length = 8;
    opts.lower = true;
    opts.upper = true;
    opts.numbers = true;
    opts.symbols = true;
    opts.excludeLookAlike = true;
    QString error;
    const auto shortWithAll = VaultSession::generatePassword(opts, &error);
    QCOMPARE(shortWithAll.size(), 8);

    opts.length = 32;
    opts.symbols = false;
    const auto alnum = VaultSession::generatePassword(opts, &error);
    QCOMPARE(alnum.size(), 32);
    for (const QChar ch : alnum) {
        QVERIFY(ch.isLetterOrNumber());
        QVERIFY(ch != 'l' && ch != 'I' && ch != 'O' && ch != '0' && ch != '1');
    }

    VaultSession::PasswordOptions invalidOpts;
    invalidOpts.lower = false;
    invalidOpts.upper = false;
    invalidOpts.numbers = false;
    invalidOpts.symbols = false;
    QVERIFY(VaultSession::generatePassword(invalidOpts, &error).isEmpty());
    QVERIFY(!error.isEmpty());

    if (VaultSession::isPassphraseAvailable()) {
        VaultSession::PassphraseOptions phraseOpts;
        phraseOpts.wordCount = 5;
        phraseOpts.separator = QStringLiteral("-");
        phraseOpts.wordCase = 2; // UPPERCASE
        const auto phrase = VaultSession::generatePassphrase(phraseOpts, &error);
        const auto parts = phrase.split(QLatin1Char('-'));
        QCOMPARE(parts.size(), 5);
        QCOMPARE(phrase, phrase.toUpper());
    }
}

void TestVaultSession::testLaunchUrlAndTags()
{
    const auto path = m_dir.filePath("urls-tags.kdbx");
    Database database;
    QVERIFY(database.setKey(m_key));
    const auto rootId = database.rootGroup()->uuid();
    QString error;
    QVERIFY2(database.saveAs(path, Database::Atomic, {}, &error), qPrintable(error));

    VaultSession session;
    QVERIFY2(session.unlock(path, "disposable", {}, &error), qPrintable(error));

    const auto makeEntry = [&](const QString& title, const QString& url, const QStringList& tags) {
        VaultSession::EntryEdit edit;
        edit.standardFields.insert("Title", title);
        edit.standardFields.insert("URL", url);
        edit.tags = tags;
        return session.createEntry(rootId, edit, &error);
    };

    const auto httpsId = makeEntry("HTTPS", "https://example.com/login", {"Work", "alpha", "Work"});
    const auto httpId = makeEntry("Local", "http://localhost:8080/auth", {"local"});
    const auto bareId = makeEntry("Bare", "example.org", {});
    const auto cmdId = makeEntry("Cmd", "cmd://echo hi", {});
    const auto kdbxId = makeEntry("Kdbx", "kdbx://other.kdbx", {});
    const auto fileId = makeEntry("File", "file:///etc/passwd", {});
    const auto jsId = makeEntry("JS", "javascript:alert(1)", {});

    QCOMPARE(session.launchUrl(httpsId, &error), QUrl("https://example.com/login"));
    QCOMPARE(session.launchUrl(httpId, &error), QUrl("http://localhost:8080/auth"));
    QCOMPARE(session.launchUrl(bareId, &error), QUrl("https://example.org"));

    QVERIFY(!session.launchUrl(cmdId, &error).isValid());
    QVERIFY(!session.launchUrl(kdbxId, &error).isValid());
    QVERIFY(!session.launchUrl(fileId, &error).isValid());
    QVERIFY(!session.launchUrl(jsId, &error).isValid());

    QCOMPARE(session.details(httpsId).tags, (QStringList{"Work", "alpha"}));
    QCOMPARE(session.tags(), (QStringList{"alpha", "local", "Work"}));
    const auto workMatches = session.entries(rootId, "tags:Work");
    QCOMPARE(workMatches.size(), 1);
    QCOMPARE(workMatches.first().id, httpsId);

    QVERIFY2(session.save(&error), qPrintable(error));
    session.lock();

    Database reopened;
    QVERIFY2(reopened.open(path, m_key, &error), qPrintable(error));
    QCOMPARE(reopened.rootGroup()->findEntryByUuid(httpsId)->tagList(), (QStringList{"Work", "alpha"}));
}

void TestVaultSession::testSmartFiltersIconsAndSorting()
{
    const auto path = m_dir.filePath("filters-icons.kdbx");
    Database database;
    QVERIFY(database.setKey(m_key));

    const QByteArray samplePng = QByteArray::fromBase64(
        "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mP8/x8AAwMCAO7+fX8AAAAASUVORK5CYII=");
    const auto customIconId = QUuid::createUuid();
    database.metadata()->addCustomIcon(customIconId, samplePng, QStringLiteral("CustomBadge"));

    auto* work = new Group;
    work->setUuid(QUuid::createUuid());
    work->setName(QStringLiteral("Work"));
    work->setIcon(42);
    work->setParent(database.rootGroup());

    auto* templates = new Group;
    templates->setUuid(QUuid::createUuid());
    templates->setName(QStringLiteral("Templates"));
    templates->setParent(database.rootGroup());
    database.metadata()->setEntryTemplatesGroup(templates);

    auto* tmplEntry = new Entry;
    tmplEntry->setUuid(QUuid::createUuid());
    tmplEntry->setTitle(QStringLiteral("Template Definition"));
    tmplEntry->attributes()->set(QStringLiteral("_etm_template"), QStringLiteral("1"));
    tmplEntry->setGroup(templates);

    const auto now = QDateTime::currentDateTimeUtc();

    auto* alpha = new Entry;
    alpha->setUuid(QUuid::createUuid());
    alpha->setTitle(QStringLiteral("Alpha Service"));
    alpha->setUsername(QStringLiteral("alpha@example.com"));
    alpha->setPassword(QStringLiteral("k9#Vp4!xQ7@mR2$zL8wN"));
    alpha->setUrl(QStringLiteral("https://alpha.example"));
    alpha->setTags(QStringLiteral("work, dev"));
    alpha->setTotp(Totp::createSettings(QStringLiteral("GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ")));
    alpha->setIcon(customIconId);
    {
        TimeInfo ti = alpha->timeInfo();
        ti.setCreationTime(now.addDays(-3));
        ti.setLastModificationTime(now.addDays(-1));
        alpha->setTimeInfo(ti);
    }
    alpha->setGroup(work);

    auto* beta = new Entry;
    beta->setUuid(QUuid::createUuid());
    beta->setTitle(QStringLiteral("Beta Legacy"));
    beta->setUsername(QStringLiteral("beta@example.com"));
    beta->setPassword(QStringLiteral("123456"));
    beta->setUrl(QStringLiteral("https://beta.example"));
    beta->setIcon(19);
    {
        TimeInfo ti = beta->timeInfo();
        ti.setExpires(true);
        ti.setExpiryTime(now.addDays(-2));
        ti.setCreationTime(now.addDays(-1));
        ti.setLastModificationTime(now.addDays(-3));
        beta->setTimeInfo(ti);
    }
    beta->setGroup(database.rootGroup());

    auto* gamma = new Entry;
    gamma->setUuid(QUuid::createUuid());
    gamma->setTitle(QStringLiteral("gamma Notes"));
    gamma->setUsername(QStringLiteral("gamma"));
    gamma->setPassword(QStringLiteral("q8@M3!nV6#pL9$xR4zT2"));
    gamma->setTags(QStringLiteral("work"));
    {
        TimeInfo ti = gamma->timeInfo();
        ti.setCreationTime(now.addDays(-2));
        ti.setLastModificationTime(now);
        gamma->setTimeInfo(ti);
    }
    gamma->setGroup(database.rootGroup());

    auto* recycled = new Entry;
    recycled->setUuid(QUuid::createUuid());
    recycled->setTitle(QStringLiteral("Old Secret"));
    recycled->setPassword(QStringLiteral("password"));
    recycled->setGroup(database.rootGroup());
    database.recycleEntry(recycled);

    QString error;
    QVERIFY2(database.saveAs(path, Database::Atomic, {}, &error), qPrintable(error));

    VaultSession session;
    QVERIFY2(session.unlock(path, "disposable", {}, &error), qPrintable(error));

    const auto stats = session.summary();
    QCOMPARE(stats.totalEntries, 3);
    QCOMPARE(stats.totpEntries, 1);
    QCOMPARE(stats.weakEntries, 1);
    QCOMPARE(stats.expiredEntries, 1);
    QCOMPARE(stats.recycledEntries, 1);

    const auto tags = session.tagItems();
    QCOMPARE(tags.size(), 2);
    QCOMPARE(tags.at(0).name, QStringLiteral("dev"));
    QCOMPARE(tags.at(0).count, 1);
    QCOMPARE(tags.at(1).name, QStringLiteral("work"));
    QCOMPARE(tags.at(1).count, 2);

    const auto groups = session.groups();
    bool sawWork = false;
    bool sawTemplates = false;
    bool sawBin = false;
    for (const auto& group : groups) {
        if (group.id == work->uuid()) {
            sawWork = true;
            QCOMPARE(group.iconNumber, 42);
            QCOMPARE(group.entryCount, 1);
            QVERIFY(!group.isTemplatesGroup);
        } else if (group.id == templates->uuid()) {
            sawTemplates = true;
            QVERIFY(group.isTemplatesGroup);
            QCOMPARE(group.entryCount, 1);
        } else if (group.isRecycleBin) {
            sawBin = true;
            QCOMPARE(group.entryCount, 1);
        }
    }
    QVERIFY(sawWork && sawTemplates && sawBin);

    QCOMPARE(session.customIconData(customIconId), samplePng);
    const auto alphaDetails = session.details(alpha->uuid());
    QCOMPARE(alphaDetails.iconUuid, customIconId);
    QCOMPARE(alphaDetails.groupName, QStringLiteral("Work"));
    QVERIFY(!alphaDetails.expired);

    const auto betaDetails = session.details(beta->uuid());
    QVERIFY(betaDetails.expired);
    QVERIFY(betaDetails.expiryTime.isValid());
    QCOMPARE(betaDetails.iconNumber, 19);

    VaultSession::EntryFilter filter;
    filter.smart = VaultSession::SmartFilter::AllItems;
    filter.sort = VaultSession::SortOrder::TitleAsc;
    const auto asc = session.entries(filter);
    QCOMPARE(asc.size(), 3);
    QCOMPARE(asc.at(0).id, alpha->uuid());
    QCOMPARE(asc.at(0).iconUuid, customIconId);
    QCOMPARE(asc.at(1).id, beta->uuid());
    QCOMPARE(asc.at(2).id, gamma->uuid());

    filter.sort = VaultSession::SortOrder::TitleDesc;
    const auto desc = session.entries(filter);
    QCOMPARE(desc.size(), 3);
    QCOMPARE(desc.at(0).id, gamma->uuid());
    QCOMPARE(desc.at(2).id, alpha->uuid());

    filter.sort = VaultSession::SortOrder::ModifiedDesc;
    const auto modDesc = session.entries(filter);
    QCOMPARE(modDesc.at(0).id, gamma->uuid());
    QCOMPARE(modDesc.at(1).id, alpha->uuid());
    QCOMPARE(modDesc.at(2).id, beta->uuid());

    filter.sort = VaultSession::SortOrder::CreatedDesc;
    const auto createdDesc = session.entries(filter);
    QCOMPARE(createdDesc.at(0).id, beta->uuid());
    QCOMPARE(createdDesc.at(1).id, gamma->uuid());
    QCOMPARE(createdDesc.at(2).id, alpha->uuid());

    VaultSession::EntryFilter urlOnly;
    urlOnly.smart = VaultSession::SmartFilter::AllItems;
    urlOnly.onlyWithUrl = true;
    QCOMPARE(session.entries(urlOnly).size(), 2);

    VaultSession::EntryFilter totpOnly = urlOnly;
    totpOnly.onlyWithTotp = true;
    const auto totpMatches = session.entries(totpOnly);
    QCOMPARE(totpMatches.size(), 1);
    QCOMPARE(totpMatches.first().id, alpha->uuid());

    QCOMPARE(session
                 .entries(VaultSession::EntryFilter{
                     VaultSession::SmartFilter::WithTotp, {}, {}, {}, false, false, VaultSession::SortOrder::Default})
                 .size(),
             1);
    QCOMPARE(session
                 .entries(VaultSession::EntryFilter{
                     VaultSession::SmartFilter::Weak, {}, {}, {}, false, false, VaultSession::SortOrder::Default})
                 .first()
                 .id,
             beta->uuid());
    QCOMPARE(session
                 .entries(VaultSession::EntryFilter{
                     VaultSession::SmartFilter::Expired, {}, {}, {}, false, false, VaultSession::SortOrder::Default})
                 .first()
                 .id,
             beta->uuid());
    QCOMPARE(session
                 .entries(VaultSession::EntryFilter{VaultSession::SmartFilter::Tag,
                                                    {},
                                                    QStringLiteral("work"),
                                                    {},
                                                    false,
                                                    false,
                                                    VaultSession::SortOrder::Default})
                 .size(),
             2);
    const auto binEntries = session.entries(VaultSession::EntryFilter{
        VaultSession::SmartFilter::RecycleBin, {}, {}, {}, false, false, VaultSession::SortOrder::Default});
    QCOMPARE(binEntries.size(), 1);
    QCOMPARE(binEntries.first().id, recycled->uuid());
}

void TestVaultSession::testAdoptDatabaseSaveAsAndLegacyBridge()
{
    auto db = QSharedPointer<Database>::create();
    QVERIFY(db->setKey(m_key));
    db->metadata()->setName(QStringLiteral("Adopted Vault"));

    auto* entry = new Entry;
    entry->setUuid(QUuid::createUuid());
    entry->setTitle(QStringLiteral("Adopted Entry"));
    entry->setUsername(QStringLiteral("adopted-user"));
    entry->setPassword(QStringLiteral("AdoptedPass!99"));
    entry->setGroup(db->rootGroup());

    VaultSession session;
    QString error;
    QVERIFY(session.adoptDatabase(db, &error));
    QVERIFY2(error.isEmpty(), qPrintable(error));
    QVERIFY(session.isUnlocked());
    QCOMPARE(session.legacyDatabase().data(), db.data());
    QVERIFY(session.filePath().isEmpty());

    QString duplicateError;
    QVERIFY(!session.adoptDatabase(db, &duplicateError));
    QVERIFY(!duplicateError.isEmpty());

    const auto targetPath = m_dir.filePath(QStringLiteral("adopted.kdbx"));
    QVERIFY2(session.saveAs(targetPath, &error), qPrintable(error));
    QCOMPARE(QFileInfo(session.filePath()).canonicalFilePath(), QFileInfo(targetPath).canonicalFilePath());

    session.lock();
    QVERIFY(!session.isUnlocked());
    QVERIFY(!session.legacyDatabase());

    VaultSession reopened;
    QVERIFY2(reopened.unlock(targetPath, QStringLiteral("disposable"), {}, &error), qPrintable(error));
    QCOMPARE(reopened.summary().totalEntries, 1);
    QCOMPARE(reopened.fieldValue(entry->uuid(), EntryAttributes::PasswordKey), QStringLiteral("AdoptedPass!99"));
}

void TestVaultSession::testTemplatesListBuiltInMaterializationAndCreditCard()
{
    const auto path = m_dir.filePath(QStringLiteral("credit-cards.kdbx"));
    Database database;
    QVERIFY(database.setKey(m_key));
    database.metadata()->setDefaultUserName(QStringLiteral("default-login-user"));
    const auto rootId = database.rootGroup()->uuid();
    QString error;
    QVERIFY2(database.saveAs(path, Database::Atomic, {}, &error), qPrintable(error));

    VaultSession session;
    QVERIFY2(session.unlock(path, QStringLiteral("disposable"), {}, &error), qPrintable(error));

    const auto available = session.templates();
    QVERIFY(available.size() >= 5);
    const auto cardIt = std::find_if(available.cbegin(), available.cend(), [](const VaultSession::TemplateInfo& info) {
        return info.id == QStringLiteral("builtin:credit-card");
    });
    QVERIFY(cardIt != available.cend());
    QVERIFY(cardIt->builtIn);
    QCOMPARE(cardIt->iconNumber, 66);

    VaultSession::EntryEdit edit;
    edit.templateId = QStringLiteral("builtin:credit-card");
    edit.standardFields.insert(EntryAttributes::TitleKey, QStringLiteral("Main Visa"));
    edit.customFields.append({std::nullopt, QStringLiteral("Cardholder"), QStringLiteral("Alex Demo"), false});
    edit.customFields.append(
        {std::nullopt, QStringLiteral("Card Number"), QStringLiteral("4111 2222 3333 4444"), false});
    edit.customFields.append({std::nullopt, QStringLiteral("CVV"), QStringLiteral("987"), true});

    const auto createdId = session.createEntry(rootId, edit, &error);
    QVERIFY2(!createdId.isNull(), qPrintable(error));

    // Non-login template must NOT pollute UserName with defaultUserName
    QVERIFY(session.fieldValue(createdId, EntryAttributes::UserNameKey).isEmpty());
    QVERIFY(session.fieldValue(createdId, EntryAttributes::PasswordKey).isEmpty());

    const auto details = session.details(createdId);
    QCOMPARE(details.templateName, QStringLiteral("Credit Card"));
    QVERIFY(!details.templateId.isNull());
    QVERIFY(details.hasTemplateSchema);
    QCOMPARE(details.iconNumber, 66);
    bool sawCardNumber = false;
    bool sawMissingPinFromSchema = false;
    for (const auto& field : details.fields) {
        if (field.key == QStringLiteral("Card Number")) {
            sawCardNumber = true;
            QVERIFY(field.fromTemplate);
            QVERIFY(field.hasValue);
            QVERIFY(field.existsOnEntry);
            QVERIFY(!field.canRename);
            QCOMPARE(field.fieldType, VaultSession::FieldType::Inline);
        } else if (field.key == QStringLiteral("PIN")) {
            sawMissingPinFromSchema = true;
            QVERIFY(field.fromTemplate);
            QVERIFY(!field.hasValue);
            QVERIFY(!field.existsOnEntry);
            QCOMPARE(field.fieldType, VaultSession::FieldType::ProtectedInline);
        }
    }
    QVERIFY(sawCardNumber && sawMissingPinFromSchema);

    // Built-in Credit Card should now appear as a materialized DB template (not duplicated as builtIn)
    const auto updatedTemplates = session.templates();
    int creditCardCount = 0;
    for (const auto& tmpl : updatedTemplates) {
        if (tmpl.name == QStringLiteral("Credit Card")) {
            ++creditCardCount;
            QVERIFY(!tmpl.builtIn);
        }
    }
    QCOMPARE(creditCardCount, 1);

    QVERIFY2(session.save(&error), qPrintable(error));
    session.lock();

    Database reopened;
    QVERIFY2(reopened.open(path, m_key, &error), qPrintable(error));
    const auto* templatesGroup = reopened.metadata()->entryTemplatesGroup();
    QVERIFY(templatesGroup);
    const auto* savedCard = reopened.rootGroup()->findEntryByUuid(createdId);
    QVERIFY(savedCard);
    QVERIFY(savedCard->username().isEmpty());
    QVERIFY(!savedCard->attributes()->value(QStringLiteral("_etm_template_uuid")).isEmpty());
    QVERIFY(!templatesGroup->entries().isEmpty());
}

void TestVaultSession::testGroupManagementAndMoveEntry()
{
    const auto path = m_dir.filePath(QStringLiteral("groups-and-move.kdbx"));
    {
        Database db;
        QVERIFY(db.setKey(m_key));
        db.metadata()->setName(QStringLiteral("RootVault"));
        db.metadata()->setRecycleBinEnabled(true);
        QString err;
        QVERIFY2(db.saveAs(path, Database::Atomic, {}, &err), qPrintable(err));
    }

    VaultSession session;
    QString error;
    QVERIFY2(session.unlock(path, QStringLiteral("disposable"), {}, &error), qPrintable(error));

    const auto initialGroups = session.groups();
    QVERIFY(!initialGroups.isEmpty());
    const auto rootId = initialGroups.first().id;
    const auto rootDetails = session.groupDetails(rootId);
    QVERIFY(rootDetails.isRoot);
    QVERIFY(!rootDetails.canDelete);
    QVERIFY(!rootDetails.canRestore);

    // Reject empty group name
    QVERIFY(session.createGroup(rootId, {QStringLiteral("   "), {}, {}, {}}, &error).isNull());

    // Create parent group "Ops" and subgroup "Prod"
    const auto opsId =
        session.createGroup(rootId, {QStringLiteral("Ops"), QStringLiteral("Ops notes"), 48, {}}, &error);
    QVERIFY2(!opsId.isNull(), qPrintable(error));
    const auto opsDetails = session.groupDetails(opsId);
    QCOMPARE(opsDetails.name, QStringLiteral("Ops"));
    QCOMPARE(opsDetails.notes, QStringLiteral("Ops notes"));
    QCOMPARE(opsDetails.iconNumber, 48);
    QVERIFY(!opsDetails.isRoot);
    QVERIFY(opsDetails.canDelete);
    QVERIFY(!opsDetails.isRecycled);

    const auto prodId = session.createGroup(opsId, {QStringLiteral("Prod"), {}, {}, {}}, &error);
    QVERIFY2(!prodId.isNull(), qPrintable(error));

    // Create entry inside Ops, move to Prod via moveEntry, then back to root via updateEntry groupId
    VaultSession::EntryEdit createEdit;
    createEdit.standardFields.insert(EntryAttributes::TitleKey, QStringLiteral("Prod DB"));
    createEdit.standardFields.insert(EntryAttributes::PasswordKey, QStringLiteral("secret-1"));
    const auto entryId = session.createEntry(opsId, createEdit, &error);
    QVERIFY2(!entryId.isNull(), qPrintable(error));
    QCOMPARE(session.details(entryId).groupId, opsId);

    QVERIFY2(session.moveEntry(entryId, prodId, &error), qPrintable(error));
    QCOMPARE(session.details(entryId).groupId, prodId);

    VaultSession::EntryEdit moveEdit;
    moveEdit.groupId = rootId;
    QVERIFY2(session.updateEntry(entryId, moveEdit, &error), qPrintable(error));
    QCOMPARE(session.details(entryId).groupId, rootId);

    // Update Ops metadata
    QVERIFY2(
        session.updateGroup(opsId, {QStringLiteral("Platform Ops"), QStringLiteral("Updated notes"), 50, {}}, &error),
        qPrintable(error));
    QCOMPARE(session.groupDetails(opsId).name, QStringLiteral("Platform Ops"));
    QCOMPARE(session.groupDetails(opsId).notes, QStringLiteral("Updated notes"));
    QCOMPARE(session.groupDetails(opsId).iconNumber, 50);

    // Cycle rejection: cannot move Platform Ops into itself or descendant Prod
    QVERIFY(!session.moveGroup(opsId, opsId, &error));
    QVERIFY(!session.moveGroup(opsId, prodId, &error));
    QVERIFY(!session.moveGroup(rootId, opsId, &error));

    // Move Prod under a new Staging group, then recycle & restore Staging
    const auto stagingId = session.createGroup(rootId, {QStringLiteral("Staging"), {}, {}, {}}, &error);
    QVERIFY2(!stagingId.isNull(), qPrintable(error));
    QVERIFY2(session.moveGroup(prodId, stagingId, &error), qPrintable(error));
    QCOMPARE(session.groupDetails(prodId).parent, stagingId);

    QVERIFY2(session.recycleGroup(stagingId, &error), qPrintable(error));
    QVERIFY(session.groupDetails(stagingId).isRecycled);
    QVERIFY(session.groupDetails(stagingId).canRestore);
    QVERIFY(session.groupDetails(prodId).isRecycled);
    QVERIFY(!session.moveEntry(entryId, stagingId, &error));
    QVERIFY(session.createGroup(stagingId, {QStringLiteral("Bad"), {}, {}, {}}, &error).isNull());

    QVERIFY2(session.restoreGroup(stagingId, &error), qPrintable(error));
    QVERIFY(!session.groupDetails(stagingId).isRecycled);
    QVERIFY(!session.groupDetails(prodId).isRecycled);
    QCOMPARE(session.groupDetails(stagingId).parent, rootId);

    // Recycle Staging again, save, reopen, verify persisted & emptyRecycleBin cleans it permanently
    QVERIFY2(session.recycleGroup(stagingId, &error), qPrintable(error));
    QVERIFY2(session.save(&error), qPrintable(error));
    QVERIFY2(session.emptyRecycleBin(&error), qPrintable(error));
    QVERIFY(session.groupDetails(stagingId).id.isNull());
    QVERIFY(session.groupDetails(prodId).id.isNull());

    // Direct permanent deletion of an active group
    const auto tempGroupId = session.createGroup(rootId, {QStringLiteral("Temp"), {}, {}, {}}, &error);
    QVERIFY(!tempGroupId.isNull());
    QVERIFY2(session.deleteGroupPermanently(tempGroupId, &error), qPrintable(error));
    QVERIFY(session.groupDetails(tempGroupId).id.isNull());

    QVERIFY2(session.save(&error), qPrintable(error));
    session.lock();

    Database reopened;
    QVERIFY2(reopened.open(path, m_key, &error), qPrintable(error));
    QVERIFY(reopened.rootGroup()->findGroupByPath(QStringLiteral("/Platform Ops")) != nullptr);
    QVERIFY(reopened.rootGroup()->findGroupByPath(QStringLiteral("/Temp")) == nullptr);
    QVERIFY(reopened.rootGroup()->findGroupByPath(QStringLiteral("/Staging")) == nullptr);
    QVERIFY(reopened.rootGroup()->findEntryByUuid(entryId) != nullptr);
}

void TestVaultSession::testAttachmentsAndHistory()
{
    ClockResetGuard clockGuard;
    const auto t0 = QDateTime(QDate(2026, 5, 1), QTime(10, 0, 0), Qt::UTC);
    auto* clock = new MockClock(t0);
    MockClock::setup(clock);

    const auto path = m_dir.filePath(QStringLiteral("attachments-history.kdbx"));
    {
        Database db;
        QVERIFY(db.setKey(m_key));
        QString err;
        QVERIFY2(db.saveAs(path, Database::Atomic, {}, &err), qPrintable(err));
    }

    VaultSession session;
    QString error;
    QVERIFY2(session.unlock(path, QStringLiteral("disposable"), {}, &error), qPrintable(error));
    const auto rootId = session.defaultCreateGroup();
    QVERIFY(!rootId.isNull());

    VaultSession::EntryEdit createEdit;
    createEdit.standardFields.insert(EntryAttributes::TitleKey, QStringLiteral("Cert Entry"));
    createEdit.standardFields.insert(EntryAttributes::UserNameKey, QStringLiteral("ops"));
    createEdit.standardFields.insert(EntryAttributes::PasswordKey, QStringLiteral("Pass-v1"));
    createEdit.standardFields.insert(EntryAttributes::NotesKey, QStringLiteral("Notes v1"));
    const auto entryId = session.createEntry(rootId, createEdit, &error);
    QVERIFY2(!entryId.isNull(), qPrintable(error));

    const auto creationTime = session.details(entryId).creationTime;

    // 1. Add attachment directly via addAttachment -> creates history revision 0
    clock->advanceSecond(60);
    const QByteArray textBytes = QByteArrayLiteral("hello world\n");
    QVERIFY(session.addAttachment(entryId, QStringLiteral("note.txt"), textBytes, &error));
    QCOMPARE(session.attachmentData(entryId, QStringLiteral("note.txt")), textBytes);

    auto det = session.details(entryId);
    QCOMPARE(det.attachments.size(), 1);
    QCOMPARE(det.attachments.first().key, QStringLiteral("note.txt"));
    QCOMPARE(det.attachments.first().size, static_cast<int>(textBytes.size()));

    // 2. Edit entry via updateEntry with staged attachment add and new password -> history grows
    clock->advanceSecond(60);
    VaultSession::EntryEdit editV2;
    editV2.standardFields.insert(EntryAttributes::PasswordKey, QStringLiteral("Pass-v2"));
    editV2.standardFields.insert(EntryAttributes::NotesKey, QStringLiteral("Notes v2"));
    const QByteArray binBytes = QByteArray("\x01\x02\x00\x03", 4);
    editV2.attachmentsToAdd.insert(QStringLiteral("bin.dat"), binBytes);
    QVERIFY2(session.updateEntry(entryId, editV2, &error), qPrintable(error));

    det = session.details(entryId);
    QCOMPARE(det.attachments.size(), 2);
    QCOMPARE(det.history.size(), 2);
    // Newest history revision has index 1 (v1 + note.txt), oldest has index 0 (initial before note.txt)
    QCOMPARE(det.history.first().index, 1);
    QCOMPARE(det.history.last().index, 0);
    QCOMPARE(session.historyFieldValue(entryId, 0, EntryAttributes::PasswordKey), QStringLiteral("Pass-v1"));
    const auto snap0 = session.historyEntryDetails(entryId, 0);
    QCOMPARE(snap0.attachments.size(), 0);
    const auto snap1 = session.historyEntryDetails(entryId, 1);
    QCOMPARE(snap1.attachments.size(), 1);

    // 3. Restore history index 1 (Pass-v1 + note.txt, before bin.dat & Notes v2)
    clock->advanceSecond(60);
    QVERIFY2(session.restoreHistoryItem(entryId, 1, &error), qPrintable(error));
    QCOMPARE(session.fieldValue(entryId, EntryAttributes::PasswordKey), QStringLiteral("Pass-v1"));
    QCOMPARE(session.fieldValue(entryId, EntryAttributes::NotesKey), QStringLiteral("Notes v1"));
    det = session.details(entryId);
    QCOMPARE(det.attachments.size(), 1);
    QCOMPARE(det.attachments.first().key, QStringLiteral("note.txt"));
    // Pre-restore state (Pass-v2) must be preserved in history and creationTime preserved!
    QCOMPARE(det.history.size(), 3);
    QCOMPARE(session.historyFieldValue(entryId, 2, EntryAttributes::PasswordKey), QStringLiteral("Pass-v2"));
    QCOMPARE(det.creationTime, creationTime);
    QCOMPARE(det.lastModificationTime, t0.addSecs(180).toLocalTime());
    QVERIFY(session.hasChanges());

    // 4. Direct removeAttachment and deleteHistoryItem + clearHistory
    clock->advanceSecond(60);
    QVERIFY2(session.removeAttachment(entryId, QStringLiteral("note.txt"), &error), qPrintable(error));
    QVERIFY(session.details(entryId).attachments.isEmpty());
    QCOMPARE(session.details(entryId).history.size(), 4);
    QVERIFY2(session.deleteHistoryItem(entryId, 0, &error), qPrintable(error));
    QCOMPARE(session.details(entryId).history.size(), 3);
    QVERIFY2(session.clearHistory(entryId, &error), qPrintable(error));
    QVERIFY(session.details(entryId).history.isEmpty());

    QVERIFY2(session.save(&error), qPrintable(error));
    session.lock();

    Database reopened;
    QVERIFY2(reopened.open(path, m_key, &error), qPrintable(error));
    const auto* reopenedEntry = reopened.rootGroup()->findEntryByUuid(entryId);
    QVERIFY(reopenedEntry);
    QCOMPARE(reopenedEntry->password(), QStringLiteral("Pass-v1"));
    QVERIFY(reopenedEntry->attachments()->isEmpty());
    QVERIFY(reopenedEntry->historyItems().isEmpty());
}

void TestVaultSession::testMetadataIconsExpiryAndTotpUri()
{
    ClockResetGuard clockGuard;
    const auto t0 = QDateTime(QDate(2026, 6, 1), QTime(12, 0, 0), Qt::UTC);
    auto* clock = new MockClock(t0);
    MockClock::setup(clock);

    const auto path = m_dir.filePath(QStringLiteral("metadata.kdbx"));
    QUuid entryId;
    {
        Database db;
        QVERIFY(db.setKey(m_key));
        db.rootGroup()->setName(QStringLiteral("VaultRoot"));

        auto* entry = new Entry();
        entry->setUuid(QUuid::createUuid());
        entry->setTitle(QStringLiteral("Portal"));
        entry->setUsername(QStringLiteral("alice"));
        entry->setPassword(QStringLiteral("Secret!123"));
        entry->setGroup(db.rootGroup());
        entryId = entry->uuid();

        QString err;
        QVERIFY2(db.saveAs(path, Database::Atomic, {}, &err), qPrintable(err));
    }

    VaultSession session;
    QString error;
    QVERIFY2(session.unlock(path, QStringLiteral("disposable"), {}, &error), qPrintable(error));

    // 1. Custom icons + deduplication + switch back to standard icon
    const QByteArray iconBytesA = QByteArray::fromBase64(
        "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mP8/x8AAwMCAO+ip1sAAAAASUVORK5CYII=");
    const QByteArray iconBytesB = QByteArray::fromBase64(
        "iVBORw0KGgoAAAANSUhEUgAAAAIAAAACCAIAAAD91JpzAAAAFElEQVR42mNk+M/wn4GBgYGBgQEAJQoEAfX8S30AAAAASUVORK5CYII=");
    const auto customUuid = session.addCustomIcon(iconBytesA, QStringLiteral("portal"), &error);
    QVERIFY2(!customUuid.isNull(), qPrintable(error));
    QCOMPARE(session.addCustomIcon(iconBytesA, QStringLiteral("duplicate"), &error), customUuid);
    QVERIFY(!session.addCustomIcon(iconBytesB, QStringLiteral("second"), &error).isNull());
    QCOMPARE(session.customIcons().size(), 2);
    QCOMPARE(session.customIcons().first().id, customUuid);
    QCOMPARE(session.customIcons().first().name, QStringLiteral("portal"));
    QCOMPARE(session.customIconData(customUuid), iconBytesA);

    VaultSession::EntryEdit editIcon;
    editIcon.iconUuid = customUuid;
    QVERIFY2(session.updateEntry(entryId, editIcon, &error), qPrintable(error));
    QCOMPARE(session.details(entryId).iconUuid, customUuid);
    QVERIFY2(session.save(&error), qPrintable(error));
    session.lock();

    QVERIFY2(session.unlock(path, QStringLiteral("disposable"), {}, &error), qPrintable(error));
    QCOMPARE(session.details(entryId).iconUuid, customUuid);

    VaultSession::EntryEdit revertIcon;
    revertIcon.iconNumber = 19;
    QVERIFY2(session.updateEntry(entryId, revertIcon, &error), qPrintable(error));
    auto det = session.details(entryId);
    QVERIFY(det.iconUuid.isNull());
    QCOMPARE(det.iconNumber, 19);

    // 2. Expiry metadata & Expired filter
    QVERIFY(!det.expires);
    QVERIFY(!det.expired);
    QVERIFY(!det.expiryTime.isValid());

    VaultSession::EntryEdit setExpiry;
    setExpiry.expires = true;
    setExpiry.expiryTime = t0.addDays(1);
    QVERIFY2(session.updateEntry(entryId, setExpiry, &error), qPrintable(error));
    det = session.details(entryId);
    QVERIFY(det.expires);
    QVERIFY(!det.expired);
    QCOMPARE(det.expiryTime.toUTC(), t0.addDays(1));
    QCOMPARE(session.summary().expiredEntries, 0);

    clock->advanceDay(2);
    det = session.details(entryId);
    QVERIFY(det.expires);
    QVERIFY(det.expired);
    QCOMPARE(session.summary().expiredEntries, 1);
    VaultSession::EntryFilter expiredFilter;
    expiredFilter.smart = VaultSession::SmartFilter::Expired;
    const auto expiredItems = session.entries(expiredFilter);
    QCOMPARE(expiredItems.size(), 1);
    QCOMPARE(expiredItems.first().id, entryId);

    VaultSession::EntryEdit clearExpiry;
    clearExpiry.expires = false;
    QVERIFY2(session.updateEntry(entryId, clearExpiry, &error), qPrintable(error));
    det = session.details(entryId);
    QVERIFY(!det.expires);
    QVERIFY(!det.expired);
    QVERIFY(!det.expiryTime.isValid());
    QCOMPARE(session.summary().expiredEntries, 0);

    // 3. TOTP URI export and otpauth:// parsing
    QVERIFY(session.totpUri(entryId).isEmpty());

    QString parseErr;
    const auto stdParsed = VaultSession::parseTotpInput(
        QStringLiteral("otpauth://totp/Example:alice?secret=JBSWY3DPEHPK3PXP&period=30&digits=6"), &parseErr);
    QVERIFY2(stdParsed.valid, qPrintable(parseErr));
    QCOMPARE(stdParsed.digits, 6u);
    QCOMPARE(stdParsed.step, 30u);
    QCOMPARE(stdParsed.algorithm, 0);
    QVERIFY(!stdParsed.steam);

    const auto customUri = QStringLiteral(
        "otpauth://totp/Portal:alice?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&digits=8&period=60&algorithm=SHA256");
    const auto customParsed = VaultSession::parseTotpInput(customUri, &parseErr);
    QVERIFY2(customParsed.valid, qPrintable(parseErr));
    QCOMPARE(customParsed.digits, 8u);
    QCOMPARE(customParsed.step, 60u);
    QCOMPARE(customParsed.algorithm, 1);

    const auto steamParsed = VaultSession::parseTotpInput(
        QStringLiteral("otpauth://totp/Steam:alice?secret=JBSWY3DPEHPK3PXP&encoder=steam"), &parseErr);
    QVERIFY2(steamParsed.valid, qPrintable(parseErr));
    QVERIFY(steamParsed.steam);

    QVERIFY(VaultSession::parseTotpInput(QStringLiteral("JBSWY3DPEHPK3PXP"), &parseErr).valid);
    QVERIFY(
        !VaultSession::parseTotpInput(QStringLiteral("otpauth://hotp/Test?secret=JBSWY3DPEHPK3PXP"), &parseErr).valid);
    QVERIFY(!parseErr.isEmpty());
    QVERIFY(!VaultSession::parseTotpInput(QStringLiteral("otpauth://totp/Test"), &parseErr).valid);
    QVERIFY(!VaultSession::parseTotpInput(QStringLiteral("not-base32!"), &parseErr).valid);

    VaultSession::EntryEdit setTotp;
    setTotp.totp.action = VaultSession::TotpEdit::Action::Set;
    setTotp.totp.secretOrUri = customUri;
    QVERIFY2(session.updateEntry(entryId, setTotp, &error), qPrintable(error));
    const auto exportedUri = session.totpUri(entryId);
    QVERIFY(exportedUri.startsWith(QStringLiteral("otpauth://totp/")));
    QVERIFY(exportedUri.contains(QStringLiteral("secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ")));
    QVERIFY(exportedUri.contains(QStringLiteral("digits=8")));
    QVERIFY(exportedUri.contains(QStringLiteral("period=60")));
    QVERIFY(exportedUri.contains(QStringLiteral("algorithm=SHA256")));
}

void TestVaultSession::testChallengeResponseUnlock()
{
    class MockChallengeResponseKey final : public ChallengeResponseKey
    {
    public:
        explicit MockChallengeResponseKey(QByteArray secret)
            : ChallengeResponseKey(YubiKeySlot{123456, 2})
            , m_secret(std::move(secret))
        {
        }

        QByteArray rawKey() const override
        {
            return m_response;
        }

        bool challenge(const QByteArray& challenge) override
        {
            setError({});
            m_response = QCryptographicHash::hash(challenge + m_secret, QCryptographicHash::Sha256);
            return true;
        }

    private:
        QByteArray m_secret;
        QByteArray m_response;
    };

    const auto matchingCr = QSharedPointer<MockChallengeResponseKey>::create(QByteArrayLiteral("yubi-secret-A"));
    const auto wrongCr = QSharedPointer<MockChallengeResponseKey>::create(QByteArrayLiteral("yubi-secret-WRONG"));

    // 1. Password + Challenge-Response
    const auto passCrPath = m_dir.filePath(QStringLiteral("pass-cr.kdbx"));
    {
        auto key = QSharedPointer<CompositeKey>::create();
        key->addKey(QSharedPointer<PasswordKey>::create(QStringLiteral("disposable")));
        key->addChallengeResponseKey(matchingCr);
        Database db;
        QVERIFY(db.setKey(key));
        db.rootGroup()->setName(QStringLiteral("VaultRoot"));
        QString err;
        QVERIFY2(db.saveAs(passCrPath, Database::Atomic, {}, &err), qPrintable(err));
    }

    VaultSession session;
    QString error;
    QVERIFY(!session.unlock(passCrPath, QStringLiteral("disposable"), {}, &error));
    QVERIFY(!session.unlock(passCrPath, QStringLiteral("disposable"), {}, &error, wrongCr));
    QVERIFY2(session.unlock(passCrPath, QStringLiteral("disposable"), {}, &error, matchingCr), qPrintable(error));
    session.lock();

    // 2. Challenge-Response only (no PasswordKey)
    const auto crOnlyPath = m_dir.filePath(QStringLiteral("cr-only.kdbx"));
    {
        auto key = QSharedPointer<CompositeKey>::create();
        key->addChallengeResponseKey(matchingCr);
        Database db;
        QVERIFY(db.setKey(key));
        db.rootGroup()->setName(QStringLiteral("VaultRoot"));
        QString err;
        QVERIFY2(db.saveAs(crOnlyPath, Database::Atomic, {}, &err), qPrintable(err));
    }
    QVERIFY(!session.unlock(crOnlyPath, {}, {}, &error, wrongCr));
    QVERIFY2(session.unlock(crOnlyPath, {}, {}, &error, matchingCr), qPrintable(error));
    session.lock();

    // 3. Explicit empty password + Challenge-Response (exercises empty-password retry path)
    const auto emptyPassCrPath = m_dir.filePath(QStringLiteral("empty-pass-cr.kdbx"));
    {
        auto key = QSharedPointer<CompositeKey>::create();
        key->addKey(QSharedPointer<PasswordKey>::create(QString()));
        key->addChallengeResponseKey(matchingCr);
        Database db;
        QVERIFY(db.setKey(key));
        db.rootGroup()->setName(QStringLiteral("VaultRoot"));
        QString err;
        QVERIFY2(db.saveAs(emptyPassCrPath, Database::Atomic, {}, &err), qPrintable(err));
    }
    QVERIFY2(session.unlock(emptyPassCrPath, {}, {}, &error, matchingCr), qPrintable(error));
    session.lock();

    // 4. Password + KeyFile + Challenge-Response
    const auto keyFilePath = m_dir.filePath(QStringLiteral("cr.keyx"));
    QString keyError;
    QVERIFY2(FileKey::create(keyFilePath, &keyError), qPrintable(keyError));
    const auto kfCrPath = m_dir.filePath(QStringLiteral("kf-cr.kdbx"));
    {
        auto key = QSharedPointer<CompositeKey>::create();
        key->addKey(QSharedPointer<PasswordKey>::create(QStringLiteral("disposable")));
        auto fileKey = QSharedPointer<FileKey>::create();
        QVERIFY2(fileKey->load(keyFilePath, &keyError), qPrintable(keyError));
        key->addKey(fileKey);
        key->addChallengeResponseKey(matchingCr);
        Database db;
        QVERIFY(db.setKey(key));
        db.rootGroup()->setName(QStringLiteral("VaultRoot"));
        QVERIFY2(db.saveAs(kfCrPath, Database::Atomic, {}, &error), qPrintable(error));
    }
    QVERIFY(!session.unlock(kfCrPath, QStringLiteral("disposable"), {}, &error, matchingCr));
    QVERIFY2(session.unlock(kfCrPath, QStringLiteral("disposable"), keyFilePath, &error, matchingCr),
             qPrintable(error));
    session.lock();
}

void TestVaultSession::testPassphraseCustomWordList()
{
    // 1. Short / invalid wordlist (< 1296 unique words) is rejected
    const auto invalidPath = m_dir.filePath(QStringLiteral("too-short.wordlist"));
    {
        QFile f(invalidPath);
        QVERIFY(f.open(QIODevice::WriteOnly | QIODevice::Text));
        QTextStream out(&f);
        for (int i = 0; i < 20; ++i) {
            out << "word" << i << '\n';
        }
    }
    QString importedValue;
    QString error;
    QVERIFY(!VaultSession::importCustomWordList(invalidPath, &importedValue, &error));
    QVERIFY(!error.isEmpty());

    // 2. Valid wordlist (>= 1296 unique words) imports cleanly
    const auto validPath = m_dir.filePath(QStringLiteral("custom-slice2.wordlist"));
    {
        QFile f(validPath);
        QVERIFY(f.open(QIODevice::WriteOnly | QIODevice::Text));
        QTextStream out(&f);
        for (int i = 0; i < 1400; ++i) {
            out << QStringLiteral("cword%1").arg(i, 4, 10, QLatin1Char('0')) << '\n';
        }
    }
    auto cleanupWordlist = qScopeGuard([&] {
        if (!importedValue.isEmpty()) {
            VaultSession::removeCustomWordList(importedValue, nullptr);
        }
    });

    error.clear();
    QVERIFY2(VaultSession::importCustomWordList(validPath, &importedValue, &error), qPrintable(error));
    QVERIFY(!importedValue.isEmpty());
    // Overwrite false refuses duplicate, overwrite true succeeds
    QVERIFY(!VaultSession::importCustomWordList(validPath, &importedValue, &error, false));
    {
        QFile f(validPath);
        QVERIFY(f.open(QIODevice::Append | QIODevice::Text));
        QVERIFY(f.write("cwordadded\n") > 0);
    }
    QVERIFY2(VaultSession::importCustomWordList(validPath, &importedValue, &error, true), qPrintable(error));
    {
        QFile source(validPath);
        QFile imported(importedValue);
        QVERIFY(source.open(QIODevice::ReadOnly) && imported.open(QIODevice::ReadOnly));
        QCOMPARE(imported.readAll(), source.readAll());
    }

    const auto lists = VaultSession::availableWordLists();
    bool foundCustom = false;
    for (const auto& item : lists) {
        if (item.isCustom && item.name == QStringLiteral("custom-slice2.wordlist")) {
            foundCustom = true;
            QCOMPARE(item.value, importedValue);
        }
    }
    QVERIFY(foundCustom);

    VaultSession::PassphraseOptions opts;
    opts.wordCount = 5;
    opts.separator = QStringLiteral("-");
    opts.wordCase = 0;
    opts.wordList = importedValue;

    const auto generated = VaultSession::generatePassphrase(opts, &error);
    QVERIFY2(!generated.isEmpty(), qPrintable(error));
    const auto words = generated.split(QLatin1Char('-'));
    QCOMPARE(words.size(), 5);
    for (const auto& w : words) {
        QVERIFY2(w.startsWith(QStringLiteral("cword")), qPrintable(w));
    }

    const auto strength = VaultSession::evaluatePassphrase(opts);
    QVERIFY(strength.entropy > 45.0);
    QVERIFY(strength.quality != VaultSession::PasswordStrength::Quality::Empty);

    // 3. Removing a built-in/non-custom path must fail; removing custom succeeds
    QVERIFY(!VaultSession::removeCustomWordList(QStringLiteral("eff_large.wordlist"), &error));
    QVERIFY2(VaultSession::removeCustomWordList(importedValue, &error), qPrintable(error));
    importedValue.clear();
}

void TestVaultSession::testAutoTypeMetadataAndEdit()
{
    const auto path = m_dir.filePath(QStringLiteral("autotype-meta.kdbx"));
    QUuid rootId;
    QUuid subGroupId;
    {
        Database db;
        QVERIFY(db.setKey(m_key));
        rootId = db.rootGroup()->uuid();

        auto* disabledGroup = new Group();
        disabledGroup->setUuid(QUuid::createUuid());
        disabledGroup->setName(QStringLiteral("NoAutoType"));
        disabledGroup->setParent(db.rootGroup());
        disabledGroup->setAutoTypeEnabled(Group::Disable);
        subGroupId = disabledGroup->uuid();

        QString err;
        QVERIFY2(db.saveAs(path, Database::Atomic, {}, &err), qPrintable(err));
    }

    VaultSession session;
    QVERIFY(!session.legacyEntry(QUuid::createUuid()));

    QString error;
    QVERIFY2(session.unlock(path, QStringLiteral("disposable"), {}, &error), qPrintable(error));

    VaultSession::EntryEdit createEdit;
    createEdit.standardFields.insert(EntryAttributes::TitleKey, QStringLiteral("AutoType Entry"));
    createEdit.standardFields.insert(EntryAttributes::UserNameKey, QStringLiteral("alice"));
    createEdit.standardFields.insert(EntryAttributes::PasswordKey, QStringLiteral("s3cret"));
    const auto entryId = session.createEntry(rootId, createEdit, &error);
    QVERIFY2(!entryId.isNull(), qPrintable(error));

    QCOMPARE(session.legacyEntry(entryId)->uuid(), entryId);
    QVERIFY(!session.legacyEntry(QUuid()));

    auto details = session.details(entryId);
    QVERIFY(details.autoTypeEnabled);
    QVERIFY(details.groupAutoTypeEnabled);
    QVERIFY(details.defaultAutoTypeSequence.isEmpty());
    QCOMPARE(details.effectiveAutoTypeSequence, QStringLiteral("{USERNAME}{TAB}{PASSWORD}{ENTER}"));

    VaultSession::EntryEdit updateEdit;
    updateEdit.autoTypeEnabled = true;
    updateEdit.defaultAutoTypeSequence = QStringLiteral("{USERNAME}{TAB}{TOTP}{ENTER}");
    QVERIFY2(session.updateEntry(entryId, updateEdit, &error), qPrintable(error));
    QVERIFY2(session.save(&error), qPrintable(error));
    session.lock();
    QVERIFY(!session.legacyEntry(entryId));

    QVERIFY2(session.unlock(path, QStringLiteral("disposable"), {}, &error), qPrintable(error));
    details = session.details(entryId);
    QVERIFY(details.autoTypeEnabled);
    QVERIFY(details.groupAutoTypeEnabled);
    QCOMPARE(details.defaultAutoTypeSequence, QStringLiteral("{USERNAME}{TAB}{TOTP}{ENTER}"));
    QCOMPARE(details.effectiveAutoTypeSequence, QStringLiteral("{USERNAME}{TAB}{TOTP}{ENTER}"));

    VaultSession::EntryEdit disableEdit;
    disableEdit.autoTypeEnabled = false;
    QVERIFY2(session.updateEntry(entryId, disableEdit, &error), qPrintable(error));
    details = session.details(entryId);
    QVERIFY(!details.autoTypeEnabled);
    QCOMPARE(details.defaultAutoTypeSequence, QStringLiteral("{USERNAME}{TAB}{TOTP}{ENTER}"));
    QVERIFY(details.effectiveAutoTypeSequence.isEmpty());

    VaultSession::EntryEdit subEdit;
    subEdit.standardFields.insert(EntryAttributes::TitleKey, QStringLiteral("Disabled Group Entry"));
    const auto subEntryId = session.createEntry(subGroupId, subEdit, &error);
    QVERIFY2(!subEntryId.isNull(), qPrintable(error));
    const auto subDetails = session.details(subEntryId);
    QVERIFY(!subDetails.groupAutoTypeEnabled);
}

void TestVaultSession::testPasskeyMetadata()
{
    const auto path = m_dir.filePath(QStringLiteral("passkey-meta.kdbx"));
    QUuid passkeyEntryId;
    QUuid plainEntryId;
    {
        Database db;
        QVERIFY(db.setKey(m_key));

        auto* pkEntry = new Entry();
        pkEntry->setUuid(QUuid::createUuid());
        pkEntry->setGroup(db.rootGroup());
        pkEntry->setTitle(QStringLiteral("Passkey Login"));
        pkEntry->attributes()->set(EntryAttributes::KPEX_PASSKEY_RELYING_PARTY, QStringLiteral("example.org"));
        pkEntry->attributes()->set(EntryAttributes::KPEX_PASSKEY_USERNAME, QStringLiteral("alice@example.org"));
        pkEntry->attributes()->set(EntryAttributes::KPEX_PASSKEY_CREDENTIAL_ID, QStringLiteral("cred-123"), true);
        pkEntry->attributes()->set(
            EntryAttributes::KPEX_PASSKEY_PRIVATE_KEY_PEM, QStringLiteral("PRIVATE-KEY-SECRET"), true);
        pkEntry->attributes()->set(EntryAttributes::KPEX_PASSKEY_USER_HANDLE, QStringLiteral("handle-xyz"), true);
        passkeyEntryId = pkEntry->uuid();

        auto* plainEntry = new Entry();
        plainEntry->setUuid(QUuid::createUuid());
        plainEntry->setGroup(db.rootGroup());
        plainEntry->setTitle(QStringLiteral("Standard Login"));
        plainEntryId = plainEntry->uuid();

        QString err;
        QVERIFY2(db.saveAs(path, Database::Atomic, {}, &err), qPrintable(err));
    }

    VaultSession session;
    QString error;
    QVERIFY2(session.unlock(path, QStringLiteral("disposable"), {}, &error), qPrintable(error));

    const auto pkDetails = session.details(passkeyEntryId);
    QVERIFY(pkDetails.passkey.present);
    QCOMPARE(pkDetails.passkey.relyingParty, QStringLiteral("example.org"));
    QCOMPARE(pkDetails.passkey.username, QStringLiteral("alice@example.org"));
    QCOMPARE(pkDetails.passkey.credentialId, QStringLiteral("cred-123"));

    for (const auto& field : pkDetails.fields) {
        QVERIFY2(!EntryAttributes::isPasskeyAttribute(field.key), qPrintable(field.key));
    }

    const auto plainDetails = session.details(plainEntryId);
    QVERIFY(!plainDetails.passkey.present);
    QVERIFY(plainDetails.passkey.relyingParty.isEmpty());
}

void TestVaultSession::testReloadFromDisk()
{
    const auto path = m_dir.filePath(QStringLiteral("reload-disk.kdbx"));
    {
        Database db;
        QVERIFY(db.setKey(m_key));
        auto* starter = new Entry();
        starter->setUuid(QUuid::createUuid());
        starter->setGroup(db.rootGroup());
        starter->setTitle(QStringLiteral("Starter Entry"));
        QString err;
        QVERIFY2(db.saveAs(path, Database::Atomic, {}, &err), qPrintable(err));
    }

    VaultSession session;
    QString error;
    QVERIFY2(session.unlock(path, QStringLiteral("disposable"), {}, &error), qPrintable(error));

    QCOMPARE(session.reload(false, &error), VaultSession::ReloadStatus::Unchanged);

    // Modify disk externally and discard unsaved local entry on reload
    QUuid extId1;
    {
        Database extDb;
        QString err;
        QVERIFY2(extDb.open(path, m_key, &err), qPrintable(err));
        auto* extEntry = new Entry();
        extId1 = QUuid::createUuid();
        extEntry->setUuid(extId1);
        extEntry->setGroup(extDb.rootGroup());
        extEntry->setTitle(QStringLiteral("External Entry"));
        QVERIFY2(extDb.saveAs(path, Database::Atomic, {}, &err), qPrintable(err));
    }

    VaultSession::EntryEdit unsavedEdit;
    unsavedEdit.standardFields.insert(EntryAttributes::TitleKey, QStringLiteral("Local Unsaved"));
    const auto localUnsavedId = session.createEntry(session.groups().first().id, unsavedEdit, &error);
    QVERIFY2(!localUnsavedId.isNull(), qPrintable(error));
    QVERIFY(session.hasChanges());

    QSignalSpy replacedSpy(&session, &VaultSession::databaseReplaced);
    QCOMPARE(session.reload(false, &error), VaultSession::ReloadStatus::Reloaded);
    QCOMPARE(replacedSpy.count(), 1);
    QVERIFY(session.legacyEntry(extId1) != nullptr);
    QCOMPARE(session.fieldValue(extId1, EntryAttributes::TitleKey), QStringLiteral("External Entry"));
    QVERIFY(session.legacyEntry(localUnsavedId) == nullptr);
    QVERIFY(!session.hasChanges());

    // Modify disk again and merge with unsaved local entry
    QUuid extId2;
    {
        Database extDb2;
        QString err;
        QVERIFY2(extDb2.open(path, m_key, &err), qPrintable(err));
        auto* extEntry2 = new Entry();
        extId2 = QUuid::createUuid();
        extEntry2->setUuid(extId2);
        extEntry2->setGroup(extDb2.rootGroup());
        extEntry2->setTitle(QStringLiteral("External Entry 2"));
        QVERIFY2(extDb2.saveAs(path, Database::Atomic, {}, &err), qPrintable(err));
    }

    VaultSession::EntryEdit mergedEdit;
    mergedEdit.standardFields.insert(EntryAttributes::TitleKey, QStringLiteral("Local Merged"));
    const auto localMergedId = session.createEntry(session.groups().first().id, mergedEdit, &error);
    QVERIFY2(!localMergedId.isNull(), qPrintable(error));

    QCOMPARE(session.reload(true, &error), VaultSession::ReloadStatus::Reloaded);
    QCOMPARE(replacedSpy.count(), 2);
    QVERIFY(session.legacyEntry(extId2) != nullptr);
    QCOMPARE(session.fieldValue(extId2, EntryAttributes::TitleKey), QStringLiteral("External Entry 2"));
    QVERIFY(session.legacyEntry(localMergedId) != nullptr);
    QCOMPARE(session.fieldValue(localMergedId, EntryAttributes::TitleKey), QStringLiteral("Local Merged"));
    QVERIFY(session.hasChanges());
}

void TestVaultSession::testPasswordStrengthCacheAndAsyncSnapshot()
{
    const auto path = m_dir.filePath(QStringLiteral("strength-cache.kdbx"));
    QUuid weakId;
    QUuid strongId;
    QUuid emptyId;
    {
        Database db;
        QVERIFY(db.setKey(m_key));

        auto* weakEntry = new Entry();
        weakId = QUuid::createUuid();
        weakEntry->setUuid(weakId);
        weakEntry->setGroup(db.rootGroup());
        weakEntry->setTitle(QStringLiteral("Weak Account"));
        weakEntry->setPassword(QStringLiteral("123456"));

        auto* strongEntry = new Entry();
        strongId = QUuid::createUuid();
        strongEntry->setUuid(strongId);
        strongEntry->setGroup(db.rootGroup());
        strongEntry->setTitle(QStringLiteral("Strong Account"));
        strongEntry->setPassword(QStringLiteral("Correct-Horse-Battery-Staple-99!#"));

        auto* emptyEntry = new Entry();
        emptyId = QUuid::createUuid();
        emptyEntry->setUuid(emptyId);
        emptyEntry->setGroup(db.rootGroup());
        emptyEntry->setTitle(QStringLiteral("Empty Account"));

        QString err;
        QVERIFY2(db.saveAs(path, Database::Atomic, {}, &err), qPrintable(err));
    }

    VaultSession session;
    QString error;
    QVERIFY2(session.unlock(path, QStringLiteral("disposable"), {}, &error), qPrintable(error));

    bool weakComplete = true;
    auto fastSummary = session.summaryFast(&weakComplete);
    QVERIFY(!weakComplete);
    QCOMPARE(fastSummary.totalEntries, 3);
    QCOMPARE(fastSummary.weakEntries, 0);

    auto tasks = session.uncachedPasswordTasks();
    QCOMPARE(tasks.size(), 2);

    const auto results = VaultSession::evaluatePasswordBatch(tasks);
    QCOMPARE(results.size(), 2);
    session.applyPasswordHealthResults(results);

    weakComplete = false;
    fastSummary = session.summaryFast(&weakComplete);
    QVERIFY(weakComplete);
    QCOMPARE(fastSummary.totalEntries, 3);
    QCOMPARE(fastSummary.weakEntries, 1);
    QCOMPARE(fastSummary.weakEntries, session.summary().weakEntries);
    QVERIFY(session.uncachedPasswordTasks().isEmpty());

    // Editing password invalidates cache digest automatically for that entry
    VaultSession::EntryEdit strengthen;
    strengthen.standardFields.insert(EntryAttributes::TitleKey, QStringLiteral("Weak Account"));
    strengthen.standardFields.insert(EntryAttributes::PasswordKey, QStringLiteral("Ultra-Strong-Passphrase-2026!@#"));
    QVERIFY2(session.updateEntry(weakId, strengthen, &error), qPrintable(error));

    weakComplete = true;
    fastSummary = session.summaryFast(&weakComplete);
    QVERIFY(!weakComplete);
    const auto updatedTasks = session.uncachedPasswordTasks();
    QCOMPARE(updatedTasks.size(), 1);
    QCOMPARE(updatedTasks.first().entryId, weakId);

    session.applyPasswordHealthResults(VaultSession::evaluatePasswordBatch(updatedTasks));
    weakComplete = false;
    fastSummary = session.summaryFast(&weakComplete);
    QVERIFY(weakComplete);
    QCOMPARE(fastSummary.weakEntries, 0);

    // Reload / lock clears cache cleanly
    session.lock();
    QVERIFY2(session.unlock(path, QStringLiteral("disposable"), {}, &error), qPrintable(error));
    weakComplete = true;
    session.summaryFast(&weakComplete);
    QVERIFY(!weakComplete);
}

void TestVaultSession::testBatchEntryOperations()
{
    const auto path = m_dir.filePath(QStringLiteral("batch-ops.kdbx"));
    {
        Database db;
        QVERIFY(db.setKey(m_key));
        QString err;
        QVERIFY2(db.saveAs(path, Database::Atomic, {}, &err), qPrintable(err));
    }

    VaultSession session;
    QString error;
    QVERIFY2(session.unlock(path, QStringLiteral("disposable"), {}, &error), qPrintable(error));

    const auto rootId = session.defaultCreateGroup();
    const auto workId = session.createGroup(rootId, {QStringLiteral("Work"), {}, {}, {}}, &error);
    QVERIFY(!workId.isNull());

    const auto makeEdit = [](const QString& title, const QString& pw) {
        VaultSession::EntryEdit edit;
        edit.standardFields.insert(EntryAttributes::TitleKey, title);
        edit.standardFields.insert(EntryAttributes::PasswordKey, pw);
        return edit;
    };

    const auto e1 =
        session.createEntry(rootId, makeEdit(QStringLiteral("Entry 1"), QStringLiteral("FirstSecret!1")), &error);
    const auto e2 =
        session.createEntry(rootId, makeEdit(QStringLiteral("Entry 2"), QStringLiteral("SecondSecret!2")), &error);
    const auto e3 =
        session.createEntry(rootId, makeEdit(QStringLiteral("Entry 3"), QStringLiteral("ThirdSecret!3")), &error);
    const auto refId = session.createEntry(
        rootId,
        makeEdit(QStringLiteral("Referencer"), QStringLiteral("{REF:P@I:%1}").arg(Tools::uuidToHex(e1).toUpper())),
        &error);
    QVERIFY(!e1.isNull() && !e2.isNull() && !e3.isNull() && !refId.isNull());

    // 1. Batch move deduplicating repeated IDs
    QCOMPARE(session.moveEntries({e1, e2, e1}, workId, &error), 2);
    QCOMPARE(session.details(e1).groupId, workId);
    QCOMPARE(session.details(e2).groupId, workId);
    QCOMPARE(session.details(e3).groupId, rootId);

    // 2. Batch recycle and restore
    QCOMPARE(session.recycleEntries({e1, e2}, &error), 2);
    QVERIFY(session.details(e1).recycled);
    QVERIFY(session.details(e2).recycled);
    QVERIFY(!session.details(e3).recycled);

    QCOMPARE(session.restoreEntries({e1, e2}, &error), 2);
    QVERIFY(!session.details(e1).recycled);
    QVERIFY(!session.details(e2).recycled);
    QCOMPARE(session.details(e1).groupId, workId);
    QCOMPARE(session.details(e2).groupId, workId);

    // 3. Batch reference detection & Overwrite permanent delete
    QVERIFY(session.anyEntryHasReferences({e1, e2}));
    QVERIFY(!session.anyEntryHasReferences({e2, e3}));
    QCOMPARE(session.deleteEntriesPermanently({e1, e2}, VaultSession::ReferenceHandling::Overwrite, &error), 2);
    QVERIFY(!session.legacyEntry(e1));
    QVERIFY(!session.legacyEntry(e2));
    QCOMPARE(session.fieldValue(refId, EntryAttributes::PasswordKey), QStringLiteral("FirstSecret!1"));
}

void TestVaultSession::testEntryAdvancedSettings()
{
    const auto path = m_dir.filePath(QStringLiteral("entry-advanced.kdbx"));
    {
        Database db;
        QVERIFY(db.setKey(m_key));
        QString err;
        QVERIFY2(db.saveAs(path, Database::Atomic, {}, &err), qPrintable(err));
    }

    VaultSession session;
    QString error;
    QVERIFY2(session.unlock(path, QStringLiteral("disposable"), {}, &error), qPrintable(error));

    const auto rootId = session.defaultCreateGroup();
    VaultSession::EntryEdit edit;
    edit.standardFields.insert(EntryAttributes::TitleKey, QStringLiteral("AdvEntry"));
    edit.standardFields.insert(EntryAttributes::URLKey, QStringLiteral("https://example.com"));
    edit.autoTypeEnabled = true;
    edit.defaultAutoTypeSequence = QStringLiteral("{USERNAME}{TAB}{PASSWORD}{ENTER}");
    edit.updateAutoTypeAssociations = true;
    edit.autoTypeAssociations = QList<VaultSession::AutoTypeAssociationItem>{
        {QStringLiteral("*Firefox*"), QStringLiteral("{USERNAME}{ENTER}")},
        {QStringLiteral("*Chromium*"), QString()},
    };
    edit.updateBrowserSettings = true;
    edit.browserHideEntry = true;
    edit.browserSkipAutoSubmit = true;
    edit.browserOnlyHttpAuth = false;
    edit.browserNotHttpAuth = true;
    edit.updateLinks = true;
    edit.links = {VaultSession::parseLink(QStringLiteral("https://login.example.com")),
                  VaultSession::parseLink(QStringLiteral("https://sso.example.org"))};

    const auto entryId = session.createEntry(rootId, edit, &error);
    QVERIFY2(!entryId.isNull(), qPrintable(error));

    const auto details = session.details(entryId);
    QCOMPARE(details.autoTypeAssociations.size(), 2);
    QCOMPARE(details.autoTypeAssociations.at(0).window, QStringLiteral("*Firefox*"));
    QCOMPARE(details.autoTypeAssociations.at(0).sequence, QStringLiteral("{USERNAME}{ENTER}"));
    QCOMPARE(details.autoTypeAssociations.at(1).window, QStringLiteral("*Chromium*"));
    QCOMPARE(details.autoTypeAssociations.at(1).sequence, QString());

    QVERIFY(details.browserHideEntry);
    QVERIFY(details.browserSkipAutoSubmit);
    QVERIFY(!details.browserOnlyHttpAuth);
    QVERIFY(details.browserNotHttpAuth);
    QCOMPARE(details.links.size(), 2);
    QCOMPARE(details.links.at(0).key, QStringLiteral("KP2A_URL_1"));
    QCOMPARE(details.links.at(0).value, QStringLiteral("https://login.example.com"));
    QCOMPARE(details.links.at(1).key, QStringLiteral("KP2A_URL_2"));
    QCOMPARE(details.links.at(1).value, QStringLiteral("https://sso.example.org"));

    for (const auto& field : details.fields) {
        QVERIFY2(!field.key.startsWith(QStringLiteral("KP2A_URL")), qPrintable(field.key));
    }

    // Shrink additional URLs & clear one Auto-Type association
    VaultSession::EntryEdit updateEdit;
    updateEdit.updateAutoTypeAssociations = true;
    updateEdit.autoTypeAssociations = QList<VaultSession::AutoTypeAssociationItem>{
        {QStringLiteral("*Terminal*"), QStringLiteral("{PASSWORD}{ENTER}")},
    };
    updateEdit.updateBrowserSettings = true;
    updateEdit.browserHideEntry = false;
    updateEdit.updateLinks = true;
    updateEdit.links = {VaultSession::parseLink(QStringLiteral("https://only.example.net"))};
    QVERIFY2(session.updateEntry(entryId, updateEdit, &error), qPrintable(error));

    const auto updated = session.details(entryId);
    QCOMPARE(updated.autoTypeAssociations.size(), 1);
    QCOMPARE(updated.autoTypeAssociations.at(0).window, QStringLiteral("*Terminal*"));
    QVERIFY(!updated.browserHideEntry);
    QCOMPARE(updated.links.size(), 1);
    QCOMPARE(updated.links.at(0).value, QStringLiteral("https://only.example.net"));

    // Inject passkey attributes and verify removePasskey() removes all KPEX_PASSKEY_* attributes
    auto* rawEntry = session.legacyEntry(entryId);
    QVERIFY(rawEntry);
    rawEntry->attributes()->set(EntryAttributes::KPEX_PASSKEY_RELYING_PARTY, QStringLiteral("example.org"));
    rawEntry->attributes()->set(EntryAttributes::KPEX_PASSKEY_USERNAME, QStringLiteral("alice@example.org"));
    rawEntry->attributes()->set(EntryAttributes::KPEX_PASSKEY_CREDENTIAL_ID, QStringLiteral("cred-adv"), true);
    rawEntry->attributes()->set(
        EntryAttributes::KPEX_PASSKEY_PRIVATE_KEY_PEM, QStringLiteral("PRIVATE-KEY-SECRET"), true);
    rawEntry->attributes()->set(EntryAttributes::KPEX_PASSKEY_USER_HANDLE, QStringLiteral("handle-adv"), true);
    QVERIFY(session.details(entryId).passkey.present);

    QVERIFY2(session.removePasskey(entryId, &error), qPrintable(error));
    const auto afterPkRemove = session.details(entryId);
    QVERIFY(!afterPkRemove.passkey.present);
    QVERIFY(afterPkRemove.passkey.relyingParty.isEmpty());
}

void TestVaultSession::testWebsiteAndAppLinks()
{
    const auto path = m_dir.filePath(QStringLiteral("links.kdbx"));
    {
        Database db;
        QVERIFY(db.setKey(m_key));
        QString err;
        QVERIFY2(db.saveAs(path, Database::Atomic, {}, &err), qPrintable(err));
    }

    VaultSession session;
    QString error;
    QVERIFY2(session.unlock(path, QStringLiteral("disposable"), {}, &error), qPrintable(error));
    VaultSession::EntryEdit create;
    create.standardFields.insert(EntryAttributes::TitleKey, QStringLiteral("Links"));
    const auto id = session.createEntry(session.defaultCreateGroup(), create, &error);
    QVERIFY2(!id.isNull(), qPrintable(error));

    // Links as they are written by KeePassXC, Keepass2Android and KeePassDX
    auto* attributes = session.legacyEntry(id)->attributes();
    attributes->set(QStringLiteral("KP2A_URL"), QStringLiteral("https://bare.example.com"));
    attributes->set(QStringLiteral("KP2A_URL_2"), QStringLiteral("https://two.example.com"));
    attributes->set(QStringLiteral("KP2A_URL_10"), QStringLiteral("https://ten.example.com"));
    attributes->set(QStringLiteral("KP2A_URL_Work"), QStringLiteral("https://work.example.com"));
    attributes->set(QStringLiteral("AndroidApp"), QStringLiteral("com.example.passkey"));
    attributes->set(QStringLiteral("AndroidApp Signature"), QStringLiteral("AA:BB"));
    attributes->set(QStringLiteral("AndroidApp1"), QStringLiteral("androidapp://com.example.app"));
    attributes->set(QStringLiteral("AndroidApplication"), QStringLiteral("a normal custom field"));

    const auto details = session.details(id);
    QStringList links;
    for (const auto& link : details.links) {
        links << QStringLiteral("%1|%2|%3|%4").arg(link.key, link.value).arg(link.app).arg(link.verified);
    }
    QCOMPARE(links,
             (QStringList{QStringLiteral("KP2A_URL|https://bare.example.com|0|0"),
                          QStringLiteral("KP2A_URL_2|https://two.example.com|0|0"),
                          QStringLiteral("KP2A_URL_10|https://ten.example.com|0|0"),
                          QStringLiteral("KP2A_URL_Work|https://work.example.com|0|0"),
                          QStringLiteral("AndroidApp|com.example.passkey|1|1"),
                          QStringLiteral("AndroidApp1|com.example.app|1|0")}));

    // Only the field which is no link is listed as a custom field
    QStringList customFields;
    for (const auto& field : details.fields) {
        if (field.custom) {
            customFields << field.key;
        }
    }
    QCOMPARE(customFields, QStringList{QStringLiteral("AndroidApplication")});

    // Changing something else leaves the links alone
    VaultSession::EntryEdit flags;
    flags.updateBrowserSettings = true;
    flags.browserHideEntry = true;
    flags.customFields = {};
    QVERIFY2(session.updateEntry(id, flags, &error), qPrintable(error));
    attributes = session.legacyEntry(id)->attributes();
    QCOMPARE(attributes->value(QStringLiteral("KP2A_URL")), QStringLiteral("https://bare.example.com"));
    QCOMPARE(attributes->value(QStringLiteral("AndroidApp Signature")), QStringLiteral("AA:BB"));

    // Remove one website and the verified app, add an app: the other names stay, the bare name gets a number
    VaultSession::EntryEdit edit;
    edit.updateLinks = true;
    for (const auto& link : details.links) {
        if (link.key != QStringLiteral("KP2A_URL_2") && link.key != QStringLiteral("AndroidApp")) {
            edit.links.append(link);
        }
    }
    edit.links.append(VaultSession::parseLink(QStringLiteral(" AndroidApp://com.example.second/ ")));
    QVERIFY2(session.updateEntry(id, edit, &error), qPrintable(error));

    attributes = session.legacyEntry(id)->attributes();
    QVERIFY(!attributes->hasKey(QStringLiteral("KP2A_URL")));
    QVERIFY(!attributes->hasKey(QStringLiteral("KP2A_URL_2")));
    QVERIFY(!attributes->hasKey(QStringLiteral("AndroidApp")));
    QVERIFY(!attributes->hasKey(QStringLiteral("AndroidApp Signature")));
    QCOMPARE(attributes->value(QStringLiteral("KP2A_URL_1")), QStringLiteral("https://bare.example.com"));
    QCOMPARE(attributes->value(QStringLiteral("KP2A_URL_10")), QStringLiteral("https://ten.example.com"));
    QCOMPARE(attributes->value(QStringLiteral("KP2A_URL_Work")), QStringLiteral("https://work.example.com"));
    QCOMPARE(attributes->value(QStringLiteral("AndroidApp1")), QStringLiteral("androidapp://com.example.app"));
    QCOMPARE(attributes->value(QStringLiteral("AndroidApp2")), QStringLiteral("androidapp://com.example.second"));
}

void TestVaultSession::testGroupAdvancedOperations()
{
    const auto path = m_dir.filePath(QStringLiteral("group-advanced.kdbx"));
    {
        Database db;
        QVERIFY(db.setKey(m_key));
        db.metadata()->customData()->set(CustomData::BrowserKeyPrefix + QStringLiteral("WorkBrowser"),
                                         QStringLiteral("abc"));
        QString err;
        QVERIFY2(db.saveAs(path, Database::Atomic, {}, &err), qPrintable(err));
    }

    VaultSession session;
    QString error;
    QVERIFY2(session.unlock(path, QStringLiteral("disposable"), {}, &error), qPrintable(error));

    QCOMPARE(session.browserKeys(), QStringList{QStringLiteral("WorkBrowser")});

    const auto rootId = session.defaultCreateGroup();
    const auto alphaId = session.createGroup(rootId, {QStringLiteral("Alpha"), QStringLiteral("Main notes")}, &error);
    QVERIFY(!alphaId.isNull());
    const auto gammaId = session.createGroup(alphaId, {QStringLiteral("Gamma"), {}}, &error);
    const auto betaId = session.createGroup(alphaId, {QStringLiteral("Beta"), {}}, &error);
    QVERIFY(!gammaId.isNull() && !betaId.isNull());

    VaultSession::EntryEdit entryEdit;
    entryEdit.standardFields.insert(EntryAttributes::TitleKey, QStringLiteral("Inside Alpha"));
    const auto entryId = session.createEntry(alphaId, entryEdit, &error);
    QVERIFY(!entryId.isNull());

    VaultSession::GroupEdit groupEdit;
    groupEdit.name = QStringLiteral("Alpha");
    groupEdit.notes = QStringLiteral("Updated notes");
    groupEdit.expires = true;
    groupEdit.expiryTime = QDateTime(QDate(2030, 5, 1), QTime(12, 0), Qt::UTC).toLocalTime();
    groupEdit.searchingEnabled = 2; // Disable
    groupEdit.autoTypeEnabled = 1; // Enable
    groupEdit.defaultAutoTypeSequence = QStringLiteral("{PASSWORD}{ENTER}");
    groupEdit.browserHideEntries = 1;
    groupEdit.browserSkipAutoSubmit = 1;
    groupEdit.browserOnlyHttpAuth = 2;
    groupEdit.browserNotHttpAuth = 1;
    groupEdit.browserOmitWww = 1;
    groupEdit.updateBrowserRestrictKey = true;
    groupEdit.browserRestrictKey = QStringLiteral("WorkBrowser");
    QVERIFY2(session.updateGroup(alphaId, groupEdit, &error), qPrintable(error));

    const auto details = session.groupDetails(alphaId);
    QVERIFY(details.expires);
    QCOMPARE(details.searchingEnabled, 2);
    QCOMPARE(details.autoTypeEnabled, 1);
    QCOMPARE(details.defaultAutoTypeSequence, QStringLiteral("{PASSWORD}{ENTER}"));
    QCOMPARE(details.browserHideEntries, 1);
    QCOMPARE(details.browserSkipAutoSubmit, 1);
    QCOMPARE(details.browserOnlyHttpAuth, 2);
    QCOMPARE(details.browserNotHttpAuth, 1);
    QCOMPARE(details.browserOmitWww, 1);
    QVERIFY(details.browserRestrictKey.has_value());
    QCOMPARE(*details.browserRestrictKey, QStringLiteral("WorkBrowser"));

    const auto* betaRaw = session.legacyGroup(betaId);
    QVERIFY(betaRaw);
    QVERIFY(!betaRaw->resolveSearchingEnabled());
    QCOMPARE(betaRaw->resolveCustomDataString(QStringLiteral("BrowserRestrictKey")), QStringLiteral("WorkBrowser"));

    // Sort subgroups A-Z then Z-A
    QVERIFY2(session.sortSubgroups(alphaId, false, &error), qPrintable(error));
    const auto* alphaRaw = session.legacyGroup(alphaId);
    QCOMPARE(alphaRaw->children().size(), 2);
    QCOMPARE(alphaRaw->children().at(0)->name(), QStringLiteral("Beta"));
    QCOMPARE(alphaRaw->children().at(1)->name(), QStringLiteral("Gamma"));

    QVERIFY2(session.sortSubgroups(alphaId, true, &error), qPrintable(error));
    QCOMPARE(alphaRaw->children().at(0)->name(), QStringLiteral("Gamma"));
    QCOMPARE(alphaRaw->children().at(1)->name(), QStringLiteral("Beta"));

    // Clone Group copies entries and subgroups with "- Clone" name
    const auto clonedId = session.cloneGroup(alphaId, &error);
    QVERIFY2(!clonedId.isNull(), qPrintable(error));
    const auto* clonedRaw = session.legacyGroup(clonedId);
    QVERIFY(clonedRaw);
    QCOMPARE(clonedRaw->name(), QStringLiteral("Alpha - Clone"));
    QCOMPARE(clonedRaw->entries().size(), 1);
    QCOMPARE(clonedRaw->children().size(), 2);
}

void TestVaultSession::testBackupCloneOrderAndBatchTags()
{
    const auto path = m_dir.filePath(QStringLiteral("slice5-session.kdbx"));
    const auto backupPath = m_dir.filePath(QStringLiteral("slice5-backup.kdbx"));
    {
        Database db;
        QVERIFY(db.setKey(m_key));
        QString err;
        QVERIFY2(db.saveAs(path, Database::Atomic, {}, &err), qPrintable(err));
    }

    VaultSession session;
    QString error;
    QVERIFY2(session.unlock(path, QStringLiteral("disposable"), {}, &error), qPrintable(error));

    const auto rootId = session.defaultCreateGroup();
    const auto grpId = session.createGroup(rootId, {QStringLiteral("Orders"), {}}, &error);
    QVERIFY2(!grpId.isNull(), qPrintable(error));

    VaultSession::EntryEdit edit1;
    edit1.standardFields.insert(EntryAttributes::TitleKey, QStringLiteral("Base"));
    edit1.standardFields.insert(EntryAttributes::UserNameKey, QStringLiteral("alice"));
    edit1.standardFields.insert(EntryAttributes::PasswordKey, QStringLiteral("pw-v1"));
    const auto baseId = session.createEntry(grpId, edit1, &error);
    QVERIFY2(!baseId.isNull(), qPrintable(error));

    // Create a history item before cloning
    edit1.standardFields.insert(EntryAttributes::PasswordKey, QStringLiteral("pw-v2"));
    QVERIFY2(session.updateEntry(baseId, edit1, &error), qPrintable(error));
    QVERIFY(session.hasChanges());
    const auto origPath = session.filePath();

    // 1. Save backup preserves filePath() and dirty state while producing a valid readable copy
    QVERIFY2(session.saveBackup(backupPath, &error), qPrintable(error));
    QCOMPARE(session.filePath(), origPath);
    QVERIFY(session.hasChanges());
    {
        Database backupDb;
        QString backupErr;
        QVERIFY2(backupDb.open(backupPath, m_key, &backupErr), qPrintable(backupErr));
        const auto* backedEntry = backupDb.rootGroup()->findEntryByUuid(baseId);
        QVERIFY(backedEntry);
        QCOMPARE(backedEntry->password(), QStringLiteral("pw-v2"));
    }

    // 2. Clone with options (custom title preservation, credential refs, history)
    VaultSession::CloneOptions cloneOpts;
    cloneOpts.renameTitle = false;
    cloneOpts.referenceCredentials = true;
    cloneOpts.includeHistory = true;
    const auto clonedId = session.cloneEntry(baseId, cloneOpts, &error);
    QVERIFY2(!clonedId.isNull(), qPrintable(error));
    const auto* clonedRaw = session.legacyEntry(clonedId);
    QVERIFY(clonedRaw);
    QCOMPARE(clonedRaw->title(), QStringLiteral("Base"));
    QVERIFY(clonedRaw->username().startsWith(QStringLiteral("{REF:U@I:")));
    QVERIFY(clonedRaw->password().startsWith(QStringLiteral("{REF:P@I:")));
    QCOMPARE(clonedRaw->resolveMultiplePlaceholders(clonedRaw->username()), QStringLiteral("alice"));
    QCOMPARE(clonedRaw->resolveMultiplePlaceholders(clonedRaw->password()), QStringLiteral("pw-v2"));
    QVERIFY(!clonedRaw->historyItems().isEmpty());

    // 3. Explicit entry order & SortOrder::GroupOrder
    const auto orderGrpId = session.createGroup(rootId, {QStringLiteral("Sequence"), {}}, &error);
    QVERIFY2(!orderGrpId.isNull(), qPrintable(error));
    VaultSession::EntryEdit seqA;
    seqA.standardFields.insert(EntryAttributes::TitleKey, QStringLiteral("ZebraFirst"));
    const auto firstId = session.createEntry(orderGrpId, seqA, &error);
    VaultSession::EntryEdit seqB;
    seqB.standardFields.insert(EntryAttributes::TitleKey, QStringLiteral("AlphaSecond"));
    const auto secondId = session.createEntry(orderGrpId, seqB, &error);
    QVERIFY(!firstId.isNull() && !secondId.isNull());

    auto ordered = session.entries(
        {VaultSession::SmartFilter::None, orderGrpId, {}, {}, false, false, VaultSession::SortOrder::GroupOrder});
    QCOMPARE(ordered.size(), 2);
    QCOMPARE(ordered.at(0).id, firstId);
    QCOMPARE(ordered.at(1).id, secondId);

    // Boundary move fails without error
    error.clear();
    QVERIFY(!session.moveEntryOrder(firstId, true, &error));
    QVERIFY(error.isEmpty());
    QVERIFY(!session.moveEntryOrder(secondId, false, &error));
    QVERIFY(error.isEmpty());

    // Move second up -> [secondId, firstId], then move down -> [firstId, secondId]
    QVERIFY2(session.moveEntryOrder(secondId, true, &error), qPrintable(error));
    ordered = session.entries(
        {VaultSession::SmartFilter::None, orderGrpId, {}, {}, false, false, VaultSession::SortOrder::GroupOrder});
    QCOMPARE(ordered.at(0).id, secondId);
    QCOMPARE(ordered.at(1).id, firstId);

    QVERIFY2(session.moveEntryOrder(secondId, false, &error), qPrintable(error));
    ordered = session.entries(
        {VaultSession::SmartFilter::None, orderGrpId, {}, {}, false, false, VaultSession::SortOrder::GroupOrder});
    QCOMPARE(ordered.at(0).id, firstId);
    QCOMPARE(ordered.at(1).id, secondId);

    // 4. Batch tags add & remove
    QVERIFY(!session.setTagForEntries({firstId}, QStringLiteral("   "), true, &error));
    QVERIFY2(session.setTagForEntries({firstId, secondId}, QStringLiteral("Finance"), true, &error), qPrintable(error));
    QVERIFY(session.tags().contains(QStringLiteral("Finance")));
    QVERIFY(session.details(firstId).tags.contains(QStringLiteral("Finance")));
    QVERIFY(session.details(secondId).tags.contains(QStringLiteral("Finance")));

    QVERIFY2(session.setTagForEntries({firstId, secondId}, QStringLiteral("Finance"), false, &error),
             qPrintable(error));
    QVERIFY(!session.details(firstId).tags.contains(QStringLiteral("Finance")));
    QVERIFY(!session.details(secondId).tags.contains(QStringLiteral("Finance")));
}

void TestVaultSession::testCreateUpdateMaterializeAndSaveEntryAsTemplate()
{
    const auto path = m_dir.filePath(QStringLiteral("template-crud.kdbx"));
    QUuid rootId;
    {
        Database db;
        QVERIFY(db.setKey(m_key));
        rootId = db.rootGroup()->uuid();
        QString err;
        QVERIFY2(db.saveAs(path, Database::Atomic, {}, &err), qPrintable(err));
    }

    VaultSession session;
    QString error;
    QVERIFY2(session.unlock(path, QStringLiteral("disposable"), {}, &error), qPrintable(error));

    // 1. Create custom template -> ensures Templates group with search/auto-type disabled
    VaultSession::TemplateDefinitionEdit createEdit;
    createEdit.name = QStringLiteral("API Key");
    createEdit.iconNumber = 30;
    createEdit.notes = QStringLiteral("Internal service keys");
    createEdit.fields = {
        {QStringLiteral("Endpoint"), QStringLiteral("Endpoint"), VaultSession::FieldType::Url, false, true, 0, {}},
        {QStringLiteral("Token"),
         QStringLiteral("Token"),
         VaultSession::FieldType::ProtectedInline,
         true,
         true,
         1,
         QStringLiteral("should-be-editable-default")},
        {QString(), QStringLiteral("Deployment"), VaultSession::FieldType::Divider, false, true, 2, {}},
        {QStringLiteral("Region"),
         QStringLiteral("Region"),
         VaultSession::FieldType::Inline,
         false,
         true,
         3,
         QStringLiteral("us-east-1")},
    };

    const auto tmplId = session.createTemplate(createEdit, &error);
    QVERIFY2(!tmplId.isNull(), qPrintable(error));

    const auto templatesGroupId = session.ensureTemplatesGroup(&error);
    QVERIFY2(!templatesGroupId.isNull(), qPrintable(error));
    const auto tmplGroupItem = session.groupDetails(templatesGroupId);
    QVERIFY(tmplGroupItem.isTemplatesGroup);
    QCOMPARE(tmplGroupItem.searchingEnabled, static_cast<int>(Group::Disable));
    QCOMPARE(tmplGroupItem.autoTypeEnabled, static_cast<int>(Group::Disable));

    const auto* rawTmpl = session.legacyEntry(tmplId);
    QVERIFY(rawTmpl);
    QCOMPARE(rawTmpl->attributes()->value(QStringLiteral("_etm_template")), QStringLiteral("1"));
    QCOMPARE(rawTmpl->attributes()->value(QStringLiteral("_etm_title_Endpoint")), QStringLiteral("Endpoint"));
    QCOMPARE(rawTmpl->attributes()->value(QStringLiteral("_etm_type_Endpoint")), QStringLiteral("Inline URL"));
    QCOMPARE(rawTmpl->attributes()->value(QStringLiteral("_etm_type_Token")), QStringLiteral("Protected Inline"));
    QCOMPARE(rawTmpl->notes(), QStringLiteral("Internal service keys"));

    const auto tmplHexId = Tools::uuidToHex(tmplId).toUpper();
    const auto loadedDetails = session.templateDetails(tmplHexId);
    QVERIFY(loadedDetails.has_value());
    QCOMPARE(loadedDetails->name, QStringLiteral("API Key"));
    QCOMPARE(loadedDetails->fields.size(), 4);
    QCOMPARE(loadedDetails->fields.last().defaultValue, QStringLiteral("us-east-1"));

    // Create entry linked to the new template
    VaultSession::EntryEdit entryEdit;
    entryEdit.templateId = tmplHexId;
    entryEdit.standardFields.insert(EntryAttributes::TitleKey, QStringLiteral("Billing Service"));
    entryEdit.customFields.append(
        {std::nullopt, QStringLiteral("Endpoint"), QStringLiteral("https://billing.internal"), false});
    entryEdit.customFields.append({std::nullopt, QStringLiteral("Token"), QStringLiteral("tok_live_999"), true});
    const auto linkedEntryId = session.createEntry(rootId, entryEdit, &error);
    QVERIFY2(!linkedEntryId.isNull(), qPrintable(error));

    // 2. Update template: reorder fields, rename Endpoint label while keeping key, add Workspace field
    VaultSession::TemplateDefinitionEdit updateEdit = *loadedDetails;
    updateEdit.name = QStringLiteral("Service API");
    QVERIFY(!updateEdit.fields.isEmpty());
    updateEdit.fields[0].label = QStringLiteral("Base URL");
    updateEdit.fields.swapItemsAt(0, 1);
    updateEdit.fields.append({QStringLiteral("Workspace"),
                              QStringLiteral("Workspace"),
                              VaultSession::FieldType::Inline,
                              false,
                              true,
                              4,
                              {}});
    QVERIFY2(session.updateTemplate(tmplId, updateEdit, &error), qPrintable(error));

    const auto linkedDetails = session.details(linkedEntryId);
    QCOMPARE(linkedDetails.templateName, QStringLiteral("Service API"));
    QCOMPARE(linkedDetails.templateId, tmplId);
    bool sawRenamedEndpoint = false;
    bool sawNewWorkspace = false;
    int tokenPos = -1;
    int endpointPos = -1;
    for (const auto& f : linkedDetails.fields) {
        if (f.key == QStringLiteral("Endpoint")) {
            sawRenamedEndpoint = true;
            QCOMPARE(f.label, QStringLiteral("Base URL"));
            QCOMPARE(f.value, QStringLiteral("https://billing.internal"));
            endpointPos = f.templatePosition;
        } else if (f.key == QStringLiteral("Token")) {
            tokenPos = f.templatePosition;
        } else if (f.key == QStringLiteral("Workspace")) {
            sawNewWorkspace = true;
            QVERIFY(f.fromTemplate);
        }
    }
    QVERIFY(sawRenamedEndpoint);
    QVERIFY(sawNewWorkspace);
    QVERIFY(tokenPos >= 0 && endpointPos > tokenPos);

    // 3. Materialize built-in template idempotently
    const auto wifiUuid1 = session.materializeBuiltInTemplate(QStringLiteral("builtin:wifi"), &error);
    QVERIFY2(!wifiUuid1.isNull(), qPrintable(error));
    const auto wifiUuid2 = session.materializeBuiltInTemplate(QStringLiteral("builtin:wifi"), &error);
    QCOMPARE(wifiUuid2, wifiUuid1);

    // 4. Save live entry with secrets as a template draft -> must omit secrets & notes
    VaultSession::EntryEdit secretEdit;
    secretEdit.standardFields.insert(EntryAttributes::TitleKey, QStringLiteral("Prod DB"));
    secretEdit.standardFields.insert(EntryAttributes::UserNameKey, QStringLiteral("dbadmin"));
    secretEdit.standardFields.insert(EntryAttributes::PasswordKey, QStringLiteral("SuperSecret!42"));
    secretEdit.standardFields.insert(EntryAttributes::URLKey, QStringLiteral("https://db.prod.local"));
    secretEdit.standardFields.insert(EntryAttributes::NotesKey, QStringLiteral("Private recovery codes"));
    secretEdit.customFields.append({std::nullopt, QStringLiteral("Secret Key"), QStringLiteral("s3cr3t"), true});
    secretEdit.customFields.append({std::nullopt, QStringLiteral("Region"), QStringLiteral("eu-west-1"), false});
    const auto sourceEntryId = session.createEntry(rootId, secretEdit, &error);
    QVERIFY2(!sourceEntryId.isNull(), qPrintable(error));

    const auto extracted = session.templateEditFromEntry(sourceEntryId);
    QVERIFY(extracted.has_value());
    QCOMPARE(extracted->name, QStringLiteral("Prod DB"));
    QVERIFY(extracted->notes.isEmpty());
    QVERIFY(extracted->fields.size() >= 5);
    for (const auto& f : extracted->fields) {
        QVERIFY2(f.defaultValue.isEmpty(), qPrintable(QStringLiteral("Expected empty default for %1").arg(f.key)));
    }

    const auto derivedTmplId = session.createTemplate(*extracted, &error);
    QVERIFY2(!derivedTmplId.isNull(), qPrintable(error));

    // Persist to disk and reopen
    QVERIFY2(session.save(&error), qPrintable(error));
    session.lock();

    Database reopened;
    QVERIFY2(reopened.open(path, m_key, &error), qPrintable(error));
    QVERIFY(reopened.metadata()->entryTemplatesGroup() != nullptr);
    QVERIFY(reopened.rootGroup()->findEntryByUuid(tmplId) != nullptr);
    QVERIFY(reopened.rootGroup()->findEntryByUuid(wifiUuid1) != nullptr);
    QVERIFY(reopened.rootGroup()->findEntryByUuid(derivedTmplId) != nullptr);
}

void TestVaultSession::testSecurityAndTemplateValidationRegressions()
{
    // 1. Custom wordlist removal rejects relative traversal and symlink escapes outside userWordlistPath
    const QString userDirPath = resources()->userWordlistPath(QString());
    QVERIFY(QDir().mkpath(userDirPath));
    const QString canaryPath = m_dir.filePath(QStringLiteral("outside-canary.wordlist"));
    {
        QFile f(canaryPath);
        QVERIFY(f.open(QIODevice::WriteOnly | QIODevice::Text));
        QTextStream out(&f);
        out << "keep-canary-file\n";
    }
    QVERIFY(QFile::exists(canaryPath));

    QString error;
    const QString traversalPath = QDir(userDirPath).filePath(QStringLiteral("../../outside-canary.wordlist"));
    QVERIFY(!VaultSession::removeCustomWordList(traversalPath, &error));
    QVERIFY(QFile::exists(canaryPath));

    const QString symlinkPath =
        QDir(userDirPath)
            .filePath(QStringLiteral("kpxc-test-escape-%1.wordlist").arg(QUuid::createUuid().toString(QUuid::Id128)));
    auto cleanupSymlink = qScopeGuard([&] { QFile::remove(symlinkPath); });
    if (QFile::link(canaryPath, symlinkPath)) {
        QVERIFY(!VaultSession::removeCustomWordList(symlinkPath, &error));
        QVERIFY(QFile::exists(canaryPath));
    }

    // 2. Hidden internal attributes are blocked from fieldValue, historyFieldValue, and custom-field edits
    const auto path = m_dir.filePath(QStringLiteral("security-regressions.kdbx"));
    QUuid rootId;
    {
        Database db;
        QVERIFY(db.setKey(m_key));
        rootId = db.rootGroup()->uuid();
        QString err;
        QVERIFY2(db.saveAs(path, Database::Atomic, {}, &err), qPrintable(err));
    }

    VaultSession session;
    QVERIFY2(session.unlock(path, QStringLiteral("disposable"), {}, &error), qPrintable(error));

    VaultSession::EntryEdit baseEdit;
    baseEdit.standardFields.insert(EntryAttributes::TitleKey, QStringLiteral("Protected Host"));
    baseEdit.standardFields.insert(EntryAttributes::UserNameKey, QStringLiteral("alice"));
    baseEdit.standardFields.insert(EntryAttributes::PasswordKey, QStringLiteral("InitSecret!1"));
    baseEdit.customFields.append({std::nullopt, QStringLiteral("VisibleNote"), QStringLiteral("ok"), false});
    const auto entryId = session.createEntry(rootId, baseEdit, &error);
    QVERIFY2(!entryId.isNull(), qPrintable(error));

    auto* rawEntry = session.legacyEntry(entryId);
    QVERIFY(rawEntry);
    rawEntry->attributes()->set(QStringLiteral("_etm_template"), QStringLiteral("1"));
    rawEntry->attributes()->set(QStringLiteral("_etm_template_uuid"), QStringLiteral("DEADBEEF"));
    rawEntry->attributes()->set(EntryAttributes::AdditionalUrlAttribute + QStringLiteral("_1"),
                                QStringLiteral("https://extra.invalid"));
    rawEntry->attributes()->set(EntryAttributes::RememberCmdExecAttr, QStringLiteral("1"));
    rawEntry->attributes()->set(Totp::ATTRIBUTE_SEED, QStringLiteral("JBSWY3DPEHPK3PXP"), true);
    rawEntry->attributes()->set(EntryAttributes::KPEX_PASSKEY_USERNAME, QStringLiteral("alice-pk"));

    VaultSession::EntryEdit bumpEdit;
    bumpEdit.standardFields.insert(EntryAttributes::TitleKey, QStringLiteral("Protected Host v2"));
    bumpEdit.customFields.append({QStringLiteral("VisibleNote"), QStringLiteral("VisibleNote"), std::nullopt, false});
    QVERIFY2(session.updateEntry(entryId, bumpEdit, &error), qPrintable(error));
    QCOMPARE(session.details(entryId).history.size(), 1);

    const QStringList hiddenKeys = {
        QStringLiteral("_etm_template"),
        QStringLiteral("_etm_template_uuid"),
        EntryAttributes::AdditionalUrlAttribute + QStringLiteral("_1"),
        EntryAttributes::RememberCmdExecAttr,
        Totp::ATTRIBUTE_SEED,
        EntryAttributes::KPEX_PASSKEY_USERNAME,
    };
    for (const auto& hiddenKey : hiddenKeys) {
        QVERIFY2(session.fieldValue(entryId, hiddenKey).isEmpty(), qPrintable(hiddenKey));
        QVERIFY2(session.historyFieldValue(entryId, 0, hiddenKey).isEmpty(), qPrintable(hiddenKey));
    }
    QCOMPARE(session.fieldValue(entryId, QStringLiteral("VisibleNote")), QStringLiteral("ok"));

    for (const auto& reservedKey : {QStringLiteral("_etm_custom"),
                                    EntryAttributes::KPEX_PASSKEY_USERNAME,
                                    EntryAttributes::AdditionalUrlAttribute,
                                    EntryAttributes::TitleKey}) {
        VaultSession::EntryEdit badCustomEdit;
        badCustomEdit.customFields.append({std::nullopt, reservedKey, QStringLiteral("x"), false});
        QVERIFY2(!session.updateEntry(entryId, badCustomEdit, &error), qPrintable(reservedKey));
    }

    // 3. Template CRUD negative validation & recycled/non-template protection
    {
        VaultSession::TemplateDefinitionEdit emptyName;
        emptyName.name = QStringLiteral("   ");
        QVERIFY(session.createTemplate(emptyName, &error).isNull());
        QVERIFY(!error.isEmpty());

        VaultSession::TemplateDefinitionEdit emptyLabel;
        emptyLabel.name = QStringLiteral("Valid Name");
        emptyLabel.fields = {{QString(), QStringLiteral("   "), VaultSession::FieldType::Inline, false, true, 0, {}}};
        QVERIFY(session.createTemplate(emptyLabel, &error).isNull());

        VaultSession::TemplateDefinitionEdit dupKey;
        dupKey.name = QStringLiteral("Dup Keys");
        dupKey.fields = {
            {QStringLiteral("Same"), QStringLiteral("Same"), VaultSession::FieldType::Inline, false, true, 0, {}},
            {QStringLiteral("Same"), QStringLiteral("Same"), VaultSession::FieldType::Inline, false, true, 1, {}},
        };
        QVERIFY(session.createTemplate(dupKey, &error).isNull());

        for (const auto& reservedKey : {EntryAttributes::TitleKey,
                                        QStringLiteral("_etm_bad"),
                                        Totp::ATTRIBUTE_OTP,
                                        EntryAttributes::KPEX_PASSKEY_USERNAME}) {
            VaultSession::TemplateDefinitionEdit reservedTmpl;
            reservedTmpl.name = QStringLiteral("Reserved Test");
            reservedTmpl.fields = {{reservedKey, reservedKey, VaultSession::FieldType::Inline, false, true, 0, {}}};
            QVERIFY2(session.createTemplate(reservedTmpl, &error).isNull(), qPrintable(reservedKey));
        }

        VaultSession::EntryEdit regularEdit;
        regularEdit.standardFields.insert(EntryAttributes::TitleKey, QStringLiteral("Regular Non-Template"));
        const auto regularId = session.createEntry(rootId, regularEdit, &error);
        QVERIFY2(!regularId.isNull(), qPrintable(error));

        VaultSession::TemplateDefinitionEdit validEdit;
        validEdit.name = QStringLiteral("Valid Template");
        validEdit.fields = {
            {QStringLiteral("Env"), QStringLiteral("Env"), VaultSession::FieldType::Inline, false, true, 0, {}}};
        QVERIFY(!session.updateTemplate(regularId, validEdit, &error));

        const auto tmplUuid = session.createTemplate(validEdit, &error);
        QVERIFY2(!tmplUuid.isNull(), qPrintable(error));
        QVERIFY2(session.recycleEntry(tmplUuid, &error), qPrintable(error));
        QVERIFY(!session.updateTemplate(tmplUuid, validEdit, &error));
        QVERIFY(!session.templateEditFromEntry(tmplUuid).has_value());
        QVERIFY(!session.templateEditFromEntry(QUuid::createUuid()).has_value());
    }

    // 4. Unsafe URL schemes & placeholder-expanded cmd:// URLs rejected by launchUrl()
    for (const auto& unsafeUrl : {
             QStringLiteral("data:text/html,<script>alert(1)</script>"),
             QStringLiteral("ftp://example.com/file"),
             QStringLiteral("  CMD://calc.exe  "),
             QStringLiteral("cmd://{USERNAME}"),
         }) {
        VaultSession::EntryEdit urlEdit;
        urlEdit.standardFields.insert(EntryAttributes::TitleKey, QStringLiteral("URL Probe"));
        urlEdit.standardFields.insert(EntryAttributes::UserNameKey, QStringLiteral("alice"));
        urlEdit.standardFields.insert(EntryAttributes::URLKey, unsafeUrl);
        const auto urlId = session.createEntry(rootId, urlEdit, &error);
        QVERIFY2(!urlId.isNull(), qPrintable(error));
        QVERIFY2(!session.launchUrl(urlId, &error).isValid(), qPrintable(unsafeUrl));
    }

    // 5. Lock boundary clears state & prevents mutations while locked
    QVERIFY(session.hasChanges());
    session.lock();
    QVERIFY(!session.isUnlocked());
    QVERIFY(!session.hasChanges());
    QVERIFY(session.groups().isEmpty());
    QVERIFY(session.entries(VaultSession::EntryFilter{}).isEmpty());

    VaultSession::EntryEdit lockedEdit;
    lockedEdit.standardFields.insert(EntryAttributes::TitleKey, QStringLiteral("Blocked"));
    QVERIFY(session.createEntry(rootId, lockedEdit, &error).isNull());
    QVERIFY(!session.updateEntry(entryId, lockedEdit, &error));

    VaultSession::TemplateDefinitionEdit lockedTmpl;
    lockedTmpl.name = QStringLiteral("Blocked");
    QVERIFY(session.createTemplate(lockedTmpl, &error).isNull());
    QVERIFY(!session.save(&error));
}

void TestVaultSession::testSaveBackupPreservesBlockHashWatcherAndSubsequentSave()
{
    const auto origPath = m_dir.filePath(QStringLiteral("sec002-live.kdbx"));
    const auto backupCleanPath = m_dir.filePath(QStringLiteral("sec002-backup-clean.kdbx"));
    const auto backupDirtyPath = m_dir.filePath(QStringLiteral("sec002-backup-dirty.kdbx"));
    const auto backupWatchPath = m_dir.filePath(QStringLiteral("sec002-backup-watch.kdbx"));

    QUuid entryId;
    {
        Database db;
        QVERIFY(db.setKey(m_key));
        auto* entry = new Entry();
        entry->setUuid(QUuid::createUuid());
        entry->setTitle(QStringLiteral("Backup Regression"));
        entry->setUsername(QStringLiteral("bob"));
        entry->setPassword(QStringLiteral("InitialPass!1"));
        entry->setGroup(db.rootGroup());
        entryId = entry->uuid();

        QString err;
        QVERIFY2(db.saveAs(origPath, Database::Atomic, {}, &err), qPrintable(err));
    }

    VaultSession session;
    QString error;
    QVERIFY2(session.unlock(origPath, QStringLiteral("disposable"), {}, &error), qPrintable(error));
    QVERIFY(!session.hasChanges());

    const auto liveDb = session.legacyDatabase();
    QVERIFY(liveDb);
    const QByteArray initialBlockHash = liveDb->fileBlockHash();
    QVERIFY(!initialBlockHash.isEmpty());

    QSignalSpy filePathSpy(liveDb.data(), &Database::filePathChanged);
    QSignalSpy savedSpy(liveDb.data(), &Database::databaseSaved);
    QSignalSpy fileChangedSpy(liveDb.data(), &Database::databaseFileChanged);

    // 1. Overwriting the currently open live database path via saveBackup() must be rejected
    QVERIFY(!session.saveBackup(origPath, &error));
    QVERIFY(!error.isEmpty());

    // 2. Saving a backup from a clean vault preserves clean state, filePath, and m_fileBlockHash (and sets 0600)
    QVERIFY2(session.saveBackup(backupCleanPath, &error), qPrintable(error));
    QCOMPARE(session.filePath(), origPath);
    QVERIFY(!session.hasChanges());
    QCOMPARE(liveDb->fileBlockHash(), initialBlockHash);
    QCOMPARE(filePathSpy.count(), 0);
    QCOMPARE(savedSpy.count(), 0);
#ifdef Q_OS_UNIX
    const auto backupPerms = QFileInfo(backupCleanPath).permissions();
    QCOMPARE(
        int(backupPerms
            & (QFileDevice::ReadGroup | QFileDevice::WriteGroup | QFileDevice::ReadOther | QFileDevice::WriteOther)),
        0);
#endif

    // 3. Edit an entry, save another backup while dirty, then save() the live database -> must succeed without conflict
    VaultSession::EntryEdit edit;
    edit.standardFields.insert(EntryAttributes::TitleKey, QStringLiteral("Backup Regression"));
    edit.standardFields.insert(EntryAttributes::UserNameKey, QStringLiteral("bob"));
    edit.standardFields.insert(EntryAttributes::PasswordKey, QStringLiteral("UpdatedPass!2"));
    QVERIFY2(session.updateEntry(entryId, edit, &error), qPrintable(error));
    QVERIFY(session.hasChanges());

    QVERIFY2(session.saveBackup(backupDirtyPath, &error), qPrintable(error));
    QVERIFY(session.hasChanges());
    QCOMPARE(liveDb->fileBlockHash(), initialBlockHash);

    QVERIFY2(session.save(&error), qPrintable(error));
    QVERIFY(!session.hasChanges());
    QCOMPARE(fileChangedSpy.count(), 0);

    {
        Database verifyLive;
        QVERIFY2(verifyLive.open(origPath, m_key, &error), qPrintable(error));
        const auto* liveEntry = verifyLive.rootGroup()->findEntryByUuid(entryId);
        QVERIFY(liveEntry);
        QCOMPARE(liveEntry->password(), QStringLiteral("UpdatedPass!2"));

        Database verifyBackup;
        QVERIFY2(verifyBackup.open(backupDirtyPath, m_key, &error), qPrintable(error));
        const auto* backedEntry = verifyBackup.rootGroup()->findEntryByUuid(entryId);
        QVERIFY(backedEntry);
        QCOMPARE(backedEntry->password(), QStringLiteral("UpdatedPass!2"));
    }

    // 4. FileWatcher remains active on origPath after saveBackup()
    QVERIFY2(session.saveBackup(backupWatchPath, &error), qPrintable(error));
    fileChangedSpy.clear();
    {
        Database externalWriter;
        QVERIFY2(externalWriter.open(origPath, m_key, &error), qPrintable(error));
        auto* extEntry = externalWriter.rootGroup()->findEntryByUuid(entryId);
        QVERIFY(extEntry);
        extEntry->setPassword(QStringLiteral("ExternalPass!3"));
        QVERIFY2(externalWriter.save(Database::Atomic, {}, &error), qPrintable(error));
    }
    QTRY_VERIFY(fileChangedSpy.count() >= 1);
    QCOMPARE(fileChangedSpy.first().at(0).toBool(), false);
}

void TestVaultSession::testCrossPlatformFiltersSummaryFavoritesAndSubtitles()
{
    ClockResetGuard clockGuard;
    const QDateTime fixedNow(QDate(2026, 6, 1), QTime(12, 0, 0), Qt::UTC);
    MockClock::setup(new MockClock(fixedNow));

    const auto path = m_dir.filePath(QStringLiteral("cross-platform-filters.kdbx"));
    QUuid rootId;
    QUuid loginFavId;
    QUuid loginReuseAId;
    QUuid loginReuseBId;
    QUuid refPassId;
    QUuid kp2aWifiId;
    QUuid cardEntryId;
    QUuid bankEntryId;
    QUuid idEntryId;
    QUuid protectedCardId;
    QUuid passkeyId;
    QUuid expiringSoonId;
    QUuid expiringLaterId;
    QUuid expiredId;
    QUuid vaultTmplId;

    {
        Database db;
        QVERIFY(db.setKey(m_key));
        rootId = db.rootGroup()->uuid();

        auto* tmplGroup = new Group;
        tmplGroup->setUuid(QUuid::createUuid());
        tmplGroup->setName(QStringLiteral("Templates"));
        tmplGroup->setParent(db.rootGroup());
        db.metadata()->setEntryTemplatesGroup(tmplGroup);

        auto* customTmpl = new Entry;
        customTmpl->setUuid(QUuid::createUuid());
        customTmpl->setTitle(QStringLiteral("Server Credential"));
        customTmpl->attributes()->set(QStringLiteral("_etm_template"), QStringLiteral("1"));
        customTmpl->attributes()->set(QStringLiteral("_etm_position_Hostname"), QStringLiteral("0"));
        customTmpl->attributes()->set(QStringLiteral("_etm_title_Hostname"), QStringLiteral("Hostname"));
        customTmpl->attributes()->set(QStringLiteral("_etm_type_Hostname"), QStringLiteral("Inline"));
        customTmpl->setGroup(tmplGroup);
        vaultTmplId = customTmpl->uuid();

        // 1. Login + Favorite + TOTP + extra tag + URL
        auto* e1 = new Entry;
        e1->setUuid(QUuid::createUuid());
        e1->setTitle(QStringLiteral("Primary Portal"));
        e1->setUsername(QStringLiteral("alice"));
        e1->setPassword(QStringLiteral("SharedPass!123"));
        e1->setUrl(QStringLiteral("https://portal.example.com/auth"));
        e1->setTotp(Totp::createSettings(QStringLiteral("JBSWY3DPEHPK3PXP")));
        e1->addTag(QStringLiteral("favorite"));
        e1->addTag(QStringLiteral("Dev"));
        e1->setGroup(db.rootGroup());
        loginFavId = e1->uuid();

        // 2. Login sharing exact password with Primary Portal (also tests URL host subtitle)
        auto* e2 = new Entry;
        e2->setUuid(QUuid::createUuid());
        e2->setTitle(QStringLiteral("Secondary Portal"));
        e2->setPassword(QStringLiteral("SharedPass!123"));
        e2->setUrl(QStringLiteral("https://app.sub.example.org:8443/login"));
        e2->setGroup(db.rootGroup());
        loginReuseBId = e2->uuid();
        loginReuseAId = loginFavId;

        // 3. Entry using {REF:P@...} must NOT trigger reused password detection
        auto* refEntry = new Entry;
        refEntry->setUuid(QUuid::createUuid());
        refEntry->setTitle(QStringLiteral("Ref Mirror"));
        refEntry->setUsername(QStringLiteral("mirror"));
        refEntry->setPassword(QStringLiteral("{REF:P@I:%1}").arg(Tools::uuidToHex(loginFavId).toUpper()));
        refEntry->setGroup(db.rootGroup());
        refPassId = refEntry->uuid();

        // 4. KP2A_TemplateId pointing to unmaterialized builtin Wi-Fi template + SSID subtitle
        auto* wifiEntry = new Entry;
        wifiEntry->setUuid(QUuid::createUuid());
        wifiEntry->setTitle(QStringLiteral("Office Wi-Fi"));
        wifiEntry->setPassword(QStringLiteral("UniqueWifiPass!9"));
        wifiEntry->attributes()->set(QStringLiteral("KP2A_TemplateId"), QStringLiteral("builtin:wifi"));
        wifiEntry->attributes()->set(QStringLiteral("SSID"), QStringLiteral("CorpNet-5G"), false);
        wifiEntry->setGroup(db.rootGroup());
        kp2aWifiId = wifiEntry->uuid();

        // 5. Materialized custom template entry (linked by braced UUID string) + Passkey
        auto* srvEntry = new Entry;
        srvEntry->setUuid(QUuid::createUuid());
        srvEntry->setTitle(QStringLiteral("Prod Bastion"));
        srvEntry->setPassword(QStringLiteral("UniqueBastionPass!8"));
        srvEntry->attributes()->set(QStringLiteral("_etm_template_uuid"), vaultTmplId.toString());
        srvEntry->attributes()->set(EntryAttributes::KPEX_PASSKEY_USERNAME, QStringLiteral("bastion@corp"));
        srvEntry->attributes()->set(EntryAttributes::KPEX_PASSKEY_RELYING_PARTY, QStringLiteral("corp.example"));
        srvEntry->attributes()->set(EntryAttributes::KPEX_PASSKEY_CREDENTIAL_ID, QStringLiteral("cred-123"));
        srvEntry->attributes()->set(EntryAttributes::KPEX_PASSKEY_PRIVATE_KEY_PEM, QStringLiteral("pem"), true);
        srvEntry->setGroup(db.rootGroup());
        passkeyId = srvEntry->uuid();

        // 6. Card entry (unprotected card number -> last 4 subtitle) + expiring soon (10 days)
        auto* cardEntry = new Entry;
        cardEntry->setUuid(QUuid::createUuid());
        cardEntry->setTitle(QStringLiteral("Corporate Visa"));
        cardEntry->setPassword(QStringLiteral("UniqueCardPin!7"));
        cardEntry->attributes()->set(QStringLiteral("KP2A_TemplateId"), QStringLiteral("Credit Card"));
        cardEntry->attributes()->set(QStringLiteral("Card Number"), QStringLiteral("4111 2222 3333 9876"), false);
        cardEntry->attributes()->set(QStringLiteral("CVV"), QStringLiteral("999"), true);
        cardEntry->setExpires(true);
        cardEntry->setExpiryTime(fixedNow.addDays(10));
        cardEntry->setGroup(db.rootGroup());
        cardEntryId = cardEntry->uuid();
        expiringSoonId = cardEntryId;

        // 7. Protected card number MUST NOT appear in subtitle + expiring > 30 days
        auto* protCard = new Entry;
        protCard->setUuid(QUuid::createUuid());
        protCard->setTitle(QStringLiteral("Secret Card"));
        protCard->setPassword(QStringLiteral("UniqueProtCard!6"));
        protCard->attributes()->set(QStringLiteral("Card Number"), QStringLiteral("5500 0000 0000 1234"), true);
        protCard->setExpires(true);
        protCard->setExpiryTime(fixedNow.addDays(45));
        protCard->setGroup(db.rootGroup());
        protectedCardId = protCard->uuid();
        expiringLaterId = protectedCardId;

        // 8. Bank entry (Bank Name subtitle) + Identity entry (Email subtitle) + already-expired entry
        auto* bank = new Entry;
        bank->setUuid(QUuid::createUuid());
        bank->setTitle(QStringLiteral("Checking"));
        bank->setPassword(QStringLiteral("UniqueBankPass!5"));
        bank->attributes()->set(QStringLiteral("Bank Name"), QStringLiteral("First National"), false);
        bank->attributes()->set(QStringLiteral("KP2A_TemplateId"), QStringLiteral("builtin:bank-account"));
        bank->setGroup(db.rootGroup());
        bankEntryId = bank->uuid();

        auto* ident = new Entry;
        ident->setUuid(QUuid::createUuid());
        ident->setTitle(QStringLiteral("Work Profile"));
        ident->setPassword(QStringLiteral("UniqueIdPass!4"));
        ident->attributes()->set(QStringLiteral("Email"), QStringLiteral("id@example.net"), false);
        ident->attributes()->set(QStringLiteral("KP2A_TemplateId"), QStringLiteral("builtin:identity"));
        ident->setExpires(true);
        ident->setExpiryTime(fixedNow.addDays(-1));
        ident->setGroup(db.rootGroup());
        idEntryId = ident->uuid();
        expiredId = idEntryId;

        db.updateTagList();
        QString err;
        QVERIFY2(db.saveAs(path, Database::Atomic, {}, &err), qPrintable(err));
    }

    VaultSession session;
    QString error;
    QVERIFY2(session.unlock(path, QStringLiteral("disposable"), {}, &error), qPrintable(error));

    // Check summary metrics (template definitions must be excluded from active totals)
    const auto sum = session.summary();
    QCOMPARE(sum.totalEntries, 9);
    QCOMPARE(sum.favoriteEntries, 1);
    QCOMPARE(sum.totpEntries, 1);
    QCOMPARE(sum.passkeyEntries, 1);
    QCOMPARE(sum.reusedEntries, 2);
    QCOMPARE(sum.expiredEntries, 1);
    QCOMPARE(sum.expiringSoonEntries, 1);
    // Logins = Primary Portal, Secondary Portal, Ref Mirror, Secret Card (4 untemplated active entries)
    QCOMPARE(sum.loginEntries, 4);

    const QString srvTmplHex = Tools::uuidToHex(vaultTmplId).toUpper();
    QCOMPARE(sum.templateCounts.value(srvTmplHex), 1);
    QCOMPARE(sum.templateCounts.value(QStringLiteral("builtin:wifi")), 1);
    QCOMPARE(sum.templateCounts.value(QStringLiteral("builtin:credit-card")), 1);
    QCOMPARE(sum.templateCounts.value(QStringLiteral("builtin:bank-account")), 1);
    QCOMPARE(sum.templateCounts.value(QStringLiteral("builtin:identity")), 1);

    // "Favorite" tag must not clutter tagItems()
    const auto tags = session.tagItems();
    QCOMPARE(tags.size(), 1);
    QCOMPARE(tags.first().name, QStringLiteral("Dev"));

    // Verify KP2A_TemplateId is hidden from visible custom fields while built-in template schema applies
    const auto wifiDetails = session.details(kp2aWifiId);
    QCOMPARE(wifiDetails.templateName, QStringLiteral("Wi-Fi Network"));
    QVERIFY(wifiDetails.hasTemplateSchema);
    QVERIFY(session.fieldValue(kp2aWifiId, QStringLiteral("KP2A_TemplateId")).isEmpty());
    for (const auto& field : wifiDetails.fields) {
        QVERIFY(field.key != QStringLiteral("KP2A_TemplateId"));
    }

    const auto makeSmartFilter = [](VaultSession::SmartFilter smart) {
        VaultSession::EntryFilter f;
        f.smart = smart;
        return f;
    };

    // Favorites filter + search predicates + batch toggle
    const auto favs = session.entries(makeSmartFilter(VaultSession::SmartFilter::Favorites));
    QCOMPARE(favs.size(), 1);
    QCOMPARE(favs.first().id, loginFavId);
    QVERIFY(favs.first().isFavorite);

    QVERIFY(session.setFavorite(bankEntryId, true, &error));
    QCOMPARE(session.entries(makeSmartFilter(VaultSession::SmartFilter::Favorites)).size(), 2);
    QVERIFY(session.details(bankEntryId).isFavorite);
    QVERIFY(session.setFavorite(loginFavId, false, &error));
    QVERIFY(!session.details(loginFavId).isFavorite);
    QCOMPARE(session.entries(makeSmartFilter(VaultSession::SmartFilter::Favorites)).size(), 1);
    QCOMPARE(session.tagItems().size(), 1);

    // Logins filter
    const auto logins = session.entries(makeSmartFilter(VaultSession::SmartFilter::Logins));
    QCOMPARE(logins.size(), 4);
    QSet<QUuid> loginIds;
    for (const auto& item : logins) {
        loginIds.insert(item.id);
    }
    QVERIFY(loginIds.contains(loginFavId));
    QVERIFY(loginIds.contains(loginReuseBId));
    QVERIFY(loginIds.contains(refPassId));
    QVERIFY(loginIds.contains(protectedCardId));
    QVERIFY(!loginIds.contains(kp2aWifiId));

    // Passkeys, Reused, ExpiringSoon, and Template filters
    const auto passkeys = session.entries(makeSmartFilter(VaultSession::SmartFilter::Passkeys));
    QCOMPARE(passkeys.size(), 1);
    QCOMPARE(passkeys.first().id, passkeyId);
    QVERIFY(passkeys.first().hasPasskey);

    const auto reused = session.entries(makeSmartFilter(VaultSession::SmartFilter::Reused));
    QCOMPARE(reused.size(), 2);
    QSet<QUuid> reusedIds;
    for (const auto& item : reused) {
        reusedIds.insert(item.id);
    }
    QVERIFY(reusedIds.contains(loginReuseAId));
    QVERIFY(reusedIds.contains(loginReuseBId));
    QVERIFY(!reusedIds.contains(refPassId));

    const auto expSoon = session.entries(makeSmartFilter(VaultSession::SmartFilter::ExpiringSoon));
    QCOMPARE(expSoon.size(), 1);
    QCOMPARE(expSoon.first().id, expiringSoonId);
    QVERIFY(expSoon.first().expiringSoon);
    QVERIFY(session.details(expiringSoonId).expiringSoon);
    QVERIFY(!session.details(expiringLaterId).expiringSoon);
    QVERIFY(!session.details(expiredId).expiringSoon);

    VaultSession::EntryFilter tmplFilter;
    tmplFilter.smart = VaultSession::SmartFilter::Template;
    tmplFilter.templateId = QStringLiteral("builtin:wifi");
    QCOMPARE(session.entries(tmplFilter).size(), 1);
    tmplFilter.templateId = vaultTmplId.toString();
    QCOMPARE(session.entries(tmplFilter).size(), 1);

    // Extended search predicates
    VaultSession::EntryFilter qFilter;
    qFilter.smart = VaultSession::SmartFilter::AllItems;
    qFilter.query = QStringLiteral("is:favorite");
    QCOMPARE(session.entries(qFilter).first().id, bankEntryId);
    qFilter.query = QStringLiteral("is:fav");
    QCOMPARE(session.entries(qFilter).first().id, bankEntryId);
    qFilter.query = QStringLiteral("is:passkey");
    QCOMPARE(session.entries(qFilter).first().id, passkeyId);
    qFilter.query = QStringLiteral("is:reused");
    QCOMPARE(session.entries(qFilter).size(), 2);
    qFilter.query = QStringLiteral("is:expiring");
    QCOMPARE(session.entries(qFilter).first().id, expiringSoonId);
    qFilter.query = QStringLiteral("is:2fa user:alice");
    QCOMPARE(session.entries(qFilter).first().id, loginFavId);

    // Smart subtitles (and strict protection against leaking protected card numbers)
    QHash<QUuid, VaultSession::EntryItem> byId;
    for (const auto& item : session.entries(makeSmartFilter(VaultSession::SmartFilter::AllItems))) {
        byId.insert(item.id, item);
    }
    QCOMPARE(byId.value(loginFavId).subtitle, QStringLiteral("alice"));
    QCOMPARE(byId.value(loginReuseBId).subtitle, QStringLiteral("app.sub.example.org"));
    QCOMPARE(byId.value(kp2aWifiId).subtitle, QStringLiteral("CorpNet-5G"));
    QCOMPARE(byId.value(cardEntryId).subtitle, QStringLiteral("•••• 9876"));
    QCOMPARE(byId.value(bankEntryId).subtitle, QStringLiteral("First National"));
    QCOMPARE(byId.value(idEntryId).subtitle, QStringLiteral("id@example.net"));
    QVERIFY(!byId.value(protectedCardId).subtitle.contains(QStringLiteral("1234")));

    // Materializing built-in wifi merges templateCounts onto the new vault UUID cleanly
    const QUuid matWifi = session.materializeBuiltInTemplate(QStringLiteral("builtin:wifi"), &error);
    QVERIFY2(!matWifi.isNull(), qPrintable(error));
    const auto sumAfter = session.summaryFast();
    QCOMPARE(sumAfter.templateCounts.value(Tools::uuidToHex(matWifi).toUpper()), 1);
    tmplFilter.templateId = Tools::uuidToHex(matWifi).toUpper();
    QCOMPARE(session.entries(tmplFilter).first().id, kp2aWifiId);
}

void TestVaultSession::testSnapshotQueryParityAndLargeVaultPerformance()
{
    ClockResetGuard clockGuard;
    const QDateTime fixedNow(QDate(2026, 6, 1), QTime(12, 0, 0), Qt::UTC);
    auto* clock = new MockClock(fixedNow);
    MockClock::setup(clock);

    auto db = QSharedPointer<Database>::create();
    QVERIFY(db->setKey(m_key));
    db->metadata()->setRecycleBinEnabled(true);

    auto* workGroup = new Group;
    workGroup->setUuid(QUuid::createUuid());
    workGroup->setName(QStringLiteral("Work"));
    workGroup->setParent(db->rootGroup());

    auto* personalGroup = new Group;
    personalGroup->setUuid(QUuid::createUuid());
    personalGroup->setName(QStringLiteral("Personal"));
    personalGroup->setParent(db->rootGroup());

    auto* tmplGroup = new Group;
    tmplGroup->setUuid(QUuid::createUuid());
    tmplGroup->setName(QStringLiteral("Templates"));
    tmplGroup->setParent(db->rootGroup());
    db->metadata()->setEntryTemplatesGroup(tmplGroup);

    auto* customTmpl = new Entry;
    customTmpl->setUuid(QUuid::createUuid());
    customTmpl->setTitle(QStringLiteral("Server Credential"));
    customTmpl->attributes()->set(QStringLiteral("_etm_template"), QStringLiteral("1"));
    customTmpl->attributes()->set(QStringLiteral("_etm_position_Host"), QStringLiteral("0"));
    customTmpl->attributes()->set(QStringLiteral("_etm_title_Host"), QStringLiteral("Host"));
    customTmpl->attributes()->set(QStringLiteral("_etm_type_Host"), QStringLiteral("Inline"));
    customTmpl->setGroup(tmplGroup);
    const QUuid customTmplId = customTmpl->uuid();

    QUuid favoriteTargetId;
    QUuid updateTargetId;
    QUuid recycleTargetId;
    QString searchUserToken;

    for (int i = 0; i < 500; ++i) {
        auto* e = new Entry;
        e->setUuid(QUuid::createUuid());
        const int scrambled = (i * 137) % 500;
        e->setTitle(QStringLiteral("Vault Entry %1").arg(scrambled, 3, 10, QLatin1Char('0')));
        e->setUsername(QStringLiteral("user_%1").arg(i));
        e->setUrl(i % 2 == 0 ? QStringLiteral("https://svc%1.example.org/login").arg(i) : QString());

        TimeInfo ti = e->timeInfo();
        ti.setCreationTime(fixedNow.addSecs(-i * 120));
        ti.setLastModificationTime(fixedNow.addSecs(-(499 - i) * 90));
        e->setTimeInfo(ti);

        if (i >= 65 && i < 80) {
            e->setPassword(QStringLiteral("SharedLargeSecret!42"));
        } else if (i >= 80 && i < 95) {
            e->setPassword(QStringLiteral("1234"));
        } else {
            e->setPassword(QStringLiteral("Str0ng!Vault#%1#Zz").arg(i));
        }

        if (i < 25) {
            e->addTag(QStringLiteral("favorite"));
        }
        if (i >= 25 && i < 50) {
            e->setTotp(Totp::createSettings(QStringLiteral("JBSWY3DPEHPK3PXP")));
            if (searchUserToken.isEmpty()) {
                searchUserToken = e->username();
            }
        }
        if (i >= 50 && i < 65) {
            e->attributes()->set(EntryAttributes::KPEX_PASSKEY_USERNAME, e->username());
            e->attributes()->set(EntryAttributes::KPEX_PASSKEY_RELYING_PARTY, QStringLiteral("passkey.example.org"));
            e->attributes()->set(EntryAttributes::KPEX_PASSKEY_CREDENTIAL_ID, QStringLiteral("cred-%1").arg(i));
            e->attributes()->set(EntryAttributes::KPEX_PASSKEY_PRIVATE_KEY_PEM, QStringLiteral("pem-data"), true);
        }
        if (i >= 95 && i < 110) {
            e->attributes()->set(QStringLiteral("_etm_template_uuid"), Tools::uuidToHex(customTmplId).toUpper());
        } else if (i >= 110 && i < 120) {
            e->attributes()->set(QStringLiteral("KP2A_TemplateId"), QStringLiteral("builtin:wifi"));
            e->attributes()->set(QStringLiteral("SSID"), QStringLiteral("Net-%1").arg(i), false);
        }
        if (i >= 120 && i < 130) {
            e->addTag(QStringLiteral("dev"));
            if (i < 125) {
                e->addTag(QStringLiteral("ops"));
            }
        }
        if (i >= 130 && i < 135) {
            e->setExpires(true);
            e->setExpiryTime(fixedNow.addDays(-2));
        } else if (i >= 135 && i < 140) {
            e->setExpires(true);
            e->setExpiryTime(fixedNow.addDays(10));
        } else if (i >= 140 && i < 145) {
            e->setExpires(true);
            e->setExpiryTime(fixedNow.addDays(40));
        }

        e->setGroup((i % 2 == 0) ? workGroup : personalGroup);
        if (i == 400) {
            favoriteTargetId = e->uuid();
            updateTargetId = e->uuid();
            recycleTargetId = e->uuid();
        }
    }

    for (int r = 0; r < 3; ++r) {
        auto* recEntry = new Entry;
        recEntry->setUuid(QUuid::createUuid());
        recEntry->setTitle(QStringLiteral("Recycled %1").arg(r));
        recEntry->setPassword(QStringLiteral("RecycledSecret!%1").arg(r));
        recEntry->setGroup(workGroup);
        db->recycleEntry(recEntry);
    }

    db->updateTagList();

    VaultSession session;
    QString error;
    QVERIFY2(session.adoptDatabase(db, &error), qPrintable(error));

    const auto snap1 = session.snapshot();
    const auto snap2 = session.snapshot();
    QVERIFY(snap1);
    QCOMPARE(snap1.data(), snap2.data());
    QCOMPARE(snap1->baseSummary.totalEntries, 500);
    QCOMPARE(snap1->baseSummary.recycledEntries, 3);
    QCOMPARE(snap1->baseSummary.favoriteEntries, 25);
    QCOMPARE(snap1->baseSummary.totpEntries, 25);
    QCOMPARE(snap1->baseSummary.passkeyEntries, 15);
    QCOMPARE(snap1->baseSummary.reusedEntries, 30);
    QCOMPARE(snap1->baseSummary.expiredEntries, 5);
    QCOMPARE(snap1->baseSummary.expiringSoonEntries, 5);

    bool weakComplete = true;
    const auto fastBefore = session.summaryFast(&weakComplete);
    QVERIFY(!weakComplete);
    QCOMPARE(fastBefore.totalEntries, 500);
    QCOMPARE(session.templates().size(), snap1->templates.size());
    QCOMPARE(session.tagItems().size(), snap1->tagItems.size());

    auto healthTasks = session.uncachedPasswordTasks();
    QCOMPARE(healthTasks.size(), 500);
    session.applyPasswordHealthResults(VaultSession::evaluatePasswordBatch(std::move(healthTasks)));

    const auto snapHealth = session.snapshot();
    QVERIFY(snapHealth);
    QVERIFY(snapHealth.data() != snap1.data());
    QVERIFY(snapHealth->weakCountComplete);
    const auto fastAfter = session.summaryFast(&weakComplete);
    QVERIFY(weakComplete);
    QVERIFY(fastAfter.weakEntries >= 15);

    const auto checkParity = [&](const VaultSession::EntryFilter& filter,
                                 QList<VaultSession::EntryItem>* out = nullptr) {
        const auto viaEntries = session.entries(filter);
        std::optional<QSet<QUuid>> textMatches;
        if (!VaultSession::extractTextSearchQuery(filter.query).isEmpty()) {
            textMatches = session.searchCandidateIds(filter);
        }
        const auto viaSnapshot =
            VaultSession::querySnapshot(snapHealth, filter, textMatches, Clock::currentDateTimeUtc());
        QCOMPARE(viaSnapshot.size(), viaEntries.size());
        for (int idx = 0; idx < viaEntries.size(); ++idx) {
            QCOMPARE(viaSnapshot.at(idx).id, viaEntries.at(idx).id);
            QCOMPARE(viaSnapshot.at(idx).title, viaEntries.at(idx).title);
            QCOMPARE(viaSnapshot.at(idx).expired, viaEntries.at(idx).expired);
            QCOMPARE(viaSnapshot.at(idx).expiringSoon, viaEntries.at(idx).expiringSoon);
        }
        if (out) {
            *out = viaSnapshot;
        }
    };

    const QList<VaultSession::SmartFilter> smartFilters = {
        VaultSession::SmartFilter::AllItems,
        VaultSession::SmartFilter::Favorites,
        VaultSession::SmartFilter::Logins,
        VaultSession::SmartFilter::WithTotp,
        VaultSession::SmartFilter::Passkeys,
        VaultSession::SmartFilter::Weak,
        VaultSession::SmartFilter::Reused,
        VaultSession::SmartFilter::Expired,
        VaultSession::SmartFilter::ExpiringSoon,
        VaultSession::SmartFilter::RecycleBin,
    };
    for (const auto smart : smartFilters) {
        VaultSession::EntryFilter f;
        f.smart = smart;
        checkParity(f);
    }

    QList<VaultSession::EntryItem> items;
    {
        VaultSession::EntryFilter f;
        f.smart = VaultSession::SmartFilter::Template;
        f.templateId = customTmplId.toString();
        checkParity(f, &items);
        QCOMPARE(items.size(), 15);

        f.templateId = QStringLiteral("builtin:wifi");
        checkParity(f, &items);
        QCOMPARE(items.size(), 10);
    }
    {
        VaultSession::EntryFilter f;
        f.smart = VaultSession::SmartFilter::Tag;
        f.tag = QStringLiteral("dev");
        checkParity(f, &items);
        QCOMPARE(items.size(), 10);
    }
    {
        VaultSession::EntryFilter f;
        f.smart = VaultSession::SmartFilter::None;
        f.groupId = workGroup->uuid();
        checkParity(f, &items);
        QCOMPARE(items.size(), 250);

        f.groupId = personalGroup->uuid();
        checkParity(f, &items);
        QCOMPARE(items.size(), 250);
    }

    const QList<VaultSession::SortOrder> sortOrders = {
        VaultSession::SortOrder::Default,
        VaultSession::SortOrder::GroupOrder,
        VaultSession::SortOrder::TitleAsc,
        VaultSession::SortOrder::TitleDesc,
        VaultSession::SortOrder::ModifiedDesc,
        VaultSession::SortOrder::CreatedDesc,
    };
    for (const auto sortOrder : sortOrders) {
        VaultSession::EntryFilter f;
        f.smart = VaultSession::SmartFilter::AllItems;
        f.sort = sortOrder;
        checkParity(f, &items);
        QCOMPARE(items.size(), 500);
        if (sortOrder == VaultSession::SortOrder::TitleAsc) {
            QCOMPARE(items.first().title, QStringLiteral("Vault Entry 000"));
            QCOMPARE(items.last().title, QStringLiteral("Vault Entry 499"));
        } else if (sortOrder == VaultSession::SortOrder::TitleDesc) {
            QCOMPARE(items.first().title, QStringLiteral("Vault Entry 499"));
            QCOMPARE(items.last().title, QStringLiteral("Vault Entry 000"));
        }
    }

    const QStringList predicateQueries = {
        QStringLiteral("is:favorite"),
        QStringLiteral("is:2fa"),
        QStringLiteral("is:passkey"),
        QStringLiteral("is:weak"),
        QStringLiteral("is:reused"),
        QStringLiteral("is:expiring"),
        QStringLiteral("is:2fa user:%1").arg(searchUserToken),
        QStringLiteral("svc150"),
    };
    for (const auto& query : predicateQueries) {
        VaultSession::EntryFilter f;
        f.smart = VaultSession::SmartFilter::AllItems;
        f.query = query;
        checkParity(f, &items);
        QVERIFY(!items.isEmpty());
    }

    // Clock advance updates expiry counts and filters WITHOUT needing snapshot rebuild
    clock->advanceDay(20);
    QCOMPARE(session.snapshot().data(), snapHealth.data());
    const auto summaryLater = session.summaryFast();
    QCOMPARE(summaryLater.expiredEntries, 10);
    QCOMPARE(summaryLater.expiringSoonEntries, 5);
    {
        VaultSession::EntryFilter f;
        f.smart = VaultSession::SmartFilter::Expired;
        QCOMPARE(session.entries(f).size(), 10);
        f.smart = VaultSession::SmartFilter::ExpiringSoon;
        QCOMPARE(session.entries(f).size(), 5);
    }

    // Synchronous snapshot invalidation across mutators
    QVERIFY2(session.setFavorite(favoriteTargetId, true, &error), qPrintable(error));
    const auto snapAfterFav = session.snapshot();
    QVERIFY(snapAfterFav && snapAfterFav.data() != snapHealth.data());
    QCOMPARE(session.summaryFast().favoriteEntries, 26);

    VaultSession::EntryEdit edit;
    edit.standardFields.insert(EntryAttributes::TitleKey, QStringLiteral("Renamed Entry 400"));
    QVERIFY2(session.updateEntry(updateTargetId, edit, &error), qPrintable(error));
    const auto snapAfterUpdate = session.snapshot();
    QVERIFY(snapAfterUpdate && snapAfterUpdate.data() != snapAfterFav.data());

    QVERIFY2(session.recycleEntry(recycleTargetId, &error), qPrintable(error));
    const auto snapAfterRecycle = session.snapshot();
    QVERIFY(snapAfterRecycle && snapAfterRecycle.data() != snapAfterUpdate.data());
    QCOMPARE(session.summaryFast().totalEntries, 499);
    QCOMPARE(session.summaryFast().recycledEntries, 4);

    // Direct legacyDatabase() mutation + tagListUpdated / databaseSaved invalidates snapshot cleanly
    {
        auto* directEntry = new Entry;
        directEntry->setUuid(QUuid::createUuid());
        directEntry->setTitle(QStringLiteral("Direct Merge Entry"));
        directEntry->setPassword(QStringLiteral("DirectMerge!99"));
        directEntry->setGroup(session.legacyDatabase()->rootGroup());
        session.legacyDatabase()->updateTagList();
        const auto snapAfterDirectTag = session.snapshot();
        QVERIFY(snapAfterDirectTag && snapAfterDirectTag.data() != snapAfterRecycle.data());
        QCOMPARE(session.summaryFast().totalEntries, 500);

        directEntry->setTitle(QStringLiteral("Direct Saved Entry"));
        session.legacyDatabase()->markAsModified();
        session.legacyDatabase()->markAsClean();
        const auto snapAfterClean = session.snapshot();
        QVERIFY(snapAfterClean && snapAfterClean.data() != snapAfterDirectTag.data());
    }

    session.lock();
    QVERIFY(!session.snapshot());
}

void TestVaultSession::testBuiltInSshKeyTemplate()
{
    const auto path = m_dir.filePath(QStringLiteral("ssh-keys.kdbx"));
    Database database;
    QVERIFY(database.setKey(m_key));
    database.metadata()->setDefaultUserName(QStringLiteral("default-login-user"));
    const auto rootId = database.rootGroup()->uuid();
    QString error;
    QVERIFY2(database.saveAs(path, Database::Atomic, {}, &error), qPrintable(error));

    VaultSession session;
    QVERIFY2(session.unlock(path, QStringLiteral("disposable"), {}, &error), qPrintable(error));

    const auto available = session.templates();
    const auto sshIt = std::find_if(available.cbegin(), available.cend(), [](const VaultSession::TemplateInfo& info) {
        return info.id == QStringLiteral("builtin:ssh-key");
    });
    QVERIFY(sshIt != available.cend());
    QVERIFY(sshIt->builtIn);
    QCOMPARE(sshIt->name, QStringLiteral("SSH Key"));
    QCOMPARE(sshIt->iconNumber, 30);
    QCOMPARE(sshIt->fields.size(), 4);
    QCOMPARE(sshIt->fields.at(0).key, QStringLiteral("Key Type"));
    QCOMPARE(sshIt->fields.at(1).key, QStringLiteral("Fingerprint"));
    QCOMPARE(sshIt->fields.at(2).key, QStringLiteral("Public Key"));
    QCOMPARE(sshIt->fields.at(2).type, VaultSession::FieldType::Multiline);
    QCOMPARE(sshIt->fields.at(3).key, EntryAttributes::PasswordKey);
    QCOMPARE(sshIt->fields.at(3).label, QStringLiteral("Passphrase"));
    QCOMPARE(sshIt->fields.at(3).type, VaultSession::FieldType::ProtectedInline);
    QVERIFY(sshIt->fields.at(3).protectedValue);
    QVERIFY(!sshIt->fields.at(3).custom);

    const QString fullFp = QStringLiteral("SHA256:AbCdEfGhIjKlMnOpQrStUvWxYz0123456789+/");
    VaultSession::EntryEdit edit;
    edit.templateId = QStringLiteral("builtin:ssh-key");
    edit.standardFields.insert(EntryAttributes::TitleKey, QStringLiteral("Deploy Key"));
    edit.standardFields.insert(EntryAttributes::PasswordKey, QStringLiteral("KeyPass!999"));
    edit.customFields.append({std::nullopt, QStringLiteral("Key Type"), QStringLiteral("ssh-ed25519"), false});
    edit.customFields.append({std::nullopt, QStringLiteral("Fingerprint"), fullFp, false});
    edit.customFields.append({std::nullopt,
                              QStringLiteral("Public Key"),
                              QStringLiteral("ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAITest"),
                              false});
    edit.attachmentsToAdd.insert(
        QStringLiteral("id_ed25519"),
        QByteArrayLiteral("-----BEGIN OPENSSH PRIVATE KEY-----\ntest\n-----END OPENSSH PRIVATE KEY-----\n"));

    const auto createdId = session.createEntry(rootId, edit, &error);
    QVERIFY2(!createdId.isNull(), qPrintable(error));

    // Smart subtitle should display Key Type and truncated Fingerprint when username is empty
    const auto list = session.entries(rootId);
    QCOMPARE(list.size(), 1);
    QCOMPARE(list.first().subtitle, QStringLiteral("ssh-ed25519 · SHA256:AbCdEfGhIjK…"));

    // Protected passphrase must stay masked/empty in details() read model
    const auto details = session.details(createdId);
    QCOMPARE(details.templateName, QStringLiteral("SSH Key"));
    QCOMPARE(details.iconNumber, 30);
    QCOMPARE(details.attachments.size(), 1);
    QCOMPARE(details.attachments.first().key, QStringLiteral("id_ed25519"));
    bool sawPassphrase = false;
    bool sawPublicKey = false;
    for (const auto& field : details.fields) {
        if (field.key == EntryAttributes::PasswordKey) {
            sawPassphrase = true;
            QVERIFY(field.protectedValue);
            QVERIFY(field.hasValue);
            QVERIFY(field.value.isEmpty());
        } else if (field.key == QStringLiteral("Public Key")) {
            sawPublicKey = true;
            QCOMPARE(field.value, QStringLiteral("ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAITest"));
        }
    }
    QVERIFY(sawPassphrase && sawPublicKey);
    QCOMPARE(session.fieldValue(createdId, EntryAttributes::PasswordKey), QStringLiteral("KeyPass!999"));

    QVERIFY2(session.save(&error), qPrintable(error));
    session.lock();

    Database reopened;
    QVERIFY2(reopened.open(path, m_key, &error), qPrintable(error));
    QVERIFY(reopened.rootGroup()->findEntryByPath(QStringLiteral("/Templates/SSH Key")) != nullptr);
    const auto* savedEntry = reopened.rootGroup()->findEntryByUuid(createdId);
    QVERIFY(savedEntry);
    QCOMPARE(savedEntry->password(), QStringLiteral("KeyPass!999"));
    QCOMPARE(savedEntry->attributes()->value(QStringLiteral("Key Type")), QStringLiteral("ssh-ed25519"));
    QVERIFY(savedEntry->attachments()->hasKey(QStringLiteral("id_ed25519")));
}

void TestVaultSession::testSessionKeyedPasswordDigestAndSecretScrubbing()
{
    // SEC-003 (#14): strength-cache / reuse digests are HMAC-SHA256 keyed per unlock (rotated on lock), and
    // scrubSecret() zeroes unshared buffers without touching storage still owned by another value.
    const auto path = m_dir.filePath(QStringLiteral("sec003-digest.kdbx"));
    const QString reusedPassword = QStringLiteral("Reused-Sec003!pw");
    QList<QUuid> entryIds;
    {
        Database db;
        QVERIFY(db.setKey(m_key));
        for (int i = 0; i < 2; ++i) {
            auto* entry = new Entry;
            entry->setUuid(QUuid::createUuid());
            entryIds.append(entry->uuid());
            entry->setTitle(QStringLiteral("Reuse %1").arg(i));
            entry->setPassword(reusedPassword);
            entry->setGroup(db.rootGroup());
        }
        QString err;
        QVERIFY2(db.saveAs(path, Database::Atomic, {}, &err), qPrintable(err));
    }

    VaultSession session;
    QString error;
    QVERIFY2(session.unlock(path, QStringLiteral("disposable"), {}, &error), qPrintable(error));

    const QByteArray plainSha = QCryptographicHash::hash(reusedPassword.toUtf8(), QCryptographicHash::Sha256);
    const QByteArray d1 = session.sessionPasswordDigest(reusedPassword);
    QCOMPARE(d1.size(), 32);
    QVERIFY(d1 != plainSha);
    QCOMPARE(session.sessionPasswordDigest(reusedPassword), d1);
    QVERIFY(session.sessionPasswordDigest(QStringLiteral("different")) != d1);
    QCOMPARE(session.summary().reusedEntries, 2);

    session.lock();
    QVERIFY(!session.isUnlocked());
    QVERIFY2(session.unlock(path, QStringLiteral("disposable"), {}, &error), qPrintable(error));
    const QByteArray d2 = session.sessionPasswordDigest(reusedPassword);
    QCOMPARE(d2.size(), 32);
    QVERIFY(d2 != d1);
    QVERIFY(d2 != plainSha);
    // Reuse detection keeps working with the rotated key.
    QCOMPARE(session.summary().reusedEntries, 2);

    // Independent sessions never share a digest key.
    VaultSession other;
    QVERIFY(other.sessionPasswordDigest(reusedPassword) != d2);

    // scrubSecret(): shared copies are released without mutating the owner's buffer.
    QString owner = QStringLiteral("Owner-") + QString::number(42);
    QString sharedCopy = owner;
    VaultSession::scrubSecret(sharedCopy);
    QVERIFY(sharedCopy.isEmpty());
    QCOMPARE(owner, QStringLiteral("Owner-42"));

    QByteArray ownerBytes = QByteArray("Bytes-") + QByteArray::number(7);
    QByteArray sharedBytes = ownerBytes;
    VaultSession::scrubSecret(sharedBytes);
    QVERIFY(sharedBytes.isEmpty());
    QCOMPARE(ownerBytes, QByteArray("Bytes-7"));

    // Unshared buffers are zeroed in place before release.
    QString unshared = QStringLiteral("Detached-") + QString::number(1);
    QVERIFY(unshared.isDetached());
    VaultSession::scrubSecret(unshared);
    QVERIFY(unshared.isEmpty());
    QByteArray unsharedBytes = QByteArray("raw-") + QByteArray::number(9);
    VaultSession::scrubSecret(unsharedBytes);
    QVERIFY(unsharedBytes.isEmpty());

    // Entry storage stays intact after scrubbing the session's copies of its password.
    for (const auto& id : std::as_const(entryIds)) {
        const auto* entry = session.legacyEntry(id);
        QVERIFY(entry);
        QCOMPARE(entry->password(), reusedPassword);
    }
}

void TestVaultSession::testHtmlExportLinksOnlySafeSchemes()
{
    const auto exportUrl = [](const QString& url) {
        auto db = QSharedPointer<Database>::create();
        auto* entry = new Entry();
        entry->setUuid(QUuid::createUuid());
        entry->setUrl(url);
        entry->setGroup(db->rootGroup());
        return HtmlExporter().exportDatabase(db);
    };

    QVERIFY(exportUrl(QStringLiteral("https://example.com/a?b=1&c=2"))
                .contains(QStringLiteral("<a href=\"https://example.com/a?b=1&amp;c=2\">")));
    QVERIFY(exportUrl(QStringLiteral("ssh://host.example:2222")).contains(QStringLiteral("<a href=\"ssh://")));

    // Anything else is still exported, but as plain text
    const QStringList unsafeUrls{QStringLiteral("javascript:alert(1)"),
                                 QStringLiteral("JavaScript:alert(1)"),
                                 QStringLiteral(" javascript:alert(1)"),
                                 QStringLiteral("java\nscript:alert(1)"),
                                 QStringLiteral("data:text/html,x"),
                                 QStringLiteral("cmd://program")};
    for (const auto& url : unsafeUrls) {
        const auto html = exportUrl(url);
        QVERIFY2(!html.contains(QStringLiteral("<a "), Qt::CaseInsensitive), qPrintable(url));
        QVERIFY2(html.contains(url), qPrintable(url));
    }
}

void TestVaultSession::testDateAndYearMonthTemplateSchemaAndValidation()
{
    const auto path = m_dir.filePath("date-schema.kdbx");
    {
        Database db;
        QVERIFY(db.setKey(m_key));
        db.rootGroup()->setName("Root");
        QString saveErr;
        QVERIFY2(db.saveAs(path, Database::Atomic, {}, &saveErr), qPrintable(saveErr));
    }

    VaultSession session;
    QString error;
    QVERIFY2(session.unlock(path, QStringLiteral("disposable"), {}, &error), qPrintable(error));
    const auto rootId = session.groups().first().id;

    // 1. Verify built-in Credit Card uses YearMonth for Valid From + Expiration Date,
    //    and built-in Identity uses Date for Date of Birth + ID Expiration Date.
    const auto available = session.templates();
    const auto findTmpl = [&available](const QString& id) -> const VaultSession::TemplateInfo* {
        for (const auto& tmpl : available) {
            if (tmpl.id == id) {
                return &tmpl;
            }
        }
        return nullptr;
    };
    const auto* ccTmpl = findTmpl(QStringLiteral("builtin:credit-card"));
    const auto* idTmpl = findTmpl(QStringLiteral("builtin:identity"));
    QVERIFY(ccTmpl && idTmpl);

    const auto findFieldType = [](const VaultSession::TemplateInfo& tmpl, const QString& key) {
        for (const auto& f : tmpl.fields) {
            if (f.key == key) {
                return std::optional<VaultSession::FieldType>(f.type);
            }
        }
        return std::optional<VaultSession::FieldType>();
    };
    QCOMPARE(findFieldType(*ccTmpl, QStringLiteral("Valid From")),
             std::optional<VaultSession::FieldType>(VaultSession::FieldType::YearMonth));
    QCOMPARE(findFieldType(*ccTmpl, QStringLiteral("Expiration Date")),
             std::optional<VaultSession::FieldType>(VaultSession::FieldType::YearMonth));
    QCOMPARE(findFieldType(*idTmpl, QStringLiteral("Date of Birth")),
             std::optional<VaultSession::FieldType>(VaultSession::FieldType::Date));
    QCOMPARE(findFieldType(*idTmpl, QStringLiteral("ID Expiration Date")),
             std::optional<VaultSession::FieldType>(VaultSession::FieldType::Date));

    // 2. Materialize built-in templates and verify exact _etm_type_* strings ("YearMonth" and "Date")
    const QUuid matCardId = session.materializeBuiltInTemplate(QStringLiteral("builtin:credit-card"), &error);
    QVERIFY2(!matCardId.isNull(), qPrintable(error));
    const auto* matCardEntry = session.legacyEntry(matCardId);
    QVERIFY(matCardEntry);
    QCOMPARE(matCardEntry->attributes()->value(QStringLiteral("_etm_type_Expiration Date")),
             QStringLiteral("YearMonth"));
    QCOMPARE(matCardEntry->attributes()->value(QStringLiteral("_etm_type_Valid From")), QStringLiteral("YearMonth"));

    const QUuid matIdentityId = session.materializeBuiltInTemplate(QStringLiteral("builtin:identity"), &error);
    QVERIFY2(!matIdentityId.isNull(), qPrintable(error));
    const auto* matIdEntry = session.legacyEntry(matIdentityId);
    QVERIFY(matIdEntry);
    QCOMPARE(matIdEntry->attributes()->value(QStringLiteral("_etm_type_Date of Birth")), QStringLiteral("Date"));
    QCOMPARE(matIdEntry->attributes()->value(QStringLiteral("_etm_type_ID Expiration Date")), QStringLiteral("Date"));

    // 3. Custom template round-trip with Date + YearMonth + legacy "Date Time" alias parsing
    VaultSession::TemplateDefinitionEdit customTmpl;
    customTmpl.name = QStringLiteral("Passport");
    customTmpl.fields = {
        {QStringLiteral("Issued"),
         QStringLiteral("Issued"),
         VaultSession::FieldType::Date,
         false,
         true,
         0,
         QStringLiteral("2024/02/29")},
        {QStringLiteral("Card Expiry"),
         QStringLiteral("Card Expiry"),
         VaultSession::FieldType::YearMonth,
         false,
         true,
         1,
         QStringLiteral("09/29")},
    };
    const QUuid passportTmplId = session.createTemplate(customTmpl, &error);
    QVERIFY2(!passportTmplId.isNull(), qPrintable(error));
    const auto* passportEntry = session.legacyEntry(passportTmplId);
    QVERIFY(passportEntry);
    QCOMPARE(passportEntry->attributes()->value(QStringLiteral("_etm_type_Issued")), QStringLiteral("Date"));
    QCOMPARE(passportEntry->attributes()->value(QStringLiteral("_etm_type_Card Expiry")), QStringLiteral("YearMonth"));
    // Template defaults are canonicalized on save
    QCOMPARE(passportEntry->attributes()->value(QStringLiteral("Issued")), QStringLiteral("2024-02-29"));
    QCOMPARE(passportEntry->attributes()->value(QStringLiteral("Card Expiry")), QStringLiteral("2029-09"));

    // Invalid template default is rejected
    VaultSession::TemplateDefinitionEdit badTmpl = customTmpl;
    badTmpl.name = QStringLiteral("Bad Template");
    badTmpl.fields[0].defaultValue = QStringLiteral("2025-02-29");
    QVERIFY(session.createTemplate(badTmpl, &error).isNull());
    QVERIFY(!error.isEmpty());

    // 4. Entry creation canonicalizes valid inputs and rejects invalid new values
    VaultSession::EntryEdit cardEdit;
    cardEdit.templateId = Tools::uuidToHex(matCardId).toUpper();
    cardEdit.standardFields.insert(EntryAttributes::TitleKey, QStringLiteral("Travel Visa"));
    cardEdit.customFields.append({std::nullopt, QStringLiteral("Expiration Date"), QStringLiteral("09/29"), false});
    const QUuid cardEntryId = session.createEntry(rootId, cardEdit, &error);
    QVERIFY2(!cardEntryId.isNull(), qPrintable(error));
    QCOMPARE(session.fieldValue(cardEntryId, QStringLiteral("Expiration Date")), QStringLiteral("2029-09"));

    VaultSession::EntryEdit invalidCardEdit = cardEdit;
    invalidCardEdit.customFields[0].value = QStringLiteral("13/29");
    QVERIFY(session.createEntry(rootId, invalidCardEdit, &error).isNull());
    QVERIFY(!error.isEmpty());

    // 5. Non-destructive preservation: existing unparseable legacy value survives unrelated entry edits
    auto* rawCard = session.legacyEntry(cardEntryId);
    QVERIFY(rawCard);
    rawCard->attributes()->set(QStringLiteral("Expiration Date"), QStringLiteral("Autumn 2029"), false);

    VaultSession::EntryEdit unrelatedUpdate;
    unrelatedUpdate.standardFields.insert(EntryAttributes::TitleKey, QStringLiteral("Travel Visa Renamed"));
    unrelatedUpdate.customFields.append(
        {QStringLiteral("Expiration Date"), QStringLiteral("Expiration Date"), std::nullopt, false});
    QVERIFY2(session.updateEntry(cardEntryId, unrelatedUpdate, &error), qPrintable(error));
    QCOMPARE(session.fieldValue(cardEntryId, QStringLiteral("Expiration Date")), QStringLiteral("Autumn 2029"));

    // Explicit clear succeeds and writes empty string
    VaultSession::EntryEdit clearUpdate;
    clearUpdate.customFields.append(
        {QStringLiteral("Expiration Date"), QStringLiteral("Expiration Date"), QString(), false});
    QVERIFY2(session.updateEntry(cardEntryId, clearUpdate, &error), qPrintable(error));
    QCOMPARE(session.fieldValue(cardEntryId, QStringLiteral("Expiration Date")), QString());

    // 6. Imported Credit card template with legacy _etm_type_@exp_date = Date & _etm_title_@exp_date
    //    resolves @exp_date as YearMonth in entryDetails and canonicalizes YYYYMM/YYYY-MM edits on save.
    VaultSession::TemplateDefinitionEdit importedCardTmpl;
    importedCardTmpl.name = QStringLiteral("Imported Credit card");
    importedCardTmpl.fields = {
        {QStringLiteral("Number"), QStringLiteral("Number"), VaultSession::FieldType::Inline, false, true, 0, {}},
        {QStringLiteral("CVV"), QStringLiteral("CVV"), VaultSession::FieldType::ProtectedInline, true, true, 1, {}},
        {QStringLiteral("@exp_date"), QStringLiteral("Expiry Date"), VaultSession::FieldType::Date, false, true, 2, {}},
    };
    const QUuid importedTmplId = session.createTemplate(importedCardTmpl, &error);
    QVERIFY2(!importedTmplId.isNull(), qPrintable(error));
    const auto* importedTmplEntry = session.legacyEntry(importedTmplId);
    QVERIFY(importedTmplEntry);
    QCOMPARE(importedTmplEntry->attributes()->value(QStringLiteral("_etm_title_@exp_date")),
             QStringLiteral("Expiry Date"));
    QCOMPARE(importedTmplEntry->attributes()->value(QStringLiteral("_etm_type_@exp_date")), QStringLiteral("Date"));

    VaultSession::EntryEdit importedCardEdit;
    importedCardEdit.templateId = Tools::uuidToHex(importedTmplId).toUpper();
    importedCardEdit.standardFields.insert(EntryAttributes::TitleKey, QStringLiteral("Imported Visa"));
    importedCardEdit.customFields.append({std::nullopt, QStringLiteral("@exp_date"), QStringLiteral("202905"), false});
    const QUuid importedCardId = session.createEntry(rootId, importedCardEdit, &error);
    QVERIFY2(!importedCardId.isNull(), qPrintable(error));
    QCOMPARE(session.fieldValue(importedCardId, QStringLiteral("@exp_date")), QStringLiteral("2029-05"));

    // Also test existing raw 202905 already stored in KDBX on open
    auto* rawImportedCard = session.legacyEntry(importedCardId);
    QVERIFY(rawImportedCard);
    rawImportedCard->attributes()->set(QStringLiteral("@exp_date"), QStringLiteral("202905"), false);
    const auto importedDetails = session.details(importedCardId);
    QVERIFY(!importedDetails.fields.isEmpty());
    bool foundExpField = false;
    for (const auto& f : importedDetails.fields) {
        if (f.key == QLatin1String("@exp_date")) {
            foundExpField = true;
            QCOMPARE(f.label, QStringLiteral("Expiry Date"));
            QCOMPARE(f.fieldType, VaultSession::FieldType::YearMonth);
            QCOMPARE(f.value, QStringLiteral("202905"));
        }
    }
    QVERIFY(foundExpField);

    // Updating @exp_date to canonical YYYY-MM succeeds even though template stores _etm_type_@exp_date = Date
    VaultSession::EntryEdit updateImportedCard;
    updateImportedCard.customFields.append(
        {QStringLiteral("@exp_date"), QStringLiteral("@exp_date"), QStringLiteral("2030-06"), false});
    QVERIFY2(session.updateEntry(importedCardId, updateImportedCard, &error), qPrintable(error));
    QCOMPARE(session.fieldValue(importedCardId, QStringLiteral("@exp_date")), QStringLiteral("2030-06"));

    // 7. Genuine Date fields (Date of Birth, ID Expiration Date) must NOT accept year-month strings
    //    like "2029-05" or "05/99" on create or update (no silent Date -> YearMonth validation bypass).
    VaultSession::EntryEdit badIdentityEdit;
    badIdentityEdit.templateId = Tools::uuidToHex(matIdentityId).toUpper();
    badIdentityEdit.standardFields.insert(EntryAttributes::TitleKey, QStringLiteral("Identity Bad Date"));
    badIdentityEdit.customFields.append(
        {std::nullopt, QStringLiteral("ID Expiration Date"), QStringLiteral("2029-05"), false});
    QVERIFY(session.createEntry(rootId, badIdentityEdit, &error).isNull());
    QVERIFY(!error.isEmpty());

    VaultSession::EntryEdit validIdentityEdit;
    validIdentityEdit.templateId = Tools::uuidToHex(matIdentityId).toUpper();
    validIdentityEdit.standardFields.insert(EntryAttributes::TitleKey, QStringLiteral("Identity Good Date"));
    validIdentityEdit.customFields.append(
        {std::nullopt, QStringLiteral("Date of Birth"), QStringLiteral("1990-05-15"), false});
    const QUuid identityId = session.createEntry(rootId, validIdentityEdit, &error);
    QVERIFY2(!identityId.isNull(), qPrintable(error));

    VaultSession::EntryEdit downgradeAttempt;
    downgradeAttempt.customFields.append(
        {QStringLiteral("Date of Birth"), QStringLiteral("Date of Birth"), QStringLiteral("05/99"), false});
    QVERIFY(!session.updateEntry(identityId, downgradeAttempt, &error));
    QVERIFY(!error.isEmpty());
    QCOMPARE(session.fieldValue(identityId, QStringLiteral("Date of Birth")), QStringLiteral("1990-05-15"));

    // Legacy "05/99" already stored on Date of Birth must stay FieldType::Date (never silently become 05 / 2099)
    auto* rawIdentity = session.legacyEntry(identityId);
    QVERIFY(rawIdentity);
    rawIdentity->attributes()->set(QStringLiteral("Date of Birth"), QStringLiteral("05/99"), false);
    const auto idDetails = session.details(identityId);
    bool foundDob = false;
    for (const auto& f : idDetails.fields) {
        if (f.key == QLatin1String("Date of Birth")) {
            foundDob = true;
            QCOMPARE(f.fieldType, VaultSession::FieldType::Date);
            QCOMPARE(f.value, QStringLiteral("05/99"));
        }
    }
    QVERIFY(foundDob);

    // 8. M2 regression: non-payment "* Card" templates (e.g. Gift Card, Transit Card) with Date fields
    //    must stay Date and preserve full YYYY-MM-DD (never truncated to YYYY-MM).
    VaultSession::TemplateDefinitionEdit giftCardTmpl;
    giftCardTmpl.name = QStringLiteral("Gift Card");
    giftCardTmpl.fields = {
        {QStringLiteral("Expiration Date"),
         QStringLiteral("Expiration Date"),
         VaultSession::FieldType::Date,
         false,
         true,
         0,
         {}},
    };
    const QUuid giftTmplId = session.createTemplate(giftCardTmpl, &error);
    QVERIFY2(!giftTmplId.isNull(), qPrintable(error));

    VaultSession::EntryEdit giftEntryEdit;
    giftEntryEdit.templateId = Tools::uuidToHex(giftTmplId).toUpper();
    giftEntryEdit.standardFields.insert(EntryAttributes::TitleKey, QStringLiteral("Store Gift Card"));
    giftEntryEdit.customFields.append(
        {std::nullopt, QStringLiteral("Expiration Date"), QStringLiteral("2027-03-17"), false});
    const QUuid giftEntryId = session.createEntry(rootId, giftEntryEdit, &error);
    QVERIFY2(!giftEntryId.isNull(), qPrintable(error));
    QCOMPARE(session.fieldValue(giftEntryId, QStringLiteral("Expiration Date")), QStringLiteral("2027-03-17"));
    const auto giftDetails = session.details(giftEntryId);
    bool foundGiftExp = false;
    for (const auto& f : giftDetails.fields) {
        if (f.key == QLatin1String("Expiration Date")) {
            foundGiftExp = true;
            QCOMPARE(f.fieldType, VaultSession::FieldType::Date);
        }
    }
    QVERIFY(foundGiftExp);

    VaultSession::TemplateDefinitionEdit transitCardTmpl;
    transitCardTmpl.name = QStringLiteral("Transit Card");
    transitCardTmpl.fields = {
        {QStringLiteral("Valid Until"),
         QStringLiteral("Valid Until"),
         VaultSession::FieldType::Date,
         false,
         true,
         0,
         {}},
    };
    const QUuid transitTmplId = session.createTemplate(transitCardTmpl, &error);
    QVERIFY2(!transitTmplId.isNull(), qPrintable(error));

    VaultSession::EntryEdit transitEdit;
    transitEdit.templateId = Tools::uuidToHex(transitTmplId).toUpper();
    transitEdit.standardFields.insert(EntryAttributes::TitleKey, QStringLiteral("Metro Pass"));
    transitEdit.customFields.append({std::nullopt, QStringLiteral("Valid Until"), QStringLiteral("2027-03-17"), false});
    const QUuid transitEntryId = session.createEntry(rootId, transitEdit, &error);
    QVERIFY2(!transitEntryId.isNull(), qPrintable(error));
    QCOMPARE(session.fieldValue(transitEntryId, QStringLiteral("Valid Until")), QStringLiteral("2027-03-17"));

    // M2 guard in validateEntryEdit(): even on an explicit payment-card template whose schema type is Date,
    // submitting a full calendar date YYYY-MM-DD must NEVER be silently truncated to YYYY-MM.
    VaultSession::EntryEdit fullDateOnCardSchemaEdit;
    fullDateOnCardSchemaEdit.templateId = Tools::uuidToHex(importedTmplId).toUpper();
    fullDateOnCardSchemaEdit.standardFields.insert(EntryAttributes::TitleKey, QStringLiteral("Full-Day Card"));
    fullDateOnCardSchemaEdit.customFields.append(
        {std::nullopt, QStringLiteral("@exp_date"), QStringLiteral("2027-03-17"), false});
    const QUuid fullDateCardId = session.createEntry(rootId, fullDateOnCardSchemaEdit, &error);
    QVERIFY2(!fullDateCardId.isNull(), qPrintable(error));
    QCOMPARE(session.fieldValue(fullDateCardId, QStringLiteral("@exp_date")), QStringLiteral("2027-03-17"));
    const auto fullDateCardDetails = session.details(fullDateCardId);
    bool foundFullDateCardExp = false;
    for (const auto& f : fullDateCardDetails.fields) {
        if (f.key == QLatin1String("@exp_date")) {
            foundFullDateCardExp = true;
            QCOMPARE(f.fieldType, VaultSession::FieldType::Date);
        }
    }
    QVERIFY(foundFullDateCardExp);

    // 9. L1 regression: imported legacy template with Date schema and legacy "05/29" default value
    //    resolves identically in editor and save validation (both resolveEffectiveFieldType -> YearMonth).
    VaultSession::TemplateDefinitionEdit travelTmpl;
    travelTmpl.name = QStringLiteral("Travel Pass");
    travelTmpl.fields = {
        {QStringLiteral("Expiration Date"),
         QStringLiteral("Expiration Date"),
         VaultSession::FieldType::Date,
         false,
         true,
         0,
         {}},
    };
    const QUuid travelTmplId = session.createTemplate(travelTmpl, &error);
    QVERIFY2(!travelTmplId.isNull(), qPrintable(error));
    auto* rawTravelTmpl = session.legacyEntry(travelTmplId);
    QVERIFY(rawTravelTmpl);
    // Simulate a legacy KDBX template storing "05/29" as default value on a Date-typed Expiration Date field.
    rawTravelTmpl->attributes()->set(QStringLiteral("Expiration Date"), QStringLiteral("05/29"), false);
    session.invalidateSnapshot();

    QCOMPARE(VaultSession::resolveEffectiveFieldType(VaultSession::FieldType::Date,
                                                     false,
                                                     QStringLiteral("Expiration Date"),
                                                     QStringLiteral("Expiration Date"),
                                                     QStringLiteral("Travel Pass"),
                                                     QStringLiteral("05/29")),
             VaultSession::FieldType::YearMonth);

    VaultSession::EntryEdit travelEntryEdit;
    travelEntryEdit.templateId = Tools::uuidToHex(travelTmplId).toUpper();
    travelEntryEdit.standardFields.insert(EntryAttributes::TitleKey, QStringLiteral("Rail Pass"));
    travelEntryEdit.customFields.append(
        {std::nullopt, QStringLiteral("Expiration Date"), QStringLiteral("2029-05"), false});
    const QUuid travelEntryId = session.createEntry(rootId, travelEntryEdit, &error);
    QVERIFY2(!travelEntryId.isNull(), qPrintable(error));
    QCOMPARE(session.fieldValue(travelEntryId, QStringLiteral("Expiration Date")), QStringLiteral("2029-05"));

    // Submitting a full date on the same Travel Pass template still preserves YYYY-MM-DD (M2).
    VaultSession::EntryEdit travelFullDateEdit;
    travelFullDateEdit.templateId = Tools::uuidToHex(travelTmplId).toUpper();
    travelFullDateEdit.standardFields.insert(EntryAttributes::TitleKey, QStringLiteral("Rail Pass Exact Day"));
    travelFullDateEdit.customFields.append(
        {std::nullopt, QStringLiteral("Expiration Date"), QStringLiteral("2027-03-17"), false});
    const QUuid travelFullDateId = session.createEntry(rootId, travelFullDateEdit, &error);
    QVERIFY2(!travelFullDateId.isNull(), qPrintable(error));
    QCOMPARE(session.fieldValue(travelFullDateId, QStringLiteral("Expiration Date")), QStringLiteral("2027-03-17"));
}

#include "TestVaultSession.moc"
