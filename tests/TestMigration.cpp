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
#include "core/AutoTypeAssociations.h"
#include "core/CustomData.h"
#include "core/Database.h"
#include "core/Entry.h"
#include "core/EntryAttachments.h"
#include "core/EntryAttributes.h"
#include "core/Group.h"
#include "core/Metadata.h"
#include "core/Tools.h"
#include "core/Totp.h"
#include "core/VaultSession.h"
#include "crypto/Crypto.h"
#include "keys/CompositeKey.h"
#include "keys/PasswordKey.h"
#include "migrate/MigrationEngine.h"

#include <QDateTime>
#include <QDir>
#include <QFile>
#include <QFileInfo>
#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>
#include <QProcess>
#include <QTemporaryDir>
#include <QTest>

namespace
{
    const QString kSentinelPw = QStringLiteral("SECRET_PW_9f81a2");
    const QString kSentinelCard = QStringLiteral("4111-SECRET-CARD-9999");
    const QString kSentinelPin = QStringLiteral("SECRET_PIN_c0ffee");
    const QString kSentinelTotp = QStringLiteral("JBSWY3DPEHPK3PXP");
    const QString kSentinelCustom = QStringLiteral("SECRET_CUSTOM_deadbeef");
    const QString kSentinelHist = QStringLiteral("SECRET_HIST_7777");
    const QString kSentinelNote = QStringLiteral("SECRET_NOTE_cafe1234");

    void assertSecretFreeText(const QString& text, const QStringList& extraSecrets = {})
    {
        QStringList secrets{
            kSentinelPw, kSentinelCard, kSentinelPin, kSentinelTotp, kSentinelCustom, kSentinelHist, kSentinelNote};
        secrets.append(extraSecrets);
        for (const QString& sec : secrets) {
            QVERIFY2(!sec.isEmpty() && !text.contains(sec, Qt::CaseSensitive),
                     qPrintable(QStringLiteral("Leaked secret marker '%1' in output!").arg(sec)));
        }
    }

    void assertSecretFreeJson(const QJsonObject& obj, const QStringList& extraSecrets = {})
    {
        const QString serialized = QString::fromUtf8(QJsonDocument(obj).toJson(QJsonDocument::Compact));
        assertSecretFreeText(serialized, extraSecrets);
    }

    void assertOwnerOnly0600(const QString& filePath)
    {
#ifdef Q_OS_UNIX
        const QFileInfo fi(filePath);
        QVERIFY2(fi.exists(), qPrintable(filePath));
        const auto perms = fi.permissions();
        QCOMPARE(int(perms
                     & (QFileDevice::ReadGroup | QFileDevice::WriteGroup | QFileDevice::ExeGroup
                        | QFileDevice::ReadOther | QFileDevice::WriteOther | QFileDevice::ExeOther)),
                 0);
        QVERIFY(perms.testFlag(QFileDevice::ReadOwner));
        QVERIFY(perms.testFlag(QFileDevice::WriteOwner));
#else
        Q_UNUSED(filePath);
#endif
    }

    QJsonObject findEntryByUuid(const QJsonObject& payload, const QUuid& uuid)
    {
        const QString target = Migration::formatUuid(uuid);
        const QJsonArray arr = payload.value(QStringLiteral("entries")).toArray();
        for (const auto& val : arr) {
            const QJsonObject obj = val.toObject();
            if (obj.value(QStringLiteral("uuid")).toString() == target) {
                return obj;
            }
        }
        return {};
    }

    bool hasErrorCode(const QJsonObject& payload, const QString& arrayKey, const QString& code)
    {
        const QJsonArray arr = payload.value(arrayKey).toArray();
        for (const auto& val : arr) {
            if (val.toObject().value(QStringLiteral("code")).toString() == code) {
                return true;
            }
        }
        return false;
    }

    struct SyntheticFixture
    {
        QSharedPointer<Database> db;
        QUuid financeGroupUuid;
        QUuid bankingSubgroupUuid;
        QUuid customTemplateUuid;
        QUuid loginEntryUuid;
        QUuid cardEntryUuid;
        QUuid customTmplCandidateUuid;
        QUuid archivedEntryUuid;
        QUuid recycledEntryUuid;
        QUuid passkeyEntryUuid;
        QUuid sshEntryUuid;
        QUuid refSourceUuid;
        QUuid refTargetUuid;
    };

    SyntheticFixture createRichFixture(const QSharedPointer<CompositeKey>& key)
    {
        SyntheticFixture f;
        f.db = QSharedPointer<Database>::create();
        const bool keySet = f.db->setKey(key);
        Q_ASSERT(keySet);
        Q_UNUSED(keySet);
        auto& db = *f.db;
        db.rootGroup()->setName(QStringLiteral("ImportedRoot"));
        db.metadata()->setName(QStringLiteral("Synthetic Migration Vault"));
        db.metadata()->setDefaultUserName(QStringLiteral("default-import-user"));
        db.metadata()->setRecycleBinEnabled(true);

        const QByteArray sampleIcon = QByteArray::fromBase64(
            "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mP8/x8AAwMCAO+ip1sAAAAASUVORK5CYII=");
        const QUuid customIconUuid = QUuid::createUuid();
        db.metadata()->addCustomIcon(customIconUuid, sampleIcon);

        // Groups: /Finance/Banking
        auto* finance = new Group();
        finance->setUuid(QUuid::createUuid());
        finance->setName(QStringLiteral("Finance"));
        finance->setParent(db.rootGroup());
        f.financeGroupUuid = finance->uuid();

        auto* banking = new Group();
        banking->setUuid(QUuid::createUuid());
        banking->setName(QStringLiteral("Banking"));
        banking->setParent(finance);
        f.bankingSubgroupUuid = banking->uuid();

        // Pre-existing Templates group with 1 custom template (plus protected default!)
        auto* tmplGroup = new Group();
        tmplGroup->setUuid(QUuid::createUuid());
        tmplGroup->setName(QStringLiteral("Templates"));
        tmplGroup->setParent(db.rootGroup());
        db.metadata()->setEntryTemplatesGroup(tmplGroup);

        auto* customTmpl = new Entry();
        customTmpl->setUuid(QUuid::createUuid());
        customTmpl->setTitle(QStringLiteral("Service Token"));
        customTmpl->setIcon(30);
        customTmpl->attributes()->set(QStringLiteral("_etm_template"), QStringLiteral("1"));
        customTmpl->attributes()->set(QStringLiteral("_etm_position_Endpoint"), QStringLiteral("0"));
        customTmpl->attributes()->set(QStringLiteral("_etm_title_Endpoint"), QStringLiteral("Endpoint"));
        customTmpl->attributes()->set(QStringLiteral("_etm_type_Endpoint"), QStringLiteral("Inline URL"));
        customTmpl->attributes()->set(QStringLiteral("_etm_position_Token"), QStringLiteral("1"));
        customTmpl->attributes()->set(QStringLiteral("_etm_title_Token"), QStringLiteral("API Token"));
        customTmpl->attributes()->set(QStringLiteral("_etm_type_Token"), QStringLiteral("Protected Inline"));
        customTmpl->attributes()->set(QStringLiteral("Token"), QStringLiteral("SECRET_TMPL_DEFAULT"), true);
        customTmpl->attributes()->set(QStringLiteral("_etm_position_Env"), QStringLiteral("2"));
        customTmpl->attributes()->set(QStringLiteral("_etm_title_Env"), QStringLiteral("Environment"));
        customTmpl->attributes()->set(QStringLiteral("_etm_type_Env"), QStringLiteral("Inline"));
        customTmpl->attributes()->set(QStringLiteral("Env"), QStringLiteral("prod"), false);
        customTmpl->attributes()->set(QStringLiteral("_etm_position_Div1"), QStringLiteral("3"));
        customTmpl->attributes()->set(QStringLiteral("_etm_title_Div1"), QStringLiteral("Extra Section"));
        customTmpl->attributes()->set(QStringLiteral("_etm_type_Div1"), QStringLiteral("Divider"));
        customTmpl->setGroup(tmplGroup);
        f.customTemplateUuid = customTmpl->uuid();

        // Pre-existing _Migration Archive group with 1 already-archived entry
        auto* archiveRoot = new Group();
        archiveRoot->setUuid(QUuid::createUuid());
        archiveRoot->setName(QLatin1String(Migration::ArchiveGroupName));
        archiveRoot->setSearchingEnabled(Group::Disable);
        archiveRoot->autoTypeEnabled();
        archiveRoot->setAutoTypeEnabled(Group::Disable);
        archiveRoot->customData()->set(QStringLiteral("BrowserHideEntry"), QStringLiteral("true"));
        archiveRoot->setParent(db.rootGroup());

        auto* priorArchived = new Entry();
        priorArchived->setUuid(QUuid::createUuid());
        priorArchived->setTitle(QStringLiteral("Already Archived Entry"));
        priorArchived->setPassword(kSentinelPw);
        priorArchived->attributes()->set(QStringLiteral("hex_dead_old"), QStringLiteral("oldval"), false);
        priorArchived->setGroup(archiveRoot);
        f.archivedEntryUuid = priorArchived->uuid();

        // Entry 1: Standard login with messy 1Password-style hex custom fields
        auto* login = new Entry();
        login->setUuid(QUuid::createUuid());
        login->setTitle(QStringLiteral("Work Portal"));
        login->setUsername(QStringLiteral("alice@corp.test"));
        login->setPassword(kSentinelPw);
        login->setUrl(QStringLiteral("https://portal.corp.test"));
        login->setNotes(kSentinelNote);
        login->setTags(QStringLiteral("work, portal"));
        login->attributes()->set(QStringLiteral("1p_ab12cd_pin"), kSentinelPin, true);
        login->attributes()->set(QStringLiteral("1p_section_sep"), QStringLiteral("---"), false);
        login->attributes()->set(QStringLiteral("Recovery Code"), kSentinelCustom, true);
        login->setGroup(finance);
        f.loginEntryUuid = login->uuid();

        // Entry 2: Imported card entry in /Finance/Banking with TOTP, history, attachments, AutoType, customData, icon
        auto* card = new Entry();
        card->setUuid(QUuid::createUuid());
        card->setTitle(QStringLiteral("Corporate Visa"));
        // Intentionally leave UserName empty to verify createEntry doesn't inject defaultUserName!
        card->setNotes(kSentinelNote);
        card->setTags(QStringLiteral("card, finance"));
        card->setForegroundColor(QStringLiteral("#112233"));
        card->setBackgroundColor(QStringLiteral("#fafafa"));
        card->setOverrideUrl(QStringLiteral("cmd://open-bank"));
        card->setExcludeFromReports(true);
        card->setIcon(customIconUuid);
        TimeInfo cti = card->timeInfo();
        cti.setExpires(true);
        cti.setExpiryTime(QDateTime(QDate(2030, 12, 31), QTime(23, 59, 0), Qt::UTC));
        card->setTimeInfo(cti);

        card->attributes()->set(QStringLiteral("1p_card_holder"), QStringLiteral("Alice Example"), false);
        card->attributes()->set(QStringLiteral("1p_card_number"), kSentinelCard, true);
        card->attributes()->set(QStringLiteral("1p_cvv"), kSentinelPin, true);
        card->attributes()->set(QStringLiteral("Legacy Bank Branch"), QStringLiteral("London HQ"), false);
        card->setTotp(Totp::createSettings(kSentinelTotp));
        card->attachments()->set(QStringLiteral("statement.pdf"), QByteArrayLiteral("%PDF-1.4\nTEST"));
        card->autoTypeAssociations()->add({QStringLiteral("*Bank*"), QStringLiteral("{USERNAME}{ENTER}")});
        card->customData()->set(QStringLiteral("CustomBrowserDomain"), QStringLiteral("bank.corp.test"));
        card->customData()->set(QStringLiteral("KP2A_URL"), QStringLiteral("https://mobile.bank.test"));
        card->attributes()->set(QStringLiteral("KP2A_URL_1"), QStringLiteral("https://app.bank.test"), false);

        // History item with sentinel historical password
        Entry* hist = card->clone(Entry::CloneNoFlags);
        hist->attributes()->set(QStringLiteral("1p_cvv"), kSentinelHist, true);
        card->addHistoryItem(hist);
        card->setGroup(banking);
        f.cardEntryUuid = card->uuid();

        // Entry 3: Candidate to recreate using custom database template "Service Token"
        auto* svc = new Entry();
        svc->setUuid(QUuid::createUuid());
        svc->setTitle(QStringLiteral("Payment API"));
        svc->setUrl(QStringLiteral("https://api.corp.test"));
        svc->attributes()->set(QStringLiteral("1p_api_key"), kSentinelCustom, true);
        svc->attributes()->set(QStringLiteral("1p_ab12cd_pin"), kSentinelPin, true);
        svc->setGroup(finance);
        f.customTmplCandidateUuid = svc->uuid();

        // Entry 4: Recycled entry
        auto* trash = new Entry();
        trash->setUuid(QUuid::createUuid());
        trash->setTitle(QStringLiteral("Old Recycled Item"));
        trash->setPassword(kSentinelPw);
        trash->setGroup(db.rootGroup());
        db.recycleEntry(trash);
        f.recycledEntryUuid = trash->uuid();

        // Entry 5: Passkey blocker
        auto* pk = new Entry();
        pk->setUuid(QUuid::createUuid());
        pk->setTitle(QStringLiteral("Passkey Account"));
        pk->attributes()->set(EntryAttributes::KPEX_PASSKEY_RELYING_PARTY, QStringLiteral("example.org"));
        pk->attributes()->set(EntryAttributes::KPEX_PASSKEY_USERNAME, QStringLiteral("alice"));
        pk->attributes()->set(EntryAttributes::KPEX_PASSKEY_CREDENTIAL_ID, QStringLiteral("cred-1"), true);
        pk->attributes()->set(EntryAttributes::KPEX_PASSKEY_PRIVATE_KEY_PEM, QStringLiteral("PRIVATE-PEM"), true);
        pk->attributes()->set(EntryAttributes::KPEX_PASSKEY_USER_HANDLE, QStringLiteral("handle-1"), true);
        pk->setGroup(finance);
        f.passkeyEntryUuid = pk->uuid();

        // Entry 6: SSH agent blocker
        auto* ssh = new Entry();
        ssh->setUuid(QUuid::createUuid());
        ssh->setTitle(QStringLiteral("Bastion SSH"));
        ssh->attachments()->set(QStringLiteral("KeeAgent.settings"), QByteArrayLiteral("<KeeAgentSettings/>"));
        ssh->setGroup(finance);
        f.sshEntryUuid = ssh->uuid();

        // Entries 7 & 8: Inbound / Outbound {REF:...} reference blocker pair
        auto* refTgt = new Entry();
        refTgt->setUuid(QUuid::createUuid());
        refTgt->setTitle(QStringLiteral("Ref Target"));
        refTgt->setUsername(QStringLiteral("shared-user"));
        refTgt->setPassword(kSentinelPw);
        refTgt->setGroup(finance);
        f.refTargetUuid = refTgt->uuid();

        auto* refSrc = new Entry();
        refSrc->setUuid(QUuid::createUuid());
        refSrc->setTitle(QStringLiteral("Ref Source"));
        refSrc->setUsername(QStringLiteral("{REF:U@I:%1}").arg(Migration::formatUuidHex(f.refTargetUuid)));
        refSrc->setPassword(kSentinelPw);
        refSrc->setGroup(finance);
        f.refSourceUuid = refSrc->uuid();

        return f;
    }

    QJsonObject buildPlanHeader(const QString& planId, const QString& fingerprint)
    {
        QJsonObject plan;
        plan.insert(QStringLiteral("schema_version"), 1);
        plan.insert(QStringLiteral("plan_id"), planId);
        plan.insert(QStringLiteral("source_fingerprint"), fingerprint);
        return plan;
    }
} // namespace

class TestMigration : public QObject
{
    Q_OBJECT

private slots:
    void initTestCase();
    void testScanInventoryAndRedaction();
    void testBatchInspectAndTemplatesExport();
    void testRenameFieldAndProtectedPreservation();
    void testRecreateEntryBuiltInAndCustomTemplatesWithNestedArchive();
    void testRejectionsAndIntegrationBlockers();
    void testStaleFingerprintDuplicatePlanAndAbortedApplySafety();
    void testNoOpRoundTripAndValidateTamperDetection();
    void testCliProcessEndToEndAndBulk250Entries();

private:
    QTemporaryDir m_dir;
    QSharedPointer<CompositeKey> m_key;
};

QTEST_GUILESS_MAIN(TestMigration)

void TestMigration::initTestCase()
{
    QVERIFY(Crypto::init());
    QVERIFY(m_dir.isValid());
    m_key = QSharedPointer<CompositeKey>::create();
    m_key->addKey(QSharedPointer<PasswordKey>::create(QStringLiteral("disposable")));
}

void TestMigration::testScanInventoryAndRedaction()
{
    auto f = createRichFixture(m_key);

    // Non-redacted scan
    const auto res = Migration::scanDatabaseObject(f.db, QStringLiteral("deadbeef"), false);
    QCOMPARE(res.exitCode, 0);
    assertSecretFreeJson(res.payload, {QStringLiteral("SECRET_TMPL_DEFAULT")});

    const QJsonObject summary = res.payload.value(QStringLiteral("summary")).toObject();
    QCOMPARE(summary.value(QStringLiteral("candidate_entries")).toInt(), 7);
    QCOMPARE(summary.value(QStringLiteral("archived_entries")).toInt(), 1);
    QCOMPARE(summary.value(QStringLiteral("recycled_entries")).toInt(), 1);
    QCOMPARE(summary.value(QStringLiteral("template_definitions")).toInt(), 1);
    QCOMPARE(summary.value(QStringLiteral("entries_with_totp")).toInt(), 1);
    QCOMPARE(summary.value(QStringLiteral("entries_with_attachments")).toInt(), 2); // card + ssh
    QCOMPARE(summary.value(QStringLiteral("entries_with_history")).toInt(), 1);

    const QJsonObject loginObj = findEntryByUuid(res.payload, f.loginEntryUuid);
    QCOMPARE(loginObj.value(QStringLiteral("title")).toString(), QStringLiteral("Work Portal"));
    QCOMPARE(loginObj.value(QStringLiteral("status")).toString(), QStringLiteral("candidate"));
    QCOMPARE(loginObj.value(QStringLiteral("entity_type")).toObject().value(QStringLiteral("kind")).toString(),
             QStringLiteral("login"));
    QCOMPARE(loginObj.value(QStringLiteral("group_path")).toString(), QStringLiteral("/Finance"));

    // Verify 1p_ab12cd_pin appears in custom_field_frequencies with count 2 and associated entity_kind == "login"
    const QJsonArray freqs = res.payload.value(QStringLiteral("custom_field_frequencies")).toArray();
    bool sawPinFreq = false;
    for (const auto& val : freqs) {
        const QJsonObject fo = val.toObject();
        if (fo.value(QStringLiteral("name")).toString() == QLatin1String("1p_ab12cd_pin")) {
            sawPinFreq = true;
            QCOMPARE(fo.value(QStringLiteral("count")).toInt(), 2);
            QCOMPARE(fo.value(QStringLiteral("protected_count")).toInt(), 2);
            const QJsonArray etArr = fo.value(QStringLiteral("associated_entity_types")).toArray();
            QCOMPARE(etArr.size(), 1);
            QCOMPARE(etArr.first().toObject().value(QStringLiteral("entity_kind")).toString(), QStringLiteral("login"));
        }
    }
    QVERIFY(sawPinFreq);

    // Blockers present in scan
    QVERIFY(findEntryByUuid(res.payload, f.passkeyEntryUuid)
                .value(QStringLiteral("recreate_blockers"))
                .toArray()
                .contains(QStringLiteral("passkey_integration_not_migratable")));
    QVERIFY(findEntryByUuid(res.payload, f.sshEntryUuid)
                .value(QStringLiteral("recreate_blockers"))
                .toArray()
                .contains(QStringLiteral("ssh_agent_integration_not_migratable")));
    QVERIFY(findEntryByUuid(res.payload, f.refTargetUuid)
                .value(QStringLiteral("recreate_blockers"))
                .toArray()
                .contains(QStringLiteral("inbound_field_references")));
    QVERIFY(findEntryByUuid(res.payload, f.refSourceUuid)
                .value(QStringLiteral("recreate_blockers"))
                .toArray()
                .contains(QStringLiteral("outbound_field_references")));

    // Archived, recycled, and template definition are non-candidates
    QCOMPARE(findEntryByUuid(res.payload, f.archivedEntryUuid).value(QStringLiteral("migration_eligible")).toBool(),
             false);
    QCOMPARE(findEntryByUuid(res.payload, f.recycledEntryUuid).value(QStringLiteral("migration_eligible")).toBool(),
             false);
    QCOMPARE(findEntryByUuid(res.payload, f.customTemplateUuid).value(QStringLiteral("status")).toString(),
             QStringLiteral("template_definition"));

    // Redacted scan must hide entry titles, group names, custom field names, and tags
    const auto redRes = Migration::scanDatabaseObject(f.db, {}, true);
    QCOMPARE(redRes.exitCode, 0);
    assertSecretFreeJson(redRes.payload,
                         {QStringLiteral("SECRET_TMPL_DEFAULT"),
                          QStringLiteral("Work Portal"),
                          QStringLiteral("Corporate Visa"),
                          QStringLiteral("Finance"),
                          QStringLiteral("Banking"),
                          QStringLiteral("1p_ab12cd_pin"),
                          QStringLiteral("Recovery Code")});
}

void TestMigration::testBatchInspectAndTemplatesExport()
{
    auto f = createRichFixture(m_key);

    // Batch inspect subset
    const QStringList batchUuids{Migration::formatUuid(f.cardEntryUuid), Migration::formatUuid(f.loginEntryUuid)};
    const auto inspRes = Migration::inspectEntriesObject(f.db, batchUuids, false, false);
    QCOMPARE(inspRes.exitCode, 0);
    QCOMPARE(inspRes.payload.value(QStringLiteral("inspected_count")).toInt(), 2);
    assertSecretFreeJson(inspRes.payload);

    const QJsonObject cardInsp = findEntryByUuid(inspRes.payload, f.cardEntryUuid);
    QCOMPARE(cardInsp.value(QStringLiteral("standard_fields"))
                 .toObject()
                 .value(QStringLiteral("UserName"))
                 .toObject()
                 .value(QStringLiteral("populated"))
                 .toBool(),
             false);

    // All candidates inspect
    const auto allRes = Migration::inspectEntriesObject(f.db, {}, true, false);
    QCOMPARE(allRes.exitCode, 0);
    QCOMPARE(allRes.payload.value(QStringLiteral("inspected_count")).toInt(), 7);

    // Missing UUID returns exitCode 1
    const auto missRes =
        Migration::inspectEntriesObject(f.db, {Migration::formatUuid(QUuid::createUuid())}, false, false);
    QCOMPARE(missRes.exitCode, 1);
    QCOMPARE(missRes.payload.value(QStringLiteral("missing_uuids")).toArray().size(), 1);

    // Templates export: built-in + custom DB template, protected default redacted
    const auto tmplRes = Migration::exportTemplatesObject(f.db, false, false);
    QCOMPARE(tmplRes.exitCode, 0);
    assertSecretFreeJson(tmplRes.payload, {QStringLiteral("SECRET_TMPL_DEFAULT")});
    QVERIFY(!tmplRes.payload.value(QStringLiteral("reserved_fields")).toObject().isEmpty());
    QVERIFY(!tmplRes.payload.value(QStringLiteral("required_metadata")).toObject().isEmpty());

    bool sawCreditCard = false;
    bool sawServiceToken = false;
    for (const auto& tv : tmplRes.payload.value(QStringLiteral("templates")).toArray()) {
        const QJsonObject to = tv.toObject();
        if (to.value(QStringLiteral("id")).toString() == QLatin1String("builtin:credit-card")) {
            sawCreditCard = true;
            QVERIFY(to.value(QStringLiteral("is_builtin")).toBool());
        } else if (to.value(QStringLiteral("name")).toString() == QLatin1String("Service Token")) {
            sawServiceToken = true;
            QVERIFY(!to.value(QStringLiteral("is_builtin")).toBool());
            for (const auto& fv : to.value(QStringLiteral("fields")).toArray()) {
                const QJsonObject fo = fv.toObject();
                if (fo.value(QStringLiteral("key")).toString() == QLatin1String("Token")) {
                    QVERIFY(fo.value(QStringLiteral("protected_required")).toBool());
                    QVERIFY(fo.value(QStringLiteral("default_value_redacted")).toBool());
                    QVERIFY(fo.value(QStringLiteral("default_value")).isNull());
                } else if (fo.value(QStringLiteral("key")).toString() == QLatin1String("Env")) {
                    QCOMPARE(fo.value(QStringLiteral("default_value")).toString(), QStringLiteral("prod"));
                } else if (fo.value(QStringLiteral("field_type")).toString() == QLatin1String("Divider")) {
                    QCOMPARE(fo.value(QStringLiteral("writable")).toBool(), false);
                }
            }
        }
    }
    QVERIFY(sawCreditCard && sawServiceToken);
}

void TestMigration::testRenameFieldAndProtectedPreservation()
{
    auto f = createRichFixture(m_key);
    const QString srcPath = m_dir.filePath(QStringLiteral("rename-src.kdbx"));
    const QString outPath = m_dir.filePath(QStringLiteral("rename-out.kdbx"));
    const QString planPath = m_dir.filePath(QStringLiteral("rename-plan.json"));
    {
        QString err;
        QVERIFY2(f.db->saveAs(srcPath, Database::Atomic, {}, &err), qPrintable(err));
    }

    const QString fp = Migration::computeDatabaseFingerprint(*f.db);
    QJsonObject plan = buildPlanHeader(QStringLiteral("plan-rename-01"), fp);
    QJsonArray ops;

    // 1. Multi-rename across 2 entries using entry_uuids + renames array + optional missing field
    QJsonObject bulkRename;
    bulkRename.insert(QStringLiteral("op"), QStringLiteral("rename_field"));
    bulkRename.insert(
        QStringLiteral("entry_uuids"),
        QJsonArray{Migration::formatUuid(f.loginEntryUuid), Migration::formatUuid(f.customTmplCandidateUuid)});
    QJsonObject r1;
    r1.insert(QStringLiteral("from_field"), QStringLiteral("1p_ab12cd_pin"));
    r1.insert(QStringLiteral("to_field"), QStringLiteral("Support PIN"));
    QJsonObject rOpt;
    rOpt.insert(QStringLiteral("from_field"), QStringLiteral("NonExistentOptional"));
    rOpt.insert(QStringLiteral("to_field"), QStringLiteral("RenamedOptional"));
    rOpt.insert(QStringLiteral("optional"), true);
    bulkRename.insert(QStringLiteral("renames"), QJsonArray{r1, rOpt});
    ops.append(bulkRename);

    // 2. Single rename of unprotected field on login entry
    QJsonObject singleRename;
    singleRename.insert(QStringLiteral("op"), QStringLiteral("rename_field"));
    singleRename.insert(QStringLiteral("entry_uuid"), Migration::formatUuid(f.loginEntryUuid));
    singleRename.insert(QStringLiteral("from_field"), QStringLiteral("1p_section_sep"));
    singleRename.insert(QStringLiteral("to_field"), QStringLiteral("Legacy Separator"));
    ops.append(singleRename);

    // 3. Explicit skip
    QJsonObject skipOp;
    skipOp.insert(QStringLiteral("op"), QStringLiteral("skip"));
    skipOp.insert(QStringLiteral("entry_uuid"), Migration::formatUuid(f.refTargetUuid));
    skipOp.insert(QStringLiteral("reason"), QStringLiteral("Referenced by another entry"));
    ops.append(skipOp);

    plan.insert(QStringLiteral("operations"), ops);
    QString writeErr;
    QVERIFY2(Migration::writeJsonFileAtomic0600(planPath, plan, &writeErr), qPrintable(writeErr));

    const auto prevRes =
        Migration::previewMigration(srcPath, planPath, {Migration::AuthMode::ExplicitKey, {}, false, m_key});
    QCOMPARE(prevRes.exitCode, 0);
    assertSecretFreeJson(prevRes.payload);

    const auto applyRes =
        Migration::applyMigration(srcPath, planPath, outPath, {Migration::AuthMode::ExplicitKey, {}, false, m_key});
    QVERIFY2(applyRes.exitCode == 0, qPrintable(applyRes.errorMessage));
    assertSecretFreeJson(applyRes.payload);
    assertOwnerOnly0600(outPath);

    QString err;
    Database reopened;
    QVERIFY2(reopened.open(outPath, m_key, &err), qPrintable(err));
    const Entry* loginOut = reopened.rootGroup()->findEntryByUuid(f.loginEntryUuid);
    QVERIFY(loginOut);
    QVERIFY(!loginOut->attributes()->hasKey(QStringLiteral("1p_ab12cd_pin")));
    QCOMPARE(loginOut->attributes()->value(QStringLiteral("Support PIN")), kSentinelPin);
    QVERIFY(loginOut->attributes()->isProtected(QStringLiteral("Support PIN")));
    QCOMPARE(loginOut->attributes()->value(QStringLiteral("Legacy Separator")), QStringLiteral("---"));
    QVERIFY(!loginOut->attributes()->isProtected(QStringLiteral("Legacy Separator")));
    QVERIFY(!loginOut->attributes()->hasKey(QStringLiteral("_etm_template_uuid"))); // entity type unchanged
    QVERIFY(!loginOut->historyItems().isEmpty());

    const auto valRes =
        Migration::validateMigration(srcPath, outPath, planPath, {Migration::AuthMode::ExplicitKey, {}, false, m_key});
    QCOMPARE(valRes.exitCode, 0);
}

void TestMigration::testRecreateEntryBuiltInAndCustomTemplatesWithNestedArchive()
{
    auto f = createRichFixture(m_key);
    const QString srcPath = m_dir.filePath(QStringLiteral("recreate-src.kdbx"));
    const QString outPath = m_dir.filePath(QStringLiteral("recreate-out.kdbx"));
    const QString planPath = m_dir.filePath(QStringLiteral("recreate-plan.json"));
    {
        QString err;
        QVERIFY2(f.db->saveAs(srcPath, Database::Atomic, {}, &err), qPrintable(err));
    }

    const QString fp = Migration::computeDatabaseFingerprint(*f.db);
    QJsonObject plan = buildPlanHeader(QStringLiteral("plan-recreate-01"), fp);

    // Reusable preset targeting builtin:credit-card with an optional missing field
    QJsonObject preset;
    preset.insert(QStringLiteral("target_template_uuid"), QStringLiteral("builtin:credit-card"));
    preset.insert(QStringLiteral("field_mappings"),
                  QJsonArray{QJsonObject{{QStringLiteral("source"), QStringLiteral("1p_card_holder")},
                                         {QStringLiteral("destination"), QStringLiteral("Cardholder")}},
                             QJsonObject{{QStringLiteral("source"), QStringLiteral("1p_card_number")},
                                         {QStringLiteral("destination"), QStringLiteral("Card Number")}},
                             QJsonObject{{QStringLiteral("source"), QStringLiteral("1p_cvv")},
                                         {QStringLiteral("destination"), QStringLiteral("CVV")}},
                             QJsonObject{{QStringLiteral("source"), QStringLiteral("1p_optional_missing")},
                                         {QStringLiteral("destination"), QStringLiteral("Issuer")},
                                         {QStringLiteral("optional"), true}}});
    plan.insert(QStringLiteral("mapping_presets"), QJsonObject{{QStringLiteral("1p_card_preset"), preset}});

    // Op 1: Built-in Credit Card recreation using preset (in nested /Finance/Banking)
    QJsonObject op1;
    op1.insert(QStringLiteral("op"), QStringLiteral("recreate_entry"));
    op1.insert(QStringLiteral("entry_uuid"), Migration::formatUuid(f.cardEntryUuid));
    op1.insert(QStringLiteral("mapping_preset"), QStringLiteral("1p_card_preset"));

    // Op 2: Custom DB template Service Token recreation preserving unmapped 1p_ab12cd_pin & default Env="prod"
    QJsonObject op2;
    op2.insert(QStringLiteral("op"), QStringLiteral("recreate_entry"));
    op2.insert(QStringLiteral("entry_uuid"), Migration::formatUuid(f.customTmplCandidateUuid));
    op2.insert(QStringLiteral("target_template_uuid"), Migration::formatUuid(f.customTemplateUuid));
    op2.insert(QStringLiteral("field_mappings"),
               QJsonArray{QJsonObject{{QStringLiteral("source"), QStringLiteral("URL")},
                                      {QStringLiteral("destination"), QStringLiteral("Endpoint")}},
                          QJsonObject{{QStringLiteral("source"), QStringLiteral("1p_api_key")},
                                      {QStringLiteral("destination"), QStringLiteral("Token")}}});

    plan.insert(QStringLiteral("operations"), QJsonArray{op1, op2});
    QVERIFY(Migration::writeJsonFileAtomic0600(planPath, plan));

    const auto applyRes =
        Migration::applyMigration(srcPath, planPath, outPath, {Migration::AuthMode::ExplicitKey, {}, false, m_key});
    QVERIFY2(applyRes.exitCode == 0, qPrintable(applyRes.errorMessage));
    assertSecretFreeJson(applyRes.payload);

    // Read UUID mappings from report
    const QJsonArray mappings = applyRes.payload.value(QStringLiteral("uuid_mappings")).toArray();
    QCOMPARE(mappings.size(), 2);
    const QUuid repCardUuid = Migration::parseUuidFlexible(
        mappings.at(0).toObject().value(QStringLiteral("replacement_entry_uuid")).toString());
    const QUuid repSvcUuid = Migration::parseUuidFlexible(
        mappings.at(1).toObject().value(QStringLiteral("replacement_entry_uuid")).toString());
    QVERIFY(!repCardUuid.isNull() && repCardUuid != f.cardEntryUuid);
    QVERIFY(!repSvcUuid.isNull() && repSvcUuid != f.customTmplCandidateUuid);

    QString err;
    Database reopened;
    QVERIFY2(reopened.open(outPath, m_key, &err), qPrintable(err));

    // Verify replacement card is in original /Finance/Banking group, untouched original in /_Migration
    // Archive/Finance/Banking
    const Entry* repCard = reopened.rootGroup()->findEntryByUuid(repCardUuid);
    const Entry* archCard = reopened.rootGroup()->findEntryByUuid(f.cardEntryUuid);
    QVERIFY(repCard && archCard);
    QCOMPARE(repCard->group()->uuid(), f.bankingSubgroupUuid);
    QCOMPARE(archCard->group()->name(), QStringLiteral("Banking"));
    QCOMPARE(archCard->group()->parentGroup()->name(), QStringLiteral("Finance"));
    QCOMPARE(archCard->group()->parentGroup()->parentGroup()->name(), QLatin1String(Migration::ArchiveGroupName));
    QCOMPARE(archCard->group()->searchingEnabled(), Group::Disable);
    QCOMPARE(archCard->group()->autoTypeEnabled(), Group::Disable);
    QCOMPARE(archCard->group()->customData()->value(QStringLiteral("BrowserHideEntry")), QStringLiteral("true"));

    // Verify no defaultUserName injection onto empty UserName
    QVERIFY(repCard->username().isEmpty());
    // Verify template fields, protection, unmapped custom field, TOTP, attachment, history, Auto-Type, CustomData, icon
    QCOMPARE(repCard->attributes()->value(QStringLiteral("Cardholder")), QStringLiteral("Alice Example"));
    QCOMPARE(repCard->attributes()->value(QStringLiteral("Card Number")), kSentinelCard);
    QVERIFY(repCard->attributes()->isProtected(QStringLiteral("Card Number")));
    QCOMPARE(repCard->attributes()->value(QStringLiteral("CVV")), kSentinelPin);
    QVERIFY(repCard->attributes()->isProtected(QStringLiteral("CVV")));
    QCOMPARE(repCard->attributes()->value(QStringLiteral("Legacy Bank Branch")), QStringLiteral("London HQ"));
    QVERIFY(repCard->hasValidTotp());
    QCOMPARE(repCard->attachments()->value(QStringLiteral("statement.pdf")), QByteArrayLiteral("%PDF-1.4\nTEST"));
    QCOMPARE(repCard->historyItems().size(), 2);
    QCOMPARE(repCard->historyItems().first()->uuid(), repCardUuid);
    QCOMPARE(repCard->historyItems().last()->uuid(), repCardUuid);
    QCOMPARE(repCard->autoTypeAssociations()->getAll().size(), 1);
    QCOMPARE(repCard->customData()->value(QStringLiteral("CustomBrowserDomain")), QStringLiteral("bank.corp.test"));
    QCOMPARE(repCard->attributes()->value(QStringLiteral("KP2A_URL_1")), QStringLiteral("https://app.bank.test"));
    QCOMPARE(repCard->foregroundColor(), QStringLiteral("#112233"));
    QCOMPARE(repCard->overrideUrl(), QStringLiteral("cmd://open-bank"));
    QCOMPARE(repCard->excludeFromReports(), true);
    QVERIFY(!repCard->iconUuid().isNull());

    // Original archived card preserved untouched
    QCOMPARE(archCard->attributes()->value(QStringLiteral("1p_card_number")), kSentinelCard);
    QCOMPARE(archCard->historyItems().size(), 2);
    QCOMPARE(archCard->historyItems().first()->uuid(), f.cardEntryUuid);

    // Service token replacement preserves unmapped 1p_ab12cd_pin & gets default Env="prod" & unmapped URL moved
    const Entry* repSvc = reopened.rootGroup()->findEntryByUuid(repSvcUuid);
    QVERIFY(repSvc);
    QCOMPARE(repSvc->attributes()->value(QStringLiteral("Endpoint")), QStringLiteral("https://api.corp.test"));
    QCOMPARE(repSvc->attributes()->value(QStringLiteral("Token")), kSentinelCustom);
    QVERIFY(repSvc->attributes()->isProtected(QStringLiteral("Token")));
    QCOMPARE(repSvc->attributes()->value(QStringLiteral("Env")), QStringLiteral("prod"));
    QCOMPARE(repSvc->attributes()->value(QStringLiteral("1p_ab12cd_pin")), kSentinelPin);
    QVERIFY(repSvc->attributes()->isProtected(QStringLiteral("1p_ab12cd_pin")));

    // Subsequent scan excludes archived originals and materialized template from candidates
    const auto postScan = Migration::scanDatabase(outPath, {Migration::AuthMode::ExplicitKey, {}, false, m_key}, false);
    QCOMPARE(postScan.exitCode, 0);
    QCOMPARE(findEntryByUuid(postScan.payload, f.cardEntryUuid).value(QStringLiteral("status")).toString(),
             QStringLiteral("archived"));
    QCOMPARE(findEntryByUuid(postScan.payload, f.cardEntryUuid).value(QStringLiteral("migration_eligible")).toBool(),
             false);

    // Validate succeeds end-to-end
    const auto valRes =
        Migration::validateMigration(srcPath, outPath, planPath, {Migration::AuthMode::ExplicitKey, {}, false, m_key});
    QCOMPARE(valRes.exitCode, 0);
}

void TestMigration::testRejectionsAndIntegrationBlockers()
{
    auto f = createRichFixture(m_key);
    const QString fp = Migration::computeDatabaseFingerprint(*f.db);

    auto runPreviewOp = [&](const QJsonObject& opObj, const QJsonObject& extraTop = {}) {
        QJsonObject plan = buildPlanHeader(QStringLiteral("plan-reject-test"), fp);
        for (auto it = extraTop.constBegin(); it != extraTop.constEnd(); ++it) {
            plan.insert(it.key(), it.value());
        }
        plan.insert(QStringLiteral("operations"), QJsonArray{opObj});
        return Migration::previewMigrationObject(f.db, plan);
    };

    // 1. Rename collision
    {
        QJsonObject op{{QStringLiteral("op"), QStringLiteral("rename_field")},
                       {QStringLiteral("entry_uuid"), Migration::formatUuid(f.loginEntryUuid)},
                       {QStringLiteral("from_field"), QStringLiteral("1p_section_sep")},
                       {QStringLiteral("to_field"), QStringLiteral("Recovery Code")}};
        const auto res = runPreviewOp(op);
        QCOMPARE(res.exitCode, 1);
        QVERIFY(hasErrorCode(res.payload, QStringLiteral("errors"), QStringLiteral("field_collision")));
    }

    // 2. Rename reserved metadata / standard field / template divider
    {
        QJsonObject opStd{{QStringLiteral("op"), QStringLiteral("rename_field")},
                          {QStringLiteral("entry_uuid"), Migration::formatUuid(f.loginEntryUuid)},
                          {QStringLiteral("from_field"), QStringLiteral("Password")},
                          {QStringLiteral("to_field"), QStringLiteral("CustomPass")}};
        QVERIFY(
            hasErrorCode(runPreviewOp(opStd).payload, QStringLiteral("errors"), QStringLiteral("cannot_rename_field")));

        QJsonObject opEtm{{QStringLiteral("op"), QStringLiteral("rename_field")},
                          {QStringLiteral("entry_uuid"), Migration::formatUuid(f.loginEntryUuid)},
                          {QStringLiteral("from_field"), QStringLiteral("1p_section_sep")},
                          {QStringLiteral("to_field"), QStringLiteral("_etm_title_Bad")}};
        QVERIFY(hasErrorCode(
            runPreviewOp(opEtm).payload, QStringLiteral("errors"), QStringLiteral("invalid_destination_field_name")));
    }

    // 3. Value smuggling & unsupported op
    {
        QJsonObject opVal{{QStringLiteral("op"), QStringLiteral("rename_field")},
                          {QStringLiteral("entry_uuid"), Migration::formatUuid(f.loginEntryUuid)},
                          {QStringLiteral("from_field"), QStringLiteral("1p_section_sep")},
                          {QStringLiteral("to_field"), QStringLiteral("CleanSep")},
                          {QStringLiteral("value"), QStringLiteral("smuggled")}};
        QVERIFY(hasErrorCode(
            runPreviewOp(opVal).payload, QStringLiteral("errors"), QStringLiteral("unexpected_plan_property")));

        QJsonObject opBadType{{QStringLiteral("op"), QStringLiteral("convert_type")},
                              {QStringLiteral("entry_uuid"), Migration::formatUuid(f.loginEntryUuid)}};
        QVERIFY(hasErrorCode(
            runPreviewOp(opBadType).payload, QStringLiteral("errors"), QStringLiteral("unsupported_operation_type")));
    }

    // 4. Protection downgrade (protected field mapped into unprotected UserName)
    {
        QJsonObject opDown{{QStringLiteral("op"), QStringLiteral("recreate_entry")},
                           {QStringLiteral("entry_uuid"), Migration::formatUuid(f.cardEntryUuid)},
                           {QStringLiteral("target_template_uuid"), QStringLiteral("builtin:credit-card")},
                           {QStringLiteral("field_mappings"),
                            QJsonArray{QJsonObject{{QStringLiteral("source"), QStringLiteral("1p_cvv")},
                                                   {QStringLiteral("destination"), QStringLiteral("UserName")}}}}};
        QVERIFY(hasErrorCode(
            runPreviewOp(opDown).payload, QStringLiteral("errors"), QStringLiteral("protection_downgrade_rejected")));
    }

    // 5. Overwrite populated unmapped field (1p_cvv -> Password when Notes populated -> Notes)
    {
        QJsonObject opOver{{QStringLiteral("op"), QStringLiteral("recreate_entry")},
                           {QStringLiteral("entry_uuid"), Migration::formatUuid(f.loginEntryUuid)},
                           {QStringLiteral("target_template_uuid"), QStringLiteral("builtin:credit-card")},
                           {QStringLiteral("field_mappings"),
                            QJsonArray{QJsonObject{{QStringLiteral("source"), QStringLiteral("1p_section_sep")},
                                                   {QStringLiteral("destination"), QStringLiteral("Notes")}}}}};
        QVERIFY(hasErrorCode(runPreviewOp(opOver).payload,
                             QStringLiteral("errors"),
                             QStringLiteral("destination_collision_with_populated_field")));
    }

    // 6. Divider destination & archived/invalid template UUID
    {
        QJsonObject opDiv{{QStringLiteral("op"), QStringLiteral("recreate_entry")},
                          {QStringLiteral("entry_uuid"), Migration::formatUuid(f.loginEntryUuid)},
                          {QStringLiteral("target_template_uuid"), Migration::formatUuid(f.customTemplateUuid)},
                          {QStringLiteral("field_mappings"),
                           QJsonArray{QJsonObject{{QStringLiteral("source"), QStringLiteral("1p_section_sep")},
                                                  {QStringLiteral("destination"), QStringLiteral("Div1")}}}}};
        QVERIFY(hasErrorCode(
            runPreviewOp(opDiv).payload, QStringLiteral("errors"), QStringLiteral("invalid_mapping_destination")));

        QJsonObject opBadTmpl{{QStringLiteral("op"), QStringLiteral("recreate_entry")},
                              {QStringLiteral("entry_uuid"), Migration::formatUuid(f.loginEntryUuid)},
                              {QStringLiteral("target_template_uuid"), Migration::formatUuid(QUuid::createUuid())},
                              {QStringLiteral("field_mappings"), QJsonArray{}}};
        QVERIFY(hasErrorCode(
            runPreviewOp(opBadTmpl).payload, QStringLiteral("errors"), QStringLiteral("invalid_target_template")));
    }

    // 7. Integration blockers: passkey, KeeAgent.settings, inbound ref, outbound ref
    auto checkBlocker = [&](const QUuid& uuid, const QString& code) {
        QJsonObject op{{QStringLiteral("op"), QStringLiteral("recreate_entry")},
                       {QStringLiteral("entry_uuid"), Migration::formatUuid(uuid)},
                       {QStringLiteral("target_template_uuid"), QStringLiteral("builtin:credit-card")},
                       {QStringLiteral("field_mappings"), QJsonArray{}}};
        const auto res = runPreviewOp(op);
        QCOMPARE(res.exitCode, 1);
        QVERIFY(hasErrorCode(res.payload, QStringLiteral("errors"), code));
    };
    checkBlocker(f.passkeyEntryUuid, QStringLiteral("passkey_integration_not_migratable"));
    checkBlocker(f.sshEntryUuid, QStringLiteral("ssh_agent_integration_not_migratable"));
    checkBlocker(f.refTargetUuid, QStringLiteral("inbound_field_references"));
    checkBlocker(f.refSourceUuid, QStringLiteral("outbound_field_references"));

    // 8. Broken {S:...} custom placeholder on rename & recreate
    {
        auto* finance = f.db->rootGroup()->findGroupByUuid(f.financeGroupUuid);
        auto* phEntry = new Entry();
        phEntry->setUuid(QUuid::createUuid());
        phEntry->setTitle(QStringLiteral("Placeholder Entry"));
        phEntry->attributes()->set(QStringLiteral("1p_pin"), QStringLiteral("1234"), true);
        phEntry->setDefaultAutoTypeSequence(QStringLiteral("{USERNAME}{TAB}{S:1p_pin}{ENTER}"));
        phEntry->setGroup(finance);

        const QString fp2 = Migration::computeDatabaseFingerprint(*f.db);
        QJsonObject plan = buildPlanHeader(QStringLiteral("plan-ph-test"), fp2);
        plan.insert(QStringLiteral("operations"),
                    QJsonArray{QJsonObject{{QStringLiteral("op"), QStringLiteral("rename_field")},
                                           {QStringLiteral("entry_uuid"), Migration::formatUuid(phEntry->uuid())},
                                           {QStringLiteral("from_field"), QStringLiteral("1p_pin")},
                                           {QStringLiteral("to_field"), QStringLiteral("PIN")}}});
        const auto res = Migration::previewMigrationObject(f.db, plan);
        QCOMPARE(res.exitCode, 1);
        QVERIFY(hasErrorCode(res.payload, QStringLiteral("errors"), QStringLiteral("placeholder_reference_broken")));
    }
}

void TestMigration::testStaleFingerprintDuplicatePlanAndAbortedApplySafety()
{
    auto f = createRichFixture(m_key);
    const QString srcPath = m_dir.filePath(QStringLiteral("batch-0.kdbx"));
    const QString b1Path = m_dir.filePath(QStringLiteral("batch-1.kdbx"));
    const QString b2Path = m_dir.filePath(QStringLiteral("batch-2.kdbx"));
    const QString badOutPath = m_dir.filePath(QStringLiteral("aborted.kdbx"));
    const QString plan1Path = m_dir.filePath(QStringLiteral("plan1.json"));
    const QString badPlanPath = m_dir.filePath(QStringLiteral("plan-bad.json"));
    const QString plan2Path = m_dir.filePath(QStringLiteral("plan2.json"));
    {
        QString err;
        QVERIFY2(f.db->saveAs(srcPath, Database::Atomic, {}, &err), qPrintable(err));
    }

    const QString fp0 = Migration::computeDatabaseFingerprint(*f.db);
    const QByteArray srcBytesBefore = [&]() {
        QFile file(srcPath);
        if (!file.open(QIODevice::ReadOnly)) {
            return QByteArray();
        }
        return file.readAll();
    }();
    QVERIFY(!srcBytesBefore.isEmpty());

    // Failed apply must not create output file or temp files and must not alter source
    {
        QJsonObject badPlan =
            buildPlanHeader(QStringLiteral("plan-bad"),
                            QStringLiteral("sha256:0000000000000000000000000000000000000000000000000000000000000000"));
        badPlan.insert(
            QStringLiteral("operations"),
            QJsonArray{QJsonObject{{QStringLiteral("op"), QStringLiteral("skip")},
                                   {QStringLiteral("entry_uuid"), Migration::formatUuid(f.loginEntryUuid)}}});
        QVERIFY(Migration::writeJsonFileAtomic0600(badPlanPath, badPlan));

        const auto badRes = Migration::applyMigration(
            srcPath, badPlanPath, badOutPath, {Migration::AuthMode::ExplicitKey, {}, false, m_key});
        QCOMPARE(badRes.exitCode, 1);
        QVERIFY(!QFileInfo::exists(badOutPath));
        QVERIFY(QDir(m_dir.path()).entryList({QStringLiteral("aborted.kdbx.tmp.*")}).isEmpty());

        QFile srcCheck(srcPath);
        QVERIFY(srcCheck.open(QIODevice::ReadOnly));
        QCOMPARE(srcCheck.readAll(), srcBytesBefore);
    }

    // Batch 1 succeeds -> b1.kdbx
    {
        QJsonObject p1 = buildPlanHeader(QStringLiteral("batch-001"), fp0);
        p1.insert(QStringLiteral("operations"),
                  QJsonArray{QJsonObject{{QStringLiteral("op"), QStringLiteral("rename_field")},
                                         {QStringLiteral("entry_uuid"), Migration::formatUuid(f.loginEntryUuid)},
                                         {QStringLiteral("from_field"), QStringLiteral("1p_section_sep")},
                                         {QStringLiteral("to_field"), QStringLiteral("SeparatorClean")}}});
        QVERIFY(Migration::writeJsonFileAtomic0600(plan1Path, p1));

        const auto res1 =
            Migration::applyMigration(srcPath, plan1Path, b1Path, {Migration::AuthMode::ExplicitKey, {}, false, m_key});
        QVERIFY2(res1.exitCode == 0, qPrintable(res1.errorMessage));
        assertOwnerOnly0600(b1Path);

        // Refusing to overwrite existing output checkpoint
        const auto overwriteRes =
            Migration::applyMigration(srcPath, plan1Path, b1Path, {Migration::AuthMode::ExplicitKey, {}, false, m_key});
        QCOMPARE(overwriteRes.exitCode, 2);

        // Stale fingerprint rejected on b1.kdbx when submitting p1 against b1.kdbx
        const auto staleRes =
            Migration::previewMigration(b1Path, plan1Path, {Migration::AuthMode::ExplicitKey, {}, false, m_key});
        QCOMPARE(staleRes.exitCode, 1);
        QVERIFY(hasErrorCode(staleRes.payload, QStringLiteral("errors"), QStringLiteral("stale_source_fingerprint")));
    }

    // Reusing plan_id batch-001 with updated fingerprint of b1.kdbx is rejected as duplicate_plan_id!
    const auto scanB1 = Migration::scanDatabase(b1Path, {Migration::AuthMode::ExplicitKey, {}, false, m_key}, false);
    QCOMPARE(scanB1.exitCode, 0);
    const QString fp1 = scanB1.payload.value(QStringLiteral("database"))
                            .toObject()
                            .value(QStringLiteral("state_fingerprint"))
                            .toString();
    {
        QJsonObject dupPlan = buildPlanHeader(QStringLiteral("batch-001"), fp1);
        dupPlan.insert(QStringLiteral("operations"), QJsonArray{});
        QVERIFY(Migration::writeJsonFileAtomic0600(badPlanPath, dupPlan));
        const auto dupRes =
            Migration::previewMigration(b1Path, badPlanPath, {Migration::AuthMode::ExplicitKey, {}, false, m_key});
        QCOMPARE(dupRes.exitCode, 1);
        QVERIFY(hasErrorCode(dupRes.payload, QStringLiteral("errors"), QStringLiteral("duplicate_plan_id")));
    }

    // Batch 2 with new plan_id batch-002 on b1.kdbx -> b2.kdbx succeeds
    {
        QJsonObject p2 = buildPlanHeader(QStringLiteral("batch-002"), fp1);
        p2.insert(QStringLiteral("operations"),
                  QJsonArray{QJsonObject{{QStringLiteral("op"), QStringLiteral("skip")},
                                         {QStringLiteral("entry_uuid"), Migration::formatUuid(f.loginEntryUuid)}}});
        QVERIFY(Migration::writeJsonFileAtomic0600(plan2Path, p2));
        const auto res2 =
            Migration::applyMigration(b1Path, plan2Path, b2Path, {Migration::AuthMode::ExplicitKey, {}, false, m_key});
        QVERIFY2(res2.exitCode == 0, qPrintable(res2.errorMessage));
    }
}

void TestMigration::testNoOpRoundTripAndValidateTamperDetection()
{
    auto f = createRichFixture(m_key);
    const QString srcPath = m_dir.filePath(QStringLiteral("noop-src.kdbx"));
    const QString noopOutPath = m_dir.filePath(QStringLiteral("noop-out.kdbx"));
    const QString noopPlanPath = m_dir.filePath(QStringLiteral("noop-plan.json"));
    {
        QString err;
        QVERIFY2(f.db->saveAs(srcPath, Database::Atomic, {}, &err), qPrintable(err));
    }

    const QString fp = Migration::computeDatabaseFingerprint(*f.db);
    QJsonObject noopPlan = buildPlanHeader(QStringLiteral("plan-noop"), fp);
    noopPlan.insert(QStringLiteral("operations"), QJsonArray{});
    QVERIFY(Migration::writeJsonFileAtomic0600(noopPlanPath, noopPlan));

    const auto applyRes = Migration::applyMigration(
        srcPath, noopPlanPath, noopOutPath, {Migration::AuthMode::ExplicitKey, {}, false, m_key});
    QVERIFY2(applyRes.exitCode == 0, qPrintable(applyRes.errorMessage));
    const auto valNoop = Migration::validateMigration(
        srcPath, noopOutPath, noopPlanPath, {Migration::AuthMode::ExplicitKey, {}, false, m_key});
    QCOMPARE(valNoop.exitCode, 0);

    // Run a recreate + rename plan cleanly, then mutate an in-memory clone of the target DB in multiple ways to test
    // tamper detection
    const QString migOutPath = m_dir.filePath(QStringLiteral("tamper-base.kdbx"));
    const QString migPlanPath = m_dir.filePath(QStringLiteral("tamper-plan.json"));
    QJsonObject migPlan = buildPlanHeader(QStringLiteral("plan-tamper"), fp);
    migPlan.insert(
        QStringLiteral("operations"),
        QJsonArray{QJsonObject{{QStringLiteral("op"), QStringLiteral("rename_field")},
                               {QStringLiteral("entry_uuid"), Migration::formatUuid(f.loginEntryUuid)},
                               {QStringLiteral("from_field"), QStringLiteral("1p_section_sep")},
                               {QStringLiteral("to_field"), QStringLiteral("CleanSep")}},
                   QJsonObject{{QStringLiteral("op"), QStringLiteral("recreate_entry")},
                               {QStringLiteral("entry_uuid"), Migration::formatUuid(f.cardEntryUuid)},
                               {QStringLiteral("target_template_uuid"), QStringLiteral("builtin:credit-card")},
                               {QStringLiteral("field_mappings"),
                                QJsonArray{QJsonObject{{QStringLiteral("source"), QStringLiteral("1p_card_number")},
                                                       {QStringLiteral("destination"), QStringLiteral("Card Number")}},
                                           QJsonObject{{QStringLiteral("source"), QStringLiteral("1p_cvv")},
                                                       {QStringLiteral("destination"), QStringLiteral("CVV")}}}}}});
    QVERIFY(Migration::writeJsonFileAtomic0600(migPlanPath, migPlan));
    const auto migApply = Migration::applyMigration(
        srcPath, migPlanPath, migOutPath, {Migration::AuthMode::ExplicitKey, {}, false, m_key});
    QVERIFY2(migApply.exitCode == 0, qPrintable(migApply.errorMessage));

    auto openTgt = [&]() { return Migration::openDatabaseWithKey(migOutPath, m_key); };

    // 1. Modify untouched entry
    {
        auto tgt = openTgt();
        QVERIFY(tgt);
        Entry* untouched = tgt->rootGroup()->findEntryByUuid(f.refTargetUuid);
        QVERIFY(untouched);
        untouched->setUsername(QStringLiteral("tampered-user"));
        const auto v = Migration::validateMigrationObjects(f.db, tgt, migPlan);
        QCOMPARE(v.exitCode, 1);
        assertSecretFreeJson(v.payload);
        QVERIFY(hasErrorCode(v.payload, QStringLiteral("violations"), QStringLiteral("unexpected_entry_modification")));
    }

    // 2. Change protection on renamed field
    {
        auto tgt = openTgt();
        Entry* login = tgt->rootGroup()->findEntryByUuid(f.loginEntryUuid);
        login->attributes()->set(QStringLiteral("CleanSep"), QStringLiteral("---"), true);
        const auto v = Migration::validateMigrationObjects(f.db, tgt, migPlan);
        QCOMPARE(v.exitCode, 1);
        assertSecretFreeJson(v.payload);
        QVERIFY(
            hasErrorCode(v.payload, QStringLiteral("violations"), QStringLiteral("renamed_entry_protection_changed")));
    }

    // 3. Modify archived original entry
    {
        auto tgt = openTgt();
        Entry* arch = tgt->rootGroup()->findEntryByUuid(f.cardEntryUuid);
        arch->attachments()->remove(QStringLiteral("statement.pdf"));
        const auto v = Migration::validateMigrationObjects(f.db, tgt, migPlan);
        QCOMPARE(v.exitCode, 1);
        assertSecretFreeJson(v.payload);
        QVERIFY(hasErrorCode(v.payload, QStringLiteral("violations"), QStringLiteral("archived_entry_modified")));
    }

    // 4. Add rogue unapproved entry
    {
        auto tgt = openTgt();
        auto* rogue = new Entry();
        rogue->setUuid(QUuid::createUuid());
        rogue->setTitle(QStringLiteral("Rogue Entry"));
        rogue->setGroup(tgt->rootGroup());
        const auto v = Migration::validateMigrationObjects(f.db, tgt, migPlan);
        QCOMPARE(v.exitCode, 1);
        QVERIFY(hasErrorCode(v.payload, QStringLiteral("violations"), QStringLiteral("unexpected_new_entry")));
    }

    // 5. Add rogue unapproved group outside archive
    {
        auto tgt = openTgt();
        auto* rogueGrp = new Group();
        rogueGrp->setUuid(QUuid::createUuid());
        rogueGrp->setName(QStringLiteral("RogueGroup"));
        rogueGrp->setParent(tgt->rootGroup());
        const auto v = Migration::validateMigrationObjects(f.db, tgt, migPlan);
        QCOMPARE(v.exitCode, 1);
        QVERIFY(hasErrorCode(v.payload, QStringLiteral("violations"), QStringLiteral("unexpected_new_group")));
    }
}

void TestMigration::testCliProcessEndToEndAndBulk250Entries()
{
    const QString exe = QStringLiteral(KEEPASSXC_MIGRATE_PATH);
    QVERIFY2(QFileInfo::exists(exe), qPrintable(exe));

    // 1. CLI must reject --password / -p on command line without exposing password
    {
        QProcess proc;
        proc.start(
            exe,
            {QStringLiteral("scan"), m_dir.filePath(QStringLiteral("x.kdbx")), QStringLiteral("--password=leakcheck")});
        QVERIFY(proc.waitForFinished(15000));
        QCOMPARE(proc.exitCode(), 2);
        const QString combined =
            QString::fromUtf8(proc.readAllStandardOutput()) + QString::fromUtf8(proc.readAllStandardError());
        QVERIFY(!combined.contains(QStringLiteral("leakcheck")));
    }

    // 2. Build a 250-entry synthetic database (120 logins + 130 1P-style card candidates)
    const QString srcPath = m_dir.filePath(QStringLiteral("bulk250-src.kdbx"));
    const QString outPath = m_dir.filePath(QStringLiteral("bulk250-out.kdbx"));
    const QString scanJsonPath = m_dir.filePath(QStringLiteral("bulk250-scan.json"));
    const QString uuidsPath = m_dir.filePath(QStringLiteral("bulk250-uuids.json"));
    const QString inspectJsonPath = m_dir.filePath(QStringLiteral("bulk250-inspect.json"));
    const QString tmplJsonPath = m_dir.filePath(QStringLiteral("bulk250-templates.json"));
    const QString planPath = m_dir.filePath(QStringLiteral("bulk250-plan.json"));
    const QString prevJsonPath = m_dir.filePath(QStringLiteral("bulk250-preview.json"));
    const QString reportJsonPath = m_dir.filePath(QStringLiteral("bulk250-report.json"));
    const QString valJsonPath = m_dir.filePath(QStringLiteral("bulk250-val.json"));

    QList<QUuid> renameUuids;
    QList<QUuid> recreateUuids;
    QList<QUuid> skipUuids;
    {
        Database db;
        QVERIFY(db.setKey(m_key));
        auto* grpA = new Group();
        grpA->setUuid(QUuid::createUuid());
        grpA->setName(QStringLiteral("BulkLogins"));
        grpA->setParent(db.rootGroup());

        auto* grpB = new Group();
        grpB->setUuid(QUuid::createUuid());
        grpB->setName(QStringLiteral("BulkCards"));
        grpB->setParent(db.rootGroup());

        for (int i = 0; i < 120; ++i) {
            auto* e = new Entry();
            e->setUuid(QUuid::createUuid());
            e->setTitle(QStringLiteral("Bulk Login %1").arg(i));
            e->setUsername(QStringLiteral("user%1@example.test").arg(i));
            e->setPassword(kSentinelPw);
            e->attributes()->set(QStringLiteral("1p_hex_pin"), kSentinelPin, true);
            e->attributes()->set(QStringLiteral("1p_hex_sep"), QStringLiteral("---"), false);
            e->setGroup(grpA);
            renameUuids.append(e->uuid());
        }
        for (int i = 0; i < 125; ++i) {
            auto* e = new Entry();
            e->setUuid(QUuid::createUuid());
            e->setTitle(QStringLiteral("Bulk Card %1").arg(i));
            e->attributes()->set(QStringLiteral("1p_card_num"), kSentinelCard, true);
            e->attributes()->set(QStringLiteral("1p_cvv"), kSentinelPin, true);
            e->setGroup(grpB);
            recreateUuids.append(e->uuid());
        }
        for (int i = 0; i < 5; ++i) {
            auto* e = new Entry();
            e->setUuid(QUuid::createUuid());
            e->setTitle(QStringLiteral("Bulk Skip %1").arg(i));
            e->setPassword(kSentinelPw);
            e->setGroup(grpA);
            skipUuids.append(e->uuid());
        }
        QString err;
        QVERIFY2(db.saveAs(srcPath, Database::Atomic, {}, &err), qPrintable(err));
    }

    auto runCli = [&](const QStringList& args, int expectedExit) {
        QProcess proc;
        proc.start(exe, args);
        QVERIFY2(proc.waitForStarted(5000), qPrintable(proc.errorString()));
        proc.write("disposable\n");
        proc.closeWriteChannel();
        QVERIFY2(proc.waitForFinished(60000), "CLI command timed out");
        const QString stdOut = QString::fromUtf8(proc.readAllStandardOutput());
        const QString stdErr = QString::fromUtf8(proc.readAllStandardError());
        assertSecretFreeText(stdOut, {QStringLiteral("disposable")});
        assertSecretFreeText(stdErr, {QStringLiteral("disposable")});
        QVERIFY2(proc.exitCode() == expectedExit,
                 qPrintable(QStringLiteral("Expected exit %1, got %2 for %3. stderr=%4")
                                .arg(expectedExit)
                                .arg(proc.exitCode())
                                .arg(args.join(QLatin1Char(' ')), stdErr)));
    };

    // 1 invocation: scan entire 250-entry DB
    runCli({QStringLiteral("scan"), srcPath, QStringLiteral("--password-stdin"), QStringLiteral("-o"), scanJsonPath},
           0);
    assertOwnerOnly0600(scanJsonPath);
    QJsonObject scanObj;
    QVERIFY(Migration::readJsonObjectFile(scanJsonPath, scanObj));
    assertSecretFreeJson(scanObj);
    QCOMPARE(scanObj.value(QStringLiteral("summary")).toObject().value(QStringLiteral("candidate_entries")).toInt(),
             250);
    const QString fp =
        scanObj.value(QStringLiteral("database")).toObject().value(QStringLiteral("state_fingerprint")).toString();

    // Batch inspect via --uuids-file (20 entries in 1 call)
    QJsonArray sampleIds;
    for (int i = 0; i < 20; ++i) {
        sampleIds.append(Migration::formatUuid(recreateUuids.at(i)));
    }
    {
        QFile uf(uuidsPath);
        QVERIFY(uf.open(QIODevice::WriteOnly | QIODevice::Truncate));
        uf.write(QJsonDocument(sampleIds).toJson());
    }
    runCli({QStringLiteral("inspect"),
            srcPath,
            QStringLiteral("--password-stdin"),
            QStringLiteral("--uuids-file"),
            uuidsPath,
            QStringLiteral("-o"),
            inspectJsonPath},
           0);
    QJsonObject inspObj;
    QVERIFY(Migration::readJsonObjectFile(inspectJsonPath, inspObj));
    QCOMPARE(inspObj.value(QStringLiteral("inspected_count")).toInt(), 20);
    assertSecretFreeJson(inspObj);

    // Export templates schema
    runCli(
        {QStringLiteral("templates"), srcPath, QStringLiteral("--password-stdin"), QStringLiteral("-o"), tmplJsonPath},
        0);

    // Build compact bulk plan covering all 250 entries using mapping_presets + entry_uuids + renames
    QJsonArray renIdsJson;
    for (const QUuid& u : renameUuids) {
        renIdsJson.append(Migration::formatUuid(u));
    }
    QJsonArray recIdsJson;
    for (const QUuid& u : recreateUuids) {
        recIdsJson.append(Migration::formatUuid(u));
    }
    QJsonArray skipIdsJson;
    for (const QUuid& u : skipUuids) {
        skipIdsJson.append(Migration::formatUuid(u));
    }

    QJsonObject plan = buildPlanHeader(QStringLiteral("bulk-250-plan"), fp);
    plan.insert(
        QStringLiteral("mapping_presets"),
        QJsonObject{
            {QStringLiteral("card_bulk"),
             QJsonObject{{QStringLiteral("target_template_uuid"), QStringLiteral("builtin:credit-card")},
                         {QStringLiteral("field_mappings"),
                          QJsonArray{QJsonObject{{QStringLiteral("source"), QStringLiteral("1p_card_num")},
                                                 {QStringLiteral("destination"), QStringLiteral("Card Number")}},
                                     QJsonObject{{QStringLiteral("source"), QStringLiteral("1p_cvv")},
                                                 {QStringLiteral("destination"), QStringLiteral("CVV")}}}}}}});
    plan.insert(
        QStringLiteral("operations"),
        QJsonArray{QJsonObject{{QStringLiteral("op"), QStringLiteral("rename_field")},
                               {QStringLiteral("entry_uuids"), renIdsJson},
                               {QStringLiteral("renames"),
                                QJsonArray{QJsonObject{{QStringLiteral("from_field"), QStringLiteral("1p_hex_pin")},
                                                       {QStringLiteral("to_field"), QStringLiteral("PIN")}},
                                           QJsonObject{{QStringLiteral("from_field"), QStringLiteral("1p_hex_sep")},
                                                       {QStringLiteral("to_field"), QStringLiteral("Separator")}}}}},
                   QJsonObject{{QStringLiteral("op"), QStringLiteral("recreate_entry")},
                               {QStringLiteral("entry_uuids"), recIdsJson},
                               {QStringLiteral("mapping_preset"), QStringLiteral("card_bulk")}},
                   QJsonObject{{QStringLiteral("op"), QStringLiteral("skip")},
                               {QStringLiteral("entry_uuids"), skipIdsJson},
                               {QStringLiteral("reason"), QStringLiteral("Keep untouched")}}});
    QVERIFY(Migration::writeJsonFileAtomic0600(planPath, plan));

    // Preview, Apply (with --report), and Validate in single invocations
    runCli({QStringLiteral("preview"),
            srcPath,
            QStringLiteral("--password-stdin"),
            QStringLiteral("--plan"),
            planPath,
            QStringLiteral("-o"),
            prevJsonPath},
           0);
    runCli({QStringLiteral("apply"),
            srcPath,
            QStringLiteral("--password-stdin"),
            QStringLiteral("--plan"),
            planPath,
            QStringLiteral("-o"),
            outPath,
            QStringLiteral("--report"),
            reportJsonPath},
           0);
    assertOwnerOnly0600(outPath);
    assertOwnerOnly0600(reportJsonPath);

    QJsonObject repObj;
    QVERIFY(Migration::readJsonObjectFile(reportJsonPath, repObj));
    QCOMPARE(repObj.value(QStringLiteral("committed")).toBool(), true);
    QCOMPARE(repObj.value(QStringLiteral("summary")).toObject().value(QStringLiteral("rename_field_applied")).toInt(),
             240);
    QCOMPARE(repObj.value(QStringLiteral("summary")).toObject().value(QStringLiteral("recreate_entry_applied")).toInt(),
             125);
    QCOMPARE(repObj.value(QStringLiteral("summary")).toObject().value(QStringLiteral("skip_count")).toInt(), 5);
    assertSecretFreeJson(repObj);

    // Aborted apply via CLI must NOT create --report or output .kdbx
    const QString abortOut = m_dir.filePath(QStringLiteral("cli-aborted.kdbx"));
    const QString abortRep = m_dir.filePath(QStringLiteral("cli-aborted-report.json"));
    runCli({QStringLiteral("apply"),
            outPath,
            QStringLiteral("--password-stdin"),
            QStringLiteral("--plan"),
            planPath,
            QStringLiteral("-o"),
            abortOut,
            QStringLiteral("--report"),
            abortRep},
           1);
    QVERIFY(!QFileInfo::exists(abortOut));
    QVERIFY(!QFileInfo::exists(abortRep));

    // Validate full 250-entry migration via CLI
    runCli({QStringLiteral("validate"),
            QStringLiteral("--source"),
            srcPath,
            QStringLiteral("--target"),
            outPath,
            QStringLiteral("--password-stdin"),
            QStringLiteral("--plan"),
            planPath,
            QStringLiteral("-o"),
            valJsonPath},
           0);
    assertOwnerOnly0600(valJsonPath);
}

#include "TestMigration.moc"
