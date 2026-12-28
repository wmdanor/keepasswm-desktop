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

#include "core/AutoTypeAssociations.h"
#include "core/Clock.h"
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

#include <QDir>
#include <QFile>
#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>
#include <QJsonParseError>
#include <QMap>
#include <QScopedPointer>
#include <QSet>
#include <QTest>
#include <QUuid>

#include <algorithm>
#include <map>
#include <memory>
#include <utility>

namespace
{
    // Fixed root group UUID shared across synthetic databases so Merger aligns root groups cleanly.
    const QUuid FIXED_ROOT_UUID = QUuid::fromRfc4122(QByteArray::fromHex("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"));
    const QDateTime FIXED_ROOT_TIME = QDateTime::fromSecsSinceEpoch(1700000000, Qt::UTC);

    QString findCasesDir()
    {
#ifdef KEEPASSWM_CORE_CASES_DIR
        const QString configured = QStringLiteral(KEEPASSWM_CORE_CASES_DIR);
        if (QDir(configured).exists()) {
            return configured;
        }
#endif
        QDir dir(QCoreApplication::applicationDirPath());
        for (int depth = 0; depth < 8; ++depth) {
            const QString candidate = dir.filePath(QStringLiteral("build/keepasswm-core/src/cases/merge"));
            if (QDir(candidate).exists()) {
                return candidate;
            }
            if (!dir.cdUp()) {
                break;
            }
        }
        return {};
    }

    QJsonObject loadJsonObject(const QString& filePath, QString& errorOut)
    {
        QFile fh(filePath);
        if (!fh.open(QIODevice::ReadOnly)) {
            errorOut = QStringLiteral("Failed to open %1: %2").arg(filePath, fh.errorString());
            return {};
        }
        QJsonParseError parseError;
        const QJsonDocument doc = QJsonDocument::fromJson(fh.readAll(), &parseError);
        if (parseError.error != QJsonParseError::NoError || !doc.isObject()) {
            errorOut = QStringLiteral("Failed to parse JSON %1: %2").arg(filePath, parseError.errorString());
            return {};
        }
        return doc.object();
    }

    QUuid parseUuidHex(const QString& hex32)
    {
        const QByteArray raw = QByteArray::fromHex(hex32.toLatin1());
        Q_ASSERT(raw.size() == 16);
        return QUuid::fromRfc4122(raw);
    }

    QString formatUuidHex(const QUuid& uuid)
    {
        return QString::fromLatin1(uuid.toRfc4122().toHex());
    }

    QString formatDigestHex(const Entry* entry)
    {
        return QString::fromLatin1(Merger::entryContentDigest(entry).toHex());
    }

    qint64 toUnixUtcSeconds(const QDateTime& dt)
    {
        return Clock::serialized(dt).toUTC().toSecsSinceEpoch();
    }

    QDateTime fromUnixUtcSeconds(qint64 secs)
    {
        return QDateTime::fromSecsSinceEpoch(secs, Qt::UTC);
    }

    Entry*
    buildEntryFromContent(const QString& entryIdHex, const QJsonObject& content, qint64 modTimeUnix, bool hasModTime)
    {
        auto* entry = new Entry();
        entry->setUpdateTimeinfo(false);
        entry->setUuid(parseUuidHex(entryIdHex));

        QSet<QString> protectedKeys;
        const QJsonArray protArr = content.value(QStringLiteral("protected_strings")).toArray();
        for (const QJsonValue& v : protArr) {
            protectedKeys.insert(v.toString());
        }

        auto setStdAttr = [&](const QString& attrKey, const QString& jsonKey) {
            const bool isProt = protectedKeys.contains(attrKey);
            if (content.contains(jsonKey) || isProt) {
                entry->attributes()->set(attrKey, content.value(jsonKey).toString(), isProt);
            }
        };
        setStdAttr(EntryAttributes::TitleKey, QStringLiteral("title"));
        setStdAttr(EntryAttributes::UserNameKey, QStringLiteral("username"));
        setStdAttr(EntryAttributes::PasswordKey, QStringLiteral("password"));
        setStdAttr(EntryAttributes::URLKey, QStringLiteral("url"));
        setStdAttr(EntryAttributes::NotesKey, QStringLiteral("notes"));

        const QJsonObject customStrings = content.value(QStringLiteral("custom_strings")).toObject();
        for (auto it = customStrings.constBegin(); it != customStrings.constEnd(); ++it) {
            entry->attributes()->set(it.key(), it.value().toString(), protectedKeys.contains(it.key()));
        }

        const QJsonObject binaries = content.value(QStringLiteral("binaries")).toObject();
        for (auto it = binaries.constBegin(); it != binaries.constEnd(); ++it) {
            const auto decoded = QByteArray::fromBase64Encoding(it.value().toString().toLatin1());
            Q_ASSERT(decoded.decodingStatus == QByteArray::Base64DecodingStatus::Ok);
            entry->attachments()->set(it.key(), decoded.decoded);
        }

        const QJsonArray tagsArr = content.value(QStringLiteral("tags")).toArray();
        if (!tagsArr.isEmpty()) {
            QStringList tags;
            tags.reserve(tagsArr.size());
            for (const QJsonValue& v : tagsArr) {
                tags.append(v.toString());
            }
            entry->setTags(tags.join(QStringLiteral(",")));
        }

        if (content.contains(QStringLiteral("override_url"))) {
            entry->setOverrideUrl(content.value(QStringLiteral("override_url")).toString());
        }

        TimeInfo ti = entry->timeInfo();
        const bool expires = content.value(QStringLiteral("expires")).toBool(false);
        ti.setExpires(expires);
        if (content.contains(QStringLiteral("expiry_time"))) {
            ti.setExpiryTime(fromUnixUtcSeconds(content.value(QStringLiteral("expiry_time")).toInteger()));
        }
        if (hasModTime) {
            const QDateTime modDt = fromUnixUtcSeconds(modTimeUnix);
            ti.setCreationTime(modDt);
            ti.setLastModificationTime(modDt);
            ti.setLastAccessTime(modDt);
            ti.setLocationChanged(modDt);
        }
        entry->setTimeInfo(ti);

        const int iconId = static_cast<int>(content.value(QStringLiteral("icon_id")).toInteger(0));
        entry->setIcon(iconId);
        const QString customIconHex = content.value(QStringLiteral("custom_icon_uuid")).toString();
        if (!customIconHex.isEmpty()) {
            const QUuid customIconUuid = parseUuidHex(customIconHex);
            if (!customIconUuid.isNull()) {
                entry->setIcon(customIconUuid);
            }
        }

        if (content.contains(QStringLiteral("foreground_color"))) {
            entry->setForegroundColor(content.value(QStringLiteral("foreground_color")).toString());
        }
        if (content.contains(QStringLiteral("background_color"))) {
            entry->setBackgroundColor(content.value(QStringLiteral("background_color")).toString());
        }

        if (content.contains(QStringLiteral("auto_type"))) {
            const QJsonObject at = content.value(QStringLiteral("auto_type")).toObject();
            entry->setAutoTypeEnabled(at.value(QStringLiteral("enabled")).toBool(true));
            entry->setAutoTypeObfuscation(static_cast<int>(at.value(QStringLiteral("obfuscation")).toInteger(0)));
            entry->setDefaultAutoTypeSequence(at.value(QStringLiteral("default_sequence")).toString());
            const QJsonArray assocs = at.value(QStringLiteral("associations")).toArray();
            for (const QJsonValue& aVal : assocs) {
                const QJsonObject aObj = aVal.toObject();
                entry->autoTypeAssociations()->add({aObj.value(QStringLiteral("window")).toString(),
                                                    aObj.value(QStringLiteral("sequence")).toString()});
            }
        }

        const QJsonObject customData = content.value(QStringLiteral("custom_data")).toObject();
        for (auto it = customData.constBegin(); it != customData.constEnd(); ++it) {
            entry->customData()->setLoadedItem(it.key(), {it.value().toString(), {}});
        }

        if (content.contains(QStringLiteral("exclude_from_reports"))) {
            entry->setExcludeFromReports(content.value(QStringLiteral("exclude_from_reports")).toBool(false));
        }

        return entry;
    }

    std::unique_ptr<Database> buildDatabase(const QJsonObject& limits,
                                            const QList<QPair<QString, QJsonObject>>& sideEntries,
                                            const QJsonArray& deletedArr)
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

        db->metadata()->setHistoryMaxItems(
            static_cast<int>(limits.value(QStringLiteral("history_max_items")).toInteger(-1)));
        db->metadata()->setHistoryMaxSize(
            static_cast<int>(limits.value(QStringLiteral("history_max_size")).toInteger(-1)));

        for (const auto& pair : sideEntries) {
            const QString& entryId = pair.first;
            const QJsonObject& sideObj = pair.second;
            const QJsonObject curObj = sideObj.value(QStringLiteral("current")).toObject();

            Entry* entry = buildEntryFromContent(entryId,
                                                 curObj.value(QStringLiteral("content")).toObject(),
                                                 curObj.value(QStringLiteral("time")).toInteger(),
                                                 true);

            const QJsonArray histArr = sideObj.value(QStringLiteral("history")).toArray();
            for (const QJsonValue& hVal : histArr) {
                const QJsonObject hObj = hVal.toObject();
                Entry* histEntry = buildEntryFromContent(entryId,
                                                         hObj.value(QStringLiteral("content")).toObject(),
                                                         hObj.value(QStringLiteral("time")).toInteger(),
                                                         true);
                entry->addHistoryItem(histEntry);
            }
            entry->setGroup(db->rootGroup());
        }

        for (const QJsonValue& dVal : deletedArr) {
            const QJsonObject dObj = dVal.toObject();
            DeletedObject del;
            del.uuid = parseUuidHex(dObj.value(QStringLiteral("id")).toString());
            del.deletionTime = fromUnixUtcSeconds(dObj.value(QStringLiteral("time")).toInteger());
            db->addDeletedObject(del);
        }

        return db;
    }

    std::unique_ptr<Database> cloneDatabase(const Database* src)
    {
        auto copy = std::make_unique<Database>();
        copy->rootGroup()->setUpdateTimeinfo(false);
        copy->rootGroup()->setUuid(src->rootGroup()->uuid());
        copy->rootGroup()->setName(src->rootGroup()->name());
        copy->rootGroup()->setMergeMode(src->rootGroup()->mergeMode());
        copy->rootGroup()->setTimeInfo(src->rootGroup()->timeInfo());
        copy->metadata()->setHistoryMaxItems(src->metadata()->historyMaxItems());
        copy->metadata()->setHistoryMaxSize(src->metadata()->historyMaxSize());

        for (const Entry* e : src->rootGroup()->entries()) {
            Entry* cloned = e->clone(Entry::CloneIncludeHistory);
            cloned->setUpdateTimeinfo(false);
            cloned->setGroup(copy->rootGroup());
        }
        copy->setDeletedObjects(src->deletedObjects());
        return copy;
    }

    struct RevPair
    {
        qint64 time = 0;
        QString digest;

        bool operator==(const RevPair& other) const
        {
            return time == other.time && digest == other.digest;
        }
    };

    QStringList compareDatabaseToExpected(const Database* actual,
                                          const QJsonObject& expectedLimits,
                                          const QJsonArray& expectedEntries,
                                          const QJsonArray& expectedDeleted)
    {
        QStringList diffs;

        const int expMaxItems = static_cast<int>(expectedLimits.value(QStringLiteral("history_max_items")).toInteger());
        const int expMaxSize = static_cast<int>(expectedLimits.value(QStringLiteral("history_max_size")).toInteger());
        if (actual->metadata()->historyMaxItems() != expMaxItems
            || actual->metadata()->historyMaxSize() != expMaxSize) {
            diffs.append(QStringLiteral("effective_limits mismatch: expected (%1, %2), actual (%3, %4)")
                             .arg(expMaxItems)
                             .arg(expMaxSize)
                             .arg(actual->metadata()->historyMaxItems())
                             .arg(actual->metadata()->historyMaxSize()));
        }

        QList<Entry*> actualEntries = actual->rootGroup()->entriesRecursive(false);
        std::sort(actualEntries.begin(), actualEntries.end(), [](const Entry* a, const Entry* b) {
            return formatUuidHex(a->uuid()) < formatUuidHex(b->uuid());
        });

        QStringList actualIds;
        for (const Entry* e : actualEntries) {
            actualIds.append(formatUuidHex(e->uuid()));
        }

        QList<QJsonObject> sortedExpectedEntries;
        for (const QJsonValue& v : expectedEntries) {
            sortedExpectedEntries.append(v.toObject());
        }
        std::sort(
            sortedExpectedEntries.begin(), sortedExpectedEntries.end(), [](const QJsonObject& a, const QJsonObject& b) {
                return a.value(QStringLiteral("id")).toString() < b.value(QStringLiteral("id")).toString();
            });

        QStringList expectedIds;
        for (const QJsonObject& e : sortedExpectedEntries) {
            expectedIds.append(e.value(QStringLiteral("id")).toString());
        }

        if (actualIds != expectedIds) {
            diffs.append(QStringLiteral("live entry IDs mismatch: expected [%1], actual [%2]")
                             .arg(expectedIds.join(QStringLiteral(",")), actualIds.join(QStringLiteral(","))));
        } else {
            for (int i = 0; i < sortedExpectedEntries.size(); ++i) {
                const QJsonObject& exp = sortedExpectedEntries.at(i);
                const Entry* act = actualEntries.at(i);
                const QString id = exp.value(QStringLiteral("id")).toString();

                const QJsonObject expCur = exp.value(QStringLiteral("current")).toObject();
                const qint64 expCurTime = expCur.value(QStringLiteral("time")).toInteger();
                const QString expCurDigest = expCur.value(QStringLiteral("digest")).toString();
                const qint64 actCurTime = toUnixUtcSeconds(act->timeInfo().lastModificationTime());
                const QString actCurDigest = formatDigestHex(act);

                if (actCurTime != expCurTime || actCurDigest != expCurDigest) {
                    diffs.append(QStringLiteral("entry %1 current mismatch: expected (t=%2, d=%3), actual (t=%4, d=%5)")
                                     .arg(id)
                                     .arg(expCurTime)
                                     .arg(expCurDigest.left(8))
                                     .arg(actCurTime)
                                     .arg(actCurDigest.left(8)));
                }

                QList<RevPair> actHistory;
                for (const Entry* h : act->historyItems()) {
                    actHistory.append({toUnixUtcSeconds(h->timeInfo().lastModificationTime()), formatDigestHex(h)});
                }
                QList<RevPair> expHistory;
                const QJsonArray expHistArr = exp.value(QStringLiteral("history")).toArray();
                for (const QJsonValue& hv : expHistArr) {
                    const QJsonObject ho = hv.toObject();
                    expHistory.append(
                        {ho.value(QStringLiteral("time")).toInteger(), ho.value(QStringLiteral("digest")).toString()});
                }

                if (actHistory != expHistory) {
                    auto fmtHist = [](const QList<RevPair>& list) {
                        QStringList parts;
                        for (const auto& r : list) {
                            parts.append(QStringLiteral("(%1,%2)").arg(r.time).arg(r.digest.left(8)));
                        }
                        return parts.join(QStringLiteral(", "));
                    };
                    diffs.append(QStringLiteral("entry %1 history mismatch: expected [%2], actual [%3]")
                                     .arg(id, fmtHist(expHistory), fmtHist(actHistory)));
                }
            }
        }

        struct DelPair
        {
            QString id;
            qint64 time = 0;
            bool operator==(const DelPair& o) const
            {
                return id == o.id && time == o.time;
            }
            bool operator<(const DelPair& o) const
            {
                return id != o.id ? id < o.id : time < o.time;
            }
        };

        QList<DelPair> actDeleted;
        for (const auto& d : actual->deletedObjects()) {
            actDeleted.append({formatUuidHex(d.uuid), toUnixUtcSeconds(d.deletionTime)});
        }
        std::sort(actDeleted.begin(), actDeleted.end());

        QList<DelPair> expDeleted;
        for (const QJsonValue& dv : expectedDeleted) {
            const QJsonObject dobj = dv.toObject();
            expDeleted.append(
                {dobj.value(QStringLiteral("id")).toString(), dobj.value(QStringLiteral("time")).toInteger()});
        }
        std::sort(expDeleted.begin(), expDeleted.end());

        if (actDeleted != expDeleted) {
            auto fmtDel = [](const QList<DelPair>& list) {
                QStringList parts;
                for (const auto& d : list) {
                    parts.append(QStringLiteral("(%1,%2)").arg(d.id, QString::number(d.time)));
                }
                return parts.join(QStringLiteral(", "));
            };
            diffs.append(QStringLiteral("deleted mismatch: expected [%1], actual [%2]")
                             .arg(fmtDel(expDeleted), fmtDel(actDeleted)));
        }

        return diffs;
    }

    QString databaseStateSignature(const Database* db)
    {
        QStringList parts;
        parts.append(QStringLiteral("limits=(%1,%2)")
                         .arg(db->metadata()->historyMaxItems())
                         .arg(db->metadata()->historyMaxSize()));

        QList<Entry*> entries = db->rootGroup()->entriesRecursive(false);
        std::sort(entries.begin(), entries.end(), [](const Entry* a, const Entry* b) {
            return formatUuidHex(a->uuid()) < formatUuidHex(b->uuid());
        });
        for (const Entry* e : entries) {
            QStringList hist;
            for (const Entry* h : e->historyItems()) {
                hist.append(QStringLiteral("%1:%2")
                                .arg(toUnixUtcSeconds(h->timeInfo().lastModificationTime()))
                                .arg(formatDigestHex(h)));
            }
            parts.append(QStringLiteral("E:%1=%2:%3[%4]")
                             .arg(formatUuidHex(e->uuid()))
                             .arg(toUnixUtcSeconds(e->timeInfo().lastModificationTime()))
                             .arg(formatDigestHex(e), hist.join(QStringLiteral(","))));
        }

        QList<DeletedObject> dels = db->deletedObjects();
        std::sort(dels.begin(), dels.end(), [](const DeletedObject& a, const DeletedObject& b) {
            return formatUuidHex(a.uuid) < formatUuidHex(b.uuid);
        });
        for (const auto& d : dels) {
            parts.append(QStringLiteral("D:%1=%2").arg(formatUuidHex(d.uuid)).arg(toUnixUtcSeconds(d.deletionTime)));
        }
        return parts.join(QStringLiteral("|"));
    }
} // namespace

class TestSharedMergeCases : public QObject
{
    Q_OBJECT

private slots:
    void initTestCase();
    void cleanupTestCase();
    void testCorpusDiscovery();
    void testFingerprintVectors();
    void testTwoDeviceCases();
    void testThreeDeviceCases();
    void testBadInputCases();
    void testMinTimeClampBoundAndOneSidedNormalization();

private:
    QString m_casesDir;
    MockClock* m_clock = nullptr;
};

void TestSharedMergeCases::initTestCase()
{
    QVERIFY(Crypto::init());
    QLocale::setDefault(QLocale::c());
    m_clock = new MockClock(2026, 12, 27, 0, 0, 0);
    MockClock::setup(m_clock);
    m_casesDir = findCasesDir();
    QVERIFY2(!m_casesDir.isEmpty(), "Could not locate keepasswm-core/cases/merge directory.");
}

void TestSharedMergeCases::cleanupTestCase()
{
    MockClock::teardown();
    m_clock = nullptr;
}

void TestSharedMergeCases::testCorpusDiscovery()
{
    const QStringList files = QDir(m_casesDir).entryList({QStringLiteral("*.json")}, QDir::Files, QDir::Name);
    QVERIFY2(files.size() >= 36,
             qPrintable(QStringLiteral("Expected >= 36 shared JSON files, got %1").arg(files.size())));

    int fingerprints = 0;
    int twoDevice = 0;
    int threeDevice = 0;
    int badInput = 0;

    for (const QString& name : files) {
        QString err;
        const QJsonObject obj = loadJsonObject(QDir(m_casesDir).filePath(name), err);
        QVERIFY2(err.isEmpty(), qPrintable(err));
        const QString kind = obj.value(QStringLiteral("kind")).toString();
        if (kind == QStringLiteral("fingerprints")) {
            ++fingerprints;
        } else if (kind == QStringLiteral("two_device")) {
            ++twoDevice;
        } else if (kind == QStringLiteral("three_device")) {
            ++threeDevice;
        } else if (kind == QStringLiteral("bad_input")) {
            ++badInput;
        } else {
            QFAIL(qPrintable(QStringLiteral("Unrecognized case kind '%1' in %2").arg(kind, name)));
        }
    }

    QCOMPARE(fingerprints, 1);
    QVERIFY2(twoDevice >= 32, qPrintable(QStringLiteral("Expected >= 32 two_device cases, got %1").arg(twoDevice)));
    QVERIFY2(threeDevice >= 2, qPrintable(QStringLiteral("Expected >= 2 three_device cases, got %1").arg(threeDevice)));
    QVERIFY2(badInput >= 1, qPrintable(QStringLiteral("Expected >= 1 bad_input cases, got %1").arg(badInput)));
}

void TestSharedMergeCases::testFingerprintVectors()
{
    QCOMPARE(Merger::entryContentSize(nullptr), quint64(0));

    QString err;
    const QJsonObject fp = loadJsonObject(QDir(m_casesDir).filePath(QStringLiteral("fingerprints.json")), err);
    QVERIFY2(err.isEmpty(), qPrintable(err));
    const QJsonArray vectors = fp.value(QStringLiteral("vectors")).toArray();
    QVERIFY2(vectors.size() >= 9,
             qPrintable(QStringLiteral("Expected >= 9 fingerprint vectors, got %1").arg(vectors.size())));

    QStringList failures;
    int digestPassed = 0;
    int sizePassed = 0;
    for (const QJsonValue& v : vectors) {
        const QJsonObject vec = v.toObject();
        const QString id = vec.value(QStringLiteral("id")).toString();
        const QString entryId = vec.value(QStringLiteral("entry_id")).toString();
        const QString expectedDigest = vec.value(QStringLiteral("expected_digest")).toString();
        const quint64 expectedSize = static_cast<quint64>(vec.value(QStringLiteral("expected_size")).toInteger());

        QScopedPointer<Entry> entry(
            buildEntryFromContent(entryId, vec.value(QStringLiteral("content")).toObject(), 0, false));
        const QString actualDigest = formatDigestHex(entry.data());
        const quint64 actualSize = Merger::entryContentSize(entry.data());

        if (actualDigest == expectedDigest) {
            ++digestPassed;
        } else {
            failures.append(QStringLiteral("DIGEST %1: expected %2, actual %3").arg(id, expectedDigest, actualDigest));
        }

        if (actualSize == expectedSize) {
            ++sizePassed;
        } else {
            failures.append(
                QStringLiteral("SIZE %1: expected %2, actual %3").arg(id).arg(expectedSize).arg(actualSize));
        }
    }

    qInfo().noquote() << QStringLiteral("Fingerprints summary: %1/%2 digest PASS, %3/%4 size PASS")
                             .arg(digestPassed)
                             .arg(vectors.size())
                             .arg(sizePassed)
                             .arg(vectors.size());
    QVERIFY2(failures.isEmpty(), qPrintable(failures.join(QStringLiteral("\n"))));
    QCOMPARE(digestPassed, vectors.size());
    QCOMPARE(sizePassed, vectors.size());
}

void TestSharedMergeCases::testTwoDeviceCases()
{
    const QStringList files = QDir(m_casesDir).entryList({QStringLiteral("*.json")}, QDir::Files, QDir::Name);
    QStringList failures;
    int passed = 0;
    int total = 0;

    for (const QString& name : files) {
        if (name == QStringLiteral("fingerprints.json")) {
            continue;
        }
        QString err;
        const QJsonObject doc = loadJsonObject(QDir(m_casesDir).filePath(name), err);
        QVERIFY2(err.isEmpty(), qPrintable(err));
        if (doc.value(QStringLiteral("kind")).toString() != QStringLiteral("two_device")) {
            continue;
        }
        ++total;

        const QString caseId = doc.value(QStringLiteral("id")).toString();
        const QJsonObject input = doc.value(QStringLiteral("input")).toObject();
        const QJsonObject expected = doc.value(QStringLiteral("expected")).toObject();

        QList<QPair<QString, QJsonObject>> localEntries;
        QList<QPair<QString, QJsonObject>> remoteEntries;
        const QJsonArray entriesArr = input.value(QStringLiteral("entries")).toArray();
        for (const QJsonValue& ev : entriesArr) {
            const QJsonObject eo = ev.toObject();
            const QString id = eo.value(QStringLiteral("id")).toString();
            if (eo.value(QStringLiteral("local")).isObject()) {
                localEntries.append({id, eo.value(QStringLiteral("local")).toObject()});
            }
            if (eo.value(QStringLiteral("remote")).isObject()) {
                remoteEntries.append({id, eo.value(QStringLiteral("remote")).toObject()});
            }
        }

        const QJsonObject limitsLocal = input.value(QStringLiteral("limits_local")).toObject();
        const QJsonObject limitsRemote = input.value(QStringLiteral("limits_remote")).toObject();
        const QJsonArray delLocal = input.value(QStringLiteral("deleted_local")).toArray();
        const QJsonArray delRemote = input.value(QStringLiteral("deleted_remote")).toArray();

        QStringList diffs;

        // 1. Forward merge: remote -> local
        auto localDb = buildDatabase(limitsLocal, localEntries, delLocal);
        auto remoteDb = buildDatabase(limitsRemote, remoteEntries, delRemote);
        const auto shadowPre = MergeShadowCheck::capturePreMerge(localDb.get(), remoteDb.get());
        {
            Merger merger(remoteDb.get(), localDb.get());
            merger.setSyncMerge(true);
            merger.merge();
            if (merger.hasError()) {
                diffs.append(QStringLiteral("forward merge error: %1").arg(merger.lastError()));
            }
        }
        diffs.append(compareDatabaseToExpected(localDb.get(),
                                               expected.value(QStringLiteral("effective_limits")).toObject(),
                                               expected.value(QStringLiteral("entries")).toArray(),
                                               expected.value(QStringLiteral("deleted")).toArray()));

        // 2. Reverse merge (symmetry): local -> remote
        auto localDb2 = buildDatabase(limitsLocal, localEntries, delLocal);
        auto remoteDb2 = buildDatabase(limitsRemote, remoteEntries, delRemote);
        {
            Merger merger(localDb2.get(), remoteDb2.get());
            merger.setSyncMerge(true);
            merger.merge();
            if (merger.hasError()) {
                diffs.append(QStringLiteral("reverse merge error: %1").arg(merger.lastError()));
            }
        }
        const QString sigAB = databaseStateSignature(localDb.get());
        const QString sigBA = databaseStateSignature(remoteDb2.get());
        if (sigAB != sigBA) {
            diffs.append(QStringLiteral("symmetry mismatch: merge(A,B) != merge(B,A)"));
        }

        // 2b. Verify Rust merge.plan v1 directly via KeepasswmCore and via MergeShadowCheck against C++ post-merge DBs.
        {
            auto stripSideContent = [](const QJsonValue& sideVal) -> QJsonValue {
                if (!sideVal.isObject()) {
                    return QJsonValue::Null;
                }
                const QJsonObject side = sideVal.toObject();
                auto stripRev = [](const QJsonObject& rev) {
                    QJsonObject out;
                    out.insert(QStringLiteral("time"), rev.value(QStringLiteral("time")));
                    out.insert(QStringLiteral("digest"), rev.value(QStringLiteral("digest")));
                    out.insert(QStringLiteral("size"), rev.value(QStringLiteral("size")));
                    return out;
                };
                QJsonObject outSide;
                outSide.insert(QStringLiteral("current"), stripRev(side.value(QStringLiteral("current")).toObject()));
                QJsonArray histOut;
                for (const QJsonValue& hv : side.value(QStringLiteral("history")).toArray()) {
                    histOut.append(stripRev(hv.toObject()));
                }
                outSide.insert(QStringLiteral("history"), histOut);
                return outSide;
            };

            QJsonArray rustEntries;
            for (const QJsonValue& ev : entriesArr) {
                const QJsonObject eo = ev.toObject();
                QJsonObject re;
                re.insert(QStringLiteral("id"), eo.value(QStringLiteral("id")));
                re.insert(QStringLiteral("local"), stripSideContent(eo.value(QStringLiteral("local"))));
                re.insert(QStringLiteral("remote"), stripSideContent(eo.value(QStringLiteral("remote"))));
                rustEntries.append(re);
            }
            QJsonObject rustInput;
            rustInput.insert(QStringLiteral("limits_local"), limitsLocal);
            rustInput.insert(QStringLiteral("limits_remote"), limitsRemote);
            rustInput.insert(QStringLiteral("entries"), rustEntries);
            rustInput.insert(QStringLiteral("deleted_local"), delLocal);
            rustInput.insert(QStringLiteral("deleted_remote"), delRemote);

            const auto rustRes =
                KeepasswmCore::callJson(QStringLiteral("merge.plan"), KeepasswmCore::MergePlanRulesVersion, rustInput);
            if (!rustRes.ok()) {
                diffs.append(QStringLiteral("Rust merge.plan failed with status %1")
                                 .arg(KeepasswmCore::statusName(rustRes.status)));
            } else if (rustRes.output != expected) {
                diffs.append(QStringLiteral("Rust merge.plan output differed from shared case expected output"));
            }

            const auto shadowRes = MergeShadowCheck::runShadowCheck(shadowPre, localDb.get(), remoteDb2.get());
            if (!shadowRes.matched) {
                QStringList cats;
                for (auto it = shadowRes.categoryCounts.constBegin(); it != shadowRes.categoryCounts.constEnd(); ++it) {
                    cats.append(QStringLiteral("%1=%2").arg(it.key()).arg(it.value()));
                }
                diffs.append(QStringLiteral("MergeShadowCheck mismatch: %1").arg(cats.join(QStringLiteral(", "))));
            }
            const quint64 expectedTrimmed =
                static_cast<quint64>(expected.value(QStringLiteral("losing_edits_trimmed")).toInteger(0));
            if (shadowRes.losingEditsTrimmed != expectedTrimmed) {
                diffs.append(QStringLiteral("losing_edits_trimmed mismatch: expected %1, actual %2")
                                 .arg(expectedTrimmed)
                                 .arg(shadowRes.losingEditsTrimmed));
            }
        }

        // 3. Settles: merging result again with A or B changes nothing.
        {
            auto origA = buildDatabase(limitsLocal, localEntries, delLocal);
            auto settledA = cloneDatabase(localDb.get());
            const QString beforeA = databaseStateSignature(settledA.get());
            Merger settleA(origA.get(), settledA.get());
            settleA.setSyncMerge(true);
            settleA.merge();
            if (settleA.hasError()) {
                diffs.append(QStringLiteral("settleA merge error: %1").arg(settleA.lastError()));
            }
            if (databaseStateSignature(settledA.get()) != beforeA) {
                diffs.append(QStringLiteral("settles mismatch: merge(R, A) mutated state"));
            }

            auto origB = buildDatabase(limitsRemote, remoteEntries, delRemote);
            auto settledB = cloneDatabase(localDb.get());
            const QString beforeB = databaseStateSignature(settledB.get());
            Merger settleB(origB.get(), settledB.get());
            settleB.setSyncMerge(true);
            settleB.merge();
            if (settleB.hasError()) {
                diffs.append(QStringLiteral("settleB merge error: %1").arg(settleB.lastError()));
            }
            if (databaseStateSignature(settledB.get()) != beforeB) {
                diffs.append(QStringLiteral("settles mismatch: merge(R, B) mutated state"));
            }
        }

        if (diffs.isEmpty()) {
            ++passed;
        } else {
            qInfo().noquote()
                << QStringLiteral("FAIL two_device %1:\n  - %2").arg(caseId, diffs.join(QStringLiteral("\n  - ")));
            failures.append(QStringLiteral("%1: %2").arg(caseId, diffs.join(QStringLiteral("; "))));
        }
    }

    qInfo().noquote() << QStringLiteral("Two-device summary: %1/%2 PASS").arg(passed).arg(total);
    QVERIFY2(failures.isEmpty(), qPrintable(failures.join(QStringLiteral("\n"))));
    QCOMPARE(passed, total);
}

void TestSharedMergeCases::testThreeDeviceCases()
{
    const QStringList files = QDir(m_casesDir).entryList({QStringLiteral("*.json")}, QDir::Files, QDir::Name);
    QStringList failures;
    int passed = 0;
    int total = 0;

    for (const QString& name : files) {
        if (name == QStringLiteral("fingerprints.json")) {
            continue;
        }
        QString err;
        const QJsonObject doc = loadJsonObject(QDir(m_casesDir).filePath(name), err);
        QVERIFY2(err.isEmpty(), qPrintable(err));
        if (doc.value(QStringLiteral("kind")).toString() != QStringLiteral("three_device")) {
            continue;
        }
        ++total;

        const QString caseId = doc.value(QStringLiteral("id")).toString();
        const QJsonObject devicesObj = doc.value(QStringLiteral("devices")).toObject();
        const QJsonArray ordersArr = doc.value(QStringLiteral("orders")).toArray();

        auto buildDevice = [&](const QString& devName) {
            const QJsonObject dev = devicesObj.value(devName).toObject();
            QList<QPair<QString, QJsonObject>> entries;
            const QJsonArray entriesArr = dev.value(QStringLiteral("entries")).toArray();
            for (const QJsonValue& ev : entriesArr) {
                const QJsonObject eo = ev.toObject();
                entries.append({eo.value(QStringLiteral("id")).toString(), eo});
            }
            return buildDatabase(dev.value(QStringLiteral("limits")).toObject(),
                                 entries,
                                 dev.value(QStringLiteral("deleted")).toArray());
        };

        QStringList diffs;
        for (const QJsonValue& ordVal : ordersArr) {
            const QJsonObject ord = ordVal.toObject();
            const QString ordName = ord.value(QStringLiteral("name")).toString();

            std::map<QString, std::unique_ptr<Database>> dbs;
            for (auto it = devicesObj.constBegin(); it != devicesObj.constEnd(); ++it) {
                dbs.emplace(it.key(), buildDevice(it.key()));
            }

            const QJsonArray steps = ord.value(QStringLiteral("steps")).toArray();
            for (const QJsonValue& stepVal : steps) {
                const QJsonArray pair = stepVal.toArray();
                const QString left = pair.at(0).toString();
                const QString right = pair.at(1).toString();
                // Two-way sync: snapshot right into left, then left into right.
                auto rightSnapshot = cloneDatabase(dbs.at(right).get());
                {
                    Merger m1(rightSnapshot.get(), dbs.at(left).get());
                    m1.setSyncMerge(true);
                    m1.merge();
                    if (m1.hasError()) {
                        diffs.append(QStringLiteral("order %1 m1 error: %2").arg(ordName, m1.lastError()));
                    }
                }
                auto leftSnapshot = cloneDatabase(dbs.at(left).get());
                {
                    Merger m2(leftSnapshot.get(), dbs.at(right).get());
                    m2.setSyncMerge(true);
                    m2.merge();
                    if (m2.hasError()) {
                        diffs.append(QStringLiteral("order %1 m2 error: %2").arg(ordName, m2.lastError()));
                    }
                }
            }

            const QJsonObject expFinal = ord.value(QStringLiteral("expected_final")).toObject();
            const QJsonObject expLimits = expFinal.value(QStringLiteral("effective_limits")).toObject();
            const QJsonArray expEntries = expFinal.value(QStringLiteral("entries")).toArray();
            const QJsonArray expDeleted = expFinal.value(QStringLiteral("deleted")).toArray();

            QString firstSig;
            for (const auto& kv : dbs) {
                const QString& devName = kv.first;
                const Database* devDb = kv.second.get();
                const QString sig = databaseStateSignature(devDb);
                if (firstSig.isEmpty()) {
                    firstSig = sig;
                } else if (sig != firstSig) {
                    diffs.append(
                        QStringLiteral("order %1: devices did not converge (%2 differs)").arg(ordName, devName));
                }
                const QStringList devDiffs = compareDatabaseToExpected(devDb, expLimits, expEntries, expDeleted);
                for (const QString& d : devDiffs) {
                    diffs.append(QStringLiteral("order %1 device %2: %3").arg(ordName, devName, d));
                }
            }
        }

        if (diffs.isEmpty()) {
            ++passed;
        } else {
            qInfo().noquote()
                << QStringLiteral("FAIL three_device %1:\n  - %2").arg(caseId, diffs.join(QStringLiteral("\n  - ")));
            failures.append(QStringLiteral("%1: %2").arg(caseId, diffs.join(QStringLiteral("; "))));
        }
    }

    qInfo().noquote() << QStringLiteral("Three-device summary: %1/%2 PASS").arg(passed).arg(total);
    QVERIFY2(failures.isEmpty(), qPrintable(failures.join(QStringLiteral("\n"))));
    QCOMPARE(passed, total);
}

void TestSharedMergeCases::testBadInputCases()
{
    const QStringList files = QDir(m_casesDir).entryList({QStringLiteral("*.json")}, QDir::Files, QDir::Name);
    int checked = 0;

    for (const QString& name : files) {
        if (name == QStringLiteral("fingerprints.json")) {
            continue;
        }
        QString err;
        const QJsonObject doc = loadJsonObject(QDir(m_casesDir).filePath(name), err);
        QVERIFY2(err.isEmpty(), qPrintable(err));
        if (doc.value(QStringLiteral("kind")).toString() != QStringLiteral("bad_input")) {
            continue;
        }
        ++checked;

        QCOMPARE(doc.value(QStringLiteral("expected_status")).toString(), QStringLiteral("BAD_INPUT"));
        const QJsonObject request = doc.value(QStringLiteral("request")).toObject();
        QCOMPARE(request.value(QStringLiteral("op")).toString(), QStringLiteral("merge.plan"));
        QCOMPARE(request.value(QStringLiteral("rules")).toInteger(), 1);
        QVERIFY(request.value(QStringLiteral("input")).isObject());

        // Step 7 keepasswm-core implements merge.plan v1 and rejects invalid inputs with BAD_INPUT.
        const QByteArray payload = QJsonDocument(request).toJson(QJsonDocument::Compact);
        const auto res = KeepasswmCore::callRaw(payload);
        QVERIFY(!res.ok());
        QCOMPARE(res.status, KeepasswmCore::Status::BadInput);
    }

    QVERIFY(checked >= 1);
}

void TestSharedMergeCases::testMinTimeClampBoundAndOneSidedNormalization()
{
    constexpr qint64 minTime = -62135596800LL;
    const QString entryId = QStringLiteral("34343434343434343434343434343434");

    auto makeSide = [](const QString& title, qint64 t, const QJsonArray& hist = {}) {
        QJsonObject content;
        content.insert(QStringLiteral("title"), title);
        QJsonObject cur;
        cur.insert(QStringLiteral("time"), t);
        cur.insert(QStringLiteral("content"), content);
        QJsonObject side;
        side.insert(QStringLiteral("current"), cur);
        side.insert(QStringLiteral("history"), hist);
        return side;
    };

    // 1. Mirrors 35_bad_input_min_time_clamp: two distinct entries at MIN_TIME with history_max_items=1
    //    must be rejected without mutating targetDb (both directions).
    {
        QJsonObject limits;
        limits.insert(QStringLiteral("history_max_items"), 1);
        limits.insert(QStringLiteral("history_max_size"), -1);

        auto dbA = buildDatabase(limits, {{entryId, makeSide(QStringLiteral("epoch-b"), minTime)}}, {});
        auto dbB = buildDatabase(limits, {{entryId, makeSide(QStringLiteral("epoch-a"), minTime)}}, {});
        const QString beforeA = databaseStateSignature(dbA.get());
        const QString beforeB = databaseStateSignature(dbB.get());

        Merger m1(dbB.get(), dbA.get());
        const auto changes1 = m1.merge();
        QVERIFY(m1.hasError());
        QVERIFY(changes1.isEmpty());
        QCOMPARE(databaseStateSignature(dbA.get()), beforeA);

        Merger m2(dbA.get(), dbB.get());
        const auto changes2 = m2.merge();
        QVERIFY(m2.hasError());
        QVERIFY(changes2.isEmpty());
        QCOMPARE(databaseStateSignature(dbB.get()), beforeB);
    }

    // 2. Final fitting history item placed *at* MIN_TIME succeeds when no second fitting item needs placement.
    {
        QJsonObject limits;
        limits.insert(QStringLiteral("history_max_items"), 2);
        limits.insert(QStringLiteral("history_max_size"), -1);

        auto dbA = buildDatabase(limits, {{entryId, makeSide(QStringLiteral("epoch-b"), minTime + 1)}}, {});
        auto dbB = buildDatabase(limits, {{entryId, makeSide(QStringLiteral("epoch-a"), minTime + 1)}}, {});
        Merger m(dbB.get(), dbA.get());
        m.merge();
        QVERIFY(!m.hasError());
        const Entry* merged = dbA->rootGroup()->findEntryByUuid(parseUuidHex(entryId));
        QVERIFY(merged != nullptr);
        QCOMPARE(merged->historyItems().size(), 1);
        QCOMPARE(toUnixUtcSeconds(merged->historyItems().first()->timeInfo().lastModificationTime()), minTime);
    }

    // 3. Second fitting history candidate when MIN_TIME slot is already exhausted must be rejected cleanly.
    {
        QJsonObject limits;
        limits.insert(QStringLiteral("history_max_items"), 3);
        limits.insert(QStringLiteral("history_max_size"), -1);

        QJsonObject histContent;
        histContent.insert(QStringLiteral("title"), QStringLiteral("epoch-c"));
        QJsonObject histItem;
        histItem.insert(QStringLiteral("time"), minTime);
        histItem.insert(QStringLiteral("content"), histContent);
        QJsonArray histArr;
        histArr.append(histItem);

        auto dbA = buildDatabase(limits, {{entryId, makeSide(QStringLiteral("epoch-b"), minTime + 1, histArr)}}, {});
        auto dbB = buildDatabase(limits, {{entryId, makeSide(QStringLiteral("epoch-a"), minTime + 1)}}, {});
        const QString beforeA = databaseStateSignature(dbA.get());
        Merger m(dbB.get(), dbA.get());
        const auto changes = m.merge();
        QVERIFY(m.hasError());
        QVERIFY(changes.isEmpty());
        QCOMPARE(databaseStateSignature(dbA.get()), beforeA);
    }

    // 4. One-sided entry with pre-existing history under history_max_items=0 truncates symmetrically in both
    // directions.
    {
        QJsonObject limits;
        limits.insert(QStringLiteral("history_max_items"), 0);
        limits.insert(QStringLiteral("history_max_size"), -1);

        QJsonObject histContent;
        histContent.insert(QStringLiteral("title"), QStringLiteral("old"));
        QJsonObject histItem;
        histItem.insert(QStringLiteral("time"), 1766700050);
        histItem.insert(QStringLiteral("content"), histContent);
        QJsonArray histArr;
        histArr.append(histItem);

        auto dbA1 = buildDatabase(limits, {{entryId, makeSide(QStringLiteral("cur"), 1766700100, histArr)}}, {});
        auto dbB1 = buildDatabase(limits, {}, {});
        Merger bIntoA(dbB1.get(), dbA1.get());
        bIntoA.merge();
        QVERIFY(!bIntoA.hasError());

        auto dbA2 = buildDatabase(limits, {{entryId, makeSide(QStringLiteral("cur"), 1766700100, histArr)}}, {});
        auto dbB2 = buildDatabase(limits, {}, {});
        Merger aIntoB(dbA2.get(), dbB2.get());
        aIntoB.merge();
        QVERIFY(!aIntoB.hasError());

        QCOMPARE(databaseStateSignature(dbA1.get()), databaseStateSignature(dbB2.get()));
        const Entry* eA = dbA1->rootGroup()->findEntryByUuid(parseUuidHex(entryId));
        QVERIFY(eA != nullptr);
        QVERIFY(eA->historyItems().isEmpty());
    }

    // 5. Conflicting database history limits must also resolve symmetrically for entries inside nested child groups.
    {
        const QUuid childGroupUuid = QUuid::fromRfc4122(QByteArray::fromHex("bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"));
        auto makeNestedDb = [&](int maxItems, const QString& currentTitle, qint64 curTime, const QJsonArray& hist) {
            QJsonObject limits;
            limits.insert(QStringLiteral("history_max_items"), maxItems);
            limits.insert(QStringLiteral("history_max_size"), -1);
            auto db = buildDatabase(limits, {}, {});
            auto* child = new Group();
            child->setUpdateTimeinfo(false);
            child->setUuid(childGroupUuid);
            child->setName(QStringLiteral("Nested"));
            child->setTimeInfo(db->rootGroup()->timeInfo());
            child->setParent(db->rootGroup());

            QJsonObject curContent;
            curContent.insert(QStringLiteral("title"), currentTitle);
            Entry* e = buildEntryFromContent(entryId, curContent, curTime, true);
            for (const QJsonValue& hv : hist) {
                const QJsonObject ho = hv.toObject();
                e->addHistoryItem(buildEntryFromContent(entryId,
                                                        ho.value(QStringLiteral("content")).toObject(),
                                                        ho.value(QStringLiteral("time")).toInteger(),
                                                        true));
            }
            e->setGroup(child);
            return db;
        };

        auto makeHistObj = [](const QString& title, qint64 t) {
            QJsonObject content;
            content.insert(QStringLiteral("title"), title);
            QJsonObject obj;
            obj.insert(QStringLiteral("time"), t);
            obj.insert(QStringLiteral("content"), content);
            return obj;
        };
        QJsonArray histA;
        histA.append(makeHistObj(QStringLiteral("h1"), 1766700100));
        histA.append(makeHistObj(QStringLiteral("h2"), 1766700150));

        auto dbTight = makeNestedDb(1, QStringLiteral("newest"), 1766700300, histA);
        auto dbGenerous = makeNestedDb(3, QStringLiteral("older"), 1766700200, {});

        Merger mergeIntoTight(dbGenerous.get(), dbTight.get());
        mergeIntoTight.setSyncMerge(true);
        mergeIntoTight.merge();
        QVERIFY(!mergeIntoTight.hasError());
        QCOMPARE(dbTight->metadata()->historyMaxItems(), 3);
        const Entry* merged = dbTight->rootGroup()->findEntryByUuid(parseUuidHex(entryId));
        QVERIFY(merged != nullptr);
        QCOMPARE(merged->historyItems().size(), 3);
    }

    // 6. Multi-entry atomic abort: earlier valid entry edit and deletion must NOT mutate targetDb when a later
    //    entry hits a MIN_TIME bound error.
    {
        QJsonObject limits;
        limits.insert(QStringLiteral("history_max_items"), 2);
        limits.insert(QStringLiteral("history_max_size"), -1);

        const QString okId = QStringLiteral("11111111111111111111111111111111");
        const QString delId = QStringLiteral("22222222222222222222222222222222");
        const QString badId = QStringLiteral("33333333333333333333333333333333");

        QJsonObject delObj;
        delObj.insert(QStringLiteral("id"), delId);
        delObj.insert(QStringLiteral("time"), 1766700500);
        QJsonArray delRemote;
        delRemote.append(delObj);

        auto dbLocal = buildDatabase(limits,
                                     {{okId, makeSide(QStringLiteral("old-ok"), 1766700100)},
                                      {delId, makeSide(QStringLiteral("would-be-deleted"), 1766700100)},
                                      {badId, makeSide(QStringLiteral("epoch-local"), minTime)}},
                                     {});
        auto dbRemote = buildDatabase(limits,
                                      {{okId, makeSide(QStringLiteral("new-ok"), 1766700200)},
                                       {badId, makeSide(QStringLiteral("epoch-remote"), minTime)}},
                                      delRemote);
        const QString beforeLocal = databaseStateSignature(dbLocal.get());

        Merger m(dbRemote.get(), dbLocal.get());
        const auto changes = m.merge();
        QVERIFY(m.hasError());
        QVERIFY(changes.isEmpty());
        QCOMPARE(databaseStateSignature(dbLocal.get()), beforeLocal);
    }

    // 7. Source-only (added) entry with MIN_TIME history clamp violation must fail in BOTH dryRun and real merge
    //    without mutating targetDb.
    {
        QJsonObject limits;
        limits.insert(QStringLiteral("history_max_items"), 2);
        limits.insert(QStringLiteral("history_max_size"), -1);

        const QString okId = QStringLiteral("11111111111111111111111111111111");
        const QString addedBadId = QStringLiteral("44444444444444444444444444444444");

        QJsonObject histContent;
        histContent.insert(QStringLiteral("title"), QStringLiteral("hist-at-min"));
        QJsonObject histItem;
        histItem.insert(QStringLiteral("time"), minTime);
        histItem.insert(QStringLiteral("content"), histContent);
        QJsonArray histArr;
        histArr.append(histItem);

        auto dbLocal = buildDatabase(limits, {{okId, makeSide(QStringLiteral("old-ok"), 1766700100)}}, {});
        auto dbRemote = buildDatabase(limits,
                                      {{okId, makeSide(QStringLiteral("new-ok"), 1766700200)},
                                       {addedBadId, makeSide(QStringLiteral("cur-at-min"), minTime, histArr)}},
                                      {});
        const QString beforeLocal = databaseStateSignature(dbLocal.get());

        Merger dryMerger(dbRemote.get(), dbLocal.get());
        const auto dryChanges = dryMerger.merge(/*dryRun=*/true);
        QVERIFY(dryMerger.hasError());
        QVERIFY(dryChanges.isEmpty());
        QCOMPARE(databaseStateSignature(dbLocal.get()), beforeLocal);

        Merger realMerger(dbRemote.get(), dbLocal.get());
        const auto realChanges = realMerger.merge(/*dryRun=*/false);
        QVERIFY(realMerger.hasError());
        QVERIFY(realChanges.isEmpty());
        QCOMPARE(databaseStateSignature(dbLocal.get()), beforeLocal);
    }

    // 8. Standalone history item with timestamp strictly below MIN_TIME must be rejected without mutation.
    {
        QJsonObject limits;
        limits.insert(QStringLiteral("history_max_items"), 2);
        limits.insert(QStringLiteral("history_max_size"), -1);

        QJsonObject histContent;
        histContent.insert(QStringLiteral("title"), QStringLiteral("before-min"));
        QJsonObject histItem;
        histItem.insert(QStringLiteral("time"), minTime - 10);
        histItem.insert(QStringLiteral("content"), histContent);
        QJsonArray histArr;
        histArr.append(histItem);

        auto dbLocal = buildDatabase(limits, {{entryId, makeSide(QStringLiteral("cur"), 1766700100, histArr)}}, {});
        auto dbRemote = buildDatabase(limits, {}, {});
        const QString beforeLocal = databaseStateSignature(dbLocal.get());

        Merger m(dbRemote.get(), dbLocal.get());
        const auto changes = m.merge();
        QVERIFY(m.hasError());
        QVERIFY(changes.isEmpty());
        QCOMPARE(databaseStateSignature(dbLocal.get()), beforeLocal);
    }

    // 9. M1 regression: in default KeepNewer mode with history disabled (0 / 0), a newer cloned source entry
    //    must not retain its pre-existing history items in targetDb.
    {
        QJsonObject limits;
        limits.insert(QStringLiteral("history_max_items"), 0);
        limits.insert(QStringLiteral("history_max_size"), 0);

        QJsonObject histContent;
        histContent.insert(QStringLiteral("password"), QStringLiteral("oldpw"));
        QJsonObject histItem;
        histItem.insert(QStringLiteral("time"), 900);
        histItem.insert(QStringLiteral("content"), histContent);
        QJsonArray histArr;
        histArr.append(histItem);

        auto dbTarget = buildDatabase(limits, {{entryId, makeSide(QStringLiteral("older"), 1000)}}, {});
        auto dbSource = buildDatabase(limits, {{entryId, makeSide(QStringLiteral("newer"), 2000, histArr)}}, {});
        dbTarget->rootGroup()->setMergeMode(Group::KeepNewer);
        dbSource->rootGroup()->setMergeMode(Group::KeepNewer);

        Merger m(dbSource.get(), dbTarget.get());
        m.merge();
        QVERIFY(!m.hasError());
        const Entry* merged = dbTarget->rootGroup()->findEntryByUuid(parseUuidHex(entryId));
        QVERIFY(merged != nullptr);
        QCOMPARE(merged->title(), QStringLiteral("newer"));
        QCOMPARE(merged->historyItems().size(), 0);
    }

    // 10. L1 regression: non-sync merges (m_syncMerge == false) must not overwrite target history limits in
    //     either KeepNewer or Synchronize mode.
    for (Group::MergeMode mode : {Group::KeepNewer, Group::Synchronize}) {
        QJsonObject targetLimits;
        targetLimits.insert(QStringLiteral("history_max_items"), 0);
        targetLimits.insert(QStringLiteral("history_max_size"), 1000);
        QJsonObject sourceLimits;
        sourceLimits.insert(QStringLiteral("history_max_items"), -1);
        sourceLimits.insert(QStringLiteral("history_max_size"), -1);

        auto dbTarget = buildDatabase(targetLimits, {{entryId, makeSide(QStringLiteral("t"), 1000)}}, {});
        auto dbSource = buildDatabase(sourceLimits, {{entryId, makeSide(QStringLiteral("s"), 2000)}}, {});
        dbTarget->rootGroup()->setMergeMode(mode);
        dbSource->rootGroup()->setMergeMode(mode);

        Merger m(dbSource.get(), dbTarget.get());
        m.merge();
        QVERIFY(!m.hasError());
        QCOMPARE(dbTarget->metadata()->historyMaxItems(), 0);
        QCOMPARE(dbTarget->metadata()->historyMaxSize(), 1000);
    }

    // 11. L1 regression: explicit sync merges (setSyncMerge(true)) adopt symmetric effective limits even in
    //     default KeepNewer mode.
    {
        QJsonObject targetLimits;
        targetLimits.insert(QStringLiteral("history_max_items"), 0);
        targetLimits.insert(QStringLiteral("history_max_size"), 1000);
        QJsonObject sourceLimits;
        sourceLimits.insert(QStringLiteral("history_max_items"), -1);
        sourceLimits.insert(QStringLiteral("history_max_size"), -1);

        auto dbTarget = buildDatabase(targetLimits, {{entryId, makeSide(QStringLiteral("t"), 1000)}}, {});
        auto dbSource = buildDatabase(sourceLimits, {{entryId, makeSide(QStringLiteral("s"), 2000)}}, {});
        dbTarget->rootGroup()->setMergeMode(Group::KeepNewer);
        dbSource->rootGroup()->setMergeMode(Group::KeepNewer);

        Merger m(dbSource.get(), dbTarget.get());
        m.setSyncMerge(true);
        m.merge();
        QVERIFY(!m.hasError());
        QCOMPARE(dbTarget->metadata()->historyMaxItems(), -1);
        QCOMPARE(dbTarget->metadata()->historyMaxSize(), -1);
    }
}

QTEST_GUILESS_MAIN(TestSharedMergeCases)
#include "TestSharedMergeCases.moc"
