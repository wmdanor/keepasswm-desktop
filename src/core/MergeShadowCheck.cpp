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

#include "MergeShadowCheck.h"

#include "core/Clock.h"
#include "core/Config.h"
#include "core/Database.h"
#include "core/Entry.h"
#include "core/Group.h"
#include "core/Merger.h"
#include "core/Metadata.h"

#include <QCoreApplication>
#include <QElapsedTimer>
#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonParseError>
#include <QJsonValue>

#include <algorithm>
#include <cmath>
#include <limits>
#include <utility>

namespace MergeShadowCheck
{
    namespace
    {
        bool parseExactInt64(const QJsonValue& value, qint64& out)
        {
            if (!value.isDouble()) {
                return false;
            }
            const double d = value.toDouble();
            if (!std::isfinite(d) || std::trunc(d) != d) {
                return false;
            }
            if (d < -9223372036854775808.0 || d > 9223372036854775808.0) {
                return false;
            }
            const qint64 integer = value.toInteger();
            if (static_cast<double>(integer) != d) {
                return false;
            }
            if (d > 0.0 && integer < 0) {
                return false;
            }
            out = integer;
            return true;
        }

        bool parseExactUint64(const QJsonValue& value, quint64& out)
        {
            qint64 signedVal = 0;
            if (!parseExactInt64(value, signedVal) || signedVal < 0) {
                return false;
            }
            out = static_cast<quint64>(signedVal);
            return true;
        }

        bool parseExactUint32(const QJsonValue& value, quint32& out)
        {
            quint64 u64 = 0;
            if (!parseExactUint64(value, u64) || u64 > static_cast<quint64>(std::numeric_limits<quint32>::max())) {
                return false;
            }
            out = static_cast<quint32>(u64);
            return true;
        }

        bool isLowerHex(const QString& s, int expectedLen)
        {
            if (s.size() != expectedLen) {
                return false;
            }
            for (const QChar ch : s) {
                const ushort u = ch.unicode();
                const bool isDigit = (u >= '0' && u <= '9');
                const bool isHex = (u >= 'a' && u <= 'f');
                if (!isDigit && !isHex) {
                    return false;
                }
            }
            return true;
        }

        quint64 saturatingAdd(quint64 a, quint64 b)
        {
            constexpr quint64 maxVal = std::numeric_limits<quint64>::max();
            if (a > maxVal - b) {
                return maxVal;
            }
            return a + b;
        }

        // Clamp persisted JSON integer counts to IEEE-754 exact integer max (2^53 - 1).
        quint64 saturatingAddJsonSafe(quint64 a, quint64 b)
        {
            constexpr quint64 maxSafe = (quint64{1} << 53) - 1;
            if (a >= maxSafe || b > maxSafe - a) {
                return maxSafe;
            }
            return a + b;
        }

        bool isAllowedCategory(const QString& key)
        {
            return key == QLatin1String(CategoryCoreError) || key == QLatin1String(CategoryLimitsMismatch)
                   || key == QLatin1String(CategoryWinnerMismatch) || key == QLatin1String(CategoryHistoryMismatch)
                   || key == QLatin1String(CategoryDeletionMismatch) || key == QLatin1String(CategoryChangesMismatch);
        }

        void bumpCategory(QMap<QString, quint64>& counts, const char* category, quint64 delta = 1)
        {
            const QString key = QString::fromLatin1(category);
            counts.insert(key, saturatingAdd(counts.value(key, 0), delta));
        }

        QString formatUuidHex(const QUuid& uuid)
        {
            return QString::fromLatin1(uuid.toRfc4122().toHex());
        }

        qint64 toUnixUtcSeconds(const QDateTime& dt)
        {
            const QDateTime serialized = Clock::serialized(dt);
            return serialized.isValid() ? serialized.toUTC().toSecsSinceEpoch() : 0;
        }

        HistoryLimits extractLimits(const Database* db)
        {
            HistoryLimits limits;
            if (db && db->metadata()) {
                const int rawItems = db->metadata()->historyMaxItems();
                const int rawSize = db->metadata()->historyMaxSize();
                limits.maxItems = (rawItems < 0) ? -1 : static_cast<qint64>(rawItems);
                limits.maxSize = (rawSize < 0) ? -1 : static_cast<qint64>(rawSize);
            }
            return limits;
        }

        RevisionMeta extractRevisionMeta(const Entry* entry)
        {
            RevisionMeta rev;
            rev.time = toUnixUtcSeconds(entry->timeInfo().lastModificationTime());
            rev.digestHex = QString::fromLatin1(Merger::entryContentDigest(entry).toHex());
            rev.size = Merger::entryContentSize(entry);
            return rev;
        }

        void collectLiveGroupIds(const Group* group, QSet<QString>& out)
        {
            if (!group) {
                return;
            }
            if (!group->uuid().isNull()) {
                out.insert(formatUuidHex(group->uuid()));
            }
            for (const Group* child : group->children()) {
                collectLiveGroupIds(child, out);
            }
        }

        void extractSideState(const Database* db,
                              const QSet<QString>& excludedGroupIds,
                              QMap<QString, SideEntryMeta>& entriesOut,
                              QMap<QString, qint64>& deletedOut)
        {
            entriesOut.clear();
            deletedOut.clear();
            if (!db || !db->rootGroup()) {
                return;
            }

            const QList<Entry*> allEntries = db->rootGroup()->entriesRecursive(false);
            for (const Entry* entry : allEntries) {
                if (!entry || entry->uuid().isNull()) {
                    continue;
                }
                const QString id = formatUuidHex(entry->uuid());
                SideEntryMeta side;
                side.current = extractRevisionMeta(entry);
                const auto& histItems = entry->historyItems();
                side.history.reserve(histItems.size());
                for (const Entry* h : histItems) {
                    if (!h) {
                        continue;
                    }
                    side.history.append(extractRevisionMeta(h));
                }
                entriesOut.insert(id, std::move(side));
            }

            for (const auto& del : db->deletedObjects()) {
                if (del.uuid.isNull()) {
                    continue;
                }
                const QString id = formatUuidHex(del.uuid);
                if (excludedGroupIds.contains(id)) {
                    continue;
                }
                const qint64 sec = toUnixUtcSeconds(del.deletionTime);
                auto it = deletedOut.find(id);
                if (it == deletedOut.end() || sec > it.value()) {
                    deletedOut.insert(id, sec);
                }
            }
        }

        QJsonObject serializeLimits(const HistoryLimits& limits)
        {
            QJsonObject obj;
            obj.insert(QStringLiteral("history_max_items"), limits.maxItems);
            obj.insert(QStringLiteral("history_max_size"), limits.maxSize);
            return obj;
        }

        QJsonObject serializeRevision(const RevisionMeta& rev)
        {
            QJsonObject obj;
            obj.insert(QStringLiteral("time"), rev.time);
            obj.insert(QStringLiteral("digest"), rev.digestHex);
            obj.insert(QStringLiteral("size"), static_cast<qint64>(rev.size));
            return obj;
        }

        QJsonObject serializeSideEntry(const SideEntryMeta& side)
        {
            QJsonObject obj;
            obj.insert(QStringLiteral("current"), serializeRevision(side.current));
            QJsonArray histArr;
            for (const RevisionMeta& h : side.history) {
                histArr.append(serializeRevision(h));
            }
            obj.insert(QStringLiteral("history"), histArr);
            return obj;
        }

        size_t serializedEnvelopeSize(const QJsonObject& inputObj)
        {
            QJsonObject envelope;
            envelope.insert(QStringLiteral("op"), QStringLiteral("merge.plan"));
            envelope.insert(QStringLiteral("rules"), static_cast<qint64>(KeepasswmCore::MergePlanRulesVersion));
            envelope.insert(QStringLiteral("input"), inputObj);
            return static_cast<size_t>(QJsonDocument(envelope).toJson(QJsonDocument::Compact).size());
        }

        bool verifyAndParseRevision(const QJsonObject& obj,
                                    const SideEntryMeta* localSide,
                                    const SideEntryMeta* remoteSide,
                                    bool mustBeCurrentKind,
                                    PlannedRevision& out)
        {
            const QJsonValue srcVal = obj.value(QStringLiteral("source"));
            if (!srcVal.isObject()) {
                return false;
            }
            const QJsonObject srcObj = srcVal.toObject();
            const QJsonValue sideVal = srcObj.value(QStringLiteral("side"));
            const QJsonValue kindVal = srcObj.value(QStringLiteral("kind"));
            if (!sideVal.isString() || !kindVal.isString()) {
                return false;
            }

            const QString sideStr = sideVal.toString();
            const QString kindStr = kindVal.toString();
            bool isLocal = false;
            if (sideStr == QLatin1String("local")) {
                isLocal = true;
            } else if (sideStr == QLatin1String("remote")) {
                isLocal = false;
            } else {
                return false;
            }

            const SideEntryMeta* sidePtr = isLocal ? localSide : remoteSide;
            if (!sidePtr) {
                return false;
            }

            bool isCurrent = false;
            quint32 historyIndex = 0;
            const RevisionMeta* referenced = nullptr;
            if (kindStr == QLatin1String("current")) {
                if (srcObj.contains(QStringLiteral("index"))) {
                    return false;
                }
                isCurrent = true;
                referenced = &sidePtr->current;
            } else if (!mustBeCurrentKind && kindStr == QLatin1String("history")) {
                if (!parseExactUint32(srcObj.value(QStringLiteral("index")), historyIndex)) {
                    return false;
                }
                if (static_cast<qsizetype>(historyIndex) >= sidePtr->history.size()) {
                    return false;
                }
                isCurrent = false;
                referenced = &sidePtr->history.at(static_cast<qsizetype>(historyIndex));
            } else {
                return false;
            }

            qint64 timeVal = 0;
            quint64 sizeVal = 0;
            const QJsonValue digestVal = obj.value(QStringLiteral("digest"));
            if (!parseExactInt64(obj.value(QStringLiteral("time")), timeVal)
                || !parseExactUint64(obj.value(QStringLiteral("size")), sizeVal) || !digestVal.isString()) {
                return false;
            }
            const QString digestHex = digestVal.toString();
            if (!isLowerHex(digestHex, 64)) {
                return false;
            }

            // Host App Verification (rules/merge.md Section 7): referenced input revision's digest and size must match.
            if (digestHex != referenced->digestHex || sizeVal != referenced->size) {
                return false;
            }

            out.source = SourceRef{isLocal, isCurrent, historyIndex};
            out.time = timeVal;
            out.digestHex = digestHex;
            out.size = sizeVal;
            return true;
        }

        bool parseAndVerifyBatchOutput(const QJsonObject& output,
                                       const PreMergeSnapshot& pre,
                                       const QStringList& batchIds,
                                       HistoryLimits& limitsOut,
                                       QList<PlannedEntry>& entriesOut,
                                       QMap<QString, qint64>& deletedOut,
                                       bool& localChangedOut,
                                       bool& remoteChangedOut,
                                       quint64& losingTrimmedOut)
        {
            const QJsonValue limitsVal = output.value(QStringLiteral("effective_limits"));
            const QJsonValue entriesVal = output.value(QStringLiteral("entries"));
            const QJsonValue deletedVal = output.value(QStringLiteral("deleted"));
            const QJsonValue localChangedVal = output.value(QStringLiteral("local_changed"));
            const QJsonValue remoteChangedVal = output.value(QStringLiteral("remote_changed"));
            const QJsonValue trimmedVal = output.value(QStringLiteral("losing_edits_trimmed"));

            if (!limitsVal.isObject() || !entriesVal.isArray() || !deletedVal.isArray() || !localChangedVal.isBool()
                || !remoteChangedVal.isBool() || !parseExactUint64(trimmedVal, losingTrimmedOut)) {
                return false;
            }

            const QJsonObject limitsObj = limitsVal.toObject();
            if (!parseExactInt64(limitsObj.value(QStringLiteral("history_max_items")), limitsOut.maxItems)
                || !parseExactInt64(limitsObj.value(QStringLiteral("history_max_size")), limitsOut.maxSize)
                || limitsOut.maxItems < -1 || limitsOut.maxSize < -1) {
                return false;
            }

            localChangedOut = localChangedVal.toBool();
            remoteChangedOut = remoteChangedVal.toBool();

            QSet<QString> expectedIds;
            expectedIds.reserve(batchIds.size());
            for (const QString& id : batchIds) {
                expectedIds.insert(id);
            }
            QSet<QString> seenIds;
            seenIds.reserve(batchIds.size());

            const QJsonArray entriesArr = entriesVal.toArray();
            entriesOut.reserve(entriesArr.size());
            QString prevEntryId;
            for (const QJsonValue& ev : entriesArr) {
                if (!ev.isObject()) {
                    return false;
                }
                const QJsonObject eo = ev.toObject();
                const QJsonValue idVal = eo.value(QStringLiteral("id"));
                if (!idVal.isString()) {
                    return false;
                }
                const QString id = idVal.toString();
                if (!isLowerHex(id, 32) || !expectedIds.contains(id) || seenIds.contains(id)) {
                    return false;
                }
                if (!prevEntryId.isEmpty() && id <= prevEntryId) {
                    return false;
                }
                prevEntryId = id;
                seenIds.insert(id);

                const auto localIt = pre.localEntries.constFind(id);
                const auto remoteIt = pre.remoteEntries.constFind(id);
                const SideEntryMeta* localSide = (localIt != pre.localEntries.constEnd()) ? &localIt.value() : nullptr;
                const SideEntryMeta* remoteSide =
                    (remoteIt != pre.remoteEntries.constEnd()) ? &remoteIt.value() : nullptr;

                const QJsonValue curVal = eo.value(QStringLiteral("current"));
                const QJsonValue histVal = eo.value(QStringLiteral("history"));
                if (!curVal.isObject() || !histVal.isArray()) {
                    return false;
                }

                PlannedEntry planned;
                planned.id = id;
                if (!verifyAndParseRevision(
                        curVal.toObject(), localSide, remoteSide, /*mustBeCurrentKind=*/true, planned.current)) {
                    return false;
                }

                const QJsonArray histArr = histVal.toArray();
                planned.history.reserve(histArr.size());
                for (const QJsonValue& hv : histArr) {
                    if (!hv.isObject()) {
                        return false;
                    }
                    PlannedRevision rev;
                    if (!verifyAndParseRevision(
                            hv.toObject(), localSide, remoteSide, /*mustBeCurrentKind=*/false, rev)) {
                        return false;
                    }
                    planned.history.append(std::move(rev));
                }
                entriesOut.append(std::move(planned));
            }

            const QJsonArray deletedArr = deletedVal.toArray();
            QString prevDelId;
            for (const QJsonValue& dv : deletedArr) {
                if (!dv.isObject()) {
                    return false;
                }
                const QJsonObject dobj = dv.toObject();
                const QJsonValue idVal = dobj.value(QStringLiteral("id"));
                qint64 delTime = 0;
                if (!idVal.isString() || !parseExactInt64(dobj.value(QStringLiteral("time")), delTime)) {
                    return false;
                }
                const QString id = idVal.toString();
                if (!isLowerHex(id, 32) || !expectedIds.contains(id) || seenIds.contains(id)) {
                    return false;
                }
                if (!prevDelId.isEmpty() && id <= prevDelId) {
                    return false;
                }
                prevDelId = id;
                seenIds.insert(id);
                deletedOut.insert(id, delTime);
            }

            return seenIds.size() == expectedIds.size();
        }

        // Exact Section 6.4 entry-and-tombstone change comparison for a single side.
        bool sideStateChanged(const QMap<QString, SideEntryMeta>& preEntries,
                              const QMap<QString, qint64>& preDeleted,
                              const QMap<QString, SideEntryMeta>& postEntries,
                              const QMap<QString, qint64>& postDeleted)
        {
            if (preDeleted != postDeleted) {
                return true;
            }
            if (preEntries.size() != postEntries.size()) {
                return true;
            }
            for (auto it = postEntries.constBegin(); it != postEntries.constEnd(); ++it) {
                const auto preIt = preEntries.constFind(it.key());
                if (preIt == preEntries.constEnd()) {
                    return true;
                }
                const SideEntryMeta& preSide = preIt.value();
                const SideEntryMeta& postSide = it.value();
                if (preSide.current.time != postSide.current.time
                    || preSide.current.digestHex != postSide.current.digestHex) {
                    return true;
                }
                if (preSide.history.size() != postSide.history.size()) {
                    return true;
                }
                using TimeDigest = QPair<qint64, QString>;
                QList<TimeDigest> preHist;
                QList<TimeDigest> postHist;
                preHist.reserve(preSide.history.size());
                postHist.reserve(postSide.history.size());
                for (const RevisionMeta& h : preSide.history) {
                    preHist.append({h.time, h.digestHex});
                }
                for (const RevisionMeta& h : postSide.history) {
                    postHist.append({h.time, h.digestHex});
                }
                std::sort(preHist.begin(), preHist.end());
                std::sort(postHist.begin(), postHist.end());
                if (preHist != postHist) {
                    return true;
                }
            }
            return false;
        }

        void comparePlanAgainstPostDatabase(const MergePlanResult& plan,
                                            const PreMergeSnapshot& pre,
                                            const Database* postDb,
                                            bool isLocalSide,
                                            QMap<QString, quint64>& categoriesOut)
        {
            if (!postDb || !postDb->rootGroup()) {
                bumpCategory(categoriesOut, CategoryCoreError);
                return;
            }

            const HistoryLimits postLimits = extractLimits(postDb);
            if (postLimits != plan.effectiveLimits) {
                bumpCategory(categoriesOut, CategoryLimitsMismatch);
            }

            QSet<QString> excludedGroups = pre.liveGroupIds;
            collectLiveGroupIds(postDb->rootGroup(), excludedGroups);

            QMap<QString, SideEntryMeta> postEntries;
            QMap<QString, qint64> postDeleted;
            extractSideState(postDb, excludedGroups, postEntries, postDeleted);

            if (postDeleted != plan.deleted) {
                bumpCategory(categoriesOut, CategoryDeletionMismatch);
            }

            QMap<QString, const PlannedEntry*> plannedById;
            for (const PlannedEntry& pe : plan.entries) {
                plannedById.insert(pe.id, &pe);
            }

            QSet<QString> allLiveIds;
            for (auto it = plannedById.constBegin(); it != plannedById.constEnd(); ++it) {
                allLiveIds.insert(it.key());
            }
            for (auto it = postEntries.constBegin(); it != postEntries.constEnd(); ++it) {
                allLiveIds.insert(it.key());
            }

            for (const QString& id : allLiveIds) {
                const auto planIt = plannedById.constFind(id);
                const auto postIt = postEntries.constFind(id);
                if (planIt == plannedById.constEnd()) {
                    // Live in C++ post-merge, absent from Rust live entries (typically deleted in Rust).
                    if (plan.deleted.contains(id)) {
                        bumpCategory(categoriesOut, CategoryDeletionMismatch);
                    } else {
                        bumpCategory(categoriesOut, CategoryWinnerMismatch);
                    }
                    continue;
                }
                if (postIt == postEntries.constEnd()) {
                    // Live in Rust plan, absent from C++ post-merge (typically deleted in C++).
                    if (postDeleted.contains(id)) {
                        bumpCategory(categoriesOut, CategoryDeletionMismatch);
                    } else {
                        bumpCategory(categoriesOut, CategoryWinnerMismatch);
                    }
                    continue;
                }

                const PlannedEntry& pe = *planIt.value();
                const SideEntryMeta& actual = postIt.value();
                if (actual.current.time != pe.current.time || actual.current.digestHex != pe.current.digestHex
                    || actual.current.size != pe.current.size) {
                    bumpCategory(categoriesOut, CategoryWinnerMismatch);
                }

                bool historyMatches = (actual.history.size() == pe.history.size());
                if (historyMatches) {
                    for (int i = 0; i < actual.history.size(); ++i) {
                        const RevisionMeta& actRev = actual.history.at(i);
                        const PlannedRevision& expRev = pe.history.at(i);
                        if (actRev.time != expRev.time || actRev.digestHex != expRev.digestHex
                            || actRev.size != expRev.size) {
                            historyMatches = false;
                            break;
                        }
                    }
                }
                if (!historyMatches) {
                    bumpCategory(categoriesOut, CategoryHistoryMismatch);
                }
            }

            const bool actualChanged =
                isLocalSide ? sideStateChanged(pre.localEntries, pre.localDeleted, postEntries, postDeleted)
                            : sideStateChanged(pre.remoteEntries, pre.remoteDeleted, postEntries, postDeleted);
            const bool plannedChanged = isLocalSide ? plan.localChanged : plan.remoteChanged;
            if (actualChanged != plannedChanged) {
                bumpCategory(categoriesOut, CategoryChangesMismatch);
            }
        }
    } // namespace

    PreMergeSnapshot capturePreMerge(const Database* localDb, const Database* remoteDb)
    {
        PreMergeSnapshot snap;
        if (!localDb || !remoteDb || !localDb->rootGroup() || !remoteDb->rootGroup()) {
            snap.valid = false;
            return snap;
        }

        snap.localLimits = extractLimits(localDb);
        snap.remoteLimits = extractLimits(remoteDb);
        collectLiveGroupIds(localDb->rootGroup(), snap.liveGroupIds);
        collectLiveGroupIds(remoteDb->rootGroup(), snap.liveGroupIds);
        extractSideState(localDb, snap.liveGroupIds, snap.localEntries, snap.localDeleted);
        extractSideState(remoteDb, snap.liveGroupIds, snap.remoteEntries, snap.remoteDeleted);
        snap.valid = true;
        return snap;
    }

    QJsonObject buildMergePlanInput(const PreMergeSnapshot& pre, const QStringList& sortedIds)
    {
        QJsonObject input;
        input.insert(QStringLiteral("limits_local"), serializeLimits(pre.localLimits));
        input.insert(QStringLiteral("limits_remote"), serializeLimits(pre.remoteLimits));

        QJsonArray entriesArr;
        QJsonArray delLocalArr;
        QJsonArray delRemoteArr;

        for (const QString& id : sortedIds) {
            const auto localIt = pre.localEntries.constFind(id);
            const auto remoteIt = pre.remoteEntries.constFind(id);
            if (localIt != pre.localEntries.constEnd() || remoteIt != pre.remoteEntries.constEnd()) {
                QJsonObject entryObj;
                entryObj.insert(QStringLiteral("id"), id);
                if (localIt != pre.localEntries.constEnd()) {
                    entryObj.insert(QStringLiteral("local"), serializeSideEntry(localIt.value()));
                } else {
                    entryObj.insert(QStringLiteral("local"), QJsonValue::Null);
                }
                if (remoteIt != pre.remoteEntries.constEnd()) {
                    entryObj.insert(QStringLiteral("remote"), serializeSideEntry(remoteIt.value()));
                } else {
                    entryObj.insert(QStringLiteral("remote"), QJsonValue::Null);
                }
                entriesArr.append(entryObj);
            }

            const auto delLocalIt = pre.localDeleted.constFind(id);
            if (delLocalIt != pre.localDeleted.constEnd()) {
                QJsonObject delObj;
                delObj.insert(QStringLiteral("id"), id);
                delObj.insert(QStringLiteral("time"), delLocalIt.value());
                delLocalArr.append(delObj);
            }

            const auto delRemoteIt = pre.remoteDeleted.constFind(id);
            if (delRemoteIt != pre.remoteDeleted.constEnd()) {
                QJsonObject delObj;
                delObj.insert(QStringLiteral("id"), id);
                delObj.insert(QStringLiteral("time"), delRemoteIt.value());
                delRemoteArr.append(delObj);
            }
        }

        input.insert(QStringLiteral("entries"), entriesArr);
        input.insert(QStringLiteral("deleted_local"), delLocalArr);
        input.insert(QStringLiteral("deleted_remote"), delRemoteArr);
        return input;
    }

    MergePlanResult planMerge(const PreMergeSnapshot& pre, size_t maxRequestBytes)
    {
        MergePlanResult combined;
        if (!pre.valid || maxRequestBytes == 0) {
            combined.status = KeepasswmCore::Status::BadInput;
            return combined;
        }
        const size_t effectiveLimit = std::min(maxRequestBytes, KeepasswmCore::MaxInputBytes);

        // Collect sorted union of all entry and deletion IDs.
        QSet<QString> idSet;
        for (auto it = pre.localEntries.constBegin(); it != pre.localEntries.constEnd(); ++it) {
            idSet.insert(it.key());
        }
        for (auto it = pre.remoteEntries.constBegin(); it != pre.remoteEntries.constEnd(); ++it) {
            idSet.insert(it.key());
        }
        for (auto it = pre.localDeleted.constBegin(); it != pre.localDeleted.constEnd(); ++it) {
            idSet.insert(it.key());
        }
        for (auto it = pre.remoteDeleted.constBegin(); it != pre.remoteDeleted.constEnd(); ++it) {
            idSet.insert(it.key());
        }
        QStringList allIds = idSet.values();
        std::sort(allIds.begin(), allIds.end());

        // Partition into batches <= effectiveLimit (normal case is 1 single batch).
        QList<QPair<QStringList, QJsonObject>> batches;
        if (allIds.isEmpty()) {
            const QJsonObject emptyInput = buildMergePlanInput(pre, {});
            if (serializedEnvelopeSize(emptyInput) > effectiveLimit) {
                combined.status = KeepasswmCore::Status::BadInput;
                return combined;
            }
            batches.append({{}, emptyInput});
        } else {
            const QJsonObject fullInput = buildMergePlanInput(pre, allIds);
            if (serializedEnvelopeSize(fullInput) <= effectiveLimit) {
                batches.append({allIds, fullInput});
            } else {
                // Binary-search largest fitting prefix per batch so large databases batch in O(N log N) worst case.
                int start = 0;
                while (start < allIds.size()) {
                    int lo = 1;
                    int hi = allIds.size() - start;
                    int bestCount = 0;
                    QJsonObject bestInput;
                    while (lo <= hi) {
                        const int mid = lo + (hi - lo) / 2;
                        const QStringList slice = allIds.mid(start, mid);
                        const QJsonObject candidate = buildMergePlanInput(pre, slice);
                        if (serializedEnvelopeSize(candidate) <= effectiveLimit) {
                            bestCount = mid;
                            bestInput = candidate;
                            lo = mid + 1;
                        } else {
                            hi = mid - 1;
                        }
                    }
                    if (bestCount == 0) {
                        // A single ID alone exceeds effectiveLimit: abort per Section 7.
                        combined.status = KeepasswmCore::Status::BadInput;
                        return combined;
                    }
                    batches.append({allIds.mid(start, bestCount), std::move(bestInput)});
                    start += bestCount;
                }
            }
        }

        bool haveLimits = false;
        qint64 totalRustNs = 0;
        for (const auto& batch : batches) {
            QElapsedTimer timer;
            timer.start();
            const KeepasswmCore::JsonCallResult callRes = KeepasswmCore::callJson(
                QStringLiteral("merge.plan"), KeepasswmCore::MergePlanRulesVersion, batch.second);
            totalRustNs += timer.nsecsElapsed();

            if (!callRes.ok()) {
                combined.status = callRes.status;
                combined.rustElapsedUs = totalRustNs / 1000;
                return combined;
            }

            HistoryLimits batchLimits;
            QList<PlannedEntry> batchEntries;
            QMap<QString, qint64> batchDeleted;
            bool batchLocalChanged = false;
            bool batchRemoteChanged = false;
            quint64 batchTrimmed = 0;

            if (!parseAndVerifyBatchOutput(callRes.output,
                                           pre,
                                           batch.first,
                                           batchLimits,
                                           batchEntries,
                                           batchDeleted,
                                           batchLocalChanged,
                                           batchRemoteChanged,
                                           batchTrimmed)) {
                combined.status = KeepasswmCore::Status::InternalError;
                combined.rustElapsedUs = totalRustNs / 1000;
                return combined;
            }

            if (!haveLimits) {
                combined.effectiveLimits = batchLimits;
                haveLimits = true;
            } else if (combined.effectiveLimits != batchLimits) {
                combined.status = KeepasswmCore::Status::InternalError;
                combined.rustElapsedUs = totalRustNs / 1000;
                return combined;
            }

            for (auto& entry : batchEntries) {
                combined.entries.append(std::move(entry));
            }
            for (auto it = batchDeleted.constBegin(); it != batchDeleted.constEnd(); ++it) {
                combined.deleted.insert(it.key(), it.value());
            }
            combined.localChanged = combined.localChanged || batchLocalChanged;
            combined.remoteChanged = combined.remoteChanged || batchRemoteChanged;
            combined.losingEditsTrimmed = saturatingAdd(combined.losingEditsTrimmed, batchTrimmed);
        }

        combined.status = KeepasswmCore::Status::Ok;
        combined.rustElapsedUs = totalRustNs / 1000;
        return combined;
    }

    ShadowComparisonResult
    runShadowCheck(const PreMergeSnapshot& pre, const Database* postLocal, const Database* postRemote)
    {
        ShadowComparisonResult res;
        const MergePlanResult plan = planMerge(pre);
        res.rustElapsedUs = plan.rustElapsedUs;
        if (!plan.ok()) {
            res.matched = false;
            res.coreError = true;
            bumpCategory(res.categoryCounts, CategoryCoreError);
            return res;
        }

        res.losingEditsTrimmed = plan.losingEditsTrimmed;
        comparePlanAgainstPostDatabase(plan, pre, postLocal, /*isLocalSide=*/true, res.categoryCounts);
        if (postRemote) {
            comparePlanAgainstPostDatabase(plan, pre, postRemote, /*isLocalSide=*/false, res.categoryCounts);
        }
        res.matched = res.categoryCounts.isEmpty();
        return res;
    }

    Stats loadStats()
    {
        Stats stats;
        if (!config()) {
            return stats;
        }

        const QVariant trimmedVar = config()->get(Config::GUI_MergeLosingEditsTrimmed);
        bool trimmedOk = false;
        const qint64 trimmedSigned = trimmedVar.toLongLong(&trimmedOk);
        if (trimmedOk && trimmedSigned > 0) {
            stats.losingEditsTrimmed = static_cast<quint64>(trimmedSigned);
        }

        const QString raw = config()->get(Config::GUI_MergeShadowCheckStats).toString();
        if (raw.isEmpty()) {
            return stats;
        }

        QJsonParseError parseError;
        const QJsonDocument doc = QJsonDocument::fromJson(raw.toUtf8(), &parseError);
        if (parseError.error != QJsonParseError::NoError || !doc.isObject()) {
            return stats;
        }

        const QJsonObject root = doc.object();
        quint64 syncs = 0;
        quint64 diffs = 0;
        if (parseExactUint64(root.value(QStringLiteral("syncsChecked")), syncs)) {
            stats.syncsChecked = syncs;
        }
        if (parseExactUint64(root.value(QStringLiteral("differences")), diffs)) {
            stats.differences = diffs;
        }

        const QJsonObject catsObj = root.value(QStringLiteral("categories")).toObject();
        for (auto it = catsObj.constBegin(); it != catsObj.constEnd(); ++it) {
            if (!isAllowedCategory(it.key())) {
                continue;
            }
            quint64 count = 0;
            if (parseExactUint64(it.value(), count) && count > 0) {
                stats.categoryCounts.insert(it.key(), count);
            }
        }

        const QJsonArray recentArr = root.value(QStringLiteral("recentDiffs")).toArray();
        const qsizetype startIdx = std::max<qsizetype>(0, recentArr.size() - MaxRecentDiffs);
        for (qsizetype i = startIdx; i < recentArr.size(); ++i) {
            if (!recentArr.at(i).isObject()) {
                continue;
            }
            const QJsonObject recObj = recentArr.at(i).toObject();
            RecentDiffRecord rec;
            if (!parseExactUint64(recObj.value(QStringLiteral("seq")), rec.seq)) {
                continue;
            }
            const QJsonObject recCats = recObj.value(QStringLiteral("categories")).toObject();
            for (auto it = recCats.constBegin(); it != recCats.constEnd(); ++it) {
                if (!isAllowedCategory(it.key())) {
                    continue;
                }
                quint64 count = 0;
                if (parseExactUint64(it.value(), count) && count > 0) {
                    rec.categories.insert(it.key(), count);
                }
            }
            if (!rec.categories.isEmpty()) {
                stats.recentDiffs.append(std::move(rec));
            }
        }

        return stats;
    }

    void recordSyncResult(const ShadowComparisonResult& result)
    {
        if (!config()) {
            return;
        }

        Stats stats = loadStats();
        stats.syncsChecked = saturatingAddJsonSafe(stats.syncsChecked, 1);

        if (!result.matched) {
            stats.differences = saturatingAddJsonSafe(stats.differences, 1);
            QMap<QString, quint64> filteredCats;
            for (auto it = result.categoryCounts.constBegin(); it != result.categoryCounts.constEnd(); ++it) {
                if (!isAllowedCategory(it.key()) || it.value() == 0) {
                    continue;
                }
                filteredCats.insert(it.key(), it.value());
                stats.categoryCounts.insert(it.key(),
                                            saturatingAddJsonSafe(stats.categoryCounts.value(it.key(), 0), it.value()));
            }
            if (filteredCats.isEmpty()) {
                const QString errKey = QString::fromLatin1(CategoryCoreError);
                filteredCats.insert(errKey, 1);
                stats.categoryCounts.insert(errKey, saturatingAddJsonSafe(stats.categoryCounts.value(errKey, 0), 1));
            }
            stats.recentDiffs.append(RecentDiffRecord{stats.syncsChecked, std::move(filteredCats)});
            while (stats.recentDiffs.size() > MaxRecentDiffs) {
                stats.recentDiffs.removeFirst();
            }
        }

        if (!result.coreError && result.losingEditsTrimmed > 0) {
            stats.losingEditsTrimmed = saturatingAddJsonSafe(stats.losingEditsTrimmed, result.losingEditsTrimmed);
        }

        QJsonObject catsObj;
        for (auto it = stats.categoryCounts.constBegin(); it != stats.categoryCounts.constEnd(); ++it) {
            if (isAllowedCategory(it.key()) && it.value() > 0) {
                catsObj.insert(it.key(), static_cast<qint64>(it.value()));
            }
        }

        QJsonArray recentArr;
        for (const RecentDiffRecord& rec : stats.recentDiffs) {
            QJsonObject recCats;
            for (auto it = rec.categories.constBegin(); it != rec.categories.constEnd(); ++it) {
                if (isAllowedCategory(it.key()) && it.value() > 0) {
                    recCats.insert(it.key(), static_cast<qint64>(it.value()));
                }
            }
            if (recCats.isEmpty()) {
                continue;
            }
            QJsonObject recObj;
            recObj.insert(QStringLiteral("seq"), static_cast<qint64>(rec.seq));
            recObj.insert(QStringLiteral("categories"), recCats);
            recentArr.append(recObj);
        }

        QJsonObject root;
        root.insert(QStringLiteral("syncsChecked"), static_cast<qint64>(stats.syncsChecked));
        root.insert(QStringLiteral("differences"), static_cast<qint64>(stats.differences));
        root.insert(QStringLiteral("categories"), catsObj);
        root.insert(QStringLiteral("recentDiffs"), recentArr);

        config()->set(Config::GUI_MergeShadowCheckStats,
                      QString::fromUtf8(QJsonDocument(root).toJson(QJsonDocument::Compact)));
        config()->set(Config::GUI_MergeLosingEditsTrimmed, static_cast<qint64>(stats.losingEditsTrimmed));
        config()->sync();
    }

    void clearStats()
    {
        if (!config()) {
            return;
        }
        config()->remove(Config::GUI_MergeShadowCheckStats);
        config()->remove(Config::GUI_MergeLosingEditsTrimmed);
        config()->sync();
    }

    QString formatMergeCheckLine(const Stats& stats)
    {
        const QString syncsUnit = (stats.syncsChecked == 1) ? QCoreApplication::translate("MergeShadowCheck", "sync")
                                                            : QCoreApplication::translate("MergeShadowCheck", "syncs");
        const QString diffsUnit = (stats.differences == 1)
                                      ? QCoreApplication::translate("MergeShadowCheck", "difference")
                                      : QCoreApplication::translate("MergeShadowCheck", "differences");
        return QCoreApplication::translate("MergeShadowCheck", "Merge check: %1 %2, %3 %4")
            .arg(stats.syncsChecked)
            .arg(syncsUnit)
            .arg(stats.differences)
            .arg(diffsUnit);
    }

    QString formatTrimmedEditsLine(quint64 losingEditsTrimmed)
    {
        if (losingEditsTrimmed == 0) {
            return {};
        }
        return QCoreApplication::translate("MergeShadowCheck", "Trimmed losing edits: %1").arg(losingEditsTrimmed);
    }
} // namespace MergeShadowCheck
