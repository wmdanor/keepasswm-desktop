/*
 *  Copyright (C) 2018 KeePassXC Team <team@keepassxc.org>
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

#include "Merger.h"

#include "core/Global.h"
#include "core/Metadata.h"
#include "core/Tools.h"
#include "core/Totp.h"

#include <botan/mem_ops.h>

#include <QCryptographicHash>
#include <QHash>
#include <QPair>
#include <QSet>
#include <QtEndian>

#include <algorithm>
#include <cstring>
#include <limits>
#include <memory>
#include <queue>
#include <vector>

namespace
{
    // Minimum valid KDBX / keepasswm-core UTC Unix timestamp (0001-01-01T00:00:00Z).
    constexpr qint64 KpwmMinTime = -62135596800LL;

    int resolveEffectiveHistoryLimit(int a, int b)
    {
        const int normA = a < 0 ? -1 : a;
        const int normB = b < 0 ? -1 : b;
        if (normA == -1 || normB == -1) {
            return -1;
        }
        return qMax(normA, normB);
    }

    int compareBytesUnsigned(const QByteArray& a, const QByteArray& b)
    {
        const int minLen = qMin(a.size(), b.size());
        if (minLen > 0) {
            const int cmp = std::memcmp(a.constData(), b.constData(), static_cast<size_t>(minLen));
            if (cmp != 0) {
                return cmp < 0 ? -1 : 1;
            }
        }
        if (a.size() == b.size()) {
            return 0;
        }
        return a.size() < b.size() ? -1 : 1;
    }

    // Canonical norm_utf8 per rules/merge.md Section 3:
    // (1) Strip XML 1.0 invalid control characters (byte < 0x20 other than \t, \n, \r)
    //     and UTF-8 encodings of U+FFFE (EF BF BE) and U+FFFF (EF BF BF),
    // (2) Normalize CRLF and bare CR to LF (across any stripped chars).
    QByteArray normalizeCanonicalUtf8(const QString& text)
    {
        QByteArray utf8 = text.toUtf8();
        const qsizetype len = utf8.size();
        const auto* data = reinterpret_cast<const unsigned char*>(utf8.constData());

        bool needsNormalization = false;
        for (qsizetype i = 0; i < len; ++i) {
            const unsigned char b = data[i];
            if (b < 0x20 && b != '\t' && b != '\n') {
                needsNormalization = true;
                break;
            }
            if (b == 0xEF && len - i > 2 && data[i + 1] == 0xBF && (data[i + 2] == 0xBE || data[i + 2] == 0xBF)) {
                needsNormalization = true;
                break;
            }
        }
        if (!needsNormalization) {
            return utf8;
        }

        QByteArray normalized;
        normalized.reserve(len);
        bool pendingCr = false;
        qsizetype i = 0;
        while (i < len) {
            const unsigned char b = data[i];
            if (b < 0x20 && b != '\t' && b != '\n' && b != '\r') {
                ++i;
                continue;
            }
            if (b == 0xEF && len - i > 2 && data[i + 1] == 0xBF && (data[i + 2] == 0xBE || data[i + 2] == 0xBF)) {
                i += 3;
                continue;
            }
            if (b == '\r') {
                if (pendingCr) {
                    normalized.append('\n');
                }
                pendingCr = true;
            } else if (b == '\n') {
                normalized.append('\n');
                pendingCr = false;
            } else {
                if (pendingCr) {
                    normalized.append('\n');
                    pendingCr = false;
                }
                normalized.append(static_cast<char>(b));
            }
            ++i;
        }
        if (pendingCr) {
            normalized.append('\n');
        }
        if (!utf8.isEmpty()) {
            Botan::secure_scrub_memory(utf8.data(), static_cast<size_t>(utf8.size()));
        }
        return normalized;
    }

    QString trimAsciiWhitespace(const QString& text)
    {
        auto isAsciiSpace = [](QChar ch) {
            const ushort u = ch.unicode();
            return u == ' ' || u == '\t' || u == '\r' || u == '\n' || u == '\v' || u == '\f';
        };
        int start = 0;
        int end = text.size();
        while (start < end && isAsciiSpace(text.at(start))) {
            ++start;
        }
        while (end > start && isAsciiSpace(text.at(end - 1))) {
            --end;
        }
        return text.mid(start, end - start);
    }

    QString normalizedLowerHexRgbOrEmpty(const QString& color)
    {
        const QString trimmed = trimAsciiWhitespace(color);
        if (trimmed.size() != 7 || trimmed.at(0) != QLatin1Char('#')) {
            return {};
        }
        for (int i = 1; i < 7; ++i) {
            const ushort u = trimmed.at(i).unicode();
            const bool isHex = (u >= '0' && u <= '9') || (u >= 'a' && u <= 'f') || (u >= 'A' && u <= 'F');
            if (!isHex) {
                return {};
            }
        }
        return trimmed.toLower();
    }

    void setEntryModificationTime(Entry* entry, const QDateTime& modTimeUtc)
    {
        const bool oldUpdate = entry->canUpdateTimeinfo();
        const bool oldBlocked = entry->blockSignals(true);
        entry->setUpdateTimeinfo(false);
        TimeInfo ti = entry->timeInfo();
        ti.setLastModificationTime(modTimeUtc);
        entry->setTimeInfo(ti);
        entry->blockSignals(oldBlocked);
        entry->setUpdateTimeinfo(oldUpdate);
    }

    template <typename Item> void setItemLocationChangedUtc(Item* item, const QDateTime& locationChanged)
    {
        const QDateTime locUtc = locationChanged.toUTC();
        if (!item || !locUtc.isValid()) {
            return;
        }
        const bool oldUpdate = item->canUpdateTimeinfo();
        const bool oldBlocked = item->blockSignals(true);
        item->setUpdateTimeinfo(false);
        TimeInfo ti = item->timeInfo();
        ti.setLocationChanged(locUtc);
        item->setTimeInfo(ti);
        item->blockSignals(oldBlocked);
        item->setUpdateTimeinfo(oldUpdate);
    }

    struct EntryCanonicalFingerprint
    {
        QByteArray digest;
        quint64 size = 0;
    };

    // Shared single-pass canonical digest (kpwm-entry-digest-v1) and byte size (kpwm-entry-size-v1)
    // per keepasswm-core rules/merge.md Sections 3 and 4.
    EntryCanonicalFingerprint computeEntryCanonicalFingerprint(const Entry* entry, bool computeDigest)
    {
        if (!entry) {
            return {};
        }
        QCryptographicHash hash(QCryptographicHash::Sha256);
        quint64 canonicalSize = 0;

        if (computeDigest) {
            constexpr char DomainSeparator[] = "kpwm-entry-digest-v1";
            hash.addData(DomainSeparator, sizeof(DomainSeparator));
        }

        auto addU8 = [&hash, computeDigest](quint8 value) {
            if (!computeDigest) {
                return;
            }
            const char byte = static_cast<char>(value);
            hash.addData(&byte, 1);
        };
        auto addU32 = [&hash, computeDigest](quint32 value) {
            if (!computeDigest) {
                return;
            }
            const quint32 be = qToBigEndian(value);
            hash.addData(reinterpret_cast<const char*>(&be), sizeof(be));
        };
        auto addI64 = [&hash, computeDigest](qint64 value) {
            if (!computeDigest) {
                return;
            }
            const qint64 be = qToBigEndian(value);
            hash.addData(reinterpret_cast<const char*>(&be), sizeof(be));
        };
        auto addBytes = [&hash, &addU32, computeDigest](const QByteArray& bytes) {
            if (!computeDigest) {
                return;
            }
            addU32(static_cast<quint32>(bytes.size()));
            if (!bytes.isEmpty()) {
                hash.addData(bytes);
            }
        };
        auto addStr = [&addBytes, &canonicalSize](const QString& text, bool countSize, bool scrub = false) {
            QByteArray utf8 = normalizeCanonicalUtf8(text);
            if (countSize) {
                canonicalSize += static_cast<quint64>(utf8.size());
            }
            addBytes(utf8);
            if (scrub && !utf8.isEmpty()) {
                Botan::secure_scrub_memory(utf8.data(), static_cast<size_t>(utf8.size()));
            }
        };

        // 1. UUID (16 raw RFC 4122 bytes)
        if (computeDigest) {
            hash.addData(entry->uuid().toRfc4122());
        }

        // 2. Strings (ensuring all 5 standard keys are present, sorted by raw UTF-8 key bytes)
        struct KeyedString
        {
            QByteArray keyUtf8;
            QString value;
            bool scrub = false;
        };
        QList<KeyedString> stringFields;
        QSet<QString> seenStringKeys;
        if (const auto* attributes = entry->attributes()) {
            for (const QString& key : attributes->keys()) {
                seenStringKeys.insert(key);
                const bool scrub = attributes->isProtected(key) || key == EntryAttributes::PasswordKey;
                stringFields.append({key.toUtf8(), attributes->value(key), scrub});
            }
        }
        for (const QString& stdKey : EntryAttributes::DefaultAttributes) {
            if (!seenStringKeys.contains(stdKey)) {
                stringFields.append({stdKey.toUtf8(), QString(), stdKey == EntryAttributes::PasswordKey});
            }
        }
        if (computeDigest) {
            std::sort(stringFields.begin(), stringFields.end(), [](const KeyedString& a, const KeyedString& b) {
                return compareBytesUnsigned(a.keyUtf8, b.keyUtf8) < 0;
            });
        }
        addU32(static_cast<quint32>(stringFields.size()));
        for (const KeyedString& item : asConst(stringFields)) {
            canonicalSize += static_cast<quint64>(item.keyUtf8.size());
            addBytes(item.keyUtf8);
            addStr(item.value, /*countSize=*/true, item.scrub);
        }

        // 3. Binaries (attachments, sorted by raw UTF-8 name bytes)
        struct KeyedBinary
        {
            QByteArray nameUtf8;
            QString key;
        };
        QList<KeyedBinary> binaryFields;
        if (const auto* attachments = entry->attachments()) {
            for (const QString& key : attachments->keys()) {
                binaryFields.append({key.toUtf8(), key});
            }
            if (computeDigest) {
                std::sort(binaryFields.begin(), binaryFields.end(), [](const KeyedBinary& a, const KeyedBinary& b) {
                    return compareBytesUnsigned(a.nameUtf8, b.nameUtf8) < 0;
                });
            }
            addU32(static_cast<quint32>(binaryFields.size()));
            for (const KeyedBinary& item : asConst(binaryFields)) {
                canonicalSize += static_cast<quint64>(item.nameUtf8.size());
                addBytes(item.nameUtf8);
                const QByteArray rawData = attachments->value(item.key);
                canonicalSize += static_cast<quint64>(rawData.size());
                addBytes(rawData);
            }
        } else {
            addU32(0);
        }

        // 4. Tags (ASCII-trimmed, non-empty, deduplicated, sorted by raw UTF-8 bytes)
        QList<QByteArray> normalizedTags;
        for (const QString& tag : entry->tagList()) {
            const QString trimmed = trimAsciiWhitespace(tag);
            if (!trimmed.isEmpty()) {
                normalizedTags.append(normalizeCanonicalUtf8(trimmed));
            }
        }
        std::sort(normalizedTags.begin(), normalizedTags.end(), [](const QByteArray& a, const QByteArray& b) {
            return compareBytesUnsigned(a, b) < 0;
        });
        normalizedTags.erase(std::unique(normalizedTags.begin(), normalizedTags.end()), normalizedTags.end());
        addU32(static_cast<quint32>(normalizedTags.size()));
        for (const QByteArray& tagUtf8 : asConst(normalizedTags)) {
            canonicalSize += static_cast<quint64>(tagUtf8.size());
            addBytes(tagUtf8);
        }

        // 5. OverrideUrl
        addStr(entry->overrideUrl(), /*countSize=*/true);

        // 6. Expiry
        if (computeDigest) {
            const TimeInfo& ti = entry->timeInfo();
            const bool expires = ti.expires();
            const qint64 expirySec =
                (expires && ti.expiryTime().isValid()) ? ti.expiryTime().toUTC().toSecsSinceEpoch() : 0;
            addU8(expires ? 1u : 0u);
            addI64(expirySec);
        }

        // 7. Icon (effectiveIconId = 0 when customIconUuid is non-null, plus 16 raw UUID bytes)
        if (computeDigest) {
            const QUuid customIconUuid = entry->iconUuid();
            const quint32 effectiveIconId =
                customIconUuid.isNull() ? static_cast<quint32>(qMax(0, entry->iconNumber())) : 0u;
            addU32(effectiveIconId);
            hash.addData(customIconUuid.toRfc4122());
        }

        // 8. Colors (lowercase #rrggbb or empty; excluded from kpwm-entry-size-v1)
        if (computeDigest) {
            addStr(normalizedLowerHexRgbOrEmpty(entry->foregroundColor()), /*countSize=*/false);
            addStr(normalizedLowerHexRgbOrEmpty(entry->backgroundColor()), /*countSize=*/false);
        }

        // 9. AutoType
        addU8(entry->autoTypeEnabled() ? 1u : 0u);
        addU32(static_cast<quint32>(qMax(0, entry->autoTypeObfuscation())));
        addStr(entry->defaultAutoTypeSequence(), /*countSize=*/true);
        QList<QPair<QByteArray, QByteArray>> associations;
        if (const auto* autoTypeAssociations = entry->autoTypeAssociations()) {
            const auto all = autoTypeAssociations->getAll();
            associations.reserve(all.size());
            for (const auto& assoc : all) {
                associations.append({normalizeCanonicalUtf8(assoc.window), normalizeCanonicalUtf8(assoc.sequence)});
            }
        }
        if (computeDigest) {
            std::sort(associations.begin(),
                      associations.end(),
                      [](const QPair<QByteArray, QByteArray>& a, const QPair<QByteArray, QByteArray>& b) {
                          const int winCmp = compareBytesUnsigned(a.first, b.first);
                          if (winCmp != 0) {
                              return winCmp < 0;
                          }
                          return compareBytesUnsigned(a.second, b.second) < 0;
                      });
        }
        addU32(static_cast<quint32>(associations.size()));
        for (const auto& assoc : asConst(associations)) {
            canonicalSize += static_cast<quint64>(assoc.first.size()) + static_cast<quint64>(assoc.second.size());
            addBytes(assoc.first);
            addBytes(assoc.second);
        }

        // 10. CustomData (excluding volatile auto-generated keys _LAST_MODIFIED and KPXC_RANDOM_SLUG)
        struct KeyedCustomData
        {
            QByteArray keyUtf8;
            QString key;
        };
        QList<KeyedCustomData> customDataFields;
        if (const auto* customData = entry->customData()) {
            for (const QString& key : customData->keys()) {
                if (customData->isAutoGenerated(key)) {
                    continue;
                }
                customDataFields.append({key.toUtf8(), key});
            }
            if (computeDigest) {
                std::sort(customDataFields.begin(),
                          customDataFields.end(),
                          [](const KeyedCustomData& a, const KeyedCustomData& b) {
                              return compareBytesUnsigned(a.keyUtf8, b.keyUtf8) < 0;
                          });
            }
            addU32(static_cast<quint32>(customDataFields.size()));
            for (const KeyedCustomData& item : asConst(customDataFields)) {
                canonicalSize += static_cast<quint64>(item.keyUtf8.size());
                addBytes(item.keyUtf8);
                addStr(customData->value(item.key), /*countSize=*/true, customData->isProtected(item.key));
            }
        } else {
            addU32(0);
        }

        return {computeDigest ? hash.result() : QByteArray(), canonicalSize};
    }
} // namespace

// Shared cross-platform canonical content digest (kpwm-entry-digest-v1).
// Matches KeePassWM Android (PwEntryMergeUtil.ComputeContentDigest) byte-for-byte so both platforms
// always pick the identical same-second winner and deduplicate/compare entry & history revisions
// independently of volatile metadata. Intentionally omits string isProtected and excludeFromReports
// (QualityCheck) to match the v1 format on Android.
QByteArray Merger::entryContentDigest(const Entry* entry)
{
    return computeEntryCanonicalFingerprint(entry, /*computeDigest=*/true).digest;
}

// Shared cross-platform canonical revision byte size (kpwm-entry-size-v1).
// Computed over the exact canonical fields hashed by kpwm-entry-digest-v1 so Desktop and Android
// always agree on HistoryMaxSize budgets.
quint64 Merger::entryContentSize(const Entry* entry)
{
    return computeEntryCanonicalFingerprint(entry, /*computeDigest=*/false).size;
}

Merger::Change::Change(Type type, QString details)
    : m_type{type}
    , m_details{std::move(details)}
{
}

Merger::Change::Change(Type type, const Group& group, QString details)
    : m_type{type}
    , m_group{group.fullPath()}
    , m_uuid{group.uuid()}
    , m_details{std::move(details)}
    , m_isGroup{true}
{
}
Merger::Change::Change(Type type, const Entry& entry, QString details)
    : m_type{type}
    , m_title{entry.title()}
    , m_uuid{entry.uuid()}
    , m_details{std::move(details)}
{
    if (const auto* group = entry.group()) {
        m_group = group->fullPath();
    }
}
Merger::Change::Change(QString details)
    : m_details{std::move(details)}
{
}

bool Merger::Change::operator==(const Merger::Change& other) const
{
    return m_type == other.m_type && m_group == other.m_group && m_title == other.m_title && m_uuid == other.m_uuid
           && m_details == other.m_details && m_isGroup == other.m_isGroup;
}

bool Merger::Change::operator!=(const Merger::Change& other) const
{
    return !(*this == other);
}

Merger::Change::Type Merger::Change::type() const
{
    return m_type;
}
const QString& Merger::Change::title() const
{
    return m_title;
}
const QString& Merger::Change::group() const
{
    return m_group;
}
const QUuid& Merger::Change::uuid() const
{
    return m_uuid;
}
const QString& Merger::Change::details() const
{
    return m_details;
}
bool Merger::Change::isGroup() const
{
    return m_isGroup;
}

QString Merger::Change::typeString() const
{
    switch (m_type) {
    case Type::Added:
        return tr("Added");
    case Type::Modified:
        return tr("Modified");
    case Type::Moved:
        return tr("Moved");
    case Type::Deleted:
        return tr("Deleted");
    case Type::Metadata:
        return "Metadata";
    case Type::Unspecified:
        return "";
    default:
        return "?";
    }
}

QString Merger::Change::toString() const
{
    QString result;
    if (m_type != Type::Unspecified) {
        result += QString("%1: ").arg(typeString());
    }
    if (!m_group.isEmpty()) {
        result += QString("'%1'").arg(m_group);
    }
    if (!m_title.isEmpty()) {
        result += QString("/'%1'").arg(m_title);
    }
    if (!m_uuid.isNull()) {
        result += QString(" [%1]").arg(m_uuid.toString());
    }
    if (!m_details.isEmpty()) {
        result += QString(" (%1)").arg(m_details);
    }
    return result;
}

Merger::Merger(const Database* sourceDb, Database* targetDb)
    : m_mode(Group::Default)
{
    if (!sourceDb || !targetDb) {
        Q_ASSERT(sourceDb && targetDb);
        return;
    }

    m_context = MergeContext{
        sourceDb, targetDb, sourceDb->rootGroup(), targetDb->rootGroup(), sourceDb->rootGroup(), targetDb->rootGroup()};
}

Merger::Merger(const Group* sourceGroup, Group* targetGroup)
    : m_mode(Group::Default)
{
    if (!sourceGroup || !targetGroup) {
        Q_ASSERT(sourceGroup && targetGroup);
        return;
    }

    m_context = MergeContext{sourceGroup->database(),
                             targetGroup->database(),
                             sourceGroup->database()->rootGroup(),
                             targetGroup->database()->rootGroup(),
                             sourceGroup,
                             targetGroup};
}

void Merger::setForcedMergeMode(Group::MergeMode mode)
{
    m_mode = mode;
}

void Merger::resetForcedMergeMode()
{
    m_mode = Group::Default;
}

void Merger::setSkipDatabaseCustomData(bool state)
{
    m_skipCustomData = state;
}

void Merger::setSyncMerge(bool state)
{
    m_syncMerge = state;
}

bool Merger::hasError() const
{
    return !m_lastError.isEmpty();
}

const QString& Merger::lastError() const
{
    return m_lastError;
}

bool Merger::usesSymmetricHistoryLimits(const MergeContext& context) const
{
    return m_syncMerge && !m_skipCustomData && context.m_sourceDb && context.m_targetDb
           && m_context.m_sourceGroup == m_context.m_sourceRootGroup
           && m_context.m_targetGroup == m_context.m_targetRootGroup;
}

QPair<int, int> Merger::effectiveHistoryLimits(const MergeContext& context) const
{
    const auto* targetMeta = context.m_targetDb ? context.m_targetDb->metadata() : nullptr;
    const auto* sourceMeta = context.m_sourceDb ? context.m_sourceDb->metadata() : nullptr;
    const int targetMaxItems = targetMeta ? targetMeta->historyMaxItems() : -1;
    const int targetMaxSize = targetMeta ? targetMeta->historyMaxSize() : -1;
    if (!usesSymmetricHistoryLimits(context) || !sourceMeta || !targetMeta) {
        return {targetMaxItems < 0 ? -1 : targetMaxItems, targetMaxSize < 0 ? -1 : targetMaxSize};
    }
    return {resolveEffectiveHistoryLimit(targetMaxItems, sourceMeta->historyMaxItems()),
            resolveEffectiveHistoryLimit(targetMaxSize, sourceMeta->historyMaxSize())};
}

bool Merger::validateHistoryBounds(const MergeContext& context)
{
    if (!context.m_sourceGroup || !context.m_targetGroup || !context.m_targetRootGroup) {
        return true;
    }
    const auto limits = effectiveHistoryLimits(context);
    if (limits.first == 0) {
        // Section 6.3 Step 2 fast path returns before timestamp clamping.
        return true;
    }

    const Group::MergeMode rootMergeMode = (m_mode == Group::Default) ? context.m_targetGroup->mergeMode() : m_mode;

    QHash<QUuid, qint64> mergedDeletionSecs;
    if (rootMergeMode == Group::Synchronize && context.m_targetDb && context.m_sourceDb) {
        auto recordDeletions = [&mergedDeletionSecs](const QList<DeletedObject>& list) {
            for (const auto& obj : list) {
                const QDateTime dt = Clock::serialized(obj.deletionTime);
                if (!dt.isValid()) {
                    continue;
                }
                const qint64 sec = dt.toUTC().toSecsSinceEpoch();
                auto it = mergedDeletionSecs.find(obj.uuid);
                if (it == mergedDeletionSecs.end() || sec > it.value()) {
                    mergedDeletionSecs.insert(obj.uuid, sec);
                }
            }
        };
        recordDeletions(context.m_targetDb->deletedObjects());
        recordDeletions(context.m_sourceDb->deletedObjects());
    }

    auto willBeDeleted = [&](const Entry* entry) {
        if (rootMergeMode != Group::Synchronize || !entry) {
            return false;
        }
        auto it = mergedDeletionSecs.constFind(entry->uuid());
        if (it == mergedDeletionSecs.constEnd()) {
            return false;
        }
        const QDateTime dt = Clock::serialized(entry->timeInfo().lastModificationTime());
        return dt.isValid() && dt.toUTC().toSecsSinceEpoch() < it.value();
    };

    // Fast mathematical bound: an entry with at most N history candidates can only hit KpwmMinTime
    // if its current timestamp or at least one candidate timestamp is <= KpwmMinTime + N.
    auto entryNeedsExactCheck = [](const Entry* a, const Entry* b) {
        const qint64 maxCandidates =
            static_cast<qint64>((a ? a->historyItems().size() : 0) + (b ? b->historyItems().size() : 0) + 1);
        const qint64 safeThreshold = KpwmMinTime + maxCandidates;
        auto hasNearMinTime = [safeThreshold](const Entry* e) {
            if (!e) {
                return false;
            }
            const QDateTime curDt = Clock::serialized(e->timeInfo().lastModificationTime());
            if (curDt.isValid() && curDt.toUTC().toSecsSinceEpoch() <= safeThreshold) {
                return true;
            }
            for (const Entry* h : e->historyItems()) {
                const QDateTime hDt = Clock::serialized(h->timeInfo().lastModificationTime());
                if (hDt.isValid() && hDt.toUTC().toSecsSinceEpoch() <= safeThreshold) {
                    return true;
                }
            }
            return false;
        };
        return hasNearMinTime(a) || hasNearMinTime(b);
    };

    QSet<QUuid> sourceUuids;
    const QList<Entry*> sourceEntries = context.m_sourceGroup->entriesRecursive(false);
    for (const Entry* sourceEntry : sourceEntries) {
        if (!sourceEntry) {
            continue;
        }
        sourceUuids.insert(sourceEntry->uuid());
        const Entry* targetEntry = context.m_targetRootGroup->findEntryByUuid(sourceEntry->uuid());
        if (targetEntry) {
            if (!entryNeedsExactCheck(sourceEntry, targetEntry)) {
                continue;
            }
            int comparison = compare(targetEntry->timeInfo().lastModificationTime(),
                                     sourceEntry->timeInfo().lastModificationTime(),
                                     CompareItemIgnoreMilliseconds);
            const EntryCanonicalFingerprint targetFp =
                computeEntryCanonicalFingerprint(targetEntry, /*computeDigest=*/true);
            const EntryCanonicalFingerprint sourceFp =
                computeEntryCanonicalFingerprint(sourceEntry, /*computeDigest=*/true);
            if (comparison == 0) {
                comparison = compareBytesUnsigned(targetFp.digest, sourceFp.digest);
            }
            Group::MergeMode entryMergeMode = m_mode;
            if (entryMergeMode == Group::Default && targetEntry->group()) {
                entryMergeMode = targetEntry->group()->mergeMode();
            }
            QList<PlacedHistoryItem> kept;
            bool changed = false;
            const bool ok = (comparison < 0) ? planMergedHistory(targetEntry,
                                                                 sourceEntry,
                                                                 entryMergeMode,
                                                                 limits.first,
                                                                 limits.second,
                                                                 sourceFp.digest,
                                                                 sourceFp.size,
                                                                 targetFp.digest,
                                                                 targetFp.size,
                                                                 /*targetIsLocalSide=*/false,
                                                                 kept,
                                                                 changed)
                                             : planMergedHistory(sourceEntry,
                                                                 targetEntry,
                                                                 entryMergeMode,
                                                                 limits.first,
                                                                 limits.second,
                                                                 targetFp.digest,
                                                                 targetFp.size,
                                                                 sourceFp.digest,
                                                                 sourceFp.size,
                                                                 /*targetIsLocalSide=*/true,
                                                                 kept,
                                                                 changed);
            if (!ok) {
                return false;
            }
        } else if (rootMergeMode == Group::Synchronize && !sourceEntry->historyItems().isEmpty()
                   && !willBeDeleted(sourceEntry) && entryNeedsExactCheck(sourceEntry, nullptr)) {
            QList<PlacedHistoryItem> kept;
            bool changed = false;
            if (!planMergedHistory(nullptr,
                                   sourceEntry,
                                   rootMergeMode,
                                   limits.first,
                                   limits.second,
                                   {},
                                   0,
                                   {},
                                   0,
                                   /*targetIsLocalSide=*/false,
                                   kept,
                                   changed)) {
                return false;
            }
        }
    }

    if (rootMergeMode == Group::Synchronize) {
        const QList<Entry*> targetEntries = context.m_targetGroup->entriesRecursive(false);
        for (const Entry* entry : targetEntries) {
            if (!entry || sourceUuids.contains(entry->uuid()) || entry->historyItems().isEmpty() || willBeDeleted(entry)
                || !entryNeedsExactCheck(entry, nullptr)) {
                continue;
            }
            QList<PlacedHistoryItem> kept;
            bool changed = false;
            if (!planMergedHistory(nullptr,
                                   entry,
                                   rootMergeMode,
                                   limits.first,
                                   limits.second,
                                   {},
                                   0,
                                   {},
                                   0,
                                   /*targetIsLocalSide=*/true,
                                   kept,
                                   changed)) {
                return false;
            }
        }
    }

    return true;
}

Merger::ChangeList Merger::merge(bool dryRun)
{
    m_dryRun = dryRun;
    m_lastError.clear();

    // Pre-validate MIN_TIME history bounds read-only before mutating any entry, deletion,
    // or metadata so a bound failure always leaves targetDb completely untouched.
    if (!validateHistoryBounds(m_context)) {
        m_dryRun = false;
        return {};
    }

    // Order of merge steps is important - it is possible that we
    // create some items before deleting them afterwards
    ChangeList changes;
    QSet<QUuid> resolvedEntries;
    QSet<QUuid> addedEntries;
    changes << mergeGroup(m_context, resolvedEntries, addedEntries);
    if (!hasError()) {
        changes << mergeDeletions(m_context);
    }
    if (!hasError()) {
        changes << normalizeTargetOnlyHistories(m_context, resolvedEntries, addedEntries);
    }
    if (!hasError()) {
        changes << mergeMetadata(m_context);
    }
    if (hasError()) {
        m_dryRun = false;
        return {};
    }

    // Cancel transient Added + Deleted pairs for the same (isGroup, UUID) within one merge pass
    // (e.g. an entry cloned from sourceDb in mergeGroup() and immediately erased by
    // targetDb's newer tombstone in mergeDeletions()), so net-unchanged targets do not
    // report spurious changes or trigger unnecessary re-uploads.
    if (!m_dryRun) {
        using ItemKey = QPair<bool, QUuid>;
        QSet<ItemKey> addedItems;
        QSet<ItemKey> deletedItems;
        for (const auto& change : asConst(changes)) {
            const QUuid uuid = change.uuid();
            if (uuid.isNull()) {
                continue;
            }
            const ItemKey key{change.isGroup(), uuid};
            if (change.type() == Change::Type::Added) {
                addedItems.insert(key);
            } else if (change.type() == Change::Type::Deleted) {
                deletedItems.insert(key);
            }
        }
        const QSet<ItemKey> transientItems = addedItems & deletedItems;
        if (!transientItems.isEmpty()) {
            ChangeList filtered;
            filtered.reserve(changes.size());
            for (const auto& change : asConst(changes)) {
                const QUuid uuid = change.uuid();
                if (!uuid.isNull() && transientItems.contains(ItemKey{change.isGroup(), uuid})
                    && (change.type() == Change::Type::Added || change.type() == Change::Type::Deleted)) {
                    continue;
                }
                filtered.append(change);
            }
            changes = std::move(filtered);
        }
    }

    // At this point we have a list of changes we may want to show the user
    if (!changes.isEmpty() && !dryRun) {
        m_context.m_targetDb->markAsModified();
    }
    m_dryRun = false;
    return changes;
}

Merger::ChangeList
Merger::mergeGroup(const MergeContext& context, QSet<QUuid>& resolvedEntries, QSet<QUuid>& addedEntries)
{
    ChangeList changes;
    // merge entries
    const QList<Entry*> sourceEntries = context.m_sourceGroup->entries();
    for (Entry* sourceEntry : sourceEntries) {
        Entry* targetEntry = context.m_targetRootGroup->findEntryByUuid(sourceEntry->uuid());
        if (!targetEntry) {
            // This entry does not exist at all. Create it.
            addedEntries.insert(sourceEntry->uuid());
            changes << Change(Change::Type::Added, *sourceEntry);
            if (!m_dryRun) {
                targetEntry = sourceEntry->clone(Entry::CloneIncludeHistory);
                moveEntry(targetEntry, context.m_targetGroup);
            }
        } else {
            resolvedEntries.insert(sourceEntry->uuid());
            // Entry is already present in the database. Update it.
            const bool locationChanged = compare(targetEntry->timeInfo().locationChanged(),
                                                 sourceEntry->timeInfo().locationChanged(),
                                                 CompareItemIgnoreMilliseconds)
                                         < 0;
            if (locationChanged) {
                if (targetEntry->group() != context.m_targetGroup) {
                    changes << Change(Change::Type::Moved,
                                      *sourceEntry,
                                      tr("Previous location: %1").arg(targetEntry->group()->name()));
                    if (!m_dryRun) {
                        moveEntry(targetEntry, context.m_targetGroup);
                    }
                } else {
                    changes << Change(Change::Type::Metadata, tr("Updated entry location timestamp"));
                }
                if (!m_dryRun) {
                    setItemLocationChangedUtc(targetEntry, sourceEntry->timeInfo().locationChanged());
                }
            }
            changes << resolveEntryConflict(context, sourceEntry, targetEntry);
            if (hasError()) {
                return {};
            }
        }
    }

    // merge child groups recursively
    const QList<Group*> sourceChildGroups = context.m_sourceGroup->children();
    for (Group* sourceChildGroup : sourceChildGroups) {
        bool groupCreated = false;
        Group* targetChildGroup = context.m_targetRootGroup->findGroupByUuid(sourceChildGroup->uuid());
        if (!targetChildGroup) {
            changes << Change(
                Change::Type::Added,
                *sourceChildGroup,
                tr("Number of entries in group: %1").arg(QString::number(sourceChildGroup->entries().size())));
            // Create the target group, it will be cleaned up later if in dry run mode
            targetChildGroup = sourceChildGroup->clone(Entry::CloneNoFlags, Group::CloneNoFlags);
            groupCreated = true;
            if (!m_dryRun) {
                moveGroup(targetChildGroup, context.m_targetGroup);
                setItemLocationChangedUtc(targetChildGroup, sourceChildGroup->timeInfo().locationChanged());
            }
        } else {
            const bool locationChanged = compare(targetChildGroup->timeInfo().locationChanged(),
                                                 sourceChildGroup->timeInfo().locationChanged(),
                                                 CompareItemIgnoreMilliseconds)
                                         < 0;
            if (locationChanged && targetChildGroup != context.m_targetRootGroup) {
                if (targetChildGroup->parent() != context.m_targetGroup) {
                    changes << Change(Change::Type::Moved,
                                      *sourceChildGroup,
                                      tr("Previous location: %1").arg(targetChildGroup->name()));
                    if (!m_dryRun) {
                        moveGroup(targetChildGroup, context.m_targetGroup);
                    }
                } else {
                    changes << Change(Change::Type::Metadata, tr("Updated group location timestamp"));
                }
                if (!m_dryRun) {
                    setItemLocationChangedUtc(targetChildGroup, sourceChildGroup->timeInfo().locationChanged());
                }
            }
            changes << resolveGroupConflict(context, sourceChildGroup, targetChildGroup);
        }
        MergeContext subcontext{context.m_sourceDb,
                                context.m_targetDb,
                                context.m_sourceRootGroup,
                                context.m_targetRootGroup,
                                sourceChildGroup,
                                targetChildGroup};
        changes << mergeGroup(subcontext, resolvedEntries, addedEntries);
        // Cleanup the temporary target group structure
        if (m_dryRun && groupCreated) {
            delete subcontext.m_targetGroup;
        }
        if (hasError()) {
            return {};
        }
    }
    return changes;
}

Merger::ChangeList Merger::normalizeTargetOnlyHistories(const MergeContext& context,
                                                        const QSet<QUuid>& resolvedEntries,
                                                        const QSet<QUuid>& addedEntries)
{
    ChangeList changes;
    if (!context.m_targetGroup) {
        return changes;
    }
    Group::MergeMode mergeMode = m_mode == Group::Default ? context.m_targetGroup->mergeMode() : m_mode;
    if (mergeMode != Group::Synchronize) {
        return changes;
    }

    const auto limits = effectiveHistoryLimits(context);
    const QList<Entry*> targetEntries = context.m_targetGroup->entriesRecursive(false);
    for (Entry* entry : targetEntries) {
        if (!entry || resolvedEntries.contains(entry->uuid()) || entry->historyItems().isEmpty()) {
            continue;
        }
        const bool targetIsLocalSide = !addedEntries.contains(entry->uuid());
        const bool changed =
            mergeHistory(nullptr, entry, mergeMode, limits.first, limits.second, {}, 0, {}, 0, targetIsLocalSide);
        if (hasError()) {
            return {};
        }
        if (changed && targetIsLocalSide) {
            changes << Change(Change::Type::Modified, *entry, tr("History"));
        }
    }
    return changes;
}

Merger::ChangeList
Merger::resolveGroupConflict(const MergeContext& context, const Group* sourceChildGroup, Group* targetChildGroup)
{
    Q_UNUSED(context);
    ChangeList changes;

    const QDateTime timeExisting = targetChildGroup->timeInfo().lastModificationTime();
    const QDateTime timeOther = sourceChildGroup->timeInfo().lastModificationTime();

    // only if the other group is newer, update the existing one. A saved database has no milliseconds.
    if (compare(timeExisting, timeOther, CompareItemIgnoreMilliseconds) < 0) {
        QStringList modifications;
        auto updateIfNecessary = [&modifications, this](const auto& targetValue,
                                                        const auto& sourceValue,
                                                        auto&& updateFunction,
                                                        const QString& modification) {
            if (targetValue != sourceValue) {
                modifications << modification;
                if (!m_dryRun) {
                    updateFunction(sourceValue);
                }
                return true;
            }
            return false;
        };
        updateIfNecessary(
            targetChildGroup->name(),
            sourceChildGroup->name(),
            [&](auto&& newValue) { targetChildGroup->setName(newValue); },
            tr("Group name"));
        updateIfNecessary(
            targetChildGroup->notes(),
            sourceChildGroup->notes(),
            [&](auto&& newValue) { targetChildGroup->setNotes(newValue); },
            tr("Notes"));
        if (sourceChildGroup->iconNumber() == 0) {
            updateIfNecessary(
                targetChildGroup->iconUuid(),
                sourceChildGroup->iconUuid(),
                [&](auto&& newValue) { targetChildGroup->setIcon(newValue); },
                tr("Icon (UUID)"));
        } else {
            updateIfNecessary(
                targetChildGroup->iconNumber(),
                sourceChildGroup->iconNumber(),
                [&](auto&& newValue) { targetChildGroup->setIcon(newValue); },
                tr("Icon (Number)"));
        }
        updateIfNecessary(
            targetChildGroup->timeInfo().expiryTime(),
            sourceChildGroup->timeInfo().expiryTime(),
            [&](auto&& newValue) { targetChildGroup->setExpiryTime(newValue); },
            tr("Expiry time"));
        updateIfNecessary(
            timeExisting,
            timeOther,
            [&](auto&& newValue) {
                TimeInfo timeInfo = targetChildGroup->timeInfo();
                timeInfo.setLastModificationTime(newValue);
                targetChildGroup->setTimeInfo(timeInfo);
            },
            tr("Modification time"));
        changes << Change(Change::Type::Modified, *sourceChildGroup, modifications.join(", "));
    }
    return changes;
}

void Merger::moveEntry(Entry* entry, Group* targetGroup)
{
    if (m_dryRun) {
        return;
    }

    Q_ASSERT(entry);
    Group* sourceGroup = entry->group();
    if (sourceGroup == targetGroup) {
        return;
    }
    const bool sourceGroupUpdateTimeInfo = sourceGroup ? sourceGroup->canUpdateTimeinfo() : false;
    if (sourceGroup) {
        sourceGroup->setUpdateTimeinfo(false);
    }
    const bool targetGroupUpdateTimeInfo = targetGroup ? targetGroup->canUpdateTimeinfo() : false;
    if (targetGroup) {
        targetGroup->setUpdateTimeinfo(false);
    }
    const bool entryUpdateTimeInfo = entry->canUpdateTimeinfo();
    entry->setUpdateTimeinfo(false);

    entry->setGroup(targetGroup);

    entry->setUpdateTimeinfo(entryUpdateTimeInfo);
    if (targetGroup) {
        targetGroup->setUpdateTimeinfo(targetGroupUpdateTimeInfo);
    }
    if (sourceGroup) {
        sourceGroup->setUpdateTimeinfo(sourceGroupUpdateTimeInfo);
    }
}

void Merger::moveGroup(Group* group, Group* targetGroup)
{
    if (m_dryRun) {
        return;
    }

    Q_ASSERT(group);
    Group* sourceGroup = group->parentGroup();
    if (sourceGroup == targetGroup) {
        return;
    }
    const bool sourceGroupUpdateTimeInfo = sourceGroup ? sourceGroup->canUpdateTimeinfo() : false;
    if (sourceGroup) {
        sourceGroup->setUpdateTimeinfo(false);
    }
    const bool targetGroupUpdateTimeInfo = targetGroup ? targetGroup->canUpdateTimeinfo() : false;
    if (targetGroup) {
        targetGroup->setUpdateTimeinfo(false);
    }
    const bool groupUpdateTimeInfo = group->canUpdateTimeinfo();
    group->setUpdateTimeinfo(false);

    group->setParent(targetGroup);

    group->setUpdateTimeinfo(groupUpdateTimeInfo);
    if (targetGroup) {
        targetGroup->setUpdateTimeinfo(targetGroupUpdateTimeInfo);
    }
    if (sourceGroup) {
        sourceGroup->setUpdateTimeinfo(sourceGroupUpdateTimeInfo);
    }
}

void Merger::eraseEntry(Entry* entry)
{
    if (m_dryRun) {
        return;
    }

    Database* database = entry->database();
    // most simple method to remove an item from DeletedObjects :(
    const QList<DeletedObject> deletions = database->deletedObjects();
    Group* parentGroup = entry->group();
    const bool groupUpdateTimeInfo = parentGroup ? parentGroup->canUpdateTimeinfo() : false;
    if (parentGroup) {
        parentGroup->setUpdateTimeinfo(false);
    }
    delete entry;
    if (parentGroup) {
        parentGroup->setUpdateTimeinfo(groupUpdateTimeInfo);
    }
    database->setDeletedObjects(deletions);
}

void Merger::eraseGroup(Group* group)
{
    if (m_dryRun) {
        return;
    }

    Database* database = group->database();
    // most simple method to remove an item from DeletedObjects :(
    const QList<DeletedObject> deletions = database->deletedObjects();
    Group* parentGroup = group->parentGroup();
    const bool groupUpdateTimeInfo = parentGroup ? parentGroup->canUpdateTimeinfo() : false;
    if (parentGroup) {
        parentGroup->setUpdateTimeinfo(false);
    }
    delete group;
    if (parentGroup) {
        parentGroup->setUpdateTimeinfo(groupUpdateTimeInfo);
    }
    database->setDeletedObjects(deletions);
}

Merger::ChangeList Merger::resolveEntryConflict_MergeHistories(const MergeContext& context,
                                                               const Entry* sourceEntry,
                                                               Entry* targetEntry,
                                                               Group::MergeMode mergeMethod)
{
    ChangeList changes;
    int comparison = compare(targetEntry->timeInfo().lastModificationTime(),
                             sourceEntry->timeInfo().lastModificationTime(),
                             CompareItemIgnoreMilliseconds);
    // KDBX4 stores timestamps at 1-second resolution; compute canonical digest & size once for both
    // sides so same-second ties break deterministically (higher unsigned digest wins) and Rule 3
    // skips history backup whenever loser.digest == winner.digest.
    const EntryCanonicalFingerprint targetFp = computeEntryCanonicalFingerprint(targetEntry, /*computeDigest=*/true);
    const EntryCanonicalFingerprint sourceFp = computeEntryCanonicalFingerprint(sourceEntry, /*computeDigest=*/true);
    if (comparison == 0) {
        comparison = compareBytesUnsigned(targetFp.digest, sourceFp.digest);
    }
    auto differences = targetEntry->calculateDifference(sourceEntry);
    differences += "History";
    const auto limits = effectiveHistoryLimits(context);
    const int maxItems = limits.first;
    const int maxSize = limits.second;
    if (comparison < 0) {
        Group* currentGroup = targetEntry->group();
        std::unique_ptr<Entry> clonedEntry(sourceEntry->clone(Entry::CloneIncludeHistory));
        qDebug("Merge %s/%s with alien on top under %s",
               qPrintable(targetEntry->title()),
               qPrintable(sourceEntry->title()),
               qPrintable(currentGroup->name()));
        mergeHistory(targetEntry,
                     clonedEntry.get(),
                     mergeMethod,
                     maxItems,
                     maxSize,
                     sourceFp.digest,
                     sourceFp.size,
                     targetFp.digest,
                     targetFp.size,
                     /*targetIsLocalSide=*/false);
        if (hasError()) {
            return {};
        }
        changes << Change(Change::Type::Modified,
                          *targetEntry,
                          tr("%1 (Add local modifications to new entry)").arg(differences.join(", ")));
        if (!m_dryRun) {
            // In Synchronize mode, preserve the newer locationChanged timestamp across content conflicts
            // so a concurrent move/recycle on target is not clobbered by source's older locationChanged.
            // Always normalize non-UTC KDBX3 locationChanged values to UTC on the cloned winner.
            QDateTime desiredLoc = clonedEntry->timeInfo().locationChanged();
            if (mergeMethod == Group::Synchronize
                && compare(desiredLoc, targetEntry->timeInfo().locationChanged(), CompareItemIgnoreMilliseconds) < 0) {
                desiredLoc = targetEntry->timeInfo().locationChanged();
            }
            const QDateTime desiredLocUtc = desiredLoc.toUTC();
            if (desiredLocUtc.isValid()
                && (desiredLocUtc != clonedEntry->timeInfo().locationChanged()
                    || clonedEntry->timeInfo().locationChanged().timeSpec() != Qt::UTC)) {
                setItemLocationChangedUtc(clonedEntry.get(), desiredLocUtc);
            }
            eraseEntry(targetEntry);
            moveEntry(clonedEntry.release(), currentGroup);
        }
    } else {
        qDebug("Merge %s/%s with local on top/under %s",
               qPrintable(targetEntry->title()),
               qPrintable(sourceEntry->title()),
               qPrintable(targetEntry->group()->name()));
        const bool changed = mergeHistory(sourceEntry,
                                          targetEntry,
                                          mergeMethod,
                                          maxItems,
                                          maxSize,
                                          targetFp.digest,
                                          targetFp.size,
                                          sourceFp.digest,
                                          sourceFp.size,
                                          /*targetIsLocalSide=*/true);
        if (hasError()) {
            return {};
        }
        if (changed) {
            changes << Change(Change::Type::Modified,
                              *targetEntry,
                              tr("%1 (Add new modifications to existing entry)").arg(differences.join(", ")));
        }
    }
    return changes;
}

Merger::ChangeList
Merger::resolveEntryConflict(const MergeContext& context, const Entry* sourceEntry, Entry* targetEntry)
{
    // We need to cut off the milliseconds since the persistent format only supports times down to seconds
    // so when we import data from a remote source, it may represent the (or even some msec newer) data
    // which may be discarded due to higher runtime precision
    Group::MergeMode mergeMode = m_mode;
    if (mergeMode == Group::Default && context.m_targetGroup) {
        mergeMode = context.m_targetGroup->mergeMode();
    }
    return resolveEntryConflict_MergeHistories(context, sourceEntry, targetEntry, mergeMode);
}

bool Merger::planMergedHistory(const Entry* sourceEntry,
                               const Entry* targetEntry,
                               Group::MergeMode mergeMethod,
                               int maxItems,
                               int maxSize,
                               const QByteArray& precomputedTargetDigest,
                               quint64 precomputedTargetSize,
                               const QByteArray& precomputedSourceDigest,
                               quint64 precomputedSourceSize,
                               bool targetIsLocalSide,
                               QList<PlacedHistoryItem>& keptOut,
                               bool& changedOut)
{
    keptOut.clear();
    changedOut = false;
    if (!targetEntry) {
        return true;
    }

    const int normMaxItems = maxItems < 0 ? -1 : maxItems;
    const int normMaxSize = maxSize < 0 ? -1 : maxSize;
    const auto& targetHistoryItems = targetEntry->historyItems();

    // Section 6.3 Step 2: Fast path for history_max_items == 0.
    // Returns before timestamp clamping so MIN_TIME entries succeed with empty history.
    // Empty history in Group::Synchronize mode and whenever targetIsLocalSide is false
    // (a cloned source winner must drop its carried-over history when history is disabled,
    // matching pre-Step-5 clonedEntry->truncateHistory()).
    if (normMaxItems == 0) {
        changedOut = ((mergeMethod == Group::Synchronize || !targetIsLocalSide) && !targetHistoryItems.isEmpty());
        return true;
    }

    const EntryCanonicalFingerprint winnerFp =
        precomputedTargetDigest.isEmpty() ? computeEntryCanonicalFingerprint(targetEntry, /*computeDigest=*/true)
                                          : EntryCanonicalFingerprint{precomputedTargetDigest, precomputedTargetSize};
    EntryCanonicalFingerprint sourceFp;
    if (sourceEntry) {
        sourceFp = precomputedSourceDigest.isEmpty()
                       ? computeEntryCanonicalFingerprint(sourceEntry, /*computeDigest=*/true)
                       : EntryCanonicalFingerprint{precomputedSourceDigest, precomputedSourceSize};
    }

    const QDateTime winnerTimeDt = Clock::serialized(targetEntry->timeInfo().lastModificationTime());
    const bool hasWinnerTime = winnerTimeDt.isValid();
    const qint64 winnerTimeSec = hasWinnerTime ? winnerTimeDt.toUTC().toSecsSinceEpoch() : 0;

    // Section 6.3 Step 3: Build unified candidate pool, clamp timestamps strictly below winner.time,
    // and deduplicate by canonical digest keeping max clamped effective_time.
    struct HistoryCandidate
    {
        qint64 effectiveTime = 0;
        QByteArray digest;
        quint64 size = 0;
        int sidePriority = 0; // 0 = local, 1 = remote
        int kindPriority = 0; // 0 = current, 1 = history
        int historyIndex = 0;
        const Entry* entry = nullptr;
    };

    QHash<QByteArray, HistoryCandidate> byDigest;
    auto addRawCandidate = [&](const Entry* item,
                               const QByteArray& digest,
                               quint64 size,
                               int sidePriority,
                               int kindPriority,
                               int historyIndex) -> bool {
        const QDateTime itemTimeDt = Clock::serialized(item->timeInfo().lastModificationTime());
        qint64 effectiveSec = itemTimeDt.isValid() ? itemTimeDt.toUTC().toSecsSinceEpoch() : 0;
        if (effectiveSec < KpwmMinTime) {
            m_lastError = tr("History timestamp is below MIN_TIME.");
            return false;
        }
        if (hasWinnerTime && effectiveSec >= winnerTimeSec) {
            if (winnerTimeSec <= KpwmMinTime) {
                m_lastError = tr("Cannot clamp history timestamp strictly below MIN_TIME.");
                return false;
            }
            effectiveSec = winnerTimeSec - 1;
        }
        const HistoryCandidate cand{effectiveSec, digest, size, sidePriority, kindPriority, historyIndex, item};
        auto it = byDigest.find(digest);
        if (it == byDigest.end()) {
            byDigest.insert(digest, cand);
            return true;
        }
        const HistoryCandidate& cur = it.value();
        const bool better =
            (cand.effectiveTime != cur.effectiveTime)
                ? (cand.effectiveTime > cur.effectiveTime)
                : ((cand.sidePriority != cur.sidePriority)
                       ? (cand.sidePriority < cur.sidePriority)
                       : ((cand.kindPriority != cur.kindPriority) ? (cand.kindPriority < cur.kindPriority)
                                                                  : (cand.historyIndex < cur.historyIndex)));
        if (better) {
            it.value() = cand;
        }
        return true;
    };

    const int targetSidePriority = targetIsLocalSide ? 0 : 1;
    const int sourceSidePriority = targetIsLocalSide ? 1 : 0;

    QList<QByteArray> targetHistoryDigests;
    QList<qint64> targetHistorySecs;
    targetHistoryDigests.reserve(targetHistoryItems.size());
    targetHistorySecs.reserve(targetHistoryItems.size());
    for (int i = 0; i < targetHistoryItems.size(); ++i) {
        const Entry* historyItem = targetHistoryItems.at(i);
        const EntryCanonicalFingerprint fp = computeEntryCanonicalFingerprint(historyItem, /*computeDigest=*/true);
        const QDateTime histDt = Clock::serialized(historyItem->timeInfo().lastModificationTime());
        targetHistoryDigests.append(fp.digest);
        targetHistorySecs.append(histDt.isValid() ? histDt.toUTC().toSecsSinceEpoch() : 0);
        if (!addRawCandidate(historyItem, fp.digest, fp.size, targetSidePriority, /*kindPriority=*/1, i)) {
            return false;
        }
    }

    if (sourceEntry) {
        const auto& sourceHistoryItems = sourceEntry->historyItems();
        for (int i = 0; i < sourceHistoryItems.size(); ++i) {
            const Entry* historyItem = sourceHistoryItems.at(i);
            const EntryCanonicalFingerprint fp = computeEntryCanonicalFingerprint(historyItem, /*computeDigest=*/true);
            if (!addRawCandidate(historyItem, fp.digest, fp.size, sourceSidePriority, /*kindPriority=*/1, i)) {
                return false;
            }
        }
        // Rule 3: Add losing current revision to history candidate pool only when content differs.
        if (sourceFp.digest != winnerFp.digest) {
            if (!addRawCandidate(
                    sourceEntry, sourceFp.digest, sourceFp.size, sourceSidePriority, /*kindPriority=*/0, 0)) {
                return false;
            }
        }
    }

    // Section 6.3 Step 4: Downward Max-Digest Heap Sweep with Greedy-Skip history_max_size pruning.
    std::vector<HistoryCandidate> sortedCandidates;
    sortedCandidates.reserve(static_cast<size_t>(byDigest.size()));
    for (const HistoryCandidate& cand : asConst(byDigest)) {
        sortedCandidates.push_back(cand);
    }
    std::sort(sortedCandidates.begin(),
              sortedCandidates.end(),
              [](const HistoryCandidate& a, const HistoryCandidate& b) { return a.effectiveTime > b.effectiveTime; });

    struct HeapLess
    {
        bool operator()(const HistoryCandidate& a, const HistoryCandidate& b) const
        {
            return compareBytesUnsigned(a.digest, b.digest) < 0;
        }
    };
    std::priority_queue<HistoryCandidate, std::vector<HistoryCandidate>, HeapLess> heap;

    quint64 usedSize = 0;
    bool hasCursorTime = false;
    qint64 cursorTime = 0;
    bool slotsExhausted = false;
    size_t candIdx = 0;

    while (normMaxItems == -1 || keptOut.size() < normMaxItems) {
        if (heap.empty()) {
            if (candIdx >= sortedCandidates.size()) {
                break;
            }
            if (!slotsExhausted) {
                const qint64 bTime = sortedCandidates[candIdx].effectiveTime;
                if (!hasCursorTime || bTime < cursorTime) {
                    cursorTime = bTime;
                    hasCursorTime = true;
                }
            }
        }
        while (candIdx < sortedCandidates.size()
               && (slotsExhausted || sortedCandidates[candIdx].effectiveTime >= cursorTime)) {
            heap.push(sortedCandidates[candIdx]);
            ++candIdx;
        }
        if (heap.empty()) {
            break;
        }
        const HistoryCandidate cand = heap.top();
        heap.pop();

        // Greedy-skip byte budget check (overflow-safe): skip oversized items without advancing cursorTime.
        if (normMaxSize >= 0) {
            const quint64 maxSizeU64 = static_cast<quint64>(normMaxSize);
            if (cand.size > maxSizeU64 || usedSize > maxSizeU64 - cand.size) {
                continue;
            }
        }
        if (slotsExhausted) {
            m_lastError = tr("History timestamp placement exhausted MIN_TIME bound.");
            return false;
        }
        keptOut.append({cursorTime, cand.digest, cand.entry});
        usedSize += cand.size;
        if (cursorTime <= KpwmMinTime) {
            slotsExhausted = true;
        } else {
            --cursorTime;
        }
    }
    std::reverse(keptOut.begin(), keptOut.end());

    changedOut = (keptOut.size() != targetHistoryItems.size());
    if (!changedOut) {
        for (int i = 0; i < targetHistoryItems.size(); ++i) {
            if (targetHistorySecs.at(i) != keptOut.at(i).assignedTime
                || targetHistoryDigests.at(i) != keptOut.at(i).digest) {
                changedOut = true;
                break;
            }
        }
    }
    return true;
}

bool Merger::mergeHistory(const Entry* sourceEntry,
                          Entry* targetEntry,
                          Group::MergeMode mergeMethod,
                          int maxItems,
                          int maxSize,
                          const QByteArray& precomputedTargetDigest,
                          quint64 precomputedTargetSize,
                          const QByteArray& precomputedSourceDigest,
                          quint64 precomputedSourceSize,
                          bool targetIsLocalSide)
{
    if (!targetEntry) {
        return false;
    }

    QList<PlacedHistoryItem> kept;
    bool changed = false;
    if (!planMergedHistory(sourceEntry,
                           targetEntry,
                           mergeMethod,
                           maxItems,
                           maxSize,
                           precomputedTargetDigest,
                           precomputedTargetSize,
                           precomputedSourceDigest,
                           precomputedSourceSize,
                           targetIsLocalSide,
                           kept,
                           changed)) {
        return false;
    }
    if (!changed) {
        return false;
    }
    if (!m_dryRun) {
        const auto targetHistoryItems = targetEntry->historyItems();
        // Clone kept items before removing targetHistoryItems because kept items may reference them.
        std::vector<std::unique_ptr<Entry>> clonedKept;
        clonedKept.reserve(static_cast<size_t>(kept.size()));
        for (const PlacedHistoryItem& item : asConst(kept)) {
            std::unique_ptr<Entry> copy(item.sourceEntry->clone(Entry::CloneNoFlags));
            const QDateTime origDt = Clock::serialized(copy->timeInfo().lastModificationTime());
            const qint64 origSec = origDt.isValid() ? origDt.toUTC().toSecsSinceEpoch() : 0;
            if (!origDt.isValid() || origSec != item.assignedTime) {
                setEntryModificationTime(copy.get(), QDateTime::fromSecsSinceEpoch(item.assignedTime, Qt::UTC));
            }
            clonedKept.push_back(std::move(copy));
        }

        // We need to prevent any modification to the database since every change should be tracked either
        // in a clone history item or in the Entry itself
        const TimeInfo timeInfo = targetEntry->timeInfo();
        const bool blockedSignals = targetEntry->blockSignals(true);
        const bool updateTimeInfo = targetEntry->canUpdateTimeinfo();
        targetEntry->setUpdateTimeinfo(false);
        targetEntry->removeHistoryItems(targetHistoryItems);
        for (auto& copy : clonedKept) {
            Q_ASSERT(!copy->parent());
            targetEntry->addHistoryItem(copy.release());
        }
        targetEntry->blockSignals(blockedSignals);
        targetEntry->setUpdateTimeinfo(updateTimeInfo);
        Q_ASSERT(timeInfo == targetEntry->timeInfo());
        Q_UNUSED(timeInfo);
    }
    return true;
}

Merger::ChangeList Merger::mergeDeletions(const MergeContext& context)
{
    ChangeList changes;
    Group::MergeMode mergeMode = m_mode == Group::Default ? context.m_targetGroup->mergeMode() : m_mode;
    if (mergeMode != Group::Synchronize) {
        // no deletions are applied for any other strategy!
        return changes;
    }

    const auto targetDeletions = context.m_targetDb->deletedObjects();
    const auto sourceDeletions = context.m_sourceDb->deletedObjects();

    QMap<QUuid, DeletedObject> mergedDeletions;
    QList<Entry*> entries;
    QList<Group*> groups;
    QList<QUuid> remainingUuids;

    for (const auto& object : (targetDeletions + sourceDeletions)) {
        auto it = mergedDeletions.find(object.uuid);
        if (it == mergedDeletions.end()) {
            mergedDeletions.insert(object.uuid, object);
            auto* entry = context.m_targetRootGroup->findEntryByUuid(object.uuid);
            if (entry) {
                entries << entry;
                continue;
            }
            auto* group = context.m_targetRootGroup->findGroupByUuid(object.uuid);
            if (group) {
                groups << group;
                continue;
            }
            remainingUuids << object.uuid;
            continue;
        }
        // Keep the latest deletion timestamp (matching KeePass 2.x / KeePassLib PwDatabase.MergeInDeletionInfo)
        if (compare(object.deletionTime, it->deletionTime, CompareItemIgnoreMilliseconds) > 0) {
            it.value() = object;
        }
    }

    QMap<QUuid, DeletedObject> finalDeletionsMap;
    for (const QUuid& uuid : asConst(remainingUuids)) {
        finalDeletionsMap.insert(uuid, mergedDeletions.value(uuid));
    }

    while (!entries.isEmpty()) {
        auto* entry = entries.takeFirst();
        const auto& object = mergedDeletions[entry->uuid()];
        if (compare(entry->timeInfo().lastModificationTime(), object.deletionTime, CompareItemIgnoreMilliseconds)
            >= 0) {
            // keep entry since it was changed at or after deletion date (rules/merge.md Rule 7)
            continue;
        }
        finalDeletionsMap.insert(object.uuid, object);
        if (entry->group()) {
            changes << Change(Change::Type::Deleted, *entry, tr("Explicit deletion"));
        } else {
            changes << Change(Change::Type::Deleted, *entry, tr("Implicit deletion (e.g. removal of parent group)"));
        }
        if (!m_dryRun) {
            eraseEntry(entry);
        }
    }

    while (!groups.isEmpty()) {
        auto* group = groups.takeFirst();
        if (Tools::asSet(group->children()).intersects(Tools::asSet(groups))) {
            // we need to finish all children before we are able to determine if the group can be removed
            groups << group;
            continue;
        }
        const auto& object = mergedDeletions[group->uuid()];
        if (compare(group->timeInfo().lastModificationTime(), object.deletionTime, CompareItemIgnoreMilliseconds) > 0) {
            // keep deleted group since it was changed after deletion date
            continue;
        }
        if (!group->entriesRecursive(false).isEmpty() || !group->groupsRecursive(false).isEmpty()) {
            // keep deleted group since it contains undeleted content
            continue;
        }
        finalDeletionsMap.insert(object.uuid, object);
        if (group->parentGroup()) {
            changes << Change(Change::Type::Deleted, *group, tr("Explicit deletion"));
        } else {
            changes << Change(Change::Type::Deleted, *group, tr("Implicit deletion (e.g. removal of parent group)"));
        }
        if (!m_dryRun) {
            eraseGroup(group);
        }
    }

    // Compare DeletedObjects as an order-independent UUID -> whole-second map so differing list order
    // between KeePassWM Desktop and Android never triggers spurious uploads or ping-pong merges.
    auto toDeletionSecMap = [](const QList<DeletedObject>& list) {
        QMap<QUuid, QDateTime> map;
        for (const auto& obj : list) {
            const QDateTime sec = Clock::serialized(obj.deletionTime);
            auto it = map.find(obj.uuid);
            if (it == map.end() || sec > it.value()) {
                map.insert(obj.uuid, sec);
            }
        }
        return map;
    };

    const QList<DeletedObject> deletions = finalDeletionsMap.values();
    if (toDeletionSecMap(deletions) != toDeletionSecMap(targetDeletions)) {
        changes << Change(Change::Type::Metadata, tr("Changed deleted objects"));
        if (!m_dryRun) {
            context.m_targetDb->setDeletedObjects(deletions);
        }
    }

    return changes;
}

Merger::ChangeList Merger::mergeMetadata(const MergeContext& context)
{
    // TODO HNH: missing handling of recycle bin, names, templates for groups and entries,
    //           public data (entries of newer dict override keys of older dict - ignoring
    //           their own age - it is enough if one entry of the whole dict is newer) => possible lost update
    ChangeList changes;
    auto* sourceMetadata = context.m_sourceDb->metadata();
    auto* targetMetadata = context.m_targetDb->metadata();

    for (const auto& iconUuid : sourceMetadata->customIconsOrder()) {
        if (!targetMetadata->hasCustomIcon(iconUuid)) {
            changes << Change(Change::Type::Metadata,
                              tr("Adding new icon %1").arg(QString::fromLatin1(iconUuid.toRfc4122().toHex())));
            if (!m_dryRun) {
                targetMetadata->addCustomIcon(iconUuid, sourceMetadata->customIcon(iconUuid));
            }
        }
    }

    // Some merges shouldn't modify the database custom data
    if (m_skipCustomData) {
        return changes;
    }

    // Persist symmetrically resolved effective history limits (more generous wins, -1 unlimited beats finite)
    // during sync merges so synced peers converge on one shared limit pair instead of undoing each other's trimming.
    if (usesSymmetricHistoryLimits(context)) {
        const auto limits = effectiveHistoryLimits(context);
        if (targetMetadata->historyMaxItems() != limits.first) {
            changes << Change(Change::Type::Metadata, tr("Updated history max items"));
            if (!m_dryRun) {
                targetMetadata->setHistoryMaxItems(limits.first);
            }
        }
        if (targetMetadata->historyMaxSize() != limits.second) {
            changes << Change(Change::Type::Metadata, tr("Updated history max size"));
            if (!m_dryRun) {
                targetMetadata->setHistoryMaxSize(limits.second);
            }
        }
    }

    // Merge Recycle Bin metadata symmetrically on full-database merges (latest recycleBinChanged wins,
    // ignoring milliseconds, with deterministic RFC-4122 UUID and enabled tie-breaks so both merge
    // directions converge). Groups and deletions have already been merged by mergeGroup() and
    // mergeDeletions(), so a newly cloned Recycle Bin group is already present in targetRootGroup.
    if (context.m_targetRootGroup && context.m_sourceGroup == context.m_sourceRootGroup
        && context.m_targetGroup == context.m_targetRootGroup) {
        const Group* sourceBin = sourceMetadata->recycleBin();
        const Group* targetBin = targetMetadata->recycleBin();
        const QUuid sourceBinUuid = (sourceBin && sourceBin != context.m_sourceRootGroup) ? sourceBin->uuid() : QUuid();
        const QUuid targetBinUuid = targetBin ? targetBin->uuid() : QUuid();
        const bool sourceEnabled = sourceMetadata->recycleBinEnabled();
        const bool targetEnabled = targetMetadata->recycleBinEnabled();
        const QDateTime sourceChanged = sourceMetadata->recycleBinChanged();
        const QDateTime targetChanged = targetMetadata->recycleBinChanged();

        int binCmp = compare(targetChanged, sourceChanged, CompareItemIgnoreMilliseconds);
        if (binCmp == 0) {
            binCmp = compareBytesUnsigned(targetBinUuid.toRfc4122(), sourceBinUuid.toRfc4122());
        }
        if (binCmp == 0 && targetEnabled != sourceEnabled) {
            binCmp = targetEnabled ? 1 : -1;
        }

        const bool adoptSource = (binCmp < 0);
        const bool desiredEnabled = adoptSource ? sourceEnabled : targetEnabled;
        QDateTime desiredChanged = (adoptSource ? sourceChanged : targetChanged).toUTC();
        const QDateTime altChanged = (adoptSource ? targetChanged : sourceChanged).toUTC();
        const QUuid prefBinUuid = adoptSource ? sourceBinUuid : targetBinUuid;
        const QUuid altBinUuid = adoptSource ? targetBinUuid : sourceBinUuid;

        const Group::MergeMode mergeMode =
            (m_mode == Group::Default && context.m_targetGroup) ? context.m_targetGroup->mergeMode() : m_mode;
        auto isTombstonedEmptyGroup = [&](const Group* group) {
            if (!group || mergeMode != Group::Synchronize || !group->entriesRecursive(false).isEmpty()
                || !group->groupsRecursive(false).isEmpty()) {
                return false;
            }
            const auto checkDeletedList = [&](const QList<DeletedObject>& deletedList) {
                for (const auto& del : deletedList) {
                    if (del.uuid == group->uuid()
                        && compare(group->timeInfo().lastModificationTime(),
                                   del.deletionTime,
                                   CompareItemIgnoreMilliseconds)
                               <= 0) {
                        return true;
                    }
                }
                return false;
            };
            return checkDeletedList(context.m_targetDb->deletedObjects())
                   || checkDeletedList(context.m_sourceDb->deletedObjects());
        };

        auto resolveBinCandidate = [&](const QUuid& candidateUuid, Group*& outGroup, QUuid& outUuid) {
            outGroup = nullptr;
            outUuid = QUuid();
            if (candidateUuid.isNull()) {
                return;
            }
            Group* found = context.m_targetRootGroup->findGroupByUuid(candidateUuid);
            if (found == context.m_targetRootGroup) {
                found = nullptr;
            }
            if (found) {
                if (!m_dryRun || !isTombstonedEmptyGroup(found)) {
                    outGroup = found;
                    outUuid = found->uuid();
                }
                return;
            }
            if (m_dryRun && context.m_sourceRootGroup) {
                const Group* sourceFound = context.m_sourceRootGroup->findGroupByUuid(candidateUuid);
                if (sourceFound && sourceFound != context.m_sourceRootGroup && !isTombstonedEmptyGroup(sourceFound)) {
                    outUuid = candidateUuid;
                }
            }
        };

        Group* desiredBin = nullptr;
        QUuid desiredBinUuid;
        resolveBinCandidate(prefBinUuid, desiredBin, desiredBinUuid);
        // When Recycle Bin remains enabled and the preferred side has no live Recycle Bin (e.g. a
        // freshly created DB initialized with recycleBin == nullptr and a newer timestamp, or a
        // deleted bin), preserve the alternate side's live Recycle Bin so recycled entries stay recycled.
        // When falling back from an unset (null) bin, keep the live bin's own recycleBinChanged timestamp
        // so an empty DB does not spuriously bump and re-upload an existing vault's metadata.
        if (desiredBinUuid.isNull() && desiredEnabled && !altBinUuid.isNull()) {
            resolveBinCandidate(altBinUuid, desiredBin, desiredBinUuid);
            if (!desiredBinUuid.isNull() && prefBinUuid.isNull()) {
                desiredChanged = altChanged;
            }
        }

        const bool enabledChanged = (targetEnabled != desiredEnabled);
        const bool binGroupChanged = (targetBinUuid != desiredBinUuid);
        const bool timestampChanged =
            desiredChanged.isValid() && compare(targetChanged, desiredChanged, CompareItemIgnoreMilliseconds) != 0;

        if (enabledChanged || binGroupChanged || ((!desiredBinUuid.isNull() || !desiredEnabled) && timestampChanged)) {
            changes << Change(Change::Type::Metadata, tr("Updated recycle bin"));
            if (!m_dryRun) {
                if (enabledChanged) {
                    targetMetadata->setRecycleBinEnabled(desiredEnabled);
                }
                if (binGroupChanged) {
                    if (!desiredChanged.isValid()) {
                        targetMetadata->setUpdateDatetime(false);
                    }
                    targetMetadata->setRecycleBin(desiredBin);
                    if (!desiredChanged.isValid()) {
                        targetMetadata->setUpdateDatetime(true);
                    }
                }
                // Set recycleBinChanged after setRecycleBin(), which otherwise stamps current wall-clock time.
                if (desiredChanged.isValid()) {
                    targetMetadata->setRecycleBinChanged(desiredChanged);
                }
            }
        }
    }

    // Merge Custom Data if source is newer
    const auto targetCustomDataModificationTime = targetMetadata->customData()->lastModified();
    const auto sourceCustomDataModificationTime = sourceMetadata->customData()->lastModified();
    if (!targetMetadata->customData()->contains(CustomData::LastModified)
        || (targetCustomDataModificationTime.isValid() && sourceCustomDataModificationTime.isValid()
            && targetCustomDataModificationTime < sourceCustomDataModificationTime)) {
        const auto sourceCustomDataKeys = sourceMetadata->customData()->keys();
        const auto targetCustomDataKeys = targetMetadata->customData()->keys();

        // Check missing keys from source. Remove those from target
        for (const auto& key : targetCustomDataKeys) {
            // Do not remove protected or auto-generated custom data
            if (!sourceMetadata->customData()->contains(key) && !sourceMetadata->customData()->isProtected(key)
                && !targetMetadata->customData()->isAutoGenerated(key)) {
                auto value = targetMetadata->customData()->value(key);
                changes << Change(Change::Type::Metadata, tr("Removed custom data %1 [%2]").arg(key, value));
                if (!m_dryRun) {
                    targetMetadata->customData()->remove(key);
                }
            }
        }

        // Transfer new/existing keys
        for (const auto& key : sourceCustomDataKeys) {
            // Don't merge auto-generated keys
            if (sourceMetadata->customData()->isAutoGenerated(key)) {
                continue;
            }

            auto sourceValue = sourceMetadata->customData()->value(key);
            auto targetValue = targetMetadata->customData()->value(key);
            // Merge only if the values are not the same.
            if (sourceValue != targetValue) {
                changes << Change(Change::Type::Metadata, tr("Adding custom data %1 [%2]").arg(key, sourceValue));
                if (!m_dryRun) {
                    targetMetadata->customData()->set(key, sourceValue);
                }
            }
        }
    }

    return changes;
}
