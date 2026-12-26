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

namespace
{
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

    QByteArray normalizeNewlinesUtf8(const QString& text)
    {
        QByteArray utf8 = text.toUtf8();
        if (!utf8.contains('\r')) {
            return utf8;
        }
        QByteArray normalized;
        normalized.reserve(utf8.size());
        int i = 0;
        while (i < utf8.size()) {
            const char ch = utf8.at(i);
            if (ch == '\r') {
                if (i + 1 < utf8.size() && utf8.at(i + 1) == '\n') {
                    ++i;
                }
                normalized.append('\n');
            } else {
                normalized.append(ch);
            }
            ++i;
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

    QDateTime findDistinctBackupTime(const QDateTime& baseSec,
                                     const QSet<qint64>& occupiedSeconds,
                                     const QDateTime& forbiddenSec,
                                     bool allowExactSecond)
    {
        const QDateTime normalizedBase = Clock::serialized(baseSec);
        if (!normalizedBase.isValid()) {
            return normalizedBase;
        }
        qint64 candidateSec = normalizedBase.toSecsSinceEpoch();
        if (!allowExactSecond && candidateSec > std::numeric_limits<qint64>::min() + 1) {
            --candidateSec;
        }
        const bool hasForbidden = forbiddenSec.isValid();
        const qint64 forbiddenEpoch = hasForbidden ? Clock::serialized(forbiddenSec).toSecsSinceEpoch() : 0;
        while ((occupiedSeconds.contains(candidateSec) || (hasForbidden && candidateSec == forbiddenEpoch))
               && candidateSec > std::numeric_limits<qint64>::min() + 1) {
            --candidateSec;
        }
        return QDateTime::fromSecsSinceEpoch(candidateSec, Qt::UTC);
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
} // namespace

// Shared cross-platform canonical content digest (kpwm-entry-digest-v1).
// Matches KeePassWM Android (PwEntryMergeUtil.ComputeContentDigest) byte-for-byte so both platforms
// always pick the identical same-second winner and deduplicate/compare entry & history revisions
// independently of volatile metadata. Intentionally omits string isProtected and excludeFromReports
// (QualityCheck) to match the v1 format on Android.
QByteArray Merger::entryContentDigest(const Entry* entry)
{
    if (!entry) {
        return {};
    }
    QCryptographicHash hash(QCryptographicHash::Sha256);

    constexpr char DomainSeparator[] = "kpwm-entry-digest-v1";
    hash.addData(DomainSeparator, sizeof(DomainSeparator));

    auto addU8 = [&hash](quint8 value) {
        const char byte = static_cast<char>(value);
        hash.addData(&byte, 1);
    };
    auto addU32 = [&hash](quint32 value) {
        const quint32 be = qToBigEndian(value);
        hash.addData(reinterpret_cast<const char*>(&be), sizeof(be));
    };
    auto addI64 = [&hash](qint64 value) {
        const qint64 be = qToBigEndian(value);
        hash.addData(reinterpret_cast<const char*>(&be), sizeof(be));
    };
    auto addBytes = [&hash, &addU32](const QByteArray& bytes) {
        addU32(static_cast<quint32>(bytes.size()));
        if (!bytes.isEmpty()) {
            hash.addData(bytes);
        }
    };
    auto addStr = [&addBytes](const QString& text, bool scrub = false) {
        QByteArray utf8 = normalizeNewlinesUtf8(text);
        addBytes(utf8);
        if (scrub && !utf8.isEmpty()) {
            Botan::secure_scrub_memory(utf8.data(), static_cast<size_t>(utf8.size()));
        }
    };

    // 1. UUID (16 raw RFC 4122 bytes)
    hash.addData(entry->uuid().toRfc4122());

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
    std::sort(stringFields.begin(), stringFields.end(), [](const KeyedString& a, const KeyedString& b) {
        return compareBytesUnsigned(a.keyUtf8, b.keyUtf8) < 0;
    });
    addU32(static_cast<quint32>(stringFields.size()));
    for (const KeyedString& item : asConst(stringFields)) {
        addBytes(item.keyUtf8);
        addStr(item.value, item.scrub);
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
        std::sort(binaryFields.begin(), binaryFields.end(), [](const KeyedBinary& a, const KeyedBinary& b) {
            return compareBytesUnsigned(a.nameUtf8, b.nameUtf8) < 0;
        });
        addU32(static_cast<quint32>(binaryFields.size()));
        for (const KeyedBinary& item : asConst(binaryFields)) {
            addBytes(item.nameUtf8);
            const QByteArray rawData = attachments->value(item.key);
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
            normalizedTags.append(normalizeNewlinesUtf8(trimmed));
        }
    }
    std::sort(normalizedTags.begin(), normalizedTags.end(), [](const QByteArray& a, const QByteArray& b) {
        return compareBytesUnsigned(a, b) < 0;
    });
    normalizedTags.erase(std::unique(normalizedTags.begin(), normalizedTags.end()), normalizedTags.end());
    addU32(static_cast<quint32>(normalizedTags.size()));
    for (const QByteArray& tagUtf8 : asConst(normalizedTags)) {
        addBytes(tagUtf8);
    }

    // 5. OverrideUrl
    addStr(entry->overrideUrl());

    // 6. Expiry
    const TimeInfo& ti = entry->timeInfo();
    const bool expires = ti.expires();
    const qint64 expirySec = (expires && ti.expiryTime().isValid()) ? ti.expiryTime().toUTC().toSecsSinceEpoch() : 0;
    addU8(expires ? 1u : 0u);
    addI64(expirySec);

    // 7. Icon (effectiveIconId = 0 when customIconUuid is non-null, plus 16 raw UUID bytes)
    const QUuid customIconUuid = entry->iconUuid();
    const quint32 effectiveIconId = customIconUuid.isNull() ? static_cast<quint32>(qMax(0, entry->iconNumber())) : 0u;
    addU32(effectiveIconId);
    hash.addData(customIconUuid.toRfc4122());

    // 8. Colors (lowercase #rrggbb or empty)
    addStr(normalizedLowerHexRgbOrEmpty(entry->foregroundColor()));
    addStr(normalizedLowerHexRgbOrEmpty(entry->backgroundColor()));

    // 9. AutoType
    addU8(entry->autoTypeEnabled() ? 1u : 0u);
    addU32(static_cast<quint32>(qMax(0, entry->autoTypeObfuscation())));
    addStr(entry->defaultAutoTypeSequence());
    QList<QPair<QByteArray, QByteArray>> associations;
    if (const auto* autoTypeAssociations = entry->autoTypeAssociations()) {
        const auto all = autoTypeAssociations->getAll();
        associations.reserve(all.size());
        for (const auto& assoc : all) {
            associations.append({normalizeNewlinesUtf8(assoc.window), normalizeNewlinesUtf8(assoc.sequence)});
        }
    }
    std::sort(associations.begin(),
              associations.end(),
              [](const QPair<QByteArray, QByteArray>& a, const QPair<QByteArray, QByteArray>& b) {
                  const int winCmp = compareBytesUnsigned(a.first, b.first);
                  if (winCmp != 0) {
                      return winCmp < 0;
                  }
                  return compareBytesUnsigned(a.second, b.second) < 0;
              });
    addU32(static_cast<quint32>(associations.size()));
    for (const auto& assoc : asConst(associations)) {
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
        std::sort(
            customDataFields.begin(), customDataFields.end(), [](const KeyedCustomData& a, const KeyedCustomData& b) {
                return compareBytesUnsigned(a.keyUtf8, b.keyUtf8) < 0;
            });
        addU32(static_cast<quint32>(customDataFields.size()));
        for (const KeyedCustomData& item : asConst(customDataFields)) {
            addBytes(item.keyUtf8);
            addStr(customData->value(item.key), customData->isProtected(item.key));
        }
    } else {
        addU32(0);
    }

    return hash.result();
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
           && m_details == other.m_details;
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

Merger::ChangeList Merger::merge(bool dryRun)
{
    m_dryRun = dryRun;
    // Order of merge steps is important - it is possible that we
    // create some items before deleting them afterwards
    ChangeList changes;
    changes << mergeGroup(m_context);
    changes << mergeDeletions(m_context);
    changes << mergeMetadata(m_context);

    // At this point we have a list of changes we may want to show the user
    if (!changes.isEmpty() && !dryRun) {
        m_context.m_targetDb->markAsModified();
    }
    m_dryRun = false;
    return changes;
}

Merger::ChangeList Merger::mergeGroup(const MergeContext& context)
{
    ChangeList changes;
    // merge entries
    const QList<Entry*> sourceEntries = context.m_sourceGroup->entries();
    for (Entry* sourceEntry : sourceEntries) {
        Entry* targetEntry = context.m_targetRootGroup->findEntryByUuid(sourceEntry->uuid());
        if (!targetEntry) {
            // This entry does not exist at all. Create it.
            changes << Change(Change::Type::Added, *sourceEntry);
            if (!m_dryRun) {
                targetEntry = sourceEntry->clone(Entry::CloneIncludeHistory);
                moveEntry(targetEntry, context.m_targetGroup);
            }
        } else {
            // Entry is already present in the database. Update it.
            const bool locationChanged =
                targetEntry->timeInfo().locationChanged() < sourceEntry->timeInfo().locationChanged();
            if (locationChanged && targetEntry->group() != context.m_targetGroup) {
                changes << Change(
                    Change::Type::Moved, *sourceEntry, tr("Previous location: %1").arg(targetEntry->group()->name()));
                if (!m_dryRun) {
                    moveEntry(targetEntry, context.m_targetGroup);
                }
            }
            changes << resolveEntryConflict(context, sourceEntry, targetEntry);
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
                TimeInfo timeinfo = targetChildGroup->timeInfo();
                timeinfo.setLocationChanged(sourceChildGroup->timeInfo().locationChanged());
                targetChildGroup->setTimeInfo(timeinfo);
            }
        } else {
            bool locationChanged =
                targetChildGroup->timeInfo().locationChanged() < sourceChildGroup->timeInfo().locationChanged();
            if (locationChanged && targetChildGroup->parent() != context.m_targetGroup) {
                changes << Change(
                    Change::Type::Moved, *sourceChildGroup, tr("Previous location: %1").arg(targetChildGroup->name()));
                if (!m_dryRun) {
                    moveGroup(targetChildGroup, context.m_targetGroup);
                    TimeInfo timeinfo = targetChildGroup->timeInfo();
                    timeinfo.setLocationChanged(sourceChildGroup->timeInfo().locationChanged());
                    targetChildGroup->setTimeInfo(timeinfo);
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
        changes << mergeGroup(subcontext);
        // Cleanup the temporary target group structure
        if (m_dryRun && groupCreated) {
            delete subcontext.m_targetGroup;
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
    Q_UNUSED(context);

    ChangeList changes;
    int comparison = compare(targetEntry->timeInfo().lastModificationTime(),
                             sourceEntry->timeInfo().lastModificationTime(),
                             CompareItemIgnoreMilliseconds);
    // KDBX4 stores timestamps at 1-second resolution; break same-second content ties deterministically
    // by unsigned comparison of canonical SHA-256 digests (higher digest wins) so Desktop and Android
    // converge to the exact same winner and preserve the loser in history.
    QByteArray targetDigest;
    QByteArray sourceDigest;
    if (comparison == 0) {
        targetDigest = entryContentDigest(targetEntry);
        sourceDigest = entryContentDigest(sourceEntry);
        comparison = compareBytesUnsigned(targetDigest, sourceDigest);
    }
    auto differences = targetEntry->calculateDifference(sourceEntry);
    differences += "History";
    const int maxItems = targetEntry->database()->metadata()->historyMaxItems();
    const int maxSize = targetEntry->database()->metadata()->historyMaxSize();
    if (comparison < 0) {
        Group* currentGroup = targetEntry->group();
        Entry* clonedEntry = sourceEntry->clone(Entry::CloneIncludeHistory);
        qDebug("Merge %s/%s with alien on top under %s",
               qPrintable(targetEntry->title()),
               qPrintable(sourceEntry->title()),
               qPrintable(currentGroup->name()));
        changes << Change(Change::Type::Modified,
                          *targetEntry,
                          tr("%1 (Add local modifications to new entry)").arg(differences.join(", ")));
        mergeHistory(targetEntry, clonedEntry, mergeMethod, maxItems, maxSize, sourceDigest, targetDigest);
        if (m_dryRun) {
            delete clonedEntry;
        } else {
            eraseEntry(targetEntry);
            moveEntry(clonedEntry, currentGroup);
            const bool oldBlocked = clonedEntry->blockSignals(true);
            const bool oldUpdate = clonedEntry->canUpdateTimeinfo();
            clonedEntry->setUpdateTimeinfo(false);
            clonedEntry->truncateHistory();
            clonedEntry->blockSignals(oldBlocked);
            clonedEntry->setUpdateTimeinfo(oldUpdate);
        }
    } else {
        qDebug("Merge %s/%s with local on top/under %s",
               qPrintable(targetEntry->title()),
               qPrintable(sourceEntry->title()),
               qPrintable(targetEntry->group()->name()));
        const bool changed =
            mergeHistory(sourceEntry, targetEntry, mergeMethod, maxItems, maxSize, targetDigest, sourceDigest);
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

bool Merger::mergeHistory(const Entry* sourceEntry,
                          Entry* targetEntry,
                          Group::MergeMode mergeMethod,
                          int maxItems,
                          int maxSize,
                          const QByteArray& precomputedTargetDigest,
                          const QByteArray& precomputedSourceDigest)
{
    Q_UNUSED(mergeMethod);
    const auto targetHistoryItems = targetEntry->historyItems();
    const auto sourceHistoryItems = sourceEntry->historyItems();
    const QDateTime targetModificationTime = Clock::serialized(targetEntry->timeInfo().lastModificationTime());
    const QDateTime sourceModificationTime = Clock::serialized(sourceEntry->timeInfo().lastModificationTime());
    const QByteArray targetDigest =
        precomputedTargetDigest.isEmpty() ? entryContentDigest(targetEntry) : precomputedTargetDigest;
    const QByteArray sourceDigest =
        precomputedSourceDigest.isEmpty() ? entryContentDigest(sourceEntry) : precomputedSourceDigest;

    struct HistoryCandidate
    {
        QDateTime modSec;
        QByteArray digest;
        Entry* entry = nullptr;
    };

    // Phase 1: Deduplicate existing history items by canonical content digest across both entries
    // (matching Android's MergeEntryHistory so both platforms converge without ping-pong).
    // Prefer timestamps strictly distinct from targetModificationTime over colliding same-second
    // backups (self-healing already-affected DBs), and otherwise keep the newer whole-second timestamp.
    QHash<QByteArray, HistoryCandidate> byDigest;
    auto preferCandidateTime = [&targetModificationTime](const QDateTime& candidateSec, const QDateTime& existingSec) {
        const bool candAtTarget = targetModificationTime.isValid() && candidateSec == targetModificationTime;
        const bool existAtTarget = targetModificationTime.isValid() && existingSec == targetModificationTime;
        if (existAtTarget && !candAtTarget) {
            return true;
        }
        if (candAtTarget && !existAtTarget) {
            return false;
        }
        return candidateSec > existingSec;
    };
    auto addExistingHistoryItem = [&byDigest, &preferCandidateTime](const Entry* item, const QByteArray& digest) {
        const QDateTime modSec = Clock::serialized(item->timeInfo().lastModificationTime());
        auto it = byDigest.find(digest);
        if (it == byDigest.end()) {
            byDigest.insert(digest, {modSec, digest, item->clone(Entry::CloneNoFlags)});
            return;
        }
        if (preferCandidateTime(modSec, it->modSec)) {
            delete it->entry;
            it->modSec = modSec;
            it->entry = item->clone(Entry::CloneNoFlags);
        }
    };

    QList<QByteArray> targetHistoryDigests;
    targetHistoryDigests.reserve(targetHistoryItems.count());
    for (Entry* historyItem : targetHistoryItems) {
        const QByteArray digest = entryContentDigest(historyItem);
        targetHistoryDigests.append(digest);
        addExistingHistoryItem(historyItem, digest);
    }
    for (Entry* historyItem : sourceHistoryItems) {
        addExistingHistoryItem(historyItem, entryContentDigest(historyItem));
    }

    // Phase 2: Resolve any same-second timestamp collisions among distinct-digest history items
    // (and any history item sitting at targetModificationTime) deterministically in descending
    // timestamp order: keep the highest-digest item at S (when S != targetModificationTime)
    // and shift colliding items to findDistinctBackupTime(S).
    QMap<QDateTime, QList<HistoryCandidate>> byTime;
    QSet<qint64> occupiedSeconds;
    for (auto it = byDigest.begin(); it != byDigest.end(); ++it) {
        byTime[it->modSec].append(it.value());
        if (it->modSec.isValid()) {
            occupiedSeconds.insert(it->modSec.toSecsSinceEpoch());
        }
    }

    QMap<QDateTime, HistoryCandidate> mergedByTime;
    QHash<QByteArray, QDateTime> digestToTime;
    auto insertMerged = [&mergedByTime, &digestToTime](const HistoryCandidate& cand) {
        auto existing = mergedByTime.find(cand.modSec);
        if (existing != mergedByTime.end()) {
            if (digestToTime.value(existing->digest) == cand.modSec) {
                digestToTime.remove(existing->digest);
            }
            delete existing->entry;
            existing.value() = cand;
        } else {
            mergedByTime.insert(cand.modSec, cand);
        }
        digestToTime.insert(cand.digest, cand.modSec);
    };

    const QList<QDateTime> distinctTimes = byTime.keys();
    for (int tIdx = distinctTimes.size() - 1; tIdx >= 0; --tIdx) {
        const QDateTime& sec = distinctTimes.at(tIdx);
        QList<HistoryCandidate> bucket = byTime.value(sec);
        std::sort(bucket.begin(), bucket.end(), [](const HistoryCandidate& a, const HistoryCandidate& b) {
            return compareBytesUnsigned(a.digest, b.digest) > 0;
        });

        const bool collidesWithTarget = targetModificationTime.isValid() && sec == targetModificationTime;
        for (int i = 0; i < bucket.size(); ++i) {
            HistoryCandidate cand = bucket.at(i);
            if (i == 0 && !collidesWithTarget) {
                insertMerged(cand);
            } else {
                const QDateTime shifted =
                    findDistinctBackupTime(sec, occupiedSeconds, targetModificationTime, /*allowExactSecond=*/false);
                if (shifted != cand.modSec) {
                    setEntryModificationTime(cand.entry, shifted);
                    cand.modSec = shifted;
                }
                if (cand.modSec.isValid()) {
                    occupiedSeconds.insert(cand.modSec.toSecsSinceEpoch());
                }
                insertMerged(cand);
            }
        }
    }

    // Phase 3: Back up the losing / older entry. If its content digest already exists as an older
    // history revision, move that revision forward to the backup time so truncation never drops
    // the losing edit (e.g., when a user reverted to an earlier password with a full history).
    auto backupCurrentEntry = [&](const Entry* entry,
                                  const QDateTime& entryModSec,
                                  const QByteArray& digest,
                                  const QDateTime& forbiddenSec,
                                  bool allowExactSecond) {
        auto timeIt = digestToTime.constFind(digest);
        if (timeIt != digestToTime.constEnd()) {
            auto existingIt = mergedByTime.find(timeIt.value());
            if (existingIt != mergedByTime.end()) {
                // Temporarily free the existing slot so a revision already at its ideal backup
                // timestamp (e.g., T - 1s on a repeated same-second merge) stays put instead of drifting.
                const QDateTime existingTime = existingIt->modSec;
                const bool hadExistingEpoch = existingTime.isValid();
                const qint64 existingEpoch = hadExistingEpoch ? existingTime.toSecsSinceEpoch() : 0;
                if (hadExistingEpoch) {
                    occupiedSeconds.remove(existingEpoch);
                }
                const QDateTime idealTime =
                    findDistinctBackupTime(entryModSec, occupiedSeconds, forbiddenSec, allowExactSecond);
                if (existingTime.isValid() && (!idealTime.isValid() || existingTime >= idealTime)
                    && (!forbiddenSec.isValid() || existingTime != forbiddenSec)) {
                    if (hadExistingEpoch) {
                        occupiedSeconds.insert(existingEpoch);
                    }
                    return;
                }
                HistoryCandidate moved = existingIt.value();
                mergedByTime.erase(existingIt);
                digestToTime.remove(digest);
                if (idealTime != moved.modSec) {
                    setEntryModificationTime(moved.entry, idealTime);
                    moved.modSec = idealTime;
                }
                if (moved.modSec.isValid()) {
                    occupiedSeconds.insert(moved.modSec.toSecsSinceEpoch());
                }
                insertMerged(moved);
                return;
            }
        }
        const QDateTime backupTime =
            findDistinctBackupTime(entryModSec, occupiedSeconds, forbiddenSec, allowExactSecond);
        Entry* copy = entry->clone(Entry::CloneNoFlags);
        if (backupTime != entryModSec) {
            setEntryModificationTime(copy, backupTime);
        }
        if (backupTime.isValid()) {
            occupiedSeconds.insert(backupTime.toSecsSinceEpoch());
        }
        insertMerged({backupTime, digest, copy});
    };

    if (targetModificationTime < sourceModificationTime) {
        backupCurrentEntry(targetEntry, targetModificationTime, targetDigest, sourceModificationTime, true);
    } else if (targetModificationTime > sourceModificationTime) {
        backupCurrentEntry(sourceEntry, sourceModificationTime, sourceDigest, targetModificationTime, true);
    } else if (targetDigest != sourceDigest) {
        // Same serialized UTC second with differing content: targetEntry is the surviving winner;
        // preserve the losing sourceEntry revision at findDistinctBackupTime(T) (T - 1s or earlier).
        backupCurrentEntry(sourceEntry, targetModificationTime, sourceDigest, targetModificationTime, false);
    }

    const QList<HistoryCandidate> updatedCandidates = mergedByTime.values();
    auto cleanupCandidates = [&updatedCandidates]() {
        for (const HistoryCandidate& cand : updatedCandidates) {
            delete cand.entry;
        }
    };

    bool changed = false;
    if (maxItems != 0) {
        auto keptStartIndex = [maxItems, maxSize](const auto& items, auto getEntry) -> int {
            const int count = items.count();
            if (maxItems == 0) {
                return count;
            }
            const int minStart = (maxItems > -1 && count > maxItems) ? (count - maxItems) : 0;
            if (maxSize <= -1) {
                return minStart;
            }
            // Mirror Entry::truncateHistory(): keep the newest suffix fitting within historyMaxSize.
            qint64 totalSize = 0;
            for (int idx = count - 1; idx >= minStart; --idx) {
                const Entry* item = getEntry(items.at(idx));
                const int itemSize = item ? item->size() : 0;
                if (totalSize <= maxSize) {
                    totalSize += itemSize;
                }
                if (totalSize > maxSize) {
                    return idx + 1;
                }
            }
            return minStart;
        };
        const int oldStart = keptStartIndex(targetHistoryItems, [](const Entry* e) { return e; });
        const int newStart = keptStartIndex(updatedCandidates, [](const HistoryCandidate& c) { return c.entry; });
        const int oldKept = targetHistoryItems.count() - oldStart;
        const int newKept = updatedCandidates.count() - newStart;
        if (oldKept != newKept) {
            changed = true;
        } else {
            for (int i = 0; i < oldKept; ++i) {
                const int oldIdx = oldStart + i;
                const Entry* oldEntry = targetHistoryItems.at(oldIdx);
                const HistoryCandidate& newItem = updatedCandidates.at(newStart + i);
                if (!oldEntry || !newItem.entry
                    || Clock::serialized(oldEntry->timeInfo().lastModificationTime()) != newItem.modSec
                    || targetHistoryDigests.at(oldIdx) != newItem.digest) {
                    changed = true;
                    break;
                }
            }
        }
    }
    if (!changed) {
        cleanupCandidates();
        return false;
    }
    if (!m_dryRun) {
        // We need to prevent any modification to the database since every change should be tracked either
        // in a clone history item or in the Entry itself
        const TimeInfo timeInfo = targetEntry->timeInfo();
        const bool blockedSignals = targetEntry->blockSignals(true);
        bool updateTimeInfo = targetEntry->canUpdateTimeinfo();
        targetEntry->setUpdateTimeinfo(false);
        targetEntry->removeHistoryItems(targetHistoryItems);
        for (const HistoryCandidate& cand : updatedCandidates) {
            Q_ASSERT(!cand.entry->parent());
            targetEntry->addHistoryItem(cand.entry);
        }
        targetEntry->truncateHistory();
        targetEntry->blockSignals(blockedSignals);
        targetEntry->setUpdateTimeinfo(updateTimeInfo);
        Q_ASSERT(timeInfo == targetEntry->timeInfo());
        Q_UNUSED(timeInfo);
    } else {
        cleanupCandidates();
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
        if (compare(entry->timeInfo().lastModificationTime(), object.deletionTime, CompareItemIgnoreMilliseconds) > 0) {
            // keep deleted entry since it was changed after deletion date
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
