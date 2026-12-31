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
#include "crypto/kdf/Kdf.h"
#include "keys/ChallengeResponseKey.h"
#include "keys/CompositeKey.h"

#include <botan/mem_ops.h>

#include <QCryptographicHash>
#include <QHash>
#include <QMap>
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

    QByteArray sha256Utf8(const QString& text)
    {
        return QCryptographicHash::hash(text.toUtf8(), QCryptographicHash::Sha256);
    }

    bool constantTimeBytesEqual(const QByteArray& a, const QByteArray& b)
    {
        if (a.size() != b.size()) {
            return false;
        }
        if (a.isEmpty()) {
            return true;
        }
        return Botan::constant_time_compare(reinterpret_cast<const uint8_t*>(a.constData()),
                                            reinterpret_cast<const uint8_t*>(b.constData()),
                                            static_cast<size_t>(a.size()));
    }

    bool compositeKeysEqual(const QSharedPointer<const CompositeKey>& a, const QSharedPointer<const CompositeKey>& b)
    {
        if (!a && !b) {
            return true;
        }
        if (!a || !b) {
            return false;
        }
        const auto& aKeys = a->keys();
        const auto& bKeys = b->keys();
        if (aKeys.size() != bKeys.size()) {
            return false;
        }
        for (int i = 0; i < aKeys.size(); ++i) {
            if (!aKeys[i] || !bKeys[i] || aKeys[i]->uuid() != bKeys[i]->uuid()
                || !constantTimeBytesEqual(aKeys[i]->rawKey(), bKeys[i]->rawKey())) {
                return false;
            }
        }
        const auto& aCrKeys = a->challengeResponseKeys();
        const auto& bCrKeys = b->challengeResponseKeys();
        if (aCrKeys.size() != bCrKeys.size()) {
            return false;
        }
        for (int i = 0; i < aCrKeys.size(); ++i) {
            if (!aCrKeys[i] || !bCrKeys[i] || aCrKeys[i]->uuid() != bCrKeys[i]->uuid()
                || !constantTimeBytesEqual(aCrKeys[i]->serialize(), bCrKeys[i]->serialize())) {
                return false;
            }
        }
        return true;
    }

    void hashAddBytes(QCryptographicHash& hash, const QByteArray& bytes)
    {
        const quint32 be = qToBigEndian(static_cast<quint32>(bytes.size()));
        hash.addData(reinterpret_cast<const char*>(&be), sizeof(be));
        if (!bytes.isEmpty()) {
            hash.addData(bytes);
        }
    }

    void hashAddU8(QCryptographicHash& hash, quint8 value)
    {
        const char byte = static_cast<char>(value);
        hash.addData(&byte, 1);
    }

    void hashAddU32(QCryptographicHash& hash, quint32 value)
    {
        const quint32 be = qToBigEndian(value);
        hash.addData(reinterpret_cast<const char*>(&be), sizeof(be));
    }

    void hashAddI64(QCryptographicHash& hash, qint64 value)
    {
        const qint64 be = qToBigEndian(value);
        hash.addData(reinterpret_cast<const char*>(&be), sizeof(be));
    }

    QByteArray computeGroupCanonicalDigest(const Group* group, bool includeCustomData = true)
    {
        QCryptographicHash hash(QCryptographicHash::Sha256);
        constexpr char DomainSeparator[] = "kpwm-group-digest-v1";
        hash.addData(DomainSeparator, sizeof(DomainSeparator));
        if (!group) {
            return hash.result();
        }
        hash.addData(group->uuid().toRfc4122());
        hashAddBytes(hash, normalizeCanonicalUtf8(group->name()));
        hashAddBytes(hash, normalizeCanonicalUtf8(group->notes()));
        const QUuid iconUuid = group->iconUuid();
        const quint32 effectiveIconId = iconUuid.isNull() ? static_cast<quint32>(qMax(0, group->iconNumber())) : 0u;
        hashAddU32(hash, effectiveIconId);
        hash.addData(iconUuid.toRfc4122());
        const TimeInfo& ti = group->timeInfo();
        const bool expires = ti.expires();
        const qint64 expirySec =
            (expires && ti.expiryTime().isValid()) ? Clock::serialized(ti.expiryTime()).toUTC().toSecsSinceEpoch() : 0;
        hashAddU8(hash, expires ? 1u : 0u);
        hashAddI64(hash, expirySec);
        hashAddBytes(hash, normalizeCanonicalUtf8(group->defaultAutoTypeSequence()));
        hashAddU32(hash, static_cast<quint32>(group->autoTypeEnabled()));
        hashAddU32(hash, static_cast<quint32>(group->searchingEnabled()));
        hashAddBytes(hash, normalizeCanonicalUtf8(group->tags()));

        if (includeCustomData) {
            QList<QPair<QByteArray, QString>> customFields;
            if (const auto* cd = group->customData()) {
                for (const QString& key : cd->keys()) {
                    if (CustomData::isVolatileKey(key)) {
                        continue;
                    }
                    customFields.append({key.toUtf8(), key});
                }
                std::sort(customFields.begin(),
                          customFields.end(),
                          [](const QPair<QByteArray, QString>& a, const QPair<QByteArray, QString>& b) {
                              return compareBytesUnsigned(a.first, b.first) < 0;
                          });
                hashAddU32(hash, static_cast<quint32>(customFields.size()));
                for (const auto& field : asConst(customFields)) {
                    hashAddBytes(hash, field.first);
                    hashAddBytes(hash, normalizeCanonicalUtf8(cd->value(field.second)));
                }
            } else {
                hashAddU32(hash, 0u);
            }
        } else {
            hashAddU32(hash, 0u);
        }
        return hash.result();
    }

    QByteArray computeIconCanonicalDigest(const QUuid& uuid, const Metadata::CustomIconData& icon)
    {
        QCryptographicHash hash(QCryptographicHash::Sha256);
        constexpr char DomainSeparator[] = "kpwm-icon-digest-v1";
        hash.addData(DomainSeparator, sizeof(DomainSeparator));
        hash.addData(uuid.toRfc4122());
        hashAddBytes(hash, normalizeCanonicalUtf8(icon.name));
        hashAddBytes(hash, icon.data);
        return hash.result();
    }

    QByteArray computeMetadataSettingsDigest(const Metadata* meta)
    {
        QCryptographicHash hash(QCryptographicHash::Sha256);
        constexpr char DomainSeparator[] = "kpwm-settings-digest-v1";
        hash.addData(DomainSeparator, sizeof(DomainSeparator));
        if (!meta) {
            return hash.result();
        }
        hashAddBytes(hash, normalizeCanonicalUtf8(normalizedLowerHexRgbOrEmpty(meta->color())));
        hashAddU8(hash, meta->protectTitle() ? 1u : 0u);
        hashAddU8(hash, meta->protectUsername() ? 1u : 0u);
        hashAddU8(hash, meta->protectPassword() ? 1u : 0u);
        hashAddU8(hash, meta->protectUrl() ? 1u : 0u);
        hashAddU8(hash, meta->protectNotes() ? 1u : 0u);
        return hash.result();
    }

    bool iconTimestamp(const Metadata::CustomIconData& icon, qint64& secOut)
    {
        const QDateTime dt = Clock::serialized(icon.lastModified);
        if (!dt.isValid()) {
            secOut = 0;
            return false;
        }
        secOut = dt.toUTC().toSecsSinceEpoch();
        return true;
    }

    bool itemTimestamp(const CustomData::CustomDataItem& item, qint64& secOut)
    {
        const QDateTime dt = Clock::serialized(item.lastModified);
        if (!dt.isValid()) {
            secOut = 0;
            return false;
        }
        secOut = dt.toUTC().toSecsSinceEpoch();
        return true;
    }

    bool isCustomDataMapEqual(const QMap<QString, CustomData::CustomDataItem>& a,
                              const QMap<QString, CustomData::CustomDataItem>& b,
                              bool compareTimestamps)
    {
        if (a.size() != b.size()) {
            return false;
        }
        auto itA = a.constBegin();
        auto itB = b.constBegin();
        while (itA != a.constEnd()) {
            if (itA.key() != itB.key() || itA.value().value != itB.value().value) {
                return false;
            }
            if (compareTimestamps) {
                qint64 secA = 0;
                qint64 secB = 0;
                const bool hasA = itemTimestamp(itA.value(), secA);
                const bool hasB = itemTimestamp(itB.value(), secB);
                if (hasA != hasB || (hasA && secA != secB)) {
                    return false;
                }
            }
            ++itA;
            ++itB;
        }
        return true;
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

Merger::MasterKeySyncDecision
Merger::planMasterKeySync(const Database* localDb, const Database* remoteDb, bool keysKnownDifferent)
{
    if (!localDb || !remoteDb) {
        return MasterKeySyncDecision::KeepSame;
    }

    const bool differs = keysKnownDifferent || !compositeKeysEqual(localDb->key(), remoteDb->key());
    if (!differs) {
        return MasterKeySyncDecision::KeepSame;
    }

    const QDateTime localDt = Clock::serialized(localDb->metadata()->databaseKeyChanged());
    const QDateTime remoteDt = Clock::serialized(remoteDb->metadata()->databaseKeyChanged());
    const bool localValid = localDt.isValid();
    const bool remoteValid = remoteDt.isValid();
    const qint64 localSec = localValid ? localDt.toUTC().toSecsSinceEpoch() : 0;
    const qint64 remoteSec = remoteValid ? remoteDt.toUTC().toSecsSinceEpoch() : 0;

    // Local strictly newer propagates local -> remote; remote newer or equal propagates remote -> local.
    const bool localWins = localValid && (!remoteValid || localSec > remoteSec);
    return localWins ? MasterKeySyncDecision::UseLocal : MasterKeySyncDecision::UseRemote;
}

bool Merger::synchronizeMasterKeys(Database* localDb,
                                   Database* remoteDb,
                                   bool keysKnownDifferent,
                                   bool& localKeyUpdated,
                                   bool& remoteKeyUpdated,
                                   QString* error)
{
    localKeyUpdated = false;
    remoteKeyUpdated = false;

    if (!localDb || !remoteDb) {
        if (error) {
            *error = tr("Missing database handle during key synchronization.");
        }
        return false;
    }

    const MasterKeySyncDecision decision = planMasterKeySync(localDb, remoteDb, keysKnownDifferent);
    if (decision == MasterKeySyncDecision::KeepSame) {
        return true;
    }

    const bool localWins = (decision == MasterKeySyncDecision::UseLocal);
    Database* sourceDb = localWins ? localDb : remoteDb;
    Database* targetDb = localWins ? remoteDb : localDb;

    if (!sourceDb->key()) {
        if (error) {
            *error = tr("Source database has no master key.");
        }
        return false;
    }

    const QSharedPointer<Kdf> oldKdf = targetDb->kdf() ? targetDb->kdf()->clone() : QSharedPointer<Kdf>();
    const QUuid oldCipher = targetDb->cipher();
    const quint32 oldFormatVersion = targetDb->formatVersion();
    const QDateTime oldKeyChanged = targetDb->metadata()->databaseKeyChanged();

    // Preserve targetDb's existing KDF and cipher (avoiding KDF downgrade from older-format vaults).
    if (!targetDb->kdf() && sourceDb->kdf()) {
        targetDb->setKdf(sourceDb->kdf()->clone());
    }
    if (targetDb->cipher().isNull() && !sourceDb->cipher().isNull()) {
        targetDb->setCipher(sourceDb->cipher());
    }
    if (!targetDb->setKey(sourceDb->key(),
                          /*updateChangedTime=*/false,
                          /*updateTransformSalt=*/true,
                          /*transformKey=*/true)) {
        if (error) {
            *error = targetDb->keyError();
        }
        targetDb->setKdf(oldKdf);
        if (!oldCipher.isNull()) {
            targetDb->setCipher(oldCipher);
        }
        targetDb->setFormatVersion(oldFormatVersion);
        if (oldKeyChanged.isValid()) {
            targetDb->metadata()->setDatabaseKeyChanged(oldKeyChanged);
        }
        return false;
    }

    const QDateTime sourceKeyChanged = sourceDb->metadata()->databaseKeyChanged();
    if (sourceKeyChanged.isValid()) {
        targetDb->metadata()->setDatabaseKeyChanged(sourceKeyChanged.toUTC());
    }
    targetDb->markAsModified();

    if (localWins) {
        remoteKeyUpdated = true;
    } else {
        localKeyUpdated = true;
    }
    return true;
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

    const int timeCmp = compare(timeExisting, timeOther, CompareItemIgnoreMilliseconds);
    bool sourceWins = (timeCmp < 0);
    if (timeCmp == 0) {
        const QByteArray targetDigest = computeGroupCanonicalDigest(targetChildGroup, !m_skipCustomData);
        const QByteArray sourceDigest = computeGroupCanonicalDigest(sourceChildGroup, !m_skipCustomData);
        sourceWins = (compareBytesUnsigned(targetDigest, sourceDigest) < 0);
    }

    if (sourceWins) {
        const bool oldUpdateTimeinfo = targetChildGroup->canUpdateTimeinfo();
        if (!m_dryRun) {
            targetChildGroup->setUpdateTimeinfo(false);
        }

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
        if (!sourceChildGroup->iconUuid().isNull()) {
            if (targetChildGroup->iconUuid() != sourceChildGroup->iconUuid() || targetChildGroup->iconNumber() != 0) {
                modifications << tr("Icon (UUID)");
                if (!m_dryRun) {
                    targetChildGroup->setIcon(sourceChildGroup->iconUuid());
                }
            }
        } else if (targetChildGroup->iconNumber() != sourceChildGroup->iconNumber()
                   || !targetChildGroup->iconUuid().isNull()) {
            modifications << tr("Icon (Number)");
            if (!m_dryRun) {
                targetChildGroup->setIcon(sourceChildGroup->iconNumber());
            }
        }
        updateIfNecessary(
            targetChildGroup->timeInfo().expires(),
            sourceChildGroup->timeInfo().expires(),
            [&](auto&& newValue) { targetChildGroup->setExpires(newValue); },
            tr("Expires"));
        if (compare(targetChildGroup->timeInfo().expiryTime(),
                    sourceChildGroup->timeInfo().expiryTime(),
                    CompareItemIgnoreMilliseconds)
            != 0) {
            modifications << tr("Expiry time");
            if (!m_dryRun) {
                targetChildGroup->setExpiryTime(sourceChildGroup->timeInfo().expiryTime().toUTC());
            }
        }
        updateIfNecessary(
            targetChildGroup->defaultAutoTypeSequence(),
            sourceChildGroup->defaultAutoTypeSequence(),
            [&](auto&& newValue) { targetChildGroup->setDefaultAutoTypeSequence(newValue); },
            tr("Default Auto-Type sequence"));
        updateIfNecessary(
            targetChildGroup->autoTypeEnabled(),
            sourceChildGroup->autoTypeEnabled(),
            [&](auto&& newValue) { targetChildGroup->setAutoTypeEnabled(newValue); },
            tr("Auto-Type enabled"));
        updateIfNecessary(
            targetChildGroup->searchingEnabled(),
            sourceChildGroup->searchingEnabled(),
            [&](auto&& newValue) { targetChildGroup->setSearchingEnabled(newValue); },
            tr("Searching enabled"));
        updateIfNecessary(
            targetChildGroup->tags(),
            sourceChildGroup->tags(),
            [&](auto&& newValue) { targetChildGroup->setTags(newValue); },
            tr("Tags"));

        // Mirror non-volatile group custom data from the winning group (matching Android PwGroup.AssignProperties),
        // unless custom data is excluded (e.g., KeeShare ShareImport).
        if (!m_skipCustomData) {
            if (auto* targetCd = targetChildGroup->customData()) {
                const auto* sourceCd = sourceChildGroup->customData();
                bool customDataChanged = false;
                const QList<QString> targetKeys = targetCd->keys();
                for (const QString& key : targetKeys) {
                    if (CustomData::isVolatileKey(key)) {
                        continue;
                    }
                    if (!sourceCd || !sourceCd->contains(key)) {
                        customDataChanged = true;
                        if (!m_dryRun) {
                            targetCd->removeSilent(key);
                        }
                    }
                }
                if (sourceCd) {
                    const QList<QString> sourceKeys = sourceCd->keys();
                    for (const QString& key : sourceKeys) {
                        if (CustomData::isVolatileKey(key)) {
                            continue;
                        }
                        const QString sourceVal = sourceCd->value(key);
                        if (!targetCd->contains(key) || targetCd->value(key) != sourceVal) {
                            customDataChanged = true;
                            if (!m_dryRun) {
                                targetCd->setLoadedItem(key, {sourceVal, QDateTime()});
                            }
                        }
                    }
                }
                if (customDataChanged) {
                    modifications << tr("Custom data");
                }
            }
        }

        if (timeCmp != 0) {
            modifications << tr("Modification time");
            if (!m_dryRun) {
                TimeInfo timeInfo = targetChildGroup->timeInfo();
                timeInfo.setLastModificationTime(timeOther.toUTC());
                targetChildGroup->setTimeInfo(timeInfo);
            }
        }

        if (!m_dryRun) {
            targetChildGroup->setUpdateTimeinfo(oldUpdateTimeinfo);
        }
        if (!modifications.isEmpty()) {
            changes << Change(Change::Type::Modified, *sourceChildGroup, modifications.join(", "));
        }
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

    auto processDeletion = [&](const DeletedObject& object, bool fromSource) {
        if (fromSource && m_skipCustomData && context.m_targetDb->metadata()
            && context.m_targetDb->metadata()->hasCustomIcon(object.uuid)) {
            return;
        }
        auto it = mergedDeletions.find(object.uuid);
        if (it == mergedDeletions.end()) {
            mergedDeletions.insert(object.uuid, object);
            auto* entry = context.m_targetRootGroup->findEntryByUuid(object.uuid);
            if (entry) {
                entries << entry;
                return;
            }
            auto* group = context.m_targetRootGroup->findGroupByUuid(object.uuid);
            if (group) {
                groups << group;
                return;
            }
            remainingUuids << object.uuid;
            return;
        }
        // Keep the latest deletion timestamp (matching KeePass 2.x / KeePassLib PwDatabase.MergeInDeletionInfo)
        if (compare(object.deletionTime, it->deletionTime, CompareItemIgnoreMilliseconds) > 0) {
            it.value() = object;
        }
    };
    for (const auto& object : targetDeletions) {
        processDeletion(object, false);
    }
    for (const auto& object : sourceDeletions) {
        processDeletion(object, true);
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
        if (compare(group->timeInfo().lastModificationTime(), object.deletionTime, CompareItemIgnoreMilliseconds)
            >= 0) {
            // keep deleted group since it was changed at or after deletion date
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
    ChangeList changes;
    auto* sourceMetadata = context.m_sourceDb->metadata();
    auto* targetMetadata = context.m_targetDb->metadata();

    const Group::MergeMode mergeMode =
        (m_mode == Group::Default && context.m_targetGroup) ? context.m_targetGroup->mergeMode() : m_mode;
    const bool applyDeletions = (mergeMode == Group::Synchronize);

    // Collect merged DeletedObjects tombstones by UUID -> latest deletionTime (needed for dry-run accuracy
    // as well as live icon deletion/resurrection checks).
    QMap<QUuid, DeletedObject> mergedIconDeletions;
    auto collectIconDeletions = [&mergedIconDeletions](const QList<DeletedObject>& list) {
        for (const auto& obj : list) {
            const QDateTime dt = Clock::serialized(obj.deletionTime);
            if (!dt.isValid()) {
                continue;
            }
            auto it = mergedIconDeletions.find(obj.uuid);
            if (it == mergedIconDeletions.end() || compare(dt, it->deletionTime, CompareItemIgnoreMilliseconds) > 0) {
                mergedIconDeletions.insert(obj.uuid, obj);
            }
        }
    };
    collectIconDeletions(context.m_targetDb->deletedObjects());
    if (applyDeletions) {
        collectIconDeletions(context.m_sourceDb->deletedObjects());
    }

    // Some merges (e.g., database import or KeeShare) should not modify existing target icons,
    // database settings, or database custom data, while still adding missing non-tombstoned icons.
    if (m_skipCustomData) {
        for (const auto& iconUuid : sourceMetadata->customIconsOrder()) {
            if (targetMetadata->hasCustomIcon(iconUuid)) {
                continue;
            }
            if (applyDeletions) {
                const auto delIt = mergedIconDeletions.constFind(iconUuid);
                if (delIt != mergedIconDeletions.constEnd()) {
                    qint64 iconSec = 0;
                    const bool hasIconTime = iconTimestamp(sourceMetadata->customIcon(iconUuid), iconSec);
                    const qint64 delSec = Clock::serialized(delIt->deletionTime).toUTC().toSecsSinceEpoch();
                    if (!hasIconTime || iconSec <= delSec) {
                        continue;
                    }
                }
            }
            changes << Change(Change::Type::Metadata,
                              tr("Adding new icon %1").arg(QString::fromLatin1(iconUuid.toRfc4122().toHex())));
            if (!m_dryRun) {
                targetMetadata->addCustomIcon(iconUuid, sourceMetadata->customIcon(iconUuid));
            }
        }
        return changes;
    }

    // Symmetric Custom Icon merge honoring DeletedObjects tombstones in Synchronize mode.
    QList<QUuid> allIconUuids = targetMetadata->customIconsOrder();
    QSet<QUuid> seenIconUuids(allIconUuids.cbegin(), allIconUuids.cend());
    for (const auto& iconUuid : sourceMetadata->customIconsOrder()) {
        if (!seenIconUuids.contains(iconUuid)) {
            seenIconUuids.insert(iconUuid);
            allIconUuids.append(iconUuid);
        }
    }

    QSet<QUuid> obsoleteIconTombstones;
    for (const auto& iconUuid : asConst(allIconUuids)) {
        const bool inTarget = targetMetadata->hasCustomIcon(iconUuid);
        const bool inSource = sourceMetadata->hasCustomIcon(iconUuid);

        Metadata::CustomIconData winIcon;
        bool winHasTime = false;
        qint64 winSec = 0;

        if (inTarget && !inSource) {
            winIcon = targetMetadata->customIcon(iconUuid);
            winHasTime = iconTimestamp(winIcon, winSec);
        } else if (!inTarget && inSource) {
            winIcon = sourceMetadata->customIcon(iconUuid);
            winHasTime = iconTimestamp(winIcon, winSec);
        } else if (inTarget && inSource) {
            const auto tIcon = targetMetadata->customIcon(iconUuid);
            const auto sIcon = sourceMetadata->customIcon(iconUuid);
            qint64 tSec = 0;
            qint64 sSec = 0;
            const bool tHasTime = iconTimestamp(tIcon, tSec);
            const bool sHasTime = iconTimestamp(sIcon, sSec);

            if (tIcon.data == sIcon.data && tIcon.name == sIcon.name) {
                winIcon = tIcon;
                if (tHasTime && sHasTime) {
                    winHasTime = true;
                    winSec = qMax(tSec, sSec);
                    if (sSec > tSec) {
                        winIcon.lastModified = QDateTime::fromSecsSinceEpoch(winSec, Qt::UTC);
                    }
                } else if (tHasTime) {
                    winHasTime = true;
                    winSec = tSec;
                } else if (sHasTime) {
                    winHasTime = true;
                    winSec = sSec;
                    winIcon.lastModified = QDateTime::fromSecsSinceEpoch(winSec, Qt::UTC);
                }
            } else {
                bool sourceWins = false;
                if (tHasTime != sHasTime) {
                    sourceWins = sHasTime;
                } else if (tHasTime && tSec != sSec) {
                    sourceWins = (sSec > tSec);
                } else {
                    const QByteArray tDigest = computeIconCanonicalDigest(iconUuid, tIcon);
                    const QByteArray sDigest = computeIconCanonicalDigest(iconUuid, sIcon);
                    sourceWins = (compareBytesUnsigned(tDigest, sDigest) < 0);
                }
                winIcon = sourceWins ? sIcon : tIcon;
                winHasTime = sourceWins ? sHasTime : tHasTime;
                winSec = sourceWins ? sSec : tSec;
            }
        } else {
            continue;
        }

        if (applyDeletions) {
            const auto delIt = mergedIconDeletions.constFind(iconUuid);
            if (delIt != mergedIconDeletions.constEnd()) {
                const qint64 delSec = Clock::serialized(delIt->deletionTime).toUTC().toSecsSinceEpoch();
                if (!winHasTime || winSec <= delSec) {
                    if (inTarget) {
                        changes << Change(
                            Change::Type::Metadata,
                            tr("Removed custom icon %1").arg(QString::fromLatin1(iconUuid.toRfc4122().toHex())));
                        if (!m_dryRun) {
                            targetMetadata->removeCustomIconSilent(iconUuid);
                        }
                    }
                    continue;
                }
                obsoleteIconTombstones.insert(iconUuid);
            }
        }

        if (!inTarget) {
            changes << Change(Change::Type::Metadata,
                              tr("Adding new icon %1").arg(QString::fromLatin1(iconUuid.toRfc4122().toHex())));
            if (!m_dryRun) {
                targetMetadata->addCustomIcon(iconUuid, winIcon);
            }
        } else {
            const auto tIcon = targetMetadata->customIcon(iconUuid);
            qint64 tSec = 0;
            const bool tHasTime = iconTimestamp(tIcon, tSec);
            const bool changed = (tIcon.data != winIcon.data || tIcon.name != winIcon.name || tHasTime != winHasTime
                                  || (tHasTime && tSec != winSec));
            if (changed) {
                changes << Change(Change::Type::Metadata,
                                  tr("Updated custom icon %1").arg(QString::fromLatin1(iconUuid.toRfc4122().toHex())));
                if (!m_dryRun) {
                    targetMetadata->removeCustomIconSilent(iconUuid);
                    targetMetadata->addCustomIcon(iconUuid, winIcon);
                }
            }
        }
    }

    if (applyDeletions && !obsoleteIconTombstones.isEmpty()) {
        const auto currentDeletions = context.m_targetDb->deletedObjects();
        QList<DeletedObject> filteredDeletions;
        filteredDeletions.reserve(currentDeletions.size());
        bool removedAny = false;
        for (const auto& obj : currentDeletions) {
            if (obsoleteIconTombstones.contains(obj.uuid)) {
                removedAny = true;
                continue;
            }
            filteredDeletions.append(obj);
        }
        if (removedAny) {
            changes << Change(Change::Type::Metadata, tr("Removed obsolete icon deletion"));
            if (!m_dryRun) {
                context.m_targetDb->setDeletedObjects(filteredDeletions);
            }
        }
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

    // Merge Recycle Bin, entry templates group, vault strings, and settings symmetrically on full-database merges.
    if (context.m_targetRootGroup && context.m_sourceGroup == context.m_sourceRootGroup
        && context.m_targetGroup == context.m_targetRootGroup) {
        auto isTombstonedEmptyGroup = [&](const Group* group) {
            if (!group || !applyDeletions || !group->entriesRecursive(false).isEmpty()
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

        auto resolveGroupCandidate = [&](const QUuid& candidateUuid, Group*& outGroup, QUuid& outUuid) {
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

        // Recycle Bin
        {
            const Group* sourceBin = sourceMetadata->recycleBin();
            const Group* targetBin = targetMetadata->recycleBin();
            const QUuid sourceBinUuid =
                (sourceBin && sourceBin != context.m_sourceRootGroup) ? sourceBin->uuid() : QUuid();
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

            Group* desiredBin = nullptr;
            QUuid desiredBinUuid;
            resolveGroupCandidate(prefBinUuid, desiredBin, desiredBinUuid);
            // When Recycle Bin remains enabled and the preferred side has no live Recycle Bin (e.g. a
            // freshly created DB initialized with recycleBin == nullptr and a newer timestamp, or a
            // deleted bin), preserve the alternate side's live Recycle Bin so recycled entries stay recycled.
            // When falling back from an unset (null) bin, keep the live bin's own recycleBinChanged timestamp
            // so an empty DB does not spuriously bump and re-upload an existing vault's metadata.
            if (desiredBinUuid.isNull() && desiredEnabled && !altBinUuid.isNull()) {
                resolveGroupCandidate(altBinUuid, desiredBin, desiredBinUuid);
                if (!desiredBinUuid.isNull() && prefBinUuid.isNull()) {
                    desiredChanged = altChanged;
                }
            }

            const bool enabledChanged = (targetEnabled != desiredEnabled);
            const bool binGroupChanged = (targetBinUuid != desiredBinUuid);
            const bool timestampChanged =
                desiredChanged.isValid() && compare(targetChanged, desiredChanged, CompareItemIgnoreMilliseconds) != 0;

            if (enabledChanged || binGroupChanged
                || ((!desiredBinUuid.isNull() || !desiredEnabled) && timestampChanged)) {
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

        // Entry Templates Group
        {
            const Group* sourceTemplates = sourceMetadata->entryTemplatesGroup();
            const Group* targetTemplates = targetMetadata->entryTemplatesGroup();
            const QUuid sourceUuid =
                (sourceTemplates && sourceTemplates != context.m_sourceRootGroup) ? sourceTemplates->uuid() : QUuid();
            const QUuid targetUuid = targetTemplates ? targetTemplates->uuid() : QUuid();
            const QDateTime sourceChanged = sourceMetadata->entryTemplatesGroupChanged();
            const QDateTime targetChanged = targetMetadata->entryTemplatesGroupChanged();

            const QDateTime sSer = Clock::serialized(sourceChanged);
            const QDateTime tSer = Clock::serialized(targetChanged);
            int cmp = 0;
            if (tSer.isValid() != sSer.isValid()) {
                cmp = tSer.isValid() ? 1 : -1;
            } else if (tSer.isValid()) {
                cmp = compare(tSer, sSer, CompareItemIgnoreMilliseconds);
            }
            if (cmp == 0) {
                cmp = compareBytesUnsigned(targetUuid.toRfc4122(), sourceUuid.toRfc4122());
            }

            const bool adoptSource = (cmp < 0);
            const QUuid prefUuid = adoptSource ? sourceUuid : targetUuid;
            const QUuid altUuid = adoptSource ? targetUuid : sourceUuid;
            QDateTime desiredChanged = (adoptSource ? sourceChanged : targetChanged).toUTC();
            const QDateTime altChanged = (adoptSource ? targetChanged : sourceChanged).toUTC();

            Group* desiredGroup = nullptr;
            QUuid desiredUuid;
            resolveGroupCandidate(prefUuid, desiredGroup, desiredUuid);
            if (desiredUuid.isNull() && !altUuid.isNull()) {
                resolveGroupCandidate(altUuid, desiredGroup, desiredUuid);
                if (!desiredUuid.isNull() && prefUuid.isNull()) {
                    desiredChanged = altChanged;
                }
            }

            const bool groupChanged = (targetUuid != desiredUuid);
            const bool tsChanged =
                desiredChanged.isValid() && compare(targetChanged, desiredChanged, CompareItemIgnoreMilliseconds) != 0;
            if (groupChanged || (!desiredUuid.isNull() && tsChanged)) {
                changes << Change(Change::Type::Metadata, tr("Updated entry templates group"));
                if (!m_dryRun) {
                    targetMetadata->setUpdateDatetime(false);
                    targetMetadata->setEntryTemplatesGroup(desiredGroup);
                    if (desiredChanged.isValid()) {
                        targetMetadata->setEntryTemplatesGroupChanged(desiredChanged);
                    }
                    targetMetadata->setUpdateDatetime(true);
                }
            }
        }

        // Vault string metadata fields (name, description, defaultUserName)
        auto mergeMetadataString = [&](const QString& targetVal,
                                       const QDateTime& targetChanged,
                                       const QString& sourceVal,
                                       const QDateTime& sourceChanged,
                                       auto&& setValue,
                                       auto&& setChanged,
                                       const QString& label) {
            const QDateTime tSer = Clock::serialized(targetChanged);
            const QDateTime sSer = Clock::serialized(sourceChanged);
            int cmp = 0;
            if (tSer.isValid() != sSer.isValid()) {
                cmp = tSer.isValid() ? 1 : -1;
            } else if (tSer.isValid()) {
                cmp = compare(tSer, sSer, CompareItemIgnoreMilliseconds);
            }
            if (cmp == 0 && targetVal != sourceVal) {
                cmp = compareBytesUnsigned(sha256Utf8(targetVal), sha256Utf8(sourceVal));
            }
            if (cmp < 0 && targetVal != sourceVal) {
                changes << Change(Change::Type::Metadata, label);
                if (!m_dryRun) {
                    targetMetadata->setUpdateDatetime(false);
                    setValue(sourceVal);
                    if (sSer.isValid()) {
                        setChanged(sourceChanged.toUTC());
                    }
                    targetMetadata->setUpdateDatetime(true);
                }
            }
        };

        mergeMetadataString(
            targetMetadata->name(),
            targetMetadata->nameChanged(),
            sourceMetadata->name(),
            sourceMetadata->nameChanged(),
            [&](const QString& v) { targetMetadata->setName(v); },
            [&](const QDateTime& dt) { targetMetadata->setNameChanged(dt); },
            tr("Updated database name"));
        mergeMetadataString(
            targetMetadata->description(),
            targetMetadata->descriptionChanged(),
            sourceMetadata->description(),
            sourceMetadata->descriptionChanged(),
            [&](const QString& v) { targetMetadata->setDescription(v); },
            [&](const QDateTime& dt) { targetMetadata->setDescriptionChanged(dt); },
            tr("Updated database description"));
        mergeMetadataString(
            targetMetadata->defaultUserName(),
            targetMetadata->defaultUserNameChanged(),
            sourceMetadata->defaultUserName(),
            sourceMetadata->defaultUserNameChanged(),
            [&](const QString& v) { targetMetadata->setDefaultUserName(v); },
            [&](const QDateTime& dt) { targetMetadata->setDefaultUserNameChanged(dt); },
            tr("Updated default user name"));

        // SettingsChanged-gated color + MemoryProtection flags
        {
            const QDateTime tSer = Clock::serialized(targetMetadata->settingsChanged());
            const QDateTime sSer = Clock::serialized(sourceMetadata->settingsChanged());
            const bool settingsDiffer = (targetMetadata->color() != sourceMetadata->color()
                                         || targetMetadata->protectTitle() != sourceMetadata->protectTitle()
                                         || targetMetadata->protectUsername() != sourceMetadata->protectUsername()
                                         || targetMetadata->protectPassword() != sourceMetadata->protectPassword()
                                         || targetMetadata->protectUrl() != sourceMetadata->protectUrl()
                                         || targetMetadata->protectNotes() != sourceMetadata->protectNotes());
            int cmp = 0;
            if (tSer.isValid() != sSer.isValid()) {
                cmp = tSer.isValid() ? 1 : -1;
            } else if (tSer.isValid()) {
                cmp = compare(tSer, sSer, CompareItemIgnoreMilliseconds);
            }
            if (cmp == 0 && settingsDiffer) {
                cmp = compareBytesUnsigned(computeMetadataSettingsDigest(targetMetadata),
                                           computeMetadataSettingsDigest(sourceMetadata));
            }
            if (cmp < 0 && settingsDiffer) {
                changes << Change(Change::Type::Metadata, tr("Updated database settings"));
                if (!m_dryRun) {
                    targetMetadata->setUpdateDatetime(false);
                    targetMetadata->setColor(sourceMetadata->color());
                    targetMetadata->setProtectTitle(sourceMetadata->protectTitle());
                    targetMetadata->setProtectUsername(sourceMetadata->protectUsername());
                    targetMetadata->setProtectPassword(sourceMetadata->protectPassword());
                    targetMetadata->setProtectUrl(sourceMetadata->protectUrl());
                    targetMetadata->setProtectNotes(sourceMetadata->protectNotes());
                    if (sSer.isValid()) {
                        targetMetadata->setSettingsChanged(sourceMetadata->settingsChanged().toUTC());
                    }
                    targetMetadata->setUpdateDatetime(true);
                }
            }
        }
    }

    // Per-key Last-Write-Wins CustomData merge with explicit KEEPASSWM_DELETED_CUSTOM_DATA tombstones.
    auto* targetCd = targetMetadata->customData();
    const auto* sourceCd = sourceMetadata->customData();
    const QMap<QString, qint64> delTarget =
        CustomData::parseDeletedCustomData(targetCd->value(CustomData::DeletedCustomData));
    const QMap<QString, qint64> delSource =
        CustomData::parseDeletedCustomData(sourceCd->value(CustomData::DeletedCustomData));

    QMap<QString, qint64> mergedDel = delTarget;
    if (applyDeletions) {
        for (auto it = delSource.constBegin(); it != delSource.constEnd(); ++it) {
            if (CustomData::isVolatileKey(it.key())) {
                continue;
            }
            auto cur = mergedDel.find(it.key());
            if (cur == mergedDel.end() || it.value() > cur.value()) {
                mergedDel.insert(it.key(), it.value());
            }
        }
    }

    QMap<QString, CustomData::CustomDataItem> targetLive;
    QSet<QString> allKeys;
    for (const QString& key : targetCd->keys()) {
        if (CustomData::isVolatileKey(key)) {
            continue;
        }
        targetLive.insert(key, targetCd->item(key));
        allKeys.insert(key);
    }
    for (const QString& key : sourceCd->keys()) {
        if (CustomData::isVolatileKey(key)) {
            continue;
        }
        allKeys.insert(key);
    }

    QMap<QString, CustomData::CustomDataItem> mergedLive;
    for (const QString& key : asConst(allKeys)) {
        const bool inTarget = targetLive.contains(key);
        const bool inSource = sourceCd->contains(key);

        QString winVal;
        bool winHasTime = false;
        qint64 winSec = 0;

        if (inTarget && !inSource) {
            const auto& tItem = targetLive.value(key);
            winVal = tItem.value;
            winHasTime = itemTimestamp(tItem, winSec);
        } else if (!inTarget && inSource) {
            const auto& sItem = sourceCd->item(key);
            winVal = sItem.value;
            winHasTime = itemTimestamp(sItem, winSec);
        } else {
            const auto& tItem = targetLive.value(key);
            const auto& sItem = sourceCd->item(key);
            qint64 tSec = 0;
            qint64 sSec = 0;
            const bool tHasTime = itemTimestamp(tItem, tSec);
            const bool sHasTime = itemTimestamp(sItem, sSec);

            if (tItem.value == sItem.value) {
                winVal = tItem.value;
                if (tHasTime && sHasTime) {
                    winHasTime = true;
                    winSec = qMax(tSec, sSec);
                } else if (tHasTime) {
                    winHasTime = true;
                    winSec = tSec;
                } else if (sHasTime) {
                    winHasTime = true;
                    winSec = sSec;
                }
            } else {
                bool sourceWins = false;
                if (tHasTime != sHasTime) {
                    sourceWins = sHasTime;
                } else if (tHasTime && tSec != sSec) {
                    sourceWins = (sSec > tSec);
                } else {
                    sourceWins = (compareBytesUnsigned(sha256Utf8(tItem.value), sha256Utf8(sItem.value)) < 0);
                }
                winVal = sourceWins ? sItem.value : tItem.value;
                winHasTime = sourceWins ? sHasTime : tHasTime;
                winSec = sourceWins ? sSec : tSec;
            }
        }

        if (applyDeletions && mergedDel.contains(key)) {
            const qint64 delSec = mergedDel.value(key);
            if (!winHasTime || winSec < delSec) {
                continue;
            }
            mergedDel.remove(key);
        }

        mergedLive.insert(key, {winVal, winHasTime ? QDateTime::fromSecsSinceEpoch(winSec, Qt::UTC) : QDateTime()});
    }

    const bool tombstonesChanged = (delTarget != mergedDel);

    if (!isCustomDataMapEqual(targetLive, mergedLive, /*compareTimestamps=*/true) || tombstonesChanged) {
        changes << Change(Change::Type::Metadata, tr("Updated database custom data"));
        if (!m_dryRun) {
            for (auto it = targetLive.constBegin(); it != targetLive.constEnd(); ++it) {
                if (!mergedLive.contains(it.key())) {
                    targetCd->removeSilent(it.key());
                }
            }
            for (auto it = mergedLive.constBegin(); it != mergedLive.constEnd(); ++it) {
                targetCd->setLoadedItem(it.key(), it.value());
            }
            if (tombstonesChanged) {
                const QString newTombstonesJson = CustomData::serializeDeletedCustomData(mergedDel);
                if (newTombstonesJson.isEmpty()) {
                    targetCd->removeSilent(CustomData::DeletedCustomData);
                } else {
                    targetCd->setLoadedItem(CustomData::DeletedCustomData, {newTombstonesJson, QDateTime()});
                }
            }
        }
    }

    return changes;
}
