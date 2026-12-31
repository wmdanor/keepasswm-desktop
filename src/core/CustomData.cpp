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

#include "CustomData.h"

#include "core/Clock.h"
#include "core/Global.h"

#include <QJsonDocument>
#include <QJsonObject>
#include <QJsonParseError>
#include <QJsonValue>
#include <QMap>

#include <cmath>

namespace
{
    // Minimum and maximum valid KDBX / keepasswm-core UTC Unix timestamps
    // (0001-01-01T00:00:00Z through 9999-12-31T23:59:59Z).
    constexpr qint64 KpwmMinTime = -62135596800LL;
    constexpr qint64 KpwmMaxTime = 253402300799LL;
    constexpr double MaxExactJsonInt = 9007199254740991.0; // 2^53 - 1

    qint64 clampUnixSecond(qint64 sec)
    {
        return qBound(KpwmMinTime, sec, KpwmMaxTime);
    }

    qint64 bumpSecond(qint64 sec)
    {
        if (sec >= KpwmMaxTime) {
            return KpwmMaxTime;
        }
        if (sec < KpwmMinTime) {
            return KpwmMinTime;
        }
        return sec + 1;
    }
} // namespace

const QString CustomData::LastModified = QStringLiteral("_LAST_MODIFIED");
const QString CustomData::Created = QStringLiteral("_CREATED_");
const QString CustomData::BrowserKeyPrefix = QStringLiteral("KPXC_BROWSER_");
const QString CustomData::ExcludeFromReportsLegacy = QStringLiteral("KnownBad");
const QString CustomData::FdoSecretsExposedGroup = QStringLiteral("FDO_SECRETS_EXPOSED_GROUP");
const QString CustomData::RandomSlug = QStringLiteral("KPXC_RANDOM_SLUG");
const QString CustomData::RemoteProgramSettings = QStringLiteral("KPXC_REMOTE_SYNC_SETTINGS");
const QString CustomData::SftpSyncSettings = QStringLiteral("KEEPASSWM_SFTP_SYNC_SETTINGS");
const QString CustomData::DeletedCustomData = QStringLiteral("KEEPASSWM_DELETED_CUSTOM_DATA");

// Fallback item for return by reference
static const CustomData::CustomDataItem NULL_ITEM{};

CustomData::CustomData(QObject* parent)
    : ModifiableObject(parent)
{
}

QList<QString> CustomData::keys() const
{
    return m_data.keys();
}

bool CustomData::hasKey(const QString& key) const
{
    return m_data.contains(key);
}

QString CustomData::value(const QString& key) const
{
    return m_data.value(key).value;
}

QString CustomData::getKeyWithPrefix(const QString& prefix, const QString& key)
{
    QString keyWithPrefix;
    keyWithPrefix.reserve(prefix.length() + key.length());
    keyWithPrefix.append(prefix);
    keyWithPrefix.append(key);
    return keyWithPrefix;
}

QMap<QString, qint64> CustomData::parseDeletedCustomData(const QString& json)
{
    QMap<QString, qint64> result;
    if (json.trimmed().isEmpty()) {
        return result;
    }

    QJsonParseError parseError;
    const QJsonDocument doc = QJsonDocument::fromJson(json.toUtf8(), &parseError);
    if (parseError.error != QJsonParseError::NoError || !doc.isObject()) {
        return result;
    }

    const QJsonObject obj = doc.object();
    for (auto it = obj.constBegin(); it != obj.constEnd(); ++it) {
        const QString& key = it.key();
        if (isVolatileKey(key)) {
            continue;
        }
        const QJsonValue val = it.value();
        if (!val.isDouble()) {
            continue;
        }
        const double d = val.toDouble();
        if (!std::isfinite(d) || d < -MaxExactJsonInt || d > MaxExactJsonInt || std::fabs(d - std::trunc(d)) > 0.0) {
            continue;
        }
        const qint64 sec = static_cast<qint64>(std::llround(d));
        if (sec < KpwmMinTime || sec > KpwmMaxTime) {
            continue;
        }
        result.insert(key, sec);
    }
    return result;
}

QString CustomData::serializeDeletedCustomData(const QMap<QString, qint64>& deleted)
{
    if (deleted.isEmpty()) {
        return {};
    }

    QJsonObject obj;
    for (auto it = deleted.constBegin(); it != deleted.constEnd(); ++it) {
        if (isVolatileKey(it.key()) || it.value() < KpwmMinTime || it.value() > KpwmMaxTime) {
            continue;
        }
        obj.insert(it.key(), static_cast<qint64>(it.value()));
    }
    if (obj.isEmpty()) {
        return {};
    }
    return QString::fromUtf8(QJsonDocument(obj).toJson(QJsonDocument::Compact));
}

void CustomData::updateDeletedCustomData(const QMap<QString, qint64>& deleted)
{
    const QString serialized = serializeDeletedCustomData(deleted);
    if (serialized.isEmpty()) {
        m_data.remove(DeletedCustomData);
    } else {
        m_data.insert(DeletedCustomData, {serialized, QDateTime()});
    }
}

void CustomData::setTrackDeletions(bool enabled)
{
    m_trackDeletions = enabled;
}

bool CustomData::tracksDeletions() const
{
    return m_trackDeletions;
}

const CustomData::CustomDataItem& CustomData::item(const QString& key) const
{
    auto item = m_data.find(key);
    Q_ASSERT(item != m_data.end());
    if (item == m_data.end()) {
        return NULL_ITEM;
    }
    return item.value();
}

bool CustomData::contains(const QString& key) const
{
    return m_data.contains(key);
}

bool CustomData::containsValue(const QString& value) const
{
    for (auto i = m_data.constBegin(); i != m_data.constEnd(); ++i) {
        if (i.value().value == value) {
            return true;
        }
    }
    return false;
}

void CustomData::set(const QString& key, CustomDataItem item)
{
    bool addAttribute = !m_data.contains(key);
    const CustomDataItem prevItem = addAttribute ? CustomDataItem{} : m_data.value(key);
    bool changeValue = !addAttribute && (prevItem.value != item.value);
    bool clearedTombstone = false;
    QMap<QString, qint64> deleted;

    if (addAttribute) {
        emit aboutToBeAdded(key);
    }

    const bool explicitTimestamp = item.lastModified.isValid();
    item.lastModified = explicitTimestamp ? item.lastModified.toUTC() : Clock::currentDateTimeUtc();
    if (m_trackDeletions && !isVolatileKey(key)) {
        if (!explicitTimestamp && changeValue) {
            const QDateTime prevDt = Clock::serialized(prevItem.lastModified);
            if (prevDt.isValid()) {
                const qint64 prevSec = prevDt.toUTC().toSecsSinceEpoch();
                const qint64 itemSec = Clock::serialized(item.lastModified).toUTC().toSecsSinceEpoch();
                if (itemSec <= prevSec) {
                    item.lastModified = QDateTime::fromSecsSinceEpoch(bumpSecond(prevSec), Qt::UTC);
                }
            }
        }
        if (m_data.contains(DeletedCustomData)) {
            deleted = parseDeletedCustomData(m_data.value(DeletedCustomData).value);
            if (deleted.contains(key)) {
                const qint64 prevDel = deleted.take(key);
                const QDateTime itemUtc = item.lastModified.toUTC();
                if (Clock::serialized(itemUtc).toSecsSinceEpoch() <= prevDel) {
                    item.lastModified = QDateTime::fromSecsSinceEpoch(bumpSecond(prevDel), Qt::UTC);
                } else {
                    item.lastModified = itemUtc;
                }
                clearedTombstone = true;
            }
        }
    }
    if (addAttribute || changeValue || clearedTombstone) {
        m_data.insert(key, item);
        if (clearedTombstone) {
            updateDeletedCustomData(deleted);
        }
        if (!isAutoGenerated(key)) {
            updateLastModified();
        }
        emitModified();
    }

    if (addAttribute) {
        emit added(key);
    }
}

void CustomData::set(const QString& key, const QString& value, const QDateTime& lastModified)
{
    set(key, {value, lastModified});
}

void CustomData::setLoadedItem(const QString& key, CustomDataItem item)
{
    // Preserve loaded KDBX custom data verbatim without stamping wall-clock timestamps
    // or synthesizing/overwriting _LAST_MODIFIED on database open.
    m_data.insert(key, std::move(item));
}

void CustomData::remove(const QString& key)
{
    emit aboutToBeRemoved(key);

    if (m_data.contains(key)) {
        const CustomDataItem removedItem = m_data.value(key);
        m_data.remove(key);
        if (m_trackDeletions && !isVolatileKey(key)) {
            qint64 delSec = clampUnixSecond(Clock::currentDateTimeUtc().toSecsSinceEpoch());
            const QDateTime itemDt = Clock::serialized(removedItem.lastModified);
            if (itemDt.isValid()) {
                const qint64 itemSec = itemDt.toUTC().toSecsSinceEpoch();
                if (itemSec >= delSec) {
                    delSec = bumpSecond(itemSec);
                }
            }
            QMap<QString, qint64> deleted = parseDeletedCustomData(m_data.value(DeletedCustomData).value);
            if (deleted.contains(key) && deleted.value(key) >= delSec) {
                delSec = bumpSecond(deleted.value(key));
            }
            delSec = clampUnixSecond(delSec);
            deleted.insert(key, delSec);
            updateDeletedCustomData(deleted);
        }
        if (!isAutoGenerated(key)) {
            updateLastModified();
        }
        emitModified();
    }

    emit removed(key);
}

void CustomData::removeSilent(const QString& key)
{
    m_data.remove(key);
}

void CustomData::rename(const QString& oldKey, const QString& newKey)
{
    if (m_trackDeletions && (isVolatileKey(oldKey) || isVolatileKey(newKey))) {
        return;
    }

    const bool containsOldKey = m_data.contains(oldKey);
    const bool containsNewKey = m_data.contains(newKey);
    Q_ASSERT(containsOldKey && !containsNewKey);
    if (!containsOldKey || containsNewKey) {
        return;
    }

    const CustomDataItem oldItem = m_data.value(oldKey);
    CustomDataItem data = oldItem;

    emit aboutToRename(oldKey, newKey);

    m_data.remove(oldKey);
    data.lastModified = Clock::currentDateTimeUtc();
    if (m_trackDeletions) {
        QMap<QString, qint64> deleted = parseDeletedCustomData(m_data.value(DeletedCustomData).value);
        bool tombstonesChanged = false;
        if (!isVolatileKey(oldKey)) {
            qint64 delSec = clampUnixSecond(data.lastModified.toUTC().toSecsSinceEpoch());
            const QDateTime oldDt = Clock::serialized(oldItem.lastModified);
            if (oldDt.isValid()) {
                const qint64 oldSec = oldDt.toUTC().toSecsSinceEpoch();
                if (oldSec >= delSec) {
                    delSec = bumpSecond(oldSec);
                }
            }
            if (deleted.contains(oldKey) && deleted.value(oldKey) >= delSec) {
                delSec = bumpSecond(deleted.value(oldKey));
            }
            deleted.insert(oldKey, clampUnixSecond(delSec));
            tombstonesChanged = true;
        }
        if (!isVolatileKey(newKey) && deleted.contains(newKey)) {
            const qint64 prevDel = deleted.take(newKey);
            if (Clock::serialized(data.lastModified).toUTC().toSecsSinceEpoch() <= prevDel) {
                data.lastModified = QDateTime::fromSecsSinceEpoch(bumpSecond(prevDel), Qt::UTC);
            }
            tombstonesChanged = true;
        }
        if (tombstonesChanged) {
            updateDeletedCustomData(deleted);
        }
    }
    m_data.insert(newKey, data);

    updateLastModified();
    emitModified();
    emit renamed(oldKey, newKey);
}

void CustomData::copyDataFrom(const CustomData* other)
{
    if (*this == *other) {
        return;
    }

    emit aboutToBeReset();

    m_data = other->m_data;

    emit reset();
    emitModified();
}

QDateTime CustomData::lastModified() const
{
    if (m_data.contains(LastModified)) {
        const QString rawValue = m_data.value(LastModified).value;
        QDateTime parsed = Clock::parse(rawValue);
        if (!parsed.isValid()) {
            parsed = Clock::parse(rawValue, Qt::ISODate);
        }
        if (parsed.isValid()) {
            return parsed;
        }
    }

    // Try to find the latest modification time in items as a fallback
    QDateTime modified;
    for (auto i = m_data.constBegin(); i != m_data.constEnd(); ++i) {
        if (isAutoGenerated(i.key())) {
            continue;
        }
        if (i->lastModified.isValid() && (!modified.isValid() || i->lastModified > modified)) {
            modified = i->lastModified;
        }
    }
    return modified;
}

QDateTime CustomData::lastModified(const QString& key) const
{
    return m_data.value(key).lastModified;
}

void CustomData::updateLastModified(QDateTime lastModified)
{
    if (m_data.isEmpty() || (m_data.size() == 1 && m_data.contains(LastModified))) {
        m_data.remove(LastModified);
        return;
    }

    if (!lastModified.isValid()) {
        lastModified = Clock::currentDateTimeUtc();
    }
    m_data.insert(LastModified, {lastModified.toString(), QDateTime()});
}

bool CustomData::isProtected(const QString& key) const
{
    return key.startsWith(BrowserKeyPrefix) || key == Created || key == FdoSecretsExposedGroup
           || key == CustomData::RemoteProgramSettings || key == CustomData::SftpSyncSettings;
}

bool CustomData::isAutoGenerated(const QString& key) const
{
    return isVolatileKey(key);
}

bool CustomData::isVolatileKey(const QString& key)
{
    return key == LastModified || key == RandomSlug || key == DeletedCustomData;
}

bool CustomData::operator==(const CustomData& other) const
{
    return (m_data == other.m_data);
}

bool CustomData::operator!=(const CustomData& other) const
{
    return (m_data != other.m_data);
}

void CustomData::clear()
{
    emit aboutToBeReset();

    m_data.clear();

    emit reset();
    emitModified();
}

bool CustomData::isEmpty() const
{
    return m_data.isEmpty();
}

int CustomData::size() const
{
    return m_data.size();
}

int CustomData::dataSize() const
{
    int size = 0;

    QHashIterator<QString, CustomDataItem> i(m_data);
    while (i.hasNext()) {
        i.next();

        // In theory, we should be adding the datetime string size as well, but it makes
        // length calculations rather unpredictable. We also don't know if this instance
        // is entry/group-level CustomData or global CustomData (the only CustomData that
        // actually retains the datetime in the KDBX file).
        size += i.key().toUtf8().size() + i.value().value.toUtf8().size();
    }
    return size;
}
