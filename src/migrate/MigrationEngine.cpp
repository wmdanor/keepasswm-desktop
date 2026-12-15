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

#include "MigrationEngine.h"

#include "cli/Utils.h"
#include "core/AutoTypeAssociations.h"
#include "core/Clock.h"
#include "core/CustomData.h"
#include "core/Database.h"
#include "core/Entry.h"
#include "core/EntryAttachments.h"
#include "core/EntryAttributes.h"
#include "core/EntryPlaceholders.h"
#include "core/Group.h"
#include "core/Metadata.h"
#include "core/Tools.h"
#include "core/Totp.h"
#include "core/VaultSession.h"
#include "format/KeePass2.h"
#include "format/KeePass2Writer.h"
#include "keys/CompositeKey.h"
#include "keys/FileKey.h"
#include "keys/PasswordKey.h"

#include <QCryptographicHash>
#include <QDir>
#include <QFile>
#include <QFileDevice>
#include <QFileInfo>
#include <QHash>
#include <QJsonArray>
#include <QJsonDocument>
#include <QMap>
#include <QMetaType>
#include <QRegularExpression>
#include <QSaveFile>
#include <QScopeGuard>
#include <QSet>
#include <QtEndian>

#include <algorithm>
#include <cmath>
#include <limits>
#include <utility>

namespace Migration
{
    namespace
    {
        const QString TemplateUuidKey = QStringLiteral("_etm_template_uuid");
        const QString TemplateMarkerKey = QStringLiteral("_etm_template");
        const QString TemplatePrefix = QStringLiteral("_etm_");
        const QString TemplatePositionPrefix = QStringLiteral("_etm_position_");
        const QString TemplateTitlePrefix = QStringLiteral("_etm_title_");
        const QString TemplateTypePrefix = QStringLiteral("_etm_type_");
        const QString CustomFieldOrderKey = QStringLiteral("KeePassXC.CustomFieldOrder");

        const QString BrowserHideEntryKey = QStringLiteral("BrowserHideEntry");
        const QString BrowserSkipAutoSubmitKey = QStringLiteral("BrowserSkipAutoSubmit");
        const QString BrowserOnlyHttpAuthKey = QStringLiteral("BrowserOnlyHttpAuth");
        const QString BrowserNotHttpAuthKey = QStringLiteral("BrowserNotHttpAuth");
        const QString KeeAgentSettingsAttachment = QStringLiteral("KeeAgent.settings");
        const QString TrueValue = QStringLiteral("true");

        bool isTotpAttribute(const QString& key)
        {
            return key == Totp::ATTRIBUTE_OTP || key == Totp::ATTRIBUTE_SEED || key == Totp::ATTRIBUTE_SETTINGS
                   || key == Totp::KP2_TOTP_SECRET || key == Totp::KP2_TOTP_ALGORITHM || key == Totp::KP2_TOTP_LENGTH
                   || key == Totp::KP2_TOTP_PERIOD;
        }

        bool isAdditionalUrlAttribute(const QString& key)
        {
            return !EntryAttributes::isDefaultAttribute(key) && key.contains(EntryAttributes::AdditionalUrlAttribute);
        }

        bool isFieldVisible(const QString& key)
        {
            return !key.startsWith(TemplatePrefix) && !EntryAttributes::isPasskeyAttribute(key)
                   && key != EntryAttributes::RememberCmdExecAttr && !isTotpAttribute(key)
                   && !isAdditionalUrlAttribute(key);
        }

        bool isCustomField(const QString& key)
        {
            return !EntryAttributes::isDefaultAttribute(key) && isFieldVisible(key);
        }

        bool isInSubtree(const Group* group, const Group* ancestor)
        {
            for (const auto* cursor = group; cursor != nullptr && ancestor != nullptr; cursor = cursor->parentGroup()) {
                if (cursor == ancestor) {
                    return true;
                }
            }
            return false;
        }

        const Group* findMigrationArchiveGroup(const Database& db)
        {
            const Group* root = db.rootGroup();
            if (!root) {
                return nullptr;
            }
            for (const auto* child : root->children()) {
                if (child && !child->isRecycled() && child->name() == QLatin1String(ArchiveGroupName)) {
                    return child;
                }
            }
            return nullptr;
        }

        bool isTemplateEntry(const Database& db, const Entry& entry)
        {
            if (entry.isRecycled()) {
                return false;
            }
            const auto* attributes = entry.attributes();
            if (attributes->hasKey(TemplateMarkerKey)) {
                const auto marker = attributes->value(TemplateMarkerKey).trimmed();
                return !marker.isEmpty() && marker != QLatin1String("0")
                       && marker.compare(QLatin1String("false"), Qt::CaseInsensitive) != 0;
            }
            return isInSubtree(entry.group(), db.metadata()->entryTemplatesGroup());
        }

        EntryStatus classifyEntryStatus(const Database& db, const Group* archiveGroup, const Entry& entry)
        {
            if (entry.isRecycled()) {
                return EntryStatus::Recycled;
            }
            if (isTemplateEntry(db, entry)) {
                return EntryStatus::TemplateDefinition;
            }
            if (archiveGroup && isInSubtree(entry.group(), archiveGroup)) {
                return EntryStatus::Archived;
            }
            return EntryStatus::Candidate;
        }

        QString entryStatusString(EntryStatus status)
        {
            switch (status) {
            case EntryStatus::Candidate:
                return QStringLiteral("candidate");
            case EntryStatus::Archived:
                return QStringLiteral("archived");
            case EntryStatus::Recycled:
                return QStringLiteral("recycled");
            case EntryStatus::TemplateDefinition:
                return QStringLiteral("template_definition");
            }
            return QStringLiteral("candidate");
        }

        QString fieldTypeString(VaultSession::FieldType type)
        {
            switch (type) {
            case VaultSession::FieldType::Inline:
                return QStringLiteral("Inline");
            case VaultSession::FieldType::ProtectedInline:
                return QStringLiteral("Protected Inline");
            case VaultSession::FieldType::Multiline:
                return QStringLiteral("Multiline");
            case VaultSession::FieldType::ProtectedMultiline:
                return QStringLiteral("Protected Multiline");
            case VaultSession::FieldType::Url:
                return QStringLiteral("Inline URL");
            case VaultSession::FieldType::Date:
                return QStringLiteral("Date Time");
            case VaultSession::FieldType::Divider:
                return QStringLiteral("Divider");
            }
            return QStringLiteral("Inline");
        }

        VaultSession::FieldType parseFieldType(const QString& typeString, bool isProtectedAttr, const QString& key)
        {
            const auto trimmed = typeString.trimmed();
            if (trimmed.compare(QLatin1String("Divider"), Qt::CaseInsensitive) == 0) {
                return VaultSession::FieldType::Divider;
            }
            if (trimmed.compare(QLatin1String("Protected Inline"), Qt::CaseInsensitive) == 0) {
                return VaultSession::FieldType::ProtectedInline;
            }
            if (trimmed.compare(QLatin1String("Protected Multiline"), Qt::CaseInsensitive) == 0) {
                return VaultSession::FieldType::ProtectedMultiline;
            }
            if (trimmed.compare(QLatin1String("Multiline"), Qt::CaseInsensitive) == 0) {
                return isProtectedAttr ? VaultSession::FieldType::ProtectedMultiline
                                       : VaultSession::FieldType::Multiline;
            }
            if (trimmed.compare(QLatin1String("Inline URL"), Qt::CaseInsensitive) == 0
                || trimmed.compare(QLatin1String("URL"), Qt::CaseInsensitive) == 0) {
                return VaultSession::FieldType::Url;
            }
            if (trimmed.compare(QLatin1String("Date"), Qt::CaseInsensitive) == 0
                || trimmed.compare(QLatin1String("Date Time"), Qt::CaseInsensitive) == 0) {
                return VaultSession::FieldType::Date;
            }
            if (trimmed.compare(QLatin1String("Inline"), Qt::CaseInsensitive) == 0) {
                return isProtectedAttr ? VaultSession::FieldType::ProtectedInline : VaultSession::FieldType::Inline;
            }

            if (key == EntryAttributes::URLKey) {
                return VaultSession::FieldType::Url;
            }
            if (key == EntryAttributes::NotesKey) {
                return isProtectedAttr ? VaultSession::FieldType::ProtectedMultiline
                                       : VaultSession::FieldType::Multiline;
            }
            if (isProtectedAttr || key == EntryAttributes::PasswordKey) {
                return VaultSession::FieldType::ProtectedInline;
            }
            return VaultSession::FieldType::Inline;
        }

        int fieldPosition(const EntryAttributes* attributes, const QString& key)
        {
            if (!attributes) {
                return std::numeric_limits<int>::max();
            }
            bool valid = false;
            const int position = attributes->value(TemplatePositionPrefix + key).toInt(&valid);
            return valid ? position : std::numeric_limits<int>::max();
        }

        QStringList orderedCustomFields(const QStringList& keys, const QString& savedOrder)
        {
            auto remaining = keys;
            QStringList result;
            const auto order = QJsonDocument::fromJson(savedOrder.toUtf8()).array();
            for (const auto& item : order) {
                if (item.isString() && remaining.removeOne(item.toString())) {
                    result.append(item.toString());
                }
            }
            result.append(remaining);
            return result;
        }

        bool isEffectiveAttributeProtected(const Metadata* meta, const EntryAttributes* attrs, const QString& key)
        {
            if (attrs && attrs->isProtected(key)) {
                return true;
            }
            if (!meta) {
                return key == EntryAttributes::PasswordKey;
            }
            if (key == EntryAttributes::TitleKey) {
                return meta->protectTitle();
            }
            if (key == EntryAttributes::UserNameKey) {
                return meta->protectUsername();
            }
            if (key == EntryAttributes::PasswordKey) {
                return meta->protectPassword();
            }
            if (key == EntryAttributes::URLKey) {
                return meta->protectUrl();
            }
            if (key == EntryAttributes::NotesKey) {
                return meta->protectNotes();
            }
            return false;
        }

        bool canRenameCustomField(const EntryAttributes* attributes,
                                  const Entry* templateDef,
                                  const QList<VaultSession::TemplateField>& schema,
                                  const QString& key)
        {
            const auto titleKey = TemplateTitlePrefix + key;
            if (!isCustomField(key) || (attributes && attributes->hasKey(titleKey))
                || (templateDef && templateDef->attributes()->hasKey(titleKey))) {
                return false;
            }
            for (const auto& sf : schema) {
                if (sf.type != VaultSession::FieldType::Divider && sf.key == key) {
                    return false;
                }
            }
            return true;
        }

        QString formatVersionString(quint32 version)
        {
            const quint32 major = (version >> 16) & 0xFFFFu;
            const quint32 minor = version & 0xFFFFu;
            return QStringLiteral("%1.%2").arg(major).arg(minor);
        }

        QString algorithmToString(Totp::Algorithm algo)
        {
            switch (algo) {
            case Totp::Sha1:
                return QStringLiteral("SHA-1");
            case Totp::Sha256:
                return QStringLiteral("SHA-256");
            case Totp::Sha512:
                return QStringLiteral("SHA-512");
            }
            return QStringLiteral("SHA-1");
        }

        QString totpFormatString(Totp::StorageFormat fmt)
        {
            switch (fmt) {
            case Totp::OTPURL:
                return QStringLiteral("OTPURL");
            case Totp::KEEOTP:
                return QStringLiteral("KEEOTP");
            case Totp::LEGACY:
                return QStringLiteral("LEGACY");
            }
            return QStringLiteral("OTPURL");
        }

        void extractCustomPlaceholdersRecursive(const QString& text, int depth, QSet<QString>& outKeys)
        {
            if (depth <= 0 || text.isEmpty() || !text.contains(QLatin1Char('{'))) {
                return;
            }
            auto it = EntryPlaceholders::placeholderMatches(text);
            while (it.hasNext()) {
                const QString token = it.next().captured();
                const auto ptype = EntryPlaceholders::placeholderType(token);
                if (ptype == EntryPlaceholders::PlaceholderType::CustomAttribute) {
                    const QString key = token.mid(3, token.length() - 4);
                    if (!key.isEmpty()) {
                        outKeys.insert(key);
                    }
                } else if (token.size() > 2) {
                    extractCustomPlaceholdersRecursive(token.mid(1, token.size() - 2), depth - 1, outKeys);
                }
            }
        }

        QStringList sortedCustomPlaceholders(const QString& text)
        {
            QSet<QString> keys;
            extractCustomPlaceholdersRecursive(text, EntryPlaceholders::ResolveMaximumDepth, keys);
            QStringList result = keys.values();
            std::sort(result.begin(), result.end());
            return result;
        }

        // Canonical SHA-256 fingerprint feed (length-prefixed, 1s UTC resolution, buffer-scrubbing)
        struct HashFeed
        {
            QCryptographicHash hash{QCryptographicHash::Sha256};

            void addTag(const char* tag)
            {
                const qint32 len = static_cast<qint32>(std::char_traits<char>::length(tag));
                addInt32(len);
                hash.addData(QByteArrayView(tag, len));
            }

            void addUint32(quint32 v)
            {
                uchar buf[4];
                qToLittleEndian(v, buf);
                hash.addData(QByteArrayView(reinterpret_cast<const char*>(buf), 4));
            }

            void addInt32(qint32 v)
            {
                uchar buf[4];
                qToLittleEndian(v, buf);
                hash.addData(QByteArrayView(reinterpret_cast<const char*>(buf), 4));
            }

            void addInt64(qint64 v)
            {
                uchar buf[8];
                qToLittleEndian(v, buf);
                hash.addData(QByteArrayView(reinterpret_cast<const char*>(buf), 8));
            }

            void addBool(bool v)
            {
                const char c = v ? 1 : 0;
                hash.addData(QByteArrayView(&c, 1));
            }

            void addBytes(const QByteArray& bytes)
            {
                addInt64(bytes.size());
                if (!bytes.isEmpty()) {
                    hash.addData(bytes);
                }
            }

            void addString(const QString& str)
            {
                QByteArray utf8 = str.toUtf8();
                addInt64(utf8.size());
                if (!utf8.isEmpty()) {
                    hash.addData(utf8);
                    utf8.fill('\0');
                }
            }

            void addUuid(const QUuid& uuid)
            {
                addBytes(uuid.toRfc4122());
            }

            void addDateTime1s(const QDateTime& dt)
            {
                addBool(dt.isValid());
                addInt64(dt.isValid() ? dt.toUTC().toSecsSinceEpoch() : std::numeric_limits<qint64>::min());
            }

            void addCustomDataSorted(const CustomData* customData)
            {
                if (!customData) {
                    addInt32(0);
                    return;
                }
                QStringList keys;
                for (const QString& key : customData->keys()) {
                    if (key == CustomData::LastModified || key == CustomData::RandomSlug) {
                        continue;
                    }
                    keys.append(key);
                }
                std::sort(keys.begin(), keys.end());
                addInt32(keys.size());
                for (const QString& key : keys) {
                    addString(key);
                    addString(customData->value(key));
                }
            }

            void addTimeInfo(const TimeInfo& ti)
            {
                addDateTime1s(ti.lastModificationTime());
                addDateTime1s(ti.creationTime());
                addDateTime1s(ti.lastAccessTime());
                addDateTime1s(ti.expiryTime());
                addBool(ti.expires());
                addInt32(ti.usageCount());
                addDateTime1s(ti.locationChanged());
            }
        };

        void hashEntry(const Database& db, quint32 fmtVersion, const Entry* entry, bool includeHistory, HashFeed& feed)
        {
            if (!entry) {
                feed.addBool(false);
                return;
            }
            feed.addBool(true);
            feed.addUuid(entry->uuid());
            feed.addInt32(entry->iconNumber());
            feed.addUuid(entry->iconUuid());
            feed.addString(entry->foregroundColor());
            feed.addString(entry->backgroundColor());
            feed.addString(entry->overrideUrl());
            feed.addString(entry->tags());
            feed.addTimeInfo(entry->timeInfo());
            if (fmtVersion >= KeePass2::FILE_VERSION_4_1) {
                feed.addBool(entry->excludeFromReports());
                feed.addUuid(entry->previousParentGroupUuid());
            }

            const Metadata* meta = db.metadata();
            const EntryAttributes* attrs = entry->attributes();
            QStringList attrKeys = attrs ? attrs->keys() : QStringList();
            std::sort(attrKeys.begin(), attrKeys.end());
            feed.addInt32(attrKeys.size());
            for (const QString& key : attrKeys) {
                feed.addString(key);
                feed.addString(attrs->value(key));
                feed.addBool(isEffectiveAttributeProtected(meta, attrs, key));
            }

            const EntryAttachments* atts = entry->attachments();
            QStringList attKeys = atts ? atts->keys() : QStringList();
            std::sort(attKeys.begin(), attKeys.end());
            feed.addInt32(attKeys.size());
            for (const QString& key : attKeys) {
                feed.addString(key);
                QByteArray data = atts->value(key);
                feed.addBytes(data);
                data.fill('\0');
            }

            feed.addBool(entry->autoTypeEnabled());
            feed.addInt32(entry->autoTypeObfuscation());
            feed.addString(entry->defaultAutoTypeSequence());
            const auto assocs = entry->autoTypeAssociations()->getAll();
            feed.addInt32(assocs.size());
            for (const auto& assoc : assocs) {
                feed.addString(assoc.window);
                feed.addString(assoc.sequence);
            }

            if (fmtVersion >= KeePass2::FILE_VERSION_4) {
                feed.addCustomDataSorted(entry->customData());
            }

            if (includeHistory) {
                const auto& hist = entry->historyItems();
                feed.addInt32(hist.size());
                for (const Entry* histItem : hist) {
                    hashEntry(db, fmtVersion, histItem, false, feed);
                }
            }
        }

        void hashGroup(const Database& db, quint32 fmtVersion, const Group* group, HashFeed& feed)
        {
            if (!group) {
                feed.addBool(false);
                return;
            }
            feed.addBool(true);
            feed.addUuid(group->uuid());
            feed.addString(group->name());
            feed.addString(group->notes());
            if (fmtVersion >= KeePass2::FILE_VERSION_4_1 || !group->tags().isEmpty()) {
                feed.addString(group->tags());
            }
            feed.addInt32(group->iconNumber());
            feed.addUuid(group->iconUuid());
            feed.addTimeInfo(group->timeInfo());
            feed.addBool(group->isExpanded());
            feed.addString(group->defaultAutoTypeSequence());
            feed.addInt32(static_cast<int>(group->autoTypeEnabled()));
            feed.addInt32(static_cast<int>(group->searchingEnabled()));
            feed.addUuid(group->lastTopVisibleEntry() ? group->lastTopVisibleEntry()->uuid() : QUuid());
            if (fmtVersion >= KeePass2::FILE_VERSION_4) {
                feed.addCustomDataSorted(group->customData());
            }
            if (fmtVersion >= KeePass2::FILE_VERSION_4_1) {
                feed.addUuid(group->previousParentGroupUuid());
            }

            const auto& entries = group->entries();
            feed.addInt32(entries.size());
            for (const Entry* entry : entries) {
                hashEntry(db, fmtVersion, entry, true, feed);
            }

            const auto& children = group->children();
            feed.addInt32(children.size());
            for (const Group* child : children) {
                hashGroup(db, fmtVersion, child, feed);
            }
        }

        // Fast single-pass vault index avoiding O(E^2) lookups and zxcvbn overhead
        struct VaultIndex
        {
            const Database* db = nullptr;
            const Group* archiveGroup = nullptr;
            QList<VaultSession::TemplateInfo> templates;
            QHash<QUuid, VaultSession::TemplateInfo> templateInfoByUuid;
            QHash<QUuid, const Entry*> templateEntryByUuid;
            QHash<QUuid, QList<VaultSession::TemplateField>> templateSchemaByUuid;
            QHash<QUuid, QString> builtinIdByMaterializedUuid;

            QList<const Group*> groupsDfs;
            QHash<QUuid, const Group*> groupByUuid;
            QHash<const Group*, QString> groupPathByPtr;

            QList<const Entry*> entriesDfs;
            QHash<QUuid, const Entry*> entryByUuid;
            QHash<const Entry*, EntryStatus> statusByEntry;
            QVector<const Entry*> referencingEntries;
            QHash<QUuid, int> inboundRefCountByUuid;

            static VaultIndex build(const QSharedPointer<Database>& db)
            {
                VaultIndex idx;
                idx.db = db.data();
                if (!db || !db->rootGroup()) {
                    return idx;
                }

                idx.archiveGroup = findMigrationArchiveGroup(*db);

                VaultSession session;
                QString adoptErr;
                if (session.adoptDatabase(db, &adoptErr)) {
                    idx.templates = session.templates();
                }

                QHash<QString, QUuid> materializedByNameLower;
                for (const auto& tmpl : idx.templates) {
                    if (!tmpl.builtIn && !tmpl.entryUuid.isNull()) {
                        idx.templateInfoByUuid.insert(tmpl.entryUuid, tmpl);
                        idx.templateSchemaByUuid.insert(tmpl.entryUuid, tmpl.fields);
                        if (const Entry* def = db->rootGroup()->findEntryByUuid(tmpl.entryUuid)) {
                            idx.templateEntryByUuid.insert(tmpl.entryUuid, def);
                        }
                        materializedByNameLower.insert(tmpl.name.toLower(), tmpl.entryUuid);
                    }
                }

                // Map built-in names to materialized DB UUIDs if already materialized
                if (!materializedByNameLower.isEmpty()) {
                    auto tempDb = QSharedPointer<Database>::create();
                    tempDb->setKey(QSharedPointer<CompositeKey>::create(), false, false, false);
                    VaultSession builtinSession;
                    if (builtinSession.adoptDatabase(tempDb, &adoptErr)) {
                        for (const auto& bi : builtinSession.templates()) {
                            if (bi.builtIn) {
                                const QUuid matUuid = materializedByNameLower.value(bi.name.toLower());
                                if (!matUuid.isNull()) {
                                    idx.builtinIdByMaterializedUuid.insert(matUuid, bi.id);
                                }
                            }
                        }
                    }
                }

                // Single DFS walk across all groups and entries
                struct StackItem
                {
                    const Group* group;
                    QString path;
                };
                QList<StackItem> stack;
                stack.append({db->rootGroup(), QStringLiteral("/")});
                while (!stack.isEmpty()) {
                    const auto current = stack.takeLast();
                    const Group* g = current.group;
                    if (!g) {
                        continue;
                    }
                    idx.groupsDfs.append(g);
                    idx.groupByUuid.insert(g->uuid(), g);
                    idx.groupPathByPtr.insert(g, current.path);

                    for (const Entry* e : g->entries()) {
                        if (!e) {
                            continue;
                        }
                        idx.entriesDfs.append(e);
                        idx.entryByUuid.insert(e->uuid(), e);
                        idx.statusByEntry.insert(e, classifyEntryStatus(*db, idx.archiveGroup, *e));
                        if (e->hasReferences()) {
                            idx.referencingEntries.append(e);
                        }
                    }

                    const auto& children = g->children();
                    for (int i = children.size() - 1; i >= 0; --i) {
                        const Group* child = children.at(i);
                        if (!child) {
                            continue;
                        }
                        const QString childPath = (current.path == QLatin1String("/"))
                                                      ? (QStringLiteral("/") + child->name())
                                                      : (current.path + QLatin1Char('/') + child->name());
                        stack.append({child, childPath});
                    }
                }

                // Precompute inbound reference counts once in O(|referencingEntries| * E)
                if (!idx.referencingEntries.isEmpty()) {
                    for (const Entry* candidate : idx.entriesDfs) {
                        int count = 0;
                        for (const Entry* ref : idx.referencingEntries) {
                            if (ref != candidate && ref->hasReferencesTo(candidate->uuid())) {
                                ++count;
                            }
                        }
                        if (count > 0) {
                            idx.inboundRefCountByUuid.insert(candidate->uuid(), count);
                        }
                    }
                }

                return idx;
            }
        };

        // Deterministic database-wide pseudonymization for --redacted output
        struct RedactionMap
        {
            bool enabled = false;
            QHash<QUuid, QString> groupNames;
            QHash<const Group*, QString> groupPaths;
            QHash<QUuid, QString> entryTitles;
            QHash<QUuid, QString> customTemplateNames;
            QHash<QString, QString> customFieldNames;
            QHash<QString, QString> tagNames;
            QHash<QString, QString> attachmentNames;
            QHash<QString, QString> customDataKeys;
            QHash<QString, QString> windowPatterns;

            static RedactionMap build(const VaultIndex& idx, bool enabled)
            {
                RedactionMap map;
                map.enabled = enabled;
                if (!enabled || !idx.db) {
                    return map;
                }

                int groupSeq = 1;
                for (const Group* g : idx.groupsDfs) {
                    const QString token = QStringLiteral("Group_%1").arg(groupSeq++, 4, 10, QLatin1Char('0'));
                    map.groupNames.insert(g->uuid(), token);
                    if (g == idx.db->rootGroup()) {
                        map.groupPaths.insert(g, QStringLiteral("/"));
                    } else {
                        const Group* parent = g->parentGroup();
                        const QString parentPath =
                            parent ? map.groupPaths.value(parent, QStringLiteral("/")) : QStringLiteral("/");
                        const QString path = (parentPath == QLatin1String("/"))
                                                 ? (QStringLiteral("/") + token)
                                                 : (parentPath + QLatin1Char('/') + token);
                        map.groupPaths.insert(g, path);
                    }
                }

                int entrySeq = 1;
                int tmplSeq = 1;
                QSet<QString> distinctCustomFields;
                QSet<QString> distinctTags;
                QSet<QString> distinctAttachments;
                QSet<QString> distinctCustomData;
                QSet<QString> distinctWindows;

                for (const Entry* e : idx.entriesDfs) {
                    const QString eToken = QStringLiteral("Entry_%1").arg(entrySeq++, 4, 10, QLatin1Char('0'));
                    map.entryTitles.insert(e->uuid(), eToken);

                    if (idx.statusByEntry.value(e) == EntryStatus::TemplateDefinition) {
                        const QString tToken = QStringLiteral("Template_%1").arg(tmplSeq++, 4, 10, QLatin1Char('0'));
                        map.customTemplateNames.insert(e->uuid(), tToken);
                    }

                    for (const QString& key : e->attributes()->customKeys()) {
                        if (isCustomField(key)) {
                            distinctCustomFields.insert(key);
                        }
                    }
                    for (const QString& tag : e->tagList()) {
                        distinctTags.insert(tag);
                    }
                    for (const QString& att : e->attachments()->keys()) {
                        distinctAttachments.insert(att);
                    }
                    for (const QString& cdKey : e->customData()->keys()) {
                        distinctCustomData.insert(cdKey);
                    }
                    for (const auto& assoc : e->autoTypeAssociations()->getAll()) {
                        if (!assoc.window.isEmpty()) {
                            distinctWindows.insert(assoc.window);
                        }
                    }
                }

                // Also cover template schema keys from DB templates
                for (const auto& tmpl : idx.templates) {
                    if (!tmpl.builtIn) {
                        if (!map.customTemplateNames.contains(tmpl.entryUuid)) {
                            const QString tToken =
                                QStringLiteral("Template_%1").arg(tmplSeq++, 4, 10, QLatin1Char('0'));
                            map.customTemplateNames.insert(tmpl.entryUuid, tToken);
                        }
                        for (const auto& sf : tmpl.fields) {
                            if (sf.custom) {
                                distinctCustomFields.insert(sf.key);
                            }
                        }
                    }
                }

                auto assignSorted =
                    [](const QSet<QString>& rawSet, const QString& prefix, QHash<QString, QString>& out) {
                        QStringList sorted = rawSet.values();
                        std::sort(sorted.begin(), sorted.end());
                        int n = 1;
                        for (const QString& item : sorted) {
                            out.insert(item, QStringLiteral("%1_%2").arg(prefix).arg(n++, 4, 10, QLatin1Char('0')));
                        }
                    };
                assignSorted(distinctCustomFields, QStringLiteral("CustomField"), map.customFieldNames);
                assignSorted(distinctTags, QStringLiteral("Tag"), map.tagNames);
                assignSorted(distinctAttachments, QStringLiteral("Attachment"), map.attachmentNames);
                assignSorted(distinctWindows, QStringLiteral("Window"), map.windowPatterns);

                QStringList sortedCd = distinctCustomData.values();
                std::sort(sortedCd.begin(), sortedCd.end());
                int cdSeq = 1;
                for (const QString& key : sortedCd) {
                    if (key == CustomFieldOrderKey || key == QLatin1String(AppliedPlansCustomDataKey)
                        || key == BrowserHideEntryKey || key == BrowserSkipAutoSubmitKey
                        || key == BrowserOnlyHttpAuthKey || key == BrowserNotHttpAuthKey) {
                        map.customDataKeys.insert(key, key);
                    } else {
                        map.customDataKeys.insert(
                            key, QStringLiteral("CustomData_%1").arg(cdSeq++, 4, 10, QLatin1Char('0')));
                    }
                }
                return map;
            }

            QString groupName(const Group* g) const
            {
                if (!g) {
                    return {};
                }
                return enabled ? groupNames.value(g->uuid(), QStringLiteral("Group_0000")) : g->name();
            }

            QString groupPath(const VaultIndex& idx, const Group* g) const
            {
                if (!g) {
                    return QStringLiteral("/");
                }
                return enabled ? groupPaths.value(g, QStringLiteral("/"))
                               : idx.groupPathByPtr.value(g, QStringLiteral("/"));
            }

            QString customField(const QString& key) const
            {
                return enabled ? customFieldNames.value(key, QStringLiteral("CustomField_0000")) : key;
            }

            QString fieldKeyOrStandard(const QString& key) const
            {
                if (!enabled || EntryAttributes::isDefaultAttribute(key)) {
                    return key;
                }
                return customField(key);
            }

            QString tag(const QString& t) const
            {
                return enabled ? tagNames.value(t, QStringLiteral("Tag_0000")) : t;
            }

            QString attachment(const QString& a) const
            {
                return enabled ? attachmentNames.value(a, QStringLiteral("Attachment_0000")) : a;
            }

            QString customDataKey(const QString& k) const
            {
                return enabled ? customDataKeys.value(k, QStringLiteral("CustomData_0000")) : k;
            }

            QString windowPattern(const QString& w) const
            {
                if (!enabled || w.isEmpty()) {
                    return w;
                }
                return windowPatterns.value(w, QStringLiteral("Window_0000"));
            }
        };

        struct ResolvedEntityType
        {
            QString kind; // "login", "template", "dangling_template", "template_definition"
            QUuid templateUuid;
            QString templateName;
            const Entry* templateDef = nullptr;
            QList<VaultSession::TemplateField> schema;
            QString rawTemplateAttr;
        };

        ResolvedEntityType resolveEntityType(const VaultIndex& idx, const Entry& entry, const RedactionMap& redact)
        {
            ResolvedEntityType info;
            const EntryStatus status = idx.statusByEntry.value(&entry);
            if (status == EntryStatus::TemplateDefinition) {
                info.kind = QStringLiteral("template_definition");
                info.templateUuid = entry.uuid();
                const bool titleProtected =
                    isEffectiveAttributeProtected(idx.db->metadata(), entry.attributes(), EntryAttributes::TitleKey);
                if (redact.enabled) {
                    info.templateName = redact.customTemplateNames.value(entry.uuid(), QStringLiteral("Template_0000"));
                } else if (!titleProtected && !entry.title().isEmpty()) {
                    info.templateName = entry.title();
                } else {
                    info.templateName = QStringLiteral("Untitled template");
                }
                info.schema = idx.templateSchemaByUuid.value(entry.uuid());
                info.templateDef = &entry;
                return info;
            }

            const QString rawLink = entry.attributes()->value(TemplateUuidKey).trimmed();
            if (rawLink.isEmpty()) {
                info.kind = QStringLiteral("login");
                info.templateName = QStringLiteral("Login (Default)");
                return info;
            }

            const QUuid linkedUuid = parseUuidFlexible(rawLink);
            const Entry* def = !linkedUuid.isNull() ? idx.templateEntryByUuid.value(linkedUuid, nullptr) : nullptr;
            if (!def) {
                info.kind = QStringLiteral("dangling_template");
                info.templateName = QStringLiteral("Unknown Template");
                info.rawTemplateAttr = redact.enabled ? QStringLiteral("[REDACTED]") : rawLink;
                return info;
            }

            info.kind = QStringLiteral("template");
            info.templateUuid = def->uuid();
            info.templateDef = def;
            info.schema = idx.templateSchemaByUuid.value(def->uuid());
            if (redact.enabled) {
                info.templateName = redact.customTemplateNames.value(def->uuid(), QStringLiteral("Template_0000"));
            } else {
                const bool defTitleProt =
                    isEffectiveAttributeProtected(idx.db->metadata(), def->attributes(), EntryAttributes::TitleKey);
                info.templateName =
                    (!defTitleProt && !def->title().isEmpty()) ? def->title() : QStringLiteral("Untitled template");
            }
            return info;
        }

        QStringList
        collectSpecialMetadataFlags(const VaultIndex& idx, const Entry& entry, const ResolvedEntityType& entityType)
        {
            QStringList flags;
            const auto* attrs = entry.attributes();
            const auto* cd = entry.customData();

            if (entry.hasPasskey()) {
                flags.append(QStringLiteral("passkey"));
            }
            if (entry.attachments()->hasKey(KeeAgentSettingsAttachment)) {
                flags.append(QStringLiteral("ssh_agent"));
            }
            if (idx.inboundRefCountByUuid.value(entry.uuid(), 0) > 0) {
                flags.append(QStringLiteral("inbound_references"));
            }
            if (entry.hasReferences()) {
                flags.append(QStringLiteral("outbound_references"));
            }
            if (entityType.kind == QLatin1String("dangling_template")) {
                flags.append(QStringLiteral("dangling_template"));
            }
            if (entry.autoTypeAssociations()->size() > 0 || !entry.defaultAutoTypeSequence().isEmpty()
                || !entry.autoTypeEnabled()) {
                flags.append(QStringLiteral("auto_type"));
            }
            if (cd
                && (cd->value(BrowserHideEntryKey) == TrueValue || cd->value(BrowserSkipAutoSubmitKey) == TrueValue
                    || cd->value(BrowserOnlyHttpAuthKey) == TrueValue
                    || cd->value(BrowserNotHttpAuthKey) == TrueValue)) {
                flags.append(QStringLiteral("browser_settings"));
            }
            for (const QString& key : attrs->keys()) {
                if (isAdditionalUrlAttribute(key)) {
                    flags.append(QStringLiteral("additional_urls"));
                    break;
                }
            }
            if (attrs->hasKey(EntryAttributes::RememberCmdExecAttr)) {
                flags.append(QStringLiteral("cmd_exec_flag"));
            }
            if (!entry.overrideUrl().isEmpty()) {
                flags.append(QStringLiteral("override_url"));
            }
            if (cd && !cd->isEmpty()) {
                flags.append(QStringLiteral("custom_data"));
            }
            for (const QString& key : attrs->customKeys()) {
                if (key.startsWith(TemplatePrefix) && entityType.kind != QLatin1String("template_definition")
                    && key != TemplateUuidKey) {
                    flags.append(QStringLiteral("template_attributes"));
                    break;
                }
            }
            return flags;
        }

        QStringList collectRecreateBlockers(const VaultIndex& idx, const Entry& entry, EntryStatus status)
        {
            QStringList blockers;
            if (status != EntryStatus::Candidate) {
                blockers.append(QStringLiteral("not_a_candidate"));
                return blockers;
            }
            if (entry.hasPasskey()) {
                blockers.append(QStringLiteral("passkey_integration_not_migratable"));
            }
            if (entry.attachments()->hasKey(KeeAgentSettingsAttachment)) {
                blockers.append(QStringLiteral("ssh_agent_integration_not_migratable"));
            }
            if (idx.inboundRefCountByUuid.value(entry.uuid(), 0) > 0) {
                blockers.append(QStringLiteral("inbound_field_references"));
            }
            if (entry.hasReferences()) {
                blockers.append(QStringLiteral("outbound_field_references"));
            }
            return blockers;
        }

        QStringList appliedPlansFromMetadata(const Metadata* meta)
        {
            if (!meta || !meta->customData()) {
                return {};
            }
            const QString raw = meta->customData()->value(QLatin1String(AppliedPlansCustomDataKey));
            if (raw.isEmpty()) {
                return {};
            }
            const QJsonDocument doc = QJsonDocument::fromJson(raw.toUtf8());
            if (!doc.isArray()) {
                return {};
            }
            QStringList result;
            for (const auto& item : doc.array()) {
                if (item.isString()) {
                    result.append(item.toString());
                }
            }
            return result;
        }

        QJsonObject buildEntityTypeJson(const ResolvedEntityType& et)
        {
            QJsonObject obj;
            obj.insert(QStringLiteral("kind"), et.kind);
            if (et.templateUuid.isNull()) {
                obj.insert(QStringLiteral("template_uuid"), QJsonValue::Null);
                obj.insert(QStringLiteral("template_uuid_hex"), QJsonValue::Null);
            } else {
                obj.insert(QStringLiteral("template_uuid"), formatUuid(et.templateUuid));
                obj.insert(QStringLiteral("template_uuid_hex"), formatUuidHex(et.templateUuid));
            }
            obj.insert(QStringLiteral("template_name"), et.templateName);
            obj.insert(QStringLiteral("is_template_definition"), et.kind == QLatin1String("template_definition"));
            if (!et.rawTemplateAttr.isEmpty()) {
                obj.insert(QStringLiteral("raw_template_uuid_attr"), et.rawTemplateAttr);
            }
            return obj;
        }

        QJsonObject buildEntryInspectJson(const VaultIndex& idx, const Entry& entry, const RedactionMap& redact)
        {
            const Metadata* meta = idx.db->metadata();
            const EntryAttributes* attrs = entry.attributes();
            const EntryStatus status = idx.statusByEntry.value(&entry);
            const ResolvedEntityType et = resolveEntityType(idx, entry, redact);

            QHash<QString, const VaultSession::TemplateField*> schemaByKey;
            for (const auto& sf : et.schema) {
                if (sf.type != VaultSession::FieldType::Divider && !schemaByKey.contains(sf.key)) {
                    schemaByKey.insert(sf.key, &sf);
                }
            }

            QJsonObject obj;
            obj.insert(QStringLiteral("uuid"), formatUuid(entry.uuid()));
            obj.insert(QStringLiteral("group_uuid"),
                       entry.group() ? QJsonValue(formatUuid(entry.group()->uuid())) : QJsonValue::Null);
            obj.insert(QStringLiteral("group_path"), redact.groupPath(idx, entry.group()));
            const bool titleProtected = isEffectiveAttributeProtected(meta, attrs, EntryAttributes::TitleKey);
            if (redact.enabled) {
                obj.insert(QStringLiteral("title"),
                           redact.entryTitles.value(entry.uuid(), QStringLiteral("Entry_0000")));
            } else if (titleProtected) {
                obj.insert(QStringLiteral("title"), QJsonValue::Null);
                obj.insert(QStringLiteral("title_protected"), true);
            } else {
                obj.insert(QStringLiteral("title"), entry.title());
            }
            obj.insert(QStringLiteral("status"), entryStatusString(status));
            obj.insert(QStringLiteral("migration_eligible"), status == EntryStatus::Candidate);
            const QStringList blockers = collectRecreateBlockers(idx, entry, status);
            QJsonArray blockersJson;
            for (const QString& b : blockers) {
                blockersJson.append(b);
            }
            obj.insert(QStringLiteral("recreate_blockers"), blockersJson);
            obj.insert(QStringLiteral("entity_type"), buildEntityTypeJson(et));

            // Standard fields (never expose values!)
            QJsonObject stdFieldsJson;
            for (const QString& stdKey : EntryAttributes::DefaultAttributes) {
                const QString val = attrs->value(stdKey);
                const bool prot = isEffectiveAttributeProtected(meta, attrs, stdKey);
                const auto* sf = schemaByKey.value(stdKey, nullptr);
                QJsonObject f;
                f.insert(QStringLiteral("populated"), !val.isEmpty());
                f.insert(QStringLiteral("protected"), prot);
                f.insert(QStringLiteral("value_length"), static_cast<int>(val.size()));
                f.insert(QStringLiteral("is_multiline"), val.contains(QLatin1Char('\n')));
                f.insert(QStringLiteral("is_reference"), attrs->isReference(stdKey));
                f.insert(QStringLiteral("from_template"), (sf != nullptr));
                const auto phList = sortedCustomPlaceholders(val);
                if (!phList.isEmpty()) {
                    QJsonArray phArr;
                    for (const QString& pk : phList) {
                        phArr.append(redact.fieldKeyOrStandard(pk));
                    }
                    f.insert(QStringLiteral("custom_placeholders"), phArr);
                }
                stdFieldsJson.insert(stdKey, f);
            }
            obj.insert(QStringLiteral("standard_fields"), stdFieldsJson);

            // Ordered custom fields present on entry
            QStringList customKeys = attrs->customKeys();
            if (et.templateDef) {
                const EntryAttributes* tmplAttrs = et.templateDef->attributes();
                std::stable_sort(customKeys.begin(), customKeys.end(), [tmplAttrs](const QString& a, const QString& b) {
                    return fieldPosition(tmplAttrs, a) < fieldPosition(tmplAttrs, b);
                });
            }
            customKeys = orderedCustomFields(customKeys, entry.customData()->value(CustomFieldOrderKey));

            QSet<QString> presentCustom;
            QJsonArray customFieldsJson;
            for (const QString& key : customKeys) {
                if (!isCustomField(key)) {
                    continue;
                }
                presentCustom.insert(key);
                const QString val = attrs->value(key);
                const bool prot = attrs->isProtected(key);
                const auto* sf = schemaByKey.value(key, nullptr);
                const auto fieldType = sf ? sf->type : parseFieldType(QString(), prot, key);

                QJsonObject cf;
                cf.insert(QStringLiteral("name"), redact.customField(key));
                cf.insert(QStringLiteral("display_label"),
                          sf ? (redact.enabled ? redact.customField(sf->label) : sf->label) : redact.customField(key));
                cf.insert(QStringLiteral("populated"), !val.isEmpty());
                cf.insert(QStringLiteral("protected"), prot);
                cf.insert(QStringLiteral("value_length"), static_cast<int>(val.size()));
                cf.insert(QStringLiteral("is_multiline"), val.contains(QLatin1Char('\n')));
                cf.insert(QStringLiteral("is_reference"), attrs->isReference(key));
                cf.insert(QStringLiteral("field_type"), fieldTypeString(fieldType));
                cf.insert(QStringLiteral("from_template"),
                          (et.kind != QLatin1String("template_definition")) && (sf != nullptr));
                cf.insert(QStringLiteral("template_position"), sf ? sf->position : -1);
                cf.insert(QStringLiteral("can_rename"), canRenameCustomField(attrs, et.templateDef, et.schema, key));
                const auto phList = sortedCustomPlaceholders(val);
                if (!phList.isEmpty()) {
                    QJsonArray phArr;
                    for (const QString& pk : phList) {
                        phArr.append(redact.fieldKeyOrStandard(pk));
                    }
                    cf.insert(QStringLiteral("custom_placeholders"), phArr);
                }
                customFieldsJson.append(cf);
            }
            obj.insert(QStringLiteral("custom_fields"), customFieldsJson);

            // Template schema fields defined by template but not currently materialized on entry
            QJsonArray missingSchemaFields;
            if (et.kind == QLatin1String("template")) {
                for (const auto& sf : et.schema) {
                    if (sf.custom && sf.type != VaultSession::FieldType::Divider && !presentCustom.contains(sf.key)
                        && isFieldVisible(sf.key)) {
                        QJsonObject ms;
                        ms.insert(QStringLiteral("name"), redact.customField(sf.key));
                        ms.insert(QStringLiteral("field_type"), fieldTypeString(sf.type));
                        ms.insert(QStringLiteral("protected_required"), sf.protectedValue);
                        ms.insert(QStringLiteral("template_position"), sf.position);
                        missingSchemaFields.append(ms);
                    }
                }
            }
            obj.insert(QStringLiteral("template_unpopulated_fields"), missingSchemaFields);

            // TOTP metadata (never include secret or URI!)
            QJsonObject totpJson;
            const auto totpSettings = entry.totpSettings();
            totpJson.insert(QStringLiteral("configured"), bool(totpSettings));
            totpJson.insert(QStringLiteral("valid"), entry.hasValidTotp());
            if (totpSettings) {
                totpJson.insert(QStringLiteral("format"), totpFormatString(totpSettings->format));
                totpJson.insert(QStringLiteral("digits"), static_cast<int>(totpSettings->digits));
                totpJson.insert(QStringLiteral("step_seconds"), static_cast<int>(totpSettings->step));
                totpJson.insert(QStringLiteral("steam"), totpSettings->encoder.shortName == Totp::STEAM_SHORTNAME);
                totpJson.insert(QStringLiteral("algorithm"), algorithmToString(totpSettings->algorithm));
            }
            QJsonArray totpAttrKeys;
            for (const QString& k : attrs->keys()) {
                if (isTotpAttribute(k)) {
                    totpAttrKeys.append(k);
                }
            }
            totpJson.insert(QStringLiteral("storage_keys"), totpAttrKeys);
            obj.insert(QStringLiteral("totp"), totpJson);

            // Attachments (name + byte size only)
            QJsonArray attJson;
            for (const QString& attKey : entry.attachments()->keys()) {
                QJsonObject a;
                a.insert(QStringLiteral("name"), redact.attachment(attKey));
                a.insert(QStringLiteral("size_bytes"), static_cast<qint64>(entry.attachments()->value(attKey).size()));
                attJson.append(a);
            }
            obj.insert(QStringLiteral("attachments"), attJson);

            // History summary (no secret values!)
            QJsonArray histJson;
            const auto& histItems = entry.historyItems();
            for (int i = 0; i < histItems.size(); ++i) {
                const Entry* h = histItems.at(i);
                if (!h) {
                    continue;
                }
                QJsonObject ho;
                ho.insert(QStringLiteral("index"), i);
                ho.insert(QStringLiteral("last_modified_utc"),
                          h->timeInfo().lastModificationTime().toUTC().toString(Qt::ISODate));
                ho.insert(QStringLiteral("attachment_count"), h->attachments()->keys().size());
                ho.insert(QStringLiteral("custom_field_count"), h->attributes()->customKeys().size());
                histJson.append(ho);
            }
            obj.insert(QStringLiteral("history"), histJson);
            obj.insert(QStringLiteral("history_count"), histItems.size());

            // Auto-Type & references
            QJsonObject autoTypeJson;
            autoTypeJson.insert(QStringLiteral("enabled"), entry.autoTypeEnabled());
            autoTypeJson.insert(QStringLiteral("group_enabled"), entry.groupAutoTypeEnabled());
            autoTypeJson.insert(QStringLiteral("obfuscation"), entry.autoTypeObfuscation());
            autoTypeJson.insert(QStringLiteral("has_custom_default_sequence"),
                                !entry.defaultAutoTypeSequence().isEmpty());
            const auto defaultSeqPh = sortedCustomPlaceholders(entry.defaultAutoTypeSequence());
            QJsonArray seqPhArr;
            for (const QString& pk : defaultSeqPh) {
                seqPhArr.append(redact.fieldKeyOrStandard(pk));
            }
            autoTypeJson.insert(QStringLiteral("default_sequence_custom_placeholders"), seqPhArr);
            QJsonArray assocArr;
            for (const auto& assoc : entry.autoTypeAssociations()->getAll()) {
                QJsonObject ao;
                ao.insert(QStringLiteral("window"), redact.windowPattern(assoc.window));
                QJsonArray apArr;
                for (const QString& pk : sortedCustomPlaceholders(assoc.sequence)) {
                    apArr.append(redact.fieldKeyOrStandard(pk));
                }
                ao.insert(QStringLiteral("custom_placeholders"), apArr);
                assocArr.append(ao);
            }
            autoTypeJson.insert(QStringLiteral("associations"), assocArr);
            obj.insert(QStringLiteral("auto_type"), autoTypeJson);

            // Browser settings
            QJsonObject browserJson;
            const auto* cd = entry.customData();
            browserJson.insert(QStringLiteral("hide_entry"), cd && cd->value(BrowserHideEntryKey) == TrueValue);
            browserJson.insert(QStringLiteral("skip_auto_submit"),
                               cd && cd->value(BrowserSkipAutoSubmitKey) == TrueValue);
            browserJson.insert(QStringLiteral("only_http_auth"), cd && cd->value(BrowserOnlyHttpAuthKey) == TrueValue);
            browserJson.insert(QStringLiteral("not_http_auth"), cd && cd->value(BrowserNotHttpAuthKey) == TrueValue);
            int addUrlCount = 0;
            for (const QString& key : attrs->customKeys()) {
                if (isAdditionalUrlAttribute(key)) {
                    ++addUrlCount;
                }
            }
            browserJson.insert(QStringLiteral("additional_url_count"), addUrlCount);
            obj.insert(QStringLiteral("browser"), browserJson);

            // Integrations & references
            QJsonObject refJson;
            refJson.insert(QStringLiteral("inbound_reference_count"), idx.inboundRefCountByUuid.value(entry.uuid(), 0));
            refJson.insert(QStringLiteral("has_outbound_references"), entry.hasReferences());
            QSet<QString> outboundTargets;
            for (const QString& k : attrs->keys()) {
                const QString val = attrs->value(k);
                if (EntryPlaceholders::matchReference(val).hasMatch() || attrs->isReference(k)) {
                    const Entry* target = entry.resolveReference(val);
                    if (target) {
                        outboundTargets.insert(formatUuid(target->uuid()));
                    }
                }
            }
            QStringList outboundSorted = outboundTargets.values();
            std::sort(outboundSorted.begin(), outboundSorted.end());
            QJsonArray outArr;
            for (const QString& t : outboundSorted) {
                outArr.append(t);
            }
            refJson.insert(QStringLiteral("outbound_target_uuids"), outArr);
            obj.insert(QStringLiteral("references"), refJson);

            obj.insert(QStringLiteral("passkey_present"), entry.hasPasskey());
            obj.insert(QStringLiteral("ssh_agent_present"), entry.attachments()->hasKey(KeeAgentSettingsAttachment));

            // Reserved attributes & custom data keys (names only)
            QJsonArray reservedAttrJson;
            for (const QString& k : attrs->keys()) {
                if (!EntryAttributes::isDefaultAttribute(k) && !isCustomField(k)) {
                    reservedAttrJson.append(k);
                }
            }
            obj.insert(QStringLiteral("reserved_attributes"), reservedAttrJson);

            QJsonArray cdKeysJson;
            if (cd) {
                QStringList cdKeys = cd->keys();
                std::sort(cdKeys.begin(), cdKeys.end());
                for (const QString& k : cdKeys) {
                    cdKeysJson.append(redact.customDataKey(k));
                }
            }
            obj.insert(QStringLiteral("custom_data_keys"), cdKeysJson);

            QJsonArray tagsJson;
            for (const QString& tag : entry.tagList()) {
                tagsJson.append(redact.tag(tag));
            }
            obj.insert(QStringLiteral("tags"), tagsJson);

            QJsonArray specialFlagsJson;
            for (const QString& flag : collectSpecialMetadataFlags(idx, entry, et)) {
                specialFlagsJson.append(flag);
            }
            obj.insert(QStringLiteral("special_metadata_flags"), specialFlagsJson);

            obj.insert(QStringLiteral("icon_number"), entry.iconNumber());
            obj.insert(QStringLiteral("icon_uuid"),
                       entry.iconUuid().isNull() ? QJsonValue::Null : QJsonValue(formatUuid(entry.iconUuid())));
            obj.insert(QStringLiteral("expires"), entry.timeInfo().expires());
            obj.insert(QStringLiteral("expiry_time_utc"),
                       entry.timeInfo().expires()
                           ? QJsonValue(entry.timeInfo().expiryTime().toUTC().toString(Qt::ISODate))
                           : QJsonValue::Null);
            obj.insert(QStringLiteral("creation_time_utc"),
                       entry.timeInfo().creationTime().toUTC().toString(Qt::ISODate));
            obj.insert(QStringLiteral("last_modified_utc"),
                       entry.timeInfo().lastModificationTime().toUTC().toString(Qt::ISODate));
            obj.insert(QStringLiteral("exclude_from_reports"), entry.excludeFromReports());
            obj.insert(QStringLiteral("has_override_url"), !entry.overrideUrl().isEmpty());
            obj.insert(QStringLiteral("has_custom_colors"),
                       !entry.foregroundColor().isEmpty() || !entry.backgroundColor().isEmpty());

            return obj;
        }
    } // namespace

    QUuid parseUuidFlexible(const QString& raw)
    {
        const QString trimmed = raw.trimmed();
        if (trimmed.isEmpty()) {
            return {};
        }
        if (trimmed.size() == 32) {
            const bool isHex = std::all_of(trimmed.cbegin(), trimmed.cend(), [](const QChar ch) {
                return (ch >= QLatin1Char('0') && ch <= QLatin1Char('9'))
                       || (ch >= QLatin1Char('a') && ch <= QLatin1Char('f'))
                       || (ch >= QLatin1Char('A') && ch <= QLatin1Char('F'));
            });
            if (isHex) {
                return QUuid::fromRfc4122(QByteArray::fromHex(trimmed.toLatin1()));
            }
        }
        return QUuid::fromString(trimmed);
    }

    QString formatUuid(const QUuid& uuid)
    {
        return uuid.isNull() ? QString() : uuid.toString(QUuid::WithoutBraces).toLower();
    }

    QString formatUuidHex(const QUuid& uuid)
    {
        return uuid.isNull() ? QString() : Tools::uuidToHex(uuid).toUpper();
    }

    QString computeDatabaseFingerprint(const Database& db)
    {
        HashFeed feed;
        feed.addTag("KPXCMIG-FP-V1");

        const quint32 fmtVersion = db.formatVersion();
        feed.addUint32(fmtVersion);

        const Metadata* meta = db.metadata();
        feed.addBool(meta != nullptr);
        if (meta) {
            feed.addString(meta->generator());
            feed.addString(meta->name());
            feed.addDateTime1s(meta->nameChanged());
            feed.addString(meta->description());
            feed.addDateTime1s(meta->descriptionChanged());
            feed.addString(meta->defaultUserName());
            feed.addDateTime1s(meta->defaultUserNameChanged());
            feed.addInt32(meta->maintenanceHistoryDays());
            feed.addString(meta->color());
            feed.addDateTime1s(meta->databaseKeyChanged());
            feed.addInt32(meta->databaseKeyChangeRec());
            feed.addInt32(meta->databaseKeyChangeForce());
            feed.addBool(meta->protectTitle());
            feed.addBool(meta->protectUsername());
            feed.addBool(meta->protectPassword());
            feed.addBool(meta->protectUrl());
            feed.addBool(meta->protectNotes());
            feed.addBool(meta->recycleBinEnabled());
            feed.addUuid(meta->recycleBin() ? meta->recycleBin()->uuid() : QUuid());
            feed.addDateTime1s(meta->recycleBinChanged());
            feed.addUuid(meta->entryTemplatesGroup() ? meta->entryTemplatesGroup()->uuid() : QUuid());
            feed.addDateTime1s(meta->entryTemplatesGroupChanged());
            feed.addUuid(meta->lastSelectedGroup() ? meta->lastSelectedGroup()->uuid() : QUuid());
            feed.addUuid(meta->lastTopVisibleGroup() ? meta->lastTopVisibleGroup()->uuid() : QUuid());
            feed.addInt32(meta->historyMaxItems());
            feed.addInt32(meta->historyMaxSize());
            if (fmtVersion >= KeePass2::FILE_VERSION_4) {
                feed.addDateTime1s(meta->settingsChanged());
            }

            const QList<QUuid> iconOrder = meta->customIconsOrder();
            feed.addInt32(iconOrder.size());
            for (const QUuid& iconUuid : iconOrder) {
                feed.addUuid(iconUuid);
                const auto& iconData = meta->customIcon(iconUuid);
                feed.addBytes(iconData.data);
                if (fmtVersion >= KeePass2::FILE_VERSION_4_1 || !iconData.name.isEmpty()
                    || iconData.lastModified.isValid()) {
                    feed.addString(iconData.name);
                    feed.addDateTime1s(iconData.lastModified);
                }
            }

            feed.addCustomDataSorted(meta->customData());
        }

        const QVariantMap& pubData = db.publicCustomData();
        QStringList pubKeys = pubData.keys();
        std::sort(pubKeys.begin(), pubKeys.end());
        feed.addInt32(pubKeys.size());
        for (const QString& key : pubKeys) {
            feed.addString(key);
            const QVariant& val = pubData.value(key);
            feed.addInt32(val.typeId());
            if (val.typeId() == QMetaType::QByteArray) {
                feed.addBytes(val.toByteArray());
            } else if (val.typeId() == QMetaType::Bool) {
                feed.addBool(val.toBool());
            } else if (val.typeId() == QMetaType::Int || val.typeId() == QMetaType::LongLong) {
                feed.addInt64(val.toLongLong());
            } else if (val.typeId() == QMetaType::UInt || val.typeId() == QMetaType::ULongLong) {
                feed.addInt64(static_cast<qint64>(val.toULongLong()));
            } else {
                feed.addString(val.toString());
            }
        }

        const auto delObjs = db.deletedObjects();
        feed.addInt32(delObjs.size());
        for (const auto& delObj : delObjs) {
            feed.addUuid(delObj.uuid);
            feed.addDateTime1s(delObj.deletionTime);
        }

        hashGroup(db, fmtVersion, db.rootGroup(), feed);

        return QStringLiteral("sha256:") + QString::fromLatin1(feed.hash.result().toHex());
    }

    QString computeFileSha256(const QString& filePath, QString* error)
    {
        QFile file(filePath);
        if (!file.open(QIODevice::ReadOnly)) {
            if (error) {
                *error = QObject::tr("Failed to open file %1 for hashing: %2").arg(filePath, file.errorString());
            }
            return {};
        }
        QCryptographicHash hash(QCryptographicHash::Sha256);
        if (!hash.addData(&file)) {
            if (error) {
                *error = QObject::tr("Failed to read file %1 for hashing.").arg(filePath);
            }
            return {};
        }
        return QStringLiteral("sha256:") + QString::fromLatin1(hash.result().toHex());
    }

    bool writeJsonFileAtomic0600(const QString& filePath, const QJsonObject& json, QString* error)
    {
        const QFileInfo fi(filePath);
        const QDir parentDir = fi.dir();
        if (!parentDir.exists()) {
            if (error) {
                *error = QObject::tr("Destination directory does not exist: %1").arg(parentDir.path());
            }
            return false;
        }

        const QByteArray payload = QJsonDocument(json).toJson(QJsonDocument::Indented);
        QSaveFile saveFile(filePath);
        if (!saveFile.open(QIODevice::WriteOnly)) {
            if (error) {
                *error = QObject::tr("Failed to open output file %1: %2").arg(filePath, saveFile.errorString());
            }
            return false;
        }
        saveFile.setPermissions(QFileDevice::ReadOwner | QFileDevice::WriteOwner);
        if (saveFile.write(payload) != payload.size()) {
            saveFile.cancelWriting();
            if (error) {
                *error = QObject::tr("Failed to write output file %1: %2").arg(filePath, saveFile.errorString());
            }
            return false;
        }
        if (!saveFile.commit()) {
            if (error) {
                *error = QObject::tr("Failed to commit output file %1: %2").arg(filePath, saveFile.errorString());
            }
            return false;
        }
        QFile::setPermissions(filePath, QFileDevice::ReadOwner | QFileDevice::WriteOwner);
        return true;
    }

    bool buildCompositeKey(const QString& dbDisplayName,
                           const UnlockOptions& auth,
                           QSharedPointer<const CompositeKey>& outKey,
                           QString* error)
    {
        if (auth.authMode == AuthMode::ExplicitKey) {
            if (!auth.explicitKey) {
                if (error) {
                    *error = QObject::tr("Explicit composite key is null.");
                }
                return false;
            }
            outKey = auth.explicitKey;
            return true;
        }

        auto key = QSharedPointer<CompositeKey>::create();
        if (auth.authMode == AuthMode::Interactive) {
            if (!auth.quiet) {
                Utils::STDERR << QObject::tr("Enter password to unlock %1: ").arg(dbDisplayName) << Qt::flush;
            }
            QString secret = Utils::getPassword(auth.quiet);
            auto pwKey = QSharedPointer<PasswordKey>::create(secret);
            secret.fill(QChar(0));
            key->addKey(pwKey);
        } else if (auth.authMode == AuthMode::PasswordStdin) {
            QString secret = Utils::STDIN.readLine();
            auto pwKey = QSharedPointer<PasswordKey>::create(secret);
            secret.fill(QChar(0));
            key->addKey(pwKey);
        }

        if (!auth.keyFilePath.isEmpty()) {
            const QFileInfo kfInfo(auth.keyFilePath);
            if (!kfInfo.exists() || !kfInfo.isFile() || !kfInfo.isReadable()) {
                if (error) {
                    *error = QObject::tr("Key file %1 does not exist or is not readable.").arg(auth.keyFilePath);
                }
                return false;
            }
            auto fileKey = QSharedPointer<FileKey>::create();
            QString kfErr;
            if (!fileKey->load(auth.keyFilePath, &kfErr)) {
                if (error) {
                    *error = QObject::tr("Failed to load key file %1: %2").arg(auth.keyFilePath, kfErr);
                }
                return false;
            }
            key->addKey(fileKey);
        }

        if (key->isEmpty()) {
            if (error) {
                *error = QObject::tr("No master password or key file supplied (--no-password requires --key-file).");
            }
            return false;
        }

        outKey = std::move(key);
        return true;
    }

    QSharedPointer<Database>
    openDatabaseWithKey(const QString& dbPath, const QSharedPointer<const CompositeKey>& key, QString* error)
    {
        const QFileInfo dbInfo(dbPath);
        if (dbInfo.canonicalFilePath().isEmpty() || !dbInfo.isFile() || !dbInfo.isReadable()) {
            if (error) {
                *error = QObject::tr("Database file %1 not found or not readable.").arg(dbPath);
            }
            return {};
        }

        auto db = QSharedPointer<Database>::create();
        QString openErr;
        if (!db->open(dbPath, key, &openErr)) {
            if (error) {
                *error = openErr.isEmpty() ? QObject::tr("Failed to unlock database %1.").arg(dbPath) : openErr;
            }
            return {};
        }
        return db;
    }

    CommandResult scanDatabase(const QString& dbPath, const UnlockOptions& auth, bool redacted)
    {
        CommandResult res;
        QString err;
        const QString fileSha = computeFileSha256(dbPath, &err);
        if (fileSha.isEmpty()) {
            res.exitCode = 2;
            res.errorMessage = err;
            return res;
        }

        QSharedPointer<const CompositeKey> key;
        if (!buildCompositeKey(dbPath, auth, key, &err)) {
            res.exitCode = 2;
            res.errorMessage = err;
            return res;
        }

        const auto db = openDatabaseWithKey(dbPath, key, &err);
        if (!db) {
            res.exitCode = 2;
            res.errorMessage = err;
            return res;
        }

        return scanDatabaseObject(db, fileSha, redacted);
    }

    CommandResult scanDatabaseObject(const QSharedPointer<Database>& db, const QString& fileSha256, bool redacted)
    {
        CommandResult res;
        if (!db || !db->rootGroup()) {
            res.exitCode = 2;
            res.errorMessage = QObject::tr("Database is not initialized.");
            return res;
        }

        const VaultIndex idx = VaultIndex::build(db);
        const RedactionMap redact = RedactionMap::build(idx, redacted);
        const Metadata* meta = db->metadata();

        QJsonObject dbInfo;
        dbInfo.insert(QStringLiteral("name"),
                      redacted ? (meta->name().isEmpty() ? QString() : QStringLiteral("[REDACTED]")) : meta->name());
        dbInfo.insert(QStringLiteral("format_version"), formatVersionString(db->formatVersion()));
        dbInfo.insert(QStringLiteral("state_fingerprint"), computeDatabaseFingerprint(*db));
        dbInfo.insert(QStringLiteral("file_sha256"), fileSha256.isEmpty() ? QJsonValue::Null : QJsonValue(fileSha256));
        dbInfo.insert(QStringLiteral("default_username_configured"), !meta->defaultUserName().isEmpty());
        dbInfo.insert(QStringLiteral("recycle_bin_enabled"), meta->recycleBinEnabled());
        dbInfo.insert(QStringLiteral("recycle_bin_uuid"),
                      meta->recycleBin() ? QJsonValue(formatUuid(meta->recycleBin()->uuid())) : QJsonValue::Null);
        dbInfo.insert(QStringLiteral("entry_templates_group_uuid"),
                      meta->entryTemplatesGroup() ? QJsonValue(formatUuid(meta->entryTemplatesGroup()->uuid()))
                                                  : QJsonValue::Null);
        dbInfo.insert(QStringLiteral("archive_group_uuid"),
                      idx.archiveGroup ? QJsonValue(formatUuid(idx.archiveGroup->uuid())) : QJsonValue::Null);
        QJsonArray appliedPlansJson;
        for (const QString& planId : appliedPlansFromMetadata(meta)) {
            appliedPlansJson.append(planId);
        }
        dbInfo.insert(QStringLiteral("applied_plan_ids"), appliedPlansJson);

        // Groups inventory
        QJsonArray groupsJson;
        for (const Group* g : idx.groupsDfs) {
            const bool isRoot = (g == db->rootGroup());
            const bool isBin = (g == meta->recycleBin());
            const bool isTemplates = (g == meta->entryTemplatesGroup());
            const bool isRecycled = !isRoot && !isBin && g->isRecycled();
            const bool isArchive = idx.archiveGroup && isInSubtree(g, idx.archiveGroup);

            QString gStatus = QStringLiteral("active");
            if (isRoot) {
                gStatus = QStringLiteral("root");
            } else if (isBin || isRecycled) {
                gStatus = QStringLiteral("recycled");
            } else if (isTemplates) {
                gStatus = QStringLiteral("templates");
            } else if (isArchive) {
                gStatus = QStringLiteral("archive");
            }

            QJsonArray childrenArr;
            for (const Group* child : g->children()) {
                if (child) {
                    childrenArr.append(formatUuid(child->uuid()));
                }
            }

            QJsonObject go;
            go.insert(QStringLiteral("uuid"), formatUuid(g->uuid()));
            go.insert(QStringLiteral("parent_uuid"),
                      g->parentGroup() ? QJsonValue(formatUuid(g->parentGroup()->uuid())) : QJsonValue::Null);
            go.insert(QStringLiteral("name"), redact.groupName(g));
            go.insert(QStringLiteral("path"), redact.groupPath(idx, g));
            go.insert(QStringLiteral("is_root"), isRoot);
            go.insert(QStringLiteral("is_recycle_bin"), isBin);
            go.insert(QStringLiteral("is_recycled"), isRecycled);
            go.insert(QStringLiteral("is_templates_group"), isTemplates);
            go.insert(QStringLiteral("is_migration_archive"), isArchive);
            go.insert(QStringLiteral("status"), gStatus);
            go.insert(QStringLiteral("migration_eligible"), !isBin && !isRecycled && !isTemplates && !isArchive);
            go.insert(QStringLiteral("direct_entry_count"), g->entries().size());
            go.insert(QStringLiteral("child_group_uuids"), childrenArr);
            groupsJson.append(go);
        }

        // Custom field frequency & associated entity type aggregation
        struct EntityTypeFreq
        {
            QString kind;
            QString templateUuid;
            QString templateName;
            int count = 0;
            int candidateCount = 0;
        };

        struct FieldFreqAgg
        {
            QString displayName;
            int count = 0;
            int candidateCount = 0;
            int populatedCount = 0;
            int emptyCount = 0;
            int protectedCount = 0;
            int unprotectedCount = 0;
            int fromTemplateCount = 0;
            int canRenameCount = 0;
            int archivedCount = 0;
            int recycledCount = 0;
            int templateDefCount = 0;
            QHash<QString, EntityTypeFreq> byEntityType;
        };

        QHash<QString, FieldFreqAgg> fieldFreqs;

        int candidateCount = 0;
        int archivedCount = 0;
        int recycledCount = 0;
        int templateDefCount = 0;
        int totpCount = 0;
        int attCount = 0;
        int histCount = 0;
        int specialMetaCount = 0;

        QJsonArray entriesJson;
        for (const Entry* e : idx.entriesDfs) {
            const EntryStatus status = idx.statusByEntry.value(e);
            switch (status) {
            case EntryStatus::Candidate:
                ++candidateCount;
                break;
            case EntryStatus::Archived:
                ++archivedCount;
                break;
            case EntryStatus::Recycled:
                ++recycledCount;
                break;
            case EntryStatus::TemplateDefinition:
                ++templateDefCount;
                break;
            }

            if (e->hasTotp()) {
                ++totpCount;
            }
            if (!e->attachments()->isEmpty()) {
                ++attCount;
            }
            if (!e->historyItems().isEmpty()) {
                ++histCount;
            }

            const EntryAttributes* attrs = e->attributes();
            const ResolvedEntityType et = resolveEntityType(idx, *e, redact);
            const QStringList specialFlags = collectSpecialMetadataFlags(idx, *e, et);
            if (!specialFlags.isEmpty()) {
                ++specialMetaCount;
            }

            QHash<QString, const VaultSession::TemplateField*> schemaByKey;
            for (const auto& sf : et.schema) {
                if (sf.type != VaultSession::FieldType::Divider && !schemaByKey.contains(sf.key)) {
                    schemaByKey.insert(sf.key, &sf);
                }
            }

            QJsonObject stdJson;
            for (const QString& stdKey : EntryAttributes::DefaultAttributes) {
                QJsonObject sfo;
                sfo.insert(QStringLiteral("populated"), !attrs->value(stdKey).isEmpty());
                sfo.insert(QStringLiteral("protected"), isEffectiveAttributeProtected(meta, attrs, stdKey));
                stdJson.insert(stdKey, sfo);
            }

            QStringList customKeys = attrs->customKeys();
            if (et.templateDef) {
                const EntryAttributes* tmplAttrs = et.templateDef->attributes();
                std::stable_sort(customKeys.begin(), customKeys.end(), [tmplAttrs](const QString& a, const QString& b) {
                    return fieldPosition(tmplAttrs, a) < fieldPosition(tmplAttrs, b);
                });
            }
            customKeys = orderedCustomFields(customKeys, e->customData()->value(CustomFieldOrderKey));

            const QString etBucketKey =
                QStringLiteral("%1|%2|%3").arg(et.kind, formatUuid(et.templateUuid), et.templateName);

            QJsonArray cfArr;
            for (const QString& key : customKeys) {
                if (!isCustomField(key)) {
                    continue;
                }
                const bool populated = !attrs->value(key).isEmpty();
                const bool prot = attrs->isProtected(key);
                const auto* sf = schemaByKey.value(key, nullptr);
                const bool fromTemplate = (et.kind != QLatin1String("template_definition")) && (sf != nullptr);
                const bool canRename = canRenameCustomField(attrs, et.templateDef, et.schema, key);
                const auto fType = sf ? sf->type : parseFieldType(QString(), prot, key);

                const QString visibleName = redact.customField(key);
                QJsonObject cfo;
                cfo.insert(QStringLiteral("name"), visibleName);
                cfo.insert(QStringLiteral("protected"), prot);
                cfo.insert(QStringLiteral("populated"), populated);
                cfo.insert(QStringLiteral("from_template"), fromTemplate);
                cfo.insert(QStringLiteral("can_rename"), canRename);
                cfo.insert(QStringLiteral("field_type"), fieldTypeString(fType));
                cfArr.append(cfo);

                // Aggregate frequency + associated entity types
                auto& agg = fieldFreqs[visibleName];
                agg.displayName = visibleName;
                agg.count += 1;
                if (status == EntryStatus::Candidate) {
                    agg.candidateCount += 1;
                } else if (status == EntryStatus::Archived) {
                    agg.archivedCount += 1;
                } else if (status == EntryStatus::Recycled) {
                    agg.recycledCount += 1;
                } else if (status == EntryStatus::TemplateDefinition) {
                    agg.templateDefCount += 1;
                }
                if (populated) {
                    agg.populatedCount += 1;
                } else {
                    agg.emptyCount += 1;
                }
                if (prot) {
                    agg.protectedCount += 1;
                } else {
                    agg.unprotectedCount += 1;
                }
                if (fromTemplate) {
                    agg.fromTemplateCount += 1;
                }
                if (canRename) {
                    agg.canRenameCount += 1;
                }

                auto& etBucket = agg.byEntityType[etBucketKey];
                if (etBucket.kind.isEmpty()) {
                    etBucket.kind = et.kind;
                    etBucket.templateUuid = formatUuid(et.templateUuid);
                    etBucket.templateName = et.templateName;
                }
                etBucket.count += 1;
                if (status == EntryStatus::Candidate) {
                    etBucket.candidateCount += 1;
                }
            }

            QJsonObject presence;
            presence.insert(QStringLiteral("has_attachments"), !e->attachments()->isEmpty());
            presence.insert(QStringLiteral("attachment_count"), e->attachments()->keys().size());
            presence.insert(QStringLiteral("has_history"), !e->historyItems().isEmpty());
            presence.insert(QStringLiteral("history_count"), e->historyItems().size());
            presence.insert(QStringLiteral("has_totp"), e->hasTotp());
            presence.insert(QStringLiteral("totp_valid"), e->hasValidTotp());
            presence.insert(QStringLiteral("has_passkey"), e->hasPasskey());
            presence.insert(QStringLiteral("has_ssh_agent"), e->attachments()->hasKey(KeeAgentSettingsAttachment));
            presence.insert(QStringLiteral("inbound_reference_count"), idx.inboundRefCountByUuid.value(e->uuid(), 0));
            presence.insert(QStringLiteral("has_outbound_references"), e->hasReferences());
            presence.insert(QStringLiteral("has_special_metadata"), !specialFlags.isEmpty());
            QJsonArray specialFlagsJson;
            for (const QString& fl : specialFlags) {
                specialFlagsJson.append(fl);
            }
            presence.insert(QStringLiteral("special_metadata_flags"), specialFlagsJson);

            QJsonArray tagsJson;
            for (const QString& tag : e->tagList()) {
                tagsJson.append(redact.tag(tag));
            }

            QJsonArray blockersJson;
            for (const QString& bl : collectRecreateBlockers(idx, *e, status)) {
                blockersJson.append(bl);
            }

            QJsonObject eo;
            eo.insert(QStringLiteral("uuid"), formatUuid(e->uuid()));
            eo.insert(QStringLiteral("group_uuid"),
                      e->group() ? QJsonValue(formatUuid(e->group()->uuid())) : QJsonValue::Null);
            eo.insert(QStringLiteral("group_path"), redact.groupPath(idx, e->group()));
            const bool titleProt = isEffectiveAttributeProtected(meta, attrs, EntryAttributes::TitleKey);
            if (redacted) {
                eo.insert(QStringLiteral("title"), redact.entryTitles.value(e->uuid(), QStringLiteral("Entry_0000")));
            } else if (titleProt) {
                eo.insert(QStringLiteral("title"), QJsonValue::Null);
                eo.insert(QStringLiteral("title_protected"), true);
            } else {
                eo.insert(QStringLiteral("title"), e->title());
            }
            eo.insert(QStringLiteral("status"), entryStatusString(status));
            eo.insert(QStringLiteral("migration_eligible"), status == EntryStatus::Candidate);
            eo.insert(QStringLiteral("recreate_blockers"), blockersJson);
            eo.insert(QStringLiteral("entity_type"), buildEntityTypeJson(et));
            eo.insert(QStringLiteral("standard_fields"), stdJson);
            eo.insert(QStringLiteral("custom_fields"), cfArr);
            eo.insert(QStringLiteral("presence"), presence);
            eo.insert(QStringLiteral("tags"), tagsJson);
            entriesJson.append(eo);
        }

        QList<FieldFreqAgg> freqList = fieldFreqs.values();
        std::sort(freqList.begin(), freqList.end(), [](const FieldFreqAgg& a, const FieldFreqAgg& b) {
            if (a.count != b.count) {
                return a.count > b.count;
            }
            return QString::compare(a.displayName, b.displayName, Qt::CaseSensitive) < 0;
        });

        QJsonArray freqJson;
        for (const auto& agg : freqList) {
            QJsonObject statusCounts;
            statusCounts.insert(QStringLiteral("candidate"), agg.candidateCount);
            statusCounts.insert(QStringLiteral("archived"), agg.archivedCount);
            statusCounts.insert(QStringLiteral("recycled"), agg.recycledCount);
            statusCounts.insert(QStringLiteral("template_definition"), agg.templateDefCount);

            QList<EntityTypeFreq> etList = agg.byEntityType.values();
            std::sort(etList.begin(), etList.end(), [](const EntityTypeFreq& a, const EntityTypeFreq& b) {
                if (a.count != b.count) {
                    return a.count > b.count;
                }
                const int cmp = QString::compare(a.templateName, b.templateName, Qt::CaseInsensitive);
                return cmp != 0 ? cmp < 0 : a.templateUuid < b.templateUuid;
            });

            QJsonArray etArr;
            for (const auto& etf : etList) {
                QJsonObject eto;
                eto.insert(QStringLiteral("entity_kind"), etf.kind);
                eto.insert(QStringLiteral("template_uuid"),
                           etf.templateUuid.isEmpty() ? QJsonValue::Null : QJsonValue(etf.templateUuid));
                eto.insert(QStringLiteral("template_name"), etf.templateName);
                eto.insert(QStringLiteral("count"), etf.count);
                eto.insert(QStringLiteral("candidate_count"), etf.candidateCount);
                etArr.append(eto);
            }

            QJsonObject fo;
            fo.insert(QStringLiteral("name"), agg.displayName);
            fo.insert(QStringLiteral("count"), agg.count);
            fo.insert(QStringLiteral("candidate_count"), agg.candidateCount);
            fo.insert(QStringLiteral("populated_count"), agg.populatedCount);
            fo.insert(QStringLiteral("empty_count"), agg.emptyCount);
            fo.insert(QStringLiteral("protected_count"), agg.protectedCount);
            fo.insert(QStringLiteral("unprotected_count"), agg.unprotectedCount);
            fo.insert(QStringLiteral("from_template_count"), agg.fromTemplateCount);
            fo.insert(QStringLiteral("can_rename_count"), agg.canRenameCount);
            fo.insert(QStringLiteral("status_counts"), statusCounts);
            fo.insert(QStringLiteral("associated_entity_types"), etArr);
            freqJson.append(fo);
        }

        QJsonObject summary;
        summary.insert(QStringLiteral("total_groups"), idx.groupsDfs.size());
        summary.insert(QStringLiteral("total_entries"), idx.entriesDfs.size());
        summary.insert(QStringLiteral("candidate_entries"), candidateCount);
        summary.insert(QStringLiteral("archived_entries"), archivedCount);
        summary.insert(QStringLiteral("recycled_entries"), recycledCount);
        summary.insert(QStringLiteral("template_definitions"), templateDefCount);
        summary.insert(QStringLiteral("distinct_custom_fields"), freqList.size());
        summary.insert(QStringLiteral("entries_with_totp"), totpCount);
        summary.insert(QStringLiteral("entries_with_attachments"), attCount);
        summary.insert(QStringLiteral("entries_with_history"), histCount);
        summary.insert(QStringLiteral("entries_with_special_metadata"), specialMetaCount);

        QJsonObject root;
        root.insert(QStringLiteral("schema_version"), SchemaVersion);
        root.insert(QStringLiteral("command"), QStringLiteral("scan"));
        root.insert(QStringLiteral("redacted"), redacted);
        root.insert(QStringLiteral("database"), dbInfo);
        root.insert(QStringLiteral("summary"), summary);
        root.insert(QStringLiteral("groups"), groupsJson);
        root.insert(QStringLiteral("entries"), entriesJson);
        root.insert(QStringLiteral("custom_field_frequencies"), freqJson);

        res.exitCode = 0;
        res.payload = root;
        return res;
    }

    CommandResult inspectEntries(const QString& dbPath,
                                 const UnlockOptions& auth,
                                 const QStringList& entryUuidStrings,
                                 bool allCandidates,
                                 bool redacted)
    {
        CommandResult res;
        if (!allCandidates && entryUuidStrings.isEmpty()) {
            res.exitCode = 2;
            res.errorMessage = QObject::tr("Specify at least one --uuid, --uuids-file, or --all-candidates.");
            return res;
        }

        QString err;
        QSharedPointer<const CompositeKey> key;
        if (!buildCompositeKey(dbPath, auth, key, &err)) {
            res.exitCode = 2;
            res.errorMessage = err;
            return res;
        }

        const auto db = openDatabaseWithKey(dbPath, key, &err);
        if (!db) {
            res.exitCode = 2;
            res.errorMessage = err;
            return res;
        }

        return inspectEntriesObject(db, entryUuidStrings, allCandidates, redacted);
    }

    CommandResult inspectEntriesObject(const QSharedPointer<Database>& db,
                                       const QStringList& entryUuidStrings,
                                       bool allCandidates,
                                       bool redacted)
    {
        CommandResult res;
        if (!db || !db->rootGroup()) {
            res.exitCode = 2;
            res.errorMessage = QObject::tr("Database is not initialized.");
            return res;
        }
        if (!allCandidates && entryUuidStrings.isEmpty()) {
            res.exitCode = 2;
            res.errorMessage = QObject::tr("Specify at least one entry UUID or --all-candidates.");
            return res;
        }

        const VaultIndex idx = VaultIndex::build(db);
        const RedactionMap redact = RedactionMap::build(idx, redacted);

        QList<const Entry*> selected;
        QSet<QUuid> seenUuids;
        QJsonArray invalidUuids;
        QJsonArray missingUuids;

        if (allCandidates) {
            for (const Entry* e : idx.entriesDfs) {
                if (idx.statusByEntry.value(e) == EntryStatus::Candidate && !seenUuids.contains(e->uuid())) {
                    seenUuids.insert(e->uuid());
                    selected.append(e);
                }
            }
        }

        for (const QString& raw : entryUuidStrings) {
            const QUuid uuid = parseUuidFlexible(raw);
            if (uuid.isNull()) {
                invalidUuids.append(raw);
                continue;
            }
            const Entry* e = idx.entryByUuid.value(uuid, nullptr);
            if (!e) {
                missingUuids.append(formatUuid(uuid));
                continue;
            }
            if (!seenUuids.contains(uuid)) {
                seenUuids.insert(uuid);
                selected.append(e);
            }
        }

        QJsonArray entriesArr;
        for (const Entry* e : selected) {
            entriesArr.append(buildEntryInspectJson(idx, *e, redact));
        }

        QJsonObject root;
        root.insert(QStringLiteral("schema_version"), SchemaVersion);
        root.insert(QStringLiteral("command"), QStringLiteral("inspect"));
        root.insert(QStringLiteral("redacted"), redacted);
        root.insert(QStringLiteral("state_fingerprint"), computeDatabaseFingerprint(*db));
        root.insert(QStringLiteral("requested_count"),
                    allCandidates ? entriesArr.size() : static_cast<int>(entryUuidStrings.size()));
        root.insert(QStringLiteral("inspected_count"), entriesArr.size());
        root.insert(QStringLiteral("invalid_uuids"), invalidUuids);
        root.insert(QStringLiteral("missing_uuids"), missingUuids);
        root.insert(QStringLiteral("entries"), entriesArr);

        res.payload = root;
        if (!invalidUuids.isEmpty() || !missingUuids.isEmpty()) {
            res.exitCode = 1;
            res.errorMessage = QObject::tr("One or more requested entry UUIDs were invalid or not found.");
        } else {
            res.exitCode = 0;
        }
        return res;
    }

    CommandResult exportTemplates(const QString& dbPath, const UnlockOptions& auth, bool builtinOnly, bool redacted)
    {
        CommandResult res;
        if (builtinOnly || dbPath.isEmpty()) {
            auto tempDb = QSharedPointer<Database>::create();
            tempDb->setKey(QSharedPointer<CompositeKey>::create(), false, false, false);
            return exportTemplatesObject(tempDb, true, redacted);
        }

        QString err;
        QSharedPointer<const CompositeKey> key;
        if (!buildCompositeKey(dbPath, auth, key, &err)) {
            res.exitCode = 2;
            res.errorMessage = err;
            return res;
        }

        const auto db = openDatabaseWithKey(dbPath, key, &err);
        if (!db) {
            res.exitCode = 2;
            res.errorMessage = err;
            return res;
        }

        return exportTemplatesObject(db, false, redacted);
    }

    CommandResult exportTemplatesObject(const QSharedPointer<Database>& db, bool builtinOnly, bool redacted)
    {
        CommandResult res;
        if (!db || !db->rootGroup()) {
            res.exitCode = 2;
            res.errorMessage = QObject::tr("Database is not initialized.");
            return res;
        }

        const VaultIndex idx = VaultIndex::build(db);
        const RedactionMap redact = RedactionMap::build(idx, redacted);

        QJsonArray templatesArr;
        for (const auto& tmpl : idx.templates) {
            if (builtinOnly && !tmpl.builtIn) {
                continue;
            }
            QJsonObject to;
            to.insert(QStringLiteral("id"), tmpl.id);
            to.insert(QStringLiteral("target_template_uuid"), tmpl.builtIn ? tmpl.id : formatUuid(tmpl.entryUuid));
            to.insert(QStringLiteral("template_uuid"),
                      tmpl.builtIn ? QJsonValue::Null : QJsonValue(formatUuid(tmpl.entryUuid)));
            to.insert(QStringLiteral("template_uuid_hex"),
                      tmpl.builtIn ? QJsonValue::Null : QJsonValue(formatUuidHex(tmpl.entryUuid)));
            if (!tmpl.builtIn) {
                const QString biAlias = idx.builtinIdByMaterializedUuid.value(tmpl.entryUuid);
                if (!biAlias.isEmpty()) {
                    to.insert(QStringLiteral("builtin_alias"), biAlias);
                }
            }
            to.insert(QStringLiteral("name"),
                      (redacted && !tmpl.builtIn)
                          ? redact.customTemplateNames.value(tmpl.entryUuid, QStringLiteral("Template_0000"))
                          : tmpl.name);
            to.insert(QStringLiteral("is_builtin"), tmpl.builtIn);
            to.insert(QStringLiteral("materialized_in_database"), !tmpl.builtIn);
            to.insert(QStringLiteral("icon_number"), tmpl.iconNumber);
            to.insert(QStringLiteral("icon_uuid"),
                      tmpl.iconUuid.isNull() ? QJsonValue::Null : QJsonValue(formatUuid(tmpl.iconUuid)));

            QJsonArray fieldsArr;
            for (const auto& sf : tmpl.fields) {
                const bool isDivider = (sf.type == VaultSession::FieldType::Divider);
                const bool redactFieldNames = (redacted && !tmpl.builtIn && sf.custom);
                QJsonObject fo;
                fo.insert(QStringLiteral("key"), redactFieldNames ? redact.customField(sf.key) : sf.key);
                fo.insert(QStringLiteral("label"), redactFieldNames ? redact.customField(sf.key) : sf.label);
                fo.insert(QStringLiteral("field_type"), fieldTypeString(sf.type));
                fo.insert(QStringLiteral("position"), sf.position);
                fo.insert(QStringLiteral("is_standard_field"), !sf.custom && !isDivider);
                fo.insert(QStringLiteral("is_custom_field"), sf.custom);
                fo.insert(QStringLiteral("is_divider"), isDivider);
                fo.insert(QStringLiteral("protected_required"), sf.protectedValue);
                fo.insert(QStringLiteral("writable"), !isDivider);
                fo.insert(QStringLiteral("has_default_value"), !sf.defaultValue.isEmpty());
                if (sf.defaultValue.isEmpty()) {
                    fo.insert(QStringLiteral("default_value"), QString());
                    fo.insert(QStringLiteral("default_value_redacted"), false);
                } else if (sf.protectedValue || (redacted && !tmpl.builtIn)) {
                    fo.insert(QStringLiteral("default_value"), QJsonValue::Null);
                    fo.insert(QStringLiteral("default_value_redacted"), true);
                } else {
                    fo.insert(QStringLiteral("default_value"), sf.defaultValue);
                    fo.insert(QStringLiteral("default_value_redacted"), false);
                }
                fieldsArr.append(fo);
            }
            to.insert(QStringLiteral("fields"), fieldsArr);
            templatesArr.append(to);
        }

        // Self-describing application semantics so external AI agents need no source code access
        QJsonObject entityModel;
        entityModel.insert(QStringLiteral("immutable"), true);
        entityModel.insert(QStringLiteral("default_login_type"),
                           QStringLiteral("login (no _etm_template_uuid attribute)"));
        entityModel.insert(
            QStringLiteral("template_instance_type"),
            QStringLiteral("template (_etm_template_uuid stores uppercase 32-hex UUID of template definition)"));
        entityModel.insert(QStringLiteral("replacement_workflow"),
                           QStringLiteral("Create new template-linked entry in original group -> validate -> move "
                                          "original into /_Migration Archive/<relative folder path>"));

        const Metadata* meta = db->metadata();
        QJsonArray stdFieldsSpec;
        const QList<QPair<QString, bool>> stdProt{
            {EntryAttributes::TitleKey, meta->protectTitle()},
            {EntryAttributes::UserNameKey, meta->protectUsername()},
            {EntryAttributes::PasswordKey, meta->protectPassword()},
            {EntryAttributes::URLKey, meta->protectUrl()},
            {EntryAttributes::NotesKey, meta->protectNotes()},
        };
        for (const auto& pair : stdProt) {
            QJsonObject so;
            so.insert(QStringLiteral("key"), pair.first);
            so.insert(QStringLiteral("database_memory_protection_default"), pair.second);
            so.insert(QStringLiteral("always_present_in_vault"), true);
            stdFieldsSpec.append(so);
        }

        QJsonArray fieldTypesSpec;
        const QList<QPair<QString, QString>> typeDocs{
            {QStringLiteral("Inline"), QStringLiteral("Single-line unprotected string field")},
            {QStringLiteral("Protected Inline"), QStringLiteral("Single-line memory-protected string field")},
            {QStringLiteral("Multiline"), QStringLiteral("Multi-line unprotected text field")},
            {QStringLiteral("Protected Multiline"), QStringLiteral("Multi-line memory-protected text field")},
            {QStringLiteral("Inline URL"), QStringLiteral("Single-line URL field (alias: URL)")},
            {QStringLiteral("Date Time"), QStringLiteral("Date/expiry input field such as MM/YY (alias: Date)")},
            {QStringLiteral("Divider"),
             QStringLiteral("Visual section header only; cannot store values or be a mapping destination")},
        };
        for (const auto& td : typeDocs) {
            QJsonObject ft;
            ft.insert(QStringLiteral("name"), td.first);
            ft.insert(QStringLiteral("description"), td.second);
            ft.insert(QStringLiteral("writable"), td.first != QLatin1String("Divider"));
            ft.insert(QStringLiteral("protected"),
                      td.first == QLatin1String("Protected Inline")
                          || td.first == QLatin1String("Protected Multiline"));
            fieldTypesSpec.append(ft);
        }

        QJsonObject reqMeta;
        reqMeta.insert(QStringLiteral("instance_template_link_attribute"), TemplateUuidKey);
        reqMeta.insert(QStringLiteral("instance_template_link_format"),
                       QStringLiteral("32-char uppercase hex UUID (also parsed with hyphens/braces)"));
        reqMeta.insert(QStringLiteral("definition_marker_attribute"), TemplateMarkerKey);
        reqMeta.insert(QStringLiteral("definition_marker_value"), QStringLiteral("1"));
        reqMeta.insert(QStringLiteral("definition_field_position_prefix"), TemplatePositionPrefix);
        reqMeta.insert(QStringLiteral("definition_field_label_prefix"), TemplateTitlePrefix);
        reqMeta.insert(QStringLiteral("definition_field_type_prefix"), TemplateTypePrefix);
        reqMeta.insert(QStringLiteral("custom_field_order_custom_data_key"), CustomFieldOrderKey);
        reqMeta.insert(QStringLiteral("applied_plans_metadata_custom_data_key"),
                       QLatin1String(AppliedPlansCustomDataKey));
        reqMeta.insert(QStringLiteral("archive_root_group_name"), QLatin1String(ArchiveGroupName));

        QJsonObject reserved;
        QJsonArray resStd;
        for (const QString& k : EntryAttributes::DefaultAttributes) {
            resStd.append(k);
        }
        reserved.insert(QStringLiteral("standard_fields_cannot_rename"), resStd);
        QJsonArray resPrefixes;
        resPrefixes.append(TemplatePrefix);
        resPrefixes.append(QStringLiteral("KPEX_PASSKEY"));
        resPrefixes.append(QStringLiteral("KPXC_PASSKEY"));
        resPrefixes.append(EntryAttributes::AdditionalUrlAttribute);
        reserved.insert(QStringLiteral("reserved_attribute_prefixes"), resPrefixes);
        QJsonArray resExact;
        resExact.append(Totp::ATTRIBUTE_OTP);
        resExact.append(Totp::ATTRIBUTE_SEED);
        resExact.append(Totp::ATTRIBUTE_SETTINGS);
        resExact.append(Totp::KP2_TOTP_SECRET);
        resExact.append(Totp::KP2_TOTP_ALGORITHM);
        resExact.append(Totp::KP2_TOTP_LENGTH);
        resExact.append(Totp::KP2_TOTP_PERIOD);
        resExact.append(EntryAttributes::RememberCmdExecAttr);
        resExact.append(EntryAttributes::PasskeyAttribute);
        reserved.insert(QStringLiteral("reserved_exact_attribute_keys"), resExact);
        reserved.insert(QStringLiteral("reserved_attachment_keys"), QJsonArray{KeeAgentSettingsAttachment});

        QJsonObject root;
        root.insert(QStringLiteral("schema_version"), SchemaVersion);
        root.insert(QStringLiteral("command"), QStringLiteral("templates"));
        root.insert(QStringLiteral("builtin_only"), builtinOnly);
        root.insert(QStringLiteral("redacted"), redacted);
        if (!builtinOnly) {
            root.insert(QStringLiteral("state_fingerprint"), computeDatabaseFingerprint(*db));
        }
        root.insert(QStringLiteral("entity_model"), entityModel);
        root.insert(QStringLiteral("standard_storage_fields"), stdFieldsSpec);
        root.insert(QStringLiteral("supported_field_types"), fieldTypesSpec);
        root.insert(QStringLiteral("required_metadata"), reqMeta);
        root.insert(QStringLiteral("reserved_fields"), reserved);
        root.insert(QStringLiteral("templates"), templatesArr);

        res.exitCode = 0;
        res.payload = root;
        return res;
    }

    namespace
    {
        QJsonArray issuesToJson(const QList<ValidationIssue>& issues)
        {
            QJsonArray arr;
            for (const auto& issue : issues) {
                QJsonObject obj;
                obj.insert(QStringLiteral("code"), issue.code);
                obj.insert(QStringLiteral("message"), issue.message);
                if (issue.operationIndex >= 0) {
                    obj.insert(QStringLiteral("operation_index"), issue.operationIndex);
                }
                if (issue.authoredOperationIndex >= 0) {
                    obj.insert(QStringLiteral("authored_operation_index"), issue.authoredOperationIndex);
                }
                if (!issue.entryUuid.isNull()) {
                    obj.insert(QStringLiteral("entry_uuid"), formatUuid(issue.entryUuid));
                }
                if (!issue.field.isEmpty()) {
                    obj.insert(QStringLiteral("field"), issue.field);
                }
                arr.append(obj);
            }
            return arr;
        }

        void addIssue(QList<ValidationIssue>& list,
                      const QString& code,
                      const QString& message,
                      int opIdx = -1,
                      int authoredIdx = -1,
                      const QUuid& entryUuid = {},
                      const QString& field = {})
        {
            list.append({code, message, opIdx, authoredIdx, entryUuid, field});
        }

        bool hasOnlyAllowedKeys(const QJsonObject& obj, const QSet<QString>& allowedKeys, QStringList& unexpectedKeys)
        {
            unexpectedKeys.clear();
            for (auto it = obj.constBegin(); it != obj.constEnd(); ++it) {
                if (!allowedKeys.contains(it.key())) {
                    unexpectedKeys.append(it.key());
                }
            }
            std::sort(unexpectedKeys.begin(), unexpectedKeys.end());
            return unexpectedKeys.isEmpty();
        }

        bool parseMappingItem(const QJsonValue& val,
                              FieldMapping& outMapping,
                              QList<ValidationIssue>& errors,
                              int authoredIdx,
                              const QString& contextLabel)
        {
            if (!val.isObject()) {
                addIssue(errors,
                         QStringLiteral("invalid_mapping_item"),
                         QObject::tr("%1 must be a JSON object.").arg(contextLabel),
                         -1,
                         authoredIdx);
                return false;
            }
            const QJsonObject obj = val.toObject();
            static const QSet<QString> allowed{
                QStringLiteral("source"), QStringLiteral("destination"), QStringLiteral("optional")};
            QStringList extra;
            if (!hasOnlyAllowedKeys(obj, allowed, extra)) {
                addIssue(errors,
                         QStringLiteral("unexpected_plan_property"),
                         QObject::tr("Unexpected property '%1' in %2 (secrets or arbitrary values are forbidden).")
                             .arg(extra.first(), contextLabel),
                         -1,
                         authoredIdx,
                         {},
                         extra.first());
                return false;
            }
            const QJsonValue srcVal = obj.value(QStringLiteral("source"));
            const QJsonValue dstVal = obj.value(QStringLiteral("destination"));
            if (!srcVal.isString() || srcVal.toString().isEmpty() || !dstVal.isString()
                || dstVal.toString().trimmed().isEmpty()) {
                addIssue(errors,
                         QStringLiteral("invalid_mapping_item"),
                         QObject::tr("%1 requires non-empty string 'source' and 'destination'.").arg(contextLabel),
                         -1,
                         authoredIdx);
                return false;
            }
            bool opt = false;
            if (obj.contains(QStringLiteral("optional"))) {
                const QJsonValue optVal = obj.value(QStringLiteral("optional"));
                if (!optVal.isBool()) {
                    addIssue(errors,
                             QStringLiteral("invalid_mapping_item"),
                             QObject::tr("'optional' in %1 must be a boolean.").arg(contextLabel),
                             -1,
                             authoredIdx);
                    return false;
                }
                opt = optVal.toBool();
            }
            outMapping.source = srcVal.toString();
            outMapping.destination = dstVal.toString();
            outMapping.optional = opt;
            return true;
        }

        bool isValidPlanId(const QString& id)
        {
            static const QRegularExpression re(QStringLiteral("^[A-Za-z0-9._:-]{1,128}$"));
            return re.match(id).hasMatch();
        }

        bool isValidFingerprint(const QString& fp)
        {
            static const QRegularExpression re(QStringLiteral("^sha256:[0-9a-f]{64}$"));
            return re.match(fp).hasMatch();
        }

        bool templateIdsEquivalent(const QString& a, const QString& b)
        {
            const QString ta = a.trimmed();
            const QString tb = b.trimmed();
            if (ta == tb) {
                return true;
            }
            if (ta.startsWith(QLatin1String("builtin:")) || tb.startsWith(QLatin1String("builtin:"))) {
                return false;
            }
            const QUuid ua = parseUuidFlexible(ta);
            const QUuid ub = parseUuidFlexible(tb);
            return !ua.isNull() && ua == ub;
        }

        QStringList relativeGroupPathNames(const Database& db, const Group* group)
        {
            QStringList path;
            const Group* root = db.rootGroup();
            for (const Group* cursor = group; cursor != nullptr && cursor != root; cursor = cursor->parentGroup()) {
                path.prepend(cursor->name());
            }
            return path;
        }

        QString archivePathString(const QStringList& relativeNames)
        {
            if (relativeNames.isEmpty()) {
                return QStringLiteral("/") + QLatin1String(ArchiveGroupName);
            }
            return QStringLiteral("/") + QLatin1String(ArchiveGroupName) + QLatin1Char('/')
                   + relativeNames.join(QLatin1Char('/'));
        }

        const Group* findArchiveTargetGroup(const Database& db, const QStringList& relativeNames)
        {
            const Group* archiveRoot = findMigrationArchiveGroup(db);
            if (!archiveRoot) {
                return nullptr;
            }
            const Group* cursor = archiveRoot;
            for (const QString& folderName : relativeNames) {
                const Group* next = nullptr;
                for (const Group* child : cursor->children()) {
                    if (child && !child->isRecycled() && child->name() == folderName) {
                        next = child;
                        break;
                    }
                }
                if (!next) {
                    return nullptr;
                }
                cursor = next;
            }
            return cursor;
        }

        bool ensureArchiveTargetGroup(VaultSession& session,
                                      Database& db,
                                      const QStringList& relativeNames,
                                      QUuid& outGroupUuid,
                                      QString* error)
        {
            const Group* root = db.rootGroup();
            if (!root) {
                if (error) {
                    *error = QObject::tr("Root group is missing.");
                }
                return false;
            }

            const Group* archiveConst = findMigrationArchiveGroup(db);
            QUuid cursorUuid = archiveConst ? archiveConst->uuid() : QUuid();
            if (cursorUuid.isNull()) {
                VaultSession::GroupEdit edit{QLatin1String(ArchiveGroupName)};
                edit.searchingEnabled = 2; // Group::Disable
                edit.autoTypeEnabled = 2; // Group::Disable
                edit.browserHideEntries = 1; // Group::Enable
                cursorUuid = session.createGroup(root->uuid(), edit, error);
                if (cursorUuid.isNull()) {
                    return false;
                }
            }

            for (const QString& folderName : relativeNames) {
                const Group* cursor = db.rootGroup()->findGroupByUuid(cursorUuid);
                if (!cursor) {
                    if (error) {
                        *error = QObject::tr("Archive parent group vanished unexpectedly.");
                    }
                    return false;
                }
                QUuid childUuid;
                for (const Group* child : cursor->children()) {
                    if (child && !child->isRecycled() && child->name() == folderName) {
                        childUuid = child->uuid();
                        break;
                    }
                }
                if (childUuid.isNull()) {
                    VaultSession::GroupEdit subEdit(folderName);
                    subEdit.searchingEnabled = 2;
                    subEdit.autoTypeEnabled = 2;
                    subEdit.browserHideEntries = 1;
                    childUuid = session.createGroup(cursorUuid, subEdit, error);
                    if (childUuid.isNull()) {
                        return false;
                    }
                }
                cursorUuid = childUuid;
            }

            outGroupUuid = cursorUuid;
            return true;
        }

        bool isStandardFieldProtectedDefault(const Metadata* meta,
                                             const QHash<QString, const VaultSession::TemplateField*>& schemaMap,
                                             const QString& key)
        {
            const auto* sf = schemaMap.value(key, nullptr);
            if (sf && sf->protectedValue) {
                return true;
            }
            if (!meta) {
                return key == EntryAttributes::PasswordKey;
            }
            if (key == EntryAttributes::TitleKey) {
                return meta->protectTitle();
            }
            if (key == EntryAttributes::UserNameKey) {
                return meta->protectUsername();
            }
            if (key == EntryAttributes::PasswordKey) {
                return meta->protectPassword();
            }
            if (key == EntryAttributes::URLKey) {
                return meta->protectUrl();
            }
            if (key == EntryAttributes::NotesKey) {
                return meta->protectNotes();
            }
            return false;
        }

        bool entryReferencesCustomField(const Entry& entry, const QString& fieldName)
        {
            if (sortedCustomPlaceholders(entry.defaultAutoTypeSequence()).contains(fieldName)) {
                return true;
            }
            if (sortedCustomPlaceholders(entry.overrideUrl()).contains(fieldName)) {
                return true;
            }
            for (const auto& assoc : entry.autoTypeAssociations()->getAll()) {
                if (sortedCustomPlaceholders(assoc.sequence).contains(fieldName)) {
                    return true;
                }
            }
            const auto* attrs = entry.attributes();
            for (const QString& k : attrs->keys()) {
                if (sortedCustomPlaceholders(attrs->value(k)).contains(fieldName)) {
                    return true;
                }
            }
            return false;
        }

        QSharedPointer<Database> cloneDatabaseInMemory(const Database& src)
        {
            auto copy = QSharedPointer<Database>::create();
            copy->setEmitModified(false);
            copy->setKey(src.key() ? src.key()
                                   : QSharedPointer<const CompositeKey>(QSharedPointer<CompositeKey>::create()),
                         false,
                         false,
                         false);
            copy->setFormatVersion(src.formatVersion());
            copy->setCipher(src.cipher());
            copy->setCompressionAlgorithm(src.compressionAlgorithm());
            if (src.kdf()) {
                copy->setKdf(src.kdf()->clone());
            }
            copy->setPublicCustomData(src.publicCustomData());
            copy->setDeletedObjects(src.deletedObjects());

            auto* dstMeta = copy->metadata();
            const auto* srcMeta = src.metadata();
            dstMeta->setUpdateDatetime(false);
            dstMeta->copyAttributesFrom(srcMeta);
            dstMeta->setNameChanged(srcMeta->nameChanged());
            dstMeta->setDescriptionChanged(srcMeta->descriptionChanged());
            dstMeta->setDefaultUserNameChanged(srcMeta->defaultUserNameChanged());
            dstMeta->setDatabaseKeyChanged(srcMeta->databaseKeyChanged());
            dstMeta->setRecycleBinChanged(srcMeta->recycleBinChanged());
            dstMeta->setEntryTemplatesGroupChanged(srcMeta->entryTemplatesGroupChanged());
            dstMeta->setSettingsChanged(srcMeta->settingsChanged());
            for (const QUuid& iconUuid : srcMeta->customIconsOrder()) {
                dstMeta->addCustomIcon(iconUuid, srcMeta->customIcon(iconUuid));
            }
            dstMeta->customData()->copyDataFrom(srcMeta->customData());

            Group* oldRoot =
                copy->setRootGroup(src.rootGroup()->clone(Entry::CloneIncludeHistory, Group::CloneIncludeEntries));
            delete oldRoot;

            // Restore exact TimeInfo and group/entry pointer links altered by Group::clone/Entry::setGroup
            QHash<QUuid, const Entry*> srcEntries;
            QHash<QUuid, const Group*> srcGroups;
            for (const Group* g : src.rootGroup()->groupsRecursive(true)) {
                srcGroups.insert(g->uuid(), g);
                for (const Entry* e : g->entries()) {
                    srcEntries.insert(e->uuid(), e);
                }
            }
            for (Group* g : copy->rootGroup()->groupsRecursive(true)) {
                const Group* sg = srcGroups.value(g->uuid(), nullptr);
                if (sg) {
                    g->setUpdateTimeinfo(false);
                    g->setTimeInfo(sg->timeInfo());
                    g->setPreviousParentGroupUuid(sg->previousParentGroupUuid());
                    if (sg->lastTopVisibleEntry()) {
                        g->setLastTopVisibleEntry(
                            copy->rootGroup()->findEntryByUuid(sg->lastTopVisibleEntry()->uuid()));
                    }
                    g->setUpdateTimeinfo(true);
                }
                for (Entry* e : g->entries()) {
                    const Entry* se = srcEntries.value(e->uuid(), nullptr);
                    if (se) {
                        e->setUpdateTimeinfo(false);
                        e->setTimeInfo(se->timeInfo());
                        e->setPreviousParentGroupUuid(se->previousParentGroupUuid());
                        e->setUpdateTimeinfo(true);
                    }
                }
            }

            if (srcMeta->recycleBin()) {
                dstMeta->setRecycleBin(copy->rootGroup()->findGroupByUuid(srcMeta->recycleBin()->uuid()));
            }
            if (srcMeta->entryTemplatesGroup()) {
                dstMeta->setEntryTemplatesGroup(
                    copy->rootGroup()->findGroupByUuid(srcMeta->entryTemplatesGroup()->uuid()));
            }
            if (srcMeta->lastSelectedGroup()) {
                dstMeta->setLastSelectedGroup(copy->rootGroup()->findGroupByUuid(srcMeta->lastSelectedGroup()->uuid()));
            }
            if (srcMeta->lastTopVisibleGroup()) {
                dstMeta->setLastTopVisibleGroup(
                    copy->rootGroup()->findGroupByUuid(srcMeta->lastTopVisibleGroup()->uuid()));
            }

            dstMeta->setUpdateDatetime(true);
            copy->updateTagList();
            copy->markAsClean();
            copy->setEmitModified(true);
            return copy;
        }

        struct ResolvedTargetTemplate
        {
            bool isBuiltin = false;
            QString canonicalTargetId; // "builtin:..." or hyphenated UUID
            QString builtinId;
            QUuid existingEntryUuid;
            QString name;
            QList<VaultSession::TemplateField> schema;
        };

        bool resolveTargetTemplateForBatch(const VaultSession& session,
                                           const Database& db,
                                           const Group* archiveGroup,
                                           const QString& requestedRaw,
                                           const QHash<QString, QUuid>& materializedBuiltins,
                                           ResolvedTargetTemplate& out,
                                           QString& outErrorCode,
                                           QString& outErrorMsg)
        {
            const QString req = requestedRaw.trimmed();
            if (req.isEmpty()) {
                outErrorCode = QStringLiteral("invalid_target_template");
                outErrorMsg = QObject::tr("target_template_uuid cannot be empty.");
                return false;
            }

            const auto allTemplates = session.templates();
            if (req.startsWith(QLatin1String("builtin:"))) {
                // First check if already materialized in this batch or previously in DB
                const QUuid preMat = materializedBuiltins.value(req);
                if (!preMat.isNull()) {
                    for (const auto& t : allTemplates) {
                        if (!t.builtIn && t.entryUuid == preMat) {
                            out.isBuiltin = true;
                            out.canonicalTargetId = req;
                            out.builtinId = req;
                            out.existingEntryUuid = t.entryUuid;
                            out.name = t.name;
                            out.schema = t.fields;
                            return true;
                        }
                    }
                }
                for (const auto& t : allTemplates) {
                    if (t.builtIn && t.id == req) {
                        out.isBuiltin = true;
                        out.canonicalTargetId = req;
                        out.builtinId = req;
                        out.name = t.name;
                        out.schema = t.fields;
                        return true;
                    }
                }
                outErrorCode = QStringLiteral("invalid_target_template");
                outErrorMsg = QObject::tr("Unknown built-in template '%1'.").arg(req);
                return false;
            }

            const QUuid targetUuid = parseUuidFlexible(req);
            if (targetUuid.isNull()) {
                outErrorCode = QStringLiteral("invalid_target_template");
                outErrorMsg = QObject::tr("Malformed target_template_uuid '%1'.").arg(req);
                return false;
            }

            const Entry* rawDef = db.rootGroup()->findEntryByUuid(targetUuid);
            if (!rawDef || !isTemplateEntry(db, *rawDef)
                || (archiveGroup && isInSubtree(rawDef->group(), archiveGroup))) {
                outErrorCode = QStringLiteral("invalid_target_template");
                outErrorMsg = QObject::tr("Target template UUID %1 does not refer to a valid active template.")
                                  .arg(formatUuid(targetUuid));
                return false;
            }

            for (const auto& t : allTemplates) {
                if (!t.builtIn && t.entryUuid == targetUuid) {
                    out.isBuiltin = false;
                    out.canonicalTargetId = formatUuid(targetUuid);
                    out.existingEntryUuid = targetUuid;
                    out.name = t.name;
                    out.schema = t.fields;
                    return true;
                }
            }

            outErrorCode = QStringLiteral("invalid_target_template");
            outErrorMsg = QObject::tr("Target template UUID %1 is unavailable.").arg(formatUuid(targetUuid));
            return false;
        }

        // Compute normalized map of customData ignoring auto-generated keys
        QMap<QString, QString> userCustomDataMap(const CustomData* cd, bool ignoreCustomFieldOrder = false)
        {
            QMap<QString, QString> out;
            if (!cd) {
                return out;
            }
            for (const QString& k : cd->keys()) {
                if (k == CustomData::LastModified || k == CustomData::RandomSlug
                    || (ignoreCustomFieldOrder && k == CustomFieldOrderKey)) {
                    continue;
                }
                out.insert(k, cd->value(k));
            }
            return out;
        }

        bool entriesMatchExact(const Entry& expected,
                               const Entry& actual,
                               const Metadata& expectedMeta,
                               const Metadata& actualMeta,
                               bool ignoreUuid,
                               bool ignoreTimeLocation,
                               bool ignoreCustomFieldOrder,
                               QString& mismatchReason)
        {
            if (!ignoreUuid && expected.uuid() != actual.uuid()) {
                mismatchReason = QStringLiteral("entry UUID mismatch");
                return false;
            }
            if (expected.iconNumber() != actual.iconNumber() || expected.iconUuid() != actual.iconUuid()) {
                mismatchReason = QStringLiteral("icon mismatch");
                return false;
            }
            if (expected.foregroundColor() != actual.foregroundColor()
                || expected.backgroundColor() != actual.backgroundColor()
                || expected.overrideUrl() != actual.overrideUrl() || expected.tags() != actual.tags()
                || expected.excludeFromReports() != actual.excludeFromReports()) {
                mismatchReason = QStringLiteral("visual/tag/override metadata mismatch");
                return false;
            }

            const TimeInfo& eti = expected.timeInfo();
            const TimeInfo& ati = actual.timeInfo();
            if (eti.expires() != ati.expires()
                || eti.creationTime().toUTC().toSecsSinceEpoch() != ati.creationTime().toUTC().toSecsSinceEpoch()
                || eti.lastModificationTime().toUTC().toSecsSinceEpoch()
                       != ati.lastModificationTime().toUTC().toSecsSinceEpoch()
                || (eti.expires()
                    && eti.expiryTime().toUTC().toSecsSinceEpoch() != ati.expiryTime().toUTC().toSecsSinceEpoch())) {
                mismatchReason = QStringLiteral("timestamp/expiry mismatch");
                return false;
            }
            if (!ignoreTimeLocation
                && eti.locationChanged().toUTC().toSecsSinceEpoch()
                       != ati.locationChanged().toUTC().toSecsSinceEpoch()) {
                mismatchReason = QStringLiteral("locationChanged timestamp mismatch");
                return false;
            }

            if (expected.autoTypeEnabled() != actual.autoTypeEnabled()
                || expected.autoTypeObfuscation() != actual.autoTypeObfuscation()
                || expected.defaultAutoTypeSequence() != actual.defaultAutoTypeSequence()
                || *expected.autoTypeAssociations() != *actual.autoTypeAssociations()) {
                mismatchReason = QStringLiteral("Auto-Type settings or associations mismatch");
                return false;
            }

            const EntryAttributes* ea = expected.attributes();
            const EntryAttributes* aa = actual.attributes();
            QStringList eKeys = ea->keys();
            QStringList aKeys = aa->keys();
            std::sort(eKeys.begin(), eKeys.end());
            std::sort(aKeys.begin(), aKeys.end());
            if (eKeys != aKeys) {
                mismatchReason = QStringLiteral("attribute key set mismatch");
                return false;
            }
            for (const QString& k : eKeys) {
                if (ea->value(k) != aa->value(k)) {
                    mismatchReason = QObject::tr("attribute value mismatch on field '%1'").arg(k);
                    return false;
                }
                if (isEffectiveAttributeProtected(&expectedMeta, ea, k)
                    != isEffectiveAttributeProtected(&actualMeta, aa, k)) {
                    mismatchReason = QObject::tr("attribute protection mismatch on field '%1'").arg(k);
                    return false;
                }
            }

            const EntryAttachments* eAtt = expected.attachments();
            const EntryAttachments* aAtt = actual.attachments();
            QStringList eAttKeys = eAtt->keys();
            QStringList aAttKeys = aAtt->keys();
            std::sort(eAttKeys.begin(), eAttKeys.end());
            std::sort(aAttKeys.begin(), aAttKeys.end());
            if (eAttKeys != aAttKeys) {
                mismatchReason = QStringLiteral("attachment names mismatch");
                return false;
            }
            for (const QString& ak : eAttKeys) {
                if (eAtt->value(ak) != aAtt->value(ak)) {
                    mismatchReason = QObject::tr("attachment content mismatch for '%1'").arg(ak);
                    return false;
                }
            }

            if (userCustomDataMap(expected.customData(), ignoreCustomFieldOrder)
                != userCustomDataMap(actual.customData(), ignoreCustomFieldOrder)) {
                mismatchReason = QStringLiteral("CustomData mismatch");
                return false;
            }

            const auto& eHist = expected.historyItems();
            const auto& aHist = actual.historyItems();
            if (eHist.size() != aHist.size()) {
                mismatchReason = QObject::tr("history count mismatch (%1 vs %2)").arg(eHist.size()).arg(aHist.size());
                return false;
            }
            for (int i = 0; i < eHist.size(); ++i) {
                QString subReason;
                if (!entriesMatchExact(*eHist.at(i),
                                       *aHist.at(i),
                                       expectedMeta,
                                       actualMeta,
                                       /*ignoreUuid=*/true,
                                       /*ignoreTimeLocation=*/false,
                                       /*ignoreCustomFieldOrder=*/false,
                                       subReason)) {
                    mismatchReason = QObject::tr("history item %1: %2").arg(i).arg(subReason);
                    return false;
                }
            }
            return true;
        }

        struct ExpectedRecreateState
        {
            QUuid expectedTemplateUuid;
            QString targetTemplateName;
            QMap<QString, QPair<QString, bool>> expectedAttributes; // key -> {value, protected}
            bool expectCustomIconUuid = false;
            QUuid expectedIconUuid;
            int expectedIconNumber = 0;
        };

        bool computeExpectedRecreateState(const Entry& srcOrig,
                                          const Metadata& srcMeta,
                                          const Metadata& tgtMeta,
                                          const ResolvedTargetTemplate& resolvedTmpl,
                                          const QUuid& resolvedTemplateUuid,
                                          const MigrationOperation& op,
                                          ExpectedRecreateState& out,
                                          QString& outErrCode,
                                          QString& outErrMsg)
        {
            const EntryAttributes* origAttrs = srcOrig.attributes();
            out.expectedTemplateUuid = resolvedTemplateUuid;
            out.targetTemplateName = resolvedTmpl.name;

            QHash<QString, const VaultSession::TemplateField*> schemaMap;
            QSet<QString> dividerKeys;
            for (const auto& sf : resolvedTmpl.schema) {
                if (sf.type == VaultSession::FieldType::Divider) {
                    dividerKeys.insert(sf.key);
                } else if (!schemaMap.contains(sf.key)) {
                    schemaMap.insert(sf.key, &sf);
                }
            }

            QSet<QString> mappedSources;
            QSet<QString> mappedDestinations;
            QMap<QString, QPair<QString, bool>> mappedValues; // dest -> {value, protected}

            for (const auto& m : op.fieldMappings) {
                if (!EntryAttributes::isDefaultAttribute(m.source) && !isCustomField(m.source)) {
                    outErrCode = QStringLiteral("invalid_mapping_source");
                    outErrMsg = QObject::tr("Source field '%1' is reserved or unsupported.").arg(m.source);
                    return false;
                }
                if (m.destination.trimmed().isEmpty()
                    || (!EntryAttributes::isDefaultAttribute(m.destination) && !isCustomField(m.destination))
                    || dividerKeys.contains(m.destination)) {
                    outErrCode = QStringLiteral("invalid_mapping_destination");
                    outErrMsg =
                        QObject::tr("Destination field '%1' is reserved, empty, or a divider.").arg(m.destination);
                    return false;
                }
                if (mappedSources.contains(m.source)) {
                    outErrCode = QStringLiteral("duplicate_mapping_source");
                    outErrMsg = QObject::tr("Duplicate mapping source '%1'.").arg(m.source);
                    return false;
                }
                if (mappedDestinations.contains(m.destination)) {
                    outErrCode = QStringLiteral("duplicate_mapping_destination");
                    outErrMsg = QObject::tr("Duplicate mapping destination '%1'.").arg(m.destination);
                    return false;
                }
                if (!origAttrs->hasKey(m.source)) {
                    if (m.optional) {
                        continue;
                    }
                    outErrCode = QStringLiteral("invalid_mapping_source");
                    outErrMsg = QObject::tr("Source field '%1' does not exist on entry %2.")
                                    .arg(m.source, formatUuid(srcOrig.uuid()));
                    return false;
                }

                const bool srcProt = isEffectiveAttributeProtected(&srcMeta, origAttrs, m.source);
                bool dstProt = srcProt;
                if (EntryAttributes::isDefaultAttribute(m.destination)) {
                    const bool dstDefaultProt = isStandardFieldProtectedDefault(&tgtMeta, schemaMap, m.destination);
                    if (srcProt && !dstDefaultProt) {
                        outErrCode = QStringLiteral("protection_downgrade_rejected");
                        outErrMsg = QObject::tr("Cannot map protected field '%1' to unprotected standard field '%2'.")
                                        .arg(m.source, m.destination);
                        return false;
                    }
                    dstProt = dstDefaultProt || srcProt;
                } else {
                    const auto* sf = schemaMap.value(m.destination, nullptr);
                    dstProt = srcProt || (sf && sf->protectedValue);
                }

                mappedSources.insert(m.source);
                mappedDestinations.insert(m.destination);
                mappedValues.insert(m.destination, {origAttrs->value(m.source), dstProt});
            }

            // Standard fields: ensure populated unmapped fields aren't overwritten and empty unmapped don't inherit
            // defaultUserName
            for (const QString& stdKey : EntryAttributes::DefaultAttributes) {
                const bool hasMappedIn = mappedDestinations.contains(stdKey);
                const bool stdMappedOut = mappedSources.contains(stdKey);
                const QString origVal = origAttrs->value(stdKey);
                const bool origProt = isEffectiveAttributeProtected(&srcMeta, origAttrs, stdKey);
                const bool tgtDefaultProt = isStandardFieldProtectedDefault(&tgtMeta, schemaMap, stdKey);

                if (!stdMappedOut && !origVal.isEmpty()) {
                    if (hasMappedIn) {
                        outErrCode = QStringLiteral("destination_collision_with_populated_field");
                        outErrMsg = QObject::tr("Mapping overwrites populated standard field '%1' on entry %2.")
                                        .arg(stdKey, formatUuid(srcOrig.uuid()));
                        return false;
                    }
                    if (origProt && !tgtDefaultProt && !origAttrs->isProtected(stdKey)) {
                        outErrCode = QStringLiteral("protection_downgrade_rejected");
                        outErrMsg = QObject::tr("Standard field '%1' would lose memory protection.").arg(stdKey);
                        return false;
                    }
                    out.expectedAttributes.insert(stdKey, {origVal, origProt || tgtDefaultProt});
                } else if (hasMappedIn) {
                    out.expectedAttributes.insert(stdKey, mappedValues.value(stdKey));
                } else {
                    const auto* sf = schemaMap.value(stdKey, nullptr);
                    const QString defVal = (sf && !sf->defaultValue.isEmpty()) ? sf->defaultValue : QString();
                    out.expectedAttributes.insert(stdKey, {defVal, tgtDefaultProt});
                }
            }

            // Custom visible fields: preserve unmapped, check collisions
            for (const QString& key : origAttrs->customKeys()) {
                if (!isCustomField(key) || mappedSources.contains(key)) {
                    continue;
                }
                if (mappedDestinations.contains(key)) {
                    outErrCode = QStringLiteral("destination_collision");
                    outErrMsg =
                        QObject::tr("Mapping destination '%1' collides with unmapped custom field '%1'.").arg(key);
                    return false;
                }
                const auto* sf = schemaMap.value(key, nullptr);
                if (sf && !sf->defaultValue.isEmpty() && sf->defaultValue != origAttrs->value(key)) {
                    outErrCode = QStringLiteral("destination_collision_with_template_default");
                    outErrMsg =
                        QObject::tr("Unmapped custom field '%1' collides with template default value.").arg(key);
                    return false;
                }
                const bool prot = origAttrs->isProtected(key) || (sf && sf->protectedValue);
                out.expectedAttributes.insert(key, {origAttrs->value(key), prot});
            }

            // Apply mapped custom destinations
            for (auto it = mappedValues.constBegin(); it != mappedValues.constEnd(); ++it) {
                if (!EntryAttributes::isDefaultAttribute(it.key())) {
                    out.expectedAttributes.insert(it.key(), it.value());
                }
            }

            // Apply unpopulated template custom defaults
            for (const auto& sf : resolvedTmpl.schema) {
                if (!sf.custom || sf.type == VaultSession::FieldType::Divider || sf.defaultValue.isEmpty()) {
                    continue;
                }
                if (!out.expectedAttributes.contains(sf.key)) {
                    out.expectedAttributes.insert(sf.key, {sf.defaultValue, sf.protectedValue});
                }
            }

            // Copy TOTP, KP2A_URL*, and _EXEC_CMD metadata attributes unchanged
            for (const QString& key : origAttrs->keys()) {
                if (isTotpAttribute(key) || isAdditionalUrlAttribute(key)
                    || key == EntryAttributes::RememberCmdExecAttr) {
                    out.expectedAttributes.insert(key, {origAttrs->value(key), origAttrs->isProtected(key)});
                }
            }

            out.expectedAttributes.insert(TemplateUuidKey, {formatUuidHex(resolvedTemplateUuid), false});

            // Verify {S:<FieldName>} custom placeholders on all transferred strings remain resolvable
            auto checkPlaceholders = [&](const QString& text) -> QString {
                for (const QString& refKey : sortedCustomPlaceholders(text)) {
                    if (!out.expectedAttributes.contains(refKey)) {
                        return refKey;
                    }
                }
                return {};
            };

            QString broken = checkPlaceholders(srcOrig.defaultAutoTypeSequence());
            if (broken.isEmpty()) {
                broken = checkPlaceholders(srcOrig.overrideUrl());
            }
            if (broken.isEmpty()) {
                for (const auto& assoc : srcOrig.autoTypeAssociations()->getAll()) {
                    broken = checkPlaceholders(assoc.sequence);
                    if (!broken.isEmpty()) {
                        break;
                    }
                }
            }
            if (broken.isEmpty()) {
                for (auto it = out.expectedAttributes.constBegin(); it != out.expectedAttributes.constEnd(); ++it) {
                    broken = checkPlaceholders(it.value().first);
                    if (!broken.isEmpty()) {
                        break;
                    }
                }
            }
            if (!broken.isEmpty()) {
                outErrCode = QStringLiteral("placeholder_reference_broken");
                outErrMsg = QObject::tr("Placeholder '{S:%1}' would break because destination entry lacks field '%1'.")
                                .arg(broken);
                return false;
            }

            return true;
        }

        struct BatchExecutionOutput
        {
            bool ok = false;
            QString inputFingerprint;
            QString outputFingerprint;
            QList<ValidationIssue> errors;
            QList<ValidationIssue> warnings;
            QJsonArray operationsReport;
            QJsonArray uuidMappings;
            QJsonObject summary;
        };

        BatchExecutionOutput executeBatchOnWorkingDb(const QSharedPointer<Database>& workingDb,
                                                     const MigrationPlan& plan,
                                                     const QList<ValidationIssue>& initialErrors)
        {
            BatchExecutionOutput out;
            out.errors = initialErrors;
            out.inputFingerprint = computeDatabaseFingerprint(*workingDb);

            if (out.inputFingerprint != plan.sourceFingerprint) {
                addIssue(out.errors,
                         QStringLiteral("stale_source_fingerprint"),
                         QObject::tr("Plan source_fingerprint does not match the source database state."));
            }

            if (appliedPlansFromMetadata(workingDb->metadata()).contains(plan.planId)) {
                addIssue(out.errors,
                         QStringLiteral("duplicate_plan_id"),
                         QObject::tr("Plan '%1' has already been applied to this database.").arg(plan.planId));
            }

            VaultSession session;
            QString adoptErr;
            if (!session.adoptDatabase(workingDb, &adoptErr)) {
                addIssue(out.errors, QStringLiteral("database_adopt_failed"), adoptErr);
                return out;
            }

            const VaultIndex initialIdx = VaultIndex::build(workingDb);
            QHash<QString, QUuid> materializedBuiltins;
            for (auto it = initialIdx.builtinIdByMaterializedUuid.constBegin();
                 it != initialIdx.builtinIdByMaterializedUuid.constEnd();
                 ++it) {
                materializedBuiltins.insert(it.value(), it.key());
            }

            QHash<QUuid, QPair<QStringList, QUuid>> archiveTargetCache;
            int renameCount = 0;
            int recreateCount = 0;
            int skipCount = 0;
            int noopCount = 0;

            for (const MigrationOperation& op : plan.operations) {
                QJsonObject opRep;
                opRep.insert(QStringLiteral("operation_index"), op.expandedOperationIndex);
                opRep.insert(QStringLiteral("authored_operation_index"), op.authoredOperationIndex);
                opRep.insert(QStringLiteral("entry_uuid"), formatUuid(op.entryUuid));

                const Entry* initialEntry = initialIdx.entryByUuid.value(op.entryUuid, nullptr);
                if (!initialEntry) {
                    opRep.insert(QStringLiteral("status"), QStringLiteral("error"));
                    opRep.insert(QStringLiteral("error_code"), QStringLiteral("entry_not_found"));
                    addIssue(out.errors,
                             QStringLiteral("entry_not_found"),
                             QObject::tr("Entry %1 does not exist in source database.").arg(formatUuid(op.entryUuid)),
                             op.expandedOperationIndex,
                             op.authoredOperationIndex,
                             op.entryUuid);
                    out.operationsReport.append(opRep);
                    continue;
                }

                const EntryStatus status = initialIdx.statusByEntry.value(initialEntry);
                if (status != EntryStatus::Candidate) {
                    opRep.insert(QStringLiteral("status"), QStringLiteral("error"));
                    opRep.insert(QStringLiteral("error_code"), QStringLiteral("ineligible_entry_status"));
                    addIssue(out.errors,
                             QStringLiteral("ineligible_entry_status"),
                             QObject::tr("Entry %1 has status '%2' and cannot be migrated.")
                                 .arg(formatUuid(op.entryUuid), entryStatusString(status)),
                             op.expandedOperationIndex,
                             op.authoredOperationIndex,
                             op.entryUuid);
                    out.operationsReport.append(opRep);
                    continue;
                }

                Entry* liveEntry = workingDb->rootGroup()->findEntryByUuid(op.entryUuid);
                if (!liveEntry) {
                    addIssue(out.errors,
                             QStringLiteral("entry_not_found"),
                             QObject::tr("Entry %1 disappeared during batch.").arg(formatUuid(op.entryUuid)),
                             op.expandedOperationIndex,
                             op.authoredOperationIndex,
                             op.entryUuid);
                    continue;
                }

                if (op.type == OpType::Skip) {
                    opRep.insert(QStringLiteral("op"), QStringLiteral("skip"));
                    opRep.insert(QStringLiteral("status"), QStringLiteral("skipped"));
                    if (!op.reason.isEmpty()) {
                        opRep.insert(QStringLiteral("reason"), op.reason);
                    }
                    ++skipCount;
                    out.operationsReport.append(opRep);
                    continue;
                }

                if (op.type == OpType::RenameField) {
                    opRep.insert(QStringLiteral("op"), QStringLiteral("rename_field"));
                    opRep.insert(QStringLiteral("from_field"), op.fromField);
                    opRep.insert(QStringLiteral("to_field"), op.toField);

                    const EntryAttributes* attrs = liveEntry->attributes();
                    if (!attrs->hasKey(op.fromField)) {
                        if (op.optionalRename) {
                            opRep.insert(QStringLiteral("status"), QStringLiteral("noop_optional"));
                            opRep.insert(QStringLiteral("applied"), false);
                            ++noopCount;
                            out.operationsReport.append(opRep);
                            continue;
                        }
                        opRep.insert(QStringLiteral("status"), QStringLiteral("error"));
                        opRep.insert(QStringLiteral("error_code"), QStringLiteral("missing_source_field"));
                        addIssue(out.errors,
                                 QStringLiteral("missing_source_field"),
                                 QObject::tr("Field '%1' does not exist on entry %2.")
                                     .arg(op.fromField, formatUuid(op.entryUuid)),
                                 op.expandedOperationIndex,
                                 op.authoredOperationIndex,
                                 op.entryUuid,
                                 op.fromField);
                        out.operationsReport.append(opRep);
                        continue;
                    }

                    const ResolvedEntityType et = resolveEntityType(initialIdx, *liveEntry, RedactionMap{});
                    if (!canRenameCustomField(attrs, et.templateDef, et.schema, op.fromField)) {
                        opRep.insert(QStringLiteral("status"), QStringLiteral("error"));
                        opRep.insert(QStringLiteral("error_code"), QStringLiteral("cannot_rename_field"));
                        addIssue(
                            out.errors,
                            QStringLiteral("cannot_rename_field"),
                            QObject::tr("Field '%1' on entry %2 is reserved or template-defined and cannot be renamed.")
                                .arg(op.fromField, formatUuid(op.entryUuid)),
                            op.expandedOperationIndex,
                            op.authoredOperationIndex,
                            op.entryUuid,
                            op.fromField);
                        out.operationsReport.append(opRep);
                        continue;
                    }

                    if (op.toField.trimmed().isEmpty() || op.toField == op.fromField || !isCustomField(op.toField)) {
                        opRep.insert(QStringLiteral("status"), QStringLiteral("error"));
                        opRep.insert(QStringLiteral("error_code"), QStringLiteral("invalid_destination_field_name"));
                        addIssue(out.errors,
                                 QStringLiteral("invalid_destination_field_name"),
                                 QObject::tr("Destination field name '%1' is invalid or reserved.").arg(op.toField),
                                 op.expandedOperationIndex,
                                 op.authoredOperationIndex,
                                 op.entryUuid,
                                 op.toField);
                        out.operationsReport.append(opRep);
                        continue;
                    }

                    bool isDividerTarget = false;
                    for (const auto& sf : et.schema) {
                        if (sf.type == VaultSession::FieldType::Divider && sf.key == op.toField) {
                            isDividerTarget = true;
                            break;
                        }
                    }
                    if (isDividerTarget) {
                        opRep.insert(QStringLiteral("status"), QStringLiteral("error"));
                        opRep.insert(QStringLiteral("error_code"), QStringLiteral("destination_is_template_divider"));
                        addIssue(out.errors,
                                 QStringLiteral("destination_is_template_divider"),
                                 QObject::tr("Destination field '%1' conflicts with a template divider key.")
                                     .arg(op.toField),
                                 op.expandedOperationIndex,
                                 op.authoredOperationIndex,
                                 op.entryUuid,
                                 op.toField);
                        out.operationsReport.append(opRep);
                        continue;
                    }

                    if (attrs->hasKey(op.toField)) {
                        opRep.insert(QStringLiteral("status"), QStringLiteral("error"));
                        opRep.insert(QStringLiteral("error_code"), QStringLiteral("field_collision"));
                        addIssue(out.errors,
                                 QStringLiteral("field_collision"),
                                 QObject::tr("Destination field '%1' already exists on entry %2.")
                                     .arg(op.toField, formatUuid(op.entryUuid)),
                                 op.expandedOperationIndex,
                                 op.authoredOperationIndex,
                                 op.entryUuid,
                                 op.toField);
                        out.operationsReport.append(opRep);
                        continue;
                    }

                    if (entryReferencesCustomField(*liveEntry, op.fromField)) {
                        opRep.insert(QStringLiteral("status"), QStringLiteral("error"));
                        opRep.insert(QStringLiteral("error_code"), QStringLiteral("placeholder_reference_broken"));
                        addIssue(out.errors,
                                 QStringLiteral("placeholder_reference_broken"),
                                 QObject::tr("Renaming '%1' would break an '{S:%1}' placeholder reference on entry %2.")
                                     .arg(op.fromField, formatUuid(op.entryUuid)),
                                 op.expandedOperationIndex,
                                 op.authoredOperationIndex,
                                 op.entryUuid,
                                 op.fromField);
                        out.operationsReport.append(opRep);
                        continue;
                    }

                    const bool isProt = attrs->isProtected(op.fromField);
                    QStringList orderedKeys =
                        orderedCustomFields(attrs->customKeys(), liveEntry->customData()->value(CustomFieldOrderKey));
                    VaultSession::EntryEdit edit;
                    edit.rememberCustomFieldOrder = liveEntry->customData()->contains(CustomFieldOrderKey);
                    for (const QString& key : orderedKeys) {
                        if (!isCustomField(key)) {
                            continue;
                        }
                        if (key == op.fromField) {
                            edit.customFields.append({op.fromField, op.toField, std::nullopt, isProt});
                        } else {
                            edit.customFields.append({key, key, std::nullopt, attrs->isProtected(key)});
                        }
                    }

                    QString updateErr;
                    if (!session.updateEntry(liveEntry->uuid(), edit, &updateErr)) {
                        opRep.insert(QStringLiteral("status"), QStringLiteral("error"));
                        opRep.insert(QStringLiteral("error_code"), QStringLiteral("rename_failed"));
                        addIssue(out.errors,
                                 QStringLiteral("rename_failed"),
                                 updateErr,
                                 op.expandedOperationIndex,
                                 op.authoredOperationIndex,
                                 op.entryUuid,
                                 op.fromField);
                        out.operationsReport.append(opRep);
                        continue;
                    }

                    opRep.insert(QStringLiteral("status"), QStringLiteral("ok"));
                    opRep.insert(QStringLiteral("applied"), true);
                    opRep.insert(QStringLiteral("protected"), isProt);
                    ++renameCount;
                    out.operationsReport.append(opRep);
                    continue;
                }

                // recreate_entry
                opRep.insert(QStringLiteral("op"), QStringLiteral("recreate_entry"));
                opRep.insert(QStringLiteral("target_template_uuid"), op.targetTemplateId);
                if (!op.mappingPresetName.isEmpty()) {
                    opRep.insert(QStringLiteral("mapping_preset"), op.mappingPresetName);
                }

                const QStringList blockers = collectRecreateBlockers(initialIdx, *liveEntry, status);
                if (!blockers.isEmpty()) {
                    opRep.insert(QStringLiteral("status"), QStringLiteral("error"));
                    opRep.insert(QStringLiteral("error_code"), blockers.first());
                    for (const QString& bl : blockers) {
                        addIssue(out.errors,
                                 bl,
                                 QObject::tr("Entry %1 has incompatible integration/reference blocker '%2'.")
                                     .arg(formatUuid(op.entryUuid), bl),
                                 op.expandedOperationIndex,
                                 op.authoredOperationIndex,
                                 op.entryUuid);
                    }
                    out.operationsReport.append(opRep);
                    continue;
                }

                ResolvedTargetTemplate resolvedTmpl;
                QString tmplErrCode;
                QString tmplErrMsg;
                if (!resolveTargetTemplateForBatch(session,
                                                   *workingDb,
                                                   initialIdx.archiveGroup,
                                                   op.targetTemplateId,
                                                   materializedBuiltins,
                                                   resolvedTmpl,
                                                   tmplErrCode,
                                                   tmplErrMsg)) {
                    opRep.insert(QStringLiteral("status"), QStringLiteral("error"));
                    opRep.insert(QStringLiteral("error_code"), tmplErrCode);
                    addIssue(out.errors,
                             tmplErrCode,
                             tmplErrMsg,
                             op.expandedOperationIndex,
                             op.authoredOperationIndex,
                             op.entryUuid);
                    out.operationsReport.append(opRep);
                    continue;
                }

                // Materialize built-in template on demand once per batch if not already materialized
                QUuid effectiveTemplateUuid = resolvedTmpl.existingEntryUuid;
                if (effectiveTemplateUuid.isNull() && resolvedTmpl.isBuiltin) {
                    QString matErr;
                    effectiveTemplateUuid = session.materializeBuiltInTemplate(resolvedTmpl.builtinId, &matErr);
                    if (effectiveTemplateUuid.isNull()) {
                        opRep.insert(QStringLiteral("status"), QStringLiteral("error"));
                        opRep.insert(QStringLiteral("error_code"), QStringLiteral("template_materialization_failed"));
                        addIssue(out.errors,
                                 QStringLiteral("template_materialization_failed"),
                                 matErr,
                                 op.expandedOperationIndex,
                                 op.authoredOperationIndex,
                                 op.entryUuid);
                        out.operationsReport.append(opRep);
                        continue;
                    }
                    materializedBuiltins.insert(resolvedTmpl.builtinId, effectiveTemplateUuid);
                    resolvedTmpl.existingEntryUuid = effectiveTemplateUuid;
                }

                ExpectedRecreateState expectedState;
                QString expErrCode;
                QString expErrMsg;
                if (!computeExpectedRecreateState(*liveEntry,
                                                  *workingDb->metadata(),
                                                  *workingDb->metadata(),
                                                  resolvedTmpl,
                                                  effectiveTemplateUuid,
                                                  op,
                                                  expectedState,
                                                  expErrCode,
                                                  expErrMsg)) {
                    opRep.insert(QStringLiteral("status"), QStringLiteral("error"));
                    opRep.insert(QStringLiteral("error_code"), expErrCode);
                    addIssue(out.errors,
                             expErrCode,
                             expErrMsg,
                             op.expandedOperationIndex,
                             op.authoredOperationIndex,
                             op.entryUuid);
                    out.operationsReport.append(opRep);
                    continue;
                }

                // Build EntryEdit matching EntryEditorWidget/VaultSession semantics
                const Group* origGroup = liveEntry->group();
                if (!origGroup) {
                    addIssue(out.errors,
                             QStringLiteral("missing_group"),
                             QObject::tr("Entry %1 has no group.").arg(formatUuid(op.entryUuid)),
                             op.expandedOperationIndex,
                             op.authoredOperationIndex,
                             op.entryUuid);
                    continue;
                }

                VaultSession::EntryEdit edit;
                edit.templateId = formatUuidHex(effectiveTemplateUuid);

                for (const QString& stdKey : EntryAttributes::DefaultAttributes) {
                    edit.standardFields.insert(stdKey, expectedState.expectedAttributes.value(stdKey).first);
                }

                // Order custom fields: template schema custom fields in position order, then preserved/extra in
                // original order
                QSet<QString> handledCustom;
                QJsonArray appliedMappingsJson;
                QJsonArray skippedOptJson;
                QJsonArray preservedStdJson;
                QJsonArray preservedCustomJson;
                QJsonArray populatedDefaultsJson;

                QSet<QString> mappedSourcesSet;
                QSet<QString> mappedDestsSet;
                const EntryAttributes* origAttrs = liveEntry->attributes();
                for (const auto& m : op.fieldMappings) {
                    if (origAttrs->hasKey(m.source)) {
                        mappedSourcesSet.insert(m.source);
                        mappedDestsSet.insert(m.destination);
                        QJsonObject mo;
                        mo.insert(QStringLiteral("source"), m.source);
                        mo.insert(QStringLiteral("destination"), m.destination);
                        mo.insert(QStringLiteral("protected"),
                                  expectedState.expectedAttributes.value(m.destination).second);
                        appliedMappingsJson.append(mo);
                    } else if (m.optional) {
                        skippedOptJson.append(m.source);
                    }
                }
                for (const QString& stdKey : EntryAttributes::DefaultAttributes) {
                    if (!mappedSourcesSet.contains(stdKey) && !origAttrs->value(stdKey).isEmpty()) {
                        preservedStdJson.append(stdKey);
                    }
                }

                for (const auto& sf : resolvedTmpl.schema) {
                    if (!sf.custom || sf.type == VaultSession::FieldType::Divider) {
                        continue;
                    }
                    if (expectedState.expectedAttributes.contains(sf.key) && !handledCustom.contains(sf.key)) {
                        const auto& pair = expectedState.expectedAttributes.value(sf.key);
                        edit.customFields.append({std::nullopt, sf.key, pair.first, pair.second});
                        handledCustom.insert(sf.key);
                        if (!mappedDestsSet.contains(sf.key) && !origAttrs->hasKey(sf.key)
                            && !sf.defaultValue.isEmpty()) {
                            populatedDefaultsJson.append(sf.key);
                        }
                    }
                }

                QStringList origCustomOrdered =
                    orderedCustomFields(origAttrs->customKeys(), liveEntry->customData()->value(CustomFieldOrderKey));
                for (const QString& k : origCustomOrdered) {
                    if (!isCustomField(k) || mappedSourcesSet.contains(k) || handledCustom.contains(k)) {
                        continue;
                    }
                    const auto& pair = expectedState.expectedAttributes.value(k);
                    edit.customFields.append({std::nullopt, k, pair.first, pair.second});
                    handledCustom.insert(k);
                    preservedCustomJson.append(k);
                }

                // Any mapped custom destinations not in template schema
                for (const auto& m : op.fieldMappings) {
                    if (!EntryAttributes::isDefaultAttribute(m.destination) && origAttrs->hasKey(m.source)
                        && !handledCustom.contains(m.destination)) {
                        const auto& pair = expectedState.expectedAttributes.value(m.destination);
                        edit.customFields.append({std::nullopt, m.destination, pair.first, pair.second});
                        handledCustom.insert(m.destination);
                    }
                }

                // Also track preserved custom fields that landed inside template schema slots
                for (const QString& k : origCustomOrdered) {
                    if (isCustomField(k) && !mappedSourcesSet.contains(k) && !preservedCustomJson.contains(k)
                        && !mappedDestsSet.contains(k)) {
                        preservedCustomJson.append(k);
                    }
                }

                edit.rememberCustomFieldOrder =
                    liveEntry->customData()->contains(CustomFieldOrderKey) || !edit.customFields.isEmpty();
                edit.tags = liveEntry->tagList();
                for (const QString& attKey : liveEntry->attachments()->keys()) {
                    edit.attachmentsToAdd.insert(attKey, liveEntry->attachments()->value(attKey));
                }
                edit.expires = liveEntry->timeInfo().expires();
                if (liveEntry->timeInfo().expires()) {
                    edit.expiryTime = liveEntry->timeInfo().expiryTime().toUTC();
                }
                edit.autoTypeEnabled = liveEntry->autoTypeEnabled();
                edit.defaultAutoTypeSequence = liveEntry->defaultAutoTypeSequence();
                edit.updateAutoTypeAssociations = true;
                for (const auto& assoc : liveEntry->autoTypeAssociations()->getAll()) {
                    edit.autoTypeAssociations.append({assoc.window, assoc.sequence});
                }
                if (!liveEntry->iconUuid().isNull()) {
                    edit.iconUuid = liveEntry->iconUuid();
                } else if (liveEntry->iconNumber() != Entry::DefaultIconNumber) {
                    edit.iconNumber = liveEntry->iconNumber();
                }

                QString createErr;
                const QUuid repUuid = session.createEntry(origGroup->uuid(), edit, &createErr);
                if (repUuid.isNull() || repUuid == liveEntry->uuid()) {
                    opRep.insert(QStringLiteral("status"), QStringLiteral("error"));
                    opRep.insert(QStringLiteral("error_code"), QStringLiteral("replacement_creation_failed"));
                    addIssue(out.errors,
                             QStringLiteral("replacement_creation_failed"),
                             createErr.isEmpty() ? QObject::tr("Failed to create replacement entry.") : createErr,
                             op.expandedOperationIndex,
                             op.authoredOperationIndex,
                             op.entryUuid);
                    out.operationsReport.append(opRep);
                    continue;
                }

                Entry* rep = workingDb->rootGroup()->findEntryByUuid(repUuid);
                if (!rep) {
                    addIssue(out.errors,
                             QStringLiteral("replacement_creation_failed"),
                             QObject::tr("Created replacement entry could not be located."),
                             op.expandedOperationIndex,
                             op.authoredOperationIndex,
                             op.entryUuid);
                    continue;
                }

                // Transfer remaining low-level Entry fields & history without generating spurious history entries
                rep->setUpdateTimeinfo(false);
                if (!liveEntry->foregroundColor().isEmpty()) {
                    rep->setForegroundColor(liveEntry->foregroundColor());
                }
                if (!liveEntry->backgroundColor().isEmpty()) {
                    rep->setBackgroundColor(liveEntry->backgroundColor());
                }
                if (!liveEntry->overrideUrl().isEmpty()) {
                    rep->setOverrideUrl(liveEntry->overrideUrl());
                }
                rep->setAutoTypeObfuscation(liveEntry->autoTypeObfuscation());
                rep->setExcludeFromReports(liveEntry->excludeFromReports());

                // Enforce expected standard attribute per-entry protection flags
                for (const QString& stdKey : EntryAttributes::DefaultAttributes) {
                    const bool expProt = expectedState.expectedAttributes.value(stdKey).second;
                    if (rep->attributes()->isProtected(stdKey) != expProt) {
                        rep->attributes()->set(stdKey, rep->attributes()->value(stdKey), expProt);
                    }
                }

                // Transfer TOTP, KP2A_URL*, and _EXEC_CMD attributes preserving exact values & protection
                for (const QString& attrKey : origAttrs->keys()) {
                    if (isTotpAttribute(attrKey) || isAdditionalUrlAttribute(attrKey)
                        || attrKey == EntryAttributes::RememberCmdExecAttr) {
                        rep->attributes()->set(attrKey, origAttrs->value(attrKey), origAttrs->isProtected(attrKey));
                    }
                }

                // Transfer user/browser CustomData keys
                if (liveEntry->customData()) {
                    for (const QString& cdKey : liveEntry->customData()->keys()) {
                        if (cdKey != CustomFieldOrderKey && cdKey != CustomData::LastModified
                            && cdKey != CustomData::RandomSlug) {
                            rep->customData()->set(cdKey, liveEntry->customData()->item(cdKey));
                        }
                    }
                }

                // Clone full history items with updated entry UUID (required by KdbxXmlReader)
                for (const Entry* histItem : liveEntry->historyItems()) {
                    if (!histItem) {
                        continue;
                    }
                    Entry* histClone = histItem->clone(Entry::CloneNoFlags);
                    histClone->setUpdateTimeinfo(false);
                    histClone->setUuid(repUuid);
                    histClone->setUpdateTimeinfo(true);
                    rep->addHistoryItem(histClone);
                }
                rep->setUpdateTimeinfo(true);

                // Ensure archive folder mirroring original hierarchy and move original entry
                const QString origGroupPath = initialIdx.groupPathByPtr.value(origGroup, QStringLiteral("/"));
                const QUuid origGroupUuid = origGroup->uuid();
                QStringList relPath;
                QUuid archiveGroupUuid;
                if (archiveTargetCache.contains(origGroupUuid)) {
                    const auto cached = archiveTargetCache.value(origGroupUuid);
                    relPath = cached.first;
                    archiveGroupUuid = cached.second;
                } else {
                    relPath = relativeGroupPathNames(*workingDb, origGroup);
                    QString archErr;
                    if (!ensureArchiveTargetGroup(session, *workingDb, relPath, archiveGroupUuid, &archErr)) {
                        delete rep;
                        opRep.insert(QStringLiteral("status"), QStringLiteral("error"));
                        opRep.insert(QStringLiteral("error_code"), QStringLiteral("archive_creation_failed"));
                        addIssue(out.errors,
                                 QStringLiteral("archive_creation_failed"),
                                 archErr,
                                 op.expandedOperationIndex,
                                 op.authoredOperationIndex,
                                 op.entryUuid);
                        out.operationsReport.append(opRep);
                        continue;
                    }
                    archiveTargetCache.insert(origGroupUuid, qMakePair(relPath, archiveGroupUuid));
                }

                const TimeInfo origTimeInfo = liveEntry->timeInfo();
                QString moveErr;
                if (!session.moveEntry(liveEntry->uuid(), archiveGroupUuid, &moveErr)) {
                    delete rep;
                    opRep.insert(QStringLiteral("status"), QStringLiteral("error"));
                    opRep.insert(QStringLiteral("error_code"), QStringLiteral("archive_move_failed"));
                    addIssue(out.errors,
                             QStringLiteral("archive_move_failed"),
                             moveErr,
                             op.expandedOperationIndex,
                             op.authoredOperationIndex,
                             op.entryUuid);
                    out.operationsReport.append(opRep);
                    continue;
                }
                TimeInfo preservedTime = origTimeInfo;
                preservedTime.setLocationChanged(liveEntry->timeInfo().locationChanged());
                liveEntry->setUpdateTimeinfo(false);
                liveEntry->setTimeInfo(preservedTime);
                liveEntry->setUpdateTimeinfo(true);

                const QString archivePath = archivePathString(relPath);
                opRep.insert(QStringLiteral("status"), QStringLiteral("ok"));
                opRep.insert(QStringLiteral("original_entry_uuid"), formatUuid(liveEntry->uuid()));
                opRep.insert(QStringLiteral("replacement_entry_uuid"), formatUuid(repUuid));
                opRep.insert(QStringLiteral("resolved_template_uuid"), formatUuid(effectiveTemplateUuid));
                opRep.insert(QStringLiteral("target_template_name"), resolvedTmpl.name);
                opRep.insert(QStringLiteral("original_group_uuid"), formatUuid(origGroupUuid));
                opRep.insert(QStringLiteral("original_group_path"), origGroupPath);
                opRep.insert(QStringLiteral("archive_group_uuid"), formatUuid(archiveGroupUuid));
                opRep.insert(QStringLiteral("archive_group_path"), archivePath);
                opRep.insert(QStringLiteral("applied_mappings"), appliedMappingsJson);
                opRep.insert(QStringLiteral("skipped_optional_mappings"), skippedOptJson);
                opRep.insert(QStringLiteral("preserved_unmapped_standard_fields"), preservedStdJson);
                opRep.insert(QStringLiteral("preserved_unmapped_custom_fields"), preservedCustomJson);
                opRep.insert(QStringLiteral("populated_template_defaults"), populatedDefaultsJson);
                opRep.insert(QStringLiteral("preserved_attachment_count"), liveEntry->attachments()->keys().size());
                opRep.insert(QStringLiteral("preserved_history_count"), liveEntry->historyItems().size());
                opRep.insert(QStringLiteral("preserved_totp"), liveEntry->hasTotp());
                out.operationsReport.append(opRep);

                QJsonObject mappingObj;
                mappingObj.insert(QStringLiteral("original_entry_uuid"), formatUuid(liveEntry->uuid()));
                mappingObj.insert(QStringLiteral("replacement_entry_uuid"), formatUuid(repUuid));
                mappingObj.insert(QStringLiteral("target_template_uuid"), formatUuid(effectiveTemplateUuid));
                mappingObj.insert(QStringLiteral("target_template_name"), resolvedTmpl.name);
                mappingObj.insert(QStringLiteral("original_group_uuid"), formatUuid(origGroupUuid));
                mappingObj.insert(QStringLiteral("original_group_path"), origGroupPath);
                mappingObj.insert(QStringLiteral("archive_group_uuid"), formatUuid(archiveGroupUuid));
                mappingObj.insert(QStringLiteral("archive_group_path"), archivePath);
                out.uuidMappings.append(mappingObj);
                ++recreateCount;
            }

            if (out.errors.isEmpty()) {
                QJsonArray appliedPlansArr;
                for (const QString& prevId : appliedPlansFromMetadata(workingDb->metadata())) {
                    appliedPlansArr.append(prevId);
                }
                appliedPlansArr.append(plan.planId);
                workingDb->metadata()->customData()->set(
                    QLatin1String(AppliedPlansCustomDataKey),
                    QString::fromUtf8(QJsonDocument(appliedPlansArr).toJson(QJsonDocument::Compact)));
            }

            out.outputFingerprint = computeDatabaseFingerprint(*workingDb);
            out.ok = out.errors.isEmpty();

            QJsonObject sum;
            sum.insert(QStringLiteral("authored_operations"), plan.authoredOperationCount);
            sum.insert(QStringLiteral("expanded_operations"), plan.operations.size());
            sum.insert(QStringLiteral("rename_field_applied"), renameCount);
            sum.insert(QStringLiteral("recreate_entry_applied"), recreateCount);
            sum.insert(QStringLiteral("skip_count"), skipCount);
            sum.insert(QStringLiteral("noop_optional_count"), noopCount);
            sum.insert(QStringLiteral("error_count"), out.errors.size());
            sum.insert(QStringLiteral("warning_count"), out.warnings.size());
            out.summary = sum;
            return out;
        }
    } // namespace

    bool readJsonObjectFile(const QString& filePath, QJsonObject& outObj, QString* error)
    {
        QFile file(filePath);
        if (!file.open(QIODevice::ReadOnly)) {
            if (error) {
                *error = QObject::tr("Failed to open JSON file %1: %2").arg(filePath, file.errorString());
            }
            return false;
        }
        QJsonParseError jerr;
        const QJsonDocument doc = QJsonDocument::fromJson(file.readAll(), &jerr);
        if (jerr.error != QJsonParseError::NoError || !doc.isObject()) {
            if (error) {
                *error = QObject::tr("Invalid JSON object in %1: %2").arg(filePath, jerr.errorString());
            }
            return false;
        }
        outObj = doc.object();
        return true;
    }

    bool parseMigrationPlanJson(const QJsonObject& root, MigrationPlan& outPlan, QList<ValidationIssue>& outErrors)
    {
        outPlan = MigrationPlan{};
        outErrors.clear();

        static const QSet<QString> topAllowed{QStringLiteral("schema_version"),
                                              QStringLiteral("plan_id"),
                                              QStringLiteral("source_fingerprint"),
                                              QStringLiteral("description"),
                                              QStringLiteral("mapping_presets"),
                                              QStringLiteral("operations")};
        QStringList extraTop;
        if (!hasOnlyAllowedKeys(root, topAllowed, extraTop)) {
            for (const QString& k : extraTop) {
                addIssue(outErrors,
                         QStringLiteral("unexpected_plan_property"),
                         QObject::tr("Unexpected top-level plan property '%1'.").arg(k),
                         -1,
                         -1,
                         {},
                         k);
            }
        }

        const QJsonValue svVal = root.value(QStringLiteral("schema_version"));
        if (!svVal.isDouble() || std::floor(svVal.toDouble()) != svVal.toDouble()
            || static_cast<int>(svVal.toDouble()) != SchemaVersion) {
            addIssue(outErrors,
                     QStringLiteral("invalid_schema_version"),
                     QObject::tr("Plan schema_version must equal %1.").arg(SchemaVersion));
        }

        const QJsonValue pidVal = root.value(QStringLiteral("plan_id"));
        if (!pidVal.isString() || !isValidPlanId(pidVal.toString())) {
            addIssue(outErrors,
                     QStringLiteral("invalid_plan_id"),
                     QObject::tr("plan_id must match ^[A-Za-z0-9._:-]{1,128}$."));
        } else {
            outPlan.planId = pidVal.toString();
        }

        const QJsonValue fpVal = root.value(QStringLiteral("source_fingerprint"));
        if (!fpVal.isString() || !isValidFingerprint(fpVal.toString())) {
            addIssue(outErrors,
                     QStringLiteral("invalid_source_fingerprint"),
                     QObject::tr("source_fingerprint must be formatted as 'sha256:<64-lowercase-hex>'."));
        } else {
            outPlan.sourceFingerprint = fpVal.toString();
        }

        if (root.contains(QStringLiteral("description"))) {
            if (!root.value(QStringLiteral("description")).isString()) {
                addIssue(outErrors,
                         QStringLiteral("invalid_plan_description"),
                         QObject::tr("Plan description must be a string."));
            } else {
                outPlan.description = root.value(QStringLiteral("description")).toString();
            }
        }

        // Parse optional reusable mapping_presets
        if (root.contains(QStringLiteral("mapping_presets"))) {
            const QJsonValue presetsVal = root.value(QStringLiteral("mapping_presets"));
            if (!presetsVal.isObject()) {
                addIssue(outErrors,
                         QStringLiteral("invalid_mapping_presets"),
                         QObject::tr("mapping_presets must be a JSON object."));
            } else {
                const QJsonObject presetsObj = presetsVal.toObject();
                for (auto it = presetsObj.constBegin(); it != presetsObj.constEnd(); ++it) {
                    const QString presetName = it.key();
                    if (presetName.trimmed().isEmpty() || !it.value().isObject()) {
                        addIssue(outErrors,
                                 QStringLiteral("invalid_mapping_preset"),
                                 QObject::tr("Preset '%1' must be a JSON object.").arg(presetName));
                        continue;
                    }
                    const QJsonObject pObj = it.value().toObject();
                    static const QSet<QString> pAllowed{QStringLiteral("field_mappings"),
                                                        QStringLiteral("target_template_uuid"),
                                                        QStringLiteral("description")};
                    QStringList pExtra;
                    if (!hasOnlyAllowedKeys(pObj, pAllowed, pExtra)) {
                        addIssue(outErrors,
                                 QStringLiteral("unexpected_plan_property"),
                                 QObject::tr("Unexpected property '%1' in mapping_presets['%2'].")
                                     .arg(pExtra.first(), presetName),
                                 -1,
                                 -1,
                                 {},
                                 pExtra.first());
                        continue;
                    }
                    MappingPreset preset;
                    preset.name = presetName;
                    if (pObj.contains(QStringLiteral("target_template_uuid"))) {
                        const auto ttv = pObj.value(QStringLiteral("target_template_uuid"));
                        if (!ttv.isString() || ttv.toString().trimmed().isEmpty()) {
                            addIssue(outErrors,
                                     QStringLiteral("invalid_target_template"),
                                     QObject::tr("Preset '%1' target_template_uuid must be a non-empty string.")
                                         .arg(presetName));
                            continue;
                        }
                        preset.targetTemplateId = ttv.toString().trimmed();
                    }
                    if (pObj.contains(QStringLiteral("description"))) {
                        if (!pObj.value(QStringLiteral("description")).isString()) {
                            addIssue(outErrors,
                                     QStringLiteral("invalid_mapping_preset"),
                                     QObject::tr("Preset '%1' description must be a string.").arg(presetName));
                            continue;
                        }
                        preset.description = pObj.value(QStringLiteral("description")).toString();
                    }
                    const QJsonValue fmVal = pObj.value(QStringLiteral("field_mappings"));
                    if (!fmVal.isArray() || fmVal.toArray().isEmpty()) {
                        addIssue(
                            outErrors,
                            QStringLiteral("invalid_mapping_preset"),
                            QObject::tr("Preset '%1' must have a non-empty 'field_mappings' array.").arg(presetName));
                        continue;
                    }
                    QSet<QString> seenSrc;
                    QSet<QString> seenDst;
                    bool okPreset = true;
                    for (const auto& item : fmVal.toArray()) {
                        FieldMapping fm;
                        if (!parseMappingItem(
                                item, fm, outErrors, -1, QObject::tr("mapping_presets['%1']").arg(presetName))) {
                            okPreset = false;
                            continue;
                        }
                        if (seenSrc.contains(fm.source)) {
                            addIssue(outErrors,
                                     QStringLiteral("duplicate_mapping_source"),
                                     QObject::tr("Duplicate source '%1' in mapping_presets['%2'].")
                                         .arg(fm.source, presetName));
                            okPreset = false;
                        }
                        if (seenDst.contains(fm.destination)) {
                            addIssue(outErrors,
                                     QStringLiteral("duplicate_mapping_destination"),
                                     QObject::tr("Duplicate destination '%1' in mapping_presets['%2'].")
                                         .arg(fm.destination, presetName));
                            okPreset = false;
                        }
                        seenSrc.insert(fm.source);
                        seenDst.insert(fm.destination);
                        preset.fieldMappings.append(fm);
                    }
                    if (okPreset) {
                        outPlan.mappingPresets.insert(presetName, preset);
                    }
                }
            }
        }

        if (!root.contains(QStringLiteral("operations")) || !root.value(QStringLiteral("operations")).isArray()) {
            addIssue(outErrors,
                     QStringLiteral("invalid_operations_list"),
                     QObject::tr("Plan must contain an 'operations' JSON array."));
            return false;
        }

        const QJsonArray opsArr = root.value(QStringLiteral("operations")).toArray();
        outPlan.authoredOperationCount = opsArr.size();

        for (int authoredIdx = 0; authoredIdx < opsArr.size(); ++authoredIdx) {
            const QJsonValue opVal = opsArr.at(authoredIdx);
            if (!opVal.isObject()) {
                addIssue(outErrors,
                         QStringLiteral("invalid_operation_object"),
                         QObject::tr("Operation %1 must be a JSON object.").arg(authoredIdx),
                         -1,
                         authoredIdx);
                continue;
            }
            const QJsonObject opObj = opVal.toObject();
            const QJsonValue opTypeVal = opObj.value(QStringLiteral("op"));
            if (!opTypeVal.isString()) {
                addIssue(outErrors,
                         QStringLiteral("unsupported_operation_type"),
                         QObject::tr("Operation %1 missing string 'op' field.").arg(authoredIdx),
                         -1,
                         authoredIdx);
                continue;
            }
            const QString opTypeStr = opTypeVal.toString();

            // Target entry UUID(s)
            const bool hasSingle = opObj.contains(QStringLiteral("entry_uuid"));
            const bool hasMulti = opObj.contains(QStringLiteral("entry_uuids"));
            if (hasSingle == hasMulti) {
                addIssue(outErrors,
                         QStringLiteral("invalid_entry_targeting"),
                         QObject::tr("Operation %1 must specify exactly one of 'entry_uuid' or 'entry_uuids'.")
                             .arg(authoredIdx),
                         -1,
                         authoredIdx);
                continue;
            }

            QList<QUuid> targetUuids;
            bool uuidListOk = true;
            if (hasSingle) {
                const QJsonValue uv = opObj.value(QStringLiteral("entry_uuid"));
                const QUuid u = uv.isString() ? parseUuidFlexible(uv.toString()) : QUuid();
                if (u.isNull()) {
                    addIssue(outErrors,
                             QStringLiteral("invalid_entry_uuid"),
                             QObject::tr("Operation %1 has invalid 'entry_uuid'.").arg(authoredIdx),
                             -1,
                             authoredIdx);
                    uuidListOk = false;
                } else {
                    targetUuids.append(u);
                }
            } else {
                const QJsonValue uvArr = opObj.value(QStringLiteral("entry_uuids"));
                if (!uvArr.isArray() || uvArr.toArray().isEmpty()) {
                    addIssue(outErrors,
                             QStringLiteral("invalid_entry_targeting"),
                             QObject::tr("Operation %1 'entry_uuids' must be a non-empty array.").arg(authoredIdx),
                             -1,
                             authoredIdx);
                    uuidListOk = false;
                } else {
                    QSet<QUuid> seenInOp;
                    for (const auto& item : uvArr.toArray()) {
                        const QUuid u = item.isString() ? parseUuidFlexible(item.toString()) : QUuid();
                        if (u.isNull()) {
                            addIssue(outErrors,
                                     QStringLiteral("invalid_entry_uuid"),
                                     QObject::tr("Operation %1 contains invalid entry UUID in 'entry_uuids'.")
                                         .arg(authoredIdx),
                                     -1,
                                     authoredIdx);
                            uuidListOk = false;
                            continue;
                        }
                        if (seenInOp.contains(u)) {
                            addIssue(outErrors,
                                     QStringLiteral("duplicate_entry_in_operation"),
                                     QObject::tr("Operation %1 lists duplicate entry UUID %2.")
                                         .arg(authoredIdx)
                                         .arg(formatUuid(u)),
                                     -1,
                                     authoredIdx,
                                     u);
                            uuidListOk = false;
                            continue;
                        }
                        seenInOp.insert(u);
                        targetUuids.append(u);
                    }
                }
            }
            if (!uuidListOk) {
                continue;
            }

            if (opTypeStr == QLatin1String("rename_field")) {
                static const QSet<QString> allowed{QStringLiteral("op"),
                                                   QStringLiteral("entry_uuid"),
                                                   QStringLiteral("entry_uuids"),
                                                   QStringLiteral("from_field"),
                                                   QStringLiteral("to_field"),
                                                   QStringLiteral("optional"),
                                                   QStringLiteral("renames")};
                QStringList extra;
                if (!hasOnlyAllowedKeys(opObj, allowed, extra)) {
                    addIssue(outErrors,
                             QStringLiteral("unexpected_plan_property"),
                             QObject::tr("Unexpected property '%1' in rename_field operation %2.")
                                 .arg(extra.first())
                                 .arg(authoredIdx),
                             -1,
                             authoredIdx,
                             {},
                             extra.first());
                    continue;
                }

                const bool hasSinglePair = opObj.contains(QStringLiteral("from_field"))
                                           || opObj.contains(QStringLiteral("to_field"))
                                           || opObj.contains(QStringLiteral("optional"));
                const bool hasRenames = opObj.contains(QStringLiteral("renames"));
                if (hasSinglePair == hasRenames) {
                    addIssue(outErrors,
                             QStringLiteral("invalid_rename_spec"),
                             QObject::tr(
                                 "rename_field operation %1 must specify either 'from_field'/'to_field' or 'renames'.")
                                 .arg(authoredIdx),
                             -1,
                             authoredIdx);
                    continue;
                }

                struct RenameSpec
                {
                    QString from;
                    QString to;
                    bool optional = false;
                };
                QList<RenameSpec> specs;
                bool specsOk = true;
                if (hasSinglePair) {
                    const auto fVal = opObj.value(QStringLiteral("from_field"));
                    const auto tVal = opObj.value(QStringLiteral("to_field"));
                    if (!fVal.isString() || fVal.toString().isEmpty() || !tVal.isString()
                        || tVal.toString().trimmed().isEmpty()) {
                        addIssue(outErrors,
                                 QStringLiteral("invalid_rename_spec"),
                                 QObject::tr(
                                     "rename_field operation %1 requires non-empty string 'from_field' and 'to_field'.")
                                     .arg(authoredIdx),
                                 -1,
                                 authoredIdx);
                        specsOk = false;
                    } else {
                        bool opt = false;
                        if (opObj.contains(QStringLiteral("optional"))) {
                            if (!opObj.value(QStringLiteral("optional")).isBool()) {
                                addIssue(outErrors,
                                         QStringLiteral("invalid_rename_spec"),
                                         QObject::tr("'optional' in rename_field operation %1 must be boolean.")
                                             .arg(authoredIdx),
                                         -1,
                                         authoredIdx);
                                specsOk = false;
                            } else {
                                opt = opObj.value(QStringLiteral("optional")).toBool();
                            }
                        }
                        if (specsOk) {
                            specs.append({fVal.toString(), tVal.toString(), opt});
                        }
                    }
                } else {
                    const auto renArr = opObj.value(QStringLiteral("renames"));
                    if (!renArr.isArray() || renArr.toArray().isEmpty()) {
                        addIssue(outErrors,
                                 QStringLiteral("invalid_rename_spec"),
                                 QObject::tr("'renames' in operation %1 must be a non-empty array.").arg(authoredIdx),
                                 -1,
                                 authoredIdx);
                        specsOk = false;
                    } else {
                        static const QSet<QString> rAllowed{
                            QStringLiteral("from_field"), QStringLiteral("to_field"), QStringLiteral("optional")};
                        for (const auto& rItem : renArr.toArray()) {
                            if (!rItem.isObject()) {
                                addIssue(outErrors,
                                         QStringLiteral("invalid_rename_spec"),
                                         QObject::tr("Each element in 'renames' must be an object."),
                                         -1,
                                         authoredIdx);
                                specsOk = false;
                                continue;
                            }
                            const QJsonObject ro = rItem.toObject();
                            QStringList rExtra;
                            if (!hasOnlyAllowedKeys(ro, rAllowed, rExtra)) {
                                addIssue(outErrors,
                                         QStringLiteral("unexpected_plan_property"),
                                         QObject::tr("Unexpected property '%1' in 'renames' item.").arg(rExtra.first()),
                                         -1,
                                         authoredIdx,
                                         {},
                                         rExtra.first());
                                specsOk = false;
                                continue;
                            }
                            const auto fVal = ro.value(QStringLiteral("from_field"));
                            const auto tVal = ro.value(QStringLiteral("to_field"));
                            if (!fVal.isString() || fVal.toString().isEmpty() || !tVal.isString()
                                || tVal.toString().trimmed().isEmpty()) {
                                addIssue(
                                    outErrors,
                                    QStringLiteral("invalid_rename_spec"),
                                    QObject::tr("Each rename item requires non-empty 'from_field' and 'to_field'."),
                                    -1,
                                    authoredIdx);
                                specsOk = false;
                                continue;
                            }
                            bool opt = false;
                            if (ro.contains(QStringLiteral("optional"))) {
                                if (!ro.value(QStringLiteral("optional")).isBool()) {
                                    addIssue(outErrors,
                                             QStringLiteral("invalid_rename_spec"),
                                             QObject::tr("'optional' in rename item must be boolean."),
                                             -1,
                                             authoredIdx);
                                    specsOk = false;
                                    continue;
                                }
                                opt = ro.value(QStringLiteral("optional")).toBool();
                            }
                            specs.append({fVal.toString(), tVal.toString(), opt});
                        }
                    }
                }
                if (!specsOk) {
                    continue;
                }

                for (const QUuid& targetUuid : targetUuids) {
                    for (const auto& sp : specs) {
                        MigrationOperation exp;
                        exp.authoredOperationIndex = authoredIdx;
                        exp.expandedOperationIndex = outPlan.operations.size();
                        exp.type = OpType::RenameField;
                        exp.entryUuid = targetUuid;
                        exp.fromField = sp.from;
                        exp.toField = sp.to;
                        exp.optionalRename = sp.optional;
                        outPlan.operations.append(std::move(exp));
                    }
                }
            } else if (opTypeStr == QLatin1String("recreate_entry")) {
                static const QSet<QString> allowed{QStringLiteral("op"),
                                                   QStringLiteral("entry_uuid"),
                                                   QStringLiteral("entry_uuids"),
                                                   QStringLiteral("target_template_uuid"),
                                                   QStringLiteral("field_mappings"),
                                                   QStringLiteral("mapping_preset")};
                QStringList extra;
                if (!hasOnlyAllowedKeys(opObj, allowed, extra)) {
                    addIssue(outErrors,
                             QStringLiteral("unexpected_plan_property"),
                             QObject::tr("Unexpected property '%1' in recreate_entry operation %2.")
                                 .arg(extra.first())
                                 .arg(authoredIdx),
                             -1,
                             authoredIdx,
                             {},
                             extra.first());
                    continue;
                }

                QString presetName;
                MappingPreset presetObj;
                bool hasPreset = false;
                if (opObj.contains(QStringLiteral("mapping_preset"))) {
                    const auto pv = opObj.value(QStringLiteral("mapping_preset"));
                    if (!pv.isString() || !outPlan.mappingPresets.contains(pv.toString())) {
                        addIssue(outErrors,
                                 QStringLiteral("unknown_mapping_preset"),
                                 QObject::tr("Operation %1 references unknown mapping_preset '%2'.")
                                     .arg(authoredIdx)
                                     .arg(pv.toString()),
                                 -1,
                                 authoredIdx);
                        continue;
                    }
                    presetName = pv.toString();
                    presetObj = outPlan.mappingPresets.value(presetName);
                    hasPreset = true;
                }

                QList<FieldMapping> combinedMappings = presetObj.fieldMappings;
                if (opObj.contains(QStringLiteral("field_mappings"))) {
                    const auto fmArrVal = opObj.value(QStringLiteral("field_mappings"));
                    if (!fmArrVal.isArray()) {
                        addIssue(outErrors,
                                 QStringLiteral("invalid_field_mappings"),
                                 QObject::tr("Operation %1 'field_mappings' must be an array.").arg(authoredIdx),
                                 -1,
                                 authoredIdx);
                        continue;
                    }
                    bool fmOk = true;
                    for (const auto& item : fmArrVal.toArray()) {
                        FieldMapping fm;
                        if (!parseMappingItem(item,
                                              fm,
                                              outErrors,
                                              authoredIdx,
                                              QObject::tr("recreate_entry operation %1").arg(authoredIdx))) {
                            fmOk = false;
                            continue;
                        }
                        combinedMappings.append(fm);
                    }
                    if (!fmOk) {
                        continue;
                    }
                } else if (!hasPreset) {
                    addIssue(
                        outErrors,
                        QStringLiteral("missing_field_mappings"),
                        QObject::tr("recreate_entry operation %1 must specify 'field_mappings' or 'mapping_preset'.")
                            .arg(authoredIdx),
                        -1,
                        authoredIdx);
                    continue;
                }

                // Enforce no duplicate sources or destinations across combined mappings
                QSet<QString> seenSrc;
                QSet<QString> seenDst;
                bool dupOk = true;
                for (const auto& fm : combinedMappings) {
                    if (seenSrc.contains(fm.source)) {
                        addIssue(outErrors,
                                 QStringLiteral("duplicate_mapping_source"),
                                 QObject::tr("Duplicate source '%1' in operation %2.").arg(fm.source).arg(authoredIdx),
                                 -1,
                                 authoredIdx,
                                 {},
                                 fm.source);
                        dupOk = false;
                    }
                    if (seenDst.contains(fm.destination)) {
                        addIssue(outErrors,
                                 QStringLiteral("duplicate_mapping_destination"),
                                 QObject::tr("Duplicate destination '%1' in operation %2.")
                                     .arg(fm.destination)
                                     .arg(authoredIdx),
                                 -1,
                                 authoredIdx,
                                 {},
                                 fm.destination);
                        dupOk = false;
                    }
                    seenSrc.insert(fm.source);
                    seenDst.insert(fm.destination);
                }
                if (!dupOk) {
                    continue;
                }

                QString effectiveTemplateId;
                if (opObj.contains(QStringLiteral("target_template_uuid"))) {
                    const auto tv = opObj.value(QStringLiteral("target_template_uuid"));
                    if (!tv.isString() || tv.toString().trimmed().isEmpty()) {
                        addIssue(outErrors,
                                 QStringLiteral("invalid_target_template"),
                                 QObject::tr("Operation %1 target_template_uuid must be a non-empty string.")
                                     .arg(authoredIdx),
                                 -1,
                                 authoredIdx);
                        continue;
                    }
                    effectiveTemplateId = tv.toString().trimmed();
                    if (hasPreset && !presetObj.targetTemplateId.isEmpty()
                        && !templateIdsEquivalent(effectiveTemplateId, presetObj.targetTemplateId)) {
                        addIssue(outErrors,
                                 QStringLiteral("conflicting_target_template"),
                                 QObject::tr("Operation %1 target_template_uuid conflicts with preset '%2'.")
                                     .arg(authoredIdx)
                                     .arg(presetName),
                                 -1,
                                 authoredIdx);
                        continue;
                    }
                } else if (hasPreset && !presetObj.targetTemplateId.isEmpty()) {
                    effectiveTemplateId = presetObj.targetTemplateId;
                } else {
                    addIssue(
                        outErrors,
                        QStringLiteral("missing_target_template"),
                        QObject::tr(
                            "recreate_entry operation %1 must specify 'target_template_uuid' (directly or via preset).")
                            .arg(authoredIdx),
                        -1,
                        authoredIdx);
                    continue;
                }

                for (const QUuid& targetUuid : targetUuids) {
                    MigrationOperation exp;
                    exp.authoredOperationIndex = authoredIdx;
                    exp.expandedOperationIndex = outPlan.operations.size();
                    exp.type = OpType::RecreateEntry;
                    exp.entryUuid = targetUuid;
                    exp.targetTemplateId = effectiveTemplateId;
                    exp.mappingPresetName = presetName;
                    exp.fieldMappings = combinedMappings;
                    outPlan.operations.append(std::move(exp));
                }
            } else if (opTypeStr == QLatin1String("skip")) {
                static const QSet<QString> allowed{QStringLiteral("op"),
                                                   QStringLiteral("entry_uuid"),
                                                   QStringLiteral("entry_uuids"),
                                                   QStringLiteral("reason")};
                QStringList extra;
                if (!hasOnlyAllowedKeys(opObj, allowed, extra)) {
                    addIssue(outErrors,
                             QStringLiteral("unexpected_plan_property"),
                             QObject::tr("Unexpected property '%1' in skip operation %2.")
                                 .arg(extra.first())
                                 .arg(authoredIdx),
                             -1,
                             authoredIdx,
                             {},
                             extra.first());
                    continue;
                }
                QString reason;
                if (opObj.contains(QStringLiteral("reason"))) {
                    if (!opObj.value(QStringLiteral("reason")).isString()) {
                        addIssue(outErrors,
                                 QStringLiteral("invalid_skip_reason"),
                                 QObject::tr("'reason' in skip operation %1 must be a string.").arg(authoredIdx),
                                 -1,
                                 authoredIdx);
                        continue;
                    }
                    reason = opObj.value(QStringLiteral("reason")).toString();
                }

                for (const QUuid& targetUuid : targetUuids) {
                    MigrationOperation exp;
                    exp.authoredOperationIndex = authoredIdx;
                    exp.expandedOperationIndex = outPlan.operations.size();
                    exp.type = OpType::Skip;
                    exp.entryUuid = targetUuid;
                    exp.reason = reason;
                    outPlan.operations.append(std::move(exp));
                }
            } else {
                addIssue(outErrors,
                         QStringLiteral("unsupported_operation_type"),
                         QObject::tr("Unsupported operation type '%1' at index %2.").arg(opTypeStr).arg(authoredIdx),
                         -1,
                         authoredIdx);
            }
        }

        // Enforce per-entry conflict rules across all expanded operations
        QHash<QUuid, QList<const MigrationOperation*>> opsByEntry;
        for (const auto& op : outPlan.operations) {
            opsByEntry[op.entryUuid].append(&op);
        }
        for (auto it = opsByEntry.constBegin(); it != opsByEntry.constEnd(); ++it) {
            const auto& list = it.value();
            if (list.size() > 1) {
                const bool allRenames = std::all_of(list.cbegin(), list.cend(), [](const MigrationOperation* o) {
                    return o->type == OpType::RenameField;
                });
                if (!allRenames) {
                    addIssue(
                        outErrors,
                        QStringLiteral("conflicting_entry_operations"),
                        QObject::tr("Entry %1 is targeted by multiple operations including recreate_entry or skip.")
                            .arg(formatUuid(it.key())),
                        list.last()->expandedOperationIndex,
                        list.last()->authoredOperationIndex,
                        it.key());
                }
            }
        }

        return outErrors.isEmpty();
    }

    bool parseMigrationPlanFile(const QString& planPath,
                                MigrationPlan& outPlan,
                                QList<ValidationIssue>& outErrors,
                                QString* ioError)
    {
        QJsonObject planObj;
        if (!readJsonObjectFile(planPath, planObj, ioError)) {
            return false;
        }
        return parseMigrationPlanJson(planObj, outPlan, outErrors);
    }

    CommandResult previewMigration(const QString& dbPath, const QString& planPath, const UnlockOptions& auth)
    {
        CommandResult res;
        QJsonObject planObj;
        QString ioErr;
        if (!readJsonObjectFile(planPath, planObj, &ioErr)) {
            res.exitCode = 2;
            res.errorMessage = ioErr;
            return res;
        }

        QString err;
        QSharedPointer<const CompositeKey> key;
        if (!buildCompositeKey(dbPath, auth, key, &err)) {
            res.exitCode = 2;
            res.errorMessage = err;
            return res;
        }

        const auto db = openDatabaseWithKey(dbPath, key, &err);
        if (!db) {
            res.exitCode = 2;
            res.errorMessage = err;
            return res;
        }

        return previewMigrationObject(db, planObj);
    }

    CommandResult previewMigrationObject(const QSharedPointer<Database>& sourceDb, const QJsonObject& planJson)
    {
        CommandResult res;
        if (!sourceDb || !sourceDb->rootGroup()) {
            res.exitCode = 2;
            res.errorMessage = QObject::tr("Source database is not initialized.");
            return res;
        }

        MigrationPlan plan;
        QList<ValidationIssue> parseErrors;
        parseMigrationPlanJson(planJson, plan, parseErrors);

        auto workingDb = cloneDatabaseInMemory(*sourceDb);
        BatchExecutionOutput exec = executeBatchOnWorkingDb(workingDb, plan, parseErrors);

        QJsonObject validationObj;
        if (exec.ok) {
            const CommandResult valRes = validateMigrationObjects(sourceDb, workingDb, planJson);
            validationObj = valRes.payload;
            if (valRes.exitCode != 0) {
                exec.ok = false;
                addIssue(exec.errors,
                         QStringLiteral("in_memory_validation_failed"),
                         QObject::tr("In-memory post-preview validation reported inconsistencies."));
            }
        }

        QJsonObject root;
        root.insert(QStringLiteral("schema_version"), SchemaVersion);
        root.insert(QStringLiteral("command"), QStringLiteral("preview"));
        root.insert(QStringLiteral("dry_run"), true);
        root.insert(QStringLiteral("valid"), exec.ok);
        root.insert(QStringLiteral("plan_id"), plan.planId);
        root.insert(QStringLiteral("input_fingerprint"), exec.inputFingerprint);
        root.insert(QStringLiteral("projected_output_fingerprint"), exec.outputFingerprint);
        root.insert(QStringLiteral("summary"), exec.summary);
        root.insert(QStringLiteral("errors"), issuesToJson(exec.errors));
        root.insert(QStringLiteral("warnings"), issuesToJson(exec.warnings));
        root.insert(QStringLiteral("uuid_mappings"), exec.uuidMappings);
        root.insert(QStringLiteral("operations"), exec.operationsReport);
        if (!validationObj.isEmpty()) {
            root.insert(QStringLiteral("validation"), validationObj);
        }

        res.payload = root;
        res.exitCode = exec.ok ? 0 : 1;
        if (!exec.ok && !exec.errors.isEmpty()) {
            res.errorMessage = exec.errors.first().message;
        }
        return res;
    }

    CommandResult applyMigration(const QString& dbPath,
                                 const QString& planPath,
                                 const QString& outputDbPath,
                                 const UnlockOptions& auth)
    {
        CommandResult res;
        if (outputDbPath.trimmed().isEmpty()) {
            res.exitCode = 2;
            res.errorMessage = QObject::tr("--output <new-database.kdbx> is required and cannot be empty.");
            return res;
        }

        const QFileInfo srcInfo(dbPath);
        const QFileInfo outInfo(outputDbPath);
        if (srcInfo.canonicalFilePath().isEmpty() || !srcInfo.isFile() || !srcInfo.isReadable()) {
            res.exitCode = 2;
            res.errorMessage = QObject::tr("Source database %1 does not exist or is not readable.").arg(dbPath);
            return res;
        }
        const QString srcAbs = srcInfo.canonicalFilePath();
        const QString outAbs = outInfo.absoluteFilePath();
        if (srcAbs == outAbs || outInfo.exists()) {
            res.exitCode = 2;
            res.errorMessage =
                outInfo.exists()
                    ? QObject::tr(
                          "Refusing to overwrite existing file '%1' (never overwrite source or prior checkpoints).")
                          .arg(outputDbPath)
                    : QObject::tr("Output path cannot match the source database path.");
            return res;
        }
        if (!outInfo.dir().exists()) {
            res.exitCode = 2;
            res.errorMessage =
                QObject::tr("Output parent directory does not exist: %1").arg(outInfo.dir().absolutePath());
            return res;
        }

        QJsonObject planObj;
        QString ioErr;
        if (!readJsonObjectFile(planPath, planObj, &ioErr)) {
            res.exitCode = 2;
            res.errorMessage = ioErr;
            return res;
        }

        const QString inputFileSha = computeFileSha256(dbPath, &ioErr);
        if (inputFileSha.isEmpty()) {
            res.exitCode = 2;
            res.errorMessage = ioErr;
            return res;
        }

        QString err;
        QSharedPointer<const CompositeKey> key;
        if (!buildCompositeKey(dbPath, auth, key, &err)) {
            res.exitCode = 2;
            res.errorMessage = err;
            return res;
        }

        const auto workingDb = openDatabaseWithKey(dbPath, key, &err);
        if (!workingDb) {
            res.exitCode = 2;
            res.errorMessage = err;
            return res;
        }

        const auto baselineDb = cloneDatabaseInMemory(*workingDb);

        MigrationPlan plan;
        QList<ValidationIssue> parseErrors;
        parseMigrationPlanJson(planObj, plan, parseErrors);

        BatchExecutionOutput exec = executeBatchOnWorkingDb(workingDb, plan, parseErrors);
        if (!exec.ok) {
            QJsonObject failRoot;
            failRoot.insert(QStringLiteral("schema_version"), SchemaVersion);
            failRoot.insert(QStringLiteral("command"), QStringLiteral("apply"));
            failRoot.insert(QStringLiteral("committed"), false);
            failRoot.insert(QStringLiteral("output_file_written"), false);
            failRoot.insert(QStringLiteral("plan_id"), plan.planId);
            failRoot.insert(QStringLiteral("input_fingerprint"), exec.inputFingerprint);
            failRoot.insert(QStringLiteral("summary"), exec.summary);
            failRoot.insert(QStringLiteral("errors"), issuesToJson(exec.errors));
            failRoot.insert(QStringLiteral("warnings"), issuesToJson(exec.warnings));
            failRoot.insert(QStringLiteral("operations"), exec.operationsReport);
            res.payload = failRoot;
            res.exitCode = 1;
            res.errorMessage =
                exec.errors.isEmpty() ? QObject::tr("Migration plan failed.") : exec.errors.first().message;
            return res;
        }

        const QString tempDbPath =
            outInfo.dir().filePath(outInfo.fileName() + QStringLiteral(".tmp.") + formatUuidHex(QUuid::createUuid()));
        QScopeGuard cleanupTemp([&tempDbPath] { QFile::remove(tempDbPath); });

        {
            QFile tmpFile(tempDbPath);
            if (!tmpFile.open(QIODevice::WriteOnly | QIODevice::Truncate)) {
                res.exitCode = 2;
                res.errorMessage =
                    QObject::tr("Failed to open staging output file %1: %2").arg(tempDbPath, tmpFile.errorString());
                return res;
            }
            tmpFile.setPermissions(QFileDevice::ReadOwner | QFileDevice::WriteOwner);

            KeePass2Writer writer;
            if (!writer.writeDatabase(&tmpFile, workingDb.data()) || writer.hasError()) {
                res.exitCode = 2;
                res.errorMessage = QObject::tr("Failed to encrypt output database: %1").arg(writer.errorString());
                return res;
            }
            if (!tmpFile.flush()) {
                res.exitCode = 2;
                res.errorMessage =
                    QObject::tr("Failed to flush staging output file %1: %2").arg(tempDbPath, tmpFile.errorString());
                return res;
            }
            tmpFile.close();
            QFile::setPermissions(tempDbPath, QFileDevice::ReadOwner | QFileDevice::WriteOwner);
        }

        // Recompute expected fingerprint after KeePass2Writer finalizes formatVersion()/KDF
        const QString expectedOutputFp = computeDatabaseFingerprint(*workingDb);
        const QString outputFileSha = computeFileSha256(tempDbPath, &err);
        if (outputFileSha.isEmpty()) {
            res.exitCode = 2;
            res.errorMessage = err;
            return res;
        }

        // Reopen generated KDBX from disk and validate before atomic publication
        const auto reopenedDb = openDatabaseWithKey(tempDbPath, key, &err);
        if (!reopenedDb) {
            res.exitCode = 1;
            res.errorMessage =
                QObject::tr("Generated KDBX failed reopen verification (aborting before publish): %1").arg(err);
            return res;
        }

        const QString reopenedFp = computeDatabaseFingerprint(*reopenedDb);
        const CommandResult valRes =
            validateMigrationObjects(baselineDb, reopenedDb, planObj, inputFileSha, outputFileSha);
        if (reopenedFp != expectedOutputFp || valRes.exitCode != 0) {
            QJsonObject failRoot;
            failRoot.insert(QStringLiteral("schema_version"), SchemaVersion);
            failRoot.insert(QStringLiteral("command"), QStringLiteral("apply"));
            failRoot.insert(QStringLiteral("committed"), false);
            failRoot.insert(QStringLiteral("output_file_written"), false);
            failRoot.insert(QStringLiteral("plan_id"), plan.planId);
            failRoot.insert(QStringLiteral("input_fingerprint"), exec.inputFingerprint);
            failRoot.insert(QStringLiteral("expected_output_fingerprint"), expectedOutputFp);
            failRoot.insert(QStringLiteral("reopened_output_fingerprint"), reopenedFp);
            failRoot.insert(QStringLiteral("validation"), valRes.payload);
            res.payload = failRoot;
            res.exitCode = 1;
            res.errorMessage =
                QObject::tr("Post-write validation failed; staging output discarded and target not published.");
            return res;
        }

        if (!QFile::rename(tempDbPath, outAbs)) {
            res.exitCode = 2;
            res.errorMessage = QObject::tr("Failed to atomically publish '%1'.").arg(outAbs);
            return res;
        }
        cleanupTemp.dismiss();
        QFile::setPermissions(outAbs, QFileDevice::ReadOwner | QFileDevice::WriteOwner);

        QJsonObject report;
        report.insert(QStringLiteral("schema_version"), SchemaVersion);
        report.insert(QStringLiteral("command"), QStringLiteral("apply"));
        report.insert(QStringLiteral("committed"), true);
        report.insert(QStringLiteral("output_file_written"), true);
        report.insert(QStringLiteral("plan_id"), plan.planId);
        report.insert(QStringLiteral("source_database"), srcAbs);
        report.insert(QStringLiteral("output_database"), outAbs);
        report.insert(QStringLiteral("input_fingerprint"), exec.inputFingerprint);
        report.insert(QStringLiteral("output_fingerprint"), reopenedFp);
        report.insert(QStringLiteral("input_file_sha256"), inputFileSha);
        report.insert(QStringLiteral("output_file_sha256"), outputFileSha);
        report.insert(QStringLiteral("archive_root_group"), QLatin1String(ArchiveGroupName));
        report.insert(QStringLiteral("summary"), exec.summary);
        report.insert(QStringLiteral("uuid_mappings"), exec.uuidMappings);
        report.insert(QStringLiteral("operations"), exec.operationsReport);
        report.insert(QStringLiteral("validation"), valRes.payload);
        report.insert(QStringLiteral("warnings"), issuesToJson(exec.warnings));

        res.exitCode = 0;
        res.payload = report;
        return res;
    }

    CommandResult validateMigration(const QString& sourceDbPath,
                                    const QString& targetDbPath,
                                    const QString& planPath,
                                    const UnlockOptions& auth)
    {
        CommandResult res;
        QJsonObject planObj;
        QString err;
        if (!readJsonObjectFile(planPath, planObj, &err)) {
            res.exitCode = 2;
            res.errorMessage = err;
            return res;
        }

        const QString srcFileSha = computeFileSha256(sourceDbPath, &err);
        if (srcFileSha.isEmpty()) {
            res.exitCode = 2;
            res.errorMessage = err;
            return res;
        }
        const QString tgtFileSha = computeFileSha256(targetDbPath, &err);
        if (tgtFileSha.isEmpty()) {
            res.exitCode = 2;
            res.errorMessage = err;
            return res;
        }

        QSharedPointer<const CompositeKey> key;
        if (!buildCompositeKey(QObject::tr("%1 and %2").arg(sourceDbPath, targetDbPath), auth, key, &err)) {
            res.exitCode = 2;
            res.errorMessage = err;
            return res;
        }

        const auto srcDb = openDatabaseWithKey(sourceDbPath, key, &err);
        if (!srcDb) {
            res.exitCode = 2;
            res.errorMessage = err;
            return res;
        }
        const auto tgtDb = openDatabaseWithKey(targetDbPath, key, &err);
        if (!tgtDb) {
            res.exitCode = 2;
            res.errorMessage = err;
            return res;
        }

        return validateMigrationObjects(srcDb, tgtDb, planObj, srcFileSha, tgtFileSha);
    }

    CommandResult validateMigrationObjects(const QSharedPointer<Database>& sourceDb,
                                           const QSharedPointer<Database>& targetDb,
                                           const QJsonObject& planJson,
                                           const QString& sourceFileSha256,
                                           const QString& targetFileSha256)
    {
        CommandResult res;
        if (!sourceDb || !sourceDb->rootGroup() || !targetDb || !targetDb->rootGroup()) {
            res.exitCode = 2;
            res.errorMessage = QObject::tr("Source or target database is not initialized.");
            return res;
        }

        MigrationPlan plan;
        QList<ValidationIssue> violations;
        parseMigrationPlanJson(planJson, plan, violations);

        const QString srcFp = computeDatabaseFingerprint(*sourceDb);
        const QString tgtFp = computeDatabaseFingerprint(*targetDb);
        if (!plan.sourceFingerprint.isEmpty() && srcFp != plan.sourceFingerprint) {
            addIssue(violations,
                     QStringLiteral("stale_source_fingerprint"),
                     QObject::tr("Source database fingerprint does not match plan source_fingerprint."));
        }

        const VaultIndex srcIdx = VaultIndex::build(sourceDb);
        const VaultIndex tgtIdx = VaultIndex::build(targetDb);

        // 1. Metadata & AppliedPlans verification
        const Metadata* sMeta = sourceDb->metadata();
        const Metadata* tMeta = targetDb->metadata();
        QStringList expectedApplied = appliedPlansFromMetadata(sMeta);
        if (expectedApplied.contains(plan.planId)) {
            addIssue(violations,
                     QStringLiteral("duplicate_plan_id"),
                     QObject::tr("Source database already contains plan_id '%1'.").arg(plan.planId));
        } else {
            expectedApplied.append(plan.planId);
        }
        const QStringList actualApplied = appliedPlansFromMetadata(tMeta);
        if (actualApplied != expectedApplied) {
            addIssue(violations,
                     QStringLiteral("applied_plans_mismatch"),
                     QObject::tr("Target metadata AppliedPlans does not equal source AppliedPlans + [plan_id]."));
        }

        if (sMeta->name() != tMeta->name() || sMeta->description() != tMeta->description()
            || sMeta->defaultUserName() != tMeta->defaultUserName() || sMeta->color() != tMeta->color()
            || sMeta->protectTitle() != tMeta->protectTitle() || sMeta->protectUsername() != tMeta->protectUsername()
            || sMeta->protectPassword() != tMeta->protectPassword() || sMeta->protectUrl() != tMeta->protectUrl()
            || sMeta->protectNotes() != tMeta->protectNotes()
            || sMeta->recycleBinEnabled() != tMeta->recycleBinEnabled()
            || (sMeta->recycleBin() ? sMeta->recycleBin()->uuid() : QUuid())
                   != (tMeta->recycleBin() ? tMeta->recycleBin()->uuid() : QUuid())
            || sMeta->historyMaxItems() != tMeta->historyMaxItems()
            || sMeta->historyMaxSize() != tMeta->historyMaxSize()) {
            addIssue(violations,
                     QStringLiteral("unexpected_metadata_change"),
                     QObject::tr("Database metadata settings changed unexpectedly between source and target."));
        }

        if (sMeta->customIconsOrder() != tMeta->customIconsOrder()) {
            addIssue(violations,
                     QStringLiteral("unexpected_custom_icons_change"),
                     QObject::tr("Custom icons list changed unexpectedly."));
        } else {
            for (const QUuid& iu : sMeta->customIconsOrder()) {
                if (sMeta->customIcon(iu).data != tMeta->customIcon(iu).data) {
                    addIssue(violations,
                             QStringLiteral("unexpected_custom_icons_change"),
                             QObject::tr("Custom icon payload changed unexpectedly."));
                    break;
                }
            }
        }

        if (userCustomDataMap(sMeta->customData()) != userCustomDataMap(tMeta->customData())) {
            // Check ignoring AppliedPlansCustomDataKey
            auto sm = userCustomDataMap(sMeta->customData());
            auto tm = userCustomDataMap(tMeta->customData());
            sm.remove(QLatin1String(AppliedPlansCustomDataKey));
            tm.remove(QLatin1String(AppliedPlansCustomDataKey));
            if (sm != tm) {
                addIssue(violations,
                         QStringLiteral("unexpected_metadata_custom_data_change"),
                         QObject::tr("Database metadata CustomData changed unexpectedly."));
            }
        }

        const auto srcDel = sourceDb->deletedObjects();
        const auto tgtDel = targetDb->deletedObjects();
        bool sameDeletedObjects = srcDel.size() == tgtDel.size();
        if (sameDeletedObjects) {
            for (int di = 0; di < srcDel.size(); ++di) {
                const auto& a = srcDel.at(di);
                const auto& b = tgtDel.at(di);
                if (a.uuid != b.uuid
                    || a.deletionTime.toUTC().toSecsSinceEpoch() != b.deletionTime.toUTC().toSecsSinceEpoch()) {
                    sameDeletedObjects = false;
                    break;
                }
            }
        }
        if (!sameDeletedObjects) {
            addIssue(violations,
                     QStringLiteral("unexpected_deleted_objects"),
                     QObject::tr("DeletedObjects list changed (entries or groups must never be deleted)."));
        }

        // Track operations per entry
        QHash<QUuid, QList<MigrationOperation>> renamesByEntry;
        QHash<QUuid, MigrationOperation> recreateByEntry;
        QSet<QUuid> skipEntries;
        QSet<QString> expectedArchiveSubpaths; // "/" + "_Migration Archive" + ...
        QSet<QUuid> allowedNewTemplateEntryUuids;

        QHash<QString, QUuid> srcMaterializedBuiltins;
        for (auto it = srcIdx.builtinIdByMaterializedUuid.constBegin();
             it != srcIdx.builtinIdByMaterializedUuid.constEnd();
             ++it) {
            srcMaterializedBuiltins.insert(it.value(), it.key());
        }
        QHash<QString, QUuid> tgtMaterializedBuiltins;
        for (auto it = tgtIdx.builtinIdByMaterializedUuid.constBegin();
             it != tgtIdx.builtinIdByMaterializedUuid.constEnd();
             ++it) {
            tgtMaterializedBuiltins.insert(it.value(), it.key());
        }

        VaultSession tgtSession;
        QString adoptErr;
        tgtSession.adoptDatabase(targetDb, &adoptErr);

        for (const auto& op : plan.operations) {
            if (op.type == OpType::RenameField) {
                renamesByEntry[op.entryUuid].append(op);
            } else if (op.type == OpType::RecreateEntry) {
                recreateByEntry.insert(op.entryUuid, op);
                if (const Entry* se = srcIdx.entryByUuid.value(op.entryUuid, nullptr)) {
                    expectedArchiveSubpaths.insert(archivePathString(relativeGroupPathNames(*sourceDb, se->group())));
                }
                if (op.targetTemplateId.startsWith(QLatin1String("builtin:"))
                    && !srcMaterializedBuiltins.contains(op.targetTemplateId)
                    && tgtMaterializedBuiltins.contains(op.targetTemplateId)) {
                    allowedNewTemplateEntryUuids.insert(tgtMaterializedBuiltins.value(op.targetTemplateId));
                }
            } else if (op.type == OpType::Skip) {
                skipEntries.insert(op.entryUuid);
            }
        }

        // 2. Verify all source groups preserved + only expected archive/templates new groups exist
        for (const Group* sg : srcIdx.groupsDfs) {
            const Group* tg = tgtIdx.groupByUuid.value(sg->uuid(), nullptr);
            if (!tg) {
                addIssue(violations,
                         QStringLiteral("missing_source_group"),
                         QObject::tr("Source group %1 is missing in target database.").arg(formatUuid(sg->uuid())));
                continue;
            }
            const QUuid sParent = sg->parentGroup() ? sg->parentGroup()->uuid() : QUuid();
            const QUuid tParent = tg->parentGroup() ? tg->parentGroup()->uuid() : QUuid();
            if (sParent != tParent || sg->name() != tg->name() || sg->notes() != tg->notes() || sg->tags() != tg->tags()
                || sg->iconNumber() != tg->iconNumber() || sg->iconUuid() != tg->iconUuid()
                || sg->autoTypeEnabled() != tg->autoTypeEnabled() || sg->searchingEnabled() != tg->searchingEnabled()
                || sg->defaultAutoTypeSequence() != tg->defaultAutoTypeSequence()
                || userCustomDataMap(sg->customData()) != userCustomDataMap(tg->customData())) {
                addIssue(violations,
                         QStringLiteral("unexpected_group_modification"),
                         QObject::tr("Group %1 was modified unexpectedly.").arg(formatUuid(sg->uuid())));
            }
        }

        QSet<QUuid> allowedNewTemplatesUuids;
        if (tMeta->entryTemplatesGroup() && !srcIdx.groupByUuid.contains(tMeta->entryTemplatesGroup()->uuid())
            && !allowedNewTemplateEntryUuids.isEmpty()) {
            allowedNewTemplatesUuids.insert(tMeta->entryTemplatesGroup()->uuid());
        }

        for (const Group* tg : tgtIdx.groupsDfs) {
            if (srcIdx.groupByUuid.contains(tg->uuid())) {
                continue;
            }
            if (allowedNewTemplatesUuids.contains(tg->uuid())) {
                continue;
            }
            const QString tPath = tgtIdx.groupPathByPtr.value(tg);
            if (!tgtIdx.archiveGroup || !isInSubtree(tg, tgtIdx.archiveGroup)) {
                addIssue(violations,
                         QStringLiteral("unexpected_new_group"),
                         QObject::tr("Unexpected new group %1 ('%2') outside _Migration Archive.")
                             .arg(formatUuid(tg->uuid()), tg->name()));
                continue;
            }
            // Verify archive group settings and that it lies on a path needed by recreate_entry
            if (tg->searchingEnabled() != Group::Disable || tg->autoTypeEnabled() != Group::Disable || !tg->customData()
                || tg->customData()->value(BrowserHideEntryKey) != TrueValue) {
                addIssue(
                    violations,
                    QStringLiteral("invalid_archive_group_settings"),
                    QObject::tr("Archive group '%1' must disable search, disable Auto-Type, and hide browser entries.")
                        .arg(tPath));
            }
            bool neededPrefix = false;
            for (const QString& reqArch : expectedArchiveSubpaths) {
                if (reqArch == tPath || reqArch.startsWith(tPath + QLatin1Char('/'))) {
                    neededPrefix = true;
                    break;
                }
            }
            if (!neededPrefix) {
                addIssue(violations,
                         QStringLiteral("unexpected_archive_group"),
                         QObject::tr("Archive group '%1' was created without a matching recreate_entry operation.")
                             .arg(tPath));
            }
        }

        // 3. Verify every source entry and match recreate_entry replacements
        QSet<QUuid> claimedNewEntries;
        QJsonArray validatedMappingsJson;

        for (const Entry* se : srcIdx.entriesDfs) {
            const Entry* te = tgtIdx.entryByUuid.value(se->uuid(), nullptr);
            if (!te) {
                addIssue(violations,
                         QStringLiteral("missing_source_entry"),
                         QObject::tr("Source entry %1 is missing in target database.").arg(formatUuid(se->uuid())),
                         -1,
                         -1,
                         se->uuid());
                continue;
            }

            if (recreateByEntry.contains(se->uuid())) {
                const MigrationOperation& op = recreateByEntry.value(se->uuid());

                // 3a. Original entry must be archived in exact mirrored hierarchy with exact untouched data
                const QStringList relNames = relativeGroupPathNames(*sourceDb, se->group());
                const Group* expectedArchiveGroup = findArchiveTargetGroup(*targetDb, relNames);
                if (!expectedArchiveGroup || te->group() != expectedArchiveGroup) {
                    addIssue(violations,
                             QStringLiteral("archive_location_mismatch"),
                             QObject::tr("Original entry %1 was not moved into '%2'.")
                                 .arg(formatUuid(se->uuid()), archivePathString(relNames)),
                             op.expandedOperationIndex,
                             op.authoredOperationIndex,
                             se->uuid());
                }
                QString archDiff;
                if (!entriesMatchExact(*se,
                                       *te,
                                       *sMeta,
                                       *tMeta,
                                       /*ignoreUuid=*/false,
                                       /*ignoreTimeLocation=*/true,
                                       /*ignoreCustomFieldOrder=*/false,
                                       archDiff)) {
                    addIssue(violations,
                             QStringLiteral("archived_entry_modified"),
                             QObject::tr("Archived original entry %1 was modified: %2.")
                                 .arg(formatUuid(se->uuid()), archDiff),
                             op.expandedOperationIndex,
                             op.authoredOperationIndex,
                             se->uuid());
                }

                // 3b. Resolve expected template in target DB and expected replacement state
                ResolvedTargetTemplate tgtTmpl;
                QString tc, tm;
                if (!resolveTargetTemplateForBatch(tgtSession,
                                                   *targetDb,
                                                   tgtIdx.archiveGroup,
                                                   op.targetTemplateId,
                                                   tgtMaterializedBuiltins,
                                                   tgtTmpl,
                                                   tc,
                                                   tm)
                    || tgtTmpl.existingEntryUuid.isNull()) {
                    addIssue(violations,
                             QStringLiteral("missing_target_template"),
                             QObject::tr("Target template '%1' was not materialized in target database.")
                                 .arg(op.targetTemplateId),
                             op.expandedOperationIndex,
                             op.authoredOperationIndex,
                             se->uuid());
                    continue;
                }

                ExpectedRecreateState expState;
                QString ec, em;
                if (!computeExpectedRecreateState(
                        *se, *sMeta, *tMeta, tgtTmpl, tgtTmpl.existingEntryUuid, op, expState, ec, em)) {
                    addIssue(violations, ec, em, op.expandedOperationIndex, op.authoredOperationIndex, se->uuid());
                    continue;
                }

                const Group* tgtOrigGroup =
                    se->group() ? tgtIdx.groupByUuid.value(se->group()->uuid(), nullptr) : nullptr;
                const Entry* matchedRep = nullptr;
                QString closestFailure = QStringLiteral("no replacement candidate found in original group");

                if (tgtOrigGroup) {
                    for (const Entry* cand : tgtOrigGroup->entries()) {
                        if (!cand || srcIdx.entryByUuid.contains(cand->uuid())
                            || claimedNewEntries.contains(cand->uuid())
                            || tgtIdx.statusByEntry.value(cand) == EntryStatus::TemplateDefinition) {
                            continue;
                        }
                        // Check template link
                        if (parseUuidFlexible(cand->attributes()->value(TemplateUuidKey))
                            != expState.expectedTemplateUuid) {
                            closestFailure = QStringLiteral("candidate has wrong _etm_template_uuid");
                            continue;
                        }
                        // Check exact attributes + effective protection
                        const EntryAttributes* ca = cand->attributes();
                        QStringList cKeys = ca->keys();
                        QStringList eKeys = expState.expectedAttributes.keys();
                        std::sort(cKeys.begin(), cKeys.end());
                        std::sort(eKeys.begin(), eKeys.end());
                        if (cKeys != eKeys) {
                            closestFailure = QStringLiteral("replacement attribute keys differ from expected plan");
                            continue;
                        }
                        bool attrOk = true;
                        for (const QString& k : eKeys) {
                            const auto& expPair = expState.expectedAttributes.value(k);
                            if (ca->value(k) != expPair.first) {
                                closestFailure = QObject::tr("replacement value mismatch on field '%1'").arg(k);
                                attrOk = false;
                                break;
                            }
                            if (isEffectiveAttributeProtected(tMeta, ca, k) != expPair.second) {
                                closestFailure = QObject::tr("replacement protection mismatch on field '%1'").arg(k);
                                attrOk = false;
                                break;
                            }
                        }
                        if (!attrOk) {
                            continue;
                        }
                        // Attachments
                        QStringList sAtt = se->attachments()->keys();
                        QStringList cAtt = cand->attachments()->keys();
                        std::sort(sAtt.begin(), sAtt.end());
                        std::sort(cAtt.begin(), cAtt.end());
                        if (sAtt != cAtt) {
                            closestFailure = QStringLiteral("replacement attachments differ");
                            continue;
                        }
                        bool attDataOk = true;
                        for (const QString& ak : sAtt) {
                            if (se->attachments()->value(ak) != cand->attachments()->value(ak)) {
                                closestFailure = QObject::tr("replacement attachment content differs for '%1'").arg(ak);
                                attDataOk = false;
                                break;
                            }
                        }
                        if (!attDataOk) {
                            continue;
                        }
                        if ((!se->iconUuid().isNull() && cand->iconUuid() != se->iconUuid())
                            || (se->iconUuid().isNull() && se->iconNumber() != Entry::DefaultIconNumber
                                && cand->iconNumber() != se->iconNumber())) {
                            closestFailure = QStringLiteral("replacement icon differs");
                            continue;
                        }
                        // Auto-Type, tags, colors, override, expires, CustomData
                        if (se->autoTypeEnabled() != cand->autoTypeEnabled()
                            || se->autoTypeObfuscation() != cand->autoTypeObfuscation()
                            || se->defaultAutoTypeSequence() != cand->defaultAutoTypeSequence()
                            || *se->autoTypeAssociations() != *cand->autoTypeAssociations()
                            || se->tags() != cand->tags() || se->foregroundColor() != cand->foregroundColor()
                            || se->backgroundColor() != cand->backgroundColor()
                            || se->overrideUrl() != cand->overrideUrl()
                            || se->excludeFromReports() != cand->excludeFromReports()
                            || se->timeInfo().expires() != cand->timeInfo().expires()
                            || (se->timeInfo().expires()
                                && se->timeInfo().expiryTime().toUTC().toSecsSinceEpoch()
                                       != cand->timeInfo().expiryTime().toUTC().toSecsSinceEpoch())
                            || userCustomDataMap(se->customData(), true)
                                   != userCustomDataMap(cand->customData(), true)) {
                            closestFailure = QStringLiteral("replacement metadata/Auto-Type/tags/CustomData differs");
                            continue;
                        }
                        // History items
                        const auto& sHist = se->historyItems();
                        const auto& cHist = cand->historyItems();
                        if (sHist.size() != cHist.size()) {
                            closestFailure = QStringLiteral("replacement history count differs");
                            continue;
                        }
                        bool histOk = true;
                        for (int hi = 0; hi < sHist.size(); ++hi) {
                            if (cHist.at(hi)->uuid() != cand->uuid()) {
                                closestFailure = QStringLiteral("replacement history item UUID differs from owner");
                                histOk = false;
                                break;
                            }
                            QString hReason;
                            if (!entriesMatchExact(
                                    *sHist.at(hi), *cHist.at(hi), *sMeta, *tMeta, true, false, false, hReason)) {
                                closestFailure = QObject::tr("replacement history item %1: %2").arg(hi).arg(hReason);
                                histOk = false;
                                break;
                            }
                        }
                        if (!histOk) {
                            continue;
                        }
                        matchedRep = cand;
                        break;
                    }
                }

                if (!matchedRep) {
                    addIssue(violations,
                             QStringLiteral("missing_or_mismatched_replacement"),
                             QObject::tr("Could not verify replacement entry for %1: %2.")
                                 .arg(formatUuid(se->uuid()), closestFailure),
                             op.expandedOperationIndex,
                             op.authoredOperationIndex,
                             se->uuid());
                } else {
                    claimedNewEntries.insert(matchedRep->uuid());
                    QJsonObject mo;
                    mo.insert(QStringLiteral("original_entry_uuid"), formatUuid(se->uuid()));
                    mo.insert(QStringLiteral("replacement_entry_uuid"), formatUuid(matchedRep->uuid()));
                    mo.insert(QStringLiteral("resolved_template_uuid"), formatUuid(expState.expectedTemplateUuid));
                    validatedMappingsJson.append(mo);
                }
            } else if (renamesByEntry.contains(se->uuid())) {
                const auto& ops = renamesByEntry.value(se->uuid());
                if (se->group()->uuid() != (te->group() ? te->group()->uuid() : QUuid())) {
                    addIssue(violations,
                             QStringLiteral("unexpected_group_move"),
                             QObject::tr("Renamed entry %1 moved to a different group.").arg(formatUuid(se->uuid())),
                             -1,
                             -1,
                             se->uuid());
                }

                // Simulate expected attribute map across sequential renames
                QMap<QString, QPair<QString, bool>> expAttrs;
                for (const QString& k : se->attributes()->keys()) {
                    expAttrs.insert(
                        k, {se->attributes()->value(k), isEffectiveAttributeProtected(sMeta, se->attributes(), k)});
                }
                int appliedRenames = 0;
                for (const auto& rop : ops) {
                    if (!expAttrs.contains(rop.fromField)) {
                        if (rop.optionalRename) {
                            continue;
                        }
                        addIssue(violations,
                                 QStringLiteral("missing_source_field"),
                                 QObject::tr("Field '%1' missing for rename on entry %2.")
                                     .arg(rop.fromField, formatUuid(se->uuid())),
                                 rop.expandedOperationIndex,
                                 rop.authoredOperationIndex,
                                 se->uuid(),
                                 rop.fromField);
                        break;
                    }
                    if (expAttrs.contains(rop.toField)) {
                        addIssue(violations,
                                 QStringLiteral("field_collision"),
                                 QObject::tr("Field collision on '%1' for entry %2.")
                                     .arg(rop.toField, formatUuid(se->uuid())),
                                 rop.expandedOperationIndex,
                                 rop.authoredOperationIndex,
                                 se->uuid(),
                                 rop.toField);
                        break;
                    }
                    const auto valProt = expAttrs.take(rop.fromField);
                    expAttrs.insert(rop.toField, valProt);
                    ++appliedRenames;
                }

                // Verify target attributes & protection match simulated result (including immutable _etm_template_uuid)
                const EntryAttributes* ta = te->attributes();
                QStringList tKeys = ta->keys();
                QStringList eKeys = expAttrs.keys();
                std::sort(tKeys.begin(), tKeys.end());
                std::sort(eKeys.begin(), eKeys.end());
                if (tKeys != eKeys) {
                    addIssue(violations,
                             QStringLiteral("renamed_entry_attributes_mismatch"),
                             QObject::tr("Entry %1 attributes after rename do not match expected keys.")
                                 .arg(formatUuid(se->uuid())),
                             -1,
                             -1,
                             se->uuid());
                } else {
                    for (const QString& k : eKeys) {
                        const auto& expP = expAttrs.value(k);
                        if (ta->value(k) != expP.first) {
                            addIssue(violations,
                                     QStringLiteral("renamed_entry_value_changed"),
                                     QObject::tr("Entry %1 field '%2' value changed unexpectedly.")
                                         .arg(formatUuid(se->uuid()), k),
                                     -1,
                                     -1,
                                     se->uuid(),
                                     k);
                        }
                        if (isEffectiveAttributeProtected(tMeta, ta, k) != expP.second) {
                            addIssue(violations,
                                     QStringLiteral("renamed_entry_protection_changed"),
                                     QObject::tr("Entry %1 field '%2' protection status changed unexpectedly.")
                                         .arg(formatUuid(se->uuid()), k),
                                     -1,
                                     -1,
                                     se->uuid(),
                                     k);
                        }
                    }
                }

                // Verify attachments, AutoType, tags, colors, CustomData, history preserved
                if (*se->attachments() != *te->attachments() || se->autoTypeEnabled() != te->autoTypeEnabled()
                    || se->autoTypeObfuscation() != te->autoTypeObfuscation()
                    || se->defaultAutoTypeSequence() != te->defaultAutoTypeSequence()
                    || *se->autoTypeAssociations() != *te->autoTypeAssociations() || se->tags() != te->tags()
                    || se->foregroundColor() != te->foregroundColor() || se->backgroundColor() != te->backgroundColor()
                    || se->overrideUrl() != te->overrideUrl()
                    || userCustomDataMap(se->customData(), true) != userCustomDataMap(te->customData(), true)) {
                    addIssue(violations,
                             QStringLiteral("renamed_entry_metadata_changed"),
                             QObject::tr("Entry %1 attachments or non-field metadata changed unexpectedly.")
                                 .arg(formatUuid(se->uuid())),
                             -1,
                             -1,
                             se->uuid());
                }

                const auto& sHist = se->historyItems();
                const auto& tHist = te->historyItems();
                if (appliedRenames > 0 && tMeta->historyMaxItems() != 0 && tHist.size() < sHist.size()) {
                    addIssue(violations,
                             QStringLiteral("history_lost_on_rename"),
                             QObject::tr("Entry %1 lost history items during rename.").arg(formatUuid(se->uuid())),
                             -1,
                             -1,
                             se->uuid());
                }
                if (appliedRenames == 0 && tHist.size() != sHist.size()) {
                    addIssue(violations,
                             QStringLiteral("unexpected_history_change"),
                             QObject::tr("Entry %1 history changed despite no-op optional rename.")
                                 .arg(formatUuid(se->uuid())),
                             -1,
                             -1,
                             se->uuid());
                }
            } else {
                // Untouched or explicitly skipped entry: must remain 100% identical in the exact same group
                const QUuid sGrp = se->group() ? se->group()->uuid() : QUuid();
                const QUuid tGrp = te->group() ? te->group()->uuid() : QUuid();
                if (sGrp != tGrp) {
                    addIssue(
                        violations,
                        QStringLiteral("unexpected_entry_move"),
                        QObject::tr("Untouched/skipped entry %1 moved between groups.").arg(formatUuid(se->uuid())),
                        -1,
                        -1,
                        se->uuid());
                }
                QString diffReason;
                if (!entriesMatchExact(*se, *te, *sMeta, *tMeta, false, false, false, diffReason)) {
                    addIssue(violations,
                             QStringLiteral("unexpected_entry_modification"),
                             QObject::tr("Untouched/skipped entry %1 was modified: %2.")
                                 .arg(formatUuid(se->uuid()), diffReason),
                             -1,
                             -1,
                             se->uuid());
                }
            }
        }

        // 4. Verify NO unexpected new entries exist in target database
        for (const Entry* te : tgtIdx.entriesDfs) {
            if (srcIdx.entryByUuid.contains(te->uuid()) || claimedNewEntries.contains(te->uuid())) {
                continue;
            }
            if (allowedNewTemplateEntryUuids.contains(te->uuid())) {
                continue;
            }
            addIssue(violations,
                     QStringLiteral("unexpected_new_entry"),
                     QObject::tr("Unexpected new entry %1 appeared in target database.").arg(formatUuid(te->uuid())),
                     -1,
                     -1,
                     te->uuid());
        }

        const bool valid = violations.isEmpty();
        QJsonObject root;
        root.insert(QStringLiteral("schema_version"), SchemaVersion);
        root.insert(QStringLiteral("command"), QStringLiteral("validate"));
        root.insert(QStringLiteral("valid"), valid);
        root.insert(QStringLiteral("plan_id"), plan.planId);
        root.insert(QStringLiteral("source_fingerprint"), srcFp);
        root.insert(QStringLiteral("target_fingerprint"), tgtFp);
        if (!sourceFileSha256.isEmpty()) {
            root.insert(QStringLiteral("source_file_sha256"), sourceFileSha256);
        }
        if (!targetFileSha256.isEmpty()) {
            root.insert(QStringLiteral("target_file_sha256"), targetFileSha256);
        }
        root.insert(QStringLiteral("source_entry_count"), srcIdx.entriesDfs.size());
        root.insert(QStringLiteral("target_entry_count"), tgtIdx.entriesDfs.size());
        root.insert(QStringLiteral("validated_recreate_mappings"), validatedMappingsJson);
        root.insert(QStringLiteral("violation_count"), violations.size());
        root.insert(QStringLiteral("violations"), issuesToJson(violations));

        res.payload = root;
        res.exitCode = valid ? 0 : 1;
        if (!valid) {
            res.errorMessage = violations.first().message;
        }
        return res;
    }
} // namespace Migration
