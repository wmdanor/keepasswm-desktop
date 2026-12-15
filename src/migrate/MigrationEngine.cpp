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
#include <QSaveFile>
#include <QSet>
#include <QtEndian>

#include <algorithm>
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
                QStringList keys = customData->keys();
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
                auto tempDb = QSharedPointer<Database>::create();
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
} // namespace Migration
