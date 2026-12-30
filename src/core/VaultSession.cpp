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

#include "VaultSession.h"

#include "core/AsyncTask.h"
#include "core/Base32.h"
#include "core/Clock.h"
#include "core/Config.h"
#include "core/CustomData.h"
#include "core/Database.h"
#include "core/DatabaseSave.h"
#include "core/DateFieldUtils.h"
#include "core/Entry.h"
#include "core/EntryAttachments.h"
#include "core/EntryPlaceholders.h"
#include "core/EntrySearcher.h"
#include "core/Group.h"
#include "core/Merger.h"
#include "core/Metadata.h"
#include "core/PassphraseGenerator.h"
#include "core/PasswordGenerator.h"
#include "core/PasswordHealth.h"
#include "core/Resources.h"
#include "core/Tools.h"
#include "core/Totp.h"
#include "crypto/Random.h"
#include "format/KeePass2Writer.h"
#include "keys/ChallengeResponseKey.h"
#include "keys/FileKey.h"

#include <QCryptographicHash>
#include <QDir>
#include <QFile>
#include <QFileInfo>
#include <QHash>
#include <QJsonArray>
#include <QJsonDocument>
#include <QMessageAuthenticationCode>
#include <QRegularExpression>
#include <QSaveFile>
#include <QScopeGuard>
#include <QScopedValueRollback>
#include <QSet>
#include <QSignalBlocker>
#include <QUrl>

#include <botan/mem_ops.h>

#include <algorithm>
#include <limits>
#include <utility>

namespace
{
    const auto TemplateUuid = QStringLiteral("_etm_template_uuid");
    const auto Kp2aTemplateIdKey = QStringLiteral("KP2A_TemplateId");
    const auto TemplateMarker = QStringLiteral("_etm_template");
    const auto TemplatePrefix = QStringLiteral("_etm_");
    const auto TemplatePosition = QStringLiteral("_etm_position_");
    const auto TemplateTitle = QStringLiteral("_etm_title_");
    const auto TemplateType = QStringLiteral("_etm_type_");
    const auto CustomFieldOrder = QStringLiteral("KeePassXC.CustomFieldOrder");
    const auto AppKey = QStringLiteral("AndroidApp");
    const auto AppSignatureKey = QStringLiteral("AndroidApp Signature");
    const auto AppScheme = QStringLiteral("androidapp://");
    const auto FavoriteTagName = QStringLiteral("Favorite");

    void setError(QString* error, const QString& message)
    {
        if (error) {
            *error = message;
        }
    }

    bool isTotpAttribute(const QString& key)
    {
        return key == Totp::ATTRIBUTE_OTP || key == Totp::ATTRIBUTE_SEED || key == Totp::ATTRIBUTE_SETTINGS
               || key == Totp::KP2_TOTP_SECRET || key == Totp::KP2_TOTP_ALGORITHM || key == Totp::KP2_TOTP_LENGTH
               || key == Totp::KP2_TOTP_PERIOD;
    }

    const QString BrowserHideEntryKey = QStringLiteral("BrowserHideEntry");
    const QString BrowserSkipAutoSubmitKey = QStringLiteral("BrowserSkipAutoSubmit");
    const QString BrowserOnlyHttpAuthKey = QStringLiteral("BrowserOnlyHttpAuth");
    const QString BrowserNotHttpAuthKey = QStringLiteral("BrowserNotHttpAuth");
    const QString BrowserOmitWwwKey = QStringLiteral("BrowserOmitWww");
    const QString BrowserRestrictKey = QStringLiteral("BrowserRestrictKey");
    const QString TrueValue = QStringLiteral("true");
    const QString FalseValue = QStringLiteral("false");

    Group::TriState groupTriStateFromInt(int value)
    {
        switch (value) {
        case 1:
            return Group::Enable;
        case 2:
            return Group::Disable;
        default:
            return Group::Inherit;
        }
    }

    void applyGroupEditFields(Group* group, const VaultSession::GroupEdit& edit)
    {
        if (!group) {
            return;
        }
        if (edit.expires.has_value()) {
            group->setExpires(*edit.expires);
        }
        if (edit.expiryTime.has_value()) {
            group->setExpiryTime(edit.expiryTime->toUTC());
        }
        if (edit.searchingEnabled.has_value()) {
            group->setSearchingEnabled(groupTriStateFromInt(*edit.searchingEnabled));
        }
        if (edit.autoTypeEnabled.has_value()) {
            group->setAutoTypeEnabled(groupTriStateFromInt(*edit.autoTypeEnabled));
        }
        if (edit.defaultAutoTypeSequence.has_value()) {
            group->setDefaultAutoTypeSequence(*edit.defaultAutoTypeSequence);
        }
        if (edit.browserHideEntries.has_value()) {
            group->setCustomDataTriState(BrowserHideEntryKey, groupTriStateFromInt(*edit.browserHideEntries));
        }
        if (edit.browserSkipAutoSubmit.has_value()) {
            group->setCustomDataTriState(BrowserSkipAutoSubmitKey, groupTriStateFromInt(*edit.browserSkipAutoSubmit));
        }
        if (edit.browserOnlyHttpAuth.has_value()) {
            group->setCustomDataTriState(BrowserOnlyHttpAuthKey, groupTriStateFromInt(*edit.browserOnlyHttpAuth));
        }
        if (edit.browserNotHttpAuth.has_value()) {
            group->setCustomDataTriState(BrowserNotHttpAuthKey, groupTriStateFromInt(*edit.browserNotHttpAuth));
        }
        if (edit.browserOmitWww.has_value()) {
            group->setCustomDataTriState(BrowserOmitWwwKey, groupTriStateFromInt(*edit.browserOmitWww));
        }
        if (edit.updateBrowserRestrictKey) {
            if (!edit.browserRestrictKey.has_value()) {
                group->customData()->remove(BrowserRestrictKey);
            } else {
                group->customData()->set(BrowserRestrictKey, *edit.browserRestrictKey);
            }
        }
    }

    bool isAdditionalUrlAttribute(const QString& key)
    {
        return key.startsWith(EntryAttributes::AdditionalUrlAttribute);
    }

    // "AndroidApp1" is written by Keepass2Android, "AndroidApp" and "AndroidApp_1" by KeePassDX and for passkeys
    bool isAppAttribute(const QString& key)
    {
        static const QRegularExpression regex(QStringLiteral("^AndroidApp(_?[0-9]+)?$"));
        return regex.match(key).hasMatch();
    }

    bool isAppSignatureAttribute(const QString& key)
    {
        static const QRegularExpression regex(QStringLiteral("^AndroidApp Signature(_[0-9]+)?$"));
        return regex.match(key).hasMatch();
    }

    bool isLinkAttribute(const QString& key)
    {
        return isAdditionalUrlAttribute(key) || isAppAttribute(key);
    }

    // "AndroidApp_1" belongs to "AndroidApp Signature_1". Apps linked by Keepass2Android have no signature.
    QString appSignatureKey(const QString& appKey)
    {
        if (appKey != AppKey && !appKey.startsWith(AppKey + QLatin1Char('_'))) {
            return {};
        }
        return AppSignatureKey + appKey.mid(AppKey.size());
    }

    QString nextFreeKey(const EntryAttributes* attributes, const QString& prefix)
    {
        int number = 1;
        while (attributes->hasKey(prefix + QString::number(number))) {
            ++number;
        }
        return prefix + QString::number(number);
    }

    QList<VaultSession::LinkItem> readLinks(const EntryAttributes* attributes)
    {
        QStringList keys;
        for (const auto& key : attributes->customKeys()) {
            if (isLinkAttribute(key) && !attributes->isProtected(key)) {
                keys.append(key);
            }
        }
        // KP2A_URL_2 comes before KP2A_URL_10
        const auto sortKey = [](const QString& key) {
            static const QRegularExpression number(QStringLiteral("[0-9]+$"));
            const auto match = number.match(key);
            return match.hasMatch() ? std::make_pair(key.left(match.capturedStart()), match.captured().toULongLong())
                                    : std::make_pair(key, 0ULL);
        };
        std::sort(keys.begin(), keys.end(), [&](const QString& left, const QString& right) {
            return sortKey(left) < sortKey(right);
        });

        QList<VaultSession::LinkItem> websites;
        QList<VaultSession::LinkItem> apps;
        for (const auto& key : asConst(keys)) {
            auto link = VaultSession::parseLink(attributes->value(key));
            if (link.value.isEmpty()) {
                continue;
            }
            link.key = key;
            link.app = link.app || isAppAttribute(key);
            const auto signatureKey = appSignatureKey(key);
            link.verified = !signatureKey.isEmpty() && !attributes->value(signatureKey).isEmpty();
            (link.app ? apps : websites).append(link);
        }
        return websites + apps;
    }

    void writeLinks(EntryAttributes* attributes, const QList<VaultSession::LinkItem>& links)
    {
        QSet<QString> keysToKeep;
        for (const auto& link : links) {
            // Older Keepass2Android versions show a link without a number as a custom field, so it gets a new name
            if (link.key != EntryAttributes::AdditionalUrlAttribute) {
                keysToKeep.insert(link.key);
            }
        }
        for (const auto& existing : readLinks(attributes)) {
            if (keysToKeep.contains(existing.key)) {
                continue;
            }
            attributes->remove(existing.key);
            const auto signatureKey = appSignatureKey(existing.key);
            if (!signatureKey.isEmpty()) {
                attributes->remove(signatureKey);
            }
        }
        for (const auto& link : links) {
            const auto value = link.value.trimmed();
            if (value.isEmpty() || (keysToKeep.contains(link.key) && attributes->hasKey(link.key))) {
                continue;
            }
            if (link.app) {
                attributes->set(nextFreeKey(attributes, AppKey), AppScheme + value);
            } else {
                attributes->set(nextFreeKey(attributes, EntryAttributes::AdditionalUrlAttribute + QLatin1Char('_')),
                                value);
            }
        }
    }

    bool isFieldVisible(const QString& key)
    {
        return !key.startsWith(TemplatePrefix) && key != Kp2aTemplateIdKey && !EntryAttributes::isPasskeyAttribute(key)
               && key != EntryAttributes::RememberCmdExecAttr && !isTotpAttribute(key) && !isLinkAttribute(key)
               && !isAppSignatureAttribute(key);
    }

    bool isMasked(const EntryAttributes* attributes, const QString& key)
    {
        return key == EntryAttributes::PasswordKey || attributes->isProtected(key);
    }

    bool isCustomField(const QString& key)
    {
        return !EntryAttributes::isDefaultAttribute(key) && isFieldVisible(key);
    }

    int fieldPosition(const EntryAttributes* attributes, const QString& key)
    {
        bool valid;
        const auto position = attributes->value(TemplatePosition + key).toInt(&valid);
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

    bool isInSubtree(const Group* group, const Group* ancestor)
    {
        for (const auto* cursor = group; cursor != nullptr && ancestor != nullptr; cursor = cursor->parentGroup()) {
            if (cursor == ancestor) {
                return true;
            }
        }
        return false;
    }

    QUuid parseTemplateUuidLink(const QString& rawLink)
    {
        const auto link = rawLink.trimmed();
        if (link.isEmpty()) {
            return {};
        }
        if (link.size() == 32) {
            const auto isHex = std::all_of(link.cbegin(), link.cend(), [](const QChar ch) {
                return (ch >= QLatin1Char('0') && ch <= QLatin1Char('9'))
                       || (ch >= QLatin1Char('a') && ch <= QLatin1Char('f'))
                       || (ch >= QLatin1Char('A') && ch <= QLatin1Char('F'));
            });
            if (isHex) {
                return QUuid::fromRfc4122(QByteArray::fromHex(link.toLatin1()));
            }
        }
        return QUuid::fromString(link);
    }

    bool isTemplateEntry(const Database& database, const Entry& entry)
    {
        if (entry.isRecycled()) {
            return false;
        }
        const auto* attributes = entry.attributes();
        if (attributes->hasKey(TemplateMarker)) {
            const auto marker = attributes->value(TemplateMarker).trimmed();
            return !marker.isEmpty() && marker != QLatin1String("0")
                   && marker.compare(QLatin1String("false"), Qt::CaseInsensitive) != 0;
        }
        return isInSubtree(entry.group(), database.metadata()->entryTemplatesGroup());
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
            return isProtectedAttr ? VaultSession::FieldType::ProtectedMultiline : VaultSession::FieldType::Multiline;
        }
        if (trimmed.compare(QLatin1String("Inline URL"), Qt::CaseInsensitive) == 0
            || trimmed.compare(QLatin1String("URL"), Qt::CaseInsensitive) == 0) {
            return VaultSession::FieldType::Url;
        }
        if (trimmed.compare(QLatin1String("YearMonth"), Qt::CaseInsensitive) == 0
            || trimmed.compare(QLatin1String("Year-Month"), Qt::CaseInsensitive) == 0
            || trimmed.compare(QLatin1String("Year Month"), Qt::CaseInsensitive) == 0
            || trimmed.compare(QLatin1String("Card Expiry"), Qt::CaseInsensitive) == 0) {
            return VaultSession::FieldType::YearMonth;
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
            return isProtectedAttr ? VaultSession::FieldType::ProtectedMultiline : VaultSession::FieldType::Multiline;
        }
        if (isProtectedAttr || key == EntryAttributes::PasswordKey) {
            return VaultSession::FieldType::ProtectedInline;
        }
        return VaultSession::FieldType::Inline;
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
            return QStringLiteral("Date");
        case VaultSession::FieldType::YearMonth:
            return QStringLiteral("YearMonth");
        case VaultSession::FieldType::Divider:
            return QStringLiteral("Divider");
        }
        return QStringLiteral("Inline");
    }

    QList<VaultSession::TemplateField> parseTemplateSchema(const Entry& definition)
    {
        const auto* attributes = definition.attributes();
        struct PositionedKey
        {
            QString key;
            int position = 0;
        };
        QList<PositionedKey> positioned;
        for (const auto& attrKey : attributes->keys()) {
            if (!attrKey.startsWith(TemplatePosition)) {
                continue;
            }
            const auto fieldKey = attrKey.mid(TemplatePosition.size());
            if (fieldKey.isEmpty() || fieldKey.startsWith(TemplatePrefix)) {
                continue;
            }
            bool ok = false;
            const int pos = attributes->value(attrKey).toInt(&ok);
            positioned.append({fieldKey, ok ? pos : std::numeric_limits<int>::max()});
        }

        QList<VaultSession::TemplateField> fields;
        if (!positioned.isEmpty()) {
            std::stable_sort(positioned.begin(), positioned.end(), [](const PositionedKey& a, const PositionedKey& b) {
                if (a.position != b.position) {
                    return a.position < b.position;
                }
                return QString::compare(a.key, b.key, Qt::CaseInsensitive) < 0;
            });
            for (const auto& entryKey : positioned) {
                const auto& key = entryKey.key;
                const auto titleKey = TemplateTitle + key;
                QString label = key == EntryAttributes::UserNameKey ? VaultSession::tr("Username") : key;
                if (!attributes->isProtected(titleKey) && !attributes->value(titleKey).isEmpty()) {
                    label = attributes->value(titleKey);
                }
                const auto typeKey = TemplateType + key;
                const auto typeStr = attributes->isProtected(typeKey) ? QString() : attributes->value(typeKey);
                const bool isProtectedAttr = attributes->isProtected(key);
                const auto fieldType = parseFieldType(typeStr, isProtectedAttr, key);
                const bool isDivider = (fieldType == VaultSession::FieldType::Divider);
                const bool protectedValue = !isDivider
                                            && (fieldType == VaultSession::FieldType::ProtectedInline
                                                || fieldType == VaultSession::FieldType::ProtectedMultiline
                                                || isProtectedAttr || key == EntryAttributes::PasswordKey);
                const bool custom = isDivider ? true : !EntryAttributes::isDefaultAttribute(key);
                const auto defaultValue = isDivider ? QString() : attributes->value(key);
                fields.append({key, label, fieldType, protectedValue, custom, entryKey.position, defaultValue});
            }
            return fields;
        }

        // Plain KeePass templates without _etm_position_* attributes: derive fields from populated attrs
        int pos = 0;
        for (const auto& key : EntryAttributes::DefaultAttributes) {
            if (key == EntryAttributes::TitleKey) {
                continue;
            }
            if (!attributes->value(key).isEmpty() || attributes->hasKey(TemplateTitle + key)
                || attributes->hasKey(TemplateType + key)) {
                const auto titleKey = TemplateTitle + key;
                QString label = key == EntryAttributes::UserNameKey ? VaultSession::tr("Username") : key;
                if (!attributes->isProtected(titleKey) && !attributes->value(titleKey).isEmpty()) {
                    label = attributes->value(titleKey);
                }
                const auto typeKey = TemplateType + key;
                const auto typeStr = attributes->isProtected(typeKey) ? QString() : attributes->value(typeKey);
                const bool isProtectedAttr = attributes->isProtected(key);
                const auto fieldType = parseFieldType(typeStr, isProtectedAttr, key);
                const bool protectedValue = fieldType == VaultSession::FieldType::ProtectedInline
                                            || fieldType == VaultSession::FieldType::ProtectedMultiline
                                            || isProtectedAttr || key == EntryAttributes::PasswordKey;
                fields.append({key, label, fieldType, protectedValue, false, pos++, attributes->value(key)});
            }
        }
        for (const auto& key : attributes->customKeys()) {
            if (!isFieldVisible(key)) {
                continue;
            }
            const auto titleKey = TemplateTitle + key;
            QString label = key;
            if (!attributes->isProtected(titleKey) && !attributes->value(titleKey).isEmpty()) {
                label = attributes->value(titleKey);
            }
            const auto typeKey = TemplateType + key;
            const auto typeStr = attributes->isProtected(typeKey) ? QString() : attributes->value(typeKey);
            const bool isProtectedAttr = attributes->isProtected(key);
            const auto fieldType = parseFieldType(typeStr, isProtectedAttr, key);
            const bool protectedValue = fieldType == VaultSession::FieldType::ProtectedInline
                                        || fieldType == VaultSession::FieldType::ProtectedMultiline || isProtectedAttr;
            fields.append({key, label, fieldType, protectedValue, true, pos++, attributes->value(key)});
        }
        return fields;
    }

    QList<VaultSession::TemplateInfo> builtInTemplates()
    {
        QList<VaultSession::TemplateInfo> list;

        {
            VaultSession::TemplateInfo card;
            card.id = QStringLiteral("builtin:credit-card");
            card.name = VaultSession::tr("Credit Card");
            card.iconNumber = 66;
            card.builtIn = true;
            card.fields = {
                {QStringLiteral("Cardholder"),
                 VaultSession::tr("Cardholder"),
                 VaultSession::FieldType::Inline,
                 false,
                 true,
                 0,
                 {}},
                {QStringLiteral("Card Number"),
                 VaultSession::tr("Card Number"),
                 VaultSession::FieldType::Inline,
                 false,
                 true,
                 1,
                 {}},
                {QStringLiteral("Valid From"),
                 VaultSession::tr("Valid From"),
                 VaultSession::FieldType::YearMonth,
                 false,
                 true,
                 2,
                 {}},
                {QStringLiteral("Expiration Date"),
                 VaultSession::tr("Expiration Date"),
                 VaultSession::FieldType::YearMonth,
                 false,
                 true,
                 3,
                 {}},
                {QStringLiteral("CVV"),
                 VaultSession::tr("CVV"),
                 VaultSession::FieldType::ProtectedInline,
                 true,
                 true,
                 4,
                 {}},
                {QStringLiteral("PIN"),
                 VaultSession::tr("PIN"),
                 VaultSession::FieldType::ProtectedInline,
                 true,
                 true,
                 5,
                 {}},
                {QStringLiteral("Issuer"),
                 VaultSession::tr("Issuer"),
                 VaultSession::FieldType::Inline,
                 false,
                 true,
                 6,
                 {}},
            };
            list.append(std::move(card));
        }

        {
            VaultSession::TemplateInfo bank;
            bank.id = QStringLiteral("builtin:bank-account");
            bank.name = VaultSession::tr("Bank Account");
            bank.iconNumber = 37;
            bank.builtIn = true;
            bank.fields = {
                {QStringLiteral("Bank Name"),
                 VaultSession::tr("Bank Name"),
                 VaultSession::FieldType::Inline,
                 false,
                 true,
                 0,
                 {}},
                {QStringLiteral("Account Holder"),
                 VaultSession::tr("Account Holder"),
                 VaultSession::FieldType::Inline,
                 false,
                 true,
                 1,
                 {}},
                {QStringLiteral("Account Number"),
                 VaultSession::tr("Account Number"),
                 VaultSession::FieldType::ProtectedInline,
                 true,
                 true,
                 2,
                 {}},
                {QStringLiteral("Routing / Sort Code"),
                 VaultSession::tr("Routing / Sort Code"),
                 VaultSession::FieldType::Inline,
                 false,
                 true,
                 3,
                 {}},
                {QStringLiteral("IBAN"), VaultSession::tr("IBAN"), VaultSession::FieldType::Inline, false, true, 4, {}},
                {QStringLiteral("SWIFT / BIC"),
                 VaultSession::tr("SWIFT / BIC"),
                 VaultSession::FieldType::Inline,
                 false,
                 true,
                 5,
                 {}},
                {QStringLiteral("PIN"),
                 VaultSession::tr("PIN"),
                 VaultSession::FieldType::ProtectedInline,
                 true,
                 true,
                 6,
                 {}},
            };
            list.append(std::move(bank));
        }

        {
            VaultSession::TemplateInfo note;
            note.id = QStringLiteral("builtin:secure-note");
            note.name = VaultSession::tr("Secure Note");
            note.iconNumber = 44;
            note.builtIn = true;
            note.fields = {
                {EntryAttributes::NotesKey,
                 VaultSession::tr("Notes"),
                 VaultSession::FieldType::Multiline,
                 false,
                 false,
                 0,
                 {}},
            };
            list.append(std::move(note));
        }

        {
            VaultSession::TemplateInfo wifi;
            wifi.id = QStringLiteral("builtin:wifi");
            wifi.name = VaultSession::tr("Wi-Fi Network");
            wifi.iconNumber = 1;
            wifi.builtIn = true;
            wifi.fields = {
                {QStringLiteral("SSID"), VaultSession::tr("SSID"), VaultSession::FieldType::Inline, false, true, 0, {}},
                {EntryAttributes::PasswordKey,
                 VaultSession::tr("Password"),
                 VaultSession::FieldType::ProtectedInline,
                 true,
                 false,
                 1,
                 {}},
                {QStringLiteral("Security"),
                 VaultSession::tr("Security"),
                 VaultSession::FieldType::Inline,
                 false,
                 true,
                 2,
                 {}},
            };
            list.append(std::move(wifi));
        }

        {
            VaultSession::TemplateInfo identity;
            identity.id = QStringLiteral("builtin:identity");
            identity.name = VaultSession::tr("Identity");
            identity.iconNumber = 9;
            identity.builtIn = true;
            identity.fields = {
                {QStringLiteral("Full Name"),
                 VaultSession::tr("Full Name"),
                 VaultSession::FieldType::Inline,
                 false,
                 true,
                 0,
                 {}},
                {QStringLiteral("Date of Birth"),
                 VaultSession::tr("Date of Birth"),
                 VaultSession::FieldType::Date,
                 false,
                 true,
                 1,
                 {}},
                {QStringLiteral("Email"),
                 VaultSession::tr("Email"),
                 VaultSession::FieldType::Inline,
                 false,
                 true,
                 2,
                 {}},
                {QStringLiteral("Phone"),
                 VaultSession::tr("Phone"),
                 VaultSession::FieldType::Inline,
                 false,
                 true,
                 3,
                 {}},
                {QStringLiteral("Address"),
                 VaultSession::tr("Address"),
                 VaultSession::FieldType::Multiline,
                 false,
                 true,
                 4,
                 {}},
                {QStringLiteral("ID Number"),
                 VaultSession::tr("ID Number"),
                 VaultSession::FieldType::ProtectedInline,
                 true,
                 true,
                 5,
                 {}},
                {QStringLiteral("ID Expiration Date"),
                 VaultSession::tr("ID Expiration Date"),
                 VaultSession::FieldType::Date,
                 false,
                 true,
                 6,
                 {}},
            };
            list.append(std::move(identity));
        }

        {
            VaultSession::TemplateInfo sshKey;
            sshKey.id = QStringLiteral("builtin:ssh-key");
            sshKey.name = VaultSession::tr("SSH Key");
            sshKey.iconNumber = 30;
            sshKey.builtIn = true;
            sshKey.fields = {
                {QStringLiteral("Key Type"),
                 VaultSession::tr("Key Type"),
                 VaultSession::FieldType::Inline,
                 false,
                 true,
                 0,
                 {}},
                {QStringLiteral("Fingerprint"),
                 VaultSession::tr("Fingerprint"),
                 VaultSession::FieldType::Inline,
                 false,
                 true,
                 1,
                 {}},
                {QStringLiteral("Public Key"),
                 VaultSession::tr("Public Key"),
                 VaultSession::FieldType::Multiline,
                 false,
                 true,
                 2,
                 {}},
                {EntryAttributes::PasswordKey,
                 VaultSession::tr("Passphrase"),
                 VaultSession::FieldType::ProtectedInline,
                 true,
                 false,
                 3,
                 {}},
            };
            list.append(std::move(sshKey));
        }

        return list;
    }

    bool canRenameField(const EntryAttributes* attributes,
                        const Entry* definition,
                        const QList<VaultSession::TemplateField>& schema,
                        const QString& key)
    {
        const auto titleKey = TemplateTitle + key;
        if (!isCustomField(key) || (attributes && attributes->hasKey(titleKey))
            || (definition && definition->attributes()->hasKey(titleKey))) {
            return false;
        }
        for (const auto& sf : schema) {
            if (sf.type != VaultSession::FieldType::Divider && sf.key == key) {
                return false;
            }
        }
        return true;
    }

    const Entry* findTemplateByName(const Database& database, const QString& name)
    {
        for (const auto* entry : database.rootGroup()->entriesRecursive(false)) {
            if (!entry || !isTemplateEntry(database, *entry)) {
                continue;
            }
            const auto* attrs = entry->attributes();
            if (!isMasked(attrs, EntryAttributes::TitleKey) && entry->title().compare(name, Qt::CaseInsensitive) == 0) {
                return entry;
            }
        }
        return nullptr;
    }

    std::optional<VaultSession::TemplateInfo> findBuiltInTemplate(const QString& idOrName)
    {
        const auto trimmed = idOrName.trimmed();
        if (trimmed.isEmpty()) {
            return std::nullopt;
        }
        for (const auto& tmpl : builtInTemplates()) {
            if (tmpl.id.compare(trimmed, Qt::CaseInsensitive) == 0
                || tmpl.name.compare(trimmed, Qt::CaseInsensitive) == 0) {
                return tmpl;
            }
        }
        return std::nullopt;
    }

    const Entry* findTemplate(const Database& database, const Entry& entry)
    {
        const auto isValidDef = [&database](const Entry* definition) {
            return definition
                   && (definition->attributes()->hasKey(TemplateMarker)
                       || isInSubtree(definition->group(), database.metadata()->entryTemplatesGroup()));
        };

        const auto templateId = parseTemplateUuidLink(entry.attributes()->value(TemplateUuid));
        if (!templateId.isNull()) {
            if (const auto* definition = database.rootGroup()->findEntryByUuid(templateId); isValidDef(definition)) {
                return definition;
            }
        }

        const auto kp2aRaw = entry.attributes()->value(Kp2aTemplateIdKey).trimmed();
        if (!kp2aRaw.isEmpty()) {
            const auto kp2aUuid = parseTemplateUuidLink(kp2aRaw);
            if (!kp2aUuid.isNull()) {
                if (const auto* definition = database.rootGroup()->findEntryByUuid(kp2aUuid); isValidDef(definition)) {
                    return definition;
                }
            }
            if (const auto builtIn = findBuiltInTemplate(kp2aRaw)) {
                if (const auto* materialized = findTemplateByName(database, builtIn->name)) {
                    return materialized;
                }
            }
            if (const auto* byName = findTemplateByName(database, kp2aRaw)) {
                return byName;
            }
        }
        return nullptr;
    }

    struct TemplateIndex
    {
        QSet<const Entry*> templateSet;
        QHash<QUuid, const Entry*> validDefsByUuid;
        QHash<QString, const Entry*> templatesByNameLower;
        QList<VaultSession::TemplateInfo> templates;
        QHash<QString, QString> canonicalByIdUpper;
        QHash<QString, QString> canonicalByNameLower;
        QHash<QString, QString> builtInIdToCanonicalId;
    };

    TemplateIndex buildTemplateIndex(const Database& database, const QList<Entry*>& allEntries)
    {
        TemplateIndex index;
        const auto* templatesGroup = database.metadata()->entryTemplatesGroup();
        QList<VaultSession::TemplateInfo> dbTemplates;
        QSet<QString> existingNames;

        for (const auto* entry : allEntries) {
            if (!entry) {
                continue;
            }
            const auto* attrs = entry->attributes();
            if (!entry->isRecycled()
                && (attrs->hasKey(TemplateMarker) || isInSubtree(entry->group(), templatesGroup))) {
                index.validDefsByUuid.insert(entry->uuid(), entry);
            }
            if (!isTemplateEntry(database, *entry)) {
                continue;
            }
            index.templateSet.insert(entry);
            const bool titleMasked = isMasked(attrs, EntryAttributes::TitleKey);
            if (!titleMasked && !entry->title().isEmpty()) {
                const QString nameLower = entry->title().toLower();
                if (!index.templatesByNameLower.contains(nameLower)) {
                    index.templatesByNameLower.insert(nameLower, entry);
                }
            }
            const auto name =
                (!titleMasked && !entry->title().isEmpty()) ? entry->title() : VaultSession::tr("Untitled template");
            VaultSession::TemplateInfo info;
            info.id = Tools::uuidToHex(entry->uuid()).toUpper();
            info.entryUuid = entry->uuid();
            info.name = name;
            info.iconNumber = entry->iconNumber();
            info.iconUuid = entry->iconUuid();
            info.builtIn = false;
            info.fields = parseTemplateSchema(*entry);
            dbTemplates.append(std::move(info));
            existingNames.insert(name.toLower());
        }

        std::sort(dbTemplates.begin(),
                  dbTemplates.end(),
                  [](const VaultSession::TemplateInfo& a, const VaultSession::TemplateInfo& b) {
                      return QString::compare(a.name, b.name, Qt::CaseInsensitive) < 0;
                  });
        index.templates = std::move(dbTemplates);

        for (auto& builtIn : builtInTemplates()) {
            if (!existingNames.contains(builtIn.name.toLower())) {
                index.templates.append(std::move(builtIn));
            }
        }

        for (const auto& tmpl : asConst(index.templates)) {
            index.canonicalByIdUpper.insert(tmpl.id.toUpper(), tmpl.id);
            index.canonicalByNameLower.insert(tmpl.name.toLower(), tmpl.id);
        }
        for (const auto& builtIn : builtInTemplates()) {
            const auto canonical = index.canonicalByNameLower.value(builtIn.name.toLower(), builtIn.id);
            index.builtInIdToCanonicalId.insert(builtIn.id.toLower(), canonical);
        }
        return index;
    }

    QString
    resolveEntryTemplateInfoFast(const TemplateIndex& tmplIndex, const Entry& entry, QString* outTemplateName = nullptr)
    {
        const Entry* definition = nullptr;
        const auto templateId = parseTemplateUuidLink(entry.attributes()->value(TemplateUuid));
        if (!templateId.isNull()) {
            definition = tmplIndex.validDefsByUuid.value(templateId, nullptr);
        }
        const auto kp2aRaw = entry.attributes()->value(Kp2aTemplateIdKey).trimmed();
        std::optional<VaultSession::TemplateInfo> builtIn;
        if (!definition && !kp2aRaw.isEmpty()) {
            const auto kp2aUuid = parseTemplateUuidLink(kp2aRaw);
            if (!kp2aUuid.isNull()) {
                definition = tmplIndex.validDefsByUuid.value(kp2aUuid, nullptr);
            }
            if (!definition) {
                builtIn = findBuiltInTemplate(kp2aRaw);
                if (builtIn) {
                    definition = tmplIndex.templatesByNameLower.value(builtIn->name.toLower(), nullptr);
                }
            }
            if (!definition) {
                definition = tmplIndex.templatesByNameLower.value(kp2aRaw.toLower(), nullptr);
            }
        }

        if (definition) {
            if (outTemplateName && !isMasked(definition->attributes(), EntryAttributes::TitleKey)) {
                *outTemplateName = definition->title();
            }
            return Tools::uuidToHex(definition->uuid()).toUpper();
        }
        if (!kp2aRaw.isEmpty()) {
            if (!builtIn) {
                builtIn = findBuiltInTemplate(kp2aRaw);
            }
            if (builtIn) {
                if (outTemplateName) {
                    *outTemplateName = builtIn->name;
                }
                return builtIn->id;
            }
        }
        if (outTemplateName) {
            outTemplateName->clear();
        }
        return {};
    }

    struct ExtendedQueryPredicates
    {
        bool favorite = false;
        bool totp = false;
        bool passkey = false;
        bool weak = false;
        bool reused = false;
        bool expiring = false;
        bool recycled = false;
        QString remainingQuery;
    };

    ExtendedQueryPredicates parseExtendedQuery(const QString& raw)
    {
        ExtendedQueryPredicates pred;
        QStringList kept;
        QStringList rawTokens;
        bool inQuotes = false;
        QString current;
        for (int i = 0; i < raw.size(); ++i) {
            const QChar ch = raw.at(i);
            if (ch == QLatin1Char('"') && (i == 0 || raw.at(i - 1) != QLatin1Char('\\'))) {
                inQuotes = !inQuotes;
                current.append(ch);
            } else if (!inQuotes && ch.isSpace()) {
                if (!current.isEmpty()) {
                    rawTokens.append(current);
                    current.clear();
                }
            } else {
                current.append(ch);
            }
        }
        if (!current.isEmpty()) {
            rawTokens.append(current);
        }

        for (int i = 0; i < rawTokens.size(); ++i) {
            const QString& tok = rawTokens.at(i);
            const bool adjacentOr = (i > 0 && rawTokens.at(i - 1) == QLatin1String("|"))
                                    || (i + 1 < rawTokens.size() && rawTokens.at(i + 1) == QLatin1String("|"));
            if (!adjacentOr && !tok.startsWith(QLatin1Char('-')) && !tok.startsWith(QLatin1Char('!'))) {
                const QString lower = tok.toLower();
                if (lower == QLatin1String("is:favorite") || lower == QLatin1String("is:fav")) {
                    pred.favorite = true;
                    continue;
                }
                if (lower == QLatin1String("is:totp") || lower == QLatin1String("is:otp")
                    || lower == QLatin1String("is:2fa")) {
                    pred.totp = true;
                    continue;
                }
                if (lower == QLatin1String("is:passkey")) {
                    pred.passkey = true;
                    continue;
                }
                if (lower == QLatin1String("is:weak")) {
                    pred.weak = true;
                    continue;
                }
                if (lower == QLatin1String("is:reused")) {
                    pred.reused = true;
                    continue;
                }
                if (lower == QLatin1String("is:expiring")) {
                    pred.expiring = true;
                    continue;
                }
                if (lower == QLatin1String("is:recycled")) {
                    pred.recycled = true;
                    continue;
                }
            }
            kept.append(tok);
        }
        pred.remainingQuery = kept.join(QLatin1Char(' ')).trimmed();
        return pred;
    }

    bool isFavoriteTag(const QString& tag)
    {
        return tag.trimmed().compare(FavoriteTagName, Qt::CaseInsensitive) == 0;
    }

    bool isFavoriteEntry(const Entry& entry)
    {
        const auto tags = entry.tagList();
        return std::any_of(tags.cbegin(), tags.cend(), [](const QString& tag) { return isFavoriteTag(tag); });
    }

    bool isExpiringSoonEntry(const Entry& entry, const QDateTime& nowUtc)
    {
        if (!entry.timeInfo().expires()) {
            return false;
        }
        const auto expiryUtc = entry.timeInfo().expiryTime().toUTC();
        return expiryUtc > nowUtc && expiryUtc <= nowUtc.addDays(30);
    }

    QString resolveEntryTemplateInfo(const Database& database, const Entry& entry, QString* outTemplateName = nullptr)
    {
        if (const auto* definition = findTemplate(database, entry)) {
            if (outTemplateName && !isMasked(definition->attributes(), EntryAttributes::TitleKey)) {
                *outTemplateName = definition->title();
            }
            return Tools::uuidToHex(definition->uuid()).toUpper();
        }

        const auto kp2aRaw = entry.attributes()->value(Kp2aTemplateIdKey).trimmed();
        if (!kp2aRaw.isEmpty()) {
            if (const auto builtIn = findBuiltInTemplate(kp2aRaw)) {
                if (outTemplateName) {
                    *outTemplateName = builtIn->name;
                }
                return builtIn->id;
            }
        }
        if (outTemplateName) {
            outTemplateName->clear();
        }
        return {};
    }

    bool isRegularEntry(const Database& database, const Entry& entry)
    {
        return !entry.isRecycled() && !isTemplateEntry(database, entry);
    }

    VaultSession::GroupItem buildGroupItem(const Database& db, const Group* group)
    {
        VaultSession::GroupItem item;
        if (!group) {
            return item;
        }
        const auto* rootGroup = db.rootGroup();
        const auto* recycleBin = db.metadata()->recycleBin();
        const auto* templatesGroup = db.metadata()->entryTemplatesGroup();
        const auto* parent = group->parentGroup();
        const bool isRoot = (group == rootGroup);
        const bool isBin = (group == recycleBin);
        const bool isTemplates = (group == templatesGroup);
        const bool isRecycled = !isRoot && !isBin && group->isRecycled();
        int count = 0;
        const auto groupEntries = group->entriesRecursive(false);
        if (isBin || isTemplates || isRecycled) {
            count = groupEntries.size();
        } else {
            for (const auto* entry : groupEntries) {
                if (isRegularEntry(db, *entry)) {
                    ++count;
                }
            }
        }
        item.id = group->uuid();
        item.parent = parent ? parent->uuid() : QUuid();
        item.name = group->name();
        item.isRecycleBin = isBin;
        item.iconNumber = group->iconNumber();
        item.iconUuid = group->iconUuid();
        item.entryCount = count;
        item.isTemplatesGroup = isTemplates;
        item.notes = group->notes();
        item.isRoot = isRoot;
        item.isRecycled = isRecycled;
        item.canDelete = !isRoot && !isBin;
        item.canRestore = isRecycled;

        item.searchingEnabled = static_cast<int>(group->searchingEnabled());
        item.autoTypeEnabled = static_cast<int>(group->autoTypeEnabled());
        item.parentSearchingResolved = parent ? parent->resolveSearchingEnabled() : true;
        item.parentAutoTypeResolved = parent ? parent->resolveAutoTypeEnabled() : true;
        item.defaultAutoTypeSequence = group->defaultAutoTypeSequence();
        item.effectiveAutoTypeSequence = group->effectiveAutoTypeSequence();
        item.parentEffectiveAutoTypeSequence =
            parent ? parent->effectiveAutoTypeSequence() : Group::RootAutoTypeSequence;
        item.expires = group->timeInfo().expires();
        item.expiryTime = group->timeInfo().expiryTime().toLocalTime();

        item.browserHideEntries = static_cast<int>(group->resolveCustomDataTriState(BrowserHideEntryKey, false));
        item.browserSkipAutoSubmit =
            static_cast<int>(group->resolveCustomDataTriState(BrowserSkipAutoSubmitKey, false));
        item.browserOnlyHttpAuth = static_cast<int>(group->resolveCustomDataTriState(BrowserOnlyHttpAuthKey, false));
        item.browserNotHttpAuth = static_cast<int>(group->resolveCustomDataTriState(BrowserNotHttpAuthKey, false));
        item.browserOmitWww = static_cast<int>(group->resolveCustomDataTriState(BrowserOmitWwwKey, false));
        item.parentBrowserHideResolved = parent ? parent->resolveBrowserOptionEnabled(BrowserHideEntryKey) : false;
        item.parentBrowserSkipAutoSubmitResolved =
            parent ? parent->resolveBrowserOptionEnabled(BrowserSkipAutoSubmitKey) : false;
        item.parentBrowserOnlyHttpAuthResolved =
            parent ? parent->resolveBrowserOptionEnabled(BrowserOnlyHttpAuthKey) : false;
        item.parentBrowserNotHttpAuthResolved =
            parent ? parent->resolveBrowserOptionEnabled(BrowserNotHttpAuthKey) : false;
        item.parentBrowserOmitWwwResolved = parent ? parent->resolveBrowserOptionEnabled(BrowserOmitWwwKey) : false;
        if (group->customData() && group->customData()->contains(BrowserRestrictKey)) {
            item.browserRestrictKey = group->customData()->value(BrowserRestrictKey);
        }
        item.parentBrowserRestrictKey = parent ? parent->resolveCustomDataString(BrowserRestrictKey) : QString();
        return item;
    }

    QString effectiveEntryPassword(const Entry& entry)
    {
        const auto rawPassword = entry.password();
        if (rawPassword.isEmpty()) {
            return {};
        }
        return EntryPlaceholders::matchReference(rawPassword).hasMatch()
                   ? entry.resolveMultiplePlaceholders(rawPassword)
                   : rawPassword;
    }

    constexpr int PasswordDigestKeySize = 32;

    // Keyed with a random per-unlock secret (see VaultSession::resetPasswordDigestState) so cached digests are
    // not plain SHA-256(password) values that could be correlated across sessions or brute-forced from a dump.
    QByteArray passwordDigest(const QByteArray& key, const QString& effectivePassword)
    {
        QByteArray utf8 = effectivePassword.toUtf8();
        const QByteArray digest = QMessageAuthenticationCode::hash(utf8, key, QCryptographicHash::Sha256);
        VaultSession::scrubSecret(utf8);
        return digest;
    }

    QByteArray rawPasswordDigestForReuse(const QByteArray& key, const Entry& entry)
    {
        auto rawPassword = entry.password();
        if (rawPassword.isEmpty() || rawPassword.startsWith(QLatin1String("{REF:"), Qt::CaseInsensitive)) {
            return {};
        }
        auto digest = passwordDigest(key, rawPassword);
        VaultSession::scrubSecret(rawPassword);
        return digest;
    }

    bool isWeakQuality(VaultSession::PasswordStrength::Quality quality)
    {
        return quality == VaultSession::PasswordStrength::Quality::Bad
               || quality == VaultSession::PasswordStrength::Quality::Poor
               || quality == VaultSession::PasswordStrength::Quality::Weak;
    }

    QString tryUnprotectedAttr(const EntryAttributes* attributes, const QString& key)
    {
        if (!attributes || !attributes->hasKey(key) || attributes->isProtected(key)) {
            return {};
        }
        return attributes->value(key).trimmed();
    }

    QString buildSmartEntrySubtitle(const Entry& entry,
                                    const QString& username,
                                    const QString& url,
                                    const QString& templateName,
                                    const QString& groupName)
    {
        if (!username.trimmed().isEmpty()) {
            return username.trimmed();
        }

        const auto* attributes = entry.attributes();
        const bool isCardLike =
            templateName.contains(QLatin1String("Card"), Qt::CaseInsensitive)
            || (attributes
                && (attributes->hasKey(QStringLiteral("Card Number")) || attributes->hasKey(QStringLiteral("CVV"))
                    || attributes->hasKey(QStringLiteral("Cardholder"))));
        if (isCardLike) {
            QString cardNum = tryUnprotectedAttr(attributes, QStringLiteral("Card Number"));
            if (cardNum.isEmpty()) {
                cardNum = tryUnprotectedAttr(attributes, QStringLiteral("Number"));
            }
            if (!cardNum.isEmpty()) {
                QString digits;
                for (const QChar ch : cardNum) {
                    if (ch >= QLatin1Char('0') && ch <= QLatin1Char('9')) {
                        digits.append(ch);
                    }
                }
                if (digits.size() >= 4) {
                    return QStringLiteral("•••• %1").arg(digits.right(4));
                }
            }
        }

        for (const auto& bankKey : {QStringLiteral("Bank Name"), QStringLiteral("Account Holder")}) {
            if (const auto val = tryUnprotectedAttr(attributes, bankKey); !val.isEmpty()) {
                return val;
            }
        }
        if (const auto ssid = tryUnprotectedAttr(attributes, QStringLiteral("SSID")); !ssid.isEmpty()) {
            return ssid;
        }
        for (const auto& idKey : {QStringLiteral("Email"), QStringLiteral("Full Name")}) {
            if (const auto val = tryUnprotectedAttr(attributes, idKey); !val.isEmpty()) {
                return val;
            }
        }
        const auto keyType = tryUnprotectedAttr(attributes, QStringLiteral("Key Type"));
        const auto fingerprint = tryUnprotectedAttr(attributes, QStringLiteral("Fingerprint"));
        if (!keyType.isEmpty() || !fingerprint.isEmpty()) {
            const auto shortFp = fingerprint.size() > 22 ? fingerprint.left(18) + QStringLiteral("…") : fingerprint;
            if (!keyType.isEmpty() && !shortFp.isEmpty()) {
                return QStringLiteral("%1 · %2").arg(keyType, shortFp);
            }
            return !keyType.isEmpty() ? keyType : shortFp;
        }

        const auto trimmedUrl = url.trimmed();
        if (!trimmedUrl.isEmpty()) {
            const QUrl parsed = QUrl::fromUserInput(trimmedUrl);
            return !parsed.host().isEmpty() ? parsed.host() : trimmedUrl;
        }

        if (!templateName.isEmpty()) {
            return templateName;
        }
        return groupName;
    }

    VaultSession::EntryItem makeEntryItem(const Database& database,
                                          const Entry& entry,
                                          const QDateTime& nowUtc,
                                          const TemplateIndex* tmplIndex = nullptr)
    {
        const auto* attributes = entry.attributes();
        const auto title = attributes->isProtected(EntryAttributes::TitleKey) ? QString() : entry.title();
        const auto username = attributes->isProtected(EntryAttributes::UserNameKey) ? QString() : entry.username();
        const auto url = attributes->isProtected(EntryAttributes::URLKey) ? QString() : entry.url();
        const auto groupName = entry.group() ? entry.group()->name() : QString();

        QString templateName;
        const QString templateId = tmplIndex ? resolveEntryTemplateInfoFast(*tmplIndex, entry, &templateName)
                                             : resolveEntryTemplateInfo(database, entry, &templateName);
        const bool recycled = entry.isRecycled();
        const auto& timeInfo = entry.timeInfo();
        const bool hasExpiry = timeInfo.expires();
        const QDateTime expiryUtc = hasExpiry ? timeInfo.expiryTime().toUTC() : QDateTime();
        const bool expired = hasExpiry && expiryUtc < nowUtc;
        const auto entryTags = entry.tagList();
        const bool isFav =
            std::any_of(entryTags.cbegin(), entryTags.cend(), [](const QString& tag) { return isFavoriteTag(tag); });

        VaultSession::EntryItem item;
        item.id = entry.uuid();
        item.title = title;
        item.username = username;
        item.hasTotp = entry.hasValidTotp();
        item.recycled = recycled;
        item.iconNumber = entry.iconNumber();
        item.iconUuid = entry.iconUuid();
        item.url = url;
        item.groupName = groupName;
        item.tags = entryTags;
        item.expired = expired;
        item.hasAttachments = !entry.attachments()->isEmpty();
        item.creationTime = timeInfo.creationTime().toLocalTime();
        item.lastModificationTime = timeInfo.lastModificationTime().toLocalTime();
        item.templateName = templateName;
        item.templateId = templateId;
        item.subtitle = buildSmartEntrySubtitle(entry, username, url, templateName, groupName);
        item.isFavorite = isFav;
        item.hasPasskey = entry.hasPasskey();
        item.expiringSoon = !recycled && !expired && hasExpiry && expiryUtc > nowUtc && expiryUtc <= nowUtc.addDays(30);
        return item;
    }

    bool validateAndBuildTotp(const VaultSession::TotpEdit& totpEdit,
                              const QSharedPointer<Totp::Settings>& currentSettings,
                              QSharedPointer<Totp::Settings>& outSettings,
                              QString* error)
    {
        if (totpEdit.action == VaultSession::TotpEdit::Action::Keep) {
            return true;
        }
        if (totpEdit.action == VaultSession::TotpEdit::Action::Remove) {
            outSettings.reset();
            return true;
        }

        const auto input = totpEdit.secretOrUri.trimmed();
        if (input.isEmpty()) {
            setError(error, VaultSession::tr("Enter a TOTP secret key or otpauth:// URI."));
            return false;
        }

        if (input.startsWith(QStringLiteral("otpauth://"), Qt::CaseInsensitive)) {
            const QUrl url(input);
            if (!url.isValid() || url.scheme() != QLatin1String("otpauth")
                || (!url.host().isEmpty() && url.host().compare(QLatin1String("totp"), Qt::CaseInsensitive) != 0)) {
                setError(error, VaultSession::tr("The otpauth:// URI is invalid."));
                return false;
            }
            auto parsed = Totp::parseSettings(input);
            if (parsed.isNull()) {
                setError(error, VaultSession::tr("The otpauth:// URI is invalid."));
                return false;
            }
            const auto rawKey = parsed->key.toUpper().remove(QLatin1Char(' ')).remove(QLatin1Char('=')).toLatin1();
            if (rawKey.isEmpty() || !Base32::sanitizeInput(rawKey).startsWith(rawKey)) {
                setError(error, VaultSession::tr("The TOTP secret must be valid Base32."));
                return false;
            }
            const auto validError = Totp::checkValidSettings(parsed);
            if (!validError.isEmpty()) {
                setError(error, validError);
                return false;
            }
            outSettings = std::move(parsed);
            return true;
        }

        const auto key = input.toUpper().remove(QLatin1Char(' ')).remove(QLatin1Char('=')).toLatin1();
        const auto sanitizedKey = Base32::sanitizeInput(key);
        if (key.isEmpty() || !sanitizedKey.startsWith(key)) {
            setError(error, VaultSession::tr("The TOTP secret must be valid Base32."));
            return false;
        }

        auto digits = Totp::DEFAULT_DIGITS;
        auto step = Totp::DEFAULT_STEP;
        auto algorithm = Totp::DEFAULT_ALGORITHM;
        QString encoderShortName;
        auto format = currentSettings ? currentSettings->format : Totp::DEFAULT_FORMAT;

        if (totpEdit.steam) {
            digits = Totp::STEAM_DIGITS;
            encoderShortName = Totp::STEAM_SHORTNAME;
        } else if (totpEdit.custom) {
            if (totpEdit.digits < 1 || totpEdit.digits > 10) {
                setError(error, VaultSession::tr("TOTP digits must be between 1 and 10."));
                return false;
            }
            if (totpEdit.step < 1 || totpEdit.step > 86400) {
                setError(error, VaultSession::tr("TOTP period must be between 1 and 86400 seconds."));
                return false;
            }
            if (totpEdit.algorithm != Totp::Sha1 && totpEdit.algorithm != Totp::Sha256
                && totpEdit.algorithm != Totp::Sha512) {
                setError(error, VaultSession::tr("Unsupported TOTP algorithm."));
                return false;
            }
            digits = totpEdit.digits;
            step = totpEdit.step;
            algorithm = static_cast<Totp::Algorithm>(totpEdit.algorithm);
            if (format == Totp::StorageFormat::LEGACY) {
                format = Totp::DEFAULT_FORMAT;
            }
        }

        auto created =
            Totp::createSettings(QString::fromLatin1(key), digits, step, format, encoderShortName, algorithm);
        const auto validError = Totp::checkValidSettings(created);
        if (!validError.isEmpty()) {
            setError(error, validError);
            return false;
        }
        outSettings = std::move(created);
        return true;
    }

    void applyTotpAttributes(Entry& entry, const QSharedPointer<Totp::Settings>& settings)
    {
        auto* attributes = entry.attributes();
        const QStringList totpKeys{
            Totp::ATTRIBUTE_OTP,
            Totp::ATTRIBUTE_SEED,
            Totp::ATTRIBUTE_SETTINGS,
            Totp::KP2_TOTP_SECRET,
            Totp::KP2_TOTP_ALGORITHM,
            Totp::KP2_TOTP_LENGTH,
            Totp::KP2_TOTP_PERIOD,
        };
        for (const auto& key : totpKeys) {
            if (attributes->contains(key)) {
                attributes->remove(key);
            }
        }

        if (!settings || settings->key.isEmpty()) {
            return;
        }

        const auto text = Totp::writeSettings(settings,
                                              entry.resolveMultiplePlaceholders(entry.title()),
                                              entry.resolveMultiplePlaceholders(entry.username()));
        if (settings->format != Totp::StorageFormat::LEGACY) {
            attributes->set(Totp::ATTRIBUTE_OTP, text, true);
        } else {
            attributes->set(Totp::ATTRIBUTE_SEED, settings->key, true);
            attributes->set(Totp::ATTRIBUTE_SETTINGS, text);
        }
    }

    struct TemplateResolution
    {
        bool hasChange = false;
        bool clearLink = false;
        const Entry* existingDef = nullptr;
        std::optional<VaultSession::TemplateInfo> builtInToCreate;
        QList<VaultSession::TemplateField> schema;
    };

    bool resolveTemplateEdit(const Database& database,
                             const Entry* existingEntry,
                             const VaultSession::EntryEdit& edit,
                             TemplateResolution& resolution,
                             QString* error)
    {
        if (!edit.templateId) {
            resolution.existingDef = existingEntry ? findTemplate(database, *existingEntry) : nullptr;
            if (resolution.existingDef) {
                resolution.schema = parseTemplateSchema(*resolution.existingDef);
            }
            return true;
        }

        const auto requested = edit.templateId->trimmed();
        resolution.hasChange = true;
        if (requested.isEmpty()) {
            resolution.clearLink = true;
            return true;
        }

        if (requested.startsWith(QLatin1String("builtin:"))) {
            const auto builtins = builtInTemplates();
            const auto it = std::find_if(
                builtins.cbegin(), builtins.cend(), [&requested](const auto& item) { return item.id == requested; });
            if (it == builtins.cend()) {
                setError(error, VaultSession::tr("The selected template is unavailable."));
                return false;
            }
            if (const auto* existingByName = findTemplateByName(database, it->name)) {
                resolution.existingDef = existingByName;
                resolution.schema = parseTemplateSchema(*existingByName);
                return true;
            }
            resolution.builtInToCreate = *it;
            resolution.schema = it->fields;
            return true;
        }

        const auto templateUuid = parseTemplateUuidLink(requested);
        const auto* def = !templateUuid.isNull() ? database.rootGroup()->findEntryByUuid(templateUuid) : nullptr;
        if (!def
            || (!isTemplateEntry(database, *def) && !def->attributes()->hasKey(TemplateMarker)
                && !isInSubtree(def->group(), database.metadata()->entryTemplatesGroup()))) {
            setError(error, VaultSession::tr("The selected template is unavailable."));
            return false;
        }
        resolution.existingDef = def;
        resolution.schema = parseTemplateSchema(*def);
        return true;
    }

    const Entry* materializeTemplateIfNeeded(Database& database, const TemplateResolution& resolution)
    {
        if (resolution.existingDef) {
            return resolution.existingDef;
        }
        if (!resolution.builtInToCreate) {
            return nullptr;
        }

        const auto& tmpl = *resolution.builtInToCreate;
        auto* templatesGroup = const_cast<Group*>(database.metadata()->entryTemplatesGroup());
        if (!templatesGroup) {
            for (auto* child : database.rootGroup()->children()) {
                if (child && !child->isRecycled()
                    && child->name().compare(VaultSession::tr("Templates"), Qt::CaseInsensitive) == 0) {
                    templatesGroup = child;
                    break;
                }
            }
            if (!templatesGroup) {
                templatesGroup = new Group();
                templatesGroup->setUuid(QUuid::createUuid());
                templatesGroup->setName(VaultSession::tr("Templates"));
                templatesGroup->setParent(database.rootGroup());
            }
            database.metadata()->setEntryTemplatesGroup(templatesGroup);
        }

        auto* def = new Entry();
        def->setUuid(QUuid::createUuid());
        def->setGroup(templatesGroup);
        def->setTitle(tmpl.name);
        if (!tmpl.iconUuid.isNull()) {
            def->setIcon(tmpl.iconUuid);
        } else if (tmpl.iconNumber > 0) {
            def->setIcon(tmpl.iconNumber);
        }
        auto* attrs = def->attributes();
        attrs->set(TemplateMarker, QStringLiteral("1"));
        for (const auto& field : tmpl.fields) {
            attrs->set(TemplatePosition + field.key, QString::number(field.position));
            attrs->set(TemplateTitle + field.key, field.label);
            attrs->set(TemplateType + field.key, fieldTypeString(field.type));
        }
        return def;
    }

    bool templateIncludesKey(const QList<VaultSession::TemplateField>& schema, const QString& key)
    {
        return std::any_of(schema.cbegin(), schema.cend(), [&key](const VaultSession::TemplateField& field) {
            return field.type != VaultSession::FieldType::Divider && field.key == key;
        });
    }

    struct PreparedEdit
    {
        QSet<QString> keysToKeep;
        QJsonArray requestedOrder;
        QList<VaultSession::CustomFieldEdit> writes;
        QSharedPointer<Totp::Settings> totpSettings;
    };

    bool validateEntryEdit(const Entry* existingEntry,
                           const TemplateResolution& resolution,
                           const VaultSession::EntryEdit& edit,
                           PreparedEdit& prepared,
                           QString* error)
    {
        const auto* attributes = existingEntry ? existingEntry->attributes() : nullptr;
        for (auto it = edit.standardFields.cbegin(); it != edit.standardFields.cend(); ++it) {
            if (!EntryAttributes::isDefaultAttribute(it.key())) {
                setError(error, VaultSession::tr("The field %1 is unavailable for editing.").arg(it.key()));
                return false;
            }
        }

        QSet<QString> dividerKeys;
        QHash<QString, VaultSession::FieldType> schemaFieldTypes;
        QHash<QString, QString> schemaFieldLabels;
        QHash<QString, QString> schemaFieldDefaults;
        for (const auto& sf : resolution.schema) {
            if (sf.type == VaultSession::FieldType::Divider) {
                dividerKeys.insert(sf.key);
            } else {
                schemaFieldTypes.insert(sf.key, sf.type);
                schemaFieldLabels.insert(sf.key, sf.label);
                schemaFieldDefaults.insert(sf.key, sf.defaultValue);
            }
        }
        const QString resolvedTemplateName =
            resolution.existingDef ? resolution.existingDef->title()
                                   : (resolution.builtInToCreate ? resolution.builtInToCreate->name : QString());

        QSet<QString> originalKeys;
        QSet<QString> finalKeys;
        const auto* definition = resolution.existingDef;
        for (const auto& field : edit.customFields) {
            if (field.originalKey
                && (!attributes || !isCustomField(*field.originalKey) || !attributes->hasKey(*field.originalKey)
                    || originalKeys.contains(*field.originalKey))) {
                setError(error, VaultSession::tr("A custom field changed while the editor was open."));
                return false;
            }

            const auto unchangedName = field.originalKey && *field.originalKey == field.key;
            if (field.originalKey && !unchangedName
                && !canRenameField(attributes, definition, resolution.schema, *field.originalKey)) {
                setError(error, VaultSession::tr("The template defines the name of %1.").arg(*field.originalKey));
                return false;
            }
            if ((!unchangedName && field.key.trimmed().isEmpty()) || !isCustomField(field.key)
                || dividerKeys.contains(field.key) || finalKeys.contains(field.key)) {
                setError(error,
                         field.key.trimmed().isEmpty()
                             ? VaultSession::tr("Enter a name for each new custom field.")
                             : VaultSession::tr("The field name %1 is reserved or already in use.").arg(field.key));
                return false;
            }

            finalKeys.insert(field.key);
            prepared.requestedOrder.append(field.key);
            if (field.originalKey) {
                originalKeys.insert(*field.originalKey);
            }
            if (unchangedName) {
                prepared.keysToKeep.insert(field.key);
                if (!field.value && attributes->isProtected(field.key) == field.protect) {
                    continue;
                }
            }

            auto write = field;
            if (!write.value) {
                write.value = field.originalKey ? attributes->value(*field.originalKey) : QString();
            }

            // Validate and canonicalize newly-edited Date / YearMonth fields while preserving
            // untouched legacy strings non-destructively.
            if (!write.protect && !write.value->isEmpty()) {
                std::optional<VaultSession::FieldType> effectiveType;
                if (const auto schemaIt = schemaFieldTypes.constFind(write.key); schemaIt != schemaFieldTypes.cend()) {
                    effectiveType = *schemaIt;
                } else if (attributes) {
                    const QString typeKey = TemplateType + write.key;
                    if (attributes->hasKey(typeKey) && !attributes->isProtected(typeKey)) {
                        effectiveType = parseFieldType(attributes->value(typeKey), false, write.key);
                    }
                }

                const QString existingRaw =
                    (field.originalKey && attributes) ? attributes->value(*field.originalKey) : QString();
                if (effectiveType && *effectiveType == VaultSession::FieldType::Date) {
                    // Never reduce a submitted full calendar date to YearMonth when the schema type is Date.
                    if (!DateFieldUtils::parseLegacyDate(*write.value).has_value()) {
                        const QString baselineValue =
                            (existingEntry && field.originalKey)
                                ? existingRaw
                                : (!existingEntry ? schemaFieldDefaults.value(write.key) : QString());
                        effectiveType = VaultSession::resolveEffectiveFieldType(*effectiveType,
                                                                                write.protect,
                                                                                write.key,
                                                                                schemaFieldLabels.value(write.key),
                                                                                resolvedTemplateName,
                                                                                baselineValue);
                    }
                }

                const bool preservesExistingRaw = field.originalKey && attributes && existingRaw == *write.value;
                if (effectiveType && !preservesExistingRaw) {
                    if (*effectiveType == VaultSession::FieldType::YearMonth) {
                        const auto parsed = DateFieldUtils::parseLegacyYearMonth(*write.value);
                        if (!parsed) {
                            setError(
                                error,
                                VaultSession::tr("Enter a valid month and year for \"%1\" (YYYY-MM).").arg(write.key));
                            return false;
                        }
                        write.value = DateFieldUtils::formatCanonicalYearMonth(*parsed);
                    } else if (*effectiveType == VaultSession::FieldType::Date) {
                        const auto parsed = DateFieldUtils::parseLegacyDate(*write.value);
                        if (!parsed) {
                            setError(error,
                                     VaultSession::tr("Enter a valid date for \"%1\" (YYYY-MM-DD).").arg(write.key));
                            return false;
                        }
                        write.value = DateFieldUtils::formatCanonicalDate(*parsed);
                    }
                }
            }

            prepared.writes.append(std::move(write));
        }

        const auto currentTotp = existingEntry ? existingEntry->totpSettings() : QSharedPointer<Totp::Settings>();
        return validateAndBuildTotp(edit.totp, currentTotp, prepared.totpSettings, error);
    }

    void applyPreparedEdit(Entry& entry, const VaultSession::EntryEdit& edit, const PreparedEdit& prepared)
    {
        auto* attributes = entry.attributes();
        for (auto it = edit.standardFields.cbegin(); it != edit.standardFields.cend(); ++it) {
            if (it.key() == EntryAttributes::PasswordKey) {
                entry.setPassword(it.value());
            } else if (it.key() == EntryAttributes::URLKey) {
                entry.setUrl(it.value());
            } else {
                attributes->set(it.key(), it.value(), attributes->isProtected(it.key()));
            }
        }
        for (const auto& key : attributes->customKeys()) {
            if (isCustomField(key) && !prepared.keysToKeep.contains(key)) {
                attributes->remove(key);
            }
        }
        for (const auto& field : prepared.writes) {
            attributes->set(field.key, *field.value, field.protect);
        }
        if (edit.rememberCustomFieldOrder || entry.customData()->contains(CustomFieldOrder)) {
            if (prepared.requestedOrder.isEmpty()) {
                entry.customData()->remove(CustomFieldOrder);
            } else {
                const auto order = QJsonDocument(prepared.requestedOrder).toJson(QJsonDocument::Compact);
                entry.customData()->set(CustomFieldOrder, QString::fromUtf8(order));
            }
        }
        if (edit.tags) {
            entry.setTags(edit.tags->join(QLatin1Char(',')));
        }
        if (edit.totp.action != VaultSession::TotpEdit::Action::Keep) {
            applyTotpAttributes(entry, prepared.totpSettings);
        }
        for (const auto& removeKey : edit.attachmentsToRemove) {
            entry.attachments()->remove(removeKey);
        }
        for (auto it = edit.attachmentsToAdd.cbegin(); it != edit.attachmentsToAdd.cend(); ++it) {
            const auto name = it.key().trimmed();
            if (!name.isEmpty()) {
                entry.attachments()->set(name, it.value());
            }
        }
        if (edit.expires.has_value()) {
            entry.setExpires(*edit.expires);
            if (*edit.expires && edit.expiryTime && edit.expiryTime->isValid()) {
                entry.setExpiryTime(edit.expiryTime->toUTC());
            }
        } else if (edit.expiryTime && edit.expiryTime->isValid()) {
            entry.setExpiryTime(edit.expiryTime->toUTC());
        }
        if (edit.autoTypeEnabled.has_value()) {
            entry.setAutoTypeEnabled(*edit.autoTypeEnabled);
        }
        if (edit.defaultAutoTypeSequence.has_value()) {
            entry.setDefaultAutoTypeSequence(*edit.defaultAutoTypeSequence);
        }
        if (edit.updateAutoTypeAssociations) {
            entry.autoTypeAssociations()->clear();
            for (const auto& assoc : edit.autoTypeAssociations) {
                const auto window = assoc.window.trimmed();
                if (!window.isEmpty() || !assoc.sequence.isEmpty()) {
                    entry.autoTypeAssociations()->add({window, assoc.sequence});
                }
            }
        }
        if (edit.updateBrowserSettings) {
            const auto setBrowserFlag = [&](const QString& key, bool value) {
                auto* cd = entry.customData();
                if (!cd->hasKey(key) && !value) {
                    return;
                }
                cd->set(key, value ? TrueValue : FalseValue);
            };
            setBrowserFlag(BrowserHideEntryKey, edit.browserHideEntry);
            setBrowserFlag(BrowserSkipAutoSubmitKey, edit.browserSkipAutoSubmit);
            setBrowserFlag(BrowserOnlyHttpAuthKey, edit.browserOnlyHttpAuth);
            setBrowserFlag(BrowserNotHttpAuthKey, edit.browserNotHttpAuth);
        }
        if (edit.updateLinks) {
            writeLinks(attributes, edit.links);
        }
    }

    VaultSession::EntryDetails buildEntryDetails(const Database& database,
                                                 const Entry& entry,
                                                 const Group* displayGroup,
                                                 bool includeHistory,
                                                 bool computeStrength = true)
    {
        VaultSession::EntryDetails result;
        result.groupId = displayGroup ? displayGroup->uuid() : QUuid();
        result.groupName = displayGroup ? displayGroup->name() : QString();
        result.iconNumber = entry.iconNumber();
        result.iconUuid = entry.iconUuid();
        result.recycled = entry.isRecycled();
        result.canRestore = result.recycled;
        result.expires = entry.timeInfo().expires();
        result.expired = entry.isExpired();
        if (result.expires) {
            result.expiryTime = entry.timeInfo().expiryTime().toLocalTime();
        }
        result.autoTypeEnabled = entry.autoTypeEnabled();
        result.groupAutoTypeEnabled =
            displayGroup ? displayGroup->resolveAutoTypeEnabled() : entry.groupAutoTypeEnabled();
        result.defaultAutoTypeSequence = entry.defaultAutoTypeSequence();
        result.effectiveAutoTypeSequence = entry.effectiveAutoTypeSequence();
        for (const auto& assoc : entry.autoTypeAssociations()->getAll()) {
            result.autoTypeAssociations.append({assoc.window, assoc.sequence});
        }
        if (const auto* customData = entry.customData()) {
            result.browserHideEntry = (customData->value(BrowserHideEntryKey) == TrueValue);
            result.browserSkipAutoSubmit = (customData->value(BrowserSkipAutoSubmitKey) == TrueValue);
            result.browserOnlyHttpAuth = (customData->value(BrowserOnlyHttpAuthKey) == TrueValue);
            result.browserNotHttpAuth = (customData->value(BrowserNotHttpAuthKey) == TrueValue);
        }
        result.links = readLinks(entry.attributes());
        result.tags = entry.tagList();
        result.isFavorite = isFavoriteEntry(entry);
        result.expiringSoon =
            !result.recycled && !result.expired && isExpiringSoonEntry(entry, Clock::currentDateTimeUtc());
        if (computeStrength) {
            result.passwordStrength = VaultSession::evaluatePassword(effectiveEntryPassword(entry));
        }
        result.creationTime = entry.timeInfo().creationTime().toLocalTime();
        result.lastModificationTime = entry.timeInfo().lastModificationTime().toLocalTime();

        const auto totpSettings = entry.totpSettings();
        if (totpSettings) {
            result.totp.configured = true;
            result.totp.valid = entry.hasValidTotp();
            result.totp.step = totpSettings->step;
            result.totp.digits = totpSettings->digits;
            result.totp.steam = totpSettings->encoder.shortName == Totp::STEAM_SHORTNAME;
            result.totp.algorithm = static_cast<int>(totpSettings->algorithm);
        }

        const auto* attributes = entry.attributes();
        if (entry.hasPasskey()) {
            result.passkey.present = true;
            result.passkey.relyingParty = attributes->value(EntryAttributes::KPEX_PASSKEY_RELYING_PARTY);
            result.passkey.username = attributes->value(EntryAttributes::KPEX_PASSKEY_USERNAME);
            result.passkey.credentialId = attributes->value(EntryAttributes::KPEX_PASSKEY_CREDENTIAL_ID);
        }
        result.isTemplateDefinition = isTemplateEntry(database, entry);
        if (result.isTemplateDefinition) {
            result.templateSchemaFields = parseTemplateSchema(entry);
            result.hasTemplateSchema = !result.templateSchemaFields.isEmpty();
            if (!isMasked(attributes, EntryAttributes::TitleKey)) {
                result.templateName = entry.title();
            }
        }

        auto keys = EntryAttributes::DefaultAttributes;
        auto custom = attributes->customKeys();

        const auto* definition = findTemplate(database, entry);
        const EntryAttributes* templateFields = nullptr;
        if (definition) {
            result.templateId = definition->uuid();
            result.templateSchemaFields = parseTemplateSchema(*definition);
            result.hasTemplateSchema = !result.templateSchemaFields.isEmpty();
            templateFields = definition->attributes();
            if (!isMasked(templateFields, EntryAttributes::TitleKey)) {
                result.templateName = definition->title();
            }
            std::stable_sort(
                custom.begin(), custom.end(), [templateFields](const QString& first, const QString& second) {
                    return fieldPosition(templateFields, first) < fieldPosition(templateFields, second);
                });
        } else if (!result.isTemplateDefinition) {
            QString builtInName;
            const QString builtInId = resolveEntryTemplateInfo(database, entry, &builtInName);
            if (!builtInId.isEmpty()) {
                for (const auto& tmpl : builtInTemplates()) {
                    if (tmpl.id.compare(builtInId, Qt::CaseInsensitive) == 0) {
                        result.templateName = tmpl.name;
                        result.templateSchemaFields = tmpl.fields;
                        result.hasTemplateSchema = !tmpl.fields.isEmpty();
                        break;
                    }
                }
            }
        }
        keys.append(orderedCustomFields(custom, entry.customData()->value(CustomFieldOrder)));

        QHash<QString, const VaultSession::TemplateField*> schemaMap;
        for (const auto& sf : result.templateSchemaFields) {
            if (sf.type != VaultSession::FieldType::Divider && !schemaMap.contains(sf.key)) {
                schemaMap.insert(sf.key, &sf);
            }
        }

        QSet<QString> emittedCustomKeys;
        for (const auto& key : keys) {
            if (!isFieldVisible(key)) {
                continue;
            }
            const auto* schemaField = schemaMap.value(key, nullptr);
            auto name = key == EntryAttributes::UserNameKey ? VaultSession::tr("Username") : key;
            if (templateFields) {
                const auto titleKey = TemplateTitle + key;
                if (!templateFields->isProtected(titleKey) && !templateFields->value(titleKey).isEmpty()) {
                    name = templateFields->value(titleKey);
                }
            }
            if (schemaField && !schemaField->label.isEmpty()) {
                name = schemaField->label;
            }
            const auto value = attributes->value(key);
            const auto masked = isMasked(attributes, key);
            VaultSession::FieldType fieldType = VaultSession::FieldType::Inline;
            if (schemaField) {
                fieldType = schemaField->type;
            } else {
                const QString typeKey = TemplateType + key;
                const QString typeStr =
                    (!result.isTemplateDefinition && attributes->hasKey(typeKey) && !attributes->isProtected(typeKey))
                        ? attributes->value(typeKey)
                        : QString();
                fieldType = parseFieldType(typeStr, attributes->isProtected(key), key);
            }
            if (!result.isTemplateDefinition) {
                fieldType =
                    VaultSession::resolveEffectiveFieldType(fieldType, masked, key, name, result.templateName, value);
            }
            const bool fromTemplate = !result.isTemplateDefinition && (schemaField != nullptr);
            const int templatePos = schemaField ? schemaField->position : -1;
            const bool customAttr = !EntryAttributes::isDefaultAttribute(key);
            if (customAttr) {
                emittedCustomKeys.insert(key);
            }
            result.fields.append({key,
                                  name,
                                  masked ? QString() : value,
                                  masked,
                                  !value.isEmpty(),
                                  customAttr,
                                  canRenameField(attributes, definition, result.templateSchemaFields, key),
                                  fromTemplate,
                                  fieldType,
                                  templatePos,
                                  true});
        }

        if (!result.isTemplateDefinition && !result.templateSchemaFields.isEmpty()) {
            for (const auto& sf : result.templateSchemaFields) {
                if (!sf.custom || sf.type == VaultSession::FieldType::Divider || emittedCustomKeys.contains(sf.key)
                    || !isFieldVisible(sf.key)) {
                    continue;
                }
                emittedCustomKeys.insert(sf.key);
                const auto fieldType = VaultSession::resolveEffectiveFieldType(
                    sf.type, sf.protectedValue, sf.key, sf.label, result.templateName, {});
                result.fields.append({sf.key,
                                      sf.label,
                                      QString(),
                                      sf.protectedValue,
                                      false,
                                      true,
                                      false,
                                      true,
                                      fieldType,
                                      sf.position,
                                      false});
            }
        }

        if (const auto* attachments = entry.attachments()) {
            for (const auto& attKey : attachments->keys()) {
                result.attachments.append({attKey, static_cast<int>(attachments->value(attKey).size())});
            }
        }

        if (includeHistory) {
            const auto& historyItems = entry.historyItems();
            for (int i = historyItems.size() - 1; i >= 0; --i) {
                auto* hist = historyItems.at(i);
                if (!hist) {
                    continue;
                }
                auto* newer = (i + 1 < historyItems.size()) ? historyItems.at(i + 1) : const_cast<Entry*>(&entry);
                VaultSession::HistoryEntryItem h;
                h.index = i;
                h.lastModificationTime = hist->timeInfo().lastModificationTime().toLocalTime();
                h.title = hist->title();
                h.username = hist->username();
                h.size = hist->size();
                if (newer) {
                    h.changedFields = hist->calculateDifference(newer);
                }
                result.history.append(std::move(h));
            }
        }

        return result;
    }
} // namespace

VaultSession::LinkItem VaultSession::parseLink(const QString& text)
{
    LinkItem link;
    link.value = text.trimmed();
    if (link.value.startsWith(AppScheme, Qt::CaseInsensitive)) {
        link.app = true;
        link.value.remove(0, AppScheme.size());
        while (link.value.endsWith(QLatin1Char('/'))) {
            link.value.chop(1);
        }
    }
    return link;
}

VaultSession::VaultSession(QObject* parent)
    : QObject(parent)
{
    resetPasswordDigestState();
}

void VaultSession::scrubSecret(QString& value)
{
    if (!value.isEmpty() && value.isDetached()) {
        Botan::secure_scrub_memory(value.data(), static_cast<size_t>(value.size()) * sizeof(QChar));
    }
    value.clear();
}

void VaultSession::scrubSecret(QByteArray& value)
{
    if (!value.isEmpty() && value.isDetached()) {
        Botan::secure_scrub_memory(value.data(), static_cast<size_t>(value.size()));
    }
    value.clear();
}

void VaultSession::resetPasswordDigestState()
{
    m_strengthCache.clear();
    scrubSecret(m_digestKey);
    m_digestKey = randomGen()->randomArray(PasswordDigestKeySize);
}

QByteArray VaultSession::sessionPasswordDigest(const QString& password) const
{
    return passwordDigest(m_digestKey, password);
}

VaultSession::~VaultSession()
{
    scrubSecret(m_digestKey);
    for (const auto& conn : asConst(m_dbSnapshotConns)) {
        disconnect(conn);
    }
    m_dbSnapshotConns.clear();
    m_snapshotCache.reset();
    m_database.reset();
}

bool VaultSession::unlock(const QString& path,
                          const QString& password,
                          const QString& keyFile,
                          QString* error,
                          const QSharedPointer<ChallengeResponseKey>& challengeResponseKey)
{
    if (m_database || m_busy) {
        setError(error, tr("Lock the current database before opening another."));
        return false;
    }

    auto key = QSharedPointer<CompositeKey>::create();
    if (!password.isEmpty()) {
        key->addKey(QSharedPointer<PasswordKey>::create(password));
    }
    if (!keyFile.isEmpty()) {
        auto fileKey = QSharedPointer<FileKey>::create();
        QString keyError;
        if (!fileKey->load(keyFile, &keyError)) {
            setError(error, tr("Failed to open key file: %1").arg(keyError));
            return false;
        }
        key->addKey(fileKey);
    }
    if (challengeResponseKey) {
        key->addChallengeResponseKey(challengeResponseKey);
    }

    auto database = QSharedPointer<Database>::create();
    bool opened;
    {
        // Key derivation runs a nested event loop.
        QScopedValueRollback<bool> busy(m_busy, true);
        opened = database->open(path, key, error);
        if (!opened && password.isEmpty() && !m_lockPending) {
            // Key-file-only and explicit empty-password databases have different keys.
            key->addKey(QSharedPointer<PasswordKey>::create(password));
            database = QSharedPointer<Database>::create();
            opened = database->open(path, key, error);
        }
    }
    if (std::exchange(m_lockPending, false)) {
        setError(error, tr("Unlock canceled by a lock request."));
        return false;
    }
    if (!opened) {
        return false;
    }

    resetPasswordDigestState();
    m_snapshotCache.reset();
    m_database = std::move(database);
    connectDatabaseSnapshotSignals();
    m_database->updateTagList();
    emit unlockedChanged(true);
    return true;
}

bool VaultSession::adoptDatabase(const QSharedPointer<Database>& database, QString* error)
{
    if (m_database || m_busy) {
        setError(error, tr("Lock the current database before opening another."));
        return false;
    }
    if (!database || !database->key()) {
        setError(error, tr("The database is invalid or has no master key."));
        return false;
    }
    resetPasswordDigestState();
    m_snapshotCache.reset();
    m_database = database;
    connectDatabaseSnapshotSignals();
    m_database->updateTagList();
    emit unlockedChanged(true);
    return true;
}

void VaultSession::lock()
{
    if (m_busy) {
        m_lockPending = true;
    } else if (m_database) {
        for (const auto& conn : asConst(m_dbSnapshotConns)) {
            disconnect(conn);
        }
        m_dbSnapshotConns.clear();
        resetPasswordDigestState();
        m_snapshotCache.reset();
        m_database.reset();
        emit unlockedChanged(false);
    }
}

void VaultSession::connectDatabaseSnapshotSignals()
{
    for (const auto& conn : asConst(m_dbSnapshotConns)) {
        disconnect(conn);
    }
    m_dbSnapshotConns.clear();
    if (m_database) {
        auto* db = m_database.data();
        m_dbSnapshotConns = {
            connect(db, &Database::modified, this, &VaultSession::invalidateSnapshot),
            connect(db, &Database::databaseSaved, this, &VaultSession::invalidateSnapshot),
            connect(db, &Database::databaseDiscarded, this, &VaultSession::invalidateSnapshot),
            connect(db, &Database::tagListUpdated, this, &VaultSession::invalidateSnapshot),
            connect(db, &Database::groupAdded, this, &VaultSession::invalidateSnapshot),
            connect(db, &Database::groupRemoved, this, &VaultSession::invalidateSnapshot),
            connect(db, &Database::groupMoved, this, &VaultSession::invalidateSnapshot),
            connect(db, &Database::groupDataChanged, this, &VaultSession::invalidateSnapshot),
        };
    }
}

void VaultSession::invalidateSnapshot()
{
    m_snapshotCache.reset();
}

bool VaultSession::isUnlocked() const
{
    return bool(m_database);
}

bool VaultSession::isBusy() const
{
    return m_busy;
}

bool VaultSession::hasChanges() const
{
    return m_database && m_database->isModified();
}

bool VaultSession::canEdit() const
{
    return m_database && !m_database->hasMinorVersionMismatch();
}

bool VaultSession::recycleBinEnabled() const
{
    return m_database && m_database->metadata()->recycleBinEnabled();
}

QString VaultSession::filePath() const
{
    return m_database ? m_database->filePath() : QString();
}

QSharedPointer<Database> VaultSession::legacyDatabase() const
{
    return m_database;
}

Entry* VaultSession::legacyEntry(const QUuid& id) const
{
    if (!m_database || m_busy || id.isNull()) {
        return nullptr;
    }
    return m_database->rootGroup()->findEntryByUuid(id, true);
}

Group* VaultSession::legacyGroup(const QUuid& groupId) const
{
    if (!m_database || m_busy || groupId.isNull()) {
        return nullptr;
    }
    return m_database->rootGroup()->findGroupByUuid(groupId);
}

QList<VaultSession::GroupItem> VaultSession::groups() const
{
    QList<GroupItem> result;
    if (m_database && !m_busy) {
        for (const auto* group : m_database->rootGroup()->groupsRecursive(true)) {
            result.append(buildGroupItem(*m_database, group));
        }
    }
    return result;
}

VaultSession::GroupItem VaultSession::groupDetails(const QUuid& groupId) const
{
    if (!m_database || m_busy || groupId.isNull()) {
        return {};
    }
    const auto* group = m_database->rootGroup()->findGroupByUuid(groupId);
    return buildGroupItem(*m_database, group);
}

QStringList VaultSession::browserKeys() const
{
    QStringList keys;
    if (!m_database || m_busy || !m_database->metadata() || !m_database->metadata()->customData()) {
        return keys;
    }
    for (const QString& key : m_database->metadata()->customData()->keys()) {
        if (key.startsWith(CustomData::BrowserKeyPrefix)) {
            auto stripped = key;
            stripped.remove(CustomData::BrowserKeyPrefix);
            keys.append(stripped);
        }
    }
    keys.sort(Qt::CaseInsensitive);
    return keys;
}

QUuid VaultSession::createGroup(const QUuid& parentGroupId, const GroupEdit& edit, QString* error)
{
    if (!canEdit() || m_busy) {
        setError(error, tr("The database is unavailable for editing."));
        return {};
    }

    const auto name = edit.name.trimmed();
    if (name.isEmpty()) {
        setError(error, tr("Group name cannot be empty."));
        return {};
    }

    auto* parent =
        parentGroupId.isNull() ? m_database->rootGroup() : m_database->rootGroup()->findGroupByUuid(parentGroupId);
    if (!parent || parent->isRecycled()) {
        setError(error, tr("Target parent group is unavailable."));
        return {};
    }

    auto* group = new Group();
    group->setUuid(QUuid::createUuid());
    group->setName(name);
    group->setNotes(edit.notes);
    if (edit.iconUuid && !edit.iconUuid->isNull()) {
        group->setIcon(*edit.iconUuid);
    } else if (edit.iconNumber && *edit.iconNumber >= 0) {
        group->setIcon(*edit.iconNumber);
    }
    applyGroupEditFields(group, edit);
    group->setParent(parent);
    m_database->markAsModified();
    invalidateSnapshot();
    return group->uuid();
}

bool VaultSession::updateGroup(const QUuid& groupId, const GroupEdit& edit, QString* error)
{
    auto* group = canEdit() && !m_busy ? m_database->rootGroup()->findGroupByUuid(groupId) : nullptr;
    if (!group || group == m_database->metadata()->recycleBin()) {
        setError(error, tr("The group is unavailable for editing."));
        return false;
    }

    const auto name = edit.name.trimmed();
    if (name.isEmpty()) {
        setError(error, tr("Group name cannot be empty."));
        return false;
    }

    group->setName(name);
    group->setNotes(edit.notes);
    if (edit.iconUuid && !edit.iconUuid->isNull()) {
        group->setIcon(*edit.iconUuid);
    } else if (edit.iconNumber && *edit.iconNumber >= 0) {
        group->setIcon(*edit.iconNumber);
    }
    applyGroupEditFields(group, edit);
    m_database->markAsModified();
    invalidateSnapshot();
    return true;
}

QUuid VaultSession::cloneGroup(const QUuid& groupId, QString* error)
{
    auto* source = canEdit() && !m_busy ? m_database->rootGroup()->findGroupByUuid(groupId) : nullptr;
    if (!source || source == m_database->rootGroup() || source == m_database->metadata()->recycleBin()
        || source->isRecycled() || !source->parentGroup()) {
        setError(error, tr("This group cannot be cloned."));
        return {};
    }

    auto* cloned = source->clone(Entry::CloneCopy, Group::CloneDefault | Group::CloneRenameTitle);
    cloned->setParent(source->parentGroup());
    m_database->updateTagList();
    m_database->markAsModified();
    invalidateSnapshot();
    return cloned->uuid();
}

bool VaultSession::sortSubgroups(const QUuid& groupId, bool reverse, QString* error)
{
    auto* group = canEdit() && !m_busy
                      ? (groupId.isNull() ? m_database->rootGroup() : m_database->rootGroup()->findGroupByUuid(groupId))
                      : nullptr;
    if (!group || group == m_database->metadata()->recycleBin() || group->isRecycled()) {
        setError(error, tr("The group subgroups cannot be sorted."));
        return false;
    }

    group->sortChildrenRecursively(reverse);
    m_database->markAsModified();
    invalidateSnapshot();
    return true;
}

bool VaultSession::moveGroup(const QUuid& groupId, const QUuid& targetParentId, QString* error)
{
    auto* group = canEdit() && !m_busy ? m_database->rootGroup()->findGroupByUuid(groupId) : nullptr;
    if (!group || group == m_database->rootGroup() || group == m_database->metadata()->recycleBin()
        || group->isRecycled()) {
        setError(error, tr("The group cannot be moved."));
        return false;
    }

    auto* target = m_database->rootGroup()->findGroupByUuid(targetParentId);
    if (!target || target->isRecycled() || isInSubtree(target, group)) {
        setError(error, tr("Target parent group is invalid."));
        return false;
    }

    if (group->parentGroup() != target) {
        group->setParent(target);
        m_database->updateTagList();
        m_database->markAsModified();
        invalidateSnapshot();
    }
    return true;
}

bool VaultSession::recycleGroup(const QUuid& groupId, QString* error)
{
    auto* group = canEdit() && !m_busy ? m_database->rootGroup()->findGroupByUuid(groupId) : nullptr;
    if (!group || group == m_database->rootGroup() || group == m_database->metadata()->recycleBin()
        || group->isRecycled()) {
        setError(error, tr("The group cannot be moved to the Recycle Bin."));
        return false;
    }
    if (!recycleBinEnabled()) {
        setError(error, tr("Recycle Bin is disabled for this database."));
        return false;
    }

    m_database->recycleGroup(group);
    m_database->updateTagList();
    m_database->markAsModified();
    invalidateSnapshot();
    return true;
}

bool VaultSession::restoreGroup(const QUuid& groupId, QString* error)
{
    auto* group = canEdit() && !m_busy ? m_database->rootGroup()->findGroupByUuid(groupId) : nullptr;
    if (!group || !group->isRecycled() || group == m_database->metadata()->recycleBin()) {
        setError(error, tr("Only groups in the Recycle Bin can be restored."));
        return false;
    }

    const auto* prev = group->previousParentGroup();
    auto* target = (prev && !prev->isRecycled()) ? m_database->rootGroup()->findGroupByUuid(prev->uuid()) : nullptr;
    if (!target || target->isRecycled()) {
        target = m_database->rootGroup();
    }
    group->setParent(target, -1, false);
    group->setPreviousParentGroup(nullptr);
    m_database->updateTagList();
    m_database->markAsModified();
    invalidateSnapshot();
    return true;
}

bool VaultSession::deleteGroupPermanently(const QUuid& groupId, QString* error)
{
    auto* group = canEdit() && !m_busy ? m_database->rootGroup()->findGroupByUuid(groupId) : nullptr;
    if (!group || group == m_database->rootGroup() || group == m_database->metadata()->recycleBin()) {
        setError(error, tr("The group is unavailable for deletion."));
        return false;
    }

    delete group;
    m_database->updateTagList();
    m_database->markAsModified();
    invalidateSnapshot();
    return true;
}

bool VaultSession::emptyRecycleBin(QString* error)
{
    if (!canEdit() || m_busy) {
        setError(error, tr("The database is unavailable for editing."));
        return false;
    }
    if (!recycleBinEnabled()) {
        setError(error, tr("Recycle Bin is disabled for this database."));
        return false;
    }

    auto* bin = m_database->metadata()->recycleBin();
    if (!bin || (bin->entries().isEmpty() && bin->children().isEmpty())) {
        return true;
    }

    m_database->emptyRecycleBin();
    m_database->updateTagList();
    m_database->markAsModified();
    invalidateSnapshot();
    return true;
}

QList<VaultSession::TemplateInfo> VaultSession::templates() const
{
    const auto snap = snapshot();
    return snap ? snap->templates : QList<TemplateInfo>{};
}

VaultSession::FieldType VaultSession::resolveEffectiveFieldType(FieldType baseType,
                                                                bool isProtected,
                                                                const QString& key,
                                                                const QString& label,
                                                                const QString& templateName,
                                                                const QString& baselineValue)
{
    if (!isProtected && baseType == FieldType::Date
        && DateFieldUtils::shouldUpgradeDateToYearMonth(key, label, templateName, baselineValue)) {
        return FieldType::YearMonth;
    }
    return baseType;
}

QUuid VaultSession::defaultCreateGroup(const QUuid& preferredGroup) const
{
    if (!m_database) {
        return {};
    }
    if (!preferredGroup.isNull()) {
        if (const auto* group = m_database->rootGroup()->findGroupByUuid(preferredGroup);
            group && !group->isRecycled() && group != m_database->metadata()->entryTemplatesGroup()) {
            return group->uuid();
        }
    }
    return m_database->rootGroup()->uuid();
}

QString VaultSession::defaultUserName() const
{
    return m_database ? m_database->metadata()->defaultUserName() : QString();
}

namespace
{
    bool validateAndWriteTemplateEntry(Entry& entry, const VaultSession::TemplateDefinitionEdit& edit, QString* error)
    {
        const QString trimmedName = edit.name.trimmed();
        if (trimmedName.isEmpty()) {
            setError(error, VaultSession::tr("Template name cannot be empty."));
            return false;
        }

        QList<VaultSession::TemplateField> normalized;
        normalized.reserve(edit.fields.size());
        QSet<QString> usedKeys;
        int dividerCounter = 1;

        for (const auto& rawField : edit.fields) {
            VaultSession::TemplateField field = rawField;
            field.label = field.label.trimmed();

            if (field.type == VaultSession::FieldType::Divider) {
                QString divKey = field.key.trimmed();
                while (divKey.isEmpty() || divKey.startsWith(TemplatePrefix)
                       || EntryAttributes::isDefaultAttribute(divKey) || usedKeys.contains(divKey)) {
                    divKey = QStringLiteral("divider_%1").arg(dividerCounter++);
                }
                field.key = divKey;
                field.custom = true;
                field.protectedValue = false;
                field.defaultValue.clear();
                usedKeys.insert(field.key);
                normalized.append(field);
                continue;
            }

            QString key = field.key.trimmed();
            if (key.isEmpty()) {
                key = field.label;
            }
            if (field.label.isEmpty()) {
                field.label = key;
            }
            if (key.isEmpty() || field.label.isEmpty()) {
                setError(error, VaultSession::tr("Enter a label for each template field."));
                return false;
            }
            if (key == EntryAttributes::TitleKey || key.startsWith(TemplatePrefix) || isTotpAttribute(key)
                || EntryAttributes::isPasskeyAttribute(key) || key == EntryAttributes::RememberCmdExecAttr
                || isLinkAttribute(key) || isAppSignatureAttribute(key)) {
                setError(error, VaultSession::tr("The field key \"%1\" is reserved.").arg(key));
                return false;
            }
            if (usedKeys.contains(key)) {
                setError(error, VaultSession::tr("Duplicate field key \"%1\" in template.").arg(key));
                return false;
            }

            field.key = key;
            field.custom = !EntryAttributes::isDefaultAttribute(key);
            field.protectedValue = (field.type == VaultSession::FieldType::ProtectedInline
                                    || field.type == VaultSession::FieldType::ProtectedMultiline);
            if (!field.defaultValue.trimmed().isEmpty()) {
                if (field.type == VaultSession::FieldType::YearMonth) {
                    const auto parsed = DateFieldUtils::parseLegacyYearMonth(field.defaultValue);
                    if (!parsed) {
                        setError(
                            error,
                            VaultSession::tr("Default value for \"%1\" must be a valid card expiry (YYYY-MM or MM/YY).")
                                .arg(field.label));
                        return false;
                    }
                    field.defaultValue = DateFieldUtils::formatCanonicalYearMonth(*parsed);
                } else if (field.type == VaultSession::FieldType::Date) {
                    const auto parsed = DateFieldUtils::parseLegacyDate(field.defaultValue);
                    if (!parsed) {
                        setError(error,
                                 VaultSession::tr("Default value for \"%1\" must be a valid date (YYYY-MM-DD).")
                                     .arg(field.label));
                        return false;
                    }
                    field.defaultValue = DateFieldUtils::formatCanonicalDate(*parsed);
                }
            } else if (field.type == VaultSession::FieldType::YearMonth
                       || field.type == VaultSession::FieldType::Date) {
                field.defaultValue.clear();
            }
            usedKeys.insert(field.key);
            normalized.append(field);
        }

        entry.beginUpdate();
        entry.setTitle(trimmedName);
        entry.setNotes(edit.notes);
        if (edit.iconUuid && !edit.iconUuid->isNull()) {
            entry.setIcon(*edit.iconUuid);
        } else {
            entry.setIcon(std::max(0, edit.iconNumber));
        }

        entry.setUsername({});
        entry.setPassword({});
        entry.setUrl({});

        auto* attrs = entry.attributes();
        const auto existingCustomKeys = attrs->customKeys();
        for (const auto& existingKey : existingCustomKeys) {
            if (existingKey.startsWith(TemplatePrefix)
                || (!existingKey.startsWith(QLatin1Char('_')) && !isTotpAttribute(existingKey)
                    && !EntryAttributes::isPasskeyAttribute(existingKey))) {
                attrs->remove(existingKey);
            }
        }

        attrs->set(TemplateMarker, QStringLiteral("1"));
        int position = 0;
        for (const auto& field : normalized) {
            attrs->set(TemplatePosition + field.key, QString::number(position++));
            attrs->set(TemplateTitle + field.key, field.label);
            attrs->set(TemplateType + field.key, fieldTypeString(field.type));
            if (field.type != VaultSession::FieldType::Divider && !field.defaultValue.isEmpty()) {
                if (field.key == EntryAttributes::UserNameKey) {
                    entry.setUsername(field.defaultValue);
                } else if (field.key == EntryAttributes::PasswordKey) {
                    entry.setPassword(field.defaultValue);
                } else if (field.key == EntryAttributes::URLKey) {
                    entry.setUrl(field.defaultValue);
                } else if (field.key != EntryAttributes::NotesKey) {
                    attrs->set(field.key, field.defaultValue, field.protectedValue);
                }
            }
        }
        entry.endUpdate();
        return true;
    }
} // namespace

QUuid VaultSession::ensureTemplatesGroup(QString* error)
{
    if (!canEdit() || m_busy || !m_database) {
        setError(error, tr("The database is unavailable for editing."));
        return {};
    }

    const auto* existingConst = m_database->metadata()->entryTemplatesGroup();
    auto* existing = existingConst ? m_database->rootGroup()->findGroupByUuid(existingConst->uuid()) : nullptr;
    if (existing && !existing->isRecycled()) {
        return existing->uuid();
    }

    for (auto* child : m_database->rootGroup()->children()) {
        if (!child || child->isRecycled() || child == m_database->metadata()->recycleBin()) {
            continue;
        }
        if (QString::compare(child->name(), tr("Templates"), Qt::CaseInsensitive) == 0
            || QString::compare(child->name(), QStringLiteral("Templates"), Qt::CaseInsensitive) == 0) {
            existing = child;
            break;
        }
    }

    if (!existing) {
        auto* group = new Group();
        group->setUuid(QUuid::createUuid());
        group->setName(tr("Templates"));
        group->setIcon(Group::DefaultIconNumber);
        group->setSearchingEnabled(Group::Disable);
        group->setAutoTypeEnabled(Group::Disable);
        group->setParent(m_database->rootGroup());
        existing = group;
    }

    m_database->metadata()->setEntryTemplatesGroup(existing);
    m_database->metadata()->setEntryTemplatesGroupChanged(Clock::currentDateTimeUtc());
    m_database->markAsModified();
    invalidateSnapshot();
    return existing->uuid();
}

std::optional<VaultSession::TemplateDefinitionEdit> VaultSession::templateDetails(const QString& templateId) const
{
    if (!m_database || m_busy || templateId.trimmed().isEmpty()) {
        return std::nullopt;
    }

    const QString trimmed = templateId.trimmed();
    const QUuid asUuid(trimmed);
    const auto allTemplates = templates();
    for (const auto& tmpl : allTemplates) {
        if (tmpl.id == trimmed || (!asUuid.isNull() && tmpl.entryUuid == asUuid)) {
            TemplateDefinitionEdit edit;
            edit.name = tmpl.name;
            edit.iconNumber = tmpl.iconNumber;
            if (!tmpl.iconUuid.isNull()) {
                edit.iconUuid = tmpl.iconUuid;
            }
            edit.fields = tmpl.fields;
            if (!tmpl.builtIn && !tmpl.entryUuid.isNull()) {
                if (const auto* entry = m_database->rootGroup()->findEntryByUuid(tmpl.entryUuid)) {
                    edit.notes = entry->notes();
                    for (auto& field : edit.fields) {
                        if (field.type == FieldType::Divider || !field.defaultValue.isEmpty() || !field.custom) {
                            continue;
                        }
                        if (entry->attributes()->hasKey(field.key)) {
                            field.defaultValue = entry->attributes()->value(field.key);
                        }
                    }
                }
            }
            return edit;
        }
    }
    return std::nullopt;
}

QUuid VaultSession::createTemplate(const TemplateDefinitionEdit& edit, QString* error)
{
    if (!canEdit() || m_busy || !m_database) {
        setError(error, tr("The database is unavailable for editing."));
        return {};
    }

    const auto groupId = ensureTemplatesGroup(error);
    if (groupId.isNull()) {
        return {};
    }
    auto* group = m_database->rootGroup()->findGroupByUuid(groupId);
    if (!group || group->isRecycled()) {
        setError(error, tr("Templates group is unavailable."));
        return {};
    }

    auto* entry = new Entry();
    entry->setUuid(QUuid::createUuid());
    if (!validateAndWriteTemplateEntry(*entry, edit, error)) {
        delete entry;
        return {};
    }
    entry->setGroup(group);
    m_database->updateTagList();
    m_database->markAsModified();
    invalidateSnapshot();
    return entry->uuid();
}

bool VaultSession::updateTemplate(const QUuid& templateEntryId, const TemplateDefinitionEdit& edit, QString* error)
{
    if (!canEdit() || m_busy || !m_database) {
        setError(error, tr("The database is unavailable for editing."));
        return false;
    }

    auto* entry = m_database->rootGroup()->findEntryByUuid(templateEntryId);
    if (!entry || entry->isRecycled() || entry->attributes()->value(TemplateMarker) != QLatin1String("1")) {
        setError(error, tr("The template could not be found for editing."));
        return false;
    }

    if (!validateAndWriteTemplateEntry(*entry, edit, error)) {
        return false;
    }

    m_database->updateTagList();
    m_database->markAsModified();
    invalidateSnapshot();
    return true;
}

QUuid VaultSession::materializeBuiltInTemplate(const QString& builtInTemplateId, QString* error)
{
    if (!canEdit() || m_busy || !m_database) {
        setError(error, tr("The database is unavailable for editing."));
        return {};
    }
    if (!builtInTemplateId.startsWith(QLatin1String("builtin:"))) {
        setError(error, tr("Only built-in templates can be materialized."));
        return {};
    }

    const auto allTemplates = templates();
    for (const auto& tmpl : allTemplates) {
        if (tmpl.id == builtInTemplateId) {
            if (!tmpl.builtIn && !tmpl.entryUuid.isNull()) {
                return tmpl.entryUuid;
            }
            TemplateDefinitionEdit edit;
            edit.name = tmpl.name;
            edit.iconNumber = tmpl.iconNumber;
            if (!tmpl.iconUuid.isNull()) {
                edit.iconUuid = tmpl.iconUuid;
            }
            edit.fields = tmpl.fields;
            return createTemplate(edit, error);
        }
    }

    QString expectedName;
    for (const auto& bi : builtInTemplates()) {
        if (bi.id == builtInTemplateId) {
            expectedName = bi.name;
            break;
        }
    }
    if (!expectedName.isEmpty()) {
        for (const auto& tmpl : allTemplates) {
            if (!tmpl.builtIn && !tmpl.entryUuid.isNull()
                && QString::compare(tmpl.name, expectedName, Qt::CaseInsensitive) == 0) {
                return tmpl.entryUuid;
            }
        }
    }

    setError(error, tr("The requested built-in template was not found."));
    return {};
}

std::optional<VaultSession::TemplateDefinitionEdit> VaultSession::templateEditFromEntry(const QUuid& entryId) const
{
    if (!m_database || m_busy) {
        return std::nullopt;
    }
    const auto* rawEntry = m_database->rootGroup()->findEntryByUuid(entryId);
    if (!rawEntry || rawEntry->isRecycled()) {
        return std::nullopt;
    }
    if (rawEntry->attributes()->value(TemplateMarker) == QLatin1String("1")) {
        return templateDetails(Tools::uuidToHex(entryId).toUpper());
    }

    const auto det = details(entryId);
    TemplateDefinitionEdit edit;
    const QString sourceTitle = rawEntry->title().trimmed();
    edit.name = sourceTitle.isEmpty() ? tr("Custom Template") : sourceTitle;
    edit.iconNumber = det.iconNumber;
    if (!det.iconUuid.isNull()) {
        edit.iconUuid = det.iconUuid;
    }
    // Never copy secrets or notes from live entries into reusable template definitions.
    edit.notes.clear();

    QSet<QString> seenKeys;
    int pos = 0;

    if (det.hasTemplateSchema) {
        for (const auto& field : det.fields) {
            if (!field.fromTemplate) {
                continue;
            }
            TemplateField tf;
            tf.key = field.key;
            tf.label = field.label.trimmed().isEmpty() ? field.key : field.label.trimmed();
            tf.type = field.fieldType;
            tf.protectedValue = field.protectedValue;
            tf.custom = field.custom;
            tf.position = pos++;
            seenKeys.insert(tf.key);
            edit.fields.append(tf);
        }
    } else {
        for (const auto& field : det.fields) {
            if (field.custom) {
                continue;
            }
            if ((field.key == EntryAttributes::UserNameKey || field.key == EntryAttributes::PasswordKey
                 || field.key == EntryAttributes::URLKey)
                && field.hasValue) {
                TemplateField tf;
                tf.key = field.key;
                tf.label = field.label.trimmed().isEmpty() ? field.key : field.label.trimmed();
                tf.type = (field.key == EntryAttributes::PasswordKey)
                              ? FieldType::ProtectedInline
                              : (field.key == EntryAttributes::URLKey ? FieldType::Url : FieldType::Inline);
                tf.protectedValue = (field.key == EntryAttributes::PasswordKey);
                tf.custom = false;
                tf.position = pos++;
                seenKeys.insert(tf.key);
                edit.fields.append(tf);
            }
        }
    }

    for (const auto& field : det.fields) {
        if (!field.custom || seenKeys.contains(field.key)) {
            continue;
        }
        TemplateField tf;
        tf.key = field.key;
        tf.label = field.label.trimmed().isEmpty() ? field.key : field.label.trimmed();
        tf.type = field.fieldType;
        if (tf.type != FieldType::Divider && field.protectedValue) {
            tf.type = (tf.type == FieldType::Multiline || tf.type == FieldType::ProtectedMultiline)
                          ? FieldType::ProtectedMultiline
                          : FieldType::ProtectedInline;
        }
        tf.protectedValue = field.protectedValue;
        tf.custom = true;
        tf.position = pos++;
        seenKeys.insert(tf.key);
        edit.fields.append(tf);
    }

    return edit;
}

QStringList VaultSession::tags() const
{
    return m_database ? m_database->tagList() : QStringList();
}

VaultSession::PasswordStrength
VaultSession::cachedStrengthForEntry(const Entry& entry, bool computeIfMissing, bool* cacheHit) const
{
    auto effective = effectiveEntryPassword(entry);
    const auto scrubEffective = qScopeGuard([&effective] { scrubSecret(effective); });
    if (effective.isEmpty()) {
        if (cacheHit) {
            *cacheHit = true;
        }
        return {};
    }
    const auto digest = passwordDigest(m_digestKey, effective);
    const auto it = m_strengthCache.constFind(entry.uuid());
    if (it != m_strengthCache.cend() && it->first == digest) {
        if (cacheHit) {
            *cacheHit = true;
        }
        return it->second;
    }
    if (!computeIfMissing) {
        if (cacheHit) {
            *cacheHit = false;
        }
        return {};
    }
    const auto computed = evaluatePassword(effective);
    m_strengthCache.insert(entry.uuid(), qMakePair(digest, computed));
    if (cacheHit) {
        *cacheHit = true;
    }
    return computed;
}

namespace
{
    void updateSummaryDynamicExpiry(VaultSession::VaultSummary& summary,
                                    const VaultSession::VaultSnapshot& snap,
                                    const QDateTime& nowUtc)
    {
        summary.expiredEntries = 0;
        summary.expiringSoonEntries = 0;
        const QDateTime soonLimit = nowUtc.addDays(30);
        for (const auto& rec : snap.records) {
            if (!rec.isRegular || !rec.hasExpiry) {
                continue;
            }
            if (rec.expiryTimeUtc < nowUtc) {
                ++summary.expiredEntries;
            } else if (rec.expiryTimeUtc > nowUtc && rec.expiryTimeUtc <= soonLimit) {
                ++summary.expiringSoonEntries;
            }
        }
    }
} // namespace

VaultSession::VaultSummary VaultSession::summary() const
{
    if (!m_database || m_busy) {
        return {};
    }

    auto snap = snapshot();
    if (snap && !snap->weakCountComplete) {
        auto tasks = uncachedPasswordTasks();
        if (!tasks.isEmpty()) {
            const_cast<VaultSession*>(this)->applyPasswordHealthResults(evaluatePasswordBatch(std::move(tasks)));
            snap = snapshot();
        }
    }
    if (!snap) {
        return {};
    }
    auto result = snap->baseSummary;
    updateSummaryDynamicExpiry(result, *snap, Clock::currentDateTimeUtc());
    return result;
}

VaultSession::VaultSummary VaultSession::summaryFast(bool* weakCountComplete) const
{
    if (weakCountComplete) {
        *weakCountComplete = true;
    }
    const auto snap = snapshot();
    if (!snap) {
        return {};
    }
    if (weakCountComplete) {
        *weakCountComplete = snap->weakCountComplete;
    }
    auto result = snap->baseSummary;
    updateSummaryDynamicExpiry(result, *snap, Clock::currentDateTimeUtc());
    return result;
}

QVector<VaultSession::PasswordHealthTask> VaultSession::uncachedPasswordTasks() const
{
    QVector<PasswordHealthTask> tasks;
    if (!m_database || m_busy) {
        return tasks;
    }
    for (const auto* entry : m_database->rootGroup()->entriesRecursive(false)) {
        if (!entry || entry->isRecycled() || !isRegularEntry(*m_database, *entry)) {
            continue;
        }
        auto effective = effectiveEntryPassword(*entry);
        if (effective.isEmpty()) {
            continue;
        }
        auto digest = passwordDigest(m_digestKey, effective);
        const auto it = m_strengthCache.constFind(entry->uuid());
        if (it != m_strengthCache.cend() && it->first == digest) {
            scrubSecret(effective);
            continue;
        }
        tasks.push_back({entry->uuid(), std::move(digest), std::move(effective)});
    }
    return tasks;
}

void VaultSession::applyPasswordHealthResults(const QVector<PasswordHealthResult>& results)
{
    if (!m_database) {
        return;
    }
    bool changed = false;
    for (const auto& res : results) {
        if (m_database->rootGroup()->findEntryByUuid(res.entryId)) {
            m_strengthCache.insert(res.entryId, qMakePair(res.passwordDigest, res.strength));
            changed = true;
        }
    }
    if (changed) {
        invalidateSnapshot();
    }
}

QList<VaultSession::TagItem> VaultSession::tagItems() const
{
    const auto snap = snapshot();
    return snap ? snap->tagItems : QList<TagItem>{};
}

QSharedPointer<const VaultSession::VaultSnapshot> VaultSession::snapshot() const
{
    if (!m_database || m_busy) {
        return {};
    }
    if (!m_snapshotCache) {
        m_snapshotCache = buildSnapshot();
    }
    return m_snapshotCache;
}

// Construct an immutable metadata-only snapshot for O(N) UI queries and safe background sorting.
QSharedPointer<const VaultSession::VaultSnapshot> VaultSession::buildSnapshot() const
{
    if (!m_database || m_busy) {
        return {};
    }

    // Single-pass DFS traversal preserves GroupOrder and indexes vault templates cleanly.
    const QDateTime nowUtc = Clock::currentDateTimeUtc();
    const auto allEntries = m_database->rootGroup()->entriesRecursive(false);
    const TemplateIndex tmplIndex = buildTemplateIndex(*m_database, allEntries);

    // Pass 1: Hash non-reference raw passwords for reuse detection (digests stay local and are wiped below).
    QHash<QByteArray, int> reuseCounts;
    QVector<QByteArray> perEntryReuseDigest(allEntries.size());
    for (int i = 0; i < allEntries.size(); ++i) {
        const auto* entry = allEntries.at(i);
        if (!entry || entry->isRecycled() || tmplIndex.templateSet.contains(entry)) {
            continue;
        }
        auto digest = rawPasswordDigestForReuse(m_digestKey, *entry);
        if (!digest.isEmpty()) {
            reuseCounts[digest] += 1;
            perEntryReuseDigest[i] = std::move(digest);
        }
    }

    // Populate immutable snapshot lookup maps and initialize zeroed per-template counters.
    auto snap = QSharedPointer<VaultSnapshot>::create();
    snap->templates = tmplIndex.templates;
    snap->templateCanonicalByIdUpper = tmplIndex.canonicalByIdUpper;
    snap->templateCanonicalByNameLower = tmplIndex.canonicalByNameLower;
    snap->builtInIdToCanonicalId = tmplIndex.builtInIdToCanonicalId;
    const auto* recycleBin = m_database->metadata()->recycleBin();
    snap->recycleBinId = recycleBin ? recycleBin->uuid() : QUuid();
    for (const auto& tmpl : asConst(snap->templates)) {
        snap->baseSummary.templateCounts.insert(tmpl.id, 0);
    }
    snap->records.reserve(allEntries.size());
    snap->recordIndexById.reserve(allEntries.size());

    // Pass 2: Build redacted metadata records (zero secrets/TOTP seeds) and aggregate summary totals.
    QHash<QString, int> tagCounts;
    for (int i = 0; i < allEntries.size(); ++i) {
        const auto* entry = allEntries.at(i);
        if (!entry) {
            continue;
        }

        EntryIndexRecord rec;
        rec.groupId = entry->group() ? entry->group()->uuid() : QUuid();
        rec.isRecycled = entry->isRecycled();
        rec.isRegular = !rec.isRecycled && !tmplIndex.templateSet.contains(entry);
        rec.item = makeEntryItem(*m_database, *entry, nowUtc, &tmplIndex);
        rec.titleFolded = rec.item.title.toCaseFolded();

        const auto& timeInfo = entry->timeInfo();
        rec.hasExpiry = timeInfo.expires();
        if (rec.hasExpiry) {
            rec.expiryTimeUtc = timeInfo.expiryTime().toUTC();
        }

        if (rec.isRecycled) {
            ++snap->baseSummary.recycledEntries;
        } else if (rec.isRegular) {
            ++snap->baseSummary.totalEntries;
            if (rec.item.isFavorite) {
                ++snap->baseSummary.favoriteEntries;
            }
            if (rec.item.hasTotp) {
                ++snap->baseSummary.totpEntries;
            }
            if (rec.item.hasPasskey) {
                ++snap->baseSummary.passkeyEntries;
            }

            // Read only cached password strength scores so snapshot builds never block the UI thread.
            bool hit = false;
            const auto quality = cachedStrengthForEntry(*entry, false, &hit).quality;
            if (!hit) {
                snap->weakCountComplete = false;
            } else {
                rec.isWeakCached = true;
                rec.isWeak = isWeakQuality(quality);
                if (rec.isWeak) {
                    ++snap->baseSummary.weakEntries;
                }
            }

            if (!perEntryReuseDigest.at(i).isEmpty() && reuseCounts.value(perEntryReuseDigest.at(i)) >= 2) {
                rec.isReused = true;
                ++snap->baseSummary.reusedEntries;
            }

            if (rec.item.expired) {
                ++snap->baseSummary.expiredEntries;
            } else if (rec.item.expiringSoon) {
                ++snap->baseSummary.expiringSoonEntries;
            }

            // Map untemplated entries to Logins; resolve custom/built-in template keys and non-favorite tags.
            if (rec.item.templateId.isEmpty() && rec.item.templateName.isEmpty()) {
                rec.isLogin = true;
                ++snap->baseSummary.loginEntries;
            } else {
                QString canonical = snap->templateCanonicalByIdUpper.value(rec.item.templateId.toUpper());
                if (canonical.isEmpty() && !rec.item.templateName.isEmpty()) {
                    canonical = snap->templateCanonicalByNameLower.value(rec.item.templateName.toLower());
                }
                rec.templateCanonicalId = !canonical.isEmpty() ? canonical : rec.item.templateId;
                rec.templateNameLower = rec.item.templateName.toLower();
                if (!canonical.isEmpty()) {
                    snap->baseSummary.templateCounts[canonical] += 1;
                }
            }

            for (const auto& tag : asConst(rec.item.tags)) {
                if (!isFavoriteTag(tag)) {
                    tagCounts[tag] += 1;
                }
            }
        }

        // Wipe temporary reuse digest before moving metadata record into snapshot storage.
        scrubSecret(perEntryReuseDigest[i]);
        snap->recordIndexById.insert(rec.item.id, snap->records.size());
        snap->records.append(std::move(rec));
    }

    // Materialize sidebar tag counts in case-insensitive alphabetical order.
    snap->tagItems.reserve(tagCounts.size());
    for (auto it = tagCounts.cbegin(); it != tagCounts.cend(); ++it) {
        snap->tagItems.append({it.key(), it.value()});
    }
    std::sort(snap->tagItems.begin(), snap->tagItems.end(), [](const TagItem& a, const TagItem& b) {
        return QString::compare(a.name, b.name, Qt::CaseInsensitive) < 0;
    });
    return snap;
}

QString VaultSession::extractTextSearchQuery(const QString& rawQuery)
{
    return parseExtendedQuery(rawQuery).remainingQuery;
}

QSet<QUuid> VaultSession::searchCandidateIds(const EntryFilter& filter) const
{
    QSet<QUuid> matches;
    if (!m_database || m_busy) {
        return matches;
    }
    const auto pred = parseExtendedQuery(filter.query);
    if (pred.remainingQuery.isEmpty()) {
        return matches;
    }

    EntrySearcher searcher(false, true);
    QList<Entry*> rawMatches;
    switch (filter.smart) {
    case SmartFilter::None: {
        const auto* base = m_database->rootGroup()->findGroupByUuid(filter.groupId);
        if (!base) {
            return matches;
        }
        const bool inBin = isInSubtree(base, m_database->metadata()->recycleBin());
        rawMatches = searcher.search(pred.remainingQuery, base, inBin);
        break;
    }
    case SmartFilter::RecycleBin: {
        const auto* recycleBin = m_database->metadata()->recycleBin();
        if (!recycleBin) {
            return matches;
        }
        rawMatches = searcher.search(pred.remainingQuery, recycleBin, true);
        break;
    }
    case SmartFilter::AllItems:
    case SmartFilter::Favorites:
    case SmartFilter::Logins:
    case SmartFilter::WithTotp:
    case SmartFilter::Passkeys:
    case SmartFilter::Template:
    case SmartFilter::Weak:
    case SmartFilter::Reused:
    case SmartFilter::Expired:
    case SmartFilter::ExpiringSoon:
    case SmartFilter::Tag:
        rawMatches = searcher.search(pred.remainingQuery, m_database->rootGroup());
        break;
    }

    matches.reserve(rawMatches.size());
    for (const auto* entry : rawMatches) {
        if (entry) {
            matches.insert(entry->uuid());
        }
    }
    return matches;
}

namespace
{
    // Deterministically sort matched snapshot indices without touching live Database objects.
    // Pre-folded titles avoid repeated UTF-8 case folding; UUIDs break ties stably.
    void sortSnapshotIndices(QVector<int>& matchedIndices,
                             const QVector<VaultSession::EntryIndexRecord>& recs,
                             VaultSession::SortOrder sort)
    {
        switch (sort) {
        case VaultSession::SortOrder::Default:
        case VaultSession::SortOrder::GroupOrder:
            break;
        case VaultSession::SortOrder::TitleAsc:
            std::stable_sort(matchedIndices.begin(), matchedIndices.end(), [&recs](int ia, int ib) {
                const auto& a = recs.at(ia);
                const auto& b = recs.at(ib);
                const int cmp = QString::compare(a.titleFolded, b.titleFolded);
                return cmp != 0 ? cmp < 0 : a.item.id < b.item.id;
            });
            break;
        case VaultSession::SortOrder::TitleDesc:
            std::stable_sort(matchedIndices.begin(), matchedIndices.end(), [&recs](int ia, int ib) {
                const auto& a = recs.at(ia);
                const auto& b = recs.at(ib);
                const int cmp = QString::compare(a.titleFolded, b.titleFolded);
                return cmp != 0 ? cmp > 0 : a.item.id < b.item.id;
            });
            break;
        case VaultSession::SortOrder::ModifiedDesc:
            std::stable_sort(matchedIndices.begin(), matchedIndices.end(), [&recs](int ia, int ib) {
                const auto& a = recs.at(ia);
                const auto& b = recs.at(ib);
                if (a.item.lastModificationTime != b.item.lastModificationTime) {
                    return a.item.lastModificationTime > b.item.lastModificationTime;
                }
                return QString::compare(a.titleFolded, b.titleFolded) < 0;
            });
            break;
        case VaultSession::SortOrder::CreatedDesc:
            std::stable_sort(matchedIndices.begin(), matchedIndices.end(), [&recs](int ia, int ib) {
                const auto& a = recs.at(ia);
                const auto& b = recs.at(ib);
                if (a.item.creationTime != b.item.creationTime) {
                    return a.item.creationTime > b.item.creationTime;
                }
                return QString::compare(a.titleFolded, b.titleFolded) < 0;
            });
            break;
        }
    }
} // namespace

// Pure lock-free query over an immutable VaultSnapshot; safe to execute on worker threads.
QList<VaultSession::EntryItem> VaultSession::querySnapshot(const QSharedPointer<const VaultSnapshot>& snapshot,
                                                           const EntryFilter& filter,
                                                           const std::optional<QSet<QUuid>>& textSearchMatches,
                                                           const QDateTime& nowUtc)
{
    QList<EntryItem> result;
    if (!snapshot) {
        return result;
    }

    // Parse extended `is:*` predicates; fail closed if free-text tokens exist without UI-thread search IDs.
    const auto pred = parseExtendedQuery(filter.query);
    if (!pred.remainingQuery.isEmpty() && !textSearchMatches.has_value()) {
        return result;
    }

    // Evaluate expiry dynamically against caller UTC time so cached snapshots stay accurate over time.
    const QDateTime effectiveNow = nowUtc.isValid() ? nowUtc.toUTC() : Clock::currentDateTimeUtc();
    const QDateTime soonLimit = effectiveNow.addDays(30);

    // Resolve template filter target to a canonical vault UUID or built-in alias before scanning records.
    QString tmplTargetCanonId;
    QString tmplTargetNameLower;
    bool matchAllTemplates = true;
    if (filter.smart == SmartFilter::Template) {
        const QString trimmedTarget = filter.templateId.trimmed();
        if (!trimmedTarget.isEmpty()) {
            matchAllTemplates = false;
            tmplTargetCanonId = snapshot->templateCanonicalByIdUpper.value(trimmedTarget.toUpper());
            tmplTargetNameLower = trimmedTarget.toLower();
            if (tmplTargetCanonId.isEmpty()) {
                tmplTargetCanonId = snapshot->builtInIdToCanonicalId.value(tmplTargetNameLower);
            }
            if (tmplTargetCanonId.isEmpty()) {
                tmplTargetCanonId = snapshot->templateCanonicalByNameLower.value(tmplTargetNameLower);
            }
            if (tmplTargetCanonId.isEmpty()) {
                const auto targetUuid = parseTemplateUuidLink(trimmedTarget);
                if (!targetUuid.isNull()) {
                    const auto hexUpper = Tools::uuidToHex(targetUuid).toUpper();
                    tmplTargetCanonId = snapshot->templateCanonicalByIdUpper.value(hexUpper, hexUpper);
                }
            }
        }
    }

    // Smart views (except RecycleBin) exclude recycled entries and template definition records.
    const bool requireRegular = (filter.smart != SmartFilter::None && filter.smart != SmartFilter::RecycleBin);
    QVector<int> matchedIndices;
    matchedIndices.reserve(snapshot->records.size());
    QVector<bool> matchedExpired(snapshot->records.size(), false);
    QVector<bool> matchedExpiringSoon(snapshot->records.size(), false);

    // Stage 1: Linear filter pass collecting matching record indices and dynamic expiry states.
    for (int i = 0; i < snapshot->records.size(); ++i) {
        const auto& rec = snapshot->records.at(i);
        const bool expired = rec.hasExpiry && rec.expiryTimeUtc < effectiveNow;
        const bool expiringSoon = !rec.isRecycled && !expired && rec.hasExpiry && rec.expiryTimeUtc > effectiveNow
                                  && rec.expiryTimeUtc <= soonLimit;

        if (rec.isRegular && !filter.alwaysIncludeId.isNull() && rec.item.id == filter.alwaysIncludeId) {
            matchedExpired[i] = expired;
            matchedExpiringSoon[i] = expiringSoon;
            matchedIndices.append(i);
            continue;
        }
        if (requireRegular && !rec.isRegular) {
            continue;
        }
        if (filter.smart == SmartFilter::RecycleBin && !rec.isRecycled) {
            continue;
        }
        // Group view switches from direct group match to UI-computed recursive EntrySearcher matches when searching.
        if (filter.smart == SmartFilter::None) {
            if (textSearchMatches.has_value()) {
                if (!textSearchMatches->contains(rec.item.id)) {
                    continue;
                }
            } else if (rec.groupId != filter.groupId) {
                continue;
            }
        } else if (textSearchMatches.has_value() && !textSearchMatches->contains(rec.item.id)) {
            continue;
        }

        // Enforce active sidebar/quick SmartFilter category constraints.
        switch (filter.smart) {
        case SmartFilter::Favorites:
            if (!rec.item.isFavorite) {
                continue;
            }
            break;
        case SmartFilter::Logins:
            if (!rec.isLogin) {
                continue;
            }
            break;
        case SmartFilter::WithTotp:
            if (!rec.item.hasTotp) {
                continue;
            }
            break;
        case SmartFilter::Passkeys:
            if (!rec.item.hasPasskey) {
                continue;
            }
            break;
        case SmartFilter::Template:
            if (rec.templateCanonicalId.isEmpty() && rec.templateNameLower.isEmpty()) {
                continue;
            }
            if (!matchAllTemplates) {
                const bool idMatch = !tmplTargetCanonId.isEmpty()
                                     && rec.templateCanonicalId.compare(tmplTargetCanonId, Qt::CaseInsensitive) == 0;
                const bool nameMatch = !tmplTargetNameLower.isEmpty() && rec.templateNameLower == tmplTargetNameLower;
                if (!idMatch && !nameMatch) {
                    continue;
                }
            }
            break;
        case SmartFilter::Weak:
            if (!rec.isWeakCached || !rec.isWeak) {
                continue;
            }
            break;
        case SmartFilter::Reused:
            if (!rec.isReused) {
                continue;
            }
            break;
        case SmartFilter::Expired:
            if (!expired) {
                continue;
            }
            break;
        case SmartFilter::ExpiringSoon:
            if (!expiringSoon) {
                continue;
            }
            break;
        case SmartFilter::Tag:
            if (filter.tag.isEmpty() || !rec.item.tags.contains(filter.tag)) {
                continue;
            }
            break;
        case SmartFilter::None:
        case SmartFilter::AllItems:
        case SmartFilter::RecycleBin:
            break;
        }

        // Enforce explicit `is:*` search predicates and caller capability flags.
        if (pred.favorite && !rec.item.isFavorite) {
            continue;
        }
        if (pred.totp && !rec.item.hasTotp) {
            continue;
        }
        if (pred.passkey && !rec.item.hasPasskey) {
            continue;
        }
        if (pred.weak && (!rec.isWeakCached || !rec.isWeak)) {
            continue;
        }
        if (pred.reused && !rec.isReused) {
            continue;
        }
        if (pred.expiring && !expiringSoon) {
            continue;
        }
        if (pred.recycled && !rec.isRecycled) {
            continue;
        }
        if (filter.onlyWithTotp && !rec.item.hasTotp) {
            continue;
        }
        if (filter.onlyWithUrl && rec.item.url.trimmed().isEmpty()) {
            continue;
        }

        matchedExpired[i] = expired;
        matchedExpiringSoon[i] = expiringSoon;
        matchedIndices.append(i);
    }

    // Stage 2: Sort filtered index subset and materialize EntryItems with fresh expiry status.
    const auto& recs = snapshot->records;
    sortSnapshotIndices(matchedIndices, recs, filter.sort);

    result.reserve(matchedIndices.size());
    for (const int idx : matchedIndices) {
        EntryItem item = recs.at(idx).item;
        item.expired = matchedExpired.at(idx);
        item.expiringSoon = matchedExpiringSoon.at(idx);
        result.append(std::move(item));
    }
    return result;
}

QList<VaultSession::EntryItem> VaultSession::entries(const QUuid& group, const QString& query) const
{
    EntryFilter filter;
    filter.smart = SmartFilter::None;
    filter.groupId = group;
    filter.query = query;
    return entries(filter);
}

QList<VaultSession::EntryItem> VaultSession::entries(const EntryFilter& filter) const
{
    if (!m_database || m_busy) {
        return {};
    }

    const auto pred = parseExtendedQuery(filter.query);
    auto snap = snapshot();
    if (snap && (filter.smart == SmartFilter::Weak || pred.weak) && !snap->weakCountComplete) {
        auto tasks = uncachedPasswordTasks();
        if (!tasks.isEmpty()) {
            const_cast<VaultSession*>(this)->applyPasswordHealthResults(evaluatePasswordBatch(std::move(tasks)));
            snap = snapshot();
        }
    }

    std::optional<QSet<QUuid>> textMatches;
    if (!pred.remainingQuery.isEmpty()) {
        textMatches = searchCandidateIds(filter);
    }
    return querySnapshot(snap, filter, textMatches, Clock::currentDateTimeUtc());
}

VaultSession::EntryDetails VaultSession::details(const QUuid& id) const
{
    const auto* entry = m_database && !m_busy ? m_database->rootGroup()->findEntryByUuid(id) : nullptr;
    if (!entry) {
        return {};
    }
    auto result = buildEntryDetails(*m_database, *entry, entry->group(), true, false);
    result.passwordStrength = cachedStrengthForEntry(*entry, true);
    return result;
}

QByteArray VaultSession::customIconData(const QUuid& iconUuid) const
{
    if (!m_database || m_busy || iconUuid.isNull() || !m_database->metadata()->hasCustomIcon(iconUuid)) {
        return {};
    }
    return m_database->metadata()->customIcon(iconUuid).data;
}

QList<VaultSession::CustomIconItem> VaultSession::customIcons() const
{
    QList<CustomIconItem> result;
    if (!m_database || m_busy) {
        return result;
    }
    const auto* metadata = m_database->metadata();
    const auto order = metadata->customIconsOrder();
    result.reserve(order.size());
    for (const auto& uuid : order) {
        const auto& icon = metadata->customIcon(uuid);
        result.append({uuid, icon.name, icon.data});
    }
    return result;
}

QUuid VaultSession::addCustomIcon(const QByteArray& imageBytes, const QString& name, QString* error)
{
    if (!m_database || m_busy) {
        setError(error, tr("Unlock a database before modifying custom icons."));
        return {};
    }
    if (!canEdit()) {
        setError(error, tr("The database is currently read-only."));
        return {};
    }
    if (imageBytes.isEmpty()) {
        setError(error, tr("The custom icon image is empty."));
        return {};
    }
    auto* metadata = m_database->metadata();
    const auto existing = metadata->findCustomIcon(imageBytes);
    if (!existing.isNull()) {
        return existing;
    }
    const auto uuid = QUuid::createUuid();
    metadata->addCustomIcon(uuid, imageBytes, name);
    invalidateSnapshot();
    return uuid;
}

QString VaultSession::fieldValue(const QUuid& id, const QString& key) const
{
    const auto* entry = m_database && !m_busy ? m_database->rootGroup()->findEntryByUuid(id) : nullptr;
    return entry && isFieldVisible(key) ? entry->attributes()->value(key) : QString();
}

VaultSession::TotpCode VaultSession::totpCode(const QUuid& id) const
{
    TotpCode result;
    const auto* entry = m_database && !m_busy ? m_database->rootGroup()->findEntryByUuid(id) : nullptr;
    if (!entry || !entry->hasValidTotp()) {
        return result;
    }

    const auto settings = entry->totpSettings();
    bool valid = false;
    const auto code = entry->totp(&valid);
    if (!valid || !settings || settings->step == 0) {
        return result;
    }

    const auto epoch = Clock::currentSecondsSinceEpoch();
    result.valid = true;
    result.code = code;
    result.stepSeconds = settings->step;
    result.remainingSeconds = settings->step - (epoch % settings->step);
    result.steam = settings->encoder.shortName == Totp::STEAM_SHORTNAME;
    return result;
}

QString VaultSession::totpUri(const QUuid& entryId) const
{
    const auto* entry = m_database && !m_busy ? m_database->rootGroup()->findEntryByUuid(entryId) : nullptr;
    if (!entry || !entry->hasTotp()) {
        return {};
    }
    return Totp::writeSettings(entry->totpSettings(), entry->title(), entry->username(), true);
}

VaultSession::TotpInfo VaultSession::parseTotpInput(const QString& secretOrUri, QString* error)
{
    TotpInfo info;
    const auto input = secretOrUri.trimmed();
    if (input.isEmpty()) {
        setError(error, tr("Enter a TOTP secret key or otpauth:// URI."));
        return info;
    }

    info.configured = true;
    if (input.startsWith(QStringLiteral("otpauth://"), Qt::CaseInsensitive)) {
        const QUrl url(input);
        if (!url.isValid() || url.scheme() != QLatin1String("otpauth")
            || (!url.host().isEmpty() && url.host().compare(QLatin1String("totp"), Qt::CaseInsensitive) != 0)) {
            setError(error, tr("The otpauth:// URI is invalid."));
            return info;
        }
        const auto parsed = Totp::parseSettings(input);
        if (parsed.isNull()) {
            setError(error, tr("The otpauth:// URI is invalid."));
            return info;
        }
        const auto rawKey = parsed->key.toUpper().remove(QLatin1Char(' ')).remove(QLatin1Char('=')).toLatin1();
        if (rawKey.isEmpty() || !Base32::sanitizeInput(rawKey).startsWith(rawKey)) {
            setError(error, tr("The TOTP secret must be valid Base32."));
            return info;
        }
        const auto validError = Totp::checkValidSettings(parsed);
        if (!validError.isEmpty()) {
            setError(error, validError);
            return info;
        }
        info.valid = true;
        info.step = parsed->step;
        info.digits = parsed->digits;
        info.steam = parsed->encoder.shortName == Totp::STEAM_SHORTNAME;
        info.algorithm = static_cast<int>(parsed->algorithm);
        return info;
    }

    const auto key = input.toUpper().remove(QLatin1Char(' ')).remove(QLatin1Char('=')).toLatin1();
    if (key.isEmpty() || !Base32::sanitizeInput(key).startsWith(key)) {
        setError(error, tr("The TOTP secret must be valid Base32."));
        return info;
    }
    const auto settings = Totp::createSettings(QString::fromLatin1(key));
    const auto validError = Totp::checkValidSettings(settings);
    if (!validError.isEmpty()) {
        setError(error, validError);
        return info;
    }
    info.valid = true;
    info.step = settings->step;
    info.digits = settings->digits;
    info.steam = false;
    info.algorithm = static_cast<int>(settings->algorithm);
    return info;
}

QUrl VaultSession::launchUrl(const QUuid& id, QString* error) const
{
    const auto* entry = m_database && !m_busy ? m_database->rootGroup()->findEntryByUuid(id) : nullptr;
    if (!entry) {
        setError(error, tr("The entry is unavailable."));
        return {};
    }

    const auto rawUrl = entry->resolveMultiplePlaceholders(entry->url()).trimmed();
    if (rawUrl.isEmpty()) {
        setError(error, tr("This entry has no URL."));
        return {};
    }
    if (rawUrl.startsWith(QStringLiteral("cmd://"), Qt::CaseInsensitive)) {
        setError(error, tr("Command URLs (cmd://) are not supported."));
        return {};
    }
    if (rawUrl.startsWith(QStringLiteral("kdbx://"), Qt::CaseInsensitive)) {
        setError(error, tr("Database URLs (kdbx://) are not supported."));
        return {};
    }

    const QUrl url(entry->webUrl());
    if (!url.isValid() || (url.scheme() != QLatin1String("http") && url.scheme() != QLatin1String("https"))
        || url.host().isEmpty()) {
        setError(error, tr("Only http:// and https:// URLs can be opened."));
        return {};
    }
    return url;
}

QByteArray VaultSession::attachmentData(const QUuid& entryId, const QString& key) const
{
    const auto* entry = m_database && !m_busy ? m_database->rootGroup()->findEntryByUuid(entryId) : nullptr;
    if (!entry || !entry->attachments() || !entry->attachments()->hasKey(key)) {
        return {};
    }
    return entry->attachments()->value(key);
}

bool VaultSession::addAttachment(const QUuid& entryId, const QString& key, const QByteArray& data, QString* error)
{
    auto* entry = canEdit() && !m_busy ? m_database->rootGroup()->findEntryByUuid(entryId) : nullptr;
    if (!entry) {
        setError(error, tr("The entry is unavailable for editing."));
        return false;
    }
    const auto name = key.trimmed();
    if (name.isEmpty()) {
        setError(error, tr("Attachment name cannot be empty."));
        return false;
    }
    entry->beginUpdate();
    entry->attachments()->set(name, data);
    entry->endUpdate();
    m_database->markAsModified();
    invalidateSnapshot();
    return true;
}

bool VaultSession::removeAttachment(const QUuid& entryId, const QString& key, QString* error)
{
    auto* entry = canEdit() && !m_busy ? m_database->rootGroup()->findEntryByUuid(entryId) : nullptr;
    if (!entry) {
        setError(error, tr("The entry is unavailable for editing."));
        return false;
    }
    if (!entry->attachments()->hasKey(key)) {
        setError(error, tr("The attachment was not found."));
        return false;
    }
    entry->beginUpdate();
    entry->attachments()->remove(key);
    entry->endUpdate();
    m_database->markAsModified();
    invalidateSnapshot();
    return true;
}

VaultSession::EntryDetails VaultSession::historyEntryDetails(const QUuid& entryId, int historyIndex) const
{
    const auto* entry = m_database && !m_busy ? m_database->rootGroup()->findEntryByUuid(entryId) : nullptr;
    if (!entry || historyIndex < 0 || historyIndex >= entry->historyItems().size()) {
        return {};
    }
    const auto* hist = entry->historyItems().at(historyIndex);
    if (!hist) {
        return {};
    }
    return buildEntryDetails(*m_database, *hist, entry->group(), false);
}

QString VaultSession::historyFieldValue(const QUuid& entryId, int historyIndex, const QString& key) const
{
    const auto* entry = m_database && !m_busy ? m_database->rootGroup()->findEntryByUuid(entryId) : nullptr;
    if (!entry || historyIndex < 0 || historyIndex >= entry->historyItems().size() || !isFieldVisible(key)) {
        return {};
    }
    const auto* hist = entry->historyItems().at(historyIndex);
    return hist ? hist->attributes()->value(key) : QString();
}

bool VaultSession::restoreHistoryItem(const QUuid& entryId, int historyIndex, QString* error)
{
    auto* entry = canEdit() && !m_busy ? m_database->rootGroup()->findEntryByUuid(entryId) : nullptr;
    if (!entry) {
        setError(error, tr("The entry is unavailable for editing."));
        return false;
    }
    if (historyIndex < 0 || historyIndex >= entry->historyItems().size()) {
        setError(error, tr("The selected history revision was not found."));
        return false;
    }

    const auto* historyItem = entry->historyItems().at(historyIndex);
    if (!historyItem) {
        setError(error, tr("The selected history revision was not found."));
        return false;
    }

    QScopedPointer<Entry> snapshot(historyItem->clone(Entry::CloneNoFlags));
    const auto creationTime = entry->timeInfo().creationTime();
    const auto locationChanged = entry->timeInfo().locationChanged();

    entry->beginUpdate();
    entry->copyDataFrom(snapshot.data());
    TimeInfo timeInfo = entry->timeInfo();
    timeInfo.setCreationTime(creationTime);
    timeInfo.setLocationChanged(locationChanged);
    const auto now = Clock::currentDateTimeUtc();
    timeInfo.setLastModificationTime(now);
    timeInfo.setLastAccessTime(now);
    entry->setTimeInfo(timeInfo);
    emit entry->modified();
    entry->endUpdate();

    m_database->updateTagList();
    m_database->markAsModified();
    invalidateSnapshot();
    return true;
}

bool VaultSession::deleteHistoryItem(const QUuid& entryId, int historyIndex, QString* error)
{
    auto* entry = canEdit() && !m_busy ? m_database->rootGroup()->findEntryByUuid(entryId) : nullptr;
    if (!entry) {
        setError(error, tr("The entry is unavailable for editing."));
        return false;
    }
    if (historyIndex < 0 || historyIndex >= entry->historyItems().size()) {
        setError(error, tr("The selected history revision was not found."));
        return false;
    }
    entry->removeHistoryItems({entry->historyItems().at(historyIndex)});
    m_database->markAsModified();
    invalidateSnapshot();
    return true;
}

bool VaultSession::clearHistory(const QUuid& entryId, QString* error)
{
    auto* entry = canEdit() && !m_busy ? m_database->rootGroup()->findEntryByUuid(entryId) : nullptr;
    if (!entry) {
        setError(error, tr("The entry is unavailable for editing."));
        return false;
    }
    if (!entry->historyItems().isEmpty()) {
        const auto items = entry->historyItems();
        entry->removeHistoryItems(items);
        m_database->markAsModified();
        invalidateSnapshot();
    }
    return true;
}

QUuid VaultSession::createEntry(const QUuid& group, const EntryEdit& edit, QString* error)
{
    auto* target = canEdit() && !m_busy ? m_database->rootGroup()->findGroupByUuid(group) : nullptr;
    if (!target || target->isRecycled()) {
        setError(error, tr("Select a valid group before creating an entry."));
        return {};
    }

    TemplateResolution resolution;
    if (!resolveTemplateEdit(*m_database, nullptr, edit, resolution, error)) {
        return {};
    }

    PreparedEdit prepared;
    if (!validateEntryEdit(nullptr, resolution, edit, prepared, error)) {
        return {};
    }

    const auto* resolvedTemplate = materializeTemplateIfNeeded(*m_database, resolution);

    auto* entry = new Entry();
    entry->setUuid(QUuid::createUuid());
    const auto* meta = m_database->metadata();
    auto* attributes = entry->attributes();
    const bool useDefaultUserName =
        !resolvedTemplate || templateIncludesKey(resolution.schema, EntryAttributes::UserNameKey);
    attributes->set(EntryAttributes::TitleKey, QString(), meta->protectTitle());
    attributes->set(EntryAttributes::UserNameKey,
                    useDefaultUserName ? meta->defaultUserName() : QString(),
                    meta->protectUsername());
    attributes->set(EntryAttributes::PasswordKey, QString(), meta->protectPassword());
    attributes->set(EntryAttributes::URLKey, QString(), meta->protectUrl());
    attributes->set(EntryAttributes::NotesKey, QString(), meta->protectNotes());
    target->applyGroupIconOnCreateTo(entry);
    if (resolvedTemplate) {
        if (!resolvedTemplate->iconUuid().isNull()) {
            entry->setIcon(resolvedTemplate->iconUuid());
        } else if (resolvedTemplate->iconNumber() > 0) {
            entry->setIcon(resolvedTemplate->iconNumber());
        }
    }
    if (edit.iconUuid && !edit.iconUuid->isNull()) {
        entry->setIcon(*edit.iconUuid);
    } else if (edit.iconNumber) {
        entry->setIcon(*edit.iconNumber);
    }
    entry->setGroup(target);

    applyPreparedEdit(*entry, edit, prepared);
    if (resolvedTemplate) {
        attributes->set(TemplateUuid, Tools::uuidToHex(resolvedTemplate->uuid()).toUpper());
    }
    m_database->updateTagList();
    invalidateSnapshot();
    return entry->uuid();
}

bool VaultSession::updateEntry(const QUuid& id, const EntryEdit& edit, QString* error)
{
    auto* entry = canEdit() && !m_busy ? m_database->rootGroup()->findEntryByUuid(id) : nullptr;
    if (!entry) {
        setError(error, tr("The entry is unavailable for editing."));
        return false;
    }

    Group* targetGroup = nullptr;
    if (edit.groupId && (!entry->group() || *edit.groupId != entry->group()->uuid())) {
        if (entry->isRecycled()) {
            setError(error, tr("Restore the entry from the Recycle Bin before moving it."));
            return false;
        }
        targetGroup = m_database->rootGroup()->findGroupByUuid(*edit.groupId);
        if (!targetGroup || targetGroup->isRecycled()) {
            setError(error, tr("Target group is unavailable."));
            return false;
        }
    }

    TemplateResolution resolution;
    if (!resolveTemplateEdit(*m_database, entry, edit, resolution, error)) {
        return false;
    }

    PreparedEdit prepared;
    if (!validateEntryEdit(entry, resolution, edit, prepared, error)) {
        return false;
    }

    const auto* resolvedTemplate = materializeTemplateIfNeeded(*m_database, resolution);

    entry->beginUpdate();
    applyPreparedEdit(*entry, edit, prepared);
    if (resolution.clearLink) {
        if (entry->attributes()->hasKey(TemplateUuid)) {
            entry->attributes()->remove(TemplateUuid);
        }
        if (entry->attributes()->hasKey(Kp2aTemplateIdKey)) {
            entry->attributes()->remove(Kp2aTemplateIdKey);
        }
    } else if (resolution.hasChange && resolvedTemplate) {
        entry->attributes()->set(TemplateUuid, Tools::uuidToHex(resolvedTemplate->uuid()).toUpper());
        if (entry->attributes()->hasKey(Kp2aTemplateIdKey)) {
            entry->attributes()->remove(Kp2aTemplateIdKey);
        }
    }
    if (edit.iconUuid && !edit.iconUuid->isNull()) {
        entry->setIcon(*edit.iconUuid);
    } else if (edit.iconNumber) {
        entry->setIcon(*edit.iconNumber);
    }
    entry->endUpdate();
    if (targetGroup && entry->group() != targetGroup) {
        entry->setGroup(targetGroup);
        m_database->markAsModified();
    }
    m_database->updateTagList();
    invalidateSnapshot();
    return true;
}

bool VaultSession::moveEntry(const QUuid& entryId, const QUuid& targetGroupId, QString* error)
{
    auto* entry = canEdit() && !m_busy ? m_database->rootGroup()->findEntryByUuid(entryId) : nullptr;
    if (!entry || entry->isRecycled()) {
        setError(error, tr("The entry cannot be moved."));
        return false;
    }

    auto* target = m_database->rootGroup()->findGroupByUuid(targetGroupId);
    if (!target || target->isRecycled()) {
        setError(error, tr("Target group is unavailable."));
        return false;
    }

    if (entry->group() != target) {
        entry->setGroup(target);
        m_database->updateTagList();
        m_database->markAsModified();
        invalidateSnapshot();
    }
    return true;
}

QUuid VaultSession::duplicateEntry(const QUuid& id, QString* error)
{
    auto* entry = canEdit() && !m_busy ? m_database->rootGroup()->findEntryByUuid(id) : nullptr;
    if (!entry || entry->isRecycled() || !entry->group()) {
        setError(error, tr("The entry cannot be duplicated."));
        return {};
    }

    auto* clone = entry->clone(Entry::CloneDefault | Entry::CloneRenameTitle);
    clone->setGroup(entry->group());
    m_database->updateTagList();
    invalidateSnapshot();
    return clone->uuid();
}

QUuid VaultSession::cloneEntry(const QUuid& id, const CloneOptions& options, QString* error)
{
    auto* entry = canEdit() && !m_busy ? m_database->rootGroup()->findEntryByUuid(id) : nullptr;
    if (!entry || entry->isRecycled() || !entry->group()) {
        setError(error, tr("The entry cannot be cloned."));
        return {};
    }

    Entry::CloneFlags flags = Entry::CloneNewUuid | Entry::CloneResetTimeInfo;
    if (options.renameTitle) {
        flags |= Entry::CloneRenameTitle;
    }
    if (options.referenceCredentials) {
        flags |= Entry::CloneUserAsRef | Entry::ClonePassAsRef;
    }
    if (options.includeHistory) {
        flags |= Entry::CloneIncludeHistory;
    }

    auto* clone = entry->clone(flags);
    clone->setGroup(entry->group());
    m_database->updateTagList();
    m_database->markAsModified();
    invalidateSnapshot();
    return clone->uuid();
}

bool VaultSession::moveEntryOrder(const QUuid& entryId, bool moveUp, QString* error)
{
    auto* entry = canEdit() && !m_busy ? m_database->rootGroup()->findEntryByUuid(entryId) : nullptr;
    if (!entry || entry->isRecycled() || !entry->group()) {
        setError(error, tr("The entry cannot be reordered."));
        return false;
    }

    auto* group = entry->group();
    const int before = group->entries().indexOf(entry);
    if (before < 0) {
        return false;
    }
    if (moveUp) {
        entry->moveUp();
    } else {
        entry->moveDown();
    }
    const int after = group->entries().indexOf(entry);
    if (after == before) {
        return false;
    }
    m_database->markAsModified();
    invalidateSnapshot();
    return true;
}

bool VaultSession::setTagForEntries(const QList<QUuid>& entryIds, const QString& tag, bool enabled, QString* error)
{
    const auto trimmed = tag.trimmed();
    if (!canEdit() || m_busy || !m_database || trimmed.isEmpty()) {
        setError(error, tr("Tags cannot be updated right now."));
        return false;
    }

    int eligibleCount = 0;
    int changedCount = 0;
    for (const auto& entryId : entryIds) {
        auto* entry = m_database->rootGroup()->findEntryByUuid(entryId);
        if (!entry || entry->isRecycled()) {
            continue;
        }
        ++eligibleCount;
        const bool hasTag = entry->tagList().contains(trimmed);
        if (enabled && !hasTag) {
            entry->addTag(trimmed);
            ++changedCount;
        } else if (!enabled && hasTag) {
            entry->removeTag(trimmed);
            ++changedCount;
        }
    }

    if (eligibleCount == 0) {
        setError(error, tr("No eligible entries were selected."));
        return false;
    }

    if (changedCount > 0) {
        m_database->updateTagList();
        m_database->markAsModified();
        invalidateSnapshot();
    }
    return true;
}

QString VaultSession::favoriteTagName()
{
    return FavoriteTagName;
}

bool VaultSession::setFavorite(const QUuid& entryId, bool favorite, QString* error)
{
    return setFavorites({entryId}, favorite, error);
}

bool VaultSession::setFavorites(const QList<QUuid>& entryIds, bool favorite, QString* error)
{
    if (!canEdit() || m_busy || !m_database) {
        setError(error, tr("Favorites cannot be updated right now."));
        return false;
    }

    int eligibleCount = 0;
    int changedCount = 0;
    for (const auto& entryId : entryIds) {
        auto* entry = m_database->rootGroup()->findEntryByUuid(entryId);
        if (!entry || entry->isRecycled()) {
            continue;
        }
        ++eligibleCount;
        const auto existingTags = entry->tagList();
        if (favorite) {
            if (!isFavoriteEntry(*entry)) {
                entry->addTag(FavoriteTagName);
                ++changedCount;
            }
        } else {
            bool removedAny = false;
            for (const auto& tag : existingTags) {
                if (isFavoriteTag(tag)) {
                    entry->removeTag(tag);
                    removedAny = true;
                }
            }
            if (removedAny) {
                ++changedCount;
            }
        }
    }

    if (eligibleCount == 0) {
        setError(error, tr("No eligible entries were selected."));
        return false;
    }

    if (changedCount > 0) {
        m_database->updateTagList();
        m_database->markAsModified();
        invalidateSnapshot();
    }
    return true;
}

int VaultSession::referenceCount(const QUuid& id) const
{
    const auto* entry = m_database && !m_busy ? m_database->rootGroup()->findEntryByUuid(id) : nullptr;
    if (!entry) {
        return 0;
    }
    auto references = m_database->rootGroup()->referencesRecursive(entry);
    references.removeAll(const_cast<Entry*>(entry));
    return references.size();
}

bool VaultSession::recycleEntry(const QUuid& id, QString* error)
{
    auto* entry = canEdit() && !m_busy ? m_database->rootGroup()->findEntryByUuid(id) : nullptr;
    if (!entry || entry->isRecycled()) {
        setError(error, tr("The entry cannot be moved to the Recycle Bin."));
        return false;
    }
    if (!recycleBinEnabled()) {
        setError(error, tr("Recycle Bin is disabled for this database."));
        return false;
    }

    m_database->recycleEntry(entry);
    m_database->updateTagList();
    invalidateSnapshot();
    return true;
}

bool VaultSession::restoreEntry(const QUuid& id, QString* error)
{
    auto* entry = canEdit() && !m_busy ? m_database->rootGroup()->findEntryByUuid(id) : nullptr;
    if (!entry || !entry->isRecycled()) {
        setError(error, tr("Only entries in the Recycle Bin can be restored."));
        return false;
    }

    auto* target = entry->previousParentGroup();
    if (!target || target->isRecycled()) {
        target = m_database->rootGroup();
    }
    entry->setGroup(target, false);
    entry->setPreviousParentGroup(nullptr);
    m_database->updateTagList();
    invalidateSnapshot();
    return true;
}

bool VaultSession::deleteEntryPermanently(const QUuid& id, ReferenceHandling references, QString* error)
{
    auto* entry = canEdit() && !m_busy ? m_database->rootGroup()->findEntryByUuid(id) : nullptr;
    if (!entry) {
        setError(error, tr("The entry is unavailable for deletion."));
        return false;
    }

    if (references == ReferenceHandling::Overwrite) {
        auto referencing = m_database->rootGroup()->referencesRecursive(entry);
        referencing.removeAll(entry);
        for (auto* ref : referencing) {
            ref->beginUpdate();
            ref->replaceReferencesWithValues(entry);
            ref->endUpdate();
        }
    }

    delete entry;
    m_database->updateTagList();
    invalidateSnapshot();
    return true;
}

int VaultSession::moveEntries(const QList<QUuid>& entryIds, const QUuid& targetGroupId, QString* error)
{
    if (!canEdit() || m_busy || !m_database) {
        setError(error, tr("The entry cannot be moved."));
        return 0;
    }
    auto* target = m_database->rootGroup()->findGroupByUuid(targetGroupId);
    if (!target || target->isRecycled()) {
        setError(error, tr("Target group is unavailable."));
        return 0;
    }

    QSet<QUuid> seen;
    int moved = 0;
    for (const auto& id : entryIds) {
        if (id.isNull() || seen.contains(id)) {
            continue;
        }
        seen.insert(id);
        auto* entry = m_database->rootGroup()->findEntryByUuid(id);
        if (!entry || entry->isRecycled()) {
            continue;
        }
        if (entry->group() != target) {
            entry->setGroup(target);
            ++moved;
        }
    }
    if (moved > 0) {
        m_database->updateTagList();
        m_database->markAsModified();
        invalidateSnapshot();
    }
    return moved;
}

int VaultSession::recycleEntries(const QList<QUuid>& entryIds, QString* error)
{
    if (!canEdit() || m_busy || !m_database) {
        setError(error, tr("The entry cannot be moved to the Recycle Bin."));
        return 0;
    }
    if (!recycleBinEnabled()) {
        setError(error, tr("Recycle Bin is disabled for this database."));
        return 0;
    }

    QSet<QUuid> seen;
    QList<Entry*> targets;
    for (const auto& id : entryIds) {
        if (id.isNull() || seen.contains(id)) {
            continue;
        }
        seen.insert(id);
        auto* entry = m_database->rootGroup()->findEntryByUuid(id);
        if (entry && !entry->isRecycled()) {
            targets.append(entry);
        }
    }
    for (auto* entry : targets) {
        m_database->recycleEntry(entry);
    }
    if (!targets.isEmpty()) {
        m_database->updateTagList();
        invalidateSnapshot();
    }
    return targets.size();
}

int VaultSession::restoreEntries(const QList<QUuid>& entryIds, QString* error)
{
    if (!canEdit() || m_busy || !m_database) {
        setError(error, tr("Only entries in the Recycle Bin can be restored."));
        return 0;
    }

    QSet<QUuid> seen;
    QList<Entry*> targets;
    for (const auto& id : entryIds) {
        if (id.isNull() || seen.contains(id)) {
            continue;
        }
        seen.insert(id);
        auto* entry = m_database->rootGroup()->findEntryByUuid(id);
        if (entry && entry->isRecycled()) {
            targets.append(entry);
        }
    }
    for (auto* entry : targets) {
        auto* target = entry->previousParentGroup();
        if (!target || target->isRecycled()) {
            target = m_database->rootGroup();
        }
        entry->setGroup(target, false);
        entry->setPreviousParentGroup(nullptr);
    }
    if (!targets.isEmpty()) {
        m_database->updateTagList();
        invalidateSnapshot();
    }
    return targets.size();
}

int VaultSession::deleteEntriesPermanently(const QList<QUuid>& entryIds, ReferenceHandling references, QString* error)
{
    if (!canEdit() || m_busy || !m_database) {
        setError(error, tr("The entry is unavailable for deletion."));
        return 0;
    }

    QSet<QUuid> seen;
    QList<Entry*> targets;
    QSet<Entry*> deleteSet;
    for (const auto& id : entryIds) {
        if (id.isNull() || seen.contains(id)) {
            continue;
        }
        seen.insert(id);
        auto* entry = m_database->rootGroup()->findEntryByUuid(id);
        if (entry) {
            targets.append(entry);
            deleteSet.insert(entry);
        }
    }
    if (targets.isEmpty()) {
        return 0;
    }

    if (references == ReferenceHandling::Overwrite) {
        for (auto* entry : targets) {
            auto referencing = m_database->rootGroup()->referencesRecursive(entry);
            for (auto* ref : referencing) {
                if (!deleteSet.contains(ref)) {
                    ref->beginUpdate();
                    ref->replaceReferencesWithValues(entry);
                    ref->endUpdate();
                }
            }
        }
    }

    for (auto* entry : targets) {
        m_strengthCache.remove(entry->uuid());
        delete entry;
    }
    m_database->updateTagList();
    invalidateSnapshot();
    return targets.size();
}

bool VaultSession::anyEntryHasReferences(const QList<QUuid>& entryIds) const
{
    if (!m_database || m_busy) {
        return false;
    }
    for (const auto& id : entryIds) {
        if (!id.isNull() && referenceCount(id) > 0) {
            return true;
        }
    }
    return false;
}

bool VaultSession::removePasskey(const QUuid& entryId, QString* error)
{
    auto* entry = canEdit() && !m_busy ? m_database->rootGroup()->findEntryByUuid(entryId) : nullptr;
    if (!entry || !entry->hasPasskey()) {
        setError(error, tr("No passkey is attached to this entry."));
        return false;
    }
    entry->beginUpdate();
    entry->removePasskey();
    entry->endUpdate();
    m_database->markAsModified();
    invalidateSnapshot();
    return true;
}

bool VaultSession::save(QString* error)
{
    if (!canEdit() || m_busy) {
        setError(error, tr("The database is unavailable for saving."));
        return false;
    }
    if (!hasChanges()) {
        return true;
    }

    bool saved;
    {
        QScopedValueRollback<bool> busy(m_busy, true);
        saved = saveDatabaseWithSettings(*m_database, {}, error);
    }
    if (std::exchange(m_lockPending, false)) {
        lock();
    }
    return saved;
}

bool VaultSession::saveAs(const QString& filePath, QString* error)
{
    if (!isUnlocked() || m_busy || filePath.isEmpty()) {
        setError(error, tr("The database is unavailable for saving."));
        return false;
    }

    bool saved;
    {
        QScopedValueRollback<bool> busy(m_busy, true);
        saved = saveDatabaseWithSettings(*m_database, filePath, error);
    }
    if (std::exchange(m_lockPending, false)) {
        lock();
    }
    return saved;
}

bool VaultSession::saveBackup(const QString& filePath, QString* error)
{
    if (!m_database || !m_database->isInitialized() || m_database->isSaving() || m_busy
        || filePath.trimmed().isEmpty()) {
        setError(error, tr("The database is unavailable for backup."));
        return false;
    }

    const QString origPath = m_database->filePath();
    const QFileInfo targetInfo(filePath);
    const QString realTargetPath = targetInfo.exists() ? targetInfo.canonicalFilePath() : targetInfo.absoluteFilePath();
    if (realTargetPath.isEmpty()) {
        setError(error, tr("The backup destination path is invalid."));
        return false;
    }
    if (!origPath.isEmpty()) {
        const QFileInfo origInfo(origPath);
        const QString realOrigPath = origInfo.exists() ? origInfo.canonicalFilePath() : origInfo.absoluteFilePath();
        if (!realOrigPath.isEmpty() && realOrigPath == realTargetPath) {
            setError(error, tr("Backup destination cannot overwrite the currently open database file."));
            return false;
        }
    }

    const bool isNewFile = !QFile::exists(realTargetPath);
    const bool wasModified = m_database->isModified();
    const bool hadNonDataChanges = m_database->hasNonDataChanges();
    const bool allowDirectWriteFallback = !config()->get(Config::UseAtomicSaves).toBool();

    bool saved = false;
    QString writeError;
    {
        QScopedValueRollback<bool> busy(m_busy, true);
        m_database->setEmitModified(false);
        const auto restoreDbState = qScopeGuard([&] {
            if (!wasModified) {
                const QSignalBlocker blocker(m_database.data());
                m_database->markAsClean();
                if (hadNonDataChanges) {
                    m_database->markNonDataChange();
                }
            }
            m_database->setEmitModified(true);
        });

        saved = AsyncTask::runAndWaitForFuture([&]() -> bool {
            QSaveFile saveFile(realTargetPath);
            saveFile.setDirectWriteFallback(allowDirectWriteFallback);
            if (!saveFile.open(QIODevice::WriteOnly)) {
                writeError = saveFile.errorString();
                return false;
            }
            if (isNewFile) {
                saveFile.setPermissions(QFileDevice::ReadOwner | QFileDevice::WriteOwner);
            }
            KeePass2Writer writer;
            if (!writer.writeDatabase(&saveFile, m_database.data()) || writer.hasError()) {
                writeError = writer.errorString();
                saveFile.cancelWriting();
                return false;
            }
            if (!saveFile.commit()) {
                writeError = saveFile.errorString();
                return false;
            }
            if (isNewFile) {
                QFile::setPermissions(realTargetPath, QFileDevice::ReadOwner | QFileDevice::WriteOwner);
            }
            return true;
        });
    }
    if (!saved) {
        setError(error, writeError.isEmpty() ? tr("Failed to write backup database.") : writeError);
    }
    if (std::exchange(m_lockPending, false)) {
        lock();
    }
    return saved;
}

VaultSession::ReloadStatus VaultSession::reload(bool mergeLocalChanges, QString* error)
{
    if (!m_database || m_busy || m_database->filePath().isEmpty() || !m_database->key()) {
        setError(error, tr("The database is unavailable for reloading."));
        return ReloadStatus::Error;
    }

    const auto path = m_database->filePath();
    const auto key = m_database->key();
    auto newDb = QSharedPointer<Database>::create();
    bool opened = false;
    {
        QScopedValueRollback<bool> busy(m_busy, true);
        opened = newDb->open(path, key, error);
    }
    if (std::exchange(m_lockPending, false)) {
        lock();
        setError(error, tr("Reload canceled by a lock request."));
        return ReloadStatus::Error;
    }
    if (!opened) {
        if (m_database) {
            m_database->markAsModified();
        }
        return ReloadStatus::Error;
    }
    if (newDb->fileBlockHash() == m_database->fileBlockHash()) {
        return ReloadStatus::Unchanged;
    }

    if (mergeLocalChanges) {
        Merger merger(m_database.data(), newDb.data());
        merger.merge();
        if (merger.hasError()) {
            setError(error, merger.lastError());
            if (m_database) {
                m_database->markAsModified();
            }
            return ReloadStatus::Error;
        }
    }

    m_database = std::move(newDb);
    resetPasswordDigestState();
    m_snapshotCache.reset();
    connectDatabaseSnapshotSignals();
    m_database->updateTagList();
    emit databaseReplaced();
    return ReloadStatus::Reloaded;
}

namespace
{
    VaultSession::PasswordStrength strengthFromHealth(const PasswordHealth& health)
    {
        VaultSession::PasswordStrength result;
        result.entropy = health.entropy();
        result.score = health.score();
        switch (health.quality()) {
        case PasswordHealth::Quality::Bad:
            result.quality = VaultSession::PasswordStrength::Quality::Bad;
            break;
        case PasswordHealth::Quality::Poor:
            result.quality = VaultSession::PasswordStrength::Quality::Poor;
            break;
        case PasswordHealth::Quality::Weak:
            result.quality = VaultSession::PasswordStrength::Quality::Weak;
            break;
        case PasswordHealth::Quality::Good:
            result.quality = VaultSession::PasswordStrength::Quality::Good;
            break;
        case PasswordHealth::Quality::Excellent:
            result.quality = VaultSession::PasswordStrength::Quality::Excellent;
            break;
        }
        return result;
    }

    QString configurePassphraseGenerator(PassphraseGenerator& generator, const VaultSession::PassphraseOptions& options)
    {
        const auto resolvedPath = VaultSession::resolveWordListPath(options.wordList);
        if (!resolvedPath.isEmpty()) {
            generator.setWordList(resolvedPath);
        } else {
            generator.setDefaultWordList();
        }
        generator.setWordCount(qBound(1, options.wordCount, 20));
        generator.setWordSeparator(options.separator);
        switch (options.wordCase) {
        case 1:
            generator.setWordCase(PassphraseGenerator::TITLECASE);
            break;
        case 2:
            generator.setWordCase(PassphraseGenerator::UPPERCASE);
            break;
        case 3:
            generator.setWordCase(PassphraseGenerator::MIXEDCASE);
            break;
        default:
            generator.setWordCase(PassphraseGenerator::LOWERCASE);
            break;
        }
        return resolvedPath;
    }
} // namespace

VaultSession::PasswordStrength VaultSession::evaluatePassword(const QString& password)
{
    if (password.isEmpty()) {
        return {};
    }

    return strengthFromHealth(PasswordHealth(password));
}

QVector<VaultSession::PasswordHealthResult> VaultSession::evaluatePasswordBatch(QVector<PasswordHealthTask> tasks)
{
    QVector<PasswordHealthResult> results;
    results.reserve(tasks.size());
    for (auto& task : tasks) {
        const auto strength = evaluatePassword(task.effectivePassword);
        scrubSecret(task.effectivePassword);
        results.push_back({task.entryId, std::move(task.passwordDigest), strength});
    }
    return results;
}

VaultSession::PasswordOptions VaultSession::defaultPasswordOptions()
{
    PasswordGenerator generator;
    generator.loadSettingsFromConfig();

    PasswordOptions options;
    options.length = qBound(8, generator.getLength(), 128);
    const auto classes = generator.getActiveClasses();
    options.lower = classes.testFlag(PasswordGenerator::LowerLetters);
    options.upper = classes.testFlag(PasswordGenerator::UpperLetters);
    options.numbers = classes.testFlag(PasswordGenerator::Numbers);
    options.symbols = (classes & PasswordGenerator::SpecialCharacters) != PasswordGenerator::NoClass;
    options.excludeLookAlike = generator.getFlags().testFlag(PasswordGenerator::ExcludeLookAlike);
    if (!options.lower && !options.upper && !options.numbers && !options.symbols) {
        options.lower = true;
        options.upper = true;
        options.numbers = true;
    }
    return options;
}

QString VaultSession::generatePassword(const PasswordOptions& options, QString* error)
{
    if (options.length < 1 || options.length > 256) {
        setError(error, tr("Password length must be between 1 and 256 characters."));
        return {};
    }

    PasswordGenerator::CharClasses classes = PasswordGenerator::NoClass;
    if (options.lower) {
        classes |= PasswordGenerator::LowerLetters;
    }
    if (options.upper) {
        classes |= PasswordGenerator::UpperLetters;
    }
    if (options.numbers) {
        classes |= PasswordGenerator::Numbers;
    }
    if (options.symbols) {
        classes |= PasswordGenerator::SpecialCharacters;
    }
    if (classes == PasswordGenerator::NoClass) {
        setError(error, tr("Select at least one character group."));
        return {};
    }

    PasswordGenerator::GeneratorFlags baseFlags = PasswordGenerator::NoFlags;
    if (options.excludeLookAlike) {
        baseFlags |= PasswordGenerator::ExcludeLookAlike;
    }

    PasswordGenerator generator;
    generator.setLength(options.length);
    generator.setCharClasses(classes);
    generator.setFlags(baseFlags | PasswordGenerator::CharFromEveryGroup);
    if (!generator.isValid()) {
        generator.setFlags(baseFlags);
    }
    if (!generator.isValid()) {
        setError(error, tr("Unable to generate a password with the selected options."));
        return {};
    }
    return generator.generatePassword();
}

bool VaultSession::isPassphraseAvailable()
{
    PassphraseGenerator generator;
    return generator.isWordListValid();
}

QList<VaultSession::WordListInfo> VaultSession::availableWordLists()
{
    QList<WordListInfo> result;

    QDir systemDir(resources()->wordlistPath(QString()));
    if (systemDir.exists()) {
        const auto sysFiles = systemDir.entryList(QDir::Files | QDir::Readable, QDir::Name | QDir::IgnoreCase);
        for (const auto& fileName : sysFiles) {
            result.append({fileName, fileName, false});
        }
    }

    QDir userDir(resources()->userWordlistPath(QString()));
    if (userDir.exists()) {
        const auto userFiles = userDir.entryList(QDir::Files | QDir::Readable, QDir::Name | QDir::IgnoreCase);
        for (const auto& fileName : userFiles) {
            result.append({fileName, userDir.absoluteFilePath(fileName), true});
        }
    }

    return result;
}

QString VaultSession::resolveWordListPath(const QString& value)
{
    const auto trimmed = value.trimmed();
    if (trimmed.isEmpty()) {
        return resources()->wordlistPath(PassphraseGenerator::DefaultWordList);
    }
    const QFileInfo fi(trimmed);
    if (fi.isAbsolute() || fi.exists()) {
        return trimmed;
    }
    const auto sysPath = resources()->wordlistPath(trimmed);
    if (QFileInfo::exists(sysPath)) {
        return sysPath;
    }
    const auto userPath = resources()->userWordlistPath(trimmed);
    if (QFileInfo::exists(userPath)) {
        return userPath;
    }
    return sysPath;
}

bool VaultSession::importCustomWordList(const QString& sourcePath,
                                        QString* importedValue,
                                        QString* error,
                                        bool overwrite)
{
    const QFileInfo sourceInfo(sourcePath);
    if (sourcePath.trimmed().isEmpty() || !sourceInfo.exists() || !sourceInfo.isFile()) {
        setError(error, tr("Word list file could not be found."));
        return false;
    }

    PassphraseGenerator validator;
    validator.setWordList(sourceInfo.absoluteFilePath());
    if (!validator.isWordListValid()) {
        setError(error, tr("Word list must contain at least 1,296 unique words."));
        return false;
    }

    QDir destDir(resources()->userWordlistPath(QString()));
    if (!destDir.mkpath(QStringLiteral("."))) {
        setError(error, tr("Unable to create custom word list directory."));
        return false;
    }

    const auto destPath = destDir.absoluteFilePath(sourceInfo.fileName());
    const auto srcCanon = sourceInfo.canonicalFilePath();
    const auto dstCanon = QFileInfo(destPath).canonicalFilePath();
    if (!srcCanon.isEmpty() && srcCanon == dstCanon) {
        if (importedValue) {
            *importedValue = destPath;
        }
        return true;
    }

    if (QFile::exists(destPath) && !overwrite) {
        setError(error, tr("A custom word list named \"%1\" already exists.").arg(sourceInfo.fileName()));
        return false;
    }

    QFile srcFile(sourceInfo.absoluteFilePath());
    if (!srcFile.open(QIODevice::ReadOnly)) {
        setError(error, tr("Failed to copy word list: %1").arg(srcFile.errorString()));
        return false;
    }
    const QByteArray contents = srcFile.readAll();
    if (srcFile.error() != QFileDevice::NoError) {
        setError(error, tr("Failed to copy word list: %1").arg(srcFile.errorString()));
        return false;
    }

    // Keep any existing list intact until the new one is completely written
    QSaveFile destFile(destPath);
    if (!destFile.open(QIODevice::WriteOnly) || destFile.write(contents) != contents.size() || !destFile.commit()) {
        setError(error, tr("Failed to copy word list: %1").arg(destFile.errorString()));
        return false;
    }

    if (importedValue) {
        *importedValue = destPath;
    }
    return true;
}

bool VaultSession::removeCustomWordList(const QString& value, QString* error)
{
    const QFileInfo userDirInfo(QDir(resources()->userWordlistPath(QString())).absolutePath());
    const auto userDirCanon = userDirInfo.canonicalFilePath();
    const QFileInfo targetInfo(resolveWordListPath(value));
    const auto targetCanon = targetInfo.canonicalFilePath();
    if (userDirCanon.isEmpty() || targetCanon.isEmpty() || !targetCanon.startsWith(userDirCanon + QLatin1Char('/'))
        || !targetInfo.isFile()) {
        setError(error, tr("Only user-added custom word lists can be removed."));
        return false;
    }

    QFile targetFile(targetCanon);
    if (!targetFile.remove()) {
        setError(error, tr("Failed to remove word list: %1").arg(targetFile.errorString()));
        return false;
    }
    return true;
}

VaultSession::PassphraseOptions VaultSession::defaultPassphraseOptions()
{
    PassphraseOptions options;
    if (config()) {
        options.wordCount = qBound(4, config()->get(Config::PasswordGenerator_WordCount).toInt(), 20);
        options.separator = config()->get(Config::PasswordGenerator_WordSeparator).toString();
        options.wordCase = qBound(0, config()->get(Config::PasswordGenerator_WordCase).toInt(), 3);
        options.wordList = config()->get(Config::PasswordGenerator_WordList).toString();
    } else {
        options.wordCount = PassphraseGenerator::DefaultWordCount;
        options.separator = QString::fromLatin1(PassphraseGenerator::DefaultSeparator);
        options.wordCase = 0;
        options.wordList = QString::fromLatin1(PassphraseGenerator::DefaultWordList);
    }
    return options;
}

VaultSession::PasswordStrength VaultSession::evaluatePassphrase(const PassphraseOptions& options)
{
    PassphraseGenerator generator;
    configurePassphraseGenerator(generator, options);
    if (!generator.isWordListValid()) {
        return {};
    }
    const double entropy = generator.estimateEntropy(qBound(1, options.wordCount, 20));
    if (entropy <= 0.0) {
        return {};
    }
    return strengthFromHealth(PasswordHealth(entropy));
}

QString VaultSession::generatePassphrase(const PassphraseOptions& options, QString* error)
{
    PassphraseGenerator generator;
    configurePassphraseGenerator(generator, options);
    if (!generator.isWordListValid()) {
        setError(error, tr("Passphrase word list is unavailable or contains fewer than 1,296 unique words."));
        return {};
    }
    return generator.generatePassphrase();
}
