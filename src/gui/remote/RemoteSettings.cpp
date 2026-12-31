/*
 *  Copyright (C) 2023 KeePassXC Team <team@keepassxc.org>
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

#include "RemoteSettings.h"

#include "core/Database.h"
#include "core/Metadata.h"

#include <QDebug>
#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>

RemoteSettings::RemoteSettings(const QSharedPointer<Database>& db, QObject* parent)
    : QObject(parent)
{
    setDatabase(db);
}

RemoteSettings::~RemoteSettings() = default;

void RemoteSettings::setDatabase(const QSharedPointer<Database>& db)
{
    m_remoteParams.clear();
    m_preservedSftpObjects.clear();
    m_db = db;
    loadSettings();
}

void RemoteSettings::addRemoteParams(RemoteParams* params)
{
    if (params->name.isEmpty()) {
        qWarning() << "RemoteSettings::addRemoteParams: Remote parameters name is empty";
        return;
    }
    m_remoteParams.insert(params->name, params);
}

void RemoteSettings::removeRemoteParams(const QString& name)
{
    m_remoteParams.remove(name);
}

RemoteParams* RemoteSettings::getRemoteParams(const QString& name) const
{
    if (m_remoteParams.contains(name)) {
        return m_remoteParams.value(name);
    }
    return nullptr;
}

QList<RemoteParams*> RemoteSettings::getAllRemoteParams() const
{
    return m_remoteParams.values();
}

void RemoteSettings::loadSettings()
{
    if (m_db) {
        fromConfig(m_db->metadata()->customData()->value(CustomData::RemoteProgramSettings));
        fromSftpConfig(m_db->metadata()->customData()->value(CustomData::SftpSyncSettings));
    }
}

void RemoteSettings::saveSettings() const
{
    if (m_db) {
        m_db->metadata()->customData()->set(CustomData::RemoteProgramSettings, toConfig());
        // Stored separately, because KeePassXC only knows commands and would drop other targets when it saves its list
        const auto sftpConfig = toSftpConfig();
        if (!sftpConfig.isEmpty() || m_db->metadata()->customData()->contains(CustomData::SftpSyncSettings)) {
            m_db->metadata()->customData()->set(CustomData::SftpSyncSettings, sftpConfig);
        }
    }
}

QString RemoteSettings::toConfig() const
{
    QJsonArray config;
    for (const auto params : m_remoteParams.values()) {
        if (params->usesDirectSsh()) {
            continue;
        }
        QJsonObject object;
        object["name"] = params->name;
        object["downloadCommand"] = params->downloadCommand;
        object["downloadCommandInput"] = params->downloadInput;
        object["downloadTimeoutMsec"] = params->downloadTimeoutMsec;
        object["uploadCommand"] = params->uploadCommand;
        object["uploadCommandInput"] = params->uploadInput;
        object["uploadTimeoutMsec"] = params->uploadTimeoutMsec;
        config << object;
    }
    QJsonDocument doc(config);
    return doc.toJson(QJsonDocument::Compact);
}

void RemoteSettings::fromConfig(const QString& data)
{
    m_remoteParams.clear();

    QJsonDocument json = QJsonDocument::fromJson(data.toUtf8());
    for (const auto& item : json.array().toVariantList()) {
        auto itemMap = item.toMap();
        auto* params = new RemoteParams();
        params->name = itemMap["name"].toString();
        params->downloadCommand = itemMap["downloadCommand"].toString();
        params->downloadInput = itemMap["downloadCommandInput"].toString();
        params->downloadTimeoutMsec = itemMap.value("downloadTimeoutMsec", 10000).toInt();
        params->uploadCommand = itemMap["uploadCommand"].toString();
        params->uploadInput = itemMap["uploadCommandInput"].toString();
        params->uploadTimeoutMsec = itemMap.value("uploadTimeoutMsec", 10000).toInt();

        m_remoteParams.insert(params->name, params);
    }
}

QString RemoteSettings::toSftpConfig() const
{
    QJsonArray config;
    for (const auto params : m_remoteParams.values()) {
        const RemoteTransport transport = params->effectiveTransport();
        if (transport == RemoteTransport::CustomCommand) {
            continue;
        }
        QJsonObject object;
        object["name"] = params->name;
        if (transport == RemoteTransport::KeepasswmServer) {
            object["protocol"] = QStringLiteral("kpwm-sync-v1");
        }
        object["host"] = params->sftpHost;
        object["port"] = params->sftpPort;
        object["user"] = params->sftpUser;
        object["path"] = params->sftpPath;
        object["keyEntry"] = params->sftpKeyEntry.toString(QUuid::WithoutBraces);
        config << object;
    }
    for (const auto& preserved : m_preservedSftpObjects) {
        config << preserved;
    }
    return config.isEmpty() ? QString() : QJsonDocument(config).toJson(QJsonDocument::Compact);
}

void RemoteSettings::fromSftpConfig(const QString& data)
{
    m_preservedSftpObjects.clear();
    for (const auto& item : QJsonDocument::fromJson(data.toUtf8()).array()) {
        if (!item.isObject()) {
            continue;
        }
        const auto object = item.toObject();
        const QJsonValue protocolVal = object.value(QStringLiteral("protocol"));
        RemoteTransport transport = RemoteTransport::Sftp;
        if (!protocolVal.isUndefined() && !protocolVal.isNull()) {
            if (!protocolVal.isString()) {
                qWarning() << "RemoteSettings::fromSftpConfig: Preserving target with non-string protocol";
                m_preservedSftpObjects.append(object);
                continue;
            }
            const QString protocol = protocolVal.toString();
            if (protocol.isEmpty() || protocol == QLatin1String("sftp")) {
                transport = RemoteTransport::Sftp;
            } else if (protocol == QLatin1String("kpwm-sync-v1")) {
                transport = RemoteTransport::KeepasswmServer;
            } else {
                // Never silently downgrade an unrecognized protocol to plain SFTP,
                // but preserve the raw JSON object so saving other targets does not delete it.
                qWarning() << "RemoteSettings::fromSftpConfig: Preserving target with unsupported protocol:"
                           << protocol;
                m_preservedSftpObjects.append(object);
                continue;
            }
        }
        auto* params = new RemoteParams();
        // KeePassXC does not know these targets, so it can add a command target with the same name
        const auto name = object["name"].toString();
        params->name = name;
        const QString suffixTag =
            (transport == RemoteTransport::KeepasswmServer) ? QStringLiteral("Sync Server") : QStringLiteral("SFTP");
        for (int i = 1; m_remoteParams.contains(params->name); ++i) {
            params->name = i == 1 ? QStringLiteral("%1 (%2)").arg(name, suffixTag)
                                  : QStringLiteral("%1 (%2 %3)").arg(name, suffixTag).arg(i);
        }
        params->useSftp = true;
        params->transport = transport;
        params->sftpHost = object["host"].toString();
        params->sftpPort = object["port"].toInt(22);
        params->sftpUser = object["user"].toString();
        params->sftpPath = object["path"].toString();
        params->sftpKeyEntry = QUuid::fromString(object["keyEntry"].toString());
        addRemoteParams(params);
    }
}
