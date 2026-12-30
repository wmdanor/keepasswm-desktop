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

#ifndef KEEPASSWM_CORE_H
#define KEEPASSWM_CORE_H

#include "core/KeepasswmCoreFfi.h"

#include <QByteArray>
#include <QJsonObject>
#include <QString>
#include <QStringList>
#include <QVector>

#include <optional>

namespace KeepasswmCore
{
    constexpr quint32 ExpectedAbiVersion = 1;
    constexpr quint32 CorePingRulesVersion = 1;
    constexpr quint32 MergePlanRulesVersion = 1;
    constexpr quint32 SyncProtocolRulesVersion = 1;
    constexpr quint32 SyncProtocolVersion = 1;
    constexpr quint32 SyncFramePrefixBytes = 4;
    constexpr quint32 SyncMaxHeaderBytes = 16384;
    constexpr quint64 SyncMinKdbxBytes = 12;
    constexpr quint64 SyncMaxVaultBytes = 67108864;
    constexpr size_t MaxInputBytes = KPWM_MAX_INPUT_BYTES;

    enum class Status : kpwm_status_t
    {
        Ok = KPWM_STATUS_OK,
        BadInput = KPWM_STATUS_BAD_INPUT,
        UnknownOp = KPWM_STATUS_UNKNOWN_OP,
        InternalError = KPWM_STATUS_INTERNAL_ERROR,
    };

    struct OperationInfo
    {
        QString op;
        QVector<quint32> rules;
    };

    struct VersionInfo
    {
        QString version;
        quint32 abi = 0;
        QVector<OperationInfo> operations;
    };

    struct RawCallResult
    {
        Status status = Status::InternalError;
        QByteArray responseUtf8;
        QString errorMessage;

        [[nodiscard]] bool ok() const
        {
            return status == Status::Ok;
        }
    };

    struct JsonCallResult
    {
        Status status = Status::InternalError;
        QJsonObject output;
        QString errorMessage;

        [[nodiscard]] bool ok() const
        {
            return status == Status::Ok;
        }
    };

    struct VersionResult
    {
        Status status = Status::InternalError;
        VersionInfo info;
        QString errorMessage;

        [[nodiscard]] bool ok() const
        {
            return status == Status::Ok;
        }
    };

    struct PingResult
    {
        Status status = Status::InternalError;
        QString message;
        QString errorMessage;

        [[nodiscard]] bool ok() const
        {
            return status == Status::Ok;
        }
    };

    struct SyncVaultStat
    {
        bool exists = false;
        /// Exact 32 raw bytes when exists == true; empty otherwise.
        QByteArray sha256;
        /// Canonical 64-char lowercase ASCII hex when exists == true; empty otherwise.
        QString sha256Hex;
        quint64 size = 0;
        qint64 mtime = 0;
    };

    enum class SyncClientOp
    {
        Hello,
        Ping,
        Stat,
        Get,
        Put,
        Subscribe,
        Unsubscribe,
    };

    struct SyncClientRequest
    {
        SyncClientOp op = SyncClientOp::Ping;
        quint64 id = 0;
        quint32 protocolVersion = SyncProtocolVersion;
        QString vault;
        /// For Put: optional 32 raw SHA-256 bytes (preferred over expectedSha256Hex when set).
        std::optional<QByteArray> expectedSha256;
        /// For Put: optional raw hex string (primarily for forwarding test vectors verbatim).
        std::optional<QString> expectedSha256Hex;
        quint64 bodyBytes = 0;
    };

    struct SyncEncodeResult
    {
        Status status = Status::InternalError;
        bool encoded = false;
        QByteArray frame;
        QString protocolError;
        QString errorMessage;

        [[nodiscard]] bool ok() const
        {
            return status == Status::Ok && encoded;
        }
    };

    enum class SyncServerMessageKind
    {
        HelloOk,
        Pong,
        StatOk,
        UnsubscribeOk,
        GetOk,
        Error,
        Changed,
        Heartbeat,
    };

    struct SyncServerMessage
    {
        SyncServerMessageKind kind = SyncServerMessageKind::Heartbeat;
        std::optional<quint64> id;
        quint32 protocolVersion = 0;
        QString serverVersion;
        quint64 maxVaultBytes = 0;
        QStringList features;
        SyncVaultStat stat;
        QByteArray sha256;
        QString sha256Hex;
        quint64 size = 0;
        qint64 mtime = 0;
        quint64 bodyBytes = 0;
        QString errorCode;
        QString errorMessage;
        std::optional<SyncVaultStat> current;
        QString vault;
    };

    struct SyncDecodeResult
    {
        Status status = Status::InternalError;
        bool decoded = false;
        SyncServerMessage message;
        QString protocolError;
        QString errorMessage;

        [[nodiscard]] bool ok() const
        {
            return status == Status::Ok && decoded;
        }
    };

    struct SyncValidateVaultNameResult
    {
        Status status = Status::InternalError;
        bool valid = false;
        QString protocolError;
        QString errorMessage;

        [[nodiscard]] bool ok() const
        {
            return status == Status::Ok && valid;
        }
    };

    struct SyncValidateKdbxHeaderResult
    {
        Status status = Status::InternalError;
        bool valid = false;
        QString errorMessage;

        [[nodiscard]] bool ok() const
        {
            return status == Status::Ok && valid;
        }
    };

    Status mapStatus(kpwm_status_t rawStatus);
    QString statusName(Status status);

    RawCallResult callRaw(const QByteArray& requestUtf8);
    JsonCallResult callJson(const QString& op, quint32 rulesVersion, const QJsonObject& input);
    VersionResult version();
    PingResult ping(const QString& message);

    SyncEncodeResult syncEncodeClientRequest(const SyncClientRequest& request);
    SyncDecodeResult syncDecodeServerPayload(const QByteArray& payload);
    SyncDecodeResult syncDecodeServerFrame(const QByteArray& frame);
    SyncValidateVaultNameResult syncValidateVaultName(const QString& vault);
    SyncValidateKdbxHeaderResult syncValidateKdbxHeader(const QByteArray& headerBytes);

    /**
     * Runs kpwm_core_version() and a core.ping round-trip to produce a concise,
     * secret-free diagnostic summary for About / --debug-info output.
     */
    QString diagnosticSummary();
} // namespace KeepasswmCore

#endif // KEEPASSWM_CORE_H
