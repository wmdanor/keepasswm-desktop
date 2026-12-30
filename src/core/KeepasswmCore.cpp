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

#include "KeepasswmCore.h"

#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonParseError>
#include <QJsonValue>

#include <cmath>
#include <limits>
#include <memory>

namespace KeepasswmCore
{
    namespace
    {
        struct RustBufferDeleter
        {
            size_t len = 0;

            void operator()(uint8_t* ptr) const noexcept
            {
                if (ptr != nullptr) {
                    const kpwm_status_t status = kpwm_core_free(ptr, len);
                    Q_ASSERT(status == KPWM_STATUS_OK);
                    Q_UNUSED(status);
                }
            }
        };

        using OwnedRustBuffer = std::unique_ptr<uint8_t, RustBufferDeleter>;

        bool parseExactUint32(const QJsonValue& value, quint32& out)
        {
            if (!value.isDouble()) {
                return false;
            }
            const double d = value.toDouble();
            if (!std::isfinite(d) || d < 0.0 || d > static_cast<double>(std::numeric_limits<quint32>::max())) {
                return false;
            }
            const qint64 integer = value.toInteger(-1);
            if (integer < 0 || integer > static_cast<qint64>(std::numeric_limits<quint32>::max())
                || static_cast<double>(integer) != d) {
                return false;
            }
            out = static_cast<quint32>(integer);
            return true;
        }

        RawCallResult extractOwnedResponse(kpwm_status_t rawStatus, uint8_t* outPtr, size_t outLen)
        {
            OwnedRustBuffer ownedBuffer(outPtr, RustBufferDeleter{outLen});
            const Status status = mapStatus(rawStatus);
            if (status != Status::Ok) {
                return {
                    status, {}, QStringLiteral("keepasswm_core call failed with status %1.").arg(statusName(status))};
            }

            if (!ownedBuffer || outLen == 0 || outLen > static_cast<size_t>(std::numeric_limits<int>::max())) {
                return {Status::InternalError, {}, QStringLiteral("keepasswm_core returned an invalid output buffer.")};
            }

            QByteArray copy(reinterpret_cast<const char*>(ownedBuffer.get()), static_cast<int>(outLen));
            return {Status::Ok, std::move(copy), {}};
        }
        bool parseCanonicalUint64(const QJsonValue& value, quint64& out)
        {
            if (!value.isString()) {
                return false;
            }
            const QString str = value.toString();
            bool ok = false;
            const quint64 parsed = str.toULongLong(&ok, 10);
            if (!ok || QString::number(parsed) != str) {
                return false;
            }
            out = parsed;
            return true;
        }

        bool parseCanonicalInt64(const QJsonValue& value, qint64& out)
        {
            if (!value.isString()) {
                return false;
            }
            const QString str = value.toString();
            bool ok = false;
            const qint64 parsed = str.toLongLong(&ok, 10);
            if (!ok || QString::number(parsed) != str) {
                return false;
            }
            out = parsed;
            return true;
        }

        bool parseCanonicalSha256Hex(const QJsonValue& value, QByteArray& outRaw, QString& outHex)
        {
            if (!value.isString()) {
                return false;
            }
            const QString hex = value.toString();
            if (hex.size() != 64) {
                return false;
            }
            const QByteArray raw = QByteArray::fromHex(hex.toLatin1());
            if (raw.size() != 32 || QString::fromLatin1(raw.toHex()) != hex) {
                return false;
            }
            outRaw = raw;
            outHex = hex;
            return true;
        }

        bool parseSyncVaultStat(const QJsonValue& value, SyncVaultStat& out)
        {
            if (!value.isObject()) {
                return false;
            }
            const QJsonObject obj = value.toObject();
            const QJsonValue existsVal = obj.value(QStringLiteral("exists"));
            if (!existsVal.isBool()) {
                return false;
            }
            out = {};
            out.exists = existsVal.toBool();
            if (!parseCanonicalUint64(obj.value(QStringLiteral("size")), out.size)
                || !parseCanonicalInt64(obj.value(QStringLiteral("mtime")), out.mtime)) {
                return false;
            }
            const QJsonValue shaVal = obj.value(QStringLiteral("sha256"));
            if (!out.exists) {
                if (!shaVal.isNull() && !shaVal.isUndefined()) {
                    return false;
                }
                return out.size == 0 && out.mtime == 0;
            }
            return parseCanonicalSha256Hex(shaVal, out.sha256, out.sha256Hex);
        }

        QString syncClientOpName(SyncClientOp op)
        {
            switch (op) {
            case SyncClientOp::Hello:
                return QStringLiteral("hello");
            case SyncClientOp::Ping:
                return QStringLiteral("ping");
            case SyncClientOp::Stat:
                return QStringLiteral("stat");
            case SyncClientOp::Get:
                return QStringLiteral("get");
            case SyncClientOp::Put:
                return QStringLiteral("put");
            case SyncClientOp::Subscribe:
                return QStringLiteral("subscribe");
            case SyncClientOp::Unsubscribe:
                return QStringLiteral("unsubscribe");
            }
            return {};
        }

        SyncDecodeResult parseSyncDecodeOutput(const JsonCallResult& res)
        {
            if (!res.ok()) {
                return {res.status, false, {}, {}, res.errorMessage};
            }
            const QJsonValue okVal = res.output.value(QStringLiteral("ok"));
            if (!okVal.isBool()) {
                return {Status::InternalError,
                        false,
                        {},
                        {},
                        QStringLiteral("keepasswm_core sync decode missing ok flag.")};
            }
            if (!okVal.toBool()) {
                const QJsonValue errVal = res.output.value(QStringLiteral("error"));
                if (!errVal.isString() || errVal.toString().isEmpty()) {
                    return {Status::InternalError,
                            false,
                            {},
                            {},
                            QStringLiteral("keepasswm_core sync decode missing protocol error slug.")};
                }
                return {Status::Ok, false, {}, errVal.toString(), {}};
            }

            const QJsonValue msgVal = res.output.value(QStringLiteral("message"));
            if (!msgVal.isObject()) {
                return {Status::InternalError,
                        false,
                        {},
                        {},
                        QStringLiteral("keepasswm_core sync decode missing message object.")};
            }
            const QJsonObject msgObj = msgVal.toObject();
            const QJsonValue kindVal = msgObj.value(QStringLiteral("kind"));
            if (!kindVal.isString()) {
                return {
                    Status::InternalError, false, {}, {}, QStringLiteral("keepasswm_core sync decode missing kind.")};
            }
            const QString kind = kindVal.toString();
            SyncServerMessage msg;

            if (kind == QLatin1String("hello_ok")) {
                msg.kind = SyncServerMessageKind::HelloOk;
                quint64 id = 0;
                const QJsonValue serverVerVal = msgObj.value(QStringLiteral("server_version"));
                const QJsonValue featuresVal = msgObj.value(QStringLiteral("features"));
                if (!parseCanonicalUint64(msgObj.value(QStringLiteral("id")), id)
                    || !parseExactUint32(msgObj.value(QStringLiteral("protocol_version")), msg.protocolVersion)
                    || !serverVerVal.isString()
                    || !parseCanonicalUint64(msgObj.value(QStringLiteral("max_vault_bytes")), msg.maxVaultBytes)
                    || !featuresVal.isArray()) {
                    return {Status::InternalError,
                            false,
                            {},
                            {},
                            QStringLiteral("keepasswm_core hello_ok payload is malformed.")};
                }
                msg.id = id;
                msg.serverVersion = serverVerVal.toString();
                const QJsonArray featArr = featuresVal.toArray();
                msg.features.reserve(featArr.size());
                for (const QJsonValue& feat : featArr) {
                    if (!feat.isString()) {
                        return {Status::InternalError,
                                false,
                                {},
                                {},
                                QStringLiteral("keepasswm_core hello_ok feature entry is not a string.")};
                    }
                    msg.features.append(feat.toString());
                }
            } else if (kind == QLatin1String("pong")) {
                msg.kind = SyncServerMessageKind::Pong;
                quint64 id = 0;
                if (!parseCanonicalUint64(msgObj.value(QStringLiteral("id")), id)) {
                    return {Status::InternalError,
                            false,
                            {},
                            {},
                            QStringLiteral("keepasswm_core pong payload is malformed.")};
                }
                msg.id = id;
            } else if (kind == QLatin1String("stat_ok")) {
                msg.kind = SyncServerMessageKind::StatOk;
                quint64 id = 0;
                if (!parseCanonicalUint64(msgObj.value(QStringLiteral("id")), id)
                    || !parseSyncVaultStat(msgObj.value(QStringLiteral("stat")), msg.stat)) {
                    return {Status::InternalError,
                            false,
                            {},
                            {},
                            QStringLiteral("keepasswm_core stat_ok payload is malformed.")};
                }
                msg.id = id;
            } else if (kind == QLatin1String("unsubscribe_ok")) {
                msg.kind = SyncServerMessageKind::UnsubscribeOk;
                quint64 id = 0;
                if (!parseCanonicalUint64(msgObj.value(QStringLiteral("id")), id)) {
                    return {Status::InternalError,
                            false,
                            {},
                            {},
                            QStringLiteral("keepasswm_core unsubscribe_ok payload is malformed.")};
                }
                msg.id = id;
            } else if (kind == QLatin1String("get_ok")) {
                msg.kind = SyncServerMessageKind::GetOk;
                quint64 id = 0;
                if (!parseCanonicalUint64(msgObj.value(QStringLiteral("id")), id)
                    || !parseCanonicalSha256Hex(msgObj.value(QStringLiteral("sha256")), msg.sha256, msg.sha256Hex)
                    || !parseCanonicalUint64(msgObj.value(QStringLiteral("size")), msg.size)
                    || !parseCanonicalInt64(msgObj.value(QStringLiteral("mtime")), msg.mtime)
                    || !parseCanonicalUint64(msgObj.value(QStringLiteral("body_bytes")), msg.bodyBytes)) {
                    return {Status::InternalError,
                            false,
                            {},
                            {},
                            QStringLiteral("keepasswm_core get_ok payload is malformed.")};
                }
                msg.id = id;
            } else if (kind == QLatin1String("error")) {
                msg.kind = SyncServerMessageKind::Error;
                const QJsonValue idVal = msgObj.value(QStringLiteral("id"));
                if (!idVal.isNull() && !idVal.isUndefined()) {
                    quint64 id = 0;
                    if (!parseCanonicalUint64(idVal, id)) {
                        return {Status::InternalError,
                                false,
                                {},
                                {},
                                QStringLiteral("keepasswm_core error payload id is malformed.")};
                    }
                    msg.id = id;
                }
                const QJsonValue codeVal = msgObj.value(QStringLiteral("code"));
                const QJsonValue errMsgVal = msgObj.value(QStringLiteral("message"));
                if (!codeVal.isString() || !errMsgVal.isString()) {
                    return {Status::InternalError,
                            false,
                            {},
                            {},
                            QStringLiteral("keepasswm_core error payload is malformed.")};
                }
                msg.errorCode = codeVal.toString();
                msg.errorMessage = errMsgVal.toString();
                const QJsonValue curVal = msgObj.value(QStringLiteral("current"));
                if (!curVal.isNull() && !curVal.isUndefined()) {
                    SyncVaultStat currentStat;
                    if (!parseSyncVaultStat(curVal, currentStat)) {
                        return {Status::InternalError,
                                false,
                                {},
                                {},
                                QStringLiteral("keepasswm_core error current stat is malformed.")};
                    }
                    msg.current = std::move(currentStat);
                }
            } else if (kind == QLatin1String("changed")) {
                msg.kind = SyncServerMessageKind::Changed;
                const QJsonValue vaultVal = msgObj.value(QStringLiteral("vault"));
                if (!vaultVal.isString() || !parseSyncVaultStat(msgObj.value(QStringLiteral("stat")), msg.stat)) {
                    return {Status::InternalError,
                            false,
                            {},
                            {},
                            QStringLiteral("keepasswm_core changed payload is malformed.")};
                }
                msg.vault = vaultVal.toString();
            } else if (kind == QLatin1String("heartbeat")) {
                msg.kind = SyncServerMessageKind::Heartbeat;
            } else {
                return {Status::InternalError,
                        false,
                        {},
                        {},
                        QStringLiteral("keepasswm_core returned unknown server message kind.")};
            }

            return {Status::Ok, true, std::move(msg), {}, {}};
        }
    } // namespace

    Status mapStatus(kpwm_status_t rawStatus)
    {
        switch (rawStatus) {
        case KPWM_STATUS_OK:
            return Status::Ok;
        case KPWM_STATUS_BAD_INPUT:
            return Status::BadInput;
        case KPWM_STATUS_UNKNOWN_OP:
            return Status::UnknownOp;
        case KPWM_STATUS_INTERNAL_ERROR:
            return Status::InternalError;
        default:
            return Status::InternalError;
        }
    }

    QString statusName(Status status)
    {
        switch (status) {
        case Status::Ok:
            return QStringLiteral("OK");
        case Status::BadInput:
            return QStringLiteral("BAD_INPUT");
        case Status::UnknownOp:
            return QStringLiteral("UNKNOWN_OP");
        case Status::InternalError:
            return QStringLiteral("INTERNAL_ERROR");
        }
        return QStringLiteral("INTERNAL_ERROR");
    }

    RawCallResult callRaw(const QByteArray& requestUtf8)
    {
        if (requestUtf8.isEmpty() || static_cast<size_t>(requestUtf8.size()) > MaxInputBytes) {
            return {Status::BadInput,
                    {},
                    QStringLiteral("keepasswm_core request length is outside 1..=%1 bytes.").arg(MaxInputBytes)};
        }

        uint8_t* outPtr = nullptr;
        size_t outLen = 0;
        const kpwm_status_t rawStatus = kpwm_core_call(reinterpret_cast<const uint8_t*>(requestUtf8.constData()),
                                                       static_cast<size_t>(requestUtf8.size()),
                                                       &outPtr,
                                                       &outLen);
        return extractOwnedResponse(rawStatus, outPtr, outLen);
    }

    JsonCallResult callJson(const QString& op, quint32 rulesVersion, const QJsonObject& input)
    {
        if (op.isEmpty()) {
            return {Status::BadInput, {}, QStringLiteral("keepasswm_core operation name must not be empty.")};
        }

        QJsonObject envelope;
        envelope.insert(QStringLiteral("op"), op);
        envelope.insert(QStringLiteral("rules"), static_cast<qint64>(rulesVersion));
        envelope.insert(QStringLiteral("input"), input);

        const QByteArray requestUtf8 = QJsonDocument(envelope).toJson(QJsonDocument::Compact);
        const RawCallResult raw = callRaw(requestUtf8);
        if (!raw.ok()) {
            return {raw.status, {}, raw.errorMessage};
        }

        QJsonParseError parseError;
        const QJsonDocument doc = QJsonDocument::fromJson(raw.responseUtf8, &parseError);
        if (parseError.error != QJsonParseError::NoError || !doc.isObject()) {
            return {Status::InternalError, {}, QStringLiteral("keepasswm_core returned malformed JSON response.")};
        }

        const QJsonObject root = doc.object();
        const QJsonValue respOp = root.value(QStringLiteral("op"));
        quint32 respRules = 0;
        const QJsonValue respOutput = root.value(QStringLiteral("output"));
        if (!respOp.isString() || respOp.toString() != op
            || !parseExactUint32(root.value(QStringLiteral("rules")), respRules) || respRules != rulesVersion
            || !respOutput.isObject()) {
            return {Status::InternalError,
                    {},
                    QStringLiteral("keepasswm_core response envelope did not match requested operation.")};
        }

        return {Status::Ok, respOutput.toObject(), {}};
    }

    VersionResult version()
    {
        uint8_t* outPtr = nullptr;
        size_t outLen = 0;
        const kpwm_status_t rawStatus = kpwm_core_version(&outPtr, &outLen);
        const RawCallResult raw = extractOwnedResponse(rawStatus, outPtr, outLen);
        if (!raw.ok()) {
            return {raw.status, {}, raw.errorMessage};
        }

        QJsonParseError parseError;
        const QJsonDocument doc = QJsonDocument::fromJson(raw.responseUtf8, &parseError);
        if (parseError.error != QJsonParseError::NoError || !doc.isObject()) {
            return {Status::InternalError, {}, QStringLiteral("keepasswm_core returned malformed version JSON.")};
        }

        const QJsonObject root = doc.object();
        const QJsonValue verVal = root.value(QStringLiteral("version"));
        quint32 abi = 0;
        const QJsonValue opsVal = root.value(QStringLiteral("operations"));
        if (!verVal.isString() || verVal.toString().isEmpty()
            || !parseExactUint32(root.value(QStringLiteral("abi")), abi) || !opsVal.isArray()) {
            return {Status::InternalError, {}, QStringLiteral("keepasswm_core version payload is incomplete.")};
        }

        if (abi != ExpectedAbiVersion) {
            return {
                Status::InternalError,
                {},
                QStringLiteral("keepasswm_core ABI mismatch (expected %1, got %2).").arg(ExpectedAbiVersion).arg(abi)};
        }

        VersionInfo info;
        info.version = verVal.toString();
        info.abi = abi;

        const QJsonArray opsArray = opsVal.toArray();
        info.operations.reserve(opsArray.size());
        for (const QJsonValue& opEntryVal : opsArray) {
            if (!opEntryVal.isObject()) {
                return {Status::InternalError,
                        {},
                        QStringLiteral("keepasswm_core version operations entry is not an object.")};
            }
            const QJsonObject opObj = opEntryVal.toObject();
            const QJsonValue nameVal = opObj.value(QStringLiteral("op"));
            const QJsonValue rulesVal = opObj.value(QStringLiteral("rules"));
            if (!nameVal.isString() || nameVal.toString().isEmpty() || !rulesVal.isArray()) {
                return {
                    Status::InternalError, {}, QStringLiteral("keepasswm_core version operation entry is malformed.")};
            }

            OperationInfo opInfo;
            opInfo.op = nameVal.toString();
            const QJsonArray rulesArr = rulesVal.toArray();
            opInfo.rules.reserve(rulesArr.size());
            for (const QJsonValue& ruleVal : rulesArr) {
                quint32 ruleNum = 0;
                if (!parseExactUint32(ruleVal, ruleNum)) {
                    return {
                        Status::InternalError, {}, QStringLiteral("keepasswm_core version rules entry is malformed.")};
                }
                opInfo.rules.append(ruleNum);
            }
            info.operations.append(std::move(opInfo));
        }

        return {Status::Ok, std::move(info), {}};
    }

    PingResult ping(const QString& message)
    {
        QJsonObject input;
        input.insert(QStringLiteral("message"), message);

        const JsonCallResult res = callJson(QStringLiteral("core.ping"), CorePingRulesVersion, input);
        if (!res.ok()) {
            return {res.status, {}, res.errorMessage};
        }

        const QJsonValue msgVal = res.output.value(QStringLiteral("message"));
        if (!msgVal.isString()) {
            return {Status::InternalError, {}, QStringLiteral("keepasswm_core ping output is missing message.")};
        }

        const QString echoed = msgVal.toString();
        if (echoed != message) {
            return {Status::InternalError, {}, QStringLiteral("keepasswm_core ping response did not match request.")};
        }

        return {Status::Ok, echoed, {}};
    }

    SyncEncodeResult syncEncodeClientRequest(const SyncClientRequest& request)
    {
        QJsonObject input;
        input.insert(QStringLiteral("op"), syncClientOpName(request.op));
        input.insert(QStringLiteral("id"), QString::number(request.id));

        switch (request.op) {
        case SyncClientOp::Hello:
            input.insert(QStringLiteral("protocol_version"), static_cast<qint64>(request.protocolVersion));
            break;
        case SyncClientOp::Ping:
            break;
        case SyncClientOp::Stat:
        case SyncClientOp::Get:
        case SyncClientOp::Subscribe:
        case SyncClientOp::Unsubscribe:
            input.insert(QStringLiteral("vault"), request.vault);
            break;
        case SyncClientOp::Put:
            input.insert(QStringLiteral("vault"), request.vault);
            if (request.expectedSha256.has_value()) {
                input.insert(QStringLiteral("expected_sha256"), QString::fromLatin1(request.expectedSha256->toHex()));
            } else if (request.expectedSha256Hex.has_value()) {
                input.insert(QStringLiteral("expected_sha256"), *request.expectedSha256Hex);
            }
            input.insert(QStringLiteral("body_bytes"), QString::number(request.bodyBytes));
            break;
        }

        const JsonCallResult res =
            callJson(QStringLiteral("sync.encode_client_request"), SyncProtocolRulesVersion, input);
        if (!res.ok()) {
            return {res.status, false, {}, {}, res.errorMessage};
        }

        const QJsonValue okVal = res.output.value(QStringLiteral("ok"));
        if (!okVal.isBool()) {
            return {Status::InternalError,
                    false,
                    {},
                    {},
                    QStringLiteral("keepasswm_core sync encode output is missing ok flag.")};
        }
        if (!okVal.toBool()) {
            const QJsonValue errVal = res.output.value(QStringLiteral("error"));
            if (!errVal.isString() || errVal.toString().isEmpty()) {
                return {Status::InternalError,
                        false,
                        {},
                        {},
                        QStringLiteral("keepasswm_core sync encode output is missing error slug.")};
            }
            return {Status::Ok, false, {}, errVal.toString(), {}};
        }

        const QJsonValue frameVal = res.output.value(QStringLiteral("frame_b64"));
        if (!frameVal.isString()) {
            return {Status::InternalError,
                    false,
                    {},
                    {},
                    QStringLiteral("keepasswm_core sync encode output is missing frame_b64.")};
        }
        const auto decoded = QByteArray::fromBase64Encoding(
            frameVal.toString().toLatin1(), QByteArray::Base64Encoding | QByteArray::AbortOnBase64DecodingErrors);
        if (!decoded) {
            return {Status::InternalError,
                    false,
                    {},
                    {},
                    QStringLiteral("keepasswm_core sync encode returned invalid base64 frame.")};
        }
        return {Status::Ok, true, decoded.decoded, {}, {}};
    }

    SyncDecodeResult syncDecodeServerPayload(const QByteArray& payload)
    {
        QJsonObject input;
        input.insert(QStringLiteral("payload_b64"), QString::fromLatin1(payload.toBase64()));
        return parseSyncDecodeOutput(
            callJson(QStringLiteral("sync.decode_server_payload"), SyncProtocolRulesVersion, input));
    }

    SyncDecodeResult syncDecodeServerFrame(const QByteArray& frame)
    {
        QJsonObject input;
        input.insert(QStringLiteral("frame_b64"), QString::fromLatin1(frame.toBase64()));
        return parseSyncDecodeOutput(
            callJson(QStringLiteral("sync.decode_server_frame"), SyncProtocolRulesVersion, input));
    }

    SyncValidateVaultNameResult syncValidateVaultName(const QString& vault)
    {
        QJsonObject input;
        input.insert(QStringLiteral("vault"), vault);
        const JsonCallResult res =
            callJson(QStringLiteral("sync.validate_vault_name"), SyncProtocolRulesVersion, input);
        if (!res.ok()) {
            return {res.status, false, {}, res.errorMessage};
        }
        const QJsonValue validVal = res.output.value(QStringLiteral("valid"));
        if (!validVal.isBool()) {
            return {Status::InternalError,
                    false,
                    {},
                    QStringLiteral("keepasswm_core validate_vault_name missing valid flag.")};
        }
        const bool valid = validVal.toBool();
        QString protoErr;
        if (!valid) {
            const QJsonValue errVal = res.output.value(QStringLiteral("error"));
            if (!errVal.isString() || errVal.toString().isEmpty()) {
                return {Status::InternalError,
                        false,
                        {},
                        QStringLiteral("keepasswm_core validate_vault_name missing error slug.")};
            }
            protoErr = errVal.toString();
        }
        return {Status::Ok, valid, protoErr, {}};
    }

    SyncValidateKdbxHeaderResult syncValidateKdbxHeader(const QByteArray& headerBytes)
    {
        QJsonObject input;
        input.insert(QStringLiteral("header_b64"), QString::fromLatin1(headerBytes.toBase64()));
        const JsonCallResult res =
            callJson(QStringLiteral("sync.validate_kdbx_header"), SyncProtocolRulesVersion, input);
        if (!res.ok()) {
            return {res.status, false, res.errorMessage};
        }
        const QJsonValue validVal = res.output.value(QStringLiteral("valid"));
        if (!validVal.isBool()) {
            return {Status::InternalError,
                    false,
                    QStringLiteral("keepasswm_core validate_kdbx_header missing valid flag.")};
        }
        return {Status::Ok, validVal.toBool(), {}};
    }

    QString diagnosticSummary()
    {
        const VersionResult ver = version();
        if (!ver.ok()) {
            return QStringLiteral("unavailable (%1)").arg(statusName(ver.status));
        }
        const PingResult p = ping(QStringLiteral("self-check"));
        if (!p.ok()) {
            return QStringLiteral("%1 (abi %2, ping %3)")
                .arg(ver.info.version)
                .arg(ver.info.abi)
                .arg(statusName(p.status));
        }
        return QStringLiteral("%1 (abi %2, ping ok)").arg(ver.info.version).arg(ver.info.abi);
    }
} // namespace KeepasswmCore
