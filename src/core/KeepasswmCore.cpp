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
