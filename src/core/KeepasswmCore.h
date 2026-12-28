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
#include <QVector>

namespace KeepasswmCore
{
    constexpr quint32 ExpectedAbiVersion = 1;
    constexpr quint32 CorePingRulesVersion = 1;
    constexpr quint32 MergePlanRulesVersion = 1;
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

    Status mapStatus(kpwm_status_t rawStatus);
    QString statusName(Status status);

    RawCallResult callRaw(const QByteArray& requestUtf8);
    JsonCallResult callJson(const QString& op, quint32 rulesVersion, const QJsonObject& input);
    VersionResult version();
    PingResult ping(const QString& message);

    /**
     * Runs kpwm_core_version() and a core.ping round-trip to produce a concise,
     * secret-free diagnostic summary for About / --debug-info output.
     */
    QString diagnosticSummary();
} // namespace KeepasswmCore

#endif // KEEPASSWM_CORE_H
