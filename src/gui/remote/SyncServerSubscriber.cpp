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

#include "SyncServerSubscriber.h"

#include "SshSessionBase.h"
#include "SyncServerConnection.h"

#include "core/KeepasswmCore.h"
#include "crypto/Random.h"

#include <QElapsedTimer>
#include <QHostInfo>
#include <QMetaObject>
#include <QPointer>
#include <QScopeGuard>
#include <QThread>

#include <algorithm>
#include <array>
#include <atomic>
#include <cmath>
#include <limits>
#include <mutex>

namespace
{
    constexpr char ProtocolExecCommand[] = "kpwm-sync-v1";
    constexpr int ReadPollIntervalMs = 1000;
    constexpr int HandshakeTimeoutMs = 15 * 1000;

    std::atomic<quint64> s_changedEventCount{0};
    std::atomic<quint64> s_heartbeatCount{0};
    std::atomic<quint64> s_connectAttemptCount{0};

    QHostAddress parseIpLiteral(const QString& host)
    {
        QString candidate = host.trimmed();
        if (candidate.startsWith(QLatin1Char('[')) && candidate.endsWith(QLatin1Char(']')) && candidate.size() > 2) {
            candidate = candidate.mid(1, candidate.size() - 2);
        }
        QHostAddress addr;
        if (addr.setAddress(candidate)
            && (addr.protocol() == QAbstractSocket::IPv4Protocol || addr.protocol() == QAbstractSocket::IPv6Protocol)) {
            return addr;
        }
        return {};
    }

    enum class ReadStatus
    {
        Ok,
        Stopped,
        Eof,
        TimedOut,
        Error
    };

    bool writeAllToChannel(ssh_channel channel, const QByteArray& data, const std::atomic<bool>& stopRequested)
    {
        qsizetype offset = 0;
        while (offset < data.size()) {
            if (stopRequested.load(std::memory_order_seq_cst)) {
                return false;
            }
            const uint32_t chunk = static_cast<uint32_t>(std::min<qsizetype>(data.size() - offset, 64 * 1024));
            const int written = ssh_channel_write(channel, data.constData() + offset, chunk);
            if (written <= 0) {
                return false;
            }
            offset += written;
        }
        return true;
    }

    ReadStatus readExactWithWatchdog(ssh_session session,
                                     ssh_channel channel,
                                     char* dst,
                                     qsizetype len,
                                     const std::atomic<bool>& stopRequested,
                                     QElapsedTimer& livenessTimer,
                                     int watchdogMs)
    {
        qsizetype offset = 0;
        while (offset < len) {
            if (stopRequested.load(std::memory_order_seq_cst)) {
                return ReadStatus::Stopped;
            }
            const qint64 elapsed = livenessTimer.elapsed();
            if (elapsed >= watchdogMs) {
                return ReadStatus::TimedOut;
            }
            const int remainingMs = static_cast<int>(std::min<qint64>(ReadPollIntervalMs, watchdogMs - elapsed));
            const uint32_t want = static_cast<uint32_t>(len - offset);
            const int n = ssh_channel_read_timeout(channel, dst + offset, want, 0, std::max(1, remainingMs));
            if (stopRequested.load(std::memory_order_seq_cst)) {
                return ReadStatus::Stopped;
            }
            if (n > 0) {
                offset += n;
                continue;
            }
            if (n == SSH_AGAIN || n == 0) {
                if (ssh_channel_is_eof(channel) || !ssh_is_connected(session)) {
                    return ReadStatus::Eof;
                }
                continue;
            }
            if (n == SSH_EOF) {
                return ReadStatus::Eof;
            }
            return ReadStatus::Error;
        }
        return ReadStatus::Ok;
    }

    ReadStatus readServerMessageWithWatchdog(ssh_session session,
                                             ssh_channel channel,
                                             const std::atomic<bool>& stopRequested,
                                             QElapsedTimer& livenessTimer,
                                             int watchdogMs,
                                             KeepasswmCore::SyncServerMessage* outMessage,
                                             bool* outProtocolError,
                                             QString* error)
    {
        QByteArray prefix(static_cast<int>(KeepasswmCore::SyncFramePrefixBytes), Qt::Uninitialized);
        const ReadStatus prefixStatus = readExactWithWatchdog(
            session, channel, prefix.data(), prefix.size(), stopRequested, livenessTimer, watchdogMs);
        if (prefixStatus != ReadStatus::Ok) {
            return prefixStatus;
        }

        quint32 headerLen = 0;
        if (!SyncServerConnection::parseAndValidateHeaderLength(prefix, &headerLen, error)) {
            if (outProtocolError) {
                *outProtocolError = true;
            }
            return ReadStatus::Error;
        }

        QByteArray payload(static_cast<int>(headerLen), Qt::Uninitialized);
        const ReadStatus payloadStatus = readExactWithWatchdog(
            session, channel, payload.data(), payload.size(), stopRequested, livenessTimer, watchdogMs);
        if (payloadStatus != ReadStatus::Ok) {
            return payloadStatus;
        }

        const auto decoded = KeepasswmCore::syncDecodeServerPayload(payload);
        if (!decoded.ok()) {
            if (outProtocolError) {
                *outProtocolError = true;
            }
            if (error) {
                const QString detail = decoded.protocolError.isEmpty() ? decoded.errorMessage : decoded.protocolError;
                *error = SyncServerSubscriber::tr("Received an invalid sync event frame (%1).").arg(detail);
            }
            return ReadStatus::Error;
        }

        if (outMessage) {
            *outMessage = decoded.message;
        }
        return ReadStatus::Ok;
    }
} // namespace

struct SyncServerSubscriber::WorkerState
{
    std::atomic<bool> stopRequested{false};

    std::mutex socketMutex;
    socket_t activeSocket = SSH_INVALID_SOCKET;

    std::mutex shaMutex;
    QString knownServerSha256;

    std::mutex callbackMutex;
    SyncServerSubscriber* receiver = nullptr;

    WorkerState(SyncServerSubscriber* owner, QString initialSha)
        : knownServerSha256(std::move(initialSha))
        , receiver(owner)
    {
    }

    void setActiveSocket(socket_t fd)
    {
        std::lock_guard<std::mutex> lock(socketMutex);
        activeSocket = fd;
        if (fd != SSH_INVALID_SOCKET && stopRequested.load(std::memory_order_seq_cst)) {
            SshSessionBase::shutDownSocket(fd);
        }
    }

    void requestStop()
    {
        stopRequested.store(true, std::memory_order_seq_cst);
        std::lock_guard<std::mutex> lock(socketMutex);
        SshSessionBase::shutDownSocket(activeSocket);
    }

    void detachReceiver()
    {
        std::lock_guard<std::mutex> lock(callbackMutex);
        receiver = nullptr;
    }

    void setKnownServerSha256(const QString& sha)
    {
        std::lock_guard<std::mutex> lock(shaMutex);
        knownServerSha256 = sha;
    }

    QString knownServerSha256Copy()
    {
        std::lock_guard<std::mutex> lock(shaMutex);
        return knownServerSha256;
    }

    template <typename Fn> void postToReceiver(Fn&& fn)
    {
        std::lock_guard<std::mutex> lock(callbackMutex);
        if (!receiver || stopRequested.load(std::memory_order_seq_cst)) {
            return;
        }
        QPointer<SyncServerSubscriber> guard(receiver);
        QMetaObject::invokeMethod(
            receiver,
            [guard, callback = std::forward<Fn>(fn)]() mutable {
                if (guard) {
                    callback(guard.data());
                }
            },
            Qt::QueuedConnection);
    }
};

int SyncServerSubscriber::nextBackoffDelayMs(int attempt, double jitterUnit)
{
    static constexpr std::array<int, 7> ScheduleMs = {1000, 2000, 4000, 8000, 16000, 30000, 60000};
    const int idx = std::clamp(attempt, 0, static_cast<int>(ScheduleMs.size() - 1));
    const double base = static_cast<double>(ScheduleMs[static_cast<size_t>(idx)]);
    const double clampedJitter = std::clamp(jitterUnit, 0.0, 1.0);
    // Apply +/- 20% jitter while honoring the 60s upper cap.
    const double factor = 0.8 + (0.4 * clampedJitter);
    const int computed = static_cast<int>(std::llround(base * factor));
    return std::clamp(computed, 500, 60000);
}

quint64 SyncServerSubscriber::changedEventCount()
{
    return s_changedEventCount.load(std::memory_order_relaxed);
}

quint64 SyncServerSubscriber::heartbeatCount()
{
    return s_heartbeatCount.load(std::memory_order_relaxed);
}

quint64 SyncServerSubscriber::connectAttemptCount()
{
    return s_connectAttemptCount.load(std::memory_order_relaxed);
}

SyncServerSubscriber::SyncServerSubscriber(QObject* parent)
    : QObject(parent)
{
    m_backoffTimer.setSingleShot(true);
    connect(&m_backoffTimer, &QTimer::timeout, this, [this] {
        if (m_state == State::Backoff && m_hasConfig) {
            launchAttempt();
        }
    });

    m_stabilityTimer.setSingleShot(true);
    connect(&m_stabilityTimer, &QTimer::timeout, this, [this] {
        if (m_state == State::Subscribed) {
            m_backoffAttempt = 0;
        }
    });
}

SyncServerSubscriber::~SyncServerSubscriber()
{
    stop();
}

SyncServerSubscriber::State SyncServerSubscriber::state() const
{
    return m_state;
}

bool SyncServerSubscriber::isHealthy() const
{
    return m_state == State::Subscribed;
}

SyncServerSubscriber::HaltReason SyncServerSubscriber::haltReason() const
{
    return m_haltReason;
}

QString SyncServerSubscriber::activeProfile() const
{
    return m_profileName;
}

int SyncServerSubscriber::backoffAttempt() const
{
    return m_backoffAttempt;
}

void SyncServerSubscriber::setHeartbeatTimeoutMs(int timeoutMs)
{
    m_heartbeatTimeoutMs = std::max(1000, timeoutMs);
}

void SyncServerSubscriber::setStabilityResetMs(int resetMs)
{
    m_stabilityResetMs = std::max(10, resetMs);
}

void SyncServerSubscriber::setHostLookupHookForTest(HostLookupStartFn startFn, HostLookupAbortFn abortFn)
{
    m_hostLookupStartFn = std::move(startFn);
    m_hostLookupAbortFn = std::move(abortFn);
}

void SyncServerSubscriber::updateKnownServerSha256(const QString& sha256Hex)
{
    m_knownServerSha256 = sha256Hex;
    if (m_activeWorker) {
        m_activeWorker->setKnownServerSha256(sha256Hex);
    }
}

void SyncServerSubscriber::cancelHostLookup()
{
    if (m_hostLookupId >= 0) {
        const int id = m_hostLookupId;
        m_hostLookupId = -1;
        if (m_hostLookupAbortFn) {
            m_hostLookupAbortFn(id);
        } else {
            QHostInfo::abortHostLookup(id);
        }
    }
}

void SyncServerSubscriber::detachActiveWorker()
{
    if (m_activeWorker) {
        m_activeWorker->requestStop();
        m_activeWorker->detachReceiver();
        m_activeWorker.reset();
    }
    if (m_worker.joinable()) {
        m_worker.detach();
    }
}

void SyncServerSubscriber::start(const RemoteParams& params,
                                 const QSharedPointer<Database>& db,
                                 const QString& profileName,
                                 const QString& approval,
                                 const QString& knownServerSha256,
                                 const std::function<bool()>& isSessionValid)
{
    if (!params.usesKeepasswmServer() || !db) {
        stop();
        return;
    }

    if (m_hasConfig && m_profileName == profileName && m_approval == approval && m_db == db
        && (m_state == State::Connecting || m_state == State::Subscribed || m_state == State::Backoff
            || m_state == State::Halted)) {
        updateKnownServerSha256(knownServerSha256);
        m_isSessionValid = isSessionValid;
        return;
    }

    stop();

    const QString missing = SyncServerConnection::missingSetting(params);
    if (!missing.isEmpty()) {
        m_profileName = profileName;
        m_state = State::Halted;
        m_haltReason = HaltReason::InvalidConfig;
        emit halted(profileName, m_haltReason, missing);
        return;
    }

    m_hasConfig = true;
    m_params = params;
    m_db = db;
    m_profileName = profileName;
    m_approval = approval;
    m_isSessionValid = isSessionValid;
    m_haltReason = HaltReason::None;
    m_backoffAttempt = 0;
    updateKnownServerSha256(knownServerSha256);

    launchAttempt();
}

void SyncServerSubscriber::resetBackoffAndReconnect(bool resumeFromHalt)
{
    if (!m_hasConfig || !m_db) {
        return;
    }
    if (m_isSessionValid && !m_isSessionValid()) {
        stop();
        return;
    }
    if (m_state == State::Backoff || (resumeFromHalt && m_state == State::Halted)) {
        m_backoffTimer.stop();
        m_stabilityTimer.stop();
        m_backoffAttempt = 0;
        m_haltReason = HaltReason::None;
        launchAttempt();
    }
}

void SyncServerSubscriber::stop()
{
    ++m_generation;
    m_backoffTimer.stop();
    m_stabilityTimer.stop();
    cancelHostLookup();
    detachActiveWorker();

    m_state = State::Stopped;
    m_haltReason = HaltReason::None;
    m_hasConfig = false;
    m_db.clear();
    m_profileName.clear();
    m_approval.clear();
    m_isSessionValid = {};
    m_backoffAttempt = 0;
    m_knownServerSha256.clear();
}

void SyncServerSubscriber::launchAttempt()
{
    m_stabilityTimer.stop();
    cancelHostLookup();
    detachActiveWorker();
    if (!m_hasConfig || !m_db || (m_isSessionValid && !m_isSessionValid())) {
        stop();
        return;
    }

    const quint64 generation = ++m_generation;
    m_state = State::Connecting;

    const QHostAddress literal = parseIpLiteral(m_params.sftpHost);
    if (!literal.isNull()) {
        startWorkerWithAddresses(generation, {literal});
        return;
    }

    // Resolve DNS asynchronously before extracting the SSH private key or spawning a worker thread,
    // so a slow or dead resolver never blocks lock()/stop() and never holds key material in memory.
    auto completed = std::make_shared<std::atomic<bool>>(false);
    QPointer<SyncServerSubscriber> self(this);
    auto deliverLookup = [self, generation, completed](const QList<QHostAddress>& addresses, const QString& errMsg) {
        completed->store(true, std::memory_order_release);
        if (!self) {
            return;
        }
        if (QThread::currentThread() == self->thread()) {
            self->onHostLookupFinished(generation, addresses, errMsg);
        } else {
            QMetaObject::invokeMethod(
                self.data(),
                [self, generation, addresses, errMsg] {
                    if (self) {
                        self->onHostLookupFinished(generation, addresses, errMsg);
                    }
                },
                Qt::QueuedConnection);
        }
    };

    int lookupId = -1;
    if (m_hostLookupStartFn) {
        lookupId = m_hostLookupStartFn(m_params.sftpHost, std::move(deliverLookup));
    } else {
        lookupId = QHostInfo::lookupHost(
            m_params.sftpHost, this, [deliverLookup = std::move(deliverLookup)](const QHostInfo& info) {
                const QString err = (info.error() == QHostInfo::NoError) ? QString() : info.errorString();
                deliverLookup(info.addresses(), err);
            });
    }
    if (!completed->load(std::memory_order_acquire) && generation == m_generation && m_state == State::Connecting) {
        m_hostLookupId = lookupId;
    }
}

void SyncServerSubscriber::onHostLookupFinished(quint64 generation,
                                                const QList<QHostAddress>& addresses,
                                                const QString& errorMessage)
{
    if (generation != m_generation || !m_hasConfig) {
        return;
    }
    m_hostLookupId = -1;
    if (m_isSessionValid && !m_isSessionValid()) {
        stop();
        return;
    }

    QList<QHostAddress> validAddresses;
    validAddresses.reserve(addresses.size());
    for (const QHostAddress& addr : addresses) {
        if (addr.protocol() == QAbstractSocket::IPv4Protocol || addr.protocol() == QAbstractSocket::IPv6Protocol) {
            validAddresses.append(addr);
        }
    }
    if (!errorMessage.isEmpty() || validAddresses.isEmpty()) {
        const QString detail = errorMessage.isEmpty() ? tr("Host not found.") : errorMessage;
        scheduleReconnect(tr("Could not resolve %1: %2").arg(m_params.sftpHost, detail));
        return;
    }

    startWorkerWithAddresses(generation, validAddresses);
}

void SyncServerSubscriber::startWorkerWithAddresses(quint64 generation, const QList<QHostAddress>& resolvedAddresses)
{
    // Abort immediately if the subscriber was stopped, reconfigured, or locked during async DNS lookup.
    if (generation != m_generation || !m_hasConfig || !m_db || (m_isSessionValid && !m_isSessionValid())) {
        stop();
        return;
    }

    // Load the SSH private key on the GUI thread right before spawning the worker so failed DNS never retains key
    // material.
    QString keyError;
    SshSessionBase::PreparedKey key = SshSessionBase::loadPrivateKey(m_db, m_params.sftpKeyEntry, &keyError);
    if (!key) {
        m_state = State::Halted;
        m_haltReason = HaltReason::InvalidConfig;
        emit halted(m_profileName, m_haltReason, keyError);
        return;
    }

    s_connectAttemptCount.fetch_add(1, std::memory_order_relaxed);

    const QString host = m_params.sftpHost;
    const int port = m_params.sftpPort;
    const QByteArray user = m_params.sftpUser.toUtf8();
    const QString vaultName = m_params.sftpPath;
    const int heartbeatTimeoutMs = m_heartbeatTimeoutMs;

    // Self-owned WorkerState allows stop() to detach without blocking the GUI thread or risking use-after-free.
    auto workerState = std::make_shared<WorkerState>(this, m_knownServerSha256);
    m_activeWorker = workerState;

    m_worker = std::thread([workerState,
                            generation,
                            host,
                            port,
                            user,
                            vaultName,
                            heartbeatTimeoutMs,
                            resolvedAddresses,
                            key = std::move(key)]() mutable {
        auto finish = [workerState, generation](EndReason reason, const QString& errMsg) {
            workerState->postToReceiver([generation, reason, errMsg](SyncServerSubscriber* sub) {
                sub->onWorkerFinished(generation, static_cast<int>(reason), errMsg);
            });
        };

        // Ensure libssh channel, session, and any pre-connected socket passed via SSH_OPTIONS_FD are cleaned up on
        // every exit.
        ssh_init();
        ssh_session session = ssh_new();
        ssh_channel channel = nullptr;
        socket_t ownedSocket = SSH_INVALID_SOCKET;
        const auto cleanup = qScopeGuard([&] {
            workerState->setActiveSocket(SSH_INVALID_SOCKET);
            if (channel) {
                if (ssh_channel_is_open(channel)) {
                    ssh_channel_send_eof(channel);
                    ssh_channel_close(channel);
                }
                ssh_channel_free(channel);
                channel = nullptr;
            }
            const bool mustCloseOwnedSocket =
                (ownedSocket != SSH_INVALID_SOCKET && (!session || ssh_get_fd(session) == ownedSocket));
            if (session) {
                ssh_disconnect(session);
                ssh_free(session);
                session = nullptr;
            }
            if (mustCloseOwnedSocket) {
                SshSessionBase::closeSocket(ownedSocket);
            }
            ownedSocket = SSH_INVALID_SOCKET;
        });

        if (!session) {
            key.reset();
            finish(EndReason::Disconnected, tr("Could not start an SSH connection."));
            return;
        }

        // Key is moved into connectAndAuthenticateBackground and freed immediately after ssh_userauth_publickey.
        const auto connRes = SshSessionBase::connectAndAuthenticateBackground(
            session,
            host,
            port,
            user,
            std::move(key),
            workerState->stopRequested,
            [workerState](socket_t fd) { workerState->setActiveSocket(fd); },
            resolvedAddresses,
            &ownedSocket);
        if (connRes.canceled || workerState->stopRequested.load(std::memory_order_seq_cst)) {
            finish(EndReason::StopRequested, {});
            return;
        }
        if (!connRes.ok) {
            if (connRes.hostKeyMismatch) {
                finish(EndReason::HostKeyMismatch, connRes.errorMessage);
            } else if (connRes.needsConfirmation) {
                finish(EndReason::NeedsConfirmation, connRes.errorMessage);
            } else if (connRes.authFailed) {
                finish(EndReason::AuthFailed, connRes.errorMessage);
            } else {
                finish(EndReason::Disconnected, connRes.errorMessage);
            }
            return;
        }

        // Open the SSH session channel and exec the KeePassWM Sync Server protocol handler.
        channel = ssh_channel_new(session);
        if (!channel || ssh_channel_open_session(channel) != SSH_OK
            || ssh_channel_request_exec(channel, ProtocolExecCommand) != SSH_OK) {
            if (workerState->stopRequested.load(std::memory_order_seq_cst)) {
                finish(EndReason::StopRequested, {});
            } else {
                finish(EndReason::Disconnected,
                       tr("Could not start KeePassWM Sync Server channel on %1: %2")
                           .arg(host, QString::fromUtf8(ssh_get_error(session))));
            }
            return;
        }

        // Send Hello (id=1, v=1) and wait for a matching protocol version acknowledgement.
        KeepasswmCore::SyncClientRequest helloReq;
        helloReq.op = KeepasswmCore::SyncClientOp::Hello;
        helloReq.id = 1;
        helloReq.protocolVersion = KeepasswmCore::SyncProtocolVersion;
        const auto helloEncoded = KeepasswmCore::syncEncodeClientRequest(helloReq);
        if (!helloEncoded.ok() || !writeAllToChannel(channel, helloEncoded.frame, workerState->stopRequested)) {
            if (workerState->stopRequested.load(std::memory_order_seq_cst)) {
                finish(EndReason::StopRequested, {});
            } else {
                finish(EndReason::Disconnected, tr("Could not send handshake to %1.").arg(host));
            }
            return;
        }

        QElapsedTimer handshakeTimer;
        handshakeTimer.start();
        KeepasswmCore::SyncServerMessage helloResp;
        bool protoErr = false;
        QString readErr;
        const ReadStatus helloStatus = readServerMessageWithWatchdog(session,
                                                                     channel,
                                                                     workerState->stopRequested,
                                                                     handshakeTimer,
                                                                     HandshakeTimeoutMs,
                                                                     &helloResp,
                                                                     &protoErr,
                                                                     &readErr);
        if (helloStatus == ReadStatus::Stopped) {
            finish(EndReason::StopRequested, {});
            return;
        }
        if (helloStatus != ReadStatus::Ok || helloResp.kind != KeepasswmCore::SyncServerMessageKind::HelloOk
            || !helloResp.id.has_value() || *helloResp.id != 1
            || helloResp.protocolVersion != KeepasswmCore::SyncProtocolVersion) {
            finish(protoErr ? EndReason::ProtocolError : EndReason::Disconnected,
                   readErr.isEmpty() ? tr("Incompatible KeePassWM Sync Server handshake from %1.").arg(host) : readErr);
            return;
        }

        // Send Subscribe (id=2, vault) and read the initial StatOk snapshot for the vault.
        KeepasswmCore::SyncClientRequest subReq;
        subReq.op = KeepasswmCore::SyncClientOp::Subscribe;
        subReq.id = 2;
        subReq.vault = vaultName;
        const auto subEncoded = KeepasswmCore::syncEncodeClientRequest(subReq);
        if (!subEncoded.ok() || !writeAllToChannel(channel, subEncoded.frame, workerState->stopRequested)) {
            if (workerState->stopRequested.load(std::memory_order_seq_cst)) {
                finish(EndReason::StopRequested, {});
            } else {
                finish(EndReason::Disconnected, tr("Could not send subscribe request to %1.").arg(host));
            }
            return;
        }

        handshakeTimer.restart();
        KeepasswmCore::SyncServerMessage subResp;
        const ReadStatus subStatus = readServerMessageWithWatchdog(session,
                                                                   channel,
                                                                   workerState->stopRequested,
                                                                   handshakeTimer,
                                                                   HandshakeTimeoutMs,
                                                                   &subResp,
                                                                   &protoErr,
                                                                   &readErr);
        if (subStatus == ReadStatus::Stopped) {
            finish(EndReason::StopRequested, {});
            return;
        }
        if (subStatus != ReadStatus::Ok || subResp.kind != KeepasswmCore::SyncServerMessageKind::StatOk
            || !subResp.id.has_value() || *subResp.id != 2) {
            finish(protoErr ? EndReason::ProtocolError : EndReason::Disconnected,
                   readErr.isEmpty() ? tr("Unexpected subscribe response from %1.").arg(host) : readErr);
            return;
        }

        // Notify the GUI thread that subscription succeeded along with the initial remote digest.
        const bool initialExists = subResp.stat.exists;
        const QString initialSha = subResp.stat.sha256Hex;
        workerState->postToReceiver([generation, initialExists, initialSha](SyncServerSubscriber* sub) {
            sub->onWorkerSubscribed(generation, initialExists, initialSha);
        });

        // Main push loop: enforce heartbeat liveness and forward vault change notifications whose digest differs.
        QElapsedTimer livenessTimer;
        livenessTimer.start();
        while (!workerState->stopRequested.load(std::memory_order_seq_cst)) {
            KeepasswmCore::SyncServerMessage eventMsg;
            bool eventProtoErr = false;
            QString eventErr;
            const ReadStatus status = readServerMessageWithWatchdog(session,
                                                                    channel,
                                                                    workerState->stopRequested,
                                                                    livenessTimer,
                                                                    heartbeatTimeoutMs,
                                                                    &eventMsg,
                                                                    &eventProtoErr,
                                                                    &eventErr);
            if (status == ReadStatus::Stopped) {
                finish(EndReason::StopRequested, {});
                return;
            }
            if (status == ReadStatus::TimedOut) {
                finish(EndReason::TimedOut, tr("The sync server %1 stopped sending heartbeats.").arg(host));
                return;
            }
            if (status == ReadStatus::Eof || status == ReadStatus::Error) {
                finish(eventProtoErr ? EndReason::ProtocolError : EndReason::Disconnected,
                       eventErr.isEmpty() ? tr("Lost push connection to %1.").arg(host) : eventErr);
                return;
            }

            livenessTimer.restart();
            if (eventMsg.kind == KeepasswmCore::SyncServerMessageKind::Heartbeat) {
                s_heartbeatCount.fetch_add(1, std::memory_order_relaxed);
                continue;
            }
            if (eventMsg.kind == KeepasswmCore::SyncServerMessageKind::Changed) {
                if (eventMsg.vault != vaultName) {
                    finish(EndReason::ProtocolError,
                           tr("The sync server %1 sent a change event for an unexpected vault.").arg(host));
                    return;
                }
                s_changedEventCount.fetch_add(1, std::memory_order_relaxed);
                const bool exists = eventMsg.stat.exists;
                const QString newSha = eventMsg.stat.sha256Hex;
                const QString knownSha = workerState->knownServerSha256Copy();
                const bool differs = exists ? (!newSha.isEmpty() && newSha != knownSha) : !knownSha.isEmpty();
                if (differs) {
                    workerState->postToReceiver([generation, exists, newSha](SyncServerSubscriber* sub) {
                        sub->onWorkerChanged(generation, exists, newSha);
                    });
                }
                continue;
            }

            finish(EndReason::ProtocolError,
                   tr("The sync server %1 sent an unexpected message on the push channel.").arg(host));
            return;
        }

        finish(EndReason::StopRequested, {});
    });
}

void SyncServerSubscriber::scheduleReconnect(const QString& errorMessage)
{
    constexpr quint32 JitterBuckets = 10000;
    const double jitterUnit =
        static_cast<double>(randomGen()->randomUInt(JitterBuckets)) / static_cast<double>(JitterBuckets);
    const int delayMs = nextBackoffDelayMs(m_backoffAttempt, jitterUnit);
    m_backoffAttempt = std::min(m_backoffAttempt + 1, 16);
    m_state = State::Backoff;
    m_backoffTimer.start(delayMs);
    emit reconnecting(m_profileName, delayMs, errorMessage);
}

void SyncServerSubscriber::onWorkerSubscribed(quint64 generation, bool exists, const QString& sha256Hex)
{
    if (generation != m_generation || !m_hasConfig) {
        return;
    }
    if (m_isSessionValid && !m_isSessionValid()) {
        stop();
        return;
    }

    m_state = State::Subscribed;
    m_haltReason = HaltReason::None;
    // Only reset reconnect backoff after the subscription stays healthy for the stability window
    // so immediate drops after Subscribe still back off exponentially.
    m_stabilityTimer.start(m_stabilityResetMs);
    emit subscribed(m_profileName);

    if (exists && !sha256Hex.isEmpty() && sha256Hex != m_knownServerSha256) {
        emit remoteVaultChanged(m_profileName, sha256Hex);
    } else if (!exists && !m_knownServerSha256.isEmpty()) {
        emit remoteVaultChanged(m_profileName, {});
    }
}

void SyncServerSubscriber::onWorkerChanged(quint64 generation, bool exists, const QString& sha256Hex)
{
    if (generation != m_generation || !m_hasConfig || m_state != State::Subscribed) {
        return;
    }
    if (m_isSessionValid && !m_isSessionValid()) {
        stop();
        return;
    }
    emit remoteVaultChanged(m_profileName, exists ? sha256Hex : QString());
}

void SyncServerSubscriber::onWorkerFinished(quint64 generation, int endReasonInt, const QString& errorMessage)
{
    if (generation != m_generation) {
        return;
    }
    m_stabilityTimer.stop();
    detachActiveWorker();

    const auto reason = static_cast<EndReason>(endReasonInt);
    if (reason == EndReason::StopRequested || !m_hasConfig) {
        m_state = State::Stopped;
        return;
    }
    if (m_isSessionValid && !m_isSessionValid()) {
        stop();
        return;
    }

    if (reason == EndReason::AuthFailed || reason == EndReason::HostKeyMismatch
        || reason == EndReason::NeedsConfirmation) {
        m_state = State::Halted;
        if (reason == EndReason::AuthFailed) {
            m_haltReason = HaltReason::AuthFailed;
        } else if (reason == EndReason::HostKeyMismatch) {
            m_haltReason = HaltReason::HostKeyMismatch;
        } else {
            m_haltReason = HaltReason::NeedsConfirmation;
        }
        emit halted(m_profileName, m_haltReason, errorMessage);
        return;
    }

    scheduleReconnect(errorMessage);
}
