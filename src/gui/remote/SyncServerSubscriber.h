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

#ifndef KEEPASSXC_SYNCSERVERSUBSCRIBER_H
#define KEEPASSXC_SYNCSERVERSUBSCRIBER_H

#include "gui/remote/RemoteSettings.h"

#include <QHostAddress>
#include <QList>
#include <QObject>
#include <QSharedPointer>
#include <QString>
#include <QTimer>

#include <libssh/libssh.h>

#include <functional>
#include <memory>
#include <thread>

class Database;
class TestSyncProtocol;

/**
 * Persistent background SSH push subscriber (`Subscribe` on `kpwm-sync-v1`).
 *
 * Lives on the GUI thread, resolves non-IP hostnames asynchronously via QHostInfo before extracting
 * any SSH private key, and spawns a self-owned background worker thread (`std::shared_ptr<WorkerState>`)
 * per active connection. Private keys are extracted on the GUI thread only after DNS succeeds and
 * immediately freed right after `ssh_userauth_publickey` — never held in memory during DNS waits,
 * the subscribe loop, or backoff waits. Teardown (`stop()`) cancels any pending DNS lookup, marks
 * the worker state stopped, shuts down any active socket, detaches the receiver and worker thread,
 * and returns immediately without blocking the GUI thread.
 */
class SyncServerSubscriber : public QObject
{
    Q_OBJECT

public:
    enum class State
    {
        Stopped,
        Connecting,
        Subscribed,
        Backoff,
        Halted
    };

    enum class HaltReason
    {
        None,
        AuthFailed,
        HostKeyMismatch,
        NeedsConfirmation,
        InvalidConfig
    };

    static constexpr int DefaultHeartbeatTimeoutMs = 90 * 1000;
    static constexpr int DefaultStabilityResetMs = 30 * 1000;

    using HostLookupCallback = std::function<void(const QList<QHostAddress>& addresses, const QString& errorMessage)>;
    using HostLookupStartFn = std::function<int(const QString& host, HostLookupCallback onDone)>;
    using HostLookupAbortFn = std::function<void(int lookupId)>;

    /// Pure deterministic exponential backoff helper: 1s -> 2s -> 4s -> 8s -> 16s -> 30s -> cap 60s
    /// with +/- 20% jitter driven by `jitterUnit` in [0.0, 1.0).
    static int nextBackoffDelayMs(int attempt, double jitterUnit);

    explicit SyncServerSubscriber(QObject* parent = nullptr);
    ~SyncServerSubscriber() override;

    /// Starts (or updates known SHA-256 on) the background subscription for a KeepasswmServer target.
    /// Always runs non-interactively (`mayAsk = false`).
    void start(const RemoteParams& params,
               const QSharedPointer<Database>& db,
               const QString& profileName,
               const QString& approval,
               const QString& knownServerSha256,
               const std::function<bool()>& isSessionValid);

    /// Updates the last-known server SHA-256 so our own uploads do not trigger redundant pulls.
    void updateKnownServerSha256(const QString& sha256Hex);

    /// Resets exponential backoff and reconnects immediately (e.g. on wake, network online, or manual sync).
    /// Halted states (auth failure, host-key mismatch, unknown host) are only resumed when `resumeFromHalt` is true.
    void resetBackoffAndReconnect(bool resumeFromHalt = false);

    /// Immediately stops the subscriber without blocking the GUI thread: cancels any pending DNS lookup,
    /// shuts down any active socket, detaches the self-owned worker, and clears all database references.
    void stop();

    State state() const;
    bool isHealthy() const;
    HaltReason haltReason() const;
    QString activeProfile() const;
    int backoffAttempt() const;

    /// Overrides the 90s heartbeat liveness timeout (for tests).
    void setHeartbeatTimeoutMs(int timeoutMs);

    /// Overrides the 30s subscribed stability window before resetting reconnect backoff (for tests).
    void setStabilityResetMs(int resetMs);

    /// Installs a custom asynchronous host lookup hook (for tests simulating stalled DNS without external binaries).
    void setHostLookupHookForTest(HostLookupStartFn startFn, HostLookupAbortFn abortFn);

    /// Process-wide monotonic counters used by tests.
    static quint64 changedEventCount();
    static quint64 heartbeatCount();
    static quint64 connectAttemptCount();

signals:
    void subscribed(const QString& profileName);
    void remoteVaultChanged(const QString& profileName, const QString& newServerSha256Hex);
    void reconnecting(const QString& profileName, int delayMs, const QString& errorMessage);
    void halted(const QString& profileName, SyncServerSubscriber::HaltReason reason, const QString& errorMessage);

private:
    friend class TestSyncProtocol;

    struct WorkerState;

    enum class EndReason
    {
        StopRequested,
        Disconnected,
        TimedOut,
        ProtocolError,
        AuthFailed,
        HostKeyMismatch,
        NeedsConfirmation
    };

    void launchAttempt();
    void cancelHostLookup();
    void detachActiveWorker();
    void onHostLookupFinished(quint64 generation, const QList<QHostAddress>& addresses, const QString& errorMessage);
    void startWorkerWithAddresses(quint64 generation, const QList<QHostAddress>& resolvedAddresses);
    void scheduleReconnect(const QString& errorMessage);
    void onWorkerSubscribed(quint64 generation, bool exists, const QString& sha256Hex);
    void onWorkerChanged(quint64 generation, bool exists, const QString& sha256Hex);
    void onWorkerFinished(quint64 generation, int endReasonInt, const QString& errorMessage);

    State m_state = State::Stopped;
    HaltReason m_haltReason = HaltReason::None;
    bool m_hasConfig = false;
    RemoteParams m_params;
    QSharedPointer<Database> m_db;
    QString m_profileName;
    QString m_approval;
    std::function<bool()> m_isSessionValid;
    QString m_knownServerSha256;

    quint64 m_generation = 0;
    int m_hostLookupId = -1;
    HostLookupStartFn m_hostLookupStartFn;
    HostLookupAbortFn m_hostLookupAbortFn;

    int m_backoffAttempt = 0;
    int m_heartbeatTimeoutMs = DefaultHeartbeatTimeoutMs;
    int m_stabilityResetMs = DefaultStabilityResetMs;

    QTimer m_backoffTimer;
    QTimer m_stabilityTimer;
    std::shared_ptr<WorkerState> m_activeWorker;
    std::thread m_worker;

    Q_DISABLE_COPY(SyncServerSubscriber)
};

#endif // KEEPASSXC_SYNCSERVERSUBSCRIBER_H
