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

#include <QObject>
#include <QSharedPointer>
#include <QString>
#include <QTimer>

#include <libssh/libssh.h>

#include <atomic>
#include <functional>
#include <mutex>
#include <thread>

class Database;

/**
 * Persistent background SSH push subscriber (`Subscribe` on `kpwm-sync-v1`).
 *
 * Lives on the GUI thread and owns a single background worker thread per active connection.
 * Private keys are extracted on the GUI thread only at connect time and immediately freed right
 * after `ssh_userauth_publickey` — never held in memory during the subscribe loop or backoff waits.
 * Teardown (`stop()`) sets an atomic flag, shuts down the active socket, and joins the worker
 * thread without ever blocking the worker on the GUI thread.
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

    /// Immediately stops the subscriber, shuts down any active socket, joins the worker thread,
    /// and clears all database references.
    void stop();

    State state() const;
    bool isHealthy() const;
    HaltReason haltReason() const;
    QString activeProfile() const;

    /// Overrides the 90s heartbeat liveness timeout (for tests).
    void setHeartbeatTimeoutMs(int timeoutMs);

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
    void setActiveSocket(socket_t fd);
    void shutdownActiveSocket();
    void joinWorker();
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

    mutable std::mutex m_shaMutex;
    QString m_knownServerSha256;

    std::mutex m_socketMutex;
    socket_t m_activeSocket = SSH_INVALID_SOCKET;

    std::atomic<bool> m_stopRequested{false};
    quint64 m_generation = 0;
    int m_backoffAttempt = 0;
    int m_heartbeatTimeoutMs = DefaultHeartbeatTimeoutMs;

    QTimer m_backoffTimer;
    std::thread m_worker;

    Q_DISABLE_COPY(SyncServerSubscriber)
};

#endif // KEEPASSXC_SYNCSERVERSUBSCRIBER_H
