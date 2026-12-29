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

#ifndef KEEPASSXC_CONTINUOUSSYNCPOLICY_H
#define KEEPASSXC_CONTINUOUSSYNCPOLICY_H

#include <QtGlobal>

namespace ContinuousSyncPolicy
{
    struct Config
    {
        qint64 unlockDelayMs = 1000;
        qint64 saveDebounceMs = 500;
        qint64 lightCheckIntervalMs = 20 * 1000;
        qint64 fullCheckIntervalMs = 5 * 60 * 1000;
        qint64 customCommandIntervalMs = 5 * 60 * 1000;
        qint64 userBusyDeferMs = 5 * 1000;
        qint64 concurrentChangeRetryMs = 5 * 1000;
        qint64 unreachableInitialBackoffMs = 30 * 1000;
        qint64 unreachableMaxBackoffMs = 5 * 60 * 1000;
        qint64 authRefusedInitialBackoffMs = 5 * 60 * 1000;
        qint64 authRefusedMaxBackoffMs = 30 * 60 * 1000;
        qint64 focusCooldownMs = 15 * 1000;
        qint64 focusDelayMs = 200;
        qint64 wakeSettleMs = 1500;
        qint64 sleepGapThresholdMs = 30 * 1000;
    };

    /// Remote file metadata obtained from SFTP stat/fstat (size in bytes, mtime in Unix seconds).
    struct RemoteFileStat
    {
        bool valid = false;
        quint64 size = 0;
        qint64 mtimeSec = 0;

        bool operator==(const RemoteFileStat& other) const
        {
            return valid == other.valid && (!valid || (size == other.size && mtimeSec == other.mtimeSec));
        }

        bool operator!=(const RemoteFileStat& other) const
        {
            return !(*this == other);
        }
    };

    enum class TargetKind
    {
        Sftp,
        KeepasswmServer,
        CustomCommand
    };

    enum class CheckKind
    {
        LightStat,
        FullSync
    };

    enum class SyncOutcome
    {
        SuccessFullSync,
        SuccessStatUnchanged,
        Postponed,
        ServerUnreachable,
        AuthFailed,
        NeedsUser,
        ServerFileMissing,
        ConcurrentChange,
        OtherError
    };

    enum class TriggerEvent
    {
        Unlock,
        LocalSave,
        NetworkOnline,
        WindowFocus,
        SystemWake,
        EditingFinished
    };

    struct State
    {
        qint64 lastCheckMs = -1;
        qint64 lastFullSyncMs = -1;
        RemoteFileStat lastRemoteStat;
        int unreachableFailures = 0;
        int authFailures = 0;
        bool hasRefusedOrUserError = false;
        bool deferredWhileBusy = false;
        /// True while a persistent KeepasswmServer push subscription is connected and healthy.
        bool pushSubscribed = false;
    };

    struct ScheduleDecision
    {
        bool shouldSchedule = false;
        qint64 delayMs = 0;
    };

    /// Decides whether the upcoming automatic check may probe via lightweight sftp_stat
    /// or must perform a full download/hash sync.
    CheckKind decideCheckKind(TargetKind targetKind,
                              const State& state,
                              bool localDirty,
                              qint64 nowMs,
                              const Config& config = {});

    /// After an sftp_stat probe returns `observed`, returns true iff downloading the remote
    /// database file can be skipped safely (size & mtime unchanged, local clean, and full-check
    /// safety net not yet due).
    bool shouldSkipDownload(const RemoteFileStat& cached,
                            const RemoteFileStat& observed,
                            bool localDirty,
                            qint64 lastFullSyncMs,
                            qint64 nowMs,
                            const Config& config = {});

    /// Updates policy state after an automatic or manual main-target check completes
    /// and returns when the next automatic check should run.
    ScheduleDecision onCheckFinished(State& state,
                                     TargetKind targetKind,
                                     SyncOutcome outcome,
                                     bool localDirtyAfter,
                                     const RemoteFileStat& observedStat,
                                     qint64 nowMs,
                                     const Config& config = {});

    /// Updates policy state for an external lifecycle event (unlock, save, focus, wake, etc.)
    /// and returns whether and when an automatic check should be scheduled.
    ScheduleDecision onEvent(State& state,
                             TargetKind targetKind,
                             TriggerEvent event,
                             bool localDirty,
                             qint64 nowMs,
                             const Config& config = {});

    /// Pure sleep/wake gap detector comparing monotonic elapsed time against wall-clock elapsed time.
    /// Returns true if wall clock jumped ahead of monotonic time by at least `sleepGapThresholdMs`,
    /// or (when `expectedTickMs > 0`) if monotonic time itself overshot the tick interval by at least
    /// `sleepGapThresholdMs`.
    bool detectSleepGap(qint64 prevMonotonicMs,
                        qint64 prevWallMs,
                        qint64 nowMonotonicMs,
                        qint64 nowWallMs,
                        qint64 expectedTickMs = 0,
                        const Config& config = {});
} // namespace ContinuousSyncPolicy

#endif // KEEPASSXC_CONTINUOUSSYNCPOLICY_H
