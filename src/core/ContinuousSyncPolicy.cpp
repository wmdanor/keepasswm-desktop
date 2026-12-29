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

#include "ContinuousSyncPolicy.h"

#include <algorithm>

namespace ContinuousSyncPolicy
{
    namespace
    {
        qint64 exponentialBackoffMs(qint64 initialMs, qint64 maxMs, int failureIndex)
        {
            if (initialMs <= 0 || maxMs <= 0) {
                return 0;
            }
            const int clampedShift = std::clamp(failureIndex, 0, 16);
            qint64 delay = initialMs;
            for (int i = 0; i < clampedShift; ++i) {
                if (delay >= maxMs) {
                    return maxMs;
                }
                if (delay > maxMs / 2) {
                    return maxMs;
                }
                delay *= 2;
            }
            return std::min(delay, maxMs);
        }

        bool isFullCheckDue(qint64 lastFullSyncMs, qint64 nowMs, const Config& config)
        {
            if (lastFullSyncMs < 0 || nowMs < lastFullSyncMs) {
                return true;
            }
            return (nowMs - lastFullSyncMs) >= config.fullCheckIntervalMs;
        }
    } // namespace

    CheckKind
    decideCheckKind(TargetKind targetKind, const State& state, bool localDirty, qint64 nowMs, const Config& config)
    {
        if (targetKind == TargetKind::KeepasswmServer) {
            return localDirty ? CheckKind::FullSync : CheckKind::LightStat;
        }
        if (targetKind != TargetKind::Sftp) {
            return CheckKind::FullSync;
        }
        if (localDirty || !state.lastRemoteStat.valid) {
            return CheckKind::FullSync;
        }
        if (isFullCheckDue(state.lastFullSyncMs, nowMs, config)) {
            return CheckKind::FullSync;
        }
        return CheckKind::LightStat;
    }

    bool shouldSkipDownload(const RemoteFileStat& cached,
                            const RemoteFileStat& observed,
                            bool localDirty,
                            qint64 lastFullSyncMs,
                            qint64 nowMs,
                            const Config& config)
    {
        if (localDirty || !cached.valid || !observed.valid) {
            return false;
        }
        if (cached != observed) {
            return false;
        }
        if (isFullCheckDue(lastFullSyncMs, nowMs, config)) {
            return false;
        }
        return true;
    }

    ScheduleDecision onCheckFinished(State& state,
                                     TargetKind targetKind,
                                     SyncOutcome outcome,
                                     bool localDirtyAfter,
                                     const RemoteFileStat& observedStat,
                                     qint64 nowMs,
                                     const Config& config)
    {
        const bool isDirectSsh = (targetKind == TargetKind::Sftp || targetKind == TargetKind::KeepasswmServer);
        switch (outcome) {
        case SyncOutcome::SuccessFullSync:
            state.lastCheckMs = nowMs;
            state.lastFullSyncMs = nowMs;
            state.lastRemoteStat = (isDirectSsh && observedStat.valid) ? observedStat : RemoteFileStat{};
            state.unreachableFailures = 0;
            state.authFailures = 0;
            state.hasRefusedOrUserError = false;
            state.deferredWhileBusy = false;
            if (localDirtyAfter) {
                return {true, config.saveDebounceMs};
            }
            if (targetKind == TargetKind::KeepasswmServer) {
                if (state.pushSubscribed) {
                    return {false, 0};
                }
                return {true, config.lightCheckIntervalMs};
            }
            if (targetKind != TargetKind::Sftp) {
                return {true, config.customCommandIntervalMs};
            }
            return {true, state.lastRemoteStat.valid ? config.lightCheckIntervalMs : config.fullCheckIntervalMs};

        case SyncOutcome::SuccessStatUnchanged:
            state.lastCheckMs = nowMs;
            if (isDirectSsh && observedStat.valid) {
                state.lastRemoteStat = observedStat;
            }
            state.unreachableFailures = 0;
            state.authFailures = 0;
            state.hasRefusedOrUserError = false;
            state.deferredWhileBusy = false;
            if (localDirtyAfter) {
                return {true, config.saveDebounceMs};
            }
            if (targetKind == TargetKind::KeepasswmServer) {
                if (state.pushSubscribed) {
                    return {false, 0};
                }
                return {true, config.lightCheckIntervalMs};
            }
            if (targetKind != TargetKind::Sftp) {
                return {true, config.customCommandIntervalMs};
            }
            return {true, state.lastRemoteStat.valid ? config.lightCheckIntervalMs : config.fullCheckIntervalMs};

        case SyncOutcome::Postponed:
            // Do not overwrite lastRemoteStat with an unmerged remote file stat; otherwise the next
            // check would treat the pending remote change as already synced.
            state.deferredWhileBusy = true;
            return {true, config.userBusyDeferMs};

        case SyncOutcome::ServerUnreachable: {
            state.lastCheckMs = nowMs;
            state.deferredWhileBusy = false;
            const qint64 delay = exponentialBackoffMs(
                config.unreachableInitialBackoffMs, config.unreachableMaxBackoffMs, state.unreachableFailures);
            state.unreachableFailures = std::min(state.unreachableFailures + 1, 16);
            return {true, delay};
        }

        case SyncOutcome::AuthFailed: {
            state.lastCheckMs = nowMs;
            state.unreachableFailures = 0;
            state.hasRefusedOrUserError = true;
            state.deferredWhileBusy = false;
            const qint64 delay = exponentialBackoffMs(
                config.authRefusedInitialBackoffMs, config.authRefusedMaxBackoffMs, state.authFailures);
            state.authFailures = std::min(state.authFailures + 1, 16);
            return {true, delay};
        }

        case SyncOutcome::NeedsUser:
        case SyncOutcome::ServerFileMissing:
        case SyncOutcome::OtherError:
            state.lastCheckMs = nowMs;
            state.unreachableFailures = 0;
            state.hasRefusedOrUserError = true;
            state.deferredWhileBusy = false;
            if (outcome == SyncOutcome::ServerFileMissing) {
                state.lastRemoteStat = {};
            }
            return {true, config.fullCheckIntervalMs};

        case SyncOutcome::ConcurrentChange:
            state.lastCheckMs = nowMs;
            state.unreachableFailures = 0;
            state.deferredWhileBusy = false;
            return {true, config.concurrentChangeRetryMs};
        }

        return {true, config.fullCheckIntervalMs};
    }

    ScheduleDecision onEvent(State& state,
                             TargetKind targetKind,
                             TriggerEvent event,
                             bool localDirty,
                             qint64 nowMs,
                             const Config& config)
    {
        Q_UNUSED(targetKind);
        switch (event) {
        case TriggerEvent::Unlock:
            state = {};
            return {true, config.unlockDelayMs};

        case TriggerEvent::LocalSave:
            if (state.hasRefusedOrUserError) {
                return {false, 0};
            }
            return {true, config.saveDebounceMs};

        case TriggerEvent::NetworkOnline:
            if (state.hasRefusedOrUserError) {
                return {false, 0};
            }
            state.unreachableFailures = 0;
            return {true, config.wakeSettleMs};

        case TriggerEvent::SystemWake:
            if (state.hasRefusedOrUserError) {
                return {false, 0};
            }
            state.unreachableFailures = 0;
            return {true, config.wakeSettleMs};

        case TriggerEvent::WindowFocus:
            if (state.hasRefusedOrUserError || state.unreachableFailures > 0) {
                return {false, 0};
            }
            if (localDirty) {
                return {true, config.focusDelayMs};
            }
            if (targetKind == TargetKind::KeepasswmServer && state.pushSubscribed) {
                return {false, 0};
            }
            if (state.lastCheckMs >= 0 && nowMs >= state.lastCheckMs
                && (nowMs - state.lastCheckMs) < config.focusCooldownMs) {
                return {false, 0};
            }
            return {true, config.focusDelayMs};

        case TriggerEvent::EditingFinished:
            if (!state.deferredWhileBusy) {
                return {false, 0};
            }
            state.deferredWhileBusy = false;
            if (state.hasRefusedOrUserError) {
                return {false, 0};
            }
            return {true, config.saveDebounceMs};
        }

        return {false, 0};
    }

    bool detectSleepGap(qint64 prevMonotonicMs,
                        qint64 prevWallMs,
                        qint64 nowMonotonicMs,
                        qint64 nowWallMs,
                        qint64 expectedTickMs,
                        const Config& config)
    {
        if (prevMonotonicMs < 0 || prevWallMs <= 0 || nowMonotonicMs < prevMonotonicMs) {
            return false;
        }
        const qint64 monoDelta = nowMonotonicMs - prevMonotonicMs;
        const qint64 wallDelta = nowWallMs - prevWallMs;
        if (wallDelta >= monoDelta && (wallDelta - monoDelta) >= config.sleepGapThresholdMs) {
            return true;
        }
        if (expectedTickMs > 0 && monoDelta >= expectedTickMs + config.sleepGapThresholdMs) {
            return true;
        }
        return false;
    }
} // namespace ContinuousSyncPolicy
