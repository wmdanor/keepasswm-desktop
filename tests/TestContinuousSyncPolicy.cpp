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

#include "core/ContinuousSyncPolicy.h"

#include <QTest>

using namespace ContinuousSyncPolicy;

class TestContinuousSyncPolicy : public QObject
{
    Q_OBJECT

private slots:
    void testDecideCheckKindAndSkipDownload();
    void testFiveMinuteFullCheckSafetyNet();
    void testCustomCommandKeepsFullCheckBehavior();
    void testUnreachableExponentialBackoffAndReset();
    void testAuthRefusedBackoffAndSuppression();
    void testFocusCooldownAndWakeSettle();
    void testPostponedAndEditingFinishedDeferral();
    void testSleepGapDetection();
};

void TestContinuousSyncPolicy::testDecideCheckKindAndSkipDownload()
{
    const Config cfg;
    State state;
    const RemoteFileStat statA{true, 4096, 1700000100};
    const RemoteFileStat statSizeChanged{true, 4128, 1700000100};
    const RemoteFileStat statMtimeChanged{true, 4096, 1700000101};
    const RemoteFileStat statInvalid{false, 0, 0};

    // Initial state has no cached stat -> must run full sync
    QCOMPARE(decideCheckKind(TargetKind::Sftp, state, false, 1000, cfg), CheckKind::FullSync);

    // After full sync caches stat -> light stat check every 20s
    const auto afterFull =
        onCheckFinished(state, TargetKind::Sftp, SyncOutcome::SuccessFullSync, false, statA, 1000, cfg);
    QVERIFY(afterFull.shouldSchedule);
    QCOMPARE(afterFull.delayMs, cfg.lightCheckIntervalMs);
    QCOMPARE(state.lastFullSyncMs, 1000);
    QCOMPARE(state.lastRemoteStat, statA);

    // Within 5-min window, clean local DB -> LightStat
    QCOMPARE(decideCheckKind(TargetKind::Sftp, state, false, 21000, cfg), CheckKind::LightStat);

    // Unchanged stat skips download
    QVERIFY(shouldSkipDownload(state.lastRemoteStat, statA, false, state.lastFullSyncMs, 21000, cfg));

    // Size change or mtime change or invalid stat triggers download
    QVERIFY(!shouldSkipDownload(state.lastRemoteStat, statSizeChanged, false, state.lastFullSyncMs, 21000, cfg));
    QVERIFY(!shouldSkipDownload(state.lastRemoteStat, statMtimeChanged, false, state.lastFullSyncMs, 21000, cfg));
    QVERIFY(!shouldSkipDownload(state.lastRemoteStat, statInvalid, false, state.lastFullSyncMs, 21000, cfg));
    QVERIFY(!shouldSkipDownload(statInvalid, statA, false, state.lastFullSyncMs, 21000, cfg));

    // Local dirty always forces full sync and never skips download
    QCOMPARE(decideCheckKind(TargetKind::Sftp, state, true, 21000, cfg), CheckKind::FullSync);
    QVERIFY(!shouldSkipDownload(state.lastRemoteStat, statA, true, state.lastFullSyncMs, 21000, cfg));

    // If full sync did not yield a valid stat (e.g. server omitted mtime), next check falls back to FullSync
    // at fullCheckIntervalMs rather than downloading every 20s.
    const auto afterInvalidStat =
        onCheckFinished(state, TargetKind::Sftp, SyncOutcome::SuccessFullSync, false, statInvalid, 30000, cfg);
    QVERIFY(afterInvalidStat.shouldSchedule);
    QCOMPARE(afterInvalidStat.delayMs, cfg.fullCheckIntervalMs);
    QCOMPARE(decideCheckKind(TargetKind::Sftp, state, false, 50000, cfg), CheckKind::FullSync);

    // Defensive check: SuccessStatUnchanged without a valid cached stat also schedules at fullCheckIntervalMs
    const auto afterUnchangedInvalid =
        onCheckFinished(state, TargetKind::Sftp, SyncOutcome::SuccessStatUnchanged, false, statInvalid, 60000, cfg);
    QVERIFY(afterUnchangedInvalid.shouldSchedule);
    QCOMPARE(afterUnchangedInvalid.delayMs, cfg.fullCheckIntervalMs);
}

void TestContinuousSyncPolicy::testFiveMinuteFullCheckSafetyNet()
{
    const Config cfg;
    State state;
    const RemoteFileStat statA{true, 8192, 1700000200};

    onCheckFinished(state, TargetKind::Sftp, SyncOutcome::SuccessFullSync, false, statA, 10000, cfg);

    // Repeated light checks keep lastFullSyncMs anchored at 10000
    for (qint64 t = 30000; t < 10000 + cfg.fullCheckIntervalMs; t += cfg.lightCheckIntervalMs) {
        QCOMPARE(decideCheckKind(TargetKind::Sftp, state, false, t, cfg), CheckKind::LightStat);
        QVERIFY(shouldSkipDownload(state.lastRemoteStat, statA, false, state.lastFullSyncMs, t, cfg));
        const auto decision =
            onCheckFinished(state, TargetKind::Sftp, SyncOutcome::SuccessStatUnchanged, false, statA, t, cfg);
        QVERIFY(decision.shouldSchedule);
        QCOMPARE(decision.delayMs, cfg.lightCheckIntervalMs);
        QCOMPARE(state.lastFullSyncMs, 10000);
        QCOMPARE(state.lastCheckMs, t);
    }

    // At 5 minutes elapsed, safety net forces FullSync even if size+mtime look identical
    const qint64 safetyNetTime = 10000 + cfg.fullCheckIntervalMs;
    QCOMPARE(decideCheckKind(TargetKind::Sftp, state, false, safetyNetTime, cfg), CheckKind::FullSync);
    QVERIFY(!shouldSkipDownload(state.lastRemoteStat, statA, false, state.lastFullSyncMs, safetyNetTime, cfg));

    // Completing the full sync resets the 5-minute window
    onCheckFinished(state, TargetKind::Sftp, SyncOutcome::SuccessFullSync, false, statA, safetyNetTime, cfg);
    QCOMPARE(state.lastFullSyncMs, safetyNetTime);
    QCOMPARE(decideCheckKind(TargetKind::Sftp, state, false, safetyNetTime + cfg.lightCheckIntervalMs, cfg),
             CheckKind::LightStat);
}

void TestContinuousSyncPolicy::testCustomCommandKeepsFullCheckBehavior()
{
    const Config cfg;
    State state;
    const RemoteFileStat statA{true, 4096, 1700000300};

    const auto afterFull =
        onCheckFinished(state, TargetKind::CustomCommand, SyncOutcome::SuccessFullSync, false, statA, 5000, cfg);
    QVERIFY(afterFull.shouldSchedule);
    QCOMPARE(afterFull.delayMs, cfg.customCommandIntervalMs);
    QVERIFY(!state.lastRemoteStat.valid);
    QCOMPARE(decideCheckKind(TargetKind::CustomCommand, state, false, 25000, cfg), CheckKind::FullSync);

    // Local dirty after sync still schedules prompt upload
    const auto afterDirty =
        onCheckFinished(state, TargetKind::CustomCommand, SyncOutcome::SuccessFullSync, true, {}, 30000, cfg);
    QCOMPARE(afterDirty.delayMs, cfg.saveDebounceMs);
}

void TestContinuousSyncPolicy::testUnreachableExponentialBackoffAndReset()
{
    const Config cfg;
    State state;

    // 30s -> 60s -> 120s -> 240s -> 300s (capped) -> 300s
    const QList<qint64> expected{30000, 60000, 120000, 240000, 300000, 300000};
    qint64 now = 1000;
    for (const qint64 want : expected) {
        const auto d = onCheckFinished(state, TargetKind::Sftp, SyncOutcome::ServerUnreachable, false, {}, now, cfg);
        QVERIFY(d.shouldSchedule);
        QCOMPARE(d.delayMs, want);
        now += want;
    }

    // Focus while offline does NOT bypass unreachable backoff
    const auto focusWhileOffline = onEvent(state, TargetKind::Sftp, TriggerEvent::WindowFocus, false, now + 60000, cfg);
    QVERIFY(!focusWhileOffline.shouldSchedule);

    // Network returning resets unreachable backoff and schedules wake/settle retry
    const auto netBack = onEvent(state, TargetKind::Sftp, TriggerEvent::NetworkOnline, false, now + 1000, cfg);
    QVERIFY(netBack.shouldSchedule);
    QCOMPARE(netBack.delayMs, cfg.wakeSettleMs);
    QCOMPARE(state.unreachableFailures, 0);

    // Next unreachable starts fresh at 30s again, and wake also resets it
    const auto retryAgain =
        onCheckFinished(state, TargetKind::Sftp, SyncOutcome::ServerUnreachable, false, {}, now + 3000, cfg);
    QCOMPARE(retryAgain.delayMs, 30000);
    const auto wake = onEvent(state, TargetKind::Sftp, TriggerEvent::SystemWake, false, now + 5000, cfg);
    QVERIFY(wake.shouldSchedule);
    QCOMPARE(wake.delayMs, cfg.wakeSettleMs);
    QCOMPARE(state.unreachableFailures, 0);

    // Success also resets unreachable backoff
    onCheckFinished(state, TargetKind::Sftp, SyncOutcome::ServerUnreachable, false, {}, now + 7000, cfg);
    QCOMPARE(state.unreachableFailures, 1);
    onCheckFinished(state, TargetKind::Sftp, SyncOutcome::SuccessStatUnchanged, false, {}, now + 40000, cfg);
    QCOMPARE(state.unreachableFailures, 0);
}

void TestContinuousSyncPolicy::testAuthRefusedBackoffAndSuppression()
{
    const Config cfg;
    State state;

    // Strict backoff on refused SSH authentication: 5m -> 10m -> 20m -> 30m max
    const QList<qint64> expected{300000, 600000, 1200000, 1800000, 1800000};
    qint64 now = 10000;
    for (const qint64 want : expected) {
        const auto d = onCheckFinished(state, TargetKind::Sftp, SyncOutcome::AuthFailed, false, {}, now, cfg);
        QVERIFY(d.shouldSchedule);
        QCOMPARE(d.delayMs, want);
        QVERIFY(state.hasRefusedOrUserError);
        now += want;
    }

    // Local save, focus, network online, and system wake MUST NOT hammer SSH auth or shorten escalated backoff
    QVERIFY(!onEvent(state, TargetKind::Sftp, TriggerEvent::LocalSave, true, now + 1000, cfg).shouldSchedule);
    QVERIFY(!onEvent(state, TargetKind::Sftp, TriggerEvent::WindowFocus, true, now + 60000, cfg).shouldSchedule);
    QVERIFY(!onEvent(state, TargetKind::Sftp, TriggerEvent::NetworkOnline, true, now + 60000, cfg).shouldSchedule);
    QVERIFY(!onEvent(state, TargetKind::Sftp, TriggerEvent::SystemWake, true, now + 60000, cfg).shouldSchedule);

    // Unlock resets session state; successful sync also clears auth failure state
    const auto unlock = onEvent(state, TargetKind::Sftp, TriggerEvent::Unlock, false, now + 70000, cfg);
    QVERIFY(unlock.shouldSchedule);
    QCOMPARE(unlock.delayMs, cfg.unlockDelayMs);
    QVERIFY(!state.hasRefusedOrUserError);
    QCOMPARE(state.authFailures, 0);
}

void TestContinuousSyncPolicy::testFocusCooldownAndWakeSettle()
{
    const Config cfg;
    State state;
    const RemoteFileStat statA{true, 2048, 1700000400};

    onCheckFinished(state, TargetKind::Sftp, SyncOutcome::SuccessFullSync, false, statA, 10000, cfg);

    // Rapid alt-tab within 15s cooldown is suppressed
    QVERIFY(!onEvent(state, TargetKind::Sftp, TriggerEvent::WindowFocus, false, 10000, cfg).shouldSchedule);
    QVERIFY(!onEvent(state, TargetKind::Sftp, TriggerEvent::WindowFocus, false, 24999, cfg).shouldSchedule);

    // At >= 15s cooldown, focus triggers a prompt check
    const auto afterCooldown = onEvent(state, TargetKind::Sftp, TriggerEvent::WindowFocus, false, 25000, cfg);
    QVERIFY(afterCooldown.shouldSchedule);
    QCOMPARE(afterCooldown.delayMs, cfg.focusDelayMs);

    // System wake schedules with settle delay even within focus cooldown
    const auto wake = onEvent(state, TargetKind::Sftp, TriggerEvent::SystemWake, false, 12000, cfg);
    QVERIFY(wake.shouldSchedule);
    QCOMPARE(wake.delayMs, cfg.wakeSettleMs);

    // Local save triggers quickly (500ms debounce)
    const auto save = onEvent(state, TargetKind::Sftp, TriggerEvent::LocalSave, true, 12000, cfg);
    QVERIFY(save.shouldSchedule);
    QCOMPARE(save.delayMs, cfg.saveDebounceMs);
}

void TestContinuousSyncPolicy::testPostponedAndEditingFinishedDeferral()
{
    const Config cfg;
    State state;
    const RemoteFileStat statOld{true, 2048, 1700000500};
    const RemoteFileStat statNew{true, 2560, 1700000510};

    onCheckFinished(state, TargetKind::Sftp, SyncOutcome::SuccessFullSync, false, statOld, 10000, cfg);

    // EditingFinished when nothing was deferred is a no-op
    QVERIFY(!onEvent(state, TargetKind::Sftp, TriggerEvent::EditingFinished, false, 15000, cfg).shouldSchedule);

    // Postponed check preserves old cached stat and retries in 5s
    const auto postponed = onCheckFinished(state, TargetKind::Sftp, SyncOutcome::Postponed, false, statNew, 30000, cfg);
    QVERIFY(postponed.shouldSchedule);
    QCOMPARE(postponed.delayMs, cfg.userBusyDeferMs);
    QVERIFY(state.deferredWhileBusy);
    QCOMPARE(state.lastRemoteStat, statOld);

    // Once editing finishes, deferred check is scheduled promptly
    const auto resumed = onEvent(state, TargetKind::Sftp, TriggerEvent::EditingFinished, false, 31000, cfg);
    QVERIFY(resumed.shouldSchedule);
    QCOMPARE(resumed.delayMs, cfg.saveDebounceMs);
    QVERIFY(!state.deferredWhileBusy);
}

void TestContinuousSyncPolicy::testSleepGapDetection()
{
    const Config cfg;

    // Normal 10s tick: monotonic +10s, wall +10s -> no sleep
    QVERIFY(!detectSleepGap(10000, 1700000010000LL, 20000, 1700000020000LL, 10000, cfg));

    // Small NTP drift (+5s) -> below 30s threshold, no sleep
    QVERIFY(!detectSleepGap(10000, 1700000010000LL, 20000, 1700000025000LL, 10000, cfg));

    // Backwards wall clock adjustment -> no false wake
    QVERIFY(!detectSleepGap(10000, 1700000100000LL, 20000, 1700000010000LL, 10000, cfg));

    // Linux suspend: monotonic paused (+10s), wall jumped (+120s) -> sleep detected!
    QVERIFY(detectSleepGap(10000, 1700000010000LL, 20000, 1700000130000LL, 10000, cfg));

    // OS where monotonic advances during suspend: 10s timer fired after 50s -> sleep detected!
    QVERIFY(detectSleepGap(10000, 1700000010000LL, 60000, 1700000060000LL, 10000, cfg));

    // Uninitialized previous timestamps -> no false positive
    QVERIFY(!detectSleepGap(-1, 0, 10000, 1700000010000LL, 10000, cfg));
}

QTEST_GUILESS_MAIN(TestContinuousSyncPolicy)
#include "TestContinuousSyncPolicy.moc"
