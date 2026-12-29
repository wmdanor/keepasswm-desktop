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

#ifndef KEEPASSWM_MERGE_SHADOW_CHECK_H
#define KEEPASSWM_MERGE_SHADOW_CHECK_H

#include "core/KeepasswmCore.h"

#include <QJsonObject>
#include <QList>
#include <QMap>
#include <QSet>
#include <QString>
#include <QStringList>
#include <QtGlobal>

class Database;

namespace MergeShadowCheck
{
    inline constexpr int MaxRecentDiffs = 20;
    // Skip shadow hashing when total raw pre-merge attachment bytes exceed this cap to avoid blocking the GUI thread.
    inline constexpr quint64 MaxTotalAttachmentBytes = 8ULL * 1024ULL * 1024ULL;

    enum class SyncMode
    {
        Auto,
        KeepNewer,
        Synchronize
    };

    // Non-sensitive mismatch category keys (fixed allowlist persisted locally; never IDs, titles, or digests).
    inline constexpr const char* CategoryCoreError = "core_error";
    inline constexpr const char* CategoryLimitsMismatch = "limits_mismatch";
    inline constexpr const char* CategoryWinnerMismatch = "winner_mismatch";
    inline constexpr const char* CategoryHistoryMismatch = "history_mismatch";
    inline constexpr const char* CategoryDeletionMismatch = "deletion_mismatch";
    inline constexpr const char* CategoryChangesMismatch = "changes_mismatch";

    struct HistoryLimits
    {
        qint64 maxItems = -1;
        qint64 maxSize = -1;

        bool operator==(const HistoryLimits& other) const
        {
            return maxItems == other.maxItems && maxSize == other.maxSize;
        }
        bool operator!=(const HistoryLimits& other) const
        {
            return !(*this == other);
        }
    };

    struct RevisionMeta
    {
        qint64 time = 0;
        QString digestHex;
        quint64 size = 0;

        bool operator==(const RevisionMeta& other) const
        {
            return time == other.time && digestHex == other.digestHex && size == other.size;
        }
        bool operator!=(const RevisionMeta& other) const
        {
            return !(*this == other);
        }
    };

    struct SideEntryMeta
    {
        RevisionMeta current;
        QList<RevisionMeta> history;
    };

    struct PreMergeSnapshot
    {
        HistoryLimits localLimits;
        HistoryLimits remoteLimits;
        QMap<QString, SideEntryMeta> localEntries;
        QMap<QString, SideEntryMeta> remoteEntries;
        QMap<QString, qint64> localDeleted;
        QMap<QString, qint64> remoteDeleted;
        QSet<QString> liveGroupIds;
        // True when both sync passes run in Group::Synchronize; false when running in Group::KeepNewer.
        bool synchronizeMode = true;
        // True when capture was skipped (e.g. attachment size cap exceeded).
        bool skipped = false;
        bool valid = false;
    };

    struct SourceRef
    {
        bool isLocal = true;
        bool isCurrent = true;
        quint32 historyIndex = 0;
    };

    struct PlannedRevision
    {
        SourceRef source;
        qint64 time = 0;
        QString digestHex;
        quint64 size = 0;
    };

    struct PlannedEntry
    {
        QString id;
        PlannedRevision current;
        QList<PlannedRevision> history;
    };

    struct MergePlanResult
    {
        KeepasswmCore::Status status = KeepasswmCore::Status::InternalError;
        HistoryLimits effectiveLimits;
        QList<PlannedEntry> entries;
        QMap<QString, qint64> deleted;
        bool localChanged = false;
        bool remoteChanged = false;
        quint64 losingEditsTrimmed = 0;
        qint64 rustElapsedUs = 0;

        [[nodiscard]] bool ok() const
        {
            return status == KeepasswmCore::Status::Ok;
        }
    };

    struct ShadowComparisonResult
    {
        bool matched = false;
        bool coreError = false;
        bool skipped = false;
        bool planChanged = false;
        quint64 losingEditsTrimmed = 0;
        QMap<QString, quint64> categoryCounts;
        qint64 rustElapsedUs = 0;
    };

    struct RecentDiffRecord
    {
        quint64 seq = 0;
        QMap<QString, quint64> categories;
    };

    struct Stats
    {
        quint64 syncsChecked = 0;
        quint64 differences = 0;
        quint64 losingEditsTrimmed = 0;
        QMap<QString, quint64> categoryCounts;
        QList<RecentDiffRecord> recentDiffs;
    };

    /**
     * Extracts metadata-only pre-merge state from (localDb, remoteDb) for Rust merge.plan v1.
     * Never copies titles, usernames, passwords, notes, URLs, or attachments — only opaque
     * entry UUIDs, UTC whole-second timestamps, canonical kpwm-entry-digest-v1 digests,
     * canonical kpwm-entry-size-v1 byte sizes, normalized history limits, and entry tombstones.
     *
     * In Group::KeepNewer mode, only both-sides-live entries and history limits are captured
     * because C++ Merger skips mergeDeletions() and normalizeTargetOnlyHistories().
     * In Group::Synchronize mode, same-side live+tombstone contradictions are resolved per Rule 7
     * before calling Rust merge.plan. Skips hashing when total attachment bytes exceed the cap.
     */
    PreMergeSnapshot capturePreMerge(const Database* localDb,
                                     const Database* remoteDb,
                                     SyncMode mode = SyncMode::Auto,
                                     quint64 maxTotalAttachmentBytes = MaxTotalAttachmentBytes);

    /**
     * Serializes a merge.plan v1 input object for the given sorted subset of IDs.
     */
    QJsonObject buildMergePlanInput(const PreMergeSnapshot& pre, const QStringList& sortedIds);

    /**
     * Invokes Rust keepasswm_core merge.plan (v1) with automatic Section 7 batching if the
     * serialized payload exceeds KPWM_MAX_INPUT_BYTES, and performs strict Host App Verification
     * on every response batch (accounting for every ID and validating every source reference).
     */
    MergePlanResult planMerge(const PreMergeSnapshot& pre, size_t maxRequestBytes = KeepasswmCore::MaxInputBytes);

    /**
     * Runs Rust merge.plan (v1) in read-only shadow mode and compares its verified plan against
     * the post-merge C++ database(s). Never modifies any database or logs sensitive identifiers.
     */
    ShadowComparisonResult
    runShadowCheck(const PreMergeSnapshot& pre, const Database* postLocal, const Database* postRemote = nullptr);

    /**
     * Returns true when a completed sync shadow check should be persisted in stats.
     * Pure identical-file no-op checks (no C++ Merger changes and no Rust plan changes) are
     * skipped to match Android's FilesInSync behavior, while real sync merges and any
     * mismatch/core error are always recorded.
     */
    bool shouldRecordSyncResult(const ShadowComparisonResult& result, bool mergerChanged);

    /**
     * Local-only persistence in keepassxc-local.ini (never written to .kdbx).
     * Stores only non-sensitive integer counters and allowlisted category counts.
     */
    Stats loadStats();
    void recordSyncResult(const ShadowComparisonResult& result);
    void clearStats();

    QString formatMergeCheckLine(const Stats& stats);
    QString formatTrimmedEditsLine(quint64 losingEditsTrimmed);
} // namespace MergeShadowCheck

#endif // KEEPASSWM_MERGE_SHADOW_CHECK_H
