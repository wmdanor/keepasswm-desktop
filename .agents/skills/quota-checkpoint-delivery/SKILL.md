---
name: quota-checkpoint-delivery
description: Plan and execute multi-step feature, bugfix, or refactor tasks in small, independently verifiable, git-committed checkpoints so work can stop cleanly at any time (e.g., quota limits or session boundaries) and resume in a new turn or conversation with minimal token overhead.
---

# Quota-Resumable Checkpoint Delivery

Deliver multi-step features, bugfixes, and refactors in small, self-contained, verified commits backed by a compact persistent checkpoint file so an abrupt quota cutoff or session switch loses zero work and costs minimal tokens to resume.

---

## When to Apply
- Any coding task spanning **3+ files**, **multiple logical milestones**, or **long test/build loops**.
- Any session where the user mentions quota constraints, interruptions, or multi-session continuity.
- Skip for trivial 1-file/few-line edits where checkpoint overhead exceeds the work itself.

---

## Core Operating Rules

1. **Always check for an existing checkpoint first (Phase 0).** On resume, read ONLY the checkpoint file + `git log -n 5 --oneline` + `git status --short`. Do not re-investigate completed slices.
2. **Keep checkpoint files outside git.** Store the ledger in `<artifact-dir>/checkpoints/<task-slug>.md` (or `/tmp/checkpoints/<task-slug>.md` if no artifact directory exists). Never commit scratch checkpoint files unless the user explicitly asks.
3. **Slice small and vertical/bottom-up.** Partition work upfront into 2–6 bounded **Slices** (typically 1–5 files, 1 clean commit each):
   - Core/data/model + unit tests first
   - UI/controller/wiring + integration tests next
   - Polish, edge cases, and docs last
4. **Never accumulate uncommitted multi-slice work.** Finish, verify, format, and commit each slice before starting the next.
5. **Park scope creep.** If you discover unrelated improvements or follow-up bugs while implementing a slice, record them under `Deferred / Follow-Ups` in the checkpoint file instead of derailing the active slice.

---

## Persistent Checkpoint File Format (`<task-slug>.md`)

```markdown
# Checkpoint: <Task Title>
- **Status:** IN_PROGRESS | PAUSED | COMPLETED
- **Branch:** <branch-name>
- **Base Commit:** <start-sha>
- **Last Verified Commit:** <latest-sha>
- **Next Slice:** Slice <N> — <short title>

## Slices
- [x] **Slice 1:** <title> (`<commit-sha>`) — Verified: <exact test command + pass summary>
- [~] **Slice 2:** <title> — Exact next step: <file:symbol + remaining change>
- [ ] **Slice 3:** <title> — Files: <expected files>, Tests: <expected tests>

## Key Decisions & Pitfalls
- <1-line architectural constraint or gotcha discovered so resumed turns don't repeat mistakes>

## Deferred / Follow-Ups
- <Non-blocking items discovered during work>
```

---

## Execution Loop

### Phase 0: Initialize or Resume
- **If checkpoint exists:** Read checkpoint + verify `git rev-parse HEAD` matches `Last Verified Commit` (and working tree state). Announce exact resume point and execute `Next Slice`.
- **If starting fresh:** Do only the minimal read-only research needed to define concrete Slices, create `<task-slug>.md`, and start Slice 1 immediately.

### Per-Slice Loop (Repeat for Each Slice)
1. **Implement** only the changes scoped to this slice.
2. **Build** affected targets cleanly (zero new warnings).
3. **Test** using the fastest relevant inner-loop suite (e.g., `./scripts/dev/test.sh quick` in KeePassWM desktop, or targeted unit/GUI tests in other repos).
4. **Format** only your modified lines (e.g., `./scripts/dev/format.sh` where available).
5. **Commit** cleanly on the active feature branch with a focused commit message.
6. **Update `<task-slug>.md`** immediately: mark slice `[x]` with commit SHA + test summary, record any pitfall learned, and set `Next Slice`.

### Clean Pause / Quota Cutoff Protocol
If pausing before completion:
- Never leave half-broken uncommitted edits. Either finish & commit the active small slice, or cleanly restore/stash and document exact next edits in `<task-slug>.md`.
- Set `Status: PAUSED` and give the user a brief 4-line handoff:
  - Completed slices + commit SHAs
  - Checkpoint file path
  - Remaining slices
  - Exact next step on resume

### Final Completion Gate
After the last slice commits:
1. Run the repository's full verification gate (e.g., `./scripts/dev/test.sh all`, line-scoped format check, and visual inspection if UI changed).
2. Confirm `git status --short` is clean.
3. Mark `<task-slug>.md` as `Status: COMPLETED`.
