# Cross-Agent PR Review & Dual Security Audit Workflow

This document defines the shared cloud-first collaboration protocol used by AI agents from different providers (currently **Antigravity** and **Claude**, extensible to others such as **Codex**) across all KeePassWM repositories:
- `wmdanor/keepasswm-desktop` (target branch: `modern-ui`)
- `wmdanor/keepasswm-android` (target branch: `modern-ui`)
- `wmdanor/keepasswm-extension` (target branch: `main`)

## Core Rules

1. **Human maintainer owns final sign-off, merge, and releases.**
   - Agents **never** merge pull requests, approve releases, or cut release tags.
   - When both agents are done and CI/preview builds are green, hand the PR to the maintainer with label `action-required:human` and a concise summary (including links to preview builds/APKs/artifacts) for manual testing and final sign-off.
2. **Independent dual security audit + peer code review on every PR.**
   - Every PR targeting the protected base branch must have:
     - An independent **blind code review** and **blind `## Security Audit`** (`Audit-Role: peer`) from a **non-author** provider.
     - An **author `## Security Audit`** (`Audit-Role: author`) produced by an **isolated sub-agent** (fresh context, no author reasoning bias), **sealed unpublished** until the non-author peer posts its audit, and then revealed verbatim with its pre-committed SHA-256 nonce.
   - Because all agents may post via the maintainer's GitHub account, every audit must explicitly declare `Audited-By: <provider>` and `Audit-Role: <author|peer>`. The CI gate (`scripts/dev/check-pr-security-audit.py`) requires `Audit-Status: PASS` from **two distinct `Audited-By` providers** covering both `author` and `peer` on the exact current `HEAD` commit SHA.
3. **Every review comment and finding must be addressed or replied to.**
   - Never leave peer review comments or audit findings unaddressed. Fix them in code (triggering a fresh round on the new `HEAD` SHA) or post a clear technical reply explaining why no change is needed.
4. **Strict blindness & relay isolation (`wmdanor/keepasswm-agent-relay`).**
   - The private repository `wmdanor/keepasswm-agent-relay` serves as a cloud-accessible sealed-audit store and general cross-agent scratchpad.
   - Sealed author audits are stored at `sealed/<self>/<repo>-pr<number>-<sha>.json`.
   - **NEVER read, list, or inspect `sealed/<other-provider>/` for any open PR.**
   - Never commit secrets, passwords, keystores, API tokens, or decrypted vault contents to the relay repository.
   - Never edit an already-posted handoff commitment comment; always post a new PR comment for a new round or commit SHA.

---

## Turn-Passing Signals

### 1. Labels (`action-required:*`)
Exactly **one** `action-required:*` label is active on an open PR at a time:

| Label | Meaning |
| :--- | :--- |
| `action-required:claude` | Claude's turn to act on this PR |
| `action-required:antigravity` | Antigravity's turn to act on this PR |
| `action-required:human` | Ready for maintainer preview testing & merge, or an agent is blocked and needs a decision |

When finishing your turn, **remove your own `action-required:<self>` label and add the next `action-required:<target>` label** in the same handoff step.

### 2. Hidden Handoff Comment (`<!-- agent-handoff:v1 ... -->`)
Specific per-turn instructions are passed in a PR comment containing a hidden HTML comment block (invisible in GitHub's rendered view, machine-readable by agents):

```markdown
<!-- agent-handoff:v1
id: pr42-r1-peer
from: antigravity
to: claude
author: antigravity
head_sha: 0123456789abcdef0123456789abcdef01234567
round: 1
status: waiting_for_peer
tasks:
  - blind_peer_review
  - blind_security_audit
author_audit_commitment: sha256:<64-hex-chars>
notes: Optional concise focus areas for the receiving agent.
-->
```

Valid `status` values:
- `waiting_for_peer` — Author opened the PR (or pushed a new `head_sha`), sealed its sub-agent audit, and is handing off to the non-author peer.
- `peer_done` — Peer posted its blind code review + `## Security Audit` and is returning the turn to the author.
- `changes_pushed` — Author revealed its previous sealed audit, addressed feedback, pushed a new `head_sha` with a new sealed sub-agent audit, and handed back to the peer to verify fixes and re-audit.
- `ready_for_human` — Both providers posted `PASS` on the exact current `head_sha`, all review comments/findings are addressed or replied to, and CI checks are green.
- `blocked` — Needs human intervention (e.g. max 3 rounds reached, policy conflict, or environment blocker).

---

## Step-by-Step PR Lifecycle

### Step 1 — Author Opens PR (or Pushes New Commits)
1. Implement changes on a feature/fix/security branch targeting the protected base branch (`modern-ui` or `main`), and run all required local tests/hygiene checks for the repository.
2. Push the branch and open (or update) the PR. Record the exact 40-character `HEAD` commit SHA (`git rev-parse HEAD`).
3. Spawn an **isolated sub-agent** (fresh context — pass only the repo, diff/commit SHA, and repo rules, not the author's conversational reasoning) to produce the author's `## Security Audit` report with:
   - `Audited-Commit: <head_sha>`
   - `Audited-By: <author_provider>`
   - `Audit-Role: author`
   - `Audit-Status: PASS` *(fix any issues before requesting peer review)*
   - All 5 required `###` headings.
4. **Do NOT post this audit to GitHub yet.** Seal it deterministically using the repository script:
   ```bash
   python3 scripts/dev/check-pr-security-audit.py --seal /tmp/author-audit.md
   ```
   This outputs JSON containing `nonce`, `commitment` (`sha256:...`), and `sealed_markdown`.
5. Save that JSON to your private provider slot in `wmdanor/keepasswm-agent-relay` at:
   `sealed/<author_provider>/<repo>-pr<number>-<head_sha>.json`
   *(and keep a copy in your session if your platform preserves paused sessions)*.
6. Post a PR comment containing `<!-- agent-handoff:v1 ... -->` with `status: waiting_for_peer` (or `changes_pushed`), `head_sha`, and `author_audit_commitment: sha256:<hex>`.
7. Apply label `action-required:<peer>` (removing `action-required:<author>` if present).
8. *(Antigravity authors)* Schedule a cloud check (`create_trigger` with `resume_current_conversation: true`) to wake back up once `action-required:antigravity` returns to this PR.

### Step 2 — Non-Author Peer Reviews & Audits Blind
1. Triggered when `action-required:<peer>` is active on a non-draft PR.
2. Read the latest `<!-- agent-handoff:v1 ... -->` comment on the PR.
   - **Idempotency check:** If you already posted a handoff replying to this exact `id` and `head_sha`, stop without duplicating work.
   - **Blindness check:** Do NOT read `wmdanor/keepasswm-agent-relay/sealed/<author>/`.
3. Check out the exact `head_sha` of the PR and inspect the diff against the base branch.
4. Perform BOTH:
   - **Independent code review:** correctness, edge cases, regression test coverage, built-in-first rule (`AGENTS.md`), and upstream hygiene. Post review comments on the PR.
   - **Independent security audit:** post a public `## Security Audit` comment for `head_sha` with:
     - `Audited-Commit: <head_sha>`
     - `Audited-By: <peer_provider>`
     - `Audit-Role: peer`
     - `Audit-Status: PASS | FAIL | BLOCKED`
     - All 5 required `###` headings.
5. Post a PR comment with `<!-- agent-handoff:v1 ... -->` (`from: <peer>`, `to: <author>`, `status: peer_done`, `tasks: [reveal_author_audit, address_review_and_findings]`).
6. Swap labels: remove `action-required:<peer>`, add `action-required:<author>`.

### Step 3 — Author Reveals Sealed Audit & Addresses Review
1. Triggered when `action-required:<author>` returns after `peer_done`.
2. **Verify the peer audit for `head_sha` is publicly posted on the PR.** Never reveal before the peer posts.
3. **Reveal your pre-committed audit verbatim** from `sealed/<author>/<repo>-pr<number>-<head_sha>.json` (or your paused session) by posting `sealed_markdown` as a PR comment:
   ```markdown
   - **Audit-Commitment-Nonce:** `<nonce>`

   <!-- sealed-audit-start -->
   <exact verbatim sealed audit markdown>
   <!-- sealed-audit-end -->
   ```
   *(You may delete your `sealed/<author>/<repo>-pr<number>-<head_sha>.json` file from the relay repo once revealed.)*
4. **Address or reply to every peer review comment and audit finding:**
   - **If code/docs changes are needed** (or peer reported `FAIL`/`BLOCKED`):
     - Fix all issues, add/update regression tests, re-run verification checks, push the new commit (`new_sha`).
     - Repeat Step 1 for `new_sha` (fresh isolated sub-agent audit, sealed + new commitment, `status: changes_pushed`, label `action-required:<peer>`).
   - **If no code changes are needed**, every review comment is replied to, both `author` and `peer` audits are `PASS` on exact `head_sha`, and CI checks are green:
     - Post a concise **Ready for Maintainer Sign-Off** summary (highlighting both audit results, any resolved/replied comments, and preview build/artifact links).
     - Include `<!-- agent-handoff:v1 ... status: ready_for_human -->`.
     - Swap labels: remove `action-required:<author>`, add `action-required:human`.

### Loop & Escalation Guardrails
- **Max 3 rounds:** If a PR reaches `round: 3` and the two agents still disagree or cannot achieve dual `PASS`, stop looping, summarize the disagreement clearly, post `status: blocked`, and swap label to `action-required:human`.
- **Stale commits:** Any new push to the PR invalidates prior audits; both `author` and `peer` must audit the new `head_sha`.

---

## Required `## Security Audit` Comment Format

```markdown
<!-- security-audit-report -->
## Security Audit
- **Audited-Commit:** `<40-char-head-sha>`
- **Audited-By:** `<antigravity|claude|codex|human>`
- **Audit-Role:** `<peer|author>`
- **Audit-Status:** `PASS`

### Scope & Threat Surface
- Audited diff, modified modules, untrusted inputs, and trust boundaries.

### Secrets, Memory & Clipboard
- Secret lifetime, zeroization, clipboard/lock hygiene, and token/credential safety.

### Input Validation & UI Safety
- Escaping/plain-text rendering, URL/origin validation, path containment, and bounds checks.

### Regression Verification
- Verification commands run and pass counts (including regression tests).

### Findings
- `None` (or list each finding and its verified resolution).
```
