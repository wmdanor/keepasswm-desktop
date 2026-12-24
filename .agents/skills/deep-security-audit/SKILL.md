---
name: deep-security-audit
description: Conduct a deep, general-purpose, quota-interruptible security audit of any codebase (native C/C++/Rust/Qt desktop apps, password managers, web backends/APIs, frontends, CLIs, or infrastructure). Uses frequent persistent checkpoints and produces an incrementally updated, evidence-backed Markdown security report that can pause and resume cleanly across quota resets or sessions.
---
# Deep Security Audit (Checkpoint-Driven & Quota-Interruptible)

Perform a rigorous, evidence-based security review of any target codebase while persisting progress and findings after **every** phase and small audit unit so work can pause at any time (e.g., quota limits) and resume in a later turn or conversation with minimal token overhead.

---

## Core Operating Rules

1. **Always check for a checkpoint first (Phase 0).** Never re-audit completed units on resume.
2. **Persist incrementally.** Update BOTH `checkpoint.md` and `report.md` after *every* completed phase or Audit Unit (3–6 related files or one security sub-domain). Do not wait until the end to write findings.
3. **Zero hallucinated findings.** Every finding must cite exact verified `file:line` locations observed directly in code. If something looks suspicious but cannot be confirmed within current scope/budget, log it as `NEEDS_VERIFICATION` in `checkpoint.md` rather than guessing.
4. **Stay read-only on target source code.** Never modify repository files during an audit (and never leave untracked audit scratch files committed to git). Store checkpoints and reports in the conversation artifact directory (`<artifact-dir>/security-audit/<audit-id>/`) or a user-specified external path (e.g., `/tmp/security-audit/<audit-id>/`).
5. **Quota & token hygiene.**
   - Use targeted searches (`rg`, symbol lookups) to locate sinks and entry points before opening full files.
   - Read bounded line ranges for large files instead of dumping entire files into context.
   - Keep code excerpts in `report.md` short (3–8 lines max) alongside exact `file:line-range` links.
   - If the user indicates low quota or asks to pause, immediately flush the current unit to `checkpoint.md` + `report.md` and stop cleanly with a resume summary.

---

## Persistent Files Layout

Create `<audit-dir>/` containing two living files:

1. **`checkpoint.md`** — Compact machine- & human-readable resume ledger:
   - Header metadata: `audit_id`, `repo_path`, `git_commit`, `stack`, `scope`, `status` (`IN_PROGRESS` | `PAUSED` | `COMPLETED`), `last_updated`, `next_action`.
   - Ordered checklist of Phases and concrete Audit Units (`[x]` done, `[~]` in progress with exact next file/line, `[ ]` pending).
   - Compact Findings Index (`SEC-001` .. `SEC-NNN`: severity, file, 1-line title) so resuming sessions avoid duplicating findings without re-reading the whole report.
   - `NEEDS_VERIFICATION` queue and Open Questions.
2. **`report.md`** — The deliverable security audit report, updated live after every checkpoint:
   - Executive Summary & Risk Distribution table (refreshed as findings are added).
   - Scope, Methodology & Coverage (exact commit SHA, audited units, any out-of-scope/skipped areas).
   - Threat Model, Assets & Trust Boundaries.
   - Findings Summary Table (ID, Severity, Confidence, CWE, Component, Title).
   - Detailed Findings (grouped High -> Low).
   - Verified Positive Controls (defenses confirmed present in code).
   - Prioritized Remediation Roadmap (Quick Wins vs Architectural Fixes).

---

## Execution Phases

### Phase 0: Initialize or Resume
1. Check if `<audit-dir>/checkpoint.md` already exists.
   - **If resuming:** Read ONLY `checkpoint.md` (and only the Findings Summary section of `report.md` if needed). Verify `git rev-parse HEAD` matches the recorded commit (note drift if commits changed). Announce the exact resume point and jump directly to `next_action`.
   - **If starting fresh:** Record repo path, current commit SHA, detected languages/frameworks/build system, and security profile (e.g., password manager, web API, desktop GUI, library, CLI). Partition the codebase into small **Audit Units** (3–6 related files or one logical subsystem per unit, prioritized by risk). Initialize `checkpoint.md` and skeleton `report.md`. **Save checkpoint.**

### Phase 1: Threat Model & Attack Surface Inventory
- Map critical assets (keys, passwords, tokens, PII, session state, integrity-critical configs).
- Map all untrusted input surfaces (network endpoints, files/formats, IPC/sockets, CLI args, environment variables, clipboard, URLs, UI-rendered user/vault data, third-party templates/plugins/webhooks).
- Identify privilege boundaries, OS/platform integrations, and core security invariants (e.g., fail-closed auth, auto-lock guarantees, tenant isolation, memory zeroization).
- Write the Threat Model & Attack Surface section into `report.md`. **Update `checkpoint.md`.**

### Phase 2: Secrets, Cryptography & Sensitive Data Lifecycle
*(Checkpoint after each sub-unit)*
- **Secrets management:** Hardcoded keys/credentials/tokens, insecure defaults, accidental logging, crash dumps, debug endpoints, or error messages leaking secrets.
- **Cryptography:** Weak ciphers/hashes/KDFs, improper IV/nonce reuse, unauthenticated encryption, non-constant-time secret comparisons, weak PRNGs (`rand()`, `Math.random()`, non-CSPRNG) for security tokens/keys/passwords.
- **Sensitive data lifetime:** Plaintext secrets retained in heap/UI widgets/swap/temp files after lock/logout/close; clipboard auto-clear bypasses; screen-capture/screenshot exposure on sensitive views or secondary dialogs; unencrypted local caches or backups.

### Phase 3: Input Validation, Parsing, Injection & Memory Safety
*(Checkpoint after each sub-unit)*
- **Memory & type safety (C/C++/unsafe Rust/native):** Buffer/bounds errors, use-after-free, dangling pointers (including UI widget lifetimes across re-entrant callbacks/dialogs), integer overflow/narrowing, uninitialized reads, format strings.
- **Injection & rendering:** OS command injection, SQL/NoSQL/LDAP injection, XSS/CSRF, template injection, deserialization, path traversal / zip-slip, SSRF, ReDoS.
- **GUI & desktop rendering sinks:** Unintended rich-text/HTML interpretation in labels or viewers (e.g., Qt `QLabel`/`QTextBrowser` auto-detecting HTML or external resources), unsafe URL/URI launching (`file://`, custom OS handlers, shell-open without scheme allowlisting), drag-and-drop / paste injection.

### Phase 4: Authentication, Authorization, Session & State Invariants
*(Checkpoint after each sub-unit)*
- Auth bypasses, weak session/token handling, missing authorization checks (IDOR / privilege escalation), brute-force / rate-limit gaps, weak MFA/TOTP/hardware-key validation.
- **Desktop / vault state invariants:** Auto-lock triggers (idle, screen lock, OS suspend, minimize/hide), behavior when modal dialogs or editors remain open during lock, single-instance IPC authentication/command handling, UI spoofing / focus stealing / clickjacking.

### Phase 5: Concurrency, File I/O, Persistence & IPC
*(Checkpoint after each sub-unit)*
- File permissions on created secrets/configs/sockets (world-readable vs `0600`), predictable temp file paths, symlink/TOCTOU races.
- Atomic write & crash-safety (risk of truncating/corrupting vaults or configs on power loss or concurrent access).
- Race conditions, deadlocks, and re-entrant event-loop hazards (e.g., nested `exec()` loops mutating state or tearing down objects mid-callback).

### Phase 6: Dependencies, Build Hardening & Supply Chain
*(Checkpoint)*
- Compiler/linker hardening flags (PIE/ASLR, stack protector, `FORTIFY_SOURCE`, RELRO, warnings-as-errors where applicable), debug/test backdoors compiled into release builds.
- Dynamic library / plugin / script loading, untrusted search paths (`RPATH`, `LD_LIBRARY_PATH`, DLL hijacking).
- Dependency hygiene (lockfiles, pinned versions, vendored native libs, high-risk transitive dependencies, CI/CD secret exposure).

### Phase 7: Non-Destructive Static & Automated Checks
*(Checkpoint)*
- Run lightweight read-only sink sweeps (`rg` for dangerous APIs relevant to the stack), check compiler warnings if a build already exists, and run existing security-relevant unit tests if inexpensive.
- Record exact commands run and outcomes in `report.md`. Never alter repo state.

### Phase 8: Final Synthesis & Verification Pass
- Deduplicate findings and re-verify every `Critical`/`High` finding directly against source lines.
- Ensure every finding follows the mandatory **Finding Template** below.
- Refresh the Executive Summary, Severity Counts, Positive Controls, and Prioritized Remediation Roadmap in `report.md`.
- Mark `checkpoint.md` status as `COMPLETED` and report the exact paths to `report.md` and `checkpoint.md`.

---

## Mandatory Finding Template

```markdown
### [SEC-001] Short, Specific Vulnerability Title
- **Severity:** Critical | High | Medium | Low | Informational
- **Confidence:** High | Medium | Low
- **Category / CWE:** e.g., CWE-79 (Improper Neutralization) / CWE-316 (Cleartext Storage in Memory)
- **Location:** `path/to/file.ext:L42-L58` (`SymbolName`)
- **Evidence:**
  ```<lang>
  // Minimal 3-8 line verified snippet
  ```
- **Attack / Failure Scenario:** Concrete step-by-step path by which an attacker or untrusted input triggers impact.
- **Impact:** Exact confidentiality, integrity, or availability consequence.
- **Recommended Fix:** Minimal, idiomatic remediation aligned with the codebase's existing architecture/helpers.
- **Verification:** Specific unit test, regression check, or reproduction step to confirm the fix.
```

---

## Severity Rubric
- **Critical:** Direct secret/key exfiltration, arbitrary code execution, auth/vault bypass, or cryptographic failure with realistic exploitability.
- **High:** Significant privilege escalation, secret persistence/leak across lock boundary, unsafe URI/command execution, injection, or memory corruption under reachable inputs.
- **Medium:** Defense-in-depth gap, conditional leak (e.g., clipboard/screen-capture/dialog not cleared on edge-case lock), weak hardening, or partial bypass requiring user interaction.
- **Low:** Minor exposure, missing best-practice guard, theoretical edge case with low impact.
- **Informational:** Architecture observation, hardening suggestion, or verified residual risk.

---

## Clean Pause / Resume Handoff Format

Whenever pausing before `COMPLETED`:
1. Flush current unit findings to `report.md`.
2. Update `checkpoint.md` with exact `next_action` (phase, unit name, file path).
3. Tell the user briefly:
   - Completed units this session & findings count by severity
   - Exact paths to `checkpoint.md` and `report.md`
   - Exact next unit that will run on resume

---

## Publishing a Transparent PR Security Audit on GitHub (`modern-ui`)

When auditing a Pull Request targeting `modern-ui`, follow [`docs/CROSS_AGENT_WORKFLOW.md`](../../../docs/CROSS_AGENT_WORKFLOW.md) and post from an authorized maintainer account (`OWNER`, `MEMBER`, or `COLLABORATOR`) using this exact machine-verified structure checked by `scripts/dev/check-pr-security-audit.py` (author audits are sealed unpublished via `--seal` until the independent peer posts):

```markdown
<!-- security-audit-report -->
## Security Audit
- **Audited-Commit:** `<40-char-head-sha>`
- **Audited-By:** `<antigravity|claude|codex|human>`
- **Audit-Role:** `<peer|author>`
- **Audit-Status:** `PASS`

### Scope & Threat Surface
- Summary of audited diff and trust boundaries.

### Secrets, Memory & Clipboard
- Secret lifetime, lock clearing, zeroization, and anti-screen-capture verification.

### Input Validation & UI Safety
- Escaping (`Qt::PlainText`), scheme allowlists, path containment, bounds/state checks.

### Regression Verification
- Exact commands and pass counts (`format.sh --check`, `security-hygiene.sh`, `test.sh all`).

### Findings
- `None` (only High/Medium findings block; Low findings get a fix or short reply).
```
