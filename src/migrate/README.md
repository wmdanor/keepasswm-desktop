# `keepassxc-migrate` — Deterministic KeePassXC Migration CLI

`keepassxc-migrate` is a standalone command-line utility built directly on KeePassXC's core database, template, encryption, and validation implementation (`keepassxc_core`). It enables an external analyst or AI planning agent to inspect vault structure and custom-field frequencies **without accessing secrets**, generate explicit bulk migration plans, dry-run validate them, execute batches in a single encrypted pass, and verify integrity programmatically.

> **Important:** `keepassxc-migrate` has **no built-in AI/LLM integration** and **no automatic heuristics or semantic classification**. All transformations must be declared explicitly in a validated JSON migration plan.

---

## 1. Architecture & Core Invariants

1. **Direct Core Reuse:** Uses `Database`, `KeePass2Writer`, `VaultSession`, `Entry`, `EntryAttributes`, `EntryAttachments`, `AutoTypeAssociations`, `CustomData`, `Totp`, and `EntryPlaceholders` directly so every created or updated entry matches UI semantics.
2. **Entity Types Are Strictly Immutable:** KeePassXC never converts an entry from one entity type to another in place. Instead, `recreate_entry` performs a validated replacement and archival workflow:
   1. Materialize a built-in template if not already in the database (`VaultSession::materializeBuiltInTemplate`).
   2. Create a brand-new replacement entry in the original entry's group using `VaultSession::createEntry`, transferring mapped fields, unmapped fields, TOTP settings, attachments, icons, colors, override URL, expiry, Auto-Type associations, browser metadata, `CustomData`, and entry history.
   3. Re-validate all transferred data and metadata.
   4. Move the **untouched** original entry (retaining its exact original UUID, values, history, and attachments) into a root-level group named `/_Migration Archive/<mirrored folder hierarchy>`. Archive groups are configured with `searchingEnabled = Disable`, `autoTypeEnabled = Disable`, and `BrowserHideEntry = true`.
   5. Exclude archived entries, template definitions, and recycled entries from future `migration_eligible` candidates.
3. **Never Overwrite Source Databases or Checkpoints:** `apply` refuses to overwrite existing files or write back to the input path. It writes an encrypted KDBX to `<output>.tmp.<uuid>` (`0600`), reopens it from disk using the same key, verifies its fingerprint and whole-database `validate` invariants, and only then atomically publishes `<output>` (`0600`) and optionally writes `--report` (`0600`).
4. **High-Throughput Bulk Execution:**
   - Entire vault inventory (`scan`) and field frequency aggregation by entity type complete in **1 CLI invocation**.
   - Batch inspection (`inspect`) accepts any number of UUIDs (`--uuid`, `--uuids-file`, or `--all-candidates`) in **1 CLI invocation**.
   - Migration plans support hundreds of operations, top-level reusable `mapping_presets`, `"optional": true` mappings/renames, and multi-entry `entry_uuids` / `renames` lists executed in a **single decrypt -> apply -> encrypt** pass.

---

## 2. Build & Installation

From the repository root:

```bash
./scripts/dev/configure.sh
cmake --build build --target keepassxc-migrate -j"$(nproc)"
```

Run directly from the build tree (`./build/src/migrate/keepassxc-migrate`), or install normally via CMake (`cmake --install build`).

To run the migration test suite:

```bash
cmake --build build --target testmigration testvaultsession -j"$(nproc)"
./build/tests/testmigration
```

---

## 3. Security Model & Credential Handling

- **Master password flags are rejected on the command line:** Passing `-p`, `--password`, or `--password=<value>` terminates immediately with exit code `2` so secrets never enter process listings or shell history.
- **Supported unlock methods:**
  - Default interactive echo-off terminal prompt.
  - `--password-stdin` (reads a single line from `stdin` and scrubs the secret buffer in memory after constructing `PasswordKey`).
  - `-k, --key-file <path>` (combinable with password or `--no-password`).
  - `--no-password` (for key-file-only vaults).
  - `-q, --quiet` (suppresses interactive prompt messages on `stderr`).
- **Secret-free outputs:** `scan`, `inspect`, `templates`, `preview`, `apply`, and `validate` never emit field values, TOTP seeds, attachment bytes, or protected template defaults on `stdout`, `stderr`, or JSON reports.
- **Redacted mode (`--redacted`):** Available on `scan`, `inspect`, and `templates`. Deterministically pseudonymizes potentially sensitive structural identifiers into `Group_NNNN`, `/Group_NNNN/...`, `Entry_NNNN`, `CustomField_NNNN`, `Tag_NNNN`, and `Template_NNNN` while leaving standard field keys (`Title`, `UserName`, `Password`, `URL`, `Notes`), built-in template IDs/fields, and all UUIDs intact so plans remain correlated by UUID (note: real storage field names are required inside executable migration plans).
- **Restrictive permissions:** All generated `.kdbx` checkpoints and `-o` / `--report` JSON files are written atomically with `0600` (owner read/write only) on Unix systems.
- **No network access, no plaintext vault exports, and Git exclusions:** Non-fixture `*.kdbx`, `migration-runs/`, `migration-artifacts/`, and `*.migration-*.json` files are ignored by repository `.gitignore`.

---

## 4. Recommended Bulk AI-Assisted Migration Workflow

1. **Export template schemas once** (built-in definitions without unlocking, or with DB to include custom DB templates):
   ```bash
   keepassxc-migrate templates --builtin-only -o templates.json
   ```
2. **Inventory the vault in a single invocation** (use `--redacted` if sharing metadata externally):
   ```bash
   keepassxc-migrate scan source.kdbx --password-stdin -o inventory.json < pass.txt
   ```
   Use `custom_field_frequencies` (aggregated with `associated_entity_types`) and `entries` (`status == "candidate"`, `recreate_blockers`) to group hundreds of entries into uniform bulk operations.
3. **Batch-inspect ambiguous candidates in a single invocation** (if you need creation/modified timestamps, Auto-Type associations, URLs, custom placeholder details, or history counts):
   ```bash
   keepassxc-migrate inspect source.kdbx --password-stdin --uuids-file sample_uuids.json -o inspect.json < pass.txt
   # Or inspect every eligible candidate at once:
   keepassxc-migrate inspect source.kdbx --password-stdin --all-candidates -o inspect.json < pass.txt
   ```
4. **Author a batch migration plan (`plan.json`)** referencing `database.state_fingerprint` from `scan`, a unique `plan_id`, reusable `mapping_presets`, multi-entry `entry_uuids`, and explicit `rename_field`, `recreate_entry`, or `skip` operations.
5. **Dry-run verify the entire batch before touching any files:**
   ```bash
   keepassxc-migrate preview source.kdbx --password-stdin --plan plan.json -o preview.json < pass.txt
   ```
6. **Execute atomically to a new checkpoint KDBX:**
   ```bash
   keepassxc-migrate apply source.kdbx --password-stdin --plan plan.json -o batch1.kdbx --report report1.json < pass.txt
   ```
7. **Optionally verify independently** (`apply` already runs internal reopen + whole-DB validation before atomic rename):
   ```bash
   keepassxc-migrate validate --source source.kdbx --target batch1.kdbx --password-stdin --plan plan.json -o validate1.json < pass.txt
   ```
8. **Continue sequentially** using `batch1.kdbx` as the next input (running `scan` to obtain the new `state_fingerprint` and verify `already archived` entries are excluded from candidates).

---

## 5. CLI Reference & Exit Codes

### Exit Codes
- `0`: Success (valid inventory/templates/preview/apply/validate with zero blocking errors or violations).
- `1`: Validation/execution rejection (plan parse error, stale `source_fingerprint`, duplicate `plan_id`, field collision, blocker, missing inspected UUID, or post-migration validation failure). On `apply` exit `1`, no output `.kdbx` and no `--report` file are written.
- `2`: Usage/argument/I/O/unlock error (missing required flags, prohibited `--password`, file not found, existing output file overwrite refusal, wrong master key).

### Subcommands

| Command | Usage | Key Options |
| :--- | :--- | :--- |
| `scan` | `keepassxc-migrate scan [options] <database>` | `-o, --output <json>`, `--redacted`, auth flags |
| `inspect` | `keepassxc-migrate inspect [options] <database> [uuid...]` | `-u, --uuid <uuid>` (repeatable/CSV), `--uuids-file <path>`, `--all-candidates`, `-o, --output <json>`, `--redacted`, auth flags |
| `templates` | `keepassxc-migrate templates [options] [database]` | `--builtin-only`, `-o, --output <json>`, `--redacted`, auth flags |
| `preview` | `keepassxc-migrate preview [options] <database>` | `--plan <json>` (required), `-o, --output <json>`, auth flags |
| `apply` | `keepassxc-migrate apply [options] <database>` | `--plan <json>` (required), `-o, --output <new.kdbx>` (required), `--report <json>` (written only on commit), auth flags |
| `validate` | `keepassxc-migrate validate [options] [--source <src.kdbx> --target <dst.kdbx> \| <src.kdbx> <dst.kdbx>]` | `--plan <json>` (required), `-o, --output <json>`, auth flags |

---

## 6. JSON Formats (Self-Contained Specification for AI Agents)

Verified synthetic examples matching every command live in [`examples/`](examples/).

### 6.1 Inventory (`scan`) — [`examples/synthetic-inventory.json`](examples/synthetic-inventory.json)

Top-level fields:
- `schema_version` (`int`, currently `1`)
- `command`: `"scan"`
- `redacted`: `bool`
- `database`:
  - `name` (`string` or `"[REDACTED]"` if `--redacted`), `format_version` (`"3.1"`, `"4.0"`, etc.)
  - `state_fingerprint`: `"sha256:<64-lowercase-hex>"` deterministic hash over database metadata, groups, entries, attributes (values & protection), attachments, Auto-Type, user `CustomData` (excluding auto-generated `_LAST_MODIFIED` and `KPXC_RANDOM_SLUG`), and history at 1-second UTC resolution. Pass this exact value as `source_fingerprint` in your migration plan.
  - `file_sha256`: raw input file SHA-256 or `null`.
  - `default_username_configured` (`bool`), `recycle_bin_enabled` (`bool`), `recycle_bin_uuid`, `entry_templates_group_uuid`, `archive_group_uuid`, `applied_plan_ids` (`string[]` from metadata key `KeePassXC.Migration.AppliedPlans`).
- `summary`: counts for `total_groups`, `total_entries`, `candidate_entries`, `archived_entries`, `recycled_entries`, `template_definitions`, `distinct_custom_fields`, `entries_with_totp`, `entries_with_attachments`, `entries_with_history`, `entries_with_special_metadata`.
- `groups[]`: hierarchy with `uuid`, `parent_uuid`, `name`, `path`, `status` (`"root"`, `"active"`, `"archive"`, `"templates"`, `"recycled"`), `is_root`, `is_recycle_bin`, `is_recycled`, `is_templates_group`, `is_migration_archive`, `migration_eligible`, `direct_entry_count`, `child_group_uuids`.
- `entries[]`:
  - `uuid`, `group_uuid`, `group_path`, `title` (`null` + `title_protected: true` when Title is memory-protected in non-redacted mode)
  - `status`: `"candidate"`, `"archived"`, `"recycled"`, or `"template_definition"`
  - `migration_eligible` (`bool`, true iff `status == "candidate"`)
  - `recreate_blockers` (`string[]`): blockers preventing `recreate_entry` (see Section 7).
  - `entity_type`: `{ "kind": "login" | "template" | "template_definition" | "broken_template_link", "template_uuid": <uuid|null>, "template_uuid_hex": <32-hex|null>, "template_name": <string>, "is_template_definition": <bool> }`
  - `standard_fields`: object keyed by `Title`, `UserName`, `Password`, `URL`, `Notes`, each `{ "populated": bool, "protected": bool }`.
  - `custom_fields[]`: ordered list of user custom fields `{ "name", "protected", "populated", "from_template", "can_rename", "field_type" }`. Reserved `_etm_*`, TOTP, passkey, `_EXEC_CMD`, and `KP2A_URL*` attributes are omitted from renameable user custom fields.
  - `presence`: `{ "has_attachments", "attachment_count", "has_history", "history_count", "has_totp", "totp_valid", "has_passkey", "has_ssh_agent", "inbound_reference_count", "has_outbound_references", "has_special_metadata", "special_metadata_flags" }`.
  - `tags` (`string[]`).
- `custom_field_frequencies[]`: sorted descending by total occurrences:
  - `name`, `count`, `candidate_count`, `populated_count`, `empty_count`, `protected_count`, `unprotected_count`, `from_template_count`, `can_rename_count`, `status_counts`, and **`associated_entity_types[]`** (`{ "entity_kind", "template_uuid", "template_name", "count", "candidate_count" }`).

### 6.2 Batch Inspection (`inspect`) — [`examples/synthetic-inspect.json`](examples/synthetic-inspect.json)

Top-level fields: `schema_version`, `command` (`"inspect"`), `redacted`, `state_fingerprint`, `requested_count`, `inspected_count`, `invalid_uuids[]`, `missing_uuids[]`, `entries[]`.

Each object in `entries[]` expands upon `scan` without revealing values:
- `uuid`, `group_uuid`, `group_path`, `title`, `status`, `migration_eligible`, `recreate_blockers[]`, `entity_type`.
- `standard_fields` (`populated`, `protected`, `value_length`, `is_multiline`, `is_reference`, `from_template`, optional `custom_placeholders[]`).
- `custom_fields[]` (`name`, `display_label`, `populated`, `protected`, `value_length`, `is_multiline`, `is_reference`, `field_type`, `from_template`, `template_position`, `can_rename`, optional `custom_placeholders[]`).
- `template_unpopulated_fields[]`: schema fields defined by the entry's current template that do not yet exist as stored attributes on the entry.
- `totp` (`configured`, `valid`, `format`, `digits`, `step_seconds`, `algorithm`, `custom_parameters`, `storage_keys[]`).
- `attachments[]` (`name`, `size_bytes`, `sha256`, `is_ssh_agent_settings`), `history_count`, `history[]` (`index`, `last_modified_utc`, `size_bytes`, `attribute_count`, `attachment_count`).
- `auto_type` (`enabled`, `group_enabled`, `obfuscation`, `has_custom_default_sequence`, `default_sequence_custom_placeholders[]`, `associations[]`), `browser` (`hide_entry`, `skip_auto_submit`, `only_http_auth`, `not_http_auth`, `additional_url_count`).
- `creation_time_utc`, `last_modified_utc`, `expires`, `expiry_time_utc`, `icon_number`, `icon_uuid`, `has_custom_colors`, `has_override_url`, `exclude_from_reports`, `tags[]`, `custom_data_keys[]`, `reserved_attributes[]`, `references` (`inbound_reference_count`, `has_outbound_references`, `outbound_target_uuids[]`).

### 6.3 Templates Schema (`templates`) — [`examples/synthetic-templates.json`](examples/synthetic-templates.json)

Self-describing template and storage contract:
- `builtin_only`, `redacted`, `state_fingerprint` (present when opened against a DB).
- `entity_model`: documents immutable entity types (`login` vs `_etm_template_uuid`-linked `template`) and replacement + `/_Migration Archive/<folder>` workflow.
- `standard_storage_fields[]`: `Title`, `UserName`, `Password`, `URL`, `Notes` with DB memory protection defaults.
- `supported_field_types[]`: `Inline`, `Protected Inline`, `Multiline`, `Protected Multiline`, `Inline URL`, `Date Time`, and `Divider` (`writable: false`).
- `required_metadata`: `_etm_template` (`"1"`), `_etm_template_uuid` (uppercase 32-hex UUID), `_etm_title_`, `_etm_position_`, `_etm_type_`, `KeePassXC.CustomFieldOrder`, `_Migration Archive`, `KeePassXC.Migration.AppliedPlans`.
- `reserved_fields`:
  - `standard_fields_cannot_rename`: `["Title", "UserName", "Password", "URL", "Notes"]`
  - `reserved_attribute_prefixes`: `["_etm_", "KPEX_PASSKEY", "KPXC_PASSKEY", "KP2A_URL"]`
  - `reserved_exact_attribute_keys`: `["otp", "TOTP Seed", "TOTP Settings", "TimeOtp-Secret-Base32", "TimeOtp-Algorithm", "TimeOtp-Length", "TimeOtp-Period", "_EXEC_CMD", "KPEX_PASSKEY"]`
  - `reserved_attachment_keys`: `["KeeAgent.settings"]`
- `templates[]`: built-in and database template definitions (`id`, `target_template_uuid`, `template_uuid`, `template_uuid_hex`, optional `builtin_alias`, `name`, `is_builtin`, `materialized_in_database`, `icon_number`, `icon_uuid`, `fields[]` with `key`, `label`, `field_type`, `position`, `is_standard_field`, `is_custom_field`, `is_divider`, `protected_required`, `writable`, `has_default_value`, `default_value`, `default_value_redacted`).

Built-in templates available in KeePassXC (use `"target_template_uuid": "builtin:..."`, or the materialized DB template UUID if already materialized):

| `target_template_uuid` | Name | Field Keys (`protected_required`) |
| :--- | :--- | :--- |
| `builtin:credit-card` | Credit Card | `Cardholder`, `Card Number`, `Expiration Date`, `CVV` *(protected)*, `PIN` *(protected)*, `Issuer` |
| `builtin:bank-account` | Bank Account | `Bank Name`, `Account Holder`, `Account Number` *(protected)*, `Routing / Sort Code`, `IBAN`, `SWIFT / BIC`, `PIN` *(protected)* |
| `builtin:secure-note` | Secure Note | `Notes` *(standard)* |
| `builtin:wifi` | Wi-Fi Network | `SSID`, `Password` *(standard, protected)*, `Security` |
| `builtin:identity` | Identity | `Full Name`, `Email`, `Phone`, `Address`, `ID Number` *(protected)* |

### 6.4 Migration Plan Format (`plan.json`) — [`examples/synthetic-plan.json`](examples/synthetic-plan.json)

Strict allowlist parser — any unexpected property (such as `"value"`) or unsupported `"op"` is rejected before execution.

Top-level object:
```json
{
  "schema_version": 1,
  "plan_id": "batch-001",
  "description": "Optional batch summary",
  "source_fingerprint": "sha256:<exact 64-char hex from scan>",
  "mapping_presets": {
    "preset_name": {
      "target_template_uuid": "builtin:credit-card",
      "description": "Optional preset description",
      "field_mappings": [
        { "source": "1p_hex_num", "destination": "Card Number" },
        { "source": "1p_optional", "destination": "Issuer", "optional": true }
      ]
    }
  },
  "operations": [ ... ]
}
```
Rules:
- `plan_id`: must match `^[A-Za-z0-9._:-]{1,128}$` and must not appear in the database's `KeePassXC.Migration.AppliedPlans` history.
- `source_fingerprint`: must match `scan.database.state_fingerprint` exactly (rejects stale plans).
- **Entry targeting in any operation:** specify **either** `"entry_uuid": "<uuid>"` **or** `"entry_uuids": ["<uuid1>", "<uuid2>", ...]`.
- **Conflict rule:** An entry may appear in multiple `rename_field` operations in the same plan (evaluated sequentially), **or** in at most one `recreate_entry` or `skip` operation. Mixing `recreate_entry`/`skip` with any other operation on the same entry is rejected.

Supported operation types (`op`):
1. **`rename_field`**:
   - Allowed keys: `op`, `entry_uuid` | `entry_uuids`, and either (`from_field`, `to_field`, optional `optional`: `bool`) **or** `renames`: `[{ "from_field": ..., "to_field": ..., "optional": bool }]`.
   - Preserves exact value and `isProtected` flag; updates `KeePassXC.CustomFieldOrder` if present.
   - Rejects standard fields, `_etm_*`/reserved fields, divider collisions, existing attribute collisions, missing required `from_field` (unless `"optional": true`), and breaking `{S:<field>}` custom placeholders. Entity type remains unchanged.
2. **`recreate_entry`**:
   - Allowed keys: `op`, `entry_uuid` | `entry_uuids`, `target_template_uuid` (required unless supplied by `mapping_preset`), `mapping_preset`, `field_mappings` (`[{ "source": ..., "destination": ..., "optional": bool }]`). When both `mapping_preset` and `field_mappings` are supplied, they are merged and checked for duplicate `source` or `destination` keys.
   - Moves mapped source fields to destinations, preserves all unmapped populated standard & user custom fields (without overwriting populated destination fields or injecting `metadata.defaultUserName` into empty `UserName`), enforces protection upgrades (`srcProt || targetDefaultProt`) while rejecting protection downgrades (`srcProt && !dstProt`), applies non-empty template default values for unpopulated target fields, and preserves TOTP, attachments, tags, colors, icons, expiry, Auto-Type, browser settings, `CustomData`, and entry history.
   - Moves the untouched original entry to `/_Migration Archive/<original folder path>`.
3. **`skip`**:
   - Allowed keys: `op`, `entry_uuid` | `entry_uuids`, optional `reason` (`string`).

### 6.5 Preview, Execution Report, and Validation Outputs

- **`preview`** ([`examples/synthetic-preview.json`](examples/synthetic-preview.json)): `{ command: "preview", dry_run: true, valid, plan_id, input_fingerprint, projected_output_fingerprint, summary, errors[], warnings[], uuid_mappings[], operations[], validation }`. Always leaves files untouched and runs whole-DB validation in memory when `errors` is empty.
- **`apply`** ([`examples/synthetic-execution-report.json`](examples/synthetic-execution-report.json)): `{ command: "apply", committed: true, output_file_written: true, plan_id, source_database, output_database, input_fingerprint, output_fingerprint, input_file_sha256, output_file_sha256, archive_root_group: "_Migration Archive", summary, uuid_mappings[], operations[], validation, warnings[] }`.
- **`validate`** ([`examples/synthetic-validation.json`](examples/synthetic-validation.json)): `{ command: "validate", valid, plan_id, source_fingerprint, target_fingerprint, source_file_sha256, target_file_sha256, source_entry_count, target_entry_count, validated_recreate_mappings[], violation_count, violations[] }`. Verifies database metadata, groups, deleted-objects immutability, exact original preservation in `/_Migration Archive/...`, exact attribute/protection/metadata/history equality on replacements and renames, untouched equality on skipped/unreferenced entries, and zero unauthorized entries/groups.

---

## 7. Known Limitations

- **Entries blocked from `recreate_entry`** (reported in `scan.entries[].recreate_blockers` and rejected if targeted by `recreate_entry`; use `rename_field` or `skip` instead):
  - Passkey entries (`passkey_integration_not_migratable` — contains `KPEX_PASSKEY*` / `KPXC_PASSKEY*` attributes).
  - SSH agent entries (`ssh_agent_integration_not_migratable` — contains `KeeAgent.settings` attachment).
  - Entries targeted by `{REF:...@I:<UUID>}` from other entries (`inbound_field_references`) — UUID replacement would break incoming references unless handled separately.
  - Entries containing `{REF:...}` outbound references (`outbound_field_references`).
- **Broken custom attribute placeholders:** Both `rename_field` and `recreate_entry` reject removing or renaming a custom field that is referenced by an `{S:<field>}` placeholder inside the entry's attributes, override URL, or Auto-Type sequences (`placeholder_reference_broken`).
- **Scope restrictions:** Arbitrary value editing, deleting entries/fields, merging entries, and in-place entity type conversion are intentionally unsupported.
- **Same composite key on `validate`:** The `validate` command unlocks both `--source` and `--target` using the same provided key arguments (password/key-file). Changing database master credentials between source and target is outside migration batch scope.
- **No `entry` value filtering on rename:** `rename_field` moves one attribute key to another on eligible entries; splitting one field value into multiple fields requires explicit manual review rather than automated transformation.
