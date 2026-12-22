---
name: gui-visual-ux-audit
description: Visually and programmatically audit the KeePassWM GUI (src/gui2/) across Light and Dark themes and varying viewport sizes under headless Xvfb. Catches horizontal scrollbars, unwrapped long secrets/values, clipped text, low contrast, broken QSS/palette tokens, Phantom style QMenu header regressions, and keyboard/focus issues.
---

# Modern GUI Visual & UX Quality Audit (`src/gui2/`)

Verify visual polish, theme parity, layout resilience, and keyboard ergonomics across KeePassXC's Modern Qt Widgets frontend (`src/gui2/`) using headless Xvfb screenshot captures and targeted widget/QSS checks.

---

## When to Apply
- Automatically after **any** layout, widget, icon, QSS, or theme-token change in `src/gui2/` or `BaseStyle`.
- When diagnosing visual bugs (horizontal scrollbars, text clipping, wrapping failures, contrast defects, misaligned cards/badges, or keyboard focus traps).

---

## Step 1: Build & Capture Light + Dark Headless Screenshots

Run the built-in headless capture harness (compiles `scripts/dev/capture_modern_demo.cpp` against the active build and renders Light and Dark scenes under Xvfb `1280x800x24`):

```bash
./scripts/dev/capture-modern.sh /tmp/modern-visual-audit
```

Expected outputs in `/tmp/modern-visual-audit/`:
- `modern_01_unlock.png` (unlock screen, recent databases, key file / YubiKey controls)
- `modern_02_vault_light.png` (3-pane vault, Light theme)
- `modern_03_revealed_secrets.png` (long revealed password/secrets wrapping check)
- `modern_04_in_pane_edit.png` (in-pane entry editor, custom fields, history/attachments)
- `modern_05_new_entry_generator.png` (new entry + inline password generator drawer)
- `modern_06_standalone_generator.png` (standalone password generator dialog)
- `modern_07_vault_dark.png` (3-pane vault, Dark theme)
- `modern_08_edit_dark.png` (in-pane editor, Dark theme)
- `modern_09_settings_dark.png` (bridged Classic Settings dialog under Dark theme)
- `modern_10_theme_menu_dark.png` (Theme/Interface menu with section headers)

*If your change introduces a new UI view, template layout (e.g., Credit Card), or dialog not yet visible in the 10 standard frames:*
- Either add a focused capture/assertion in `tests/gui/TestModernGui.cpp`, or extend `scripts/dev/capture_modern_demo.cpp` so future audits cover it automatically.

---

## Step 2: Visually Inspect Screenshots (`view_file` on PNGs)

Open the affected Light and Dark PNGs directly (never assume visual correctness from code or passing unit tests alone) and check every item below:

1. **Zero Unwanted Horizontal Scrollbars:**
   - Detail preview pane, in-pane editor, custom fields, template cards, and entry list must **never** show horizontal scrollbars for long passwords, URLs, notes, or custom values.
   - Long unbroken strings (e.g., 64+ char revealed passwords, long URLs, TOTP URIs) must wrap cleanly (`QLabel::setWordWrap(true)` / `QTextOption::WrapAtWordBoundaryOrAnywhere` / wrapping layout) or deliberately elide/mask when hidden.
2. **No Clipping or Crushed Controls:**
   - Verify badges/pills (expiry, TOTP countdown, tags), sidebar counters, toolbar buttons, and dialog buttons are never clipped horizontally or vertically.
   - Verify splitter ratios keep sidebar, entry list, and detail/editor panes usable even at narrower desktop widths (`~960–1100px`).
3. **Light & Dark Theme Parity (`ModernTheme.{h,cpp}`):**
   - Check text contrast for primary values, muted labels, placeholders, error banners, pills, selected rows, hover states, borders, and icons in **both** Light and Dark captures.
   - Confirm no hardcoded light-only or dark-only hex colors bleed across themes; colors must derive from `ModernTheme` palette/surface tokens.
4. **Phantom Style `QMenu` Section Headers:**
   - Check `modern_10_theme_menu_dark.png` (and any new `QMenu`): section titles must be visible (implemented as disabled non-checkable `QAction` headers, because KeePassXC's `BaseStyle` ignores `QMenu::addSection()` text).
5. **Visual Hierarchy & Alignment:**
   - Check card padding, field label/value alignment, action icon alignment, and vertical rhythm. Flag any overlapping widgets, awkward empty gaps, or misaligned icons.

---

## Step 3: Targeted Code & UX Hygiene Checks

Quickly verify these Qt Widgets / security-adjacent UI invariants in touched `src/gui2/` files:

- **Scroll & Wrapping invariants:**
  - `QScrollArea::setWidgetResizable(true)` is set on scrollable detail/editor containers.
  - Horizontal scrollbar policy is `Qt::ScrollBarAlwaysOff` where content is designed to wrap, paired with wrapping widgets so nothing clips off-screen.
  - `QLabel`s showing user/vault data explicitly set `setTextFormat(Qt::PlainText)` (prevents accidental Qt rich-text HTML interpretation and layout breakage from `<...>` in passwords/titles/notes).
- **Keyboard & Focus Ergonomics:**
  - `Tab` / `Shift+Tab` traverses interactive fields in visual order without focus traps.
  - `Escape` cleanly cancels/closes drawers, inline editor, or secondary dialogs.
  - `Return`/`Enter` triggers the expected primary action on unlock/dialogs without accidentally submitting forms when editing multi-line notes.
  - Existing shortcuts (`Ctrl+F`, `Ctrl+N`, `Ctrl+E`, `Ctrl+L`, `Ctrl+S`, etc.) remain conflict-free.
- **Runtime Theme Switch Safety:**
  - Verify live Light <-> Dark switching updates `ModernTheme` stylesheets cleanly without relying on `QStyle::polish(QApplication*)` calling `setStyleSheet()` (which crashes Qt 6 `QGroupBox` on hidden Classic dialogs).

---

## Step 4: Report & Fix Loop

1. List findings grouped by:
   - **Visual Defect (Must Fix):** horizontal scrollbar, clipping/overlap, unreadable contrast, missing menu header, broken Light/Dark token.
   - **UX / Keyboard Issue (Should Fix):** broken `Escape`/`Tab`, misleading focus, accidental submit.
   - **Polish (Optional):** minor spacing/alignment refinements.
2. Fix all Visual Defects and high-impact UX issues.
3. Re-run `./scripts/dev/test.sh quick` (or `test.sh gui` if focus/geometry tests changed) and re-run `./scripts/dev/capture-modern.sh /tmp/modern-visual-audit`.
4. Re-inspect the updated Light & Dark PNGs with `view_file` to visually confirm every defect is gone before finishing.
