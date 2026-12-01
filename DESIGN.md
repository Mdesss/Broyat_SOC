---
name: Broyat SOC
description: A calm control room for a SOC-as-a-Service — detect, respond, track, notify, per client.
colors:
  bg: "#0b2233"
  sidebar: "#0d2a3e"
  surface: "#0f3047"
  hover: "#15405c"
  divider: "#1f4b66"
  input-border: "#559c9e"
  text: "#e8f6ee"
  text-2: "#a5dbc2"
  text-3: "#7bbcb0"
  accent: "#a5dbc2"
  on-accent: "#0b2233"
  accent-hover: "#d2fbd4"
  link: "#a5dbc2"
  soar: "#c3a6c8"
  on-soar: "#0b2233"
  ok: "#7fd1b9"
  focus: "#d2fbd4"
  sev-critical: "#ff7b72"
  sev-high: "#ffb454"
  sev-medium: "#f5d76e"
  sev-low: "#8db4c9"
  on-sev: "#0b2233"
  light-bg: "#f3fbf5"
  light-sidebar: "#e9f4ee"
  light-surface: "#ffffff"
  light-hover: "#eef6f1"
  light-divider: "#d2e4da"
  light-input-border: "#6f8f98"
  light-text: "#0b2233"
  light-text-2: "#4f6470"
  light-accent: "#3a7c89"
  light-on-accent: "#ffffff"
  light-accent-hover: "#235d72"
  light-link: "#2f6e7a"
  light-soar: "#714f76"
  light-ok: "#2e7a68"
  light-focus: "#123f5a"
  light-sev-critical: "#c0392b"
  light-sev-high: "#b45309"
  light-sev-medium: "#8a6d00"
  light-sev-low: "#3f6a82"
typography:
  kpi:
    fontFamily: "IBM Plex Sans, Kantumruy Pro, system-ui, sans-serif"
    fontSize: "32px"
    fontWeight: 600
    lineHeight: 1.1
    fontFeature: "tnum"
  headline:
    fontFamily: "IBM Plex Sans, Kantumruy Pro, system-ui, sans-serif"
    fontSize: "24px"
    fontWeight: 600
    lineHeight: 1.3
  title:
    fontFamily: "IBM Plex Sans, Kantumruy Pro, system-ui, sans-serif"
    fontSize: "16px"
    fontWeight: 600
    lineHeight: 1.4
  body:
    fontFamily: "IBM Plex Sans, Kantumruy Pro, system-ui, sans-serif"
    fontSize: "14px"
    fontWeight: 400
    lineHeight: "22px"
  label:
    fontFamily: "IBM Plex Sans, Kantumruy Pro, system-ui, sans-serif"
    fontSize: "12px"
    fontWeight: 500
    lineHeight: "16px"
  mono:
    fontFamily: "IBM Plex Mono, ui-monospace, monospace"
    fontSize: "13px"
    fontWeight: 400
    lineHeight: "20px"
rounded:
  xs: "4px"
  sm: "6px"
  md: "8px"
  lg: "12px"
  pill: "999px"
spacing:
  half: "4px"
  s1: "8px"
  s2: "16px"
  s3: "24px"
  s4: "32px"
  s5: "48px"
components:
  button-primary:
    backgroundColor: "{colors.accent}"
    textColor: "{colors.on-accent}"
    rounded: "{rounded.md}"
    height: "44px"
    padding: "0 16px"
  button-primary-hover:
    backgroundColor: "{colors.accent-hover}"
  button-secondary:
    backgroundColor: "{colors.surface}"
    textColor: "{colors.text}"
    rounded: "{rounded.md}"
    height: "44px"
  input:
    backgroundColor: "{colors.surface}"
    textColor: "{colors.text}"
    rounded: "{rounded.md}"
    height: "44px"
    padding: "0 12px"
  card:
    backgroundColor: "{colors.surface}"
    rounded: "{rounded.lg}"
    padding: "16px"
  nav-item-active:
    backgroundColor: "{colors.hover}"
    textColor: "{colors.text}"
    rounded: "{rounded.md}"
    height: "40px"
  badge-severity-critical:
    backgroundColor: "{colors.sev-critical}"
    textColor: "{colors.on-sev}"
    rounded: "{rounded.sm}"
    height: "24px"
  badge-soar:
    backgroundColor: "{colors.soar}"
    textColor: "{colors.on-soar}"
    rounded: "{rounded.sm}"
    height: "24px"
---

# Design System: Broyat SOC

## Overview

**Creative North Star: "The Quiet Control Room"**

A room where people watch many screens for many hours. Nothing glows, nothing moves unless it means something.
Surfaces are deep neutral navy; type is precise and quiet; numbers line up. Colour is reserved for meaning:
severity, automated action, health, and the one primary action on a screen. The calm is earned by restraint,
not by emptiness: the layout is dense, because analysts need many facts at once, but every element has a job.

The system serves two readers with the same structure. Analysts get IDs, IPs and rules in a mono face; SME owners
get the same events as plain sentences. English and Khmer share identical boxes. Dark is the default
(SOC screens), light is a full peer for daytime and print.

One element is allowed to be bold: the **response pipeline band** on the Overview
(Detected → Escalated → Auto-blocked → Case opened → Client notified). Everything else stays quiet so that it can.

**Key Characteristics:**
- ~90% neutral navy surfaces; colour only where it carries meaning.
- Dense 8px rhythm, 12px-radius cards, 1px dividers, no decorative shadows in dark mode.
- IBM Plex Sans for UI, IBM Plex Mono only for technical identifiers, Kantumruy Pro for Khmer.
- Tabular figures for every number.
- Every status = icon + text; never colour alone.

## Colors

A deep navy room with mint signage: neutrals carry the screen, four semantic families carry the meaning.

### Primary
- **Mint Signal** (accent): main actions, the active nav item, focus of attention. Dark text on it in dark mode,
  white text in light mode (deep teal). Used on a small fraction of any screen.
- **Mint Link** (link): inline links and IP links that open an attack story.

### Secondary
- **Orchid Automation** (soar): anything a machine did on its own — the Auto-blocked pipeline stage, Shuffle
  runs, the Shuffle step in the attack story. It tells the viewer "SOAR handled this" at a glance.
- **Handled Green** (ok): healthy, handled, connected, blocked-and-safe.

### Tertiary (severity — severity only)
- **Critical Coral** (sev-critical, Wazuh level 12+), **High Amber** (sev-high, 9–11), **Medium Straw**
  (sev-medium, 7–8), **Low Slate** (sev-low, below 7). Solid badges use on-sev text.

### Neutral
- **Night Navy** (bg): page background. **Deep Console** (sidebar): sidebar and top bar.
- **Panel Navy** (surface): cards, tables, drawer, inputs. **Lift** (hover): hover rows, active nav, selected tab.
- **Seam** (divider): 1px dividers and card borders. **Field Edge** (input-border): input outlines (3:1 contrast).
- **Paper** (text), **Mint Grey** (text-2, secondary text and labels), **Sea Grey** (text-3, tertiary metadata).
- Light theme mirrors every role (`light-*` tokens).

### Named Rules
**The Ninety Percent Rule.** At least ~90% of any screen is neutral (bg, sidebar, surface, text). If a screen
looks colourful, something is mis-coloured.
**The Meaning-Only Rule.** Severity colours mean severity, orchid means automation, green means handled, mint
means "act here". Never borrow one for decoration or emphasis.
**The Icon-and-Word Rule.** Every severity, SOAR or health badge carries an icon and a text label.

## Typography

**Body Font:** IBM Plex Sans (with system-ui)
**Mono Font:** IBM Plex Mono — only IPs, rule / agent / MITRE IDs, hashes and log lines
**Khmer Font:** Kantumruy Pro (falls through from the UI stack)

**Character:** engineered and plain-spoken; Plex has the precision of an instrument panel without feeling cold.

### Hierarchy
- **KPI** (600, 32px, 1.1, tabular): the one big number in a KPI tile.
- **Headline** (600, 24px, 1.3): page titles.
- **Title** (600, 16px, 1.4): card titles, drawer section titles, timeline step titles.
- **Body** (400, 14px, 22px): all running UI text and table cells.
- **Label** (500, 12px, 16px): column headers, field labels, metadata, badges. Never smaller than 12px.
- **Mono** (400, 13px, 20px): technical identifiers.

### Named Rules
**The Tabular Rule.** Every figure (counts, times, levels, percentages) uses tabular numerals.
**The Khmer Line Rule.** Khmer gets line-height 1.7 on paragraphs only — never on inputs, buttons, nav items,
badges or table cells, so EN and KM boxes stay identical.
**The Mono-Means-Machine Rule.** Mono is for machine identifiers only; never for headings, labels or prose.

## Layout

App shell: fixed 240px sidebar (72px collapsed) + sticky 64px top bar + content (max 1680px, 24px padding).
Grids: 4 KPI tiles; main rows 2:1 or 1:1. Spacing on an 8px scale (4px half-step for internals).
Breakpoints: ≤1280 the 2:1 rows stack; ≤1024 KPI tiles 2×2; ≤900 sidebar becomes an off-canvas drawer (hamburger);
≤640 compact top bar, optional table columns hidden, tables scroll horizontally.
Overview reads top to bottom: pipeline band → KPI tiles → charts → queues/lists.

**The Same-Box Rule.** Box sizes come from fixed values, never from text length; switching EN↔KM changes no box
size or position. Long text wraps or truncates inside its box.

## Elevation & Depth

Flat, tonal layering. Depth comes from the bg → sidebar → surface → hover ladder and 1px seams. Dark mode uses no
shadows on surfaces; light mode allows a whisper (`0 1px 2px` / `0 2px 8px` at ≤5% navy). Only overlays (drawer,
modal, menus, toasts) get a real shadow, because they float.

**The Flat-At-Rest Rule.** Resting surfaces never cast shadows in dark mode.

## Shapes

Gently rounded instrument panels: cards 12px, controls 8px, badges 6px, chips pill. 1px borders. Icons are one
line family (24px grid, 1.75 stroke, round caps).

## Components

### Buttons
- **Shape:** 8px radius, 44px tall (32px small), fixed widths for text buttons that sit in rows.
- **Primary:** Mint Signal fill, on-accent text, 600 weight. Hover → accent-hover.
- **Secondary:** outline in input-border on surface. **Danger:** sev-critical outline, solid on hover/confirm.
- **Focus:** 2px focus ring, 2px offset.

### Badges & chips
- **Severity badge:** solid sev colour, on-sev text, icon + label (+ level in mono). Fixed width per context.
- **SOAR badge:** solid orchid, on-soar text, workflow icon + "Auto" label.
- **Status outline badge:** 1px current-colour outline (ok / warn / bad / neutral).
- **Chip:** pill, divider border, used for tags and MITRE IDs (mono).

### Cards / Containers
- **Corner Style:** 12px. **Background:** surface. **Border:** 1px divider. **Padding:** 16px.
- Card head: title left, quiet context right, one line, truncates.

### Inputs / Fields
- 44px, 8px radius, surface fill, input-border outline; label above in Label style; focus ring on focus.

### Navigation
- Sidebar items 40px, icon + label, text colour; active = hover-tone fill + 3px accent bar; collapsed shows icons.

### Response pipeline band (signature)
- The only bold element: five connected stages with live counts, Auto-blocked stage in orchid.

### Attack story timeline
- Vertical rail, 40px nodes; Wazuh steps marked by severity, Shuffle step in orchid, block/case/notify in ok.

## Do's and Don'ts

### Do:
- **Do** keep ~90% of every screen neutral.
- **Do** pair every status colour with an icon and a word.
- **Do** use tabular numerals for all figures and IBM Plex Mono for identifiers.
- **Do** give every widget loading, empty, error (naming the system) and data states.
- **Do** test every page in EN and KM, dark and light, at 375 and 1366px.

### Don't:
- **Don't** use raw hex in components; only the CSS variables.
- **Don't** use severity colours, orchid or mint for decoration.
- **Don't** add a second bold element next to the pipeline band.
- **Don't** let text length change a box's size.
- **Don't** put text under 12px anywhere.
