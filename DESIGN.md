---
name: LinkSec·AutoTest AI
description: Daylight operations console for authorized penetration testing, built on the HeroUI v3 default theme.
colors:
  accent: "oklch(0.6204 0.195 253.83)"
  success: "oklch(0.7329 0.1935 150.81)"
  warning: "oklch(0.7819 0.1585 72.33)"
  danger: "oklch(0.6532 0.2328 25.74)"
  paper: "oklch(0.9702 0 0)"
  surface: "#ffffff"
  surface-secondary: "oklch(0.9524 0.0013 286.37)"
  surface-tertiary: "oklch(0.9373 0.0013 286.37)"
  neutral-control: "oklch(0.94 0.001 286.375)"
  border: "oklch(0.9 0.004 286.32)"
  separator: "oklch(0.92 0.004 286.32)"
  muted: "oklch(0.5517 0.0138 285.94)"
  foreground: "oklch(0.2103 0.0059 285.89)"
  field: "#ffffff"
  backdrop: "oklch(0 0 0 / 0.5)"
typography:
  display:
    fontFamily: "Inter Variable, Inter, ui-sans-serif, system-ui, sans-serif"
    fontSize: "20px"
    fontWeight: 600
    lineHeight: 1.3
    letterSpacing: "-0.02em"
  headline:
    fontFamily: "Inter Variable, Inter, ui-sans-serif, system-ui, sans-serif"
    fontSize: "24px"
    fontWeight: 600
    lineHeight: 1.2
    letterSpacing: "-0.02em"
  title:
    fontFamily: "Inter Variable, Inter, ui-sans-serif, system-ui, sans-serif"
    fontSize: "14px"
    fontWeight: 500
    lineHeight: 1.4
    letterSpacing: "0em"
  body:
    fontFamily: "Inter Variable, Inter, ui-sans-serif, system-ui, sans-serif"
    fontSize: "14px"
    fontWeight: 400
    lineHeight: 1.6
    letterSpacing: "0em"
  label:
    fontFamily: "Inter Variable, Inter, ui-sans-serif, system-ui, sans-serif"
    fontSize: "12px"
    fontWeight: 500
    lineHeight: 1.5
    letterSpacing: "0em"
  eyebrow:
    fontFamily: "Inter Variable, Inter, ui-sans-serif, system-ui, sans-serif"
    fontSize: "11px"
    fontWeight: 500
    lineHeight: 1.4
    letterSpacing: "0.08em"
  mono:
    fontFamily: "ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace"
    fontSize: "12.5px"
    fontWeight: 400
    lineHeight: 1.6
    letterSpacing: "0em"
rounded:
  control: "8px"
  field: "12px"
  surface: "12px"
  overlay: "16px"
  pill: "999px"
spacing:
  xs: "4px"
  sm: "8px"
  md: "12px"
  lg: "16px"
  xl: "24px"
  xxl: "32px"
components:
  button-primary:
    backgroundColor: "{colors.accent}"
    textColor: "{colors.surface}"
    typography: "{typography.label}"
    rounded: "{rounded.control}"
    padding: "8px 16px"
  button-secondary:
    backgroundColor: "{colors.neutral-control}"
    textColor: "{colors.foreground}"
    typography: "{typography.label}"
    rounded: "{rounded.control}"
    padding: "8px 16px"
  button-danger:
    backgroundColor: "{colors.danger}"
    textColor: "{colors.surface}"
    typography: "{typography.label}"
    rounded: "{rounded.control}"
    padding: "8px 16px"
  input:
    backgroundColor: "{colors.field}"
    textColor: "{colors.foreground}"
    typography: "{typography.body}"
    rounded: "{rounded.field}"
    padding: "8px 12px"
  panel:
    backgroundColor: "{colors.surface}"
    rounded: "{rounded.surface}"
  nav-item-active:
    backgroundColor: "oklch(0.6204 0.195 253.83 / 0.10)"
    textColor: "{colors.accent}"
    typography: "{typography.title}"
    rounded: "{rounded.control}"
    padding: "8px 10px"
  chip-severity:
    backgroundColor: "oklch(0.6532 0.2328 25.74 / 0.10)"
    textColor: "{colors.danger}"
    typography: "{typography.eyebrow}"
    rounded: "{rounded.pill}"
    padding: "2px 8px"
  table-cell:
    textColor: "{colors.foreground}"
    typography: "{typography.body}"
    padding: "10px 16px"
  identity-name:
    textColor: "{colors.foreground}"
    typography: "{typography.title}"
  identity-meta:
    textColor: "{colors.muted}"
    typography: "{typography.label}"
---

# Design System: LinkSec·AutoTest AI

## Overview

**Creative North Star: "The Daylight Instrument Panel"**

LinkSec·AutoTest AI is a self-hosted, Chinese-language penetration-testing console for authorized security teams. The contract for this rebuild was explicit: use HeroUI React v3, take the dashboard reference as the composition model, ban emoji and gradients, and build to human-factors practice. The result is a daylight operations surface: a paper-gray canvas, white work surfaces separated by hairline borders, and exactly one command accent.

The visual language is the HeroUI v3 default theme, used as shipped. Its accent is the same Signal Blue the product has always used for command, and its semantic success/warning/danger tokens map cleanly onto scan states and risk levels. Nothing is re-skinned; what this project adds is composition — a fixed masthead, a persistent 240px rail, a status strip, dense tables, and a strict row grammar. There is no dark mode, no second theme, and no decorative chemistry: the console is an instrument, and the evidence on it is the only thing allowed to be loud.

The boot world of the previous frontend is gone. Authorization is now confirmed in-line on the login card, the old CRT theatre is retired, and the application never leaves daylight.

**Key Characteristics:**
- Paper canvas, white surfaces, 1px hairline borders, `shadow-surface` only to lift a card.
- One accent (HeroUI `accent`) for command, selection, focus, and active navigation; semantic colors only for state and risk.
- Inter Variable for the interface; system monospace reserved for evidence (IDs, hosts, CVEs, timestamps).
- Dense but legible: 14px working text, 12px labels, 11px section eyebrows, tabular numerals for every metric.
- Fixed instrument frame: 56px topbar, 240px rail, 32px status strip, content scrolls beneath.
- Desk-first: designed at 1280px and wider; tables scroll horizontally instead of crushing columns.

## Colors

Colour is functional. The default theme's accent carries command; success, warning, and danger are risk data. Everything else stays neutral so that findings, not chrome, carry the weight.

### Primary
- **Command Blue** (`accent`, `oklch(0.6204 0.195 253.83)`): primary buttons, active navigation, links, focus rings, selected tabs, and the single "live" dot in a panel header. It appears in small doses so it always reads as command rather than decoration.

### Secondary
- **Healthy Green** (`success`, `oklch(0.7329 0.1935 150.81)`): online status, completed scans, active services, successful verification. Paired with a text label, never colour alone.
- **Attention Amber** (`warning`, `oklch(0.7819 0.1585 72.33)`): high-risk findings, pending approvals, warnings, degraded tooling.
- **Risk Crimson** (`danger`, `oklch(0.6532 0.2328 25.74)`): critical findings, failures, destructive actions. Destructive buttons may use the solid danger fill; destructive rows use a tinted soft chip.

### Neutral
- **Paper** (`paper`, `oklch(0.9702 0 0)`): the application canvas behind all panels.
- **Surface** (`surface`, white): topbar, sidebar, panels, cards, modal bodies.
- **Fog** (`surface-secondary`, `oklch(0.9524 0.0013 286.37)`): panel headers, quiet chips, inset blocks, table hover.
- **Hairline** (`border` / `separator`, `oklch(0.9 0.004 286.32)` / `oklch(0.92 0.004 286.32)`): every 1px boundary and row divider.
- **Ink** (`foreground`, `oklch(0.2103 0.0059 285.89)`): primary text and headings.
- **Slate** (`muted`, `oklch(0.5517 0.0138 285.94)`): labels, metadata, placeholders, empty-state copy.
- **Backdrop** (`oklch(0 0 0 / 0.5)`): the scrim behind dialogs only.

### Named Rules

**The One Command Rule.** Blue is command, not atmosphere. One primary action per view, the active navigation item, and focus rings — nothing else. Never wash a panel, header, or empty space in accent.

**The Semantic Colour Rule.** Saturation belongs to state and risk. If a colour is not saying act, healthy, caution, danger, or selected, it stays neutral. Chips are tinted soft (`/10`–`/12` alpha) with coloured text, never solid blocks of colour.

**The Two Jobs Rule.** The interface is daylight; evidence may be dark. The only dark surface in the app is the terminal log well (`foreground` background, light mono text), because a terminal is read as a terminal. Do not introduce any other dark surface.

## Typography

**Interface Font:** Inter Variable (the Fontsource npm package, bundled locally with the release)
**Evidence Font:** the system monospace stack (`ui-monospace`, SFMono-Regular, Menlo, Consolas)

**Character:** one neutral workhorse for the whole interface, with hierarchy carried by size and weight rather than by a second display face. Inter keeps dense Chinese-and-Latin rows calm, and its tabular numerals make columns of counts, CVSS scores, and durations line up. Monospace is not decoration: it marks a value as evidence that came from a tool.

### Hierarchy
- **Display** (600, 20px, 1.3, -0.02em): page titles. Sentence case, no uppercase, no eyebrow above it.
- **Headline** (600, 24px, 1.2, -0.02em): KPI values and the risk score. The number is the hero; the label above it is quiet.
- **Title** (500, 14px, 1.4): panel titles, row names, identity names, navigation labels.
- **Body** (400, 14px, 1.6): application copy, table cells, form values. Secondary copy steps down to `muted`.
- **Label** (500, 12px, 1.5): field labels, metadata, chips, identity secondary lines, timestamps.
- **Eyebrow** (500, 11px, 1.4, 0.08em uppercase): section groups in the rail and table headers only.
- **Mono** (400, 12.5px, 1.6): logs, CVE IDs, hosts, ports, targets, job IDs, and token records.

Chinese copy inherits the same sizes and weights; the uppercase treatment applies to Latin eyebrows only.

### Named Rules

**The Action Row Rule.** Every row action — table action, rail item, menu item — is 14px/500 (`text-sm font-medium`). Action labels never use bold display weight, never wrap vertically inside a 300px card, and never stack three or more full-width buttons. When a row needs more than two actions, the rest go into an overflow menu.

**The Identity Row Rule.** A user, host, asset, or agent row is always 14px/500 for the name and 12px `muted` for the second line. This pairing is the same in every table, card, and dropdown — it is how the console signals "this row is a thing".

**The Mono Evidence Rule.** Monospace is for evidence only: identifiers, addresses, CVEs, ports, paths, timestamps, and tool output. Never set interface prose in mono to look technical.

**The Dense But Legible Rule.** 14px is the working size, 12px is the smallest label, 11px is the floor for eyebrows and chips. Never trade legibility for density below that.

## Layout

A fixed instrument frame. A 56px white masthead spans the viewport; a 240px white rail sits on the left; a 32px status strip runs along the bottom; the main column scrolls independently between them.

Page content is a single column of panels inside a `1680px` max width, with 24px side gutters and a 24px vertical rhythm between sections. Every page opens with the same header grammar: 20px title and one line of muted description on the left, at most two actions on the right (secondary first, primary last). Content then reads top-down: KPI strip, work panels, data table.

KPI strips use `repeat(4, minmax(0, 1fr))` and collapse to two columns below 1024px. Tables keep a 760px minimum and scroll horizontally rather than crushing columns. Item cards use `repeat(auto-fill, minmax(320px, 1fr))`.

This is a desk surface. The rail does not collapse into a drawer and there is no mobile navigation; below 1024px the layout is explicitly unsupported.

### Named Rules

**The Instrument Frame Rule.** Masthead, rail, content, status strip are fixed roles. Content scrolls; navigation does not. Never turn the rail into a drawer, never move navigation into the content column.

**The Desk Rule.** Design for 1280px and wider. A layout that only works on a phone is out of scope for this console.

**The One Scroll Rule.** Only the main column scrolls. Tables scroll inside their own container; panels never scroll the page horizontally.

## Elevation & Depth

Depth is ambient, not sculptural. A surface is defined first by its 1px separator, and a shadow only lifts it off the paper. Panels rest at `shadow-surface`; dialogs, dropdowns, and toasts use `shadow-overlay` above a 50% black scrim. Nothing ever glows, and there is no glassmorphism.

Hover is a border and a tone change, not a lift: interactive cards and rows shift from `border-separator` to the default border and `bg-surface-secondary`. Primary buttons darken slightly on hover. No element translates or scales on hover, and no element stacks two shadows.

### Shadow Vocabulary
- **Surface** (`0 1px 2px 0 rgb(0 0 0 / .05)`): cards, panels, stat cards, table containers.
- **Overlay** (`0 8px 30px 0 rgb(0 0 0 / .12)`): dialogs, dropdown menus, popovers, toasts.

### Named Rules

**The Hairline First Rule.** A surface is a white fill plus a 1px separator. If the border is removed, the shadow alone must not be the only edge.

**The Flat Hover Rule.** Hover changes colour and border, never geometry. No lift, no scale, no glow — a table row is not a toy.

## Shapes

The form language is calm instrumentation: 8px for buttons and small controls, 12px for inputs, panels, cards, and stat cards, 16px for dialogs and the login card, and fully rounded pills for chips, tags, and count badges. Borders are always 1px. The logo mark is a rounded square containing the shield glyph; it is never swapped, stretched, or replaced with a raster.

**The Instrument Radius Rule.** Corners live at 8, 12, or 16px; pills are reserved for chips and counters. No 0px panels, no 24px blobs, no mixed corner families within one surface.

## Components

### Buttons
- **Shape:** 8px radius, 8px 16px padding, 14px/500 Inter. Small variant: 6px 12px, 12px/500.
- **Primary:** command blue fill, white text, `shadow-surface` at rest. One per view.
- **Secondary:** neutral-control fill, ink text. Used for "refresh", "cancel", "open detail".
- **Tertiary / ghost:** no fill; `muted` at rest, ink on hover. Used for inline row actions and icon buttons.
- **Danger:** risk crimson fill for confirmed destructive actions; `danger-soft` for quieter destructive row actions.
- **Focus:** the theme's 2px accent ring with offset; never remove it.

### Chips and Badges
- **Severity:** soft tinted pill, coloured text, 12px/500, 2px 8px. Critical → danger, high → warning, medium → accent, low → neutral, info → success.
- **Status:** soft tinted pill with the state in Chinese; `running` may carry a small spinner or dot, never a colour alone.
- **Counts:** rail counters are 11px/500 pills in a muted tint; the rail badge is removed when the count is zero.

### Panels and Cards
- **Shape:** 12px radius, 1px separator border, white fill, `shadow-surface`.
- **Panel header:** 16px padding, 14px/500 title with an optional 12px muted description, hairline below, actions right-aligned at 14px/500.
- **Stat card:** 16px padding; 12px/500 muted label row with an optional 16px icon on the right; 24px/600 tabular value; 12px muted hint line.
- **Item card:** 16px padding; identity row at the top, metadata at 12px, one action row at the bottom.

### Tables
- **Shape:** inside a 12px panel; header row 11px/500 uppercase muted on the fog surface; cells 14px with 10px 16px padding; hairline row separators; no vertical rules.
- **Hover:** the row background shifts to the fog tint. Row actions live in the last column (a text action plus an overflow menu), never as whole-row click.
- **Density:** 760px minimum width; horizontal scroll is acceptable, column crush is not.
- **Numbers:** tabular numerals, right-aligned when a column is numeric.

### Inputs and Fields
- **Shape:** 12px radius, white fill, 1px separator border, 14px Inter, 8px 12px padding.
- **Focus:** border becomes accent with the theme's soft accent ring. Invalid fields use the danger ring and a 12px error line below.
- **Labels:** 12px/500 above the control; placeholder is `muted`. Textareas share the shell and start at 3 rows.

### Navigation
- **Masthead:** 56px white bar with a 1px bottom border; 32px rounded-square logo mark; product name at 15px/600; version pill; backend health dot with text; user dropdown with avatar, name, and role.
- **Rail:** 240px white column with a 1px right border. Section eyebrows at 11px/500 uppercase muted; items 14px/500 with an 8px radius, 8px 10px padding, 16px icon. Active: accent/10 fill, accent text. Hover: neutral fill.
- **Status strip:** 32px white strip with a hairline top; 11px muted metadata pairs separated by 16px, online dot first, clock right-aligned.

### Dialogs and Overlays
- **Modal:** 16px radius, `shadow-overlay`, 50% scrim, max width by size (sm 440, md 560, lg 720), header at 14px/500 with an optional muted description, footer actions right-aligned (tertiary then primary).
- **Confirm dialog:** reserved for destructive or protected actions; the object is named in the body, the confirm button repeats the verb ("删除项目"), and the tone is danger.
- **Toast:** bottom-end, `shadow-overlay`, 12px text, success/info/warning/danger variants. Errors name the problem and the recovery.

### Terminal and Logs (signature)
The only dark surface in the app: ink background, 12.5px mono at 1.6, light text, thin scrollbar, 400px max height. Timestamps and bracketed levels sit in muted blue-gray; the OK, INFO, WARN, and ERR level tags may tint. Long tokens break. Used for live scan logs, terminal output, and evidence drawers — never for general content.

### Signatures
- **Login authorization card:** the authorization statement is confirmed in-line (an explicit checkbox) before credentials; platform health is checked next to the form; forced first-login password change is its own full-screen card.
- **SSE live log:** running scans stream log lines into the dark log well and close the stream on completion; the scan stage list shows the seven stages with done/running/queued states.
- **Risk score block:** one large tabular number, a flat progress bar, and two small comparison figures (highest CVSS, medium-and-above count). No rings, no gauges.

## Do's and Don'ts

### Do:
- **Do** start every screen on the paper canvas with white surfaces and 1px separator borders.
- **Do** use command blue for exactly one primary action per view, the active rail item, and focus rings.
- **Do** keep row actions at 14px/500, and identity rows at 14px/500 + 12px muted.
- **Do** set page titles at 20px/600 and KPI values at 24px/600 with tabular numerals.
- **Do** keep tables at 14px cells with 11px uppercase headers and 10px 16px padding.
- **Do** translate every enum into Chinese before rendering it — status, severity, approval state, bot type, audit event.
- **Do** label honest capability limits (mock analysis, demo engine, registration-only tasks) in the interface.
- **Do** bundle Inter and the icon set with the release; the console must look correct offline.

### Don't:
- **Don't** use gradients, emoji, glass, neon glows, or background textures anywhere in the console.
- **Don't** add a dark mode or a second in-app theme.
- **Don't** use saturated colour for decoration; saturation means state or risk.
- **Don't** stack more than two actions beside a page title, or more than two text actions inside a row.
- **Don't** expose raw enum values such as `completed_with_warnings`, `auth_login`, or `exploit_confirmed` in user-facing chips.
- **Don't** use monospace for interface prose, or bold display weight for row actions.
- **Don't** rely on a public CDN for fonts or icons.
- **Don't** treat the console as phone-ready; the fixed rail and dense tables are a desk instrument.
