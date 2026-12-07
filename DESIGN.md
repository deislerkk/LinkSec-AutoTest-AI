---
name: LinkSec·AutoTest AI
description: Daylit security operations console for authorized penetration testing, with a phosphor-green identity airlock.
colors:
  signal-blue: "#006FEE"
  signal-blue-deep: "#0055BB"
  analysis-violet: "#7828C8"
  alert-amber: "#F5A524"
  severity-crimson: "#F31260"
  verified-green: "#17C964"
  paper: "#FAFAFA"
  surface: "#FFFFFF"
  fog: "#F4F4F5"
  hairline: "#E4E7EC"
  hairline-strong: "#D4D8DE"
  ink: "#11181C"
  graphite: "#3F3F46"
  slate: "#71717A"
  terminal-navy: "#1A2540"
  terminal-foam: "#C8D8F0"
  phosphor: "#5EF0AE"
  boot-ink: "#06120D"
typography:
  display:
    fontFamily: "Syne, sans-serif"
    fontSize: "24px"
    fontWeight: 800
    lineHeight: 1.2
    letterSpacing: "-0.5px"
  headline:
    fontFamily: "Syne, sans-serif"
    fontSize: "28px"
    fontWeight: 800
    lineHeight: 1
    letterSpacing: "-0.5px"
  title:
    fontFamily: "Inter, system-ui, sans-serif"
    fontSize: "13px"
    fontWeight: 700
    lineHeight: 1.4
    letterSpacing: "0em"
  body:
    fontFamily: "Inter, system-ui, sans-serif"
    fontSize: "15px"
    fontWeight: 400
    lineHeight: 1.62
    letterSpacing: "0.1px"
  label:
    fontFamily: "Inter, system-ui, sans-serif"
    fontSize: "11.5px"
    fontWeight: 400
    lineHeight: 1.5
    letterSpacing: "0.8px"
  button:
    fontFamily: "Inter, system-ui, sans-serif"
    fontSize: "12.5px"
    fontWeight: 600
    lineHeight: 1.2
    letterSpacing: "0.3px"
  eyebrow:
    fontFamily: "Inter, system-ui, sans-serif"
    fontSize: "10.5px"
    fontWeight: 600
    lineHeight: 1.4
    letterSpacing: "0.3px"
  field:
    fontFamily: "Inter, system-ui, sans-serif"
    fontSize: "13.5px"
    fontWeight: 400
    lineHeight: 1.4
    letterSpacing: "0em"
  nav:
    fontFamily: "Inter, system-ui, sans-serif"
    fontSize: "13.5px"
    fontWeight: 600
    lineHeight: 1.4
    letterSpacing: "0em"
  mono:
    fontFamily: "JetBrains Mono, Consolas, monospace"
    fontSize: "13px"
    fontWeight: 400
    lineHeight: 1.7
    letterSpacing: "0em"
  boot:
    fontFamily: "Consolas, JetBrains Mono, monospace"
    fontSize: "30px"
    fontWeight: 700
    lineHeight: 1.2
    letterSpacing: "10px"
rounded:
  sm: "8px"
  md: "12px"
  lg: "14px"
  pill: "999px"
components:
  button-primary:
    backgroundColor: "{colors.signal-blue}"
    textColor: "{colors.surface}"
    typography: "{typography.button}"
    rounded: "{rounded.md}"
    padding: "8px 14px"
  button-primary-hover:
    backgroundColor: "{colors.signal-blue-deep}"
    textColor: "{colors.surface}"
    typography: "{typography.button}"
    rounded: "{rounded.md}"
    padding: "8px 14px"
  button-secondary:
    backgroundColor: "{colors.surface}"
    textColor: "{colors.ink}"
    typography: "{typography.button}"
    rounded: "{rounded.md}"
    padding: "8px 14px"
  button-danger:
    backgroundColor: "rgba(243, 18, 96, 0.08)"
    textColor: "{colors.severity-crimson}"
    typography: "{typography.button}"
    rounded: "{rounded.md}"
    padding: "8px 14px"
  input:
    backgroundColor: "{colors.fog}"
    textColor: "{colors.ink}"
    typography: "{typography.field}"
    rounded: "{rounded.md}"
    padding: "8px 12px"
  tab-active:
    backgroundColor: "rgba(0, 111, 238, 0.08)"
    textColor: "{colors.signal-blue}"
    typography: "{typography.label}"
    rounded: "{rounded.sm}"
    padding: "8px 16px"
  nav-item-active:
    backgroundColor: "rgba(0, 111, 238, 0.08)"
    textColor: "{colors.signal-blue}"
    typography: "{typography.nav}"
    rounded: "{rounded.md}"
    padding: "9px 11px"
  severity-chip-critical:
    backgroundColor: "rgba(220, 38, 38, 0.12)"
    textColor: "#CC2200"
    typography: "{typography.eyebrow}"
    rounded: "{rounded.pill}"
    padding: "2px 7px"
  status-chip-active:
    backgroundColor: "rgba(23, 201, 100, 0.1)"
    textColor: "{colors.verified-green}"
    typography: "{typography.eyebrow}"
    rounded: "{rounded.pill}"
    padding: "2px 8px"
  panel:
    backgroundColor: "{colors.surface}"
    rounded: "{rounded.lg}"
  stat-card:
    backgroundColor: "{colors.surface}"
    rounded: "{rounded.lg}"
    padding: "13px 15px"
  table-header:
    backgroundColor: "{colors.fog}"
    textColor: "{colors.slate}"
    typography: "{typography.eyebrow}"
    padding: "10px 15px"
---

# Design System: LinkSec·AutoTest AI

## Overview

**Creative North Star: "The Lit Watch Floor"**

LinkSec is a watch floor lit for long shifts. The canvas is paper-gray, the working surfaces are white, and thin hairline borders keep dozens of instruments legible at once. Nothing in the console is theatrical: the density is high, the type is small and steady, and Syne is reserved for the few numbers an operator needs to read across the room. This is an instrument panel, not a command-and-control fantasy.

Color is functional. Signal Blue marks command and selection; violet belongs to AI; amber, crimson, and green are risk data. The single dark surface inside the application is the Terminal Navy log well, where evidence is read as monospace text. Everything else stays in daylight so that findings, not chrome, carry the weight.

The boot layer is the exception and the threshold: a phosphor-green CRT airlock with a radial green-black field, a 34px grid, drifting particles, scanlines, and a three-step authorization ritual. It is deliberately a different world from the console. The drama happens at the door, then gives way to the lit floor.

**Key Characteristics:**
- Paper-gray canvas (#FAFAFA) with white surfaces, 1px hairlines, and ambient shadows.
- Signal Blue for command; severity hues for data; no decorative saturation.
- Syne 800 for display numbers, Inter for working text, JetBrains Mono for evidence.
- 12–14px radii, 8px small controls, pill-shaped badges.
- Dense desktop console: 52px topbar, 236px left rail, 24px gutters.
- A separate phosphor-green boot world that never leaks into application screens.

## Colors

The palette is a bright instrument panel with one blue command channel and a disciplined risk spectrum.

### Primary
- **Signal Blue** (#006FEE): Primary buttons, active navigation, focus rings, links, selected tabs, and the "live" accent. It appears in small doses so it always reads as command rather than decoration.
- **Signal Blue Deep** (#0055BB): Hover state for filled blue actions. The only darkening step; do not introduce a third blue.

### Secondary
- **Analysis Violet** (#7828C8): The AI channel. Used for the AI panel header, AI message rules, AI tags, and medium-risk severity. It is a role color, not a general-purpose accent.

### Tertiary
- **Alert Amber** (#F5A524): High-risk findings, warnings, and the "needs attention" state.
- **Severity Crimson** (#F31260): Critical findings, destructive actions, and failure states. Tinted backgrounds use the legacy red tint rather than a solid fill.
- **Verified Green** (#17C964): Healthy status, completed scans, active services, and remediation. The header status dot is the canonical "alive" signal.

### Neutral
- **Paper** (#FAFAFA): Application canvas behind all panels.
- **Surface** (#FFFFFF): Panels, cards, topbar, sidebar, and modal bodies.
- **Fog** (#F4F4F5): Panel headers, input fills, table headers, and quiet chips.
- **Hairline** (#E4E7EC): Default 1px border for every surface and divider.
- **Hairline Strong** (#D4D8DE): Hover borders, table separators, and scrollbar thumbs.
- **Ink** (#11181C): Primary text and headings.
- **Graphite** (#3F3F46): Secondary text, table cells, and descriptions.
- **Slate** (#71717A): Labels, metadata, placeholders, and empty-state copy.
- **Terminal Navy** (#1A2540): The only dark in-application surface; logs and terminal evidence.
- **Terminal Foam** (#C8D8F0): Default log text on Terminal Navy.
- **Phosphor** (#5EF0AE): Boot-layer signal green: cursor, progress blocks, active verification step, and glow.
- **Boot Ink** (#06120D): The boot layer's deepest background tone.

### Named Rules

**The Signal Blue Rule.** Blue is command, not atmosphere. Use it for one primary action per view, the active navigation item, and focus rings; do not wash panels or empty space in it.

**The Severity Is Data Rule.** Saturation belongs to risk levels and state. If a color is not saying "act", "caution", "danger", "healthy", or "AI", it stays neutral.

**The Two Worlds Rule.** Phosphor green, CRT grid, particles, and scanlines belong to the boot layer only. Application screens never inherit them.

## Typography

**Display Font:** Syne (with sans-serif fallback)
**Body Font:** Inter (with system-ui fallback)
**Label/Mono Font:** JetBrains Mono (with Consolas fallback)

**Character:** A geometric display face for headlines and numerals, a neutral UI sans for reading and operations, and a monospace face for evidence. The pairing is precise and instrument-like: Syne gives the numbers a little swagger, Inter keeps the console calm, and JetBrains Mono makes logs and identifiers feel like records rather than prose.

### Hierarchy
- **Display** (800, 24px, 1.2, -0.5px): Page titles, modal titles, and the risk score. Sentence case, no uppercase.
- **Headline** (800, 28px, 1): KPI values in stat cards. The number is the hero; the label above it is quiet.
- **Title** (700, 13px, 1.4): Panel headers and section titles. Inter, not Syne.
- **Body** (400, 15px, 1.62): Application copy and descriptions. Table cells step down to 12.5px.
- **Label** (400, 11.5px, 1.5, 0.8px): Form labels, detail-card labels, and field captions. Uppercase with tracking; Chinese labels keep the tracking but not case.
- **Eyebrow** (600, 10.5px, 1.4, 0.3px): Table headers, severity chips, nav badges, and metadata tags.
- **Mono** (400, 13px, 1.7): Terminal logs, host/IP, CVE IDs, targets, timestamps, and technical values.
- **Boot** (700, 30px, 1.2, 10px): The boot title and spaced protocol labels. This is a display voice, not body text.

**Note on delivery.** The interface loads Syne, Inter, and JetBrains Mono from Google Fonts and the Tabler icon font from jsDelivr. On an offline host, icons and webfonts must be self-hosted or they fail; the console should not depend on a public CDN to look correct.

### Named Rules

**The Syne Numbers Rule.** Syne is for page titles, KPI values, the risk score, modal titles, and the logo. Never set body copy, table rows, or long Chinese labels in Syne.

**The Mono Evidence Rule.** JetBrains Mono is for evidence: logs, CVEs, hosts, ports, targets, and timestamps. Do not set interface prose in mono just to look technical.

**The Dense But Legible Rule.** Tables sit at 12.5px and labels at 11.5px; 10.5px is the floor for eyebrows and chips. Never trade legibility for extra density below that.

## Layout

The console is a fixed instrument frame. A 52px topbar spans the viewport; a 236px white sidebar sits on the left; a 26px status bar runs along the bottom; the main column scrolls independently. Page titles sit in a white header band with 24px horizontal padding and a hairline below. Content uses 24px side gutters and 18px vertical padding. There is no max-width: the floor widens with the monitor.

The dashboard is a six-column stat grid (6 → 3 at 1200px → 2 at 900px), followed by a three-column work area. Two-column forms and split panels collapse to one column at 900px. Item-card lists use `repeat(auto-fill, minmax(300px, 1fr))`; the 300px minimum is the practical lower bound for a card with actions. Tables keep a 760px minimum and scroll horizontally rather than crushing columns.

This is a desktop-first operations surface. The sidebar does not collapse into a drawer, and there is no mobile navigation; below roughly 900px the fixed rail consumes the viewport and the layout is not a supported phone experience. The status bar is fixed and the main column scrolls beneath it.

### Named Rules

**The Desk Rule.** Design for a desk at 1200px and wider. If a layout only works below 900px, it is out of scope for this console.

## Elevation & Depth

Depth is ambient, not sculptural. Every surface is defined first by a 1px hairline; shadows only lift it off the paper. Panels and cards rest at a 1px ambient shadow, rise one step on hover, and return on leave. Modals and toasts use the large soft shadow. The console never uses colored glows, inset bevels, or glassmorphism.

The Terminal Navy log well is flat: it is a dark inset of color, not a floating card. The boot layer is the one place where light itself becomes material — radial glow, a masked grid, drifting particles, scanlines, and a pulsing hexagon.

### Shadow Vocabulary
- **Rest** (`0 1px 2px 0 rgb(0 0 0 / .05)`): Panels, cards, stat cards, and buttons at rest.
- **Lift** (`0 4px 14px 0 rgb(0 0 0 / .10)`): Hovered panels, cards, and primary buttons.
- **Overlay** (`0 8px 30px 0 rgb(0 0 0 / .12)`): Toasts and floating surfaces.
- **Modal** (`0 20px 60px rgba(0, 0, 0, .15)`): Dialog boxes above a 40% black scrim.
- **Topbar** (`0 1px 4px rgba(0, 0, 0, .06)`): The only persistent chrome shadow.

### Named Rules

**The Hairline First Rule.** A surface is a white fill plus a 1px Hairline border. If the border is removed, the shadow alone must not be the only edge.

**The One-Step Lift Rule.** Hover raises a surface by exactly one shadow step and, for cards, 1px of translate. Do not stack multiple shadows or add glow on hover.

## Shapes

The form language is soft instrumentation: 12px for buttons, inputs, tabs, and navigation items; 14px for panels, cards, stat cards, and modals; 8px for small controls; and fully rounded pills for severity, status, role, and count badges. Borders are always 1px. Stat cards carry a 2px colored rule along the top edge as their only decorative geometry; toasts carry a 3px colored left edge.

The console logo is a 30px shield-and-antelope mark with a 6px container radius. The boot layer uses a different sigil: a 58px stroked hexagon containing "LS". Treat the hexagon as the boot mark and the shield as the console mark; do not swap them.

**The Instrument Radius Rule.** Corners live at 8, 12, or 14px; badges are pills. No 0px panels, no 24px blobs, no mixed corner families within one surface.

## Components

### Buttons
- **Shape:** 12px radius, 8px 14px padding, 12.5px/600 Inter, 0.3px tracking. Small variant: 5px 10px, 11.5px.
- **Primary:** Signal Blue fill, white text, 1px Rest shadow. Hover deepens to Signal Blue Deep and lifts to Lift; active scales to 0.98.
- **Secondary:** White fill, 1px Hairline border, Ink text. Hover fills Fog.
- **Danger:** 8% Severity Crimson fill, crimson text, 1px crimson-tinted border. Hover deepens the tint.
- **Success:** 10% Verified Green fill, green text, 1px green-tinted border.
- **Focus:** 2px `rgb(0 111 238 / .45)` outline with 1px offset. Do not remove the focus ring.
- **Labels:** Verb + object ("新建扫描", "保存更改", "删除项目"). Loading state replaces the label or shows a pending treatment.

### Chips and Badges
- **Severity:** Tinted background, colored text, 1px matching border, 10.5px/600, 999px radius, 2px 7px padding. Critical uses the deep red text (#CC2200) on a 12% red tint; high uses amber; medium uses violet; low uses blue; info uses green.
- **Status:** Tinted pill with a leading dot where the state is live. Active is green; interrupted/failed is amber or red; pending is slate.
- **Counts:** Small nav badges at 10px/700, 3px radius in the rail; topbar version badge is a 999px pill at 10.5px.

### Panels and Cards
- **Shape:** 14px radius, 1px Hairline, white fill, 1px Rest shadow.
- **Panel header:** Fog fill, 11px 16px padding, 13px/700 Inter title, hairline bottom. The header may carry a small colored dot or icon.
- **Item cards:** 14px radius, 14px 16px padding, 1px Rest shadow. Hover lifts to Lift and translates -1px. A 300px card is the practical floor; actions must not wrap vertically.
- **Stat cards:** 13px 15px padding, 2px colored top rule, 28px Syne value, 11.5px uppercase label, 11px subline.

### Inputs and Fields
- **Shape:** 12px radius, Fog fill, 1px Hairline border, 13.5px Inter, 8px 12px padding.
- **Focus:** Border becomes Signal Blue and a 3px `rgb(0 111 238 / .15)` ring appears. No glow beyond the ring.
- **Labels:** 11.5px uppercase label above the field with 0.8px tracking. Placeholder is Slate. Textareas use the same shell and a minimum height of 80px.
- **Selects:** Same shell as inputs; keep the native chevron or the browser default rather than inventing a custom arrow.

### Navigation
- **Topbar:** 52px white bar, 1px Hairline bottom, 0 1px 4px soft shadow. Logo 30px, product name 18px Syne 800, version pill, status dot, user chip.
- **Sidebar:** 236px white rail, 1px Hairline right border. Section labels are 10.5px uppercase Slate with 1.2px tracking; items are 13.5px with 12px radius and 9px 11px padding. Active: 8% Signal Blue fill, Signal Blue text, 600 weight. Hover: Fog fill. Counts sit at the far right in small tinted badges.
- **Status bar:** 26px white strip with 1px Hairline top; 10px Slate metadata and a 5px colored dot per item.

### Tables
- **Shape:** Inside a 14px panel; header Fog, 10.5px/600 uppercase Slate, 10px 15px padding; cells 12.5px Graphite, 11px 15px padding; hairline row separators; no vertical rules.
- **Hover:** Row background becomes `rgb(0 111 238 / .04)`. The whole row is the click target where a detail exists.
- **Density:** A 760px minimum width; horizontal scroll is acceptable, column crush is not.

### Terminal and Logs
- **Surface:** Terminal Navy (#1A2540) with 13px JetBrains Mono, 1.7 line-height, 220px max height, and a thin 3px scrollbar.
- **Structure:** Timestamp in a muted blue-gray (#4A6080), a bracketed level tag (OK green, INFO blue, WARN amber, ERR red, RUN mint), and a foam message. Messages break on long tokens.
- **Use:** Scan cards, live logs, and replay surfaces. This is the only dark in-app surface; do not use it for general content.

### Modals
- **Shape:** 660px wide, max 92vw, 14px radius, white fill, 1px Hairline Strong, Modal shadow, 40% black scrim.
- **Header:** 14px 20px padding, 16px Syne 800 title, close button in Slate. Body 18px 20px. Footer actions right-aligned, secondary then primary.
- **Behavior:** Clicking the scrim closes the dialog; the X and footer actions also close it. Destructive actions should name the object and use the crimson danger treatment.

### Boot Overlay (signature)
- **Field:** Full-screen radial gradient from deep green (#0A2218) through Boot Ink (#06120D) to near-black (#03060A), with a 34px grid, drifting particles, and 1px scanlines.
- **Mark:** 58px stroked hexagon with "LS", Phosphor glow, 2.6s pulse.
- **Type:** 30px boot title with 10px tracking, 12px protocol subtitle with 3px tracking, Phosphor and mint tints.
- **Ritual:** Three verification steps (authorization statement, health self-check, credentials) in bordered rows; the active row gets a Phosphor border and 0.22 alpha glow. Progress is a row of 13×8px blocks. The sound toggle sits top-right.
- **Purpose:** This is the only dark, atmospheric, ceremonial surface. It ends with a 650ms opacity/translate exit into the lit console.

### Chain Graph (signature)
- **Canvas:** 560×220 SVG on the Fog/Paper canvas, 1px Hairline border, 6px radius.
- **Nodes:** 110×36px rounded rectangles (6px radius) on two alternating rows; done nodes use a Signal Blue outline, pending nodes amber. Edges are 2px Hairline Strong lines with an arrow marker.
- **Labels:** Node label at 10px, target at 8px Slate. Allow enough vertical room for Chinese labels; do not let the label collide with the node border.

## Do's and Don'ts

### Do:
- **Do** start every screen on Paper (#FAFAFA) with white surfaces and Hairline (#E4E7EC) borders.
- **Do** use Signal Blue (#006FEE) for one primary action per view, the active nav item, and focus rings.
- **Do** set page titles at 24px Syne 800 with -0.5px tracking, and KPI values at 28px Syne 800.
- **Do** keep tables at 12.5px with 10.5px uppercase headers and 11px 15px cell padding.
- **Do** use 12–14px radii and the one-step shadow lift for every interactive surface.
- **Do** reserve the phosphor-green CRT world for the boot and authorization layer.
- **Do** translate status and audit enums into Chinese labels before rendering them.
- **Do** keep the version label synchronized between the boot protocol line and the topbar badge.

### Don't:
- **Don't** paint application pages with the boot layer's green, black gradients, or scanlines.
- **Don't** use pure black or neon glows in the console; Terminal Navy (#1A2540) is the only dark surface.
- **Don't** expose raw enum values such as `verified`, `building`, `auth_login`, or `EXPLOITED` in user-facing chips.
- **Don't** let three or four action labels wrap vertically inside a 300px card; use an overflow menu or a wider card.
- **Don't** repeat a section label as its only navigation item ("渗透工具 → 工具巡检").
- **Don't** add a second in-app theme or dark mode; the system is one light console plus one boot threshold.
- **Don't** rely on public CDN fonts or icons for self-hosted deployments; bundle them with the release.
- **Don't** ship the current watermarked logo PNG as final brand art; replace it with the clean production asset before external use.
- **Don't** treat the console as phone-ready; the fixed rail and dense tables are a desktop instrument.
