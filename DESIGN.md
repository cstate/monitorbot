---
name: cState MonitorBot web console
description: The existing cState identity applied to MonitorBot's browser console.
colors:
  brand-orange: "#F36B32"
  accent: "#bb3e16"
  accent-hover: "#963211"
  action: "#a93814"
  selection: "#ffdbcb"
  paper: "#fffdf9"
  surface: "#fff"
  ink: "#171918"
  secondary: "#575b58"
  line: "#d8dcd8"
  hover: "#f0f1ed"
  healthy: "#216b40"
  danger: "#be2440"
  warning: "#82520a"
  code-bg: "#202422"
  code-ink: "#eef1ec"
  accent-dark: "#ffab86"
  accent-hover-dark: "#ffc1a6"
  selection-dark: "#60301c"
  paper-dark: "#171918"
  surface-dark: "#202422"
  ink-dark: "#f3f4f0"
  secondary-dark: "#b4beb5"
  line-dark: "#424843"
  hover-dark: "#2d332f"
  healthy-dark: "#76d49d"
  danger-dark: "#ff93a8"
  warning-dark: "#e9c276"
  code-bg-dark: "#101310"
typography:
  headline:
    fontFamily: 'system-ui, -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif'
    fontSize: "27px"
    fontWeight: 700
    lineHeight: 1.2
    letterSpacing: "-0.03em"
  title:
    fontFamily: 'system-ui, -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif'
    fontSize: "18px"
    fontWeight: 700
    lineHeight: 1.5
  body:
    fontFamily: 'system-ui, -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif'
    fontSize: "15px"
    fontWeight: 400
    lineHeight: 1.5
  data:
    fontFamily: 'system-ui, -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif'
    fontSize: "14px"
    fontWeight: 400
    lineHeight: 1.5
  label:
    fontFamily: 'system-ui, -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif'
    fontSize: "13px"
    fontWeight: 600
    lineHeight: 1.5
  utility:
    fontFamily: 'system-ui, -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif'
    fontSize: "12px"
    fontWeight: 400
    lineHeight: 1.5
  code:
    fontFamily: "ui-monospace, monospace"
    fontSize: "13px"
    fontWeight: 400
    lineHeight: 1.7
rounded:
  control: "999px"
  field: "7px"
  code: "10px"
spacing:
  tight: "4px"
  label: "6px"
  compact: "8px"
  control: "12px"
  base: "16px"
  form: "18px"
  row: "20px"
  section: "24px"
  wide: "32px"
  major: "48px"
components:
  button-primary:
    backgroundColor: "{colors.accent}"
    textColor: "{colors.surface}"
    rounded: "{rounded.control}"
    padding: "9px 16px"
  button-primary-hover:
    backgroundColor: "{colors.accent-hover}"
  button-primary-dark:
    backgroundColor: "{colors.accent-dark}"
    textColor: "{colors.ink}"
    rounded: "{rounded.control}"
    padding: "9px 16px"
  button-secondary:
    backgroundColor: "{colors.surface}"
    textColor: "{colors.ink}"
    rounded: "{rounded.control}"
    padding: "9px 16px"
  button-secondary-hover:
    backgroundColor: "{colors.hover}"
  button-text:
    textColor: "{colors.action}"
    padding: "0"
  input:
    backgroundColor: "{colors.surface}"
    textColor: "{colors.ink}"
    rounded: "{rounded.field}"
    padding: "9px 11px"
  navigation-current:
    backgroundColor: "{colors.accent}"
    textColor: "{colors.surface}"
    rounded: "{rounded.field}"
    padding: "10px 12px"
---

# Design System: cState MonitorBot web console

## Overview

**Creative North Star: "The cState operator console"**

Warm paper, clear ink and ember actions bring the established cState identity into a compact browser workspace. Operational information lives in flat rows and open content planes. The cState vector wordmark supplies identity; the console's type and controls support fast reading and direct actions.

This document records the current `dashboard/` web console only. Its implementation authority is `dashboard/style.css`, `dashboard/index.html` and the existing interaction code. The surface contract remains in `.impeccable/surfaces-dashboard.md`. It does not establish a new product identity, native macOS control system, backend contract, or design system for every cState application. The rejected blue shell is not a visual reference for new console work.

**Key Characteristics:**

- Exact cState vector geometry and the original orange mark.
- Warm neutral content planes with ember actions and selection.
- Compact system typography, flat data rows and restrained borders.
- Focused connection entry followed by the authenticated workspace.
- System light/dark appearance and a distinct phone navigation layout.

## Colors

Ember supplies action and selection while warm neutrals carry most of the visible area; operational states retain their own semantic colors.

Frontmatter values are the palette authority. The sidecar's synthesized tonal strips support preview inspection only.

### Primary

- **cState orange** (`brand-orange`): the canonical logo's orange center. Preserve the artwork's fill and vector geometry.
- **Ember** (`accent`, `accent-hover`): filled action buttons and their hover state. The selected desktop navigation item keeps the light ember fill and white text in both appearances.
- **Action ink** (`action`): links, text buttons, keyboard focus, form caret and checkbox accent. Dark appearance maps this role to `accent-dark`.
- **Soft ember** (`selection`, `selection-dark`): browser text selection.
- **Light ember** (`accent-dark`, `accent-hover-dark`): filled actions in dark appearance, with dark ink text.

### Neutral

- **Warm paper** (`paper`, `paper-dark`): the page and workspace plane.
- **Surface** (`surface`, `surface-dark`): header, navigation, fields and secondary controls.
- **Ink** (`ink`, `ink-dark`): primary text and the wordmark lettering through `currentColor`.
- **Secondary ink** (`secondary`, `secondary-dark`): supporting data, timestamps, connection state and field placeholders.
- **Divider** (`line`, `line-dark`): row rules, field strokes and plane boundaries.
- **Hover wash** (`hover`, `hover-dark`): secondary-control and unselected-navigation hover.
- **Code plane** (`code-bg`, `code-bg-dark`) and **code ink** (`code-ink`): private previews and structured output; code ink is unchanged in dark appearance.

### Named Rules

**The Ember Action Rule.** Use ember for actions and current navigation; reserve healthy, danger and warning colors for operational meaning.

**The Appearance Pair Rule.** Resolve every neutral and semantic role through the stylesheet's light/dark variables. Keep the selected desktop navigation treatment stable across appearances.

Healthy, danger and warning roles use their matching dark tokens under `prefers-color-scheme: dark`. Status remains readable as text beside a dot; color is not the sole signal.

## Typography

**Heading and Body Font:** the system sans-serif stack recorded in the frontmatter.

**Code Font:** the system monospace stack, reserved for structured output.

**Character:** compact, direct application typography. There is no separate display face. Weight, spacing and alignment establish hierarchy without decorative text treatments.

### Hierarchy

- **Headline:** main workspace headings use the headline role. Phone section headings reduce to (25px); the connection heading also uses (25px), with a (1.25) line height.
- **Title:** secondary section headings use the title role; smaller inspector headings use (16px).
- **Body:** ordinary interface text uses the body role.
- **Data:** tables and several compact controls use the data role; the first data cell is generally semibold.
- **Label:** field labels use the label role. Connection labels are slightly larger (14px). Field-label text stays in natural case.
- **Utility:** table headers, generated mobile cell labels and several timestamps use the utility role.
- **Code:** structured previews use the code role and allow wrapping.

On phones, fields use (16px) text and primary row names become (16px). Age readouts and measurements use tabular numerals where the implementation declares them.

**The Operational Type Rule.** Establish hierarchy through heading size, label weight and row alignment. Do not turn utility labels into promotional eyebrows or display copy.

## Layout

The header is a shared horizontal plane with a minimum height of (72px). It can wrap its identity and connection controls on phones. The cState wordmark renders at (104px × 27px) on desktop and (92px × 24px) on phones, with MonitorBot separated by a quiet vertical rule.

The disconnected connection column is centered with a maximum width of (468px), including (24px) inline padding. Its contents align to the leading edge. On desktop its top margin is `clamp(48px, 13vh, 132px)`; on phones it is (48px). The connection task does not sit inside a card.

The connected desktop workspace uses a (208px) left rail and a flexible content column. Content has (24px 32px 48px) padding, a maximum width of (1500px), and `min-width: 0` so data can shrink safely. At the (700px) maximum-width breakpoint, the rail disappears, the native View select appears, and content padding becomes (20px 16px 36px). The breakpoint is a CSS viewport measurement.

The recorded spacing steps recur across field gaps, actions, rows and section boundaries. Forms generally use (18px) gaps and a maximum width of (680px); paired fields and wider form grids collapse to a single column on phones. Desktop tables align information in columns. Their existing phone adaptations use stacked rows and generated field labels, with row actions kept inside the row. A few dense historical or diagnostic tables retain deliberate horizontal scrolling.

**The Flat Row Rule.** Preserve list relationships with alignment, whitespace and divider lines. Do not replace operational rows with descriptive cards.

## Elevation & Depth

The console uses no box shadows or decorative gradients. Page, surface and hover tones establish planes; one-pixel borders distinguish the header, rail, fields and records. Sticky messages remain on the paper plane. Focus uses a visible outline rather than simulated elevation. No motion-duration or easing scale is established by this implementation.

## Shapes

Action buttons use capsule corners; fields and rail items retain the field radius. Code previews use the larger code radius. Status dots are circular (7px). Content rows, inspectors and disclosure sections use flat rules and open edges, without enclosing card silhouettes.

**The Canonical Mark Rule.** Reuse the exact cState vector geometry. The wordmark originates in `../../cstate-web/public/brand/cstate.svg`; the application icon derives from `../../cstate-macos/Assets/AppIcon.svg`. The web wordmark adapts its lettering through `currentColor`. Do not redraw the logo, substitute text for it, or introduce a shipping raster replacement.

## Components

### Buttons

Concise action labels in solid or outlined controls.

- **Primary:** ember fill, white text in light appearance, dark ink on light ember in dark appearance. Default minimum height is (44px).
- **Secondary:** surface fill, divider stroke and ink text; hover uses the hover wash.
- **Text:** action-colored text with no filled container; hover adds an underline with (4px) offset.
- **Targets:** header, refresh, row actions and navigation keep a (44px) minimum height. Row-action labels use (13px) on desktop and (14px) on phones. These are web roles, not native-platform sizing rules.
- **Focus / Disabled:** keyboard focus uses a (3px) action-colored outline with (3px) offset. Disabled filled controls use (0.5) opacity and a default cursor.

### Inputs / Fields

Visible labels above surface-filled fields, with a divider stroke and field radius. Shared padding is recorded in the frontmatter. Connection inputs have a (46px) minimum height. Phone View selection has a (44px) minimum height. Placeholders use secondary ink at full opacity; the caret uses the action role. Invalid fields use the danger border and nearby field feedback. Focus retains the shared outline.

### Navigation

The desktop rail uses full-width, leading-aligned labels with compact gaps and rounded selection. Unselected items use ink; hover uses the hover wash. The current page uses a fixed ember fill, white text and semibold weight. The phone View select exposes the same available destinations using a browser-native control. Existing capabilities and scopes determine which destinations appear.

### Status

A small semantic dot sits beside a readable state label. Connection status uses the same healthy dot when connected; dry-run context remains part of its text. Timestamps use secondary ink. Preserve the actual state and action vocabulary instead of adding explanatory badges.

### Rows / Containers

Tables and their phone row adaptations are the principal data container. Row names lead; secondary data aligns beneath its column heading or mobile field label; actions remain adjacent. Dividers provide structure. Inspector sections and native disclosures reveal detailed forms without adding descriptive card bodies.

### Connection / Workspace State

The credential form leads while disconnected. Optional account sign-in appears as a disclosure when supported. Buttons show the existing connecting or signing-in busy label and disable during the request. Failed authentication leaves the form visible and focuses the invalid field or its feedback; the workspace appears after successful connection and its initial data loading. The token field clears after success. Disconnect clears the in-memory token and reloads the shell. Preserve the existing account, provider and scope behavior rather than treating this visual system as a new authentication contract.

## Do's and Don'ts

### Do:

- **Do** reuse the canonical cState SVG geometry and preserve the orange mark.
- **Do** use the established light/dark roles for content, fields, actions and status.
- **Do** keep operational content in aligned, flat rows with nearby actions.
- **Do** preserve visible labels, keyboard focus and field-specific error feedback.
- **Do** verify desktop and phone CSS viewports after meaningful visual changes.

### Don't:

- **Don't** add descriptions to cards or introduce cards to explain ordinary operational rows.
- **Don't** add unnecessary secondary labels, promotional eyebrows or generic SaaS copy.
- **Don't** revive the rejected blue shell or replace cState with an invented identity.
- **Don't** infer native macOS geometry or suite-wide rules from this browser console.
- **Don't** turn screenshot backing-pixel dimensions into layout tokens; captures may reflect browser zoom and image scaling.

### Phosphor icons and disclosures

The inline symbol subset uses Phosphor Regular from `@phosphor-icons/core` 2.1.1, with its MIT notice in `dashboard/PHOSPHOR-LICENSE.txt`. It matches the Astro site's `/brand/#icons` guidance. Navigation icons are 20px, action/detail icons 16px and disclosure chevrons 20px (16px inside diagnostic tables). Icons inherit `currentColor`, remain decorative to assistive technology and sit beside existing text labels. No CDN, icon font or additional client framework is loaded.

Native `details`/`summary` supplies disclosure semantics and keyboard behavior. Browser triangles are replaced with the official regular caret geometry: right when closed, down when open. The full summary row is clickable, at least 44px high, visibly focused and aligned with table content. Reduced motion removes caret transitions.

The monitor table prioritizes name, state, observation age and controls at intermediate widths; phones retain their existing stacked rows. Phone detail links place the caret at the trailing edge. Exact observation times remain in semantic `time` elements and hover titles; compact ages advance with the existing ten-second refresh-age timer.
