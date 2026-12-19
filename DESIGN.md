# SOC-Lite Design System: Editorial Intelligence

The visual language of the SOC-Lite console. It is a calm, editorial, light-only interface for people who read security data for a living: warm paper, one muted teal, a single restrained coral, a serif for headings and a mono face for technical facts.

**Source of truth is the code, not this file.** Tokens live in [`frontend/src/theme/tokens.css`](frontend/src/theme/tokens.css), base and typography rules in [`frontend/src/theme/base.css`](frontend/src/theme/base.css). If they disagree with this document, the code wins; fix the document.

## 1. Principles

1. **Paper, not screen.** Warm ivory surfaces, hairline borders, soft warm shadows. Never pure white, never a black "hacker" theme, no neon, glow, matrix effects, threat-map clichés or invented statistics.
2. **One accent, one highlight.** Muted teal carries interaction. Coral is an editorial highlight (a dot, a hairline, an inline error tint) and **never** means severity.
3. **Meaning is never colour alone.** Severity and status always pair colour with a label and a shape.
4. **Dense but breathable.** 14 px interface text, generous gaps between sections, restrained radii.
5. **Facts only.** Copy states what the product really does. Interface claims (for example "actions are recorded in the audit log") must be true.
6. **The client is a courtesy, the server is the boundary.** Role-based hiding, guards and separate entrances are UX. Authorization is enforced by the API on every request.

## 2. Colour

Two layers. `--ref-*` are raw palette steps that components cannot reach; the semantic `@theme` tokens below are the only names components use. Tailwind's default palette is removed, so `bg-red-500` and friends compile to nothing.

| Role | Tokens | Notes |
|---|---|---|
| Page and surfaces | `bg` (ivory), `surface` (cream), `surface-raised`, `surface-sunken` | Sand scale `#fffefa` to `#1f1b16` |
| Text | `text`, `text-muted`, `text-subtle`, `text-disabled`, `text-inverse` | `text-subtle` still meets 4.5:1 |
| Borders | `border` (decorative), `border-strong`, `border-control` (inputs, at least 3:1) | |
| Accent (muted teal) | `accent`, `accent-hover`, `accent-active`, `accent-fg`, `accent-soft`, `accent-ink`, `focus` | Teal 600 is the working accent |
| Coral highlight | `coral`, `coral-bright` (decorative marks only), `coral-soft`, `coral-ink`, `coral-fg` | Rose-leaning so it never reads as "high" orange |
| Ink panel | `panel`, `panel-raised`, `panel-text`, `panel-muted`, `panel-line` | Deep teal. Used only by the administrator sign-in. Do not use it to build dark mode |
| Severity | `sev-{critical,high,medium,low,info}` with `-soft` (tint) and `-ink` (text) | Always with label and shape |
| Status | `status-{ok,warning,danger,info}` with `-soft` / `-ink` | State, not severity |
| Charts | `chart-grid`, `chart-axis`, `chart-line`, `chart-area` | Aliases of existing tokens |

Every text and UI pairing is asserted against WCAG AA in `frontend/src/theme/tokens.contrast.test.ts` (4.5:1 for text, 3:1 for control borders, focus ring and marks). **A new colour token needs a contrast assertion in the same change.**

## 3. Typography

| Face | Token | Use |
|---|---|---|
| **Fraunces** (variable serif) | `font-display`, utilities `type-display`, `type-numeral` | `h1`/`h2`, page titles, editorial headlines, KPI numerals |
| **Inter** (variable sans) | `font-sans` (default) | All interface text, labels, buttons, tables |
| **JetBrains Mono** (variable) | `font-mono`, utility `type-data` | IPs, hostnames, ids, timestamps, raw log lines, technical captions. No ligatures, tabular and slashed zero |

All three are self-hosted through `@fontsource-variable` (the CSP allows only `'self'`: no external fonts, scripts or images).

Scale (`text-*`): 2xs 11 px (overlines only), xs 12, sm 13 (dense tables, badges), **base 14 (default)**, lg 16 (lead, card titles), xl 20, 2xl 26 (page titles), 3xl 34 (KPI numerals), 4xl 44 (hero numerals). `type-overline` is a small, uppercase, letter-spaced label. Display headings use a slightly negative tracking and `text-wrap: balance`.

## 4. Space, shape, elevation

- Spacing: Tailwind's 4 px base plus roles `gutter` (1.5 rem page edge), `card` (1.25 rem), `stack` (1 rem), `section` (2 rem).
- Radii: modest, `sm` 0.25 rem to `xl` 1 rem. `full` only for dots and avatars. No pills, no oversized corners.
- Shadows: warm-brown tinted, low and soft (`shadow-xs` to `shadow-lg`). Elevation is subtle; borders do most of the work.

## 5. Components and conventions

Reuse before inventing. Shared pieces live in `frontend/src/components/ui`:

- `Button` (`primary` teal, `secondary` outlined, `ghost`; `loading` shows a spinner, sets `aria-busy`, blocks activation), `LinkButton` for navigation.
- `Card` / `CardHeader` / `CardBody`: cream surface, hairline border, `shadow-sm`. Pages use `h1`; cards default to `h2`.
- `Field` + `TextInput` / `Select` / `Textarea`: the label is always visible, placeholders are not labels. Inline errors are text in `coral-ink` linked with `aria-describedby`, with `aria-invalid` on the control.
- `Badge`, `SeverityBadge`, `StatusBadge`, `StatTile`, `Table`, `EmptyState`, `ErrorState`, `Skeleton`, `Wordmark` (the sighting-reticle mark; `tone="inverse"` on the ink panel).
- Icons: `lucide-react`, decorative ones `aria-hidden`.

### Application layout

`AppShell`: a 15 rem sidebar from the `lg` breakpoint (64 rem), a drawer below it, a sticky 3.5 rem top bar, content capped at `max-w-7xl`. The sidebar groups pages (Monitor, Respond, Govern) and lists admin and analyst areas only for roles that can use them. Navigation filtering is a convenience; the router guards and the API are the controls.

### Sign-in pages

Outside `AppShell`, in `AuthLayout`: no sidebar, top bar, data-source label or links into the application.

- Two parts: an **editorial panel** (a column from `lg`, a compact header above the form below it) and the **form column**, which is the page's `<main id="main">`.
- **Analyst sign-in `/login`**: ivory-sunken panel, an overline with a small coral dot, a Fraunces headline, a short description, a mono caption, and quiet sighting rings drawn with `border-strong`.
- **Administrator sign-in `/login/admin`**: the same composition and the same form, with the deep-teal `panel`, an "Administrator access" overline, a single coral hairline, and rings in `panel-line`. Related but immediately distinguishable; not a separate design system.
- The form is one shared component. Entrances differ in presentation only; which role is admitted is decided by the server's answer.
- **Sizing.** Sign-in inputs, the password toggle and the submit button are 44 px (`Button size="lg"`, `min-h-11`); the card title is a 1.5 rem Fraunces `h1`; the "other entrance" link has a 24 px+ target. The rest of the application keeps 40 px controls.
- **Message placement.** The notice and the failure message sit at the top of the form, before the fields, so reading order matches announcement order. The notice is linked to the username field (`aria-describedby`) and the failure message to the password field, so each is read again when focus reaches that field. A persistent polite region (no role, so it never competes with the notice) says "Signing in…" and "Signed in. Redirecting…".
- **Notices** use the existing tints, never new colours: an `accent-soft` status line for "Your session has ended. Sign in again to continue." and "You have been signed out." (`role="status"`), and a `coral-soft` alert for failures (`role="alert"`). A notice states what happened and never shows session details.
- **Honest outcomes.** If a sign-in must be undone (a non-administrator on the administrator entrance), the page says "signed out" only when the server confirmed it. Otherwise it warns that confirmation failed, offers a retry, and keeps the form away so nobody signs in on top of a live session.
- **Day 36 verification.** The production build was inspected in Chromium at 1440, 768, 390 and 320 px and at 200–400 % zoom equivalents (device-scale emulation, not real browser zoom): no horizontal overflow and no design change was needed.
- **Not-found for signed-out visitors** is a standalone page (no navigation, a link to sign in). Signed-in users keep the shell.

## 6. Motion

Restraint. Motion explains a change; it never decorates.

- Durations `--duration-fast` 120 ms, `base` 200 ms, `slow` 320 ms; easings `ease-standard`, `ease-emphasized`.
- Sign-in motion, all CSS: the form column rises in once (`rise-in`), the decorative rings fade in once (`settle`), and notices and failure messages fade in (`fade-in`, 160 ms). Nothing delays interaction (inputs are usable while the entrance plays) and nothing moves continuously except the loading spinner.
- Keyframe tokens: `fade-in` (160 ms), `rise-in` (320 ms, a short 0.5 rem rise for an arriving card), `settle` (640 ms fade for large, quiet decoration). Skeleton `animate-pulse` and the button spinner are the only repeating motion, and only while loading.
- No parallax, no looping backgrounds, no attention-seeking effects, and no animation library: CSS keyframes and transitions only.
- `prefers-reduced-motion: reduce` collapses all animation and transition durations globally (`base.css`); charts also stop animating through `usePrefersReducedMotion`.

## 7. Accessibility

- WCAG 2.2 AA is the floor. Contrast is tested (section 2).
- A 2 px teal focus ring (`:focus-visible`, offset 2 px) on every interactive element, with a forced-colors fallback.
- Landmarks: skip link first, one `main`, one `h1` per page. The sign-in pages have no `banner`/`navigation`.
- Errors are announced (`role="alert"`) and linked to their fields; busy states use `aria-busy`; status text uses polite live regions.
- Controls are at least 40 px tall (44 px on the sign-in pages); disabled placeholders are truly disabled.
- **Forced colours** (`forced-colors: active`): backgrounds are dropped, so every meaning carried by a fill also has a border. Buttons get a `ButtonText` border, notices and alerts a border, the decorative rings are hidden, and the inverse wordmark strokes use `CanvasText`. Verified in an emulated forced-colors browser, not on Windows High Contrast.
- Keyboard first: every flow works without a pointer; modals and drawers use native `<dialog>` and restore focus.

## 8. Responsive behaviour

- One breakpoint carries the layout shift: `lg` (64 rem). Below it, navigation is a drawer and two-column pages stack.
- No horizontal page scroll at 320 px. Tables scroll inside their own container.
- Decorative elements (rings, long descriptions, captions) are dropped on narrow screens before content is.

## 9. Adding to the system

1. Use an existing token or component. If none fits, add a semantic token (never a raw hex in a component) and a contrast assertion.
2. Pair colour with text and shape for anything that carries meaning.
3. Keep copy factual and calm. No hype, no fear.
4. Check the page at 320 px and 1280 px, with the keyboard, and with reduced motion enabled.
