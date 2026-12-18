# Day 34 — Visual refinement, accessibility and Playwright CI

Branch `feat/day-32-standalone-login`, starting from `7ab98f0` with a clean tree. Nothing was committed, pushed, merged or deployed. Follows [DAY-31-AUTH-AUDIT.md](DAY-31-AUTH-AUDIT.md) and [DAY-33-AUTH-VERIFICATION.md](DAY-33-AUTH-VERIFICATION.md), both unchanged.

Sections 2–6 are **automated** verification. Section 7 lists what is **manual and not done**. Nothing in this report claims a screen reader, password manager or Windows High Contrast was used, because none was.

## 1. What changed

Inspection first: both pages already followed the Editorial Intelligence design with no overflow at any width, so this was refinement, not redesign. Measured findings drove the changes.

| Finding (measured) | Change |
|---|---|
| Inputs, button and password toggle were 40 px | 44 px (`Button size="lg"`, `min-h-11`, toggle `w-11`) |
| The two "other entrance" links were 21–32 px tall | `py-1.5` target, now at least 24 px |
| The form `h1` was `text-lg`, weaker than the display headline beside it | New optional `CardHeader titleClassName`; sign-in uses `type-display text-2xl` |
| Session notice and failure message sat *below* the fields, so a screen reader met them last | Both moved to the top of the form; notice linked to the username field, failure message to the password field with `aria-describedby` |
| No spoken loading state; success region was created on demand | One persistent `aria-live="polite"` region (deliberately without `role`, so it never competes with the notice): "Signing in…", "Signed in. Redirecting…" |
| Forced colours: the button, notices and alerts lost their only boundary (a fill); on the admin page the wordmark reticle vanished (ivory stroke on forced white) | `forced-colors:border` on buttons, notices and alerts; rings hidden; inverse wordmark strokes `CanvasText`. Found by looking at a forced-colors screenshot |
| `scripts/e2e-real-backend.sh` used `mktemp -t name` | Fails on GNU/Linux (CI). Now `mktemp "${TMPDIR:-/tmp}/soclite-e2e-creds.XXXXXX"`. Found by reading the script before writing the CI job |

**Analyst `/login`:** stronger heading hierarchy, 44 px controls, roomier form rhythm (`space-y-5`), larger field errors (`text-sm`), message above the fields, link target. **Admin `/login/admin`:** same changes through the shared `AuthForm`; the deep-teal panel, "Administrator access" overline and coral hairline are unchanged; the wrong-portal warning in the signed-in card now fades in and has a forced-colors border. No authentication logic was touched or duplicated.

**Motion.** No new keyframes and no dependency. The notice, failure message, unconfirmed-sign-out warning and admin "no access" message now use the existing 160 ms `fade-in`. Existing: form column `rise-in`, rings `settle`. The spinner is the only repeating motion, only while loading. The global `prefers-reduced-motion` rule collapses all of it (a test now covers the failure message too). Nothing delays input.

Files: `AuthForm.tsx`, `AuthScreen.tsx`, `LoginPage.tsx`, `AdminLoginPage.tsx`, `components/ui/Card.tsx`, `components/ui/buttonStyles.ts`, `components/Wordmark.tsx`, `e2e/auth-ui.mocked.spec.ts`, `playwright.config.ts`, `.github/workflows/ci.yml`, `scripts/e2e-real-backend.sh`, `DESIGN.md`, `docs/development.md`, `docs/KNOWN-LIMITATIONS.md`, this report.

## 2. Automated results

Run on this machine, Chromium **headless shell 1259** installed with `npx playwright install chromium` (the build Playwright 1.66.0 pins; **no `E2E_CHROMIUM_PATH` override**).

| Check | Result |
|---|---|
| Playwright, project `mocked` | **46 passed** (28 existing + 18 new) |
| Playwright, project `real-backend` (real FastAPI, throwaway MongoDB on `127.0.0.1:27018`) | **21 passed** |
| Vitest | **834 passed**, 53 files |
| ESLint, `tsc -b`, `tsc -p tsconfig.e2e.json`, Prettier `--check` | clean |
| `npm run build` | succeeds |
| Backend suite | **not run**: no backend code changed |

After the real-backend run: 0 leftover `soclite_e2e_*` databases, no credentials file. The Compose stack was not touched.

New mocked tests, for both portals unless noted: 44 px controls and 24 px link; failure message precedes the fields and is referenced by the password field; the polite region says "Signing in…" then clears; forced-colors borders on card, input, button and alert; reflow at 640×360, 427×240 and 320×256; autofill attributes (`autocomplete=username` / `current-password`, `name`), toggle is `type=button`, keeps the typed value both ways and makes no login call; reduced-motion on the failure message (analyst); signed-out notice precedes the fields and is referenced by the username field (analyst).

## 3. Responsive QA (automated, Chromium)

Both portals at 320, 375, 390, 768, 1024 and 1440 px: `scrollWidth == clientWidth` everywhere, form and button inside the viewport, no control under 24 px. Panels stack above the form below `lg` and the decorative rings and long text are dropped on narrow screens. Screenshots (not committed, outside the repo): `/tmp/d34/shots/_login-*.png`, `_login_admin-*.png`, `state-error.png`, `state-forced-*.png`, `state-zoom400_*.png`.

## 4. Forced colours and zoom: what the evidence is

- **Forced colours** is *emulated* (`forcedColors: 'active'` in Chromium) and checked by computed borders and by looking at screenshots. It is not Windows High Contrast.
- **Zoom** is *viewport equivalence* (200 % ≈ 640 px, 300 % ≈ 427 px, 400 % ≈ 320×256 CSS px), not real browser zoom. It proves reflow, no horizontal scroll, and that a focused control is within the viewport width.

## 5. Playwright CI

`.github/workflows/ci.yml` gains two jobs, separate from the existing `frontend` job so a browser problem cannot redden lint/unit and the unit job never waits for a browser:

- **`e2e-mocked`**: `npm ci`, `npx playwright install --with-deps chromium` (official installer; fetches the build pinned by the locked version plus OS libraries), `npm run e2e`. No backend, no database, no secrets.
- **`e2e-real`**: a `mongo:8` service container that lives only for the job (the pattern the backend job already uses), `uv sync --frozen`, the same browser install, then `scripts/e2e-real-backend.sh`. The harness refuses a non-loopback database, creates a uniquely named one, seeds accounts with random per-run passwords in a 0600 file and drops everything on exit. It never points at production and needs **no repository secret**.
- `playwright.config.ts`: when `CI` is set, `forbidOnly` and an HTML report; on failure the report and traces are uploaded (`actions/upload-artifact@v7`, 7 days). Retries stay 0 so flakiness is not hidden. Playwright was not upgraded.

**Not verified:** neither job has run on a GitHub runner. The workflow parses (Prettier YAML check) and the same commands pass locally, but the first real run may expose Linux-only problems; the `mktemp` defect above is an example that local runs could not reveal. If `e2e-real` proves unreliable, it can be dropped without affecting the rest.

## 6. Accessibility: what is verified

Verified by automated tests: tab order, visible 2 px focus ring, focus placement after validation and failure, toggle (fixed name, `aria-pressed`, `type=button`, value preserved), `role="alert"` / `role="status"` and their DOM order and `aria-describedby` links, persistent polite region, `aria-busy`, one `h1`, landmarks, reduced motion, forced-colors borders, reflow, autofill attributes, contrast tokens (existing tests).

Design reasoning (not a screen-reader result): a `role="status"` node present at page load is not reliably announced, so the notice is placed first in reading order and also attached to the username field, to be read when focus arrives. When a redirect focuses the heading, the notice follows immediately.

## 7. Manual checks still required (not performed)

1. **VoiceOver (macOS/Safari) and NVDA (Windows/Firefox or Chrome):** is the session-ended notice read on load or only on reaching the username field; is the wrong-portal warning read before the fields; are "Signing in…" and the failure message spoken; is the toggle read as "Show password, toggle button, pressed".
2. **Password managers** (Chrome, Safari Keychain, 1Password): offer to fill, fill both fields, save after success, and the toggle does not interfere. Only the attributes are verified.
3. **Windows High Contrast** on a real device.
4. **Real browser zoom** to 200/300/400 % with a keyboard walk-through.
5. **Firefox and WebKit:** only Chromium is configured.
6. Touch on a real phone.

## 8. Remaining issues

- Items 1–6 above; `e2e-real` unproven on a runner.
- Carried from Days 31/33 and not addressed today: per-IP limiter behind NAT/CDN, lockout of the only admin, no MFA or password recovery, no HSTS in the repo's nginx config, non-revocable 15-minute access tokens, no "session ended" notice when the refresh cookie expired while the browser was closed.
- The Vite dev server is started by Playwright with `reuseExistingServer: false`; a developer's own server on port 5174 must be stopped first.

## 9. Recommended Day 35

1. Push the branch, watch the two new CI jobs, and fix whatever the runner reveals.
2. Do the manual pass in section 7 and record results here.
3. Add Firefox/WebKit projects to the mocked suite if the manual pass finds engine differences.
4. Decide on password recovery / MFA before any public deployment (Day 31 risks R1–R3).
