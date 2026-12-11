# Studge Pass — design brief and competitive teardown

Phase 6b. This document is the written UX teardown the design system is judged
against in the self-critique. It describes behaviour and weaknesses, not
visual identity — nothing here is copied from any product's look and feel.

## What each product does well

- **1Password**: excellent keyboard-first flow and Travel Mode; strong item
  categories and document storage; polished watchtower-style health checks.
  The vault concept is clear and the CLI is first-class.
- **Bitwarden**: genuinely free and open source, which builds trust; collections
  and organisation sharing are simple; the send/ephemeral-share feature is
  genuinely useful.
- **Proton Pass**: clean, uncluttered UI and strong alias/email integration;
  the brand feels coherent end to end.
- **Dashlane**: strong dark-web monitoring marketing and a guided "security
  score" that tells users what to fix first; decent onboarding.
- **Apple Passwords**: zero-friction — it is already on the device, uses
  biometrics, and syncs silently; passkey autofill is the best in class.

## Where each frustrates users

- **1Password**: the UI is dense; power features (CLI, SSH, watchtower) are
  hidden behind menus; subscription cost and account-family complexity annoy
  individual users; the visual design feels corporate-cold.
- **Bitwarden**: the UI feels utilitarian and dated; many flows need too many
  clicks; the free tier is generous but the app nags about premium; import
  from other managers is clunky.
- **Proton Pass**: aliases and extra features push the Proton ecosystem; the
  vault UI is sparse to the point of feeling empty; purple-heavy branding
  reads "tech bro", not "trustworthy".
- **Dashlane**: expensive for what individuals get; the dashboard is a wall
  of marketing cards; desktop app is heavy and slow to start.
- **Apple Passwords**: Apple-only, so cross-platform users suffer; no secure
  notes flexibility, no sharing outside the ecosystem, no CLI.

## How Studge Pass beats each one

- vs **1Password**: calm, uncluttered screens with one primary action each;
  every feature free forever (no subscription psychology); the same health
  scoring, but shown as a quiet ring, not a marketing dashboard.
- vs **Bitwarden**: a design system built for clarity first — 8-pt grid,
  generous whitespace, strong type hierarchy; import/export is a first-class
  guided flow, not an afterthought.
- vs **Proton Pass**: a warm, human palette (deep teal + warm neutrals, no
  purple gradients), real empty states that teach, and Indian-script
  typography done properly (Noto Devanagari/Tamil/Telugu/Bengali bundled, so
  Hindi and Tamil item names never break layout).
- vs **Dashlane**: no dark-web-marketing wall; the security dashboard is one
  honest ring plus a short fix-list; the app starts instantly because it is
  a lean native shell.
- vs **Apple Passwords**: cross-platform by design, fully open source, with
  passkeys and a CLI — plus end-to-end encryption the relay can never read.

## Brand personality

Calm, confident, warm, trustworthy — Indian roots, global feel. Deep teal
primary (trust, depth), warm teal-biased neutrals, clear semantic colours.
Motion 150–300 ms ease-out, disabled under `prefers-reduced-motion`. Touch
targets >= 44 px. Light and dark themes designed separately, WCAG 2.2 AA
(aiming AAA on body text).

## Self-critique (Phase 6b, against the teardown above)

Five weakest points found when comparing the mockups/screens to this brief,
and what was done about each:

1. **Brand presence was text-only** — the app header had no logo mark.
   Fixed: `design/brand/logo.svg` now renders in the app header and Storybook.
2. **`Banner` required children**, forcing empty wrappers for title-only
   alerts. Fixed: children are optional; App error and Onboarding errors use
   title-only critical banners.
3. **App empty vault has no CTA** — the mockup shows "Add your first item",
   but the shell has no add-item command yet. Recorded as a follow-up (wire to
   import/add in the next phase); the empty state text explains why.
4. **Dark theme follows the OS only** — no in-app light/dark toggle yet.
   Deliberate for now (system-first, matches Apple Passwords behaviour); a
   toggle can set `data-theme` later without token changes.
5. **Revealed secrets do enter the DOM** (`<code>` in ItemDetail) — mitigated
   by clearing React state on lock and on the 30 s clipboard countdown
   (vitest `state.test.ts`), reveal/copy being the only plaintext bridges, and
   the no-raw-HTML source scan; recorded as R-0702/R-0710.
