# PhishGuard AI — Validation Report

**Validation date:** 2026-10-14  
**Scope:** Static source checks and offline behavior in the supplied build environment. This is not a claim of zero defects or production certification.

## Checks completed successfully

- Local smoke suite passed: phishing indicators, exact source-grounded evidence, defanged URL normalization, clean-message baseline, and conservative human-review defaults.
- The deterministic rule engine compiled using strict TypeScript options (`strict`, ES2022 target) with the globally available TypeScript compiler.
- TypeScript/TSX syntax transpilation passed for 14 source files with no syntax diagnostics. This is a **syntax check**, not a full semantic typecheck.
- JavaScript syntax passed for the CLI, generated shared-rule mirror, extension scripts, service worker, and scripts.
- All project JSON configuration files parsed successfully.
- CLI `--help` invocation passed; remote endpoint validation rejects non-HTTPS origins except localhost.
- CLI local rule fallback returned a suspicious 43/100 result with two evidence entries for a job offer explicitly requiring a registration fee; the shared web and CLI rule engines matched exactly on six representative fixtures.
- 1,000 randomized text inputs were exercised against the deterministic rules; scores stayed within 0–100 and every returned evidence fragment was present in the source.
- Extension manifest paths were checked against packaged files. No `.env.local`, production env file, or `.key` file was found in the source tree.
- Source review checked request body limits (including streamed bodies), image MIME/base64/magic-byte checks, no-store API responses, server-side provider secrets, and the rule that extracted URLs are never visited.

## Checks not completed in this environment

- `npm install` did not finish before the execution environment's time limit, so the framework dependencies were not available locally.
- Therefore, the complete `npm run check` pipeline did **not** complete here. A full Next.js production build, semantic TypeScript check across all dependencies, ESLint run, and Vitest suite still need to run after dependencies are installed.
- No live Gemini requests were made because no API keys were supplied.
- The Supabase SQL migration was reviewed but not applied to a live project; hosted RPC behavior, access permissions, and persistent rate limiting require an integration check.
- Vercel deployment and real browser-extension loading need your accounts/deployment. The optional Capacitor wrapper was not compiled into an APK; Android Studio and the Android SDK are required for that step.

## Release gate before real-world reliance

1. Use Node.js 22, run `npm install`, then `npm run check`.
2. Apply `supabase/migrations/001_init.sql`, set server-side environment variables, and verify `/api/health`.
3. Test the primary Gemini key, then deliberately invalidate it to verify fallback-key behavior; test both keys unavailable to confirm the rules-only fallback.
4. Test suspicious and clean messages, images, decoded QR payloads, rate limiting, and mobile layouts on the deployment target.
5. Load the extension unpacked and configure its server origin. Never enter Gemini or Supabase secrets into extension/mobile settings.

## Interpretation

This is a defensive triage aid built from heuristics and optional model analysis. It can produce false positives and false negatives. A low score does not establish safety, and no external email/message is blocked, deleted, or reported by this project. Confirm uncertain findings independently before acting.
