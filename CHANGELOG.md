# Changelog

All notable changes to the Societies Elections platform are documented in this file.

## [0.2.2] - 2026-12-07

### Fixed
- Styled `.modal-content` alongside `.modal-card` in `assets/css/style.css` so the Ballot Confirmation (`#confirm-modal`) and Formal Poll Closure (`#close-polls-modal`) dialogs render with a solid white card backdrop, rounded corners, shadow, and gold top accent border (#20).

## [0.2.1] - 2026-12-07

### Fixed
- Fix `APP_ENV=production` instantiation failure on new Sandbox or immediately-open organizations by avoiding redundant `syncVoterRoll()` on brand-new databases and scoping the production roll freeze strictly to active paid organizations (closes #18).

## [0.2.0] - 2026-12-07

### Added
- Client Organizer user accounts (`src/PlatformAuth.php`, `platform_users` table in `platform.sqlite`): Platform Super-Admin can create approved organizer accounts, approve/suspend self-registered accounts, and reset passwords directly in `/setup` (closes #12, #13).
- Public organizer self-registration on `/setup` gated by 7-layer anti-spam (disguised text honeypot, HMAC >=4s time-trap + single-use replay lock, JS human-interaction proof, content heuristics, and DB rate limiting) requiring Super-Admin approval before sign-in (#13).
- Server-side Sandbox / Unpaid Demo billing gate (`sandbox` -> `pending_verification` -> `active`) across `TenantConfig`, `TenantManager`, `VoteEngine`, `voter_portal.php`, `layout_top.php`, and `setup.php`: unpaid client organizations remain strictly in sandbox rehearsal mode with real voter tokens, Voter Dispatch CSV, and Standalone Deployment ZIP locked until payment is verified (#14).
- Proof-of-payment submission (M-Pesa/Bank/Pesalink reference + sanitized receipt upload stored outside webroot) and Super-Admin verification console that resets sandbox rehearsal data and unlocks deterministic Voter Dispatch CSV & Standalone ZIP downloads upon approval (#15).
- Expanded unit, HTTP security, RBAC, anti-spam, and Playwright E2E coverage (#16).

## [0.1.2] - 2026-12-07

### Added
- Strict-CSP accessible Show/Hide password toggle (`assets/js/password-toggle.js`) on Platform Admin sign-in (`/setup`), Returning Officer PIN setup (`/setup` Step 2), and Returning Officer sign-in (`/results`) with Playwright E2E coverage (closes #10).

## [0.1.1] - 2026-12-07

### Security
- Automatically isolate runtime `tenants/` and `data/` storage one level above `html/` on nginx+Apache shared hosts so static frontends can never expose SQLite databases, tenant secrets, or raw uploads over HTTP (closes #8).
- Add `storage_isolated` readiness check in `/api/health` and live post-deploy assertion in `deploy-prod.yml`.

## [0.1.0] - 2026-12-06

### Added
- Bootstrapped independent multi-organization voting and AGM governance platform from `choir` v1.8.1 (closes #1, #2, #3, #4, #5, #6).
- Config-driven per-tenant architecture (`TenantConfig`, `TenantManager`, `Database`, `VoteEngine`) with isolated SQLite WAL databases and dynamic brand theming.
- Multi-position and multi-seat atomic ballot casting, per-position cutoff tie-break run-offs, constitutional fractional quorum tracking, and Opera Mini stateless fallback.
- Bundled `Societies Elections Demo` presentation mode using the 8 neutral mock candidates with one-click demo reset at `/` and `/demo`.
- Platform-admin-gated 4-step Setup & Instantiation Wizard (`/setup`) supporting live tenant creation (`/<org-slug>/`) and standalone deployment pack export (`.zip`).
- Automated unit, HTTP security, cross-tenant isolation, and cross-browser Playwright E2E test suites plus Angry Hosting FTPS deployment workflows.
