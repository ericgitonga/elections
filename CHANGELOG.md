# Changelog

All notable changes to the Societies Elections platform are documented in this file.

## [0.12.3] - 2026-12-18

### Fixed
- **Shared-Host SQLite Non-URI Fallback & Degraded Tenant Visibility (`src/Database.php`, `src/TenantManager.php`, `src/Pages/admin.php`, `tests/test_voting.php`)** (#233):
  - Added `Database::openExistingSqlitePdo()` so `createTenantConnection()`, `openTenantReadOnly()`, and `openTenantExistingForMaintenance()` prefer SQLite URI syntax (`sqlite:file:<path>?mode=rw|ro`) where supported and cleanly fall back to plain `sqlite:<path>` on hosts where `libsqlite3` lacks `SQLITE_USE_URI` or PHP `open_basedir` rejects `file:` DSNs — while preserving all `#231` M-10 fail-closed guarantees (re-verifying `isValidExistingSqliteFile()`, validating C-level no-create open via `SQLite3` without `SQLITE3_OPEN_CREATE` when available, and enforcing `PRAGMA query_only = ON` for read-only connections).
  - Updated `TenantManager::listTenants()` and `src/Pages/admin.php` so tenants whose database temporarily fails to open remain visible in the Super-Admin dashboard with a `DB Unavailable` status pill instead of being silently dropped from the list.
  - Added unit regression test `Test 43` (43/43 unit, 31/31 HTTP passing) exercising the non-URI fallback and degraded tenant listing.

## [0.12.2] - 2026-12-17

### Security, Privacy & DPA 2019 Medium Hardening (Codex Adversarial Pairing — #223–#227, #229–#231)
- **Atomic Registration Replay Lock & Rate-Limit Quota (`src/PlatformAuth.php`, `src/Pages/setup.php`)** (#223):
  - Combined `form_nonces` replay checking and 3-tier `auth_attempts` registration rate-limit reservation inside one `BEGIN IMMEDIATE` transaction (`PlatformAuth::reserveRegistrationNonceAndRateLimits()`), checking `form_nonces` first so replayed tokens never consume IP/global quota and rate-limit denials roll back without burning unused nonces.
  - Restricted `EE_SKIP_REG_DELAY` strictly to local test harnesses (`EE_TESTING` or `development` + `cli-server`), silently dropped rate-limit bursts with generic confirmation on `/setup`, and checked required registration checkboxes before burning registration quota.
- **Verifiable Candidate Acceptance Evidence & Separate Versioned DPA Processing Terms (`src/Database.php`, `src/NominationEngine.php`, `src/PlatformAuth.php`, `src/Pages/setup.php`, `src/Pages/nominations_committee.php`, `src/Pages/privacy.php`)** (#224):
  - Bumped tenant schema to `v7` (SQLite + idempotent MySQL column migrations) adding `consent_confirmed_at` and `consent_basis` on `nomination_decisions`; `NominationEngine::processAndPopulateNomineesList()` now refuses publishing any legacy/unattested accepted nominee lacking explicit acceptance evidence, and declining/resetting clears both fields.
  - Bumped platform schema to `v5`, adding `dpa_terms_version` and `dpa_terms_accepted_at` on `platform_users`; added standalone versioned **Platform Data Processing Terms** (`#data-processing-terms`, `2026-12-17-dpa-terms-v1`) on `/privacy` and separated `/setup` self-registration checkboxes (`reg_privacy_consent` vs `reg_dpa_terms`).
- **Section 29 Privacy Notice Alignment, Zero `/privacy` Telemetry, Cookie Inventory & Seal Accuracy (`src/Pages/privacy.php`, `src/VoteEngine.php`, `src/TenantConfig.php`)** (#225):
  - Removed `recordVisit()` from `/<slug>/privacy` so viewing the privacy notice logs zero telemetry.
  - Aligned `VoteEngine::getPiiRetentionStatus()` to pick the earlier of formal closure and elapsed scheduled poll close (matching the notice's "whichever occurs first"), documented `PHPSESSID` cookies/session lifetimes, added `php_mail` and honest deployment/cross-border transfer caveats plus offline export Controller custody, and added `TenantConfig::effectiveSigningAlgorithm()` + read-only recorded `closure_seal` detection so Ed25519 vs HMAC-SHA256 disclosures match runtime reality.
- **Atomic Claim-Before-Send Outbox Lock for Nominee Emails (`src/Database.php`, `src/NominationEngine.php`, `src/Pages/nominations_committee.php`, `src/VoteEngine.php`, `src/TenantManager.php`)** (#226):
  - Added `nominee_dispatch_log` (tenant schema `v7`, SQLite + MySQL) with `claimNomineeDispatchSlot()` / `finalizeNomineeDispatchSlot()` under `BEGIN IMMEDIATE` wired into both `send_nominee_notice` and `request_nominee_profile`.
  - Stored strictly structured non-identifying `result=...` codes in `nominee_dispatch_log.note` (never raw recipient emails), mapped thrown mail transport exceptions to `unknown_delivery` (non-auto-retryable in bulk), cleared `nominee_dispatch_log` during Sandbox-to-Live activation and nominations reset, and scrubbed both `recipient_email` and any `@`-bearing notes in `VoteEngine::anonymizePostElectionPii()`.
- **Tenant Purge Receipt Cleanup, Metadata Minimization & Durable Orphan Retry (`src/PlatformAuth.php`, `src/TenantManager.php`, `src/Pages/admin.php`, `src/Pages/setup.php`)** (#227):
  - Added `PlatformAuth::retireAndPrunePaymentsForTenant()` and `TenantManager::purgeTenantWithSummary()` to retire pending payments, minimize unapproved payment metadata, delete unapproved receipt files while preserving approved 7-year statutory tax receipts, and surface a structured copy-custody completion inventory.
  - Added `PlatformAuth::listOrphanedUnapprovedReceipts()`, `PlatformAuth::retryOrphanedReceiptCleanup()`, and a Super-Admin `/admin` `retry_receipt_cleanup` action so failed receipt deletions remain retryable even after the tenant directory has been removed.
- **Kenya DPA s.33 Adult-Eligibility Declaration & Fail-Closed Public Register Default (`src/TenantConfig.php`, `src/Pages/setup.php`, `src/Pages/register.php`)** (#229, #230):
  - Defaulted omitted `modules.register` to `false` in `TenantConfig::fromArray()` (keeping explicit opt-in on the bundled demo).
  - Added `governance.controllerAdultEligibilityConfirmed` (`controller_adult_eligibility` checkbox in `/setup` Step 2), enforced on `/setup` submission whenever `mod_register` is checked and at runtime on `/<slug>/register` (HTTP 404 when unconfirmed).
- **Fail-Closed Missing/Empty Tenant SQLite Guard & Atomic CLI Provisioner (`src/Database.php`, `router.php`, `scripts/init_tenant_db.php`, `src/TenantManager.php`)** (#231):
  - Opened existing non-demo SQLite tenant stores strictly with `sqlite:file:<path>?mode=rw` (C-library no-create), validated SQLite header/non-zero size and `voters` table presence, restricted `autoSeedTenant()` strictly to demo or explicit `$allowProvision = true`, and added a clean HTTP 503 guard in `router.php` (keeping `/<slug>/privacy` accessible).
  - Added `scripts/init_tenant_db.php` to validate `seed_voters.json`, initialize/verify a temporary SQLite DB, flush WAL, and atomically publish `election.sqlite` under tenant lock (documented in standalone export `README-DEPLOY.txt`).
  - Expanded unit (`Test 42`, 42/42 passing) and HTTP security (`HTTP 31`, 31/31 passing) regression suites. (Deferred architectural backlog: `#228` individual operator accounts + MFA.)

## [0.12.1] - 2026-12-17

### Security, Privacy & Reliability Hardening (Codex 3-Round Adversarial Pairing — #218–#221)
- **Single-Use, Short-Lived, Revocable Signed Voter Invitations (`src/Database.php`, `src/VoteEngine.php`, `src/Pages/voter_portal.php`, `src/TenantManager.php`, `src/Pages/results.php`)** (#218):
  - Bumped tenant schema to `v6`, adding `voter_invites` storing strictly `HMAC-SHA256` digests (`invite_hash`) of random 128-bit `jti` nonces with an unconditional `MAX_INVITE_TTL_SECONDS` (7-day) ceiling bounded strictly to the closing grace deadline (refusing post-close issuance).
  - Replaced reusable invitation verification on POST with atomic `VoteEngine::consumeSignedInviteToken()` inside `BEGIN IMMEDIATE` (rejecting replays, revoking sibling unconsumed invites for the same voter, and logging `INVITE_REDEEMED` with hashed prefix only) while keeping `GET ?invite=` strictly read-only.
  - Eliminated read-time invite minting on `GET /results` and revoked prior unconsumed invites on Returning Officer email reissue (`send_voter_email`).
- **Tenant Media Publication Allowlist, Immediate Withdrawal Revalidation & Retryable Cleanup (`src/TenantConfig.php`, `src/Pages/tenant_media.php`, `src/TenantManager.php`, `src/NominationEngine.php`)** (#219):
  - Restricted public `/media/<file>` serving strictly to live `config.json` publication references (`logoUrl`, `governingDocumentUrl`, published candidate portraits) with `Cache-Control: public, no-cache, must-revalidate` and strong `ETag` (`304`) for immediate revocation on withdrawal.
  - Gated unpublished draft nominee portraits (active non-declined `nomination_decisions.photo_url`) strictly to authenticated tenant Returning Officer or Super-Admin sessions with `Cache-Control: private, no-store, max-age=0`; unlisted/declined/orphan files return `404`.
  - Added retryable `TenantManager::pruneUnreferencedNomineeMedia()` (distinguishing unreadable `uploads/` directories from absent ones), wired into nomination publication/withdrawal (`MEDIA_PRUNE_INCOMPLETE` audit event on failure) as well as independent maintenance sweeps (`scripts/enforce_retention.php` and `/admin`).
- **Authoritative 3-Phase Restartable Billing Approval & Dashboard Recovery (`src/Database.php`, `src/TenantConfig.php`, `src/TenantManager.php`, `src/PlatformAuth.php`, `src/Pages/admin.php`)** (#220):
  - Bumped platform schema to `v4`, adding `activation_phase` and `activation_started_at` on `payment_submissions`, and persisted `billing.approvedPaymentId` on tenant `config.json`.
  - Split activation so `platform.sqlite` commits authoritative payment approval (`status = 'approved', activation_phase = 'payment_approved'`) BEFORE `billing.status = 'active'` is published (`prepareTenantForLiveActivation` keeps `pending_verification`; `finalizeTenantLiveActivation` publishes `active` idempotently).
  - Added an authenticated, CSRF-protected **Resume Activation** action (`Approved — Finalization Pending`) and pending-action accounting on `/admin` for interrupted Phase-3 activations.
- **Post-Election PII Retention Durability, Read-Only Inspection & Maintenance Safety (`src/Database.php`, `src/VoteEngine.php`, `scripts/enforce_retention.php`, `src/Pages/admin.php`)** (#221):
  - Added `Database::openTenantReadOnly()` (`PRAGMA query_only = ON`) and `Database::openTenantExistingForMaintenance()` so retention inspection and sweeps never create, migrate, or auto-seed missing tenant databases.
  - Triggered retention on either formal closure or elapsed `pollsCloseTimestamp`, persisted `pending_checkpoint` transactionally before committing DB scrubs, stopped swallowing `dispatch_log` and `seed_voters.json` unlink errors, ran a single authoritative `PRAGMA wal_checkpoint(TRUNCATE)` before marking completion, and kept incomplete/failed runs visible in overdue monitoring (`--check-overdue`, `--json`, and `/admin` overdue & unavailable-store banners).
  - Expanded unit (`Test 41`, 41/41 passing) and HTTP security (`HTTP 30`, 30/30 passing) regression suites.

## [0.12.0] - 2026-12-17

### Added
- **Returning Officer Nominee Congratulation, Accept/Decline & Photo/Write-Up Email (`src/Mailer.php`, `src/Database.php`, `src/NominationEngine.php`, `src/Pages/nominations_committee.php`, `assets/js/nominations.js`)** (#216):
  - Added `Mailer::buildNomineeNotificationEmail()` and `Mailer::sendNomineeNotification()` (sharing a unified validated SMTP/Resend/php_mail/Demo-simulator dispatcher with `sendNomineeProfileRequest`) sending a standard Returning Officer message that congratulates each nominee, asks whether they **ACCEPT** or **DECLINE**, and invites accepting nominees to reply with their brief goals write-up and passport-style photograph.
  - Added per-nominee **Email Nominee / Resend Notice** buttons and a bulk **Email All Unnotified Nominees** action (`committee_action=send_nominee_notice`) in Section 1 of the Confidential Nominations Register (`/<slug>/nominations`), complete with an inline email preview panel, `notified_at` delivery timestamps, automatic exclusion of declined nominees, and per-target concurrency/instanceId/mutability revalidation.
  - Bumped tenant schema to `v5` with an idempotent `notified_at` migration on `nomination_decisions` and `NOMINEE_NOTIFIED` audit logging; synthesized `@demo.example` addresses on Demo nominees so Demo users can test-drive simulated outreach end-to-end.
  - Added unit (`Test 40`), HTTP security (`HTTP 19c`, `HTTP 29`), and Playwright E2E (`E2E 4n`) regression coverage.

## [0.11.1] - 2026-12-17

### Security & UX
- **Persistent 2-Step Super-Admin Purge Confirmation Modal (`bootstrap.php`, `assets/js/purge-confirm-modal.js`, `assets/css/style.css`, `src/Pages/admin.php`, `src/Pages/setup.php`)** (#214):
  - Replaced the single native `window.confirm()` prompt on Super-Admin instance purge actions across `/admin` and `/setup` with the same GitHub-style persistent 2-step confirmation modal used when deleting a business listing in Busherian Biasharas:
    - **Step 1:** Prominent danger warning callout (`Unexpected bad things will happen if you don't read this!`) and explicit intent check (`No, Keep Instance` vs. `Yes, I am sure — Proceed`).
    - **Step 2:** Type-to-confirm exact case-sensitive organization name (`confirm_org_name`) to unlock the final `I understand, purge this instance` submit button, implemented via strict-CSP external JS (`assets/js/purge-confirm-modal.js`, zero inline scripts/handlers) with `Escape` and backdrop dismissal.
  - Enforced server-side exact organization-name (`confirm_org_name`) and `expected_instance_id` verification on both `/admin` and `/setup` `purge_tenant` POST handlers so missing, wrong, or wrong-case confirmations are rejected without touching the instance.
  - Added unit (`Test 39`), HTTP security (`HTTP 27`), and Playwright E2E (`E2E 4m`) regression coverage.

## [0.11.0] - 2026-12-16

### Added & Hardened (Multi-Lens Scrutiny Implementation — #199–#203, #206–#212)
- **Cryptographic Verifiability, Hash-Chained Ballot Ledger & Public Bulletin Board (`src/Database.php`, `src/TenantConfig.php`, `src/TenantManager.php`, `src/VoteEngine.php`, `src/Pages/verify.php`, `src/Pages/safeguards.php`, `src/Pages/report.php`)** (#206):
  - Bumped tenant SQLite/MySQL schema to `v4`, adding `chain_seq`, `prev_hash`, and `ballot_hash` to `ballots` and `runoff_ballots` so every cast ballot is linked into an append-only SHA-256 chain.
  - Generated dedicated per-tenant Ed25519 signing keypairs (`sodium_crypto_sign_keypair()`, with deterministic `HMAC-SHA256` fallback when `ext-sodium` is unavailable), published public keys on `/<slug>/safeguards` and `/<slug>/verify`, and signed immutable poll-closure tally certificates (`certified_crypto_seal`).
  - Added the public `/<slug>/verify` Cryptographic Verification & Bulletin Board for post-closure receipt inclusion lookup (confirming inclusion without exposing choices) and `?download=verify_bundle` JSON download (strictly respecting seal, publication, and `winners_only` gates).
- **Mechanical Poll-Closure Accounting Invariant Judge & Provenance-Tagged Reports (`src/VoteEngine.php`, `src/ReportGenerator.php`, `src/PdfBuilder.php`, `src/Pages/report.php`)** (#210, #211):
  - Added `VoteEngine::verifyElectionInvariants()` mechanically verifying 6 mathematical and cryptographic invariants (ballot conservation, zero orphan primary votes, run-off conservation & zero orphan run-off votes, per-position/per-ballot selection ceilings, primary & run-off SHA-256 hash-chain continuity, and certified closure snapshot parity).
  - Wired invariant enforcement directly into `VoteEngine::setPollsClosed(true)` so any detected discrepancy blocks closure and logs `INVARIANTS_FAILED` (recording `INVARIANTS_VERIFIED` on clean seal).
  - Embedded structured `provenance` metadata (source snapshot, Merkle root, chain tip, invariant status, key fingerprint, and verified closure signature) into `ReportGenerator::buildReportData()`, `/<slug>/report`, and `PdfBuilder::renderElectionReportPdf()`.
- **Independent Read-Only Scrutineer Console, Constitutional Proxy Caps & Pre-Flight Simulator (`bootstrap.php`, `router.php`, `src/TenantConfig.php`, `src/VoteEngine.php`, `src/Pages/scrutineer.php`, `src/Pages/results.php`, `src/Pages/setup.php`)** (#207, #208, #209):
  - Added `/<slug>/scrutineer` authenticated via per-tenant Scrutineer PIN (`ee_is_scrutineer_session()`, strictly isolated from Returning Officer and Super-Admin roles) displaying live turnout, quorum progress, Merkle root/chain tip, invariant checks, and anonymized audit events with zero interim tallies and zero member PII.
  - Enforced configurable constitutional proxy mandate caps (`maxProxiesPerHolder`, default `3`, `0` = unlimited) and unconditional self-proxy & blank-holder blocking inside `VoteEngine::setAttendanceStatus()`.
  - Added `VoteEngine::runPreFlightDiagnostics()` surfaced in Returning Officer Review Mode above **Confirm Design & Finalize Portal** to catch missing candidates, electorate/quorum gaps, missing portraits, schedule mismatches, crypto health, and mail transport status before finalization.
- **Kenya Data Protection Act, 2019 Compliance (`src/Pages/privacy.php`, `scripts/enforce_retention.php`, `src/Database.php`, `src/PlatformAuth.php`, `src/VoteEngine.php`, `src/Pages/setup.php`, `src/Views/layout_bottom.php`)** (#201, #202, #203):
  - Added standalone non-collapsed Section 29 Privacy & Data Protection Notice at `/privacy` (platform scope) and `/<slug>/privacy` (organization controller scope) with Controller/Processor split, Sub-Processor & Cross-Border transfer table, per-category retention schedule, and ODPC/data-subject rights timelines — loading zero external CDNs or fonts.
  - Added automated post-election 30-day voter contact PII anonymization (`VoteEngine::anonymizePostElectionPii()` and standalone CLI sweep `scripts/enforce_retention.php`) scrubbing voter emails, telephones, `dispatch_log` recipient addresses, and `seed_voters.json` while preserving anonymous ballots, tallies, and hash chains.
  - Bumped platform schema to `v3` (`policy_version`, `consent_accepted_at` on `platform_users`) and required an explicit unbundled privacy & data-processing consent checkbox on `/setup` organizer self-registration.
- **Security Hardening, CI Extensions & Portfolio Audit Registration (`src/VoteEngine.php`, `src/PlatformAuth.php`, `.github/workflows/*.yml`, `tests/`)** (#199, #200, #212):
  - Extended `VoteEngine::sanitizeCsvCell()` to neutralize leading DDE pipe (`|`) and carriage-return (`\r`) formula vectors across all CSV exports (#199).
  - Blocked cross-tenant replay of any `approved` or active `pending` `payment_submissions.transaction_ref` inside `BEGIN IMMEDIATE` in `PlatformAuth::submitPaymentProof()` and `reviewPaymentSubmission()` with a new `idx_payment_ref_status` index (#200).
  - Enabled `sodium` PHP extension in `unit.yml`, `e2e.yml`, and `deploy-prod.yml`, registered `elections` in the daily automated multi-lens scrutiny portfolio (#212), and expanded unit (`Test 37`–`Test 38`, 38/38 passing), HTTP security (`HTTP 28`, 28/28 passing), and Playwright E2E (`E2E 4j`) test suites.

## [0.10.9] - 2026-12-16

### Security, Privacy & Integrity Hardening (Codex 5-Round Pairing Audit — #169, #182–#197)
- **Ballot Receipt Privacy & Coercion Protection (`src/Pages/receipt.php`, `src/Pages/submit_ballot.php`, `src/Pages/voter_portal.php`, `src/Pages/guide.php`, `assets/css/style.css`)** (#182, #183, #197):
  - Excluded the on-screen **Your Recorded Selections** card from print/PDF output via `.no-print` and `@media print` rules so printed/saved receipts are strictly participation-only and never serve as coercion proof.
  - Enforced a 10-minute absolute TTL and one-time rendering consumption on `selections_summary` (retaining only candidate-free receipt metadata on reload) and cleared prior voter receipt session keys (`last_receipt`, `authorized_receipt_id`, `practice_*`) on every subsequent voter authentication or failed sign-in for shared-device safety.
  - Added stable `data-testid` attributes to receipt and confirmation components and aligned `/guide` privacy & sandbox preview instructions (#169 R7-C5).
- **SQLite Durability, Run-Off Abstention Integrity & AGM Quorum Locks (`src/Database.php`, `src/VoteEngine.php`, `src/Pages/results.php`)** (#184, #185, #169):
  - Restored `PRAGMA synchronous = FULL` for crash-proof acknowledged ballot & platform durability while preserving zero-write read reconnects, and enforced explicit WAL journal mode verification independently of `PRAGMA user_version` (throwing `RuntimeException` on persistent WAL transition failure).
  - Bumped tenant schema to `v3` adding an anonymous `WITHOUT ROWID` `runoff_ballots` header table so abstaining run-off voters have verifiable anonymous ballot records alongside `ballots`.
  - Updated `VoteEngine::closeRunoffRound()` and `getPendingCutoffTies()` to evaluate decisive `runoff_votes` (not just consumption count) so all-abstention and legacy zero-vote run-off rounds are marked `void` and preserve the pending cutoff tie for relaunch; updated RO dashboard void badges and CSV export controls accordingly.
  - Made `VoteEngine::setPollsClosed()` idempotent when already in target state so concurrent RO submits cannot overwrite `certified_quorum_snapshot` (#169 R7-B3), and blocked `VoteEngine::recordCheckIn()` transactionally once primary polls close (#169 R7-B2).
- **Ballot Validation, Accessible Confirmation Modal & Nominee Dispatch Hardening (`assets/js/vote.js`, `src/Pages/submit_ballot.php`, `src/Pages/nominations_committee.php`, `src/NominationEngine.php`, `src/Pages/nominate.php`)** (#188, #189, #192, #169):
  - Unified JS and no-JS ballot completion via `require_explicit_decision=1` and added strict `VoteEngine::parseStrictBoolFlag()` for primary `abstain[...]` and `runoff_abstain` payloads.
  - Upgraded the ballot confirmation modal with focus trapping, `Escape` cancel, background `ballotForm.inert`, dynamic-viewport scrolling (`90dvh`), and live-state snapshot verification before sealing.
  - Hardened `request_nominee_profile` batch sends to revalidate tenant instance, mutability, and live nominee acceptance before each send, record delivery timestamps directly under exclusive `withTenantLock()` via `recordProfileRequestSentAfterDispatch()`, and propagate booking outcomes cleanly.
  - Allowed members to cleanly withdraw/clear their sole online nomination (#169 R7-B4) and rendered member nomination pickers using `configuredSeats` (#169 R7-B5).
- **`/setup` Draft Integrity, Session Isolation, CSV Parity & Standard Slate Hygiene (`src/Pages/setup.php`, `src/Pages/admin.php`, `bootstrap.php`, `src/TenantManager.php`, `src/TenantConfig.php`, `assets/js/setup.js`, `assets/js/results.js`)** (#186, #187, #191, #194, #195, #196, #169):
  - Stopped silently truncating >256 KB pasted voter rosters during `/setup` draft recovery (explicitly omitting oversize pasted text with an alert banner so no voters are dropped on resubmit).
  - Bound `setup_wizard_draft` to authenticated `actor_key` with a 15-minute TTL and centralized `ee_clear_platform_session()` across all login, logout, expiry, and revocation paths in `bootstrap.php`, `setup.php`, and `admin.php`.
  - Recognized `Voting Eligible` (with space) in CSV header aliases (#169 R7-A4), aligned client/server contact rules (Unicode whitespace trimming; contactless non-voting observers permitted; voting-eligible members require Email or Phone), and normalized non-string hex color POST types safely.
  - Fixed async slug-check race, submit-time validation retry loop, full-file UTF-8 `.txt` decoding, Standard Slate custom-title detachment, and RO Review Mode duplicate-preset enforcement + early-vote revocation button removal when early voting is disabled (#169 R7-B7).
  - Embedded real `instanceId` in `TenantManager::listTenants()` and enforced mandatory `expected_instance_id` verification on Super-Admin `/admin` purges (#169 R7-A5); preserved legacy numeric position IDs on voter removal (#169 R7-A3) and exact-case candidate deduplication (#169 R7-A6); hardened PDF `/stream` & commented `obj` scanning (#169 R7-A7) and Resend `from` address formatting (#169 R7-C4).
- **Kenya DPA Telemetry Retention Sweep, FTPS Safety & Cross-Browser CI (`scripts/prune_telemetry.php`, `router.php`, `.htaccess`, `.github/workflows/deploy-prod.yml`, `.github/scripts/ftps_deploy.py`, `tests/`)** (#190, #193, #169):
  - Extracted `VoteEngine::pruneExpiredVisits(bool $throwOnError = false)` closing read cursors before DELETE transactions, enforced 90-day cutoff on `getTrafficStats()` and CSV exports (#169 R7-C3), added standalone CLI sweep `scripts/prune_telemetry.php` (failing non-zero on unreadable directory or corrupt tenant), reserved `'scripts'` as a tenant slug, blocked `/scripts/` over HTTP, and included `scripts/**` in production deployment.
  - Hardened `.github/scripts/ftps_deploy.py` backup/retirement branches to require positively confirmed absence (failing closed on indeterminate `SIZE` returning `None`, #169 R7-C2).
  - Stopped swallowing Firefox/WebKit assertion failures as `SKIPPED` in `tests/test_browsers.py`, added print-media/modal/scoped `data-testid` E2E checks, and expanded unit (`Test 35`–`Test 36`, 36/36 passing) and HTTP security (`HTTP 26`–`HTTP 27`, 27/27 passing) suites.

## [0.10.8] - 2026-12-16

### Added
- **Spoof-Proof Cloudflare Real-IP Resolution (`src/VoteEngine.php`, `bootstrap.php`, `tests/test_voting.php`)** (#180):
  - Added `VoteEngine::normalizeIp()`, `VoteEngine::ipInCidr()`, and `VoteEngine::isTrustedCloudflareProxy()` covering all 15 published Cloudflare IPv4 CIDRs and 7 IPv6 CIDRs with dual-stack IPv4-mapped IPv6 unwrapping.
  - Updated `VoteEngine::getTrustedClientIp()` to trust `HTTP_CF_CONNECTING_IP` strictly when `REMOTE_ADDR` matches a published Cloudflare proxy CIDR, ignoring spoofed headers sent from untrusted origins.
  - Updated `ee_start_session()` in `bootstrap.php` to also honor `HTTP_X_FORWARDED_PROTO === "https"` strictly when behind a trusted Cloudflare proxy.
  - Added Test 34 in `tests/test_voting.php` verifying trusted IPv4/IPv6/mapped Cloudflare peers, spoofed header rejection, and malformed header fallback.

## [0.10.7] - 2026-12-15

### Fixed
- **Pre-Submit File Validation & Full Form Draft Preservation on `/setup` (`src/Pages/setup.php`, `assets/js/setup.js`, `assets/css/style.css`)** (#176, #177, #178):
  - Added immediate client-side file validation (`change`, Next-step navigation, tab navigation, and Step 4 submit) using `FileReader`/`slice` magic-byte inspection and strict CSP-compliant listeners in `assets/js/setup.js`:
    - **Organization Logo (`#org-logo`)**: rejects non-PNG/JPEG/WebP files (extension, MIME, and image header signature) and files over 5 MB with inline warning and red highlight.
    - **Constitution / Election Rules (`#governing-doc`)**: rejects non-PDF/DOCX/TXT files (extension plus `%PDF-`, ZIP/PK, or strict UTF-8 plain-text verification) and files over 10 MB with inline warning.
    - **Voter Roster CSV (`#voter-csv-file`)**: rejects non-CSV/binary files (`.xlsx`, `.pdf`, `.docx`, etc.), files over 5 MB, empty files, malformed CSV quotes, header-only files, and rows missing required Name or Email/Phone contact info; displays detected voter row count in sync with `#csv-preview-count` when valid.
  - Blocked advancing past Steps 1 or 2 and Step 4 submission while any attached file is invalid, jumping to and focusing the offending file input with an actionable message until replaced or cleared.
  - Preserved all Step 1–3 wizard entries across server-side `POST /setup` (`instantiate_tenant`) validation errors via a one-time session draft (`setup_wizard_draft`), strictly escaping every repopulated value via `htmlspecialchars(..., ENT_QUOTES, 'UTF-8')`.
  - Restored Step 1 identity/brand colors/mode card/live brand preview, Step 2 schedule/governance/modules/guide fields/pasted CSV rows (with automatic row count sync), and Step 3 exact submitted `positions[]` list with synchronized Standard Slate toggle pills.
  - Handled `registrar_pin` safely without persisting or echoing secrets in HTML/logs (showing a security re-entry note when previously provided) and rendered clear file re-attachment reminders next to previously attached file inputs.
  - Added regression coverage in `tests/test_http_security.php` (HTTP 25) and `tests/test_browsers.py` (`E2E 4j`, `E2E 4k`).

## [0.10.6] - 2026-12-15

### Added
- **Interactive Standard Slate Picker & Assistant Offices (`src/Pages/setup.php`, `assets/js/setup.js`, `assets/js/results.js`, `assets/css/style.css`)**:
  - Expanded the Standard Slate to 7 offices in ballot order by adding **Assistant Secretary** (`Deputizes for the Secretary`, 1 seat) and **Assistant Treasurer** (`Deputizes for the Treasurer`, 1 seat).
  - Pre-selected all 7 Standard Slate offices on `/setup` Step 3 as clickable toggle pills with **Select All (7)** and **Clear Slate** actions so organizers can simply click to unselect offices they do not need (or re-add them in canonical ballot order) without deleting cards one by one.
  - Added a **Select from Standard Slate (optional)** preset dropdown to newly added position cards in both `/setup` (`+ Add Position`) and the Returning Officer Review Mode editor (`/<slug>/results`), auto-filling title, description, and seat counts while staying synced with the toggle pills and disabling already-selected offices.
  - Added Step 3 empty-slate validation and Playwright E2E regression coverage in `tests/test_browsers.py`.

## [0.10.5] - 2026-12-15

### Added
- **Per-Position Abstain Checkbox with Mutual-Exclusion Grey-Out & Incomplete Ballot Submit Warning (`src/Pages/voter_portal.php`, `assets/js/vote.js`, `assets/css/style.css`, `src/VoteEngine.php`, `src/Pages/submit_ballot.php`)**:
  - Added an explicit **Abstain** checkbox card below every contested position on the voting portal (official primary, practice/simulation, and tie-break run-off ballots).
  - Enforced two-way mutual exclusion in `assets/js/vote.js` and `assets/css/style.css`: checking **Abstain** greys out and disables all candidate cards for that position; selecting any candidate greys out and disables the **Abstain** box for that position; unchecking re-enables the alternate choice cleanly.
  - Kept the submit button (`#cast-vote-btn`) clickable at all times and added a clear inline warning banner (`#ballot-validation-warning`) plus red highlighting on incomplete position sections whenever a voter tries to submit with required boxes still unclicked, smoothly scrolling to the first incomplete position.
  - Added backend per-position `abstain[<position_id>]` and `runoff_abstain` support in `VoteEngine` and `submit_ballot.php`, rejecting any conflicting candidate+abstain payload for the same position while recording explicit abstentions cleanly in turnout and on the voter's private confirmation receipt.
  - Added regression coverage in `tests/test_voting.php` (Test 33), `tests/test_http_security.php` (HTTP 24), and `tests/test_browsers.py` (`E2E 1b`).

## [0.10.4] - 2026-12-15

### Added
- **Voter-Only Recorded Selections Summary on Ballot Confirmation Receipt (`src/VoteEngine.php`, `src/Pages/receipt.php`, `src/Pages/guide.php`)**:
  - Updated `VoteEngine::castBallot()` (both official and dry-run/practice ballots) and `VoteEngine::castRunoffBallot()` to return an in-memory, position-ordered `selections_summary` array without storing any voter-to-ballot linkage in the database.
  - Added a private **Your Recorded Selections (Visible Only to You)** summary card on `src/Pages/receipt.php` displaying each position and the voter's chosen candidate(s) (or explicit abstention) strictly within the voting browser's ephemeral PHP session (which has already cleared voter identity tokens upon submission).
  - Preserved strict ballot secrecy: Returning Officer, Super-Admin, and any other browser sessions remain blocked from viewing any voter's receipt (`Receipt Verification Required`), and stateless cookie-less proxy redirects (`&rp=`) never embed candidate names into URL query strings or server logs.
  - Updated Voter Guide copy (`src/Pages/guide.php`) to reflect the private session-only confirmation summary, and added regression coverage in `tests/test_voting.php` (Test 32) and `tests/test_http_security.php` (HTTP 23).

## [0.10.3] - 2026-12-15

### Fixed
- **Gateway Timeout (504) & SQLite Contention Hardening (`src/Database.php`, `src/VoteEngine.php`, `src/TenantManager.php`, `src/Pages/nominations_committee.php`)**:
  - Eliminated per-request SQLite DDL, backfill, and `BEGIN IMMEDIATE` write-lock churn on normal read requests (`GET /`, `GET /api/health`) by gating `Database::initTenantSchema()` and `Database::forPlatform()` behind `PRAGMA user_version` (`v2`) and adding a fast read-only `SELECT 1 FROM voters LIMIT 1` guard in `Database::autoSeedTenant()`.
  - Applied `PRAGMA busy_timeout = 5000` before any journal-mode check, set `PRAGMA synchronous = NORMAL` for WAL connections to avoid per-commit `fsync` stalls on shared-hosting I/O limits, and only execute `PRAGMA journal_mode = WAL` when the database is not already in WAL mode.
  - Guarded `VoteEngine::recordVisit()` 90-day retention pruning with an indexed read probe (`SELECT 1 FROM page_visits WHERE visited_at < :cutoff LIMIT 1`) so normal page loads skip unconditional `DELETE` write transactions while preserving immediate retention pruning when expired rows exist.
  - Fixed a copy-paste lock-upgrade bug in `TenantManager::withTenantSharedLock()` that upgraded re-entrant `LOCK_SH` calls to `LOCK_EX` (an AB-BA `flock` deadlock hazard under concurrent traffic on instantiated organization tenants).
  - Refactored `request_nominee_profile` in `src/Pages/nominations_committee.php` so the exclusive per-tenant `flock` is only held while validating mutable state and snapshotting recipients — never across synchronous outbound SMTP/Resend network calls.
  - Added regression coverage in `tests/test_voting.php` (Test 31).

## [0.10.2] - 2026-12-15

### Added
- **Live Organization URL Slug Availability Check in `/setup`** (#171):
  - Added `TenantManager::checkSlugAvailability()` (`src/TenantManager.php`) and authenticated `GET /setup?check_slug=<slug>` JSON endpoint (`src/Pages/setup.php`, returning HTTP `401` when unauthenticated to prevent tenant enumeration) that validates format, reserved system slugs, and existing/in-progress tenant directories.
  - Upgraded the Step 1 URL Slug control in `/setup` to a composite host-prefix + slug input group (`assets/css/style.css`, `src/Pages/setup.php`) that highlights the slug portion in red (`#dc2626` border, `#fef2f2` fill, `#b91c1c` text) with an inline unavailability notice (`not available — please choose another`) whenever a chosen or auto-generated slug already exists or is reserved.
  - Wired real-time debounced and pre-navigation/pre-submit availability checks in `assets/js/setup.js` so unavailable slugs block advancing from Step 1 and form submission until changed, and flag in red on the Step 4 review summary.
  - Added regression coverage in `tests/test_voting.php` (Test 30), `tests/test_http_security.php` (HTTP 22), and `tests/test_browsers.py` (`E2E 4i`).

## [0.10.1] - 2026-12-11

### Security & Integrity Hardening (Codex 7-Round Adversarial Verification — #72, #73–#168)
- **Authentication, Session & Multi-Tenant Isolation (#73–#81, #137–#146, #154, #164, #168)**:
  - Separated rehearsal vs. official voting lifecycles under per-tenant exclusive/shared advisory locks (`TenantManager::withTenantLock`, `withTenantSharedLock`), bound all tenant sessions, CSRF tokens, payment reviews, RO mutations, and dispatch CSV rebuilds to persistent `instanceId` and `ownerUserId` checks under lock.
  - Enforced RO session idle/absolute timeouts on `/report` and `?download=audit_pdf`, removed email-only member impersonation on `/nominate`, atomically reserved new tenant slugs before media uploads, prevented stale requests from recreating purged tenant directories (`Database::createTenantConnection()`), and cleared setup session caches on expiry, revocation, and sign-in.
  - Enforced strict route-boundary `404` gates for disabled optional modules (`register`, `nominees`, `safeguards`, `practice`, `guide`), restricted sandbox reset RBAC, and aligned canonical origin precedence (`APP_CANONICAL_ORIGIN` > `CANONICAL_ORIGIN` > `APP_URL`).
- **Ballot Integrity, Secrecy, Quorum & Run-Off Correctness (#75, #80, #140, #149, #151, #155, #158, #161, #165, #168)**:
  - Eliminated insertion-order correlation in ballot and run-off tables (`WITHOUT ROWID` / composite keys), made results publication & public visibility mode atomic, and persisted an immutable `certified_quorum_snapshot` inside the poll-closure transaction while locking post-closure attendance edits.
  - Added unconditional `ballot_form_tail` truncation sentinel enforcement (blocking PHP `max_input_vars` truncation even on all-abstention ballots), capped new/mutated slates at 150 cumulative slots/seats while retaining compatibility for persisted legacy configs and legacy numeric position IDs, flagged legacy duplicate candidate display names, and preserved exact case-variant historical tally counts.
  - Recorded zero-ballot closed run-offs as `status = 'void'` so unresolved cutoff ties remain re-launchable, reloaded fresh `TenantConfig` under lock inside `setPollsClosed()` and `setEarlyVoteAllowed()`, and kept **Revoke Early** accessible in the RO dashboard for existing grants when early voting is disabled.
- **Nominations, CSV/Upload Validation & Mailer/PDF Hardening (#139, #145, #147, #150, #153, #156–#157, #160, #162, #166–#167)**:
  - Immediately pruned declined nominees and nominees losing their last backing nomination out of published `config.json`, re-verified nomination-backed candidates at finalization, and preserved configured seat capacity (`configuredSeats`) across partial-slate publications.
  - Hardened PDF upload inspection (`PlatformAuth::validateSafePdfFile()`) with token-aware stream scanning, indirect-`/Length` resolution, and zero-byte `/FlateDecode` fail-closed checks; hardened RFC 4180 CSV quote/newline/control-char parsing and strict `Eligible` header validation.
  - Embedded exact Adobe Type 1 Helvetica & Helvetica-Bold WinAnsi AFM advance widths in `PdfBuilder`, widened operational audit PDF timestamps so `YYYY-MM-DD HH:MM:SS` never truncates, and preserved printable display-name punctuation in `Mailer::formatAddressHeader()` within RFC 2047/5322 76-char folding limits.
- **Kenya DPA 2019 Privacy, FTPS Deployment Safety & CI Gates (#152, #159, #163, #166–#168)**:
  - Made Public Register opt-in by default in `/setup`, replaced inaccurate privacy copy on `/register`, added 90-day time-based pruning on operational telemetry (`VoteEngine::recordVisit()`), and documented telemetry categories, purpose, access, retention, and rights contact in `layout_bottom.php` and `safeguards.php`.
  - Enforced `.maintenance_deploy.json` fail-closed `503` gate at the top of `index.php` and `router.php` before loading application code, promoted gate entry points last, journaled `.deploy_manifest.json` alongside application files for rollback in `.github/scripts/ftps_deploy.py`, fixed live 6+6 code format guidance on `/guide`, and switched `.github/workflows/e2e.yml` PHP syntax linting to a fail-fast loop.
  - Expanded unit (`Test 22`–`Test 29`, 29/29 passing), HTTP security (`HTTP 17`–`HTTP 21`, 21/21 passing), and Playwright E2E suites. Deferred Round 7 Medium/Low follow-up notes tracked in #169.

## [0.10.0] - 2026-12-10

### Added
- **Configurable Scheduled Voting Window & Diaspora Local-Timezone Display** (#66):
  - Added `schedule.pollsCloseAt` and `schedule.votingWindowHours` in `TenantConfig` (`hasScheduledClose()`, `pollsCloseLabel()`, `votingWindowSummaryLabel()`, `isVotingWindowExpired()`) with flexible numeric hours (`0–720`, e.g. `24`, `48`, `72`) and exact closing timestamp inputs in `/setup` Step 2 (`src/Pages/setup.php`) and Review Mode Edit Timings (`src/Pages/results.php`, `src/TenantManager.php`).
  - Added strict-CSP `assets/js/schedule-clock.js` displaying each member's local browser timezone alongside EAT and a live closing countdown on `/<slug>/` and `/<slug>/guide`, plus fail-closed server-side cutoff enforcement in `VoteEngine::castBallot()`.
- **Public Winners-Only Dashboard Mode vs. Full RO/Admin Tally Report** (#67):
  - Added configurable `governance.publicReportMode` (`winners_only` | `full_tally`) in `/setup`, Review Mode, and 1-click **Publish Winners Only** / **Publish Results to Members** / **Switch Mode** controls on `/<slug>/results` (`VoteEngine::getPublicReportMode()`, `setResultsPublished()`).
  - In `winners_only` mode, public members accessing `/<slug>/report` and `?download=pdf` see only elected winners, aggregate turnout/quorum, and a Winners-Only PDF certificate (zero individual candidate vote counts or runner-up tallies), while Returning Officers and Super-Admins retain full tallies and all-candidate rankings.
- **Comprehensive Start-to-Finish System Operations & Audit Log PDF Export** (#68):
  - Added `ReportGenerator::buildOperationalAuditData()` and `PdfBuilder::renderOperationalAuditPdf()` (`/<slug>/report?download=audit_pdf`, strictly RO/Super-Admin authenticated with HTTP `403` for public visitors), compiling complete lifecycle configuration, nominations/dispatch/ballot integrity totals, and the chronological `audit_log` ledger with zero voter-to-ballot linkage.
- **Voter & Civic Education / Election Information Hub (`/<slug>/guide`, `/<slug>/info`)** (#69):
  - Built `src/Pages/guide.php` (routed in `router.php`, linked in `src/Views/layout_top.php` when `modules.guide` is enabled) presenting election milestones, voting window & local-timezone helper, 3-step participation guide, contested offices summary, Election Rules download, Practice Sandbox entry, and configurable committee notices/helpdesk notes editable in `/setup` and Review Mode.
- **Configurable Self-Nomination Governance & 1-Click "Nominate Myself" UX** (#70):
  - Added `governance.allowSelfNomination` (default `true`, configurable in `/setup` and Review Mode), server-side enforcement in `NominationEngine::submitNominationForm()`, and a 1-click **Nominate Myself** button per position on `/<slug>/nominate` (`src/Pages/nominate.php`, `assets/js/nominations.js`).
- Expanded unit (`Test 21`), HTTP security (`HTTP 16`), and Playwright E2E (`E2E 4h`) test suites.

## [0.9.4] - 2026-12-10

### Added
- **Testing-Period Full Nominations Reset (Nominees, Photos & Bios)** (#64):
  - Added `NominationEngine::canResetNominations()` and `NominationEngine::resetNominationsState()` (`src/NominationEngine.php`) alongside `TenantManager::clearTenantCandidates()` and `TenantManager::deleteUploadedNomineePhotos()` (`src/TenantManager.php`) so all nomination entries, Accept/Decline decisions, uploaded nominee/candidate passport photos (`nom_*`/`cand_*`), goals write-up bios, and populated ballot/`/nominees` candidates can be cleanly wiped and nominations reopened during the testing/review period.
  - Strictly preserves the accredited voter roll, election positions, organization logo (`org_logo_*`), and governing rules document (`governing_rules_*`), records a `NOMINATIONS_RESET` audit log entry, and permanently blocks resets once the portal design is finalized, the constitutional modification deadline passes, or polls formally close.
  - Added authenticated, CSRF-protected **Reset All Nominations** confirmation modal on the Electoral Committee Console (`/<slug>/nominations`, `src/Pages/nominations_committee.php`, `assets/js/nominations.js`) and **Reset Nominations** button on the Returning Officer Dashboard (`/<slug>/results`, `src/Pages/results.php`).
  - Added regression coverage in `tests/test_voting.php` (Test 20), `tests/test_http_security.php` (HTTP 15), and `tests/test_browsers.py` (`E2E 4g`).

## [0.9.3] - 2026-12-09

### Fixed
- **Setup Wizard Hidden-Step Validation & Unresponsive Instantiate Button** (#62):
  - Added `novalidate` and an inline `#wizard-validation-alert` banner on `#setup-wizard-form` (`src/Pages/setup.php`) and full cross-step validation across Steps 1–3 (`assets/js/setup.js`) so clicking **Instantiate Election Portal** on Step 4 can never be silently swallowed by browser constraint validation on hidden (`display: none`) wizard panels.
  - Clicking **Next** or **Instantiate Election Portal** with a missing/invalid field (such as a missing or `< 6`-char Returning Officer PIN, missing Voter Roster CSV, invalid slug pattern, or freeze deadline later than Polls Opening) now automatically jumps to that step, displays the exact step & field error banner, focuses the field, and shows `reportValidity()`.
  - Enriched Step 4 **Review Configuration** summary to surface Polls Opening, Returning Officer PIN readiness, and Voter Roster readiness up front, and added an immediate `Creating Election Portal...` submitting state on `#instantiate-submit-btn`.
  - Added Playwright E2E regression test `E2E 4f` (`tests/test_browsers.py`).

## [0.9.2] - 2026-12-09

### Fixed
- **Purge Stale Banner Cleanup, Deadline Validation & Early-Freeze Recovery** (#60):
  - Cleared cached `last_created_tenant`, `last_dispatch_rows`, and `last_dispatch_slug` session state on tenant purge (`/setup` and `/admin`) and failed instantiation, and gated the green `Live Election Ready` banner on `TenantManager::tenantExists()` so a purged/failed tenant can never render stale links that 404 (`src/Pages/setup.php`, `src/Pages/admin.php`).
  - Validated `edit_deadline_at <= polls_open_at` before storing uploaded logos or constitution documents so failed `/setup` submissions leave zero orphan directories on disk, and enriched server-side error messages with both formatted timestamps (`src/Pages/setup.php`, `src/TenantManager.php`).
  - Added live Step 2 client-side validation and `max` syncing between `#edit-deadline-at`, `#polls-open-at`, and `#polls-status-override` in `assets/js/setup.js` so organizers catch invalid freeze deadlines immediately before submitting Step 4.

### Added
- **Super-Admin Freeze Deadline Recovery (`Adjust Freeze`)** (#60):
  - Added `TenantManager::adminAdjustEditDeadline()` with strict safety guards (unfinalized, polls not closed, `0` ballots cast, audit-logged as `ADMIN_DEADLINE_ADJUSTED`) and inline **Adjust Freeze** drawers on `/admin` and `/setup` so an organizer who set an early rehearsal freeze time can unlock edits without purging the instance.
  - Added regression tests in `tests/test_voting.php` (Test 19) and `tests/test_http_security.php` (HTTP 14).

## [0.9.1] - 2026-12-09

### Changed
- **Committee Nomination Entry Placement** (#58): Moved the **Record Committee / Floor Nomination** bar (`Position`, searchable `Member in Good Standing`, `+ Add Nomination`) to the top of Section 1 (`1. Confidential Nominations Register`) in `src/Pages/nominations_committee.php` for immediate access above the per-position nomination blocks.

## [0.9.0] - 2026-12-09

### Changed
- **Position-Only Setup Wizard — Nominees Populated via Nominations Process** (#56):
  - Removed manual candidate inputs from `/setup` Step 3 (`src/Pages/setup.php`, `assets/js/setup.js`), renaming Step 3 to **Election Positions** (ordered from Chairperson down to Executive Committee with the 1-click **Load Standard Slate** preset).
  - Updated `TenantConfig` (`hasPopulatedCandidates()`, `positionsPendingCandidates()`, `getPracticePositions()`) to support newly created positions with zero initial candidates while keeping the Practice Sandbox working with mock candidates.
  - Added clear **Nominations in Progress** callouts on `/<slug>/` (`src/Pages/voter_portal.php`), `/<slug>/nominees` (`src/Pages/nominees.php`), and `/<slug>/results` (`src/Pages/results.php`), and enforced server-side guards blocking official ballot casting (`VoteEngine::castBallot()`) and permanent design finalization (`TenantManager::finalizeTenantDesign()`) until all contested positions are populated through the Nominations Process.
  - Expanded unit (`tests/test_voting.php`) and Playwright E2E (`tests/test_browsers.py`) test suites covering the full position-only setup → Nominations Process → auto-population → finalization workflow.

## [0.8.1] - 2026-12-09

### Added
- **Smart Header `Admin` Button** (#54): Added an `Admin` button to the shared portal header (`src/Views/layout_top.php`) that links to `/<slug>/nominations` (Electoral Committee Console, which provides access to Nominations & Returning Officer) on instantiated organization portals and to `/admin` (Platform Super-Admin Dashboard) on the root Presentation Demo portal, while keeping the `Returning Officer` button strictly inside the Committee Console.

## [0.8.0] - 2026-12-09

### Added
- **RO Winners' Dashboard, Full Written Results Report Page & Downloadable PDF** (#49, #50, #51, #52):
  - Added `src/ReportGenerator.php` to assemble certified election winners (across primary and closed tie-break run-off rounds), full all-candidate rankings per position, turnout/quorum statistics, and formal executive written report prose.
  - Added zero-dependency pure-PHP PDF 1.4 generator `src/PdfBuilder.php` producing branded multi-page A4 official reports (`/<slug>/report?download=pdf`) containing the Winners' Dashboard, Executive Written Report, complete results for all candidates, closed run-off breakdowns, RO certification & signature block, and `Page X of Y` footers.
  - Added a post-closure **Winners' Dashboard — Successful Candidates** section directly inside the Returning Officer Dashboard (`src/Pages/results.php`) displaying each elected candidate's portrait, position won, votes received, and vote share %, alongside **Open Full Written Report**, **Download Report PDF**, and a 1-click **Publish Results to Members** toggle (`VoteEngine::isResultsPublished()` / `setResultsPublished()`).
  - Built standalone Official Written Election Results Report page (`/<slug>/report`, `src/Pages/report.php`, routed in `router.php`) strictly returning `HTTP 403` before poll closure and before member release, and linked directly on the closed voter portal (`src/Pages/voter_portal.php`) once published.
  - Expanded unit (`tests/test_voting.php`), HTTP security (`tests/test_http_security.php`), and Playwright E2E (`tests/test_browsers.py`) test suites.

## [0.7.0] - 2026-12-09

### Added
- **Integrated Nominations Workflow** (#43, #44, #45, #46, #47):
  - Added `nominations` and `nomination_decisions` tables (`src/Database.php`, auto-migrated on existing tenant SQLite databases) and `src/NominationEngine.php` governing member-in-good-standing verification, nomination submission, Electoral Committee Accept/Decline decisions, flat & nested folder/ZIP ingestion of passport photos (`.jpg`/`.png`/`.webp`) and goals write-ups (`.txt`/`.md`/`.docx`), and final Submit auto-population into `config.json`.
  - Built member-facing Nomination Form (`/<slug>/nominate`, `src/Pages/nominate.php`, strict-CSP `assets/js/nominations.js`) listing all positions in ballot order (Chair down to Executive Committee) with a searchable combobox dropdown of all members in good standing (narrowing live by name, with native `<select>` no-JS fallback).
  - Built strictly Electoral Committee-only Nominations Console (`/<slug>/nominations`, `src/Pages/nominations_committee.php`) with Nomination Period Open/Close controls, Confidential Nominations Register with mutually exclusive Accept/Decline checkboxes (AJAX in-place + POST fallback), 1-click passport photo & goals write-up request emails (`Mailer::sendNomineeProfileRequest()`), folder (`webkitdirectory`) & `.zip` upload matching, and the **Submit & Auto-Populate Official Nominees List** workflow.
  - Added a 1-click **Load Standard Slate (Chair -> Exec Comm)** preset and Nominations Module toggle in `/setup`, and expanded unit (`tests/test_voting.php`), HTTP security (`tests/test_http_security.php`), and Playwright E2E (`tests/test_browsers.py`) test suites.

### Changed
- **Returning Officer Button Isolation**: Removed `Returning Officer` and `Electoral Committee` links from regular member pages (`layout_top.php`, `voter_portal.php`, `nominate.php`, `receipt.php`) so the `Returning Officer` button is shown strictly inside the Electoral Committee Console (`/<slug>/nominations`), `/admin`, `/setup`, and the Presentation Demo toolbar.

## [0.6.0] - 2026-12-09

### Added
- **Portal Review Mode, Pre-Finalization Editing & Constitutional Freeze Deadline** (#37, #38, #39, #40, #41):
  - Added a `design` lifecycle block in `TenantConfig` (`review` vs `finalized`, plus optional `editDeadlineAt` and `editDeadlineNote` tied to the organization's constitution/election rules) so newly set up portals start in **Review Mode** and enforce fail-closed modification locking once confirmed or once the constitutional modification deadline passes.
  - Implemented `TenantManager` pre-finalization mutations (`addVotersToTenant`, `removeVoterFromTenant`, `updateTenantTimingsAndRules`, `updateTenantPositionsAndCandidates`, `finalizeTenantDesign`) that preserve existing voters' `row_num` and deterministic access codes, support 3-column headerless CSV rosters (`Name,Email,Y/N`), and optionally clear rehearsal/test ballots, attendance, and dispatch logs upon permanent finalization.
  - Added Review Mode status banner (`src/Views/layout_top.php`), constitutional freeze deadline fields in `/setup` Step 2 (`src/Pages/setup.php`, `assets/js/setup.js`), inline `+ Add Voters` and `Confirm Design` actions on `/setup` and `/admin`, and a full **Portal Review & Pre-Finalization Console** on `/<slug>/results` (`src/Pages/results.php`, `assets/js/results.js`) with inline quick-add voter, voter removal, collapsible Timings/Rules and Positions/Candidates editors, and the **Confirm Design & Finalize Portal** confirmation modal.
  - Expanded unit (`tests/test_voting.php`), HTTP security (`tests/test_http_security.php`), and Playwright E2E (`tests/test_browsers.py`) test suites covering Review Mode, 3-column CSV parsing, voter/candidate/timing edits, constitutional deadline auto-locking, and permanent finalization.

## [0.5.0] - 2026-12-09

### Added
- **Instance Admin Voter Codes CSV & 1-Click Email Dispatch (`/<slug>/results`)**:
  - Added **Voter Codes CSV** download (`?export=dispatch`) directly inside the instance Returning Officer / admin panel (`src/Pages/results.php`) for both Live Active organizations and the Presentation Demo (keeping unpaid Sandbox organizations strictly locked with `HTTP 403`).
  - Added zero-dependency `src/Mailer.php` supporting authenticated SMTP over STARTTLS (`587`) / SSL (`465`) (compatible with Google App Passwords via `SMTP_HOST`, `SMTP_PORT`, `SMTP_USER`, `SMTP_PASS`, `MAIL_FROM_EMAIL`), Resend HTTPS API (`RESEND_API_KEY`), and native `php_mail`.
  - Provisioned **Live Demo Simulated Email Dispatch** in Demo & Preview modes with an instant rendered email preview (recipient, subject, personal access code, and clickable personal voting link) and `dispatch_log` audit history (`src/Database.php`, `src/VoteEngine.php`) with zero plaintext access codes stored on disk.

## [0.4.1] - 2026-12-09

### Fixed
- Fixed candidate portraits not fitting inside their circular frames on the Meet the Candidates (`/nominees`) and Voter Ballot pages: removed conflicting inline square/flex-basis overrides in `src/Pages/nominees.php`, added circular frame containment on `.nominee-portrait-frame`, and added matching circular avatar styling for `.candidate-photo-wrap` / `.candidate-photo` in `assets/css/style.css`.

## [0.4.0] - 2026-12-09

### Added
- **Dedicated Platform Super-Admin Dashboard (`/admin`)** (#32): Added `src/Pages/admin.php`, strict-CSP `assets/js/admin.js`, responsive `.admin-*` styling in `assets/css/style.css`, and `/admin` routing in `router.php`. Platform Super-Admin sign-ins on `/setup` now land directly on `/admin` (with a quick `+ New Election Instance` button to `/setup`), displaying platform-wide KPI cards, live search and multi-facet status/mode filters across all signed-up organizations, enriched tenant metadata (`createdAt`, live/scheduled/closed poll status, turnout %, traffic hits, owner cross-join), the proof-of-payment verification queue, organizer signup approvals with provisioned instance badges, and formula-safe CSV exports (`?export=orgs_csv` and `?export=organizers_csv`). Client Organizers and anonymous visitors are strictly blocked from `/admin` and its exports with HTTP `403 Forbidden`.
- **Constitution / Election Rules Document Upload** (#33): Added optional PDF, Word (`.docx`), and plain-text (`.txt`) Constitution / Election Rules file upload in `/setup` Step 1 alongside *Governing Rule / Bylaw Citation*, plus post-instantiation upload/update drawers on `/admin` and `/setup`. Implemented `TenantManager::storeGoverningDocument()` (10 MB cap, MIME + magic-byte `%PDF-` / DOCX `word/document.xml` / UTF-8 anti-HTML validation), `TenantManager::updateGoverningDocument()`, and safe streaming in `src/Pages/tenant_media.php`. Uploaded governing documents are linked automatically in the voter portal header (`Election Rules`), organization footer, Election Safeguards page, Super-Admin Dashboard, and Standalone Export ZIPs.
- Expanded unit (`tests/test_voting.php`), HTTP security & RBAC (`tests/test_http_security.php`), and Playwright E2E (`tests/test_browsers.py`) test suites covering `/admin`, CSV exports, and constitution document upload/validation.

## [0.3.2] - 2026-12-08

### Changed
- Removed the helper hint line below the segmented voter access code input in `src/Pages/voter_portal.php` and its unused `.token-code-hint` CSS rule in `assets/css/style.css`.

## [0.3.1] - 2026-12-08

### Added
- **Pre-Filled Organization Prefix & Dashes on Voter Access Code Input** (#29): Replaced the raw single-box access code input in `src/Pages/voter_portal.php` with a segmented code field (`[ <SHORTCODE> ] - [ XXXX ] - [ XXXX ]`) styled in `assets/css/style.css` and powered by strict-CSP `assets/js/token-input.js`. Voters now see the organization prefix and both dashes already in place and only need to type their unique 8-character code, with automatic focus advancement across the dash, seamless Backspace/arrow navigation, smart paste handling (stripping an already-prefixed code if pasted), Practice/Sandbox `TEST-PREVIEW` support, and full no-JS server-side segment assembly fallback.
- Expanded HTTP security (`tests/test_http_security.php`) and mobile/desktop Playwright E2E (`tests/test_browsers.py`) coverage for the pre-filled access code UX.

## [0.3.0] - 2026-12-08

### Added
- **Standalone vs. AGM Election Decoupling** (#24, #26, #27): Added a top-of-wizard election conduct selector in `/setup` Step 1 (`Standalone Election` vs. `Part of an AGM / General Meeting`), persisted as `governance.electionMode` (`standalone` | `agm`, defaulting to `agm` for backward compatibility). Standalone instances omit AGM attendance/proxy columns, skip automatic portal check-in, keep optional early voting decoupled from `Apology` status, evaluate optional quorum strictly by ballots cast (or show `Remaining Voters` when no quorum gate is configured), and export a clean `Voter Turnout CSV`.
- **In-Place RO Roster Updates Without Scroll Jump** (#22): Updated `src/Pages/results.php` and `assets/js/results.js` so changing a member's attendance status (`Present` / `Proxy` / `Apology` / `Pending`) or toggling `Allow Early` / `Revoke Early` saves asynchronously via strict-CSP `fetch()`, updating the voter row, live quorum KPI card, and Close Polls button in place with a fixed bottom-right toast while keeping `window.scrollY` at the exact spot (with `#voter-row-<id>` anchor fallback when JS is unavailable).
- **Mobile-Responsive Zero-Horizontal-Scroll Voter Roster** (#23): Replaced horizontal table overflow on `/results` below `700px` with a compact CSS Grid voter card layout displaying Member, Group, Ballot Status, Attendance (+ Proxy holder in AGM mode), and Early Vote controls simultaneously within the viewport width.

### Security
- **Super-Admin-Only Portal Telemetry** (#25): Added `ee_is_super_admin_session()` in `bootstrap.php`, restricted `src/Pages/telemetry.php` (HTML dashboard and `?export=traffic` CSV) exclusively to Platform Super-Admin sessions (returning HTTP `403 Forbidden` to Returning Officers, Client Organizers, and anonymous visitors), hid the `Telemetry` toolbar button on `/results` for non-super-admins, and added a Super-Admin-only `Telemetry` link per tenant in `/setup`.
- Expanded unit (`tests/test_voting.php`), HTTP security (`tests/test_http_security.php`), and Playwright mobile/desktop E2E (`tests/test_browsers.py`) coverage across all new features.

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
