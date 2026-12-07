# Societies Elections Platform

An independent, config-driven multi-organization electronic voting and AGM governance engine built in native PHP 8.2+ and SQLite WAL (with optional MySQL support). Generalized from the production-proven `choir` v1.8.1 engine.

## Highlights

- **Presentation Demo Out of the Box (`/` & `/demo`):** Runs **Societies Elections Demo** with 8 neutral mock candidates across single-seat and multi-seat positions, a Returning Officer dashboard (`PIN: 246810`), and a one-click **Reset Demo** button.
- **Platform-Admin-Gated 4-Step Setup Wizard (`/setup`):** Configure Organization Identity & Brand Colors, Voter Rules & CSV Roster Import (generating deterministic single-use HMAC codes + downloadable Dispatch CSV), Dynamic Ballot Builder (multi-position & multi-seat), and Live Instantiation (`/<org-slug>/`) or Standalone Export Pack (`.zip`).
- **Strict Per-Tenant Isolation:** Every instantiated organization gets its own `tenants/<slug>/` directory containing `config.json`, `secrets.php`, sanitized `uploads/`, and an isolated `election.sqlite` WAL database—blocked from direct HTTP execution via `.htaccess`.
- **Ballot Secrecy & Governance Safeguards:** Physical separation of voters and cast votes, atomic exclusive DB transactions, date-only ballot timestamps, constitutional fractional quorum tracking, delayed tally reveal, per-position cutoff tie-break run-offs, DB-backed rate limiting, and Opera Mini stateless HMAC fallback.

## Local Development & Testing

```bash
# 1. PHP syntax lint
find . -name "*.php" -not -path "*/.git/*" -exec php -l {} \;

# 2. Unit & multi-tenant engine tests
php -d zend.assertions=1 tests/test_voting.php

# 3. HTTP security, cross-tenant isolation & setup wizard integration tests
php -d zend.assertions=1 tests/test_http_security.php

# 4. Run locally (with /setup enabled for local testing)
PLATFORM_ADMIN_PASSWORD=localdev php -S 127.0.0.1:8000 router.php
```

Then visit:
- Presentation Demo: `http://127.0.0.1:8000/`
- Practice Sandbox: `http://127.0.0.1:8000/practice`
- Returning Officer Dashboard (Demo PIN `246810`): `http://127.0.0.1:8000/results`
- Setup & Instantiation Wizard: `http://127.0.0.1:8000/setup`
- Health Probe: `http://127.0.0.1:8000/api/health`
