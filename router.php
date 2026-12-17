<?php
/**
 * Societies Elections Platform — Unified Front Controller & Tenant Router
 * Works identically under Apache (.htaccess) and PHP CLI built-in server (`php -S ... router.php`).
 */

$requestUri = $_SERVER['REQUEST_URI'] ?? '/';
$path = parse_url($requestUri, PHP_URL_PATH);
$path = is_string($path) ? $path : '/';

// 1. Block direct access to internal directories & dotfiles (defense-in-depth under php -S)
if (preg_match('#^/(tenants|data|src|fixtures|tests|scripts|\.git|\.github)(/|$)#i', $path) || preg_match('#(^|/)\.(env|htaccess|gitignore|maintenance_deploy|deploy_manifest|release_sha)#i', $path)) {
    http_response_code(403);
    header('Content-Type: text/plain; charset=utf-8');
    echo '403 Forbidden';
    exit;
}

// 1b. Enforce FTPS deployment maintenance gate before loading bootstrap or any application classes
$eeMaintFile = __DIR__ . '/.maintenance_deploy.json';
if (is_file($eeMaintFile)) {
    $eeMaintRaw = @file_get_contents($eeMaintFile);
    $eeMaint = is_string($eeMaintRaw) ? json_decode($eeMaintRaw, true) : null;
    $eeRollbackFailed = is_array($eeMaint) && !empty($eeMaint['rollback_failed']);
    $eeStartedAt = is_array($eeMaint) ? (int)($eeMaint['started_at_ts'] ?? 0) : 0;
    $eeIsActive = !is_array($eeMaint) || !empty($eeMaint['active']);
    // Fail closed indefinitely while active, rollback_failed, or unreadable — never auto-reopen a half-promoted release
    if ($eeRollbackFailed || !is_array($eeMaint) || $eeIsActive) {
        http_response_code(503);
        header('Retry-After: 30');
        header('Cache-Control: no-store, no-cache, must-revalidate');
        header('Content-Type: text/html; charset=utf-8');
        echo '<!DOCTYPE html><html lang="en"><head><meta charset="UTF-8"><meta name="viewport" content="width=device-width,initial-scale=1.0"><title>System Update In Progress</title></head><body style="font-family:system-ui,-apple-system,sans-serif;max-width:540px;margin:4rem auto;padding:1.5rem;text-align:center;"><h1>System Update In Progress</h1><p>The election portal is briefly paused while a release update completes. Please wait a moment and refresh your browser.</p></body></html>';
        exit;
    }
}

// 2. Serve static files directly under PHP built-in server
if (php_sapi_name() === 'cli-server' && str_starts_with($path, '/assets/')) {
    $staticFile = __DIR__ . $path;
    if (is_file($staticFile)) {
        return false;
    }
}

require_once __DIR__ . '/bootstrap.php';
require_once __DIR__ . '/src/TenantConfig.php';
require_once __DIR__ . '/src/Database.php';
require_once __DIR__ . '/src/VoteEngine.php';
require_once __DIR__ . '/src/TenantManager.php';
require_once __DIR__ . '/src/PlatformAuth.php';
require_once __DIR__ . '/src/Mailer.php';
require_once __DIR__ . '/src/NominationEngine.php';
require_once __DIR__ . '/src/ReportGenerator.php';
require_once __DIR__ . '/src/PdfBuilder.php';

use ElectionEngine\TenantConfig;
use ElectionEngine\TenantManager;
use ElectionEngine\VoteEngine;

$trimmedPath = trim($path, '/');

// 3. Health readiness probe
if ($trimmedPath === 'api/health' || $trimmedPath === 'api/health.php') {
    require __DIR__ . '/api/health.php';
    exit;
}

// 4. Platform Setup & Instantiation Wizard (/setup)
if ($trimmedPath === 'setup' || str_starts_with($trimmedPath, 'setup/')) {
    require __DIR__ . '/src/Pages/setup.php';
    exit;
}

// 4b. Platform Super-Admin Dashboard (/admin)
if ($trimmedPath === 'admin' || str_starts_with($trimmedPath, 'admin/')) {
    require __DIR__ . '/src/Pages/admin.php';
    exit;
}

// 4c. Standalone Platform Data Protection & Privacy Notice (/privacy — Kenya DPA 2019 s.29)
if ($trimmedPath === 'privacy' || $trimmedPath === 'privacy.php') {
    $isPlatformPrivacy = true;
    require __DIR__ . '/src/Pages/privacy.php';
    exit;
}

// 5. Resolve active tenant & sub-route
$segments = $trimmedPath === '' ? [] : explode('/', $trimmedPath);
$firstSeg = $segments[0] ?? '';

$knownRootActions = [
    '', 'index', 'index.php',
    'submit', 'submit.php',
    'receipt', 'receipt.php',
    'results', 'results.php',
    'report', 'report.php',
    'telemetry', 'telemetry.php',
    'nominees', 'nominees.php',
    'nominate', 'nominate.php',
    'nominations', 'nominations.php',
    'register', 'register.php',
    'jd', 'jd.php',
    'safeguards', 'safeguards.php',
    'guide', 'guide.php',
    'info', 'info.php',
    'privacy', 'privacy.php',
    'verify', 'verify.php',
    'scrutineer', 'scrutineer.php',
    'practice', 'test_poll',
    'media', 'demo-reset',
];

$tenant = null;
$subSegments = $segments;

if ($firstSeg === 'demo') {
    $tenant = TenantManager::loadDemo('/demo');
    $subSegments = array_slice($segments, 1);
} elseif ($firstSeg !== '' && !in_array(strtolower($firstSeg), $knownRootActions, true)) {
    // Attempt to resolve instantiated organization tenant slug
    $candidateSlug = strtolower($firstSeg);
    if (TenantConfig::isValidSlug($candidateSlug, false) && TenantManager::tenantExists($candidateSlug)) {
        $tenant = TenantManager::loadTenant($candidateSlug, '/' . $candidateSlug);
        $subSegments = array_slice($segments, 1);
    } else {
        ee_send_security_headers(true);
        http_response_code(404);
        echo '<!DOCTYPE html><html lang="en"><head><meta charset="UTF-8"><meta name="viewport" content="width=device-width,initial-scale=1.0"><title>Election Portal Not Found</title><link rel="stylesheet" href="/assets/css/fonts.css"><link rel="stylesheet" href="/assets/css/style.css"></head><body><main class="main-content" style="max-width:560px;margin:4rem auto;text-align:center;"><div class="card"><h1>404 &mdash; Election Not Found</h1><p style="margin:1rem 0;color:#475569;">The organization voting portal you requested does not exist or has been archived.</p><a href="/" class="btn btn-primary">Open Societies Elections Demo &rarr;</a></div></main></body></html>';
        exit;
    }
} else {
    $singleSlug = trim((string)ee_cfg('SINGLE_TENANT_SLUG', ''));
    if ($singleSlug !== '' && TenantManager::tenantExists($singleSlug)) {
        $tenant = TenantManager::loadTenant($singleSlug, '');
    } else {
        $tenant = TenantManager::loadDemo('');
    }
}

if ($tenant === null) {
    http_response_code(500);
    echo 'Election configuration could not be loaded.';
    exit;
}

$subPath = strtolower(implode('/', $subSegments));
$isPractice = false;

// Fail closed with HTTP 503 if an instantiated non-demo SQLite tenant's database file is missing (#231 M-10)
// Never allow normal web traffic to create a blank replacement database and re-seed voters.
if (
    !$tenant->isDemo
    && $tenant->dbType === 'sqlite'
    && $subPath !== 'privacy'
    && $subPath !== 'privacy.php'
) {
    clearstatcache(true, $tenant->sqlitePath);
    if (!is_file($tenant->sqlitePath)) {
        ee_send_security_headers(true);
        http_response_code(503);
        header('Retry-After: 300');
        header('Cache-Control: no-store, no-cache, must-revalidate');
        echo '<!DOCTYPE html><html lang="en"><head><meta charset="UTF-8"><meta name="viewport" content="width=device-width,initial-scale=1.0"><title>Election Portal Temporarily Unavailable</title><link rel="stylesheet" href="/assets/css/fonts.css"><link rel="stylesheet" href="/assets/css/style.css"></head><body><main class="main-content" style="max-width:560px;margin:4rem auto;text-align:center;"><div class="card"><h1>503 &mdash; Election Store Unavailable</h1><p style="margin:1rem 0;color:#475569;">The authoritative election database for this organization is currently unavailable. To protect ballot integrity, the portal will not initialize a replacement database automatically. Please contact your Electoral Committee or platform administrator.</p></div></main></body></html>';
        exit;
    }
}

// Media streaming route: /<slug>/media/<filename>
if (isset($subSegments[0]) && strtolower($subSegments[0]) === 'media' && isset($subSegments[1])) {
    $mediaFile = $subSegments[1];
    require __DIR__ . '/src/Pages/tenant_media.php';
    exit;
}

// One-click Demo / Sandbox Reset (public strictly for bundled Demo; requires authorized operator for organization Sandboxes)
if ($subPath === 'demo-reset' && ($tenant->isDemo || $tenant->isSandbox())) {
    ee_start_session(true);
    if (($_SERVER['REQUEST_METHOD'] ?? '') === 'POST') {
        $sessKey = $tenant->sessionKey();
        $postedCsrf = (isset($_POST['demo_reset_csrf']) && is_string($_POST['demo_reset_csrf'])) ? $_POST['demo_reset_csrf'] : '';
        $expectedCsrf = ee_csrf_token($sessKey, 'demo_reset_csrf');
        $authorized = $tenant->isDemo || ee_is_tenant_operator_session($tenant);
        if ($authorized && $postedCsrf !== '' && hash_equals($expectedCsrf, $postedCsrf)) {
            if ($tenant->isDemo) {
                $engine = new VoteEngine($tenant);
                $engine->resetElectionState(true);
                ee_session_unset($sessKey, 'verified_voter_token', 'verified_voter_scope', 'practice_voter_token', 'last_receipt', 'authorized_receipt_id');
                ee_session_set($sessKey, 'demo_flash', 'Demo election reset cleanly — all sample votes, turnout, and run-offs are back to zero for your next presentation.');
            } else {
                $expectedInstanceId = $tenant->instanceId;
                $resetBlocked = false;
                TenantManager::withTenantLock($tenant->tenantId, static function () use ($tenant, $sessKey, $expectedInstanceId, &$resetBlocked): void {
                    $fresh = TenantManager::loadTenant($tenant->tenantId, $tenant->baseUrlPath);
                    if ($fresh === null || !$fresh->isSandbox() || !hash_equals($expectedInstanceId, $fresh->instanceId)) {
                        $resetBlocked = true;
                        return;
                    }
                    $engine = new VoteEngine($fresh);
                    $engine->resetElectionState(true);
                    ee_session_unset($sessKey, 'verified_voter_token', 'verified_voter_token_hash', 'verified_voter_scope', 'practice_voter_token', 'practice_voter_token_hash', 'last_receipt', 'authorized_receipt_id');
                    ee_session_set($sessKey, 'demo_flash', 'Sandbox rehearsal data reset cleanly.');
                });
                if ($resetBlocked) {
                    http_response_code(409);
                    header('Content-Type: text/plain; charset=utf-8');
                    exit('Conflict: This organization instance has changed or is no longer in sandbox mode.');
                }
            }
        } elseif (!$authorized) {
            http_response_code(403);
            header('Content-Type: text/plain; charset=utf-8');
            exit('Forbidden: Organization sandbox resets require an authorized Returning Officer, organizer, or platform administrator.');
        }
    }
    header('Location: ' . $tenant->url(), true, 303);
    exit;
}

switch ($subPath) {
    case '':
    case 'index':
    case 'index.php':
        $isPractice = false;
        require __DIR__ . '/src/Pages/voter_portal.php';
        break;

    case 'submit':
    case 'submit.php':
        $isPractice = false;
        require __DIR__ . '/src/Pages/submit_ballot.php';
        break;

    case 'receipt':
    case 'receipt.php':
        $isPractice = false;
        require __DIR__ . '/src/Pages/receipt.php';
        break;

    case 'practice':
    case 'practice/index':
    case 'practice/index.php':
    case 'test_poll':
    case 'test_poll/index':
    case 'test_poll/index.php':
        if (empty($tenant->modules['practice'])) {
            ee_send_security_headers(true);
            http_response_code(404);
            exit('Not Found: Practice Sandbox module is disabled for this organization.');
        }
        $isPractice = true;
        require __DIR__ . '/src/Pages/voter_portal.php';
        break;

    case 'practice/submit':
    case 'practice/submit.php':
    case 'test_poll/submit':
    case 'test_poll/submit.php':
        if (empty($tenant->modules['practice'])) {
            ee_send_security_headers(true);
            http_response_code(404);
            exit('Not Found: Practice Sandbox module is disabled for this organization.');
        }
        $isPractice = true;
        require __DIR__ . '/src/Pages/submit_ballot.php';
        break;

    case 'practice/receipt':
    case 'practice/receipt.php':
    case 'test_poll/receipt':
    case 'test_poll/receipt.php':
        if (empty($tenant->modules['practice'])) {
            ee_send_security_headers(true);
            http_response_code(404);
            exit('Not Found: Practice Sandbox module is disabled for this organization.');
        }
        $isPractice = true;
        require __DIR__ . '/src/Pages/receipt.php';
        break;

    case 'results':
    case 'results.php':
        require __DIR__ . '/src/Pages/results.php';
        break;

    case 'report':
    case 'report.php':
        require __DIR__ . '/src/Pages/report.php';
        break;

    case 'telemetry':
    case 'telemetry.php':
        require __DIR__ . '/src/Pages/telemetry.php';
        break;

    case 'nominees':
    case 'nominees.php':
        require __DIR__ . '/src/Pages/nominees.php';
        break;

    case 'nominate':
    case 'nominate.php':
        require __DIR__ . '/src/Pages/nominate.php';
        break;

    case 'nominations':
    case 'nominations.php':
        require __DIR__ . '/src/Pages/nominations_committee.php';
        break;

    case 'register':
    case 'register.php':
        require __DIR__ . '/src/Pages/register.php';
        break;

    case 'jd':
    case 'jd.php':
        require __DIR__ . '/src/Pages/jd.php';
        break;

    case 'safeguards':
    case 'safeguards.php':
        require __DIR__ . '/src/Pages/safeguards.php';
        break;

    case 'guide':
    case 'guide.php':
    case 'info':
    case 'info.php':
        require __DIR__ . '/src/Pages/guide.php';
        break;

    case 'privacy':
    case 'privacy.php':
        $isPlatformPrivacy = false;
        require __DIR__ . '/src/Pages/privacy.php';
        break;

    case 'verify':
    case 'verify.php':
        require __DIR__ . '/src/Pages/verify.php';
        break;

    case 'scrutineer':
    case 'scrutineer.php':
        require __DIR__ . '/src/Pages/scrutineer.php';
        break;

    default:
        ee_send_security_headers(true);
        http_response_code(404);
        echo '<!DOCTYPE html><html lang="en"><head><meta charset="UTF-8"><meta name="viewport" content="width=device-width,initial-scale=1.0"><title>Page Not Found</title><link rel="stylesheet" href="/assets/css/fonts.css"><link rel="stylesheet" href="/assets/css/style.css"></head><body><main class="main-content" style="max-width:560px;margin:4rem auto;text-align:center;"><div class="card"><h1>404 &mdash; Page Not Found</h1><p style="margin:1rem 0;color:#475569;">The page you requested could not be found on this election portal.</p><a href="' . htmlspecialchars($tenant->url()) . '" class="btn btn-primary">Return to Ballot Portal &rarr;</a></div></main></body></html>';
        break;
}
