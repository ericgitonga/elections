<?php
/**
 * Societies Elections Platform — Unified Front Controller & Tenant Router
 * Works identically under Apache (.htaccess) and PHP CLI built-in server (`php -S ... router.php`).
 */

$requestUri = $_SERVER['REQUEST_URI'] ?? '/';
$path = parse_url($requestUri, PHP_URL_PATH);
$path = is_string($path) ? $path : '/';

// 1. Block direct access to internal directories & dotfiles (defense-in-depth under php -S)
if (preg_match('#^/(tenants|data|src|fixtures|tests|\.git|\.github)(/|$)#i', $path) || preg_match('#(^|/)\.(env|htaccess|gitignore)#i', $path)) {
    http_response_code(403);
    header('Content-Type: text/plain; charset=utf-8');
    echo '403 Forbidden';
    exit;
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

// Media streaming route: /<slug>/media/<filename>
if (isset($subSegments[0]) && strtolower($subSegments[0]) === 'media' && isset($subSegments[1])) {
    $mediaFile = $subSegments[1];
    require __DIR__ . '/src/Pages/tenant_media.php';
    exit;
}

// One-click Demo / Sandbox Reset (strictly Demo or Unpaid Sandbox tenants only, POST + CSRF required)
if ($subPath === 'demo-reset' && ($tenant->isDemo || $tenant->isSandbox())) {
    ee_start_session(true);
    if (($_SERVER['REQUEST_METHOD'] ?? '') === 'POST') {
        $postedCsrf = (isset($_POST['demo_reset_csrf']) && is_string($_POST['demo_reset_csrf'])) ? $_POST['demo_reset_csrf'] : '';
        $expectedCsrf = ee_csrf_token($tenant->tenantId, 'demo_reset_csrf');
        if ($postedCsrf !== '' && hash_equals($expectedCsrf, $postedCsrf)) {
            $engine = new VoteEngine($tenant);
            $engine->resetElectionState(true);
            ee_session_unset($tenant->tenantId, 'verified_voter_token', 'verified_voter_scope', 'practice_voter_token', 'last_receipt', 'authorized_receipt_id');
            ee_session_set($tenant->tenantId, 'demo_flash', $tenant->isSandbox()
                ? 'Sandbox rehearsal data reset cleanly.'
                : 'Demo election reset cleanly — all sample votes, turnout, and run-offs are back to zero for your next presentation.');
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
        $isPractice = true;
        require __DIR__ . '/src/Pages/voter_portal.php';
        break;

    case 'practice/submit':
    case 'practice/submit.php':
    case 'test_poll/submit':
    case 'test_poll/submit.php':
        $isPractice = true;
        require __DIR__ . '/src/Pages/submit_ballot.php';
        break;

    case 'practice/receipt':
    case 'practice/receipt.php':
    case 'test_poll/receipt':
    case 'test_poll/receipt.php':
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

    default:
        ee_send_security_headers(true);
        http_response_code(404);
        echo '<!DOCTYPE html><html lang="en"><head><meta charset="UTF-8"><meta name="viewport" content="width=device-width,initial-scale=1.0"><title>Page Not Found</title><link rel="stylesheet" href="/assets/css/fonts.css"><link rel="stylesheet" href="/assets/css/style.css"></head><body><main class="main-content" style="max-width:560px;margin:4rem auto;text-align:center;"><div class="card"><h1>404 &mdash; Page Not Found</h1><p style="margin:1rem 0;color:#475569;">The page you requested could not be found on this election portal.</p><a href="' . htmlspecialchars($tenant->url()) . '" class="btn btn-primary">Return to Ballot Portal &rarr;</a></div></main></body></html>';
        break;
}
