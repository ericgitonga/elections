<?php
/**
 * Platform Super-Admin Dashboard (/admin).
 *
 * Dedicated oversight console for the Platform Super-Admin:
 *  - Platform-wide KPIs across all signed-up organizations and organizer accounts
 *  - Searchable & filterable Organization Election Instances directory
 *  - Constitution / Election Rules document viewer & uploader per organization
 *  - Proof-of-Payment verification queue (Approve & Activate / Reject)
 *  - Organizer Signups & Accounts management (Approve / Suspend / Reset Password / Create)
 *  - Formula-safe CSV exports for signed-up organizations and organizer accounts
 */

use ElectionEngine\PlatformAuth;
use ElectionEngine\TenantConfig;
use ElectionEngine\TenantManager;
use ElectionEngine\VoteEngine;

ee_start_session(true);

$clientIp = VoteEngine::getTrustedClientIp();
$now = time();
$lockoutWindow = 900;
$maxAttempts = 5;
$idleTimeout = 1800;
$absTimeout = 14400;

$adminConfigured = ee_is_platform_admin_configured();
$loginCsrf = ee_csrf_token('__platform__', 'setup_login_csrf');
$rl = VoteEngine::checkPlatformRateLimit('setup_login', $clientIp, $lockoutWindow, $maxAttempts);
$isLockedOut = !$rl['allowed'];
$remainingLockout = (int)$rl['retry_after'];
$authError = '';

// Enforce session idle & absolute timeouts
if (ee_session_get('__platform__', 'setup_authenticated', false)) {
    $authAt = (int)ee_session_get('__platform__', 'setup_auth_at', 0);
    $lastAct = (int)ee_session_get('__platform__', 'setup_last_activity', 0);
    if ($authAt <= 0 || ($now - $authAt) > $absTimeout || ($lastAct > 0 && ($now - $lastAct) > $idleTimeout)) {
        ee_clear_platform_session();
        $authError = 'Your session expired due to inactivity. Please sign in again.';
    } else {
        ee_session_set('__platform__', 'setup_last_activity', $now);
    }
}

// Handle Super-Admin Sign-In POST on /admin
if (($_SERVER['REQUEST_METHOD'] ?? '') === 'POST' && !ee_session_get('__platform__', 'setup_authenticated', false)) {
    $authAction = is_string($_POST['auth_action'] ?? null) ? $_POST['auth_action'] : '';
    if ($authAction === '' && array_key_exists('platform_password', $_POST)) {
        $authAction = 'super_admin_login';
    }
    $postedCsrf = (isset($_POST['login_csrf_token']) && is_string($_POST['login_csrf_token'])) ? $_POST['login_csrf_token'] : '';
    if ($postedCsrf === '' || !hash_equals($loginCsrf, $postedCsrf)) {
        http_response_code(403);
        $authError = 'Security session expired. Please refresh the page and try again.';
    } elseif ($authAction === 'super_admin_login') {
        if (!$adminConfigured) {
            http_response_code(503);
            $authError = 'Platform Admin credentials are not configured on this server.';
        } elseif (!is_string($_POST['platform_password'] ?? null)) {
            http_response_code(400);
            $authError = 'Invalid password format.';
        } else {
            $res = VoteEngine::reservePlatformAuthAttempt('setup_login', $clientIp, $lockoutWindow, $maxAttempts);
            if (!$res['allowed']) {
                $isLockedOut = true;
                $remainingLockout = (int)$res['retry_after'];
                http_response_code(429);
                $authError = sprintf('Too many failed sign-in attempts. Locked for %d minute(s).', max(1, (int)ceil($remainingLockout / 60)));
            } elseif (ee_verify_platform_admin((string)$_POST['platform_password'])) {
                VoteEngine::clearPlatformAuthFailures('setup_login', $clientIp);
                ee_clear_platform_session();
                if (php_sapi_name() !== 'cli' && session_status() === PHP_SESSION_ACTIVE) {
                    session_regenerate_id(true);
                }
                ee_session_set('__platform__', 'setup_authenticated', true);
                ee_session_set('__platform__', 'setup_role', 'super_admin');
                ee_session_set('__platform__', 'setup_user_id', null);
                ee_session_set('__platform__', 'setup_user_email', 'super-admin');
                ee_session_set('__platform__', 'setup_user_name', 'Platform Administrator');
                ee_session_set('__platform__', 'setup_auth_at', $now);
                ee_session_set('__platform__', 'setup_last_activity', $now);
                ee_session_set('__platform__', 'setup_csrf', bin2hex(random_bytes(24)));
                ee_session_set('__platform__', 'setup_login_csrf', bin2hex(random_bytes(24)));
                header('Location: /admin', true, 303);
                exit;
            } else {
                $rem = (int)$res['remaining'];
                if ($rem <= 0) {
                    $isLockedOut = true;
                    http_response_code(429);
                    $authError = 'Too many failed sign-in attempts. Locked for 15 minutes.';
                } else {
                    $authError = sprintf('Invalid Platform Admin password. (%d attempt%s remaining)', $rem, $rem === 1 ? '' : 's');
                }
            }
        }
    }
}

$isAuthenticated = (bool)ee_session_get('__platform__', 'setup_authenticated', false);
$currentRole = (string)ee_session_get('__platform__', 'setup_role', '');
$isSuperAdmin = ($isAuthenticated && $currentRole === 'super_admin');

// Strict RBAC: Client Organizers (non-Super-Admin authenticated sessions) get HTTP 403
if ($isAuthenticated && !$isSuperAdmin) {
    ee_send_security_headers(true);
    http_response_code(403);
    if (isset($_GET['export']) || isset($_GET['download'])) {
        header('Content-Type: text/plain; charset=utf-8');
        exit('Forbidden: Super-Admin privilege required.');
    }
    ?>
    <!DOCTYPE html>
    <html lang="en">
    <head>
        <meta charset="UTF-8">
        <meta name="viewport" content="width=device-width, initial-scale=1.0">
        <title>Super-Admin Access Required &mdash; Societies Elections Platform</title>
        <link rel="stylesheet" href="/assets/css/fonts.css">
        <link rel="stylesheet" href="/assets/css/style.css?v=<?= htmlspecialchars(EE_APP_VERSION) ?>">
    </head>
    <body>
    <header class="site-header">
        <div class="header-container">
            <div class="crest-icon">&#128274;</div>
            <h1 class="site-title">Societies Elections Platform</h1>
            <p class="site-subtitle">Super-Admin Authorization Required</p>
        </div>
    </header>
    <main class="main-content" style="max-width: 560px;">
        <div class="card card-gold" style="text-align:center;">
            <h2 class="ballot-title" style="margin-bottom:0.65rem;">Super-Admin Dashboard Restricted</h2>
            <p style="color:var(--text-secondary);margin-bottom:1.25rem;line-height:1.6;">
                You are currently signed in as a Client Organizer. The Super-Admin Dashboard is restricted to the Platform Administrator.
            </p>
            <div style="display:flex;justify-content:center;gap:0.65rem;flex-wrap:wrap;">
                <a href="/setup" class="btn btn-primary">&larr; Return to Organizer Workspace</a>
                <a href="/" class="btn btn-secondary">Presentation Demo</a>
            </div>
        </div>
    </main>
    </body>
    </html>
    <?php
    exit;
}

// Block unauthenticated access to exports/downloads immediately
if (!$isSuperAdmin && (isset($_GET['export']) || isset($_GET['download']))) {
    ee_send_security_headers(true);
    http_response_code(403);
    header('Content-Type: text/plain; charset=utf-8');
    exit('Forbidden: Super-Admin sign-in required.');
}

$adminCsrf = ee_csrf_token('__platform__', 'setup_csrf');
$flashSuccess = (string)ee_session_get('__platform__', 'admin_flash_ok', '');
$flashError = (string)ee_session_get('__platform__', 'admin_flash_err', '');
ee_session_unset('__platform__', 'admin_flash_ok', 'admin_flash_err');

$portalOrigin = ee_canonical_base_url();

// Helper to build cross-joined org & organizer data
$loadDashboardData = static function (): array {
    $tenants = TenantManager::listTenants(null);
    $users = PlatformAuth::listUsers();
    $payments = PlatformAuth::listPaymentSubmissions();

    $usersById = [];
    $usersByEmail = [];
    foreach ($users as $u) {
        $usersById[(int)$u['id']] = $u;
        $em = strtolower(trim((string)($u['email'] ?? '')));
        if ($em !== '') {
            $usersByEmail[$em] = $u;
        }
    }

    $tenantsByOwnerId = [];
    $tenantsByOwnerEmail = [];
    $pendingPaymentsBySlug = [];
    foreach ($payments as $p) {
        $pStatusLoop = (string)($p['status'] ?? '');
        $pPhaseLoop = (string)($p['activation_phase'] ?? '');
        if ($pStatusLoop === 'pending' || ($pStatusLoop === 'approved' && $pPhaseLoop === 'payment_approved')) {
            $pslug = strtolower(trim((string)($p['tenant_slug'] ?? '')));
            if ($pslug !== '') {
                $pendingPaymentsBySlug[$pslug] = ($pendingPaymentsBySlug[$pslug] ?? 0) + 1;
            }
        }
    }

    foreach ($tenants as &$t) {
        $ownerId = $t['ownerUserId'] ?? null;
        $ownerEmail = strtolower(trim((string)($t['ownerEmail'] ?? '')));
        $matchedUser = null;
        if ($ownerId !== null && isset($usersById[(int)$ownerId])) {
            $matchedUser = $usersById[(int)$ownerId];
        } elseif ($ownerEmail !== '' && isset($usersByEmail[$ownerEmail])) {
            $matchedUser = $usersByEmail[$ownerEmail];
        }
        if ($matchedUser !== null) {
            $t['ownerName'] = (string)$matchedUser['full_name'];
            $t['ownerAccountStatus'] = (string)$matchedUser['status'];
            $uid = (int)$matchedUser['id'];
            $tenantsByOwnerId[$uid][] = $t;
        } elseif ($ownerEmail !== '' && $ownerEmail !== 'super-admin') {
            $t['ownerName'] = $ownerEmail;
            $t['ownerAccountStatus'] = 'external';
            $tenantsByOwnerEmail[$ownerEmail][] = $t;
        } else {
            $t['ownerName'] = 'Platform Admin';
            $t['ownerAccountStatus'] = 'super_admin';
        }
        $t['pendingPaymentCount'] = (int)($pendingPaymentsBySlug[$t['slug']] ?? 0);
    }
    unset($t);

    foreach ($users as &$u) {
        $uid = (int)$u['id'];
        $owned = $tenantsByOwnerId[$uid] ?? [];
        $u['instances'] = $owned;
        $u['instanceCount'] = count($owned);
    }
    unset($u);

    return [
        'tenants'  => $tenants,
        'users'    => $users,
        'payments' => $payments,
    ];
};

// Authenticated Super-Admin GET Downloads & Exports
if ($isSuperAdmin && isset($_GET['export']) && is_string($_GET['export'])) {
    $data = $loadDashboardData();

    if ($_GET['export'] === 'orgs_csv') {
        header('Content-Type: text/csv; charset=utf-8');
        header('Content-Disposition: attachment; filename="Societies_Elections_Organizations_' . date('Ymd_His') . '.csv"');
        header('X-Content-Type-Options: nosniff');
        $out = fopen('php://output', 'w');
        $writeRow = static fn(array $c) => fputcsv($out, array_map([VoteEngine::class, 'sanitizeCsvCell'], $c), ',', '"', '', "\r\n");
        $writeRow([
            'Organization Name', 'Slug', 'Short Code', 'Election Title', 'Election Mode',
            'Billing Status', 'Poll Status', 'Owner Name', 'Owner Email', 'Signed Up At',
            'Polls Open At', 'Positions', 'Candidates', 'Accredited Voters', 'Ballots Cast',
            'Turnout %', 'Traffic Hits', 'Payment Reference', 'Payment Verified At',
            'Governing Rule', 'Constitution File',
        ]);
        foreach ($data['tenants'] as $t) {
            $writeRow([
                $t['orgName'] ?? '',
                '/' . ($t['slug'] ?? ''),
                $t['shortCode'] ?? '',
                $t['electionTitle'] ?? '',
                ($t['electionMode'] ?? 'agm') === 'standalone' ? 'Standalone' : 'AGM',
                $t['billingStatus'] ?? 'sandbox',
                $t['pollsStatus'] ?? 'scheduled',
                $t['ownerName'] ?? 'Platform Admin',
                $t['ownerEmail'] ?? '',
                $t['createdAt'] ?? '',
                $t['pollsOpenAt'] ?? '',
                (string)($t['positionsCount'] ?? 0),
                (string)($t['candidatesCount'] ?? 0),
                (string)($t['votersCount'] ?? 0),
                (string)($t['ballotsCast'] ?? 0),
                number_format((float)($t['turnoutPercent'] ?? 0), 1) . '%',
                (string)($t['trafficHits'] ?? 0),
                $t['paymentReference'] ?? '',
                $t['paymentVerifiedAt'] ?? '',
                $t['governingRule'] ?? '',
                $t['governingDocumentName'] ?? '',
            ]);
        }
        fclose($out);
        exit;
    }

    if ($_GET['export'] === 'organizers_csv') {
        header('Content-Type: text/csv; charset=utf-8');
        header('Content-Disposition: attachment; filename="Societies_Elections_Organizers_' . date('Ymd_His') . '.csv"');
        header('X-Content-Type-Options: nosniff');
        $out = fopen('php://output', 'w');
        $writeRow = static fn(array $c) => fputcsv($out, array_map([VoteEngine::class, 'sanitizeCsvCell'], $c), ',', '"', '', "\r\n");
        $writeRow([
            'User ID', 'Full Name', 'Email', 'Organization Hint', 'Account Status',
            'Signup Source', 'Signed Up At', 'Approved At', 'Provisioned Instances', 'Instance Slugs',
        ]);
        foreach ($data['users'] as $u) {
            $slugs = array_map(static fn(array $inst): string => '/' . ($inst['slug'] ?? ''), $u['instances'] ?? []);
            $writeRow([
                (string)($u['id'] ?? ''),
                $u['full_name'] ?? '',
                $u['email'] ?? '',
                $u['organization_hint'] ?? '',
                $u['status'] ?? '',
                $u['created_by'] ?? '',
                $u['created_at'] ?? '',
                $u['approved_at'] ?? '',
                (string)($u['instanceCount'] ?? 0),
                implode(', ', $slugs),
            ]);
        }
        fclose($out);
        exit;
    }

    http_response_code(400);
    exit('Unknown export type.');
}

if ($isSuperAdmin && isset($_GET['download']) && is_string($_GET['download'])) {
    if ($_GET['download'] === 'dispatch_csv' && isset($_GET['slug']) && is_string($_GET['slug'])) {
        $slug = strtolower(trim($_GET['slug']));
        $tenantObj = $slug !== '' ? TenantManager::loadTenant($slug) : null;
        if ($tenantObj === null) {
            http_response_code(404);
            exit('Organization not found.');
        }
        if ($tenantObj->isSandbox()) {
            http_response_code(403);
            exit('Voter Dispatch CSV is locked while this organization is in Unpaid Sandbox mode.');
        }
        $dispatchRows = TenantManager::rebuildDispatchRows($tenantObj, $portalOrigin);
        if (empty($dispatchRows)) {
            http_response_code(404);
            exit('No voter dispatch roster found for this organization.');
        }
        header('Content-Type: text/csv; charset=utf-8');
        header('Content-Disposition: attachment; filename="' . preg_replace('/[^a-zA-Z0-9_-]/', '_', $slug) . '_voter_dispatch_' . date('Ymd_His') . '.csv"');
        header('X-Content-Type-Options: nosniff');
        $out = fopen('php://output', 'w');
        $writeRow = static fn(array $c) => fputcsv($out, array_map([VoteEngine::class, 'sanitizeCsvCell'], $c), ',', '"', '', "\r\n");
        $writeRow(['Member Name', 'Email', 'Telephone', 'Group', 'Voting Eligible', 'Access Code', 'Personal Voting Link']);
        foreach ($dispatchRows as $r) {
            $writeRow([
                $r['member_name'] ?? '',
                $r['email'] ?? '',
                $r['telephone'] ?? '',
                $r['member_group'] ?? '',
                $r['voting_eligible'] ?? 'Yes',
                $r['access_code'] ?? '',
                $r['voting_link'] ?? '',
            ]);
        }
        fclose($out);
        exit;
    }

    if ($_GET['download'] === 'standalone_zip' && isset($_GET['slug']) && is_string($_GET['slug'])) {
        $slug = strtolower(trim($_GET['slug']));
        $tenantObj = TenantManager::loadTenant($slug);
        if ($tenantObj === null) {
            http_response_code(404);
            exit('Organization not found.');
        }
        try {
            $zipPath = TenantManager::buildStandaloneExportZip($slug, true);
            header('Content-Type: application/zip');
            header('Content-Disposition: attachment; filename="' . $slug . '-standalone-pack.zip"');
            header('Content-Length: ' . (string)filesize($zipPath));
            header('X-Content-Type-Options: nosniff');
            readfile($zipPath);
            @unlink($zipPath);
            exit;
        } catch (\Throwable $e) {
            http_response_code(400);
            exit('Unable to build standalone export: ' . $e->getMessage());
        }
    }

    if ($_GET['download'] === 'payment_receipt' && isset($_GET['id'])) {
        $sub = PlatformAuth::getPaymentSubmission((int)$_GET['id']);
        $fname = is_array($sub) ? (string)($sub['receipt_filename'] ?? '') : '';
        if ($fname === '' || !preg_match('/^[a-zA-Z0-9_-]+\.(png|jpg|jpeg|webp|pdf)$/i', $fname)) {
            http_response_code(404);
            exit('Receipt file not found.');
        }
        $dir = realpath(PlatformAuth::paymentProofsDir());
        $full = $dir !== false ? realpath($dir . '/' . $fname) : false;
        if ($dir === false || $full === false || !str_starts_with($full, $dir . DIRECTORY_SEPARATOR) || !is_file($full)) {
            http_response_code(404);
            exit('Receipt file not found.');
        }
        $ext = strtolower(pathinfo($full, PATHINFO_EXTENSION));
        $mimeMap = ['png' => 'image/png', 'jpg' => 'image/jpeg', 'jpeg' => 'image/jpeg', 'webp' => 'image/webp', 'pdf' => 'application/pdf'];
        header('Content-Type: ' . ($mimeMap[$ext] ?? 'application/octet-stream'));
        header('Content-Length: ' . (string)filesize($full));
        header('X-Content-Type-Options: nosniff');
        header('Content-Security-Policy: sandbox');
        header('Content-Disposition: ' . ($ext === 'pdf' ? 'attachment' : 'inline') . '; filename="' . basename($full) . '"');
        readfile($full);
        exit;
    }
}

// Authenticated Super-Admin POST Actions
if ($isSuperAdmin && ($_SERVER['REQUEST_METHOD'] ?? '') === 'POST' && isset($_POST['admin_action'])) {
    $act = is_string($_POST['admin_action']) ? $_POST['admin_action'] : '';
    $postedCsrf = (isset($_POST['csrf_token']) && is_string($_POST['csrf_token'])) ? $_POST['csrf_token'] : '';
    if ($postedCsrf === '' || !hash_equals($adminCsrf, $postedCsrf)) {
        ee_session_set('__platform__', 'admin_flash_err', 'Security token expired. Please try again.');
        header('Location: /admin', true, 303);
        exit;
    }

    $redirectHash = '';
    try {
        if ($act === 'logout') {
            ee_clear_platform_session();
            if (php_sapi_name() !== 'cli' && session_status() === PHP_SESSION_ACTIVE) {
                session_regenerate_id(true);
            }
            header('Location: /admin', true, 303);
            exit;
        } elseif ($act === 'purge_tenant') {
            $redirectHash = '#organizations';
            $slug = strtolower(trim((string)($_POST['slug'] ?? '')));
            $expectedInstanceId = trim((string)($_POST['expected_instance_id'] ?? ''));
            if ($expectedInstanceId === '') {
                throw new \RuntimeException("Missing instance verification token for '{$slug}'. Please refresh the dashboard and try again.");
            }
            $liveTenant = TenantManager::loadTenant($slug);
            if ($liveTenant === null || $liveTenant->instanceId === '' || !hash_equals($liveTenant->instanceId, $expectedInstanceId)) {
                throw new \RuntimeException("Organization '{$slug}' could not be found, has changed, or could not be purged.");
            }
            $typedConfirm = trim((string)($_POST['confirm_org_name'] ?? ''));
            if ($typedConfirm === '' || !hash_equals(trim($liveTenant->orgName), $typedConfirm)) {
                throw new \RuntimeException('Purge cancelled: You must type the exact organization name to confirm permanent purge.');
            }
            $purgeSummary = TenantManager::purgeTenantWithSummary($slug, $expectedInstanceId);
            if (empty($purgeSummary['purged'])) {
                throw new \RuntimeException("Organization '{$slug}' could not be found, has changed, or could not be purged.");
            }
            $cachedCreated = ee_session_get('__platform__', 'last_created_tenant', null);
            if (is_array($cachedCreated) && strtolower((string)($cachedCreated['slug'] ?? '')) === $slug) {
                ee_session_unset('__platform__', 'last_created_tenant', 'last_dispatch_rows', 'last_dispatch_slug');
            }
            $inventoryParts = [
                "Organization '/{$slug}/' and its portal store (SQLite database, config, seed file, uploaded media) have been permanently purged.",
            ];
            if ($purgeSummary['retired_pending_count'] > 0 || $purgeSummary['receipts_removed'] > 0 || ($purgeSummary['unapproved_minimized_count'] ?? 0) > 0) {
                $inventoryParts[] = sprintf(
                    'Payment cleanup: %d pending submission(s) retired, %d unapproved submission(s) minimized, %d unapproved receipt file(s) deleted.',
                    (int)$purgeSummary['retired_pending_count'],
                    (int)($purgeSummary['unapproved_minimized_count'] ?? 0),
                    (int)$purgeSummary['receipts_removed']
                );
            }
            if (!empty($purgeSummary['receipts_failed'])) {
                $inventoryParts[] = 'Warning: retry pending via Proof-of-Payment Queue for unremoved receipt file(s): ' . implode(', ', $purgeSummary['receipts_failed']) . '.';
            }
            if ($purgeSummary['approved_retained_count'] > 0) {
                $inventoryParts[] = sprintf(
                    'Statutory retention: %d approved payment record(s) (%d receipt file(s)) retained in platform billing ledger under 7-year tax rules.',
                    (int)$purgeSummary['approved_retained_count'],
                    (int)$purgeSummary['approved_receipts_retained']
                );
            }
            $inventoryParts[] = (string)$purgeSummary['offline_custody_note'];
            ee_session_set('__platform__', 'admin_flash_ok', implode(' ', $inventoryParts));
        } elseif ($act === 'retry_receipt_cleanup') {
            $redirectHash = '#payments';
            $retryRes = PlatformAuth::retryOrphanedReceiptCleanup();
            if (!empty($retryRes['receipts_failed'])) {
                throw new \RuntimeException(sprintf(
                    'Orphaned receipt cleanup removed %d file(s), but %d still failed (%s).',
                    (int)$retryRes['receipts_removed'],
                    count($retryRes['receipts_failed']),
                    implode(', ', $retryRes['receipts_failed'])
                ));
            }
            ee_session_set('__platform__', 'admin_flash_ok', sprintf(
                'Orphaned payment receipt cleanup complete: %d file(s) deleted, %d reference(s) cleared.',
                (int)$retryRes['receipts_removed'],
                (int)$retryRes['cleared_rows']
            ));
        } elseif ($act === 'run_pii_retention') {
            $redirectHash = '#organizations';
            $targetSlug = strtolower(trim((string)($_POST['slug'] ?? '__all_overdue__')));
            $allTenants = TenantManager::listTenants(null);
            $scrubbedOrgs = 0;
            $scrubbedVoters = 0;
            $scrubbedDispatches = 0;
            $scrubbedSeeds = 0;
            $errors = [];

            foreach ($allTenants as $tRow) {
                $tSlug = strtolower(trim((string)($tRow['slug'] ?? '')));
                if ($tSlug === '' || ($targetSlug !== '__all_overdue__' && $tSlug !== $targetSlug)) {
                    continue;
                }
                try {
                    $res = TenantManager::withTenantLock($tSlug, static function () use ($tSlug): array {
                        $tObj = TenantManager::loadTenant($tSlug);
                        if ($tObj === null) {
                            throw new \RuntimeException("Organization '{$tSlug}' not found.");
                        }
                        // Maintenance sweep strictly requires an existing tenant DB — never provisions/seeds a missing DB (#221 H-04)
                        $maintPdo = \ElectionEngine\Database::openTenantExistingForMaintenance($tObj);
                        if ($maintPdo === null) {
                            throw new \RuntimeException("Authoritative database file is missing or unreadable for '{$tSlug}'.");
                        }
                        $retRes = (new VoteEngine($tObj, $maintPdo))->anonymizePostElectionPii();
                        $mediaPrune = TenantManager::pruneUnreferencedNomineeMedia($tSlug);
                        if (!empty($mediaPrune['failed'])) {
                            $retRes['media_prune_failed'] = $mediaPrune['failed'];
                        }
                        return $retRes;
                    });
                    if (empty($res['completed'])) {
                        $errors[] = "/{$tSlug}/: retention incomplete (" . (string)($res['reason'] ?? 'incomplete_checkpoint') . ')';
                    }
                    if (!empty($res['media_prune_failed'])) {
                        $errors[] = "/{$tSlug}/: unreferenced media cleanup failed (" . count($res['media_prune_failed']) . ' file(s))';
                    }
                    if (!empty($res['scrubbed'])) {
                        $scrubbedOrgs++;
                        $scrubbedVoters += (int)($res['rows_scrubbed'] ?? 0);
                        $scrubbedDispatches += (int)($res['dispatch_scrubbed'] ?? 0);
                        if (!empty($res['seed_removed'])) {
                            $scrubbedSeeds++;
                        }
                    }
                } catch (\Throwable $retErr) {
                    $errors[] = "/{$tSlug}/: " . $retErr->getMessage();
                }
            }

            if (!empty($errors)) {
                throw new \RuntimeException('PII retention scrub encountered errors: ' . implode('; ', $errors));
            }
            if ($scrubbedOrgs > 0) {
                ee_session_set('__platform__', 'admin_flash_ok', sprintf(
                    'Kenya DPA 2019 PII retention scrub completed: %d organization(s) scrubbed (%d voter contact row(s), %d dispatch record(s), %d seed file(s)).',
                    $scrubbedOrgs,
                    $scrubbedVoters,
                    $scrubbedDispatches,
                    $scrubbedSeeds
                ));
            } else {
                ee_session_set('__platform__', 'admin_flash_ok', 'All checked organizations are already compliant with post-election PII retention limits.');
            }
        } elseif ($act === 'adjust_deadline') {
            $redirectHash = '#organizations';
            $slug = strtolower(trim((string)($_POST['slug'] ?? '')));
            $newDeadline = trim((string)($_POST['edit_deadline_at'] ?? ''));
            $newOpen = trim((string)($_POST['polls_open_at'] ?? ''));
            $updated = TenantManager::adminAdjustEditDeadline($slug, $newDeadline, $newOpen !== '' ? $newOpen : null, null);
            ee_session_set('__platform__', 'admin_flash_ok', sprintf(
                'Updated freeze deadline for /%s/ (%s). Review Mode edits are now unlocked.',
                $slug,
                $updated->editDeadlineLabel()
            ));
        } elseif ($act === 'toggle_billing') {
            $redirectHash = '#organizations';
            $slug = strtolower(trim((string)($_POST['slug'] ?? '')));
            $targetStatus = (string)($_POST['target_status'] ?? 'sandbox');
            if ($targetStatus === 'active') {
                TenantManager::activateTenantAfterPayment($slug, 'ADMIN-MANUAL');
                ee_session_set('__platform__', 'admin_flash_ok', "Organization '/{$slug}/' activated to Live Production.");
            } else {
                TenantManager::updateBillingStatus($slug, 'sandbox', '');
                ee_session_set('__platform__', 'admin_flash_ok', "Organization '/{$slug}/' moved back to Sandbox / Demo mode.");
            }
        } elseif ($act === 'upload_governing_doc') {
            $redirectHash = '#organizations';
            $slug = strtolower(trim((string)($_POST['slug'] ?? '')));
            $tenantObj = TenantManager::loadTenant($slug);
            if ($tenantObj === null) {
                throw new \InvalidArgumentException("Organization '{$slug}' not found.");
            }
            $docEngine = new VoteEngine($tenantObj);
            TenantManager::assertDesignEditable($tenantObj, $docEngine);
            if (
                !isset($_FILES['governing_doc'])
                || !is_array($_FILES['governing_doc'])
                || ($_FILES['governing_doc']['error'] ?? UPLOAD_ERR_NO_FILE) !== UPLOAD_ERR_OK
            ) {
                throw new \InvalidArgumentException('Please choose a valid PDF, DOCX, or TXT constitution / election rules file to upload.');
            }
            $stored = TenantManager::storeGoverningDocument(
                (string)$_FILES['governing_doc']['tmp_name'],
                $slug,
                (string)($_FILES['governing_doc']['name'] ?? '')
            );
            $ruleTitle = trim((string)($_POST['governing_rule'] ?? ''));
            TenantManager::updateGoverningDocument($slug, $stored['url'], $stored['name'], $ruleTitle !== '' ? $ruleTitle : null);
            ee_session_set('__platform__', 'admin_flash_ok', "Constitution / election rules document '{$stored['name']}' attached to /{$slug}/.");
        } elseif ($act === 'add_voters') {
            $redirectHash = '#organizations';
            $slug = strtolower(trim((string)($_POST['slug'] ?? '')));
            $csvLines = trim((string)($_POST['voter_csv_text'] ?? ''));
            $addedRes = TenantManager::addVotersToTenant($slug, $csvLines, $portalOrigin);
            $msg = sprintf(
                'Added %d accredited voter%s to /%s/ (total roll: %d).',
                $addedRes['added'],
                $addedRes['added'] === 1 ? '' : 's',
                $slug,
                $addedRes['voters_total']
            );
            if ($addedRes['skipped'] > 0) {
                $msg .= sprintf(' (%d duplicate%s skipped.)', $addedRes['skipped'], $addedRes['skipped'] === 1 ? '' : 's');
            }
            ee_session_set('__platform__', 'admin_flash_ok', $msg);
        } elseif ($act === 'finalize_design') {
            $redirectHash = '#organizations';
            $slug = strtolower(trim((string)($_POST['slug'] ?? '')));
            $resetTest = !isset($_POST['reset_test_data']) || $_POST['reset_test_data'] !== '0';
            TenantManager::finalizeTenantDesign($slug, 'Platform Administrator', $resetTest);
            ee_session_set('__platform__', 'admin_flash_ok', "Design confirmed and baked in stone for /{$slug}/. Pre-election edits are now permanently locked.");
        } elseif ($act === 'review_payment') {
            $redirectHash = '#payments';
            $pid = (int)($_POST['payment_id'] ?? 0);
            $decision = (string)($_POST['decision'] ?? '');
            $note = (string)($_POST['review_note'] ?? '');
            $reviewed = PlatformAuth::reviewPaymentSubmission($pid, $decision, $note);
            ee_session_set('__platform__', 'admin_flash_ok', $decision === 'approved'
                ? "Payment verified for /{$reviewed['tenant_slug']}/! Organization is now LIVE ACTIVE (sandbox data cleared; Voter Dispatch CSV & Standalone ZIP unlocked)."
                : "Payment submission marked rejected; /{$reviewed['tenant_slug']}/ remains in Sandbox mode.");
        } elseif ($act === 'create_user') {
            $redirectHash = '#organizers';
            $created = PlatformAuth::createUser(
                (string)($_POST['new_user_email'] ?? ''),
                (string)($_POST['new_user_name'] ?? ''),
                (string)($_POST['new_user_org'] ?? ''),
                (string)($_POST['new_user_password'] ?? ''),
                'admin',
                true
            );
            ee_session_set('__platform__', 'admin_flash_ok', "Organizer account created and approved for {$created['full_name']} ({$created['email']}).");
        } elseif ($act === 'set_user_status') {
            $redirectHash = '#organizers';
            $uid = (int)($_POST['user_id'] ?? 0);
            $st = (string)($_POST['status'] ?? '');
            if (!PlatformAuth::setUserStatus($uid, $st)) {
                throw new \InvalidArgumentException('Organizer account not found; status was not changed.');
            }
            ee_session_set('__platform__', 'admin_flash_ok', "Organizer account status updated to '{$st}'.");
        } elseif ($act === 'reset_user_password') {
            $redirectHash = '#organizers';
            $uid = (int)($_POST['user_id'] ?? 0);
            $newPw = (string)($_POST['new_password'] ?? '');
            if (!PlatformAuth::resetUserPassword($uid, $newPw)) {
                throw new \InvalidArgumentException('Organizer account not found; password was not changed.');
            }
            ee_session_set('__platform__', 'admin_flash_ok', 'Organizer password updated successfully (prior sessions revoked).');
        }
    } catch (\Throwable $e) {
        ee_session_set('__platform__', 'admin_flash_err', $e->getMessage());
    }

    header('Location: /admin' . $redirectHash, true, 303);
    exit;
}

ee_send_security_headers(true);

// Load dashboard view data if Super-Admin
$existingTenants = [];
$allUsers = [];
$allPayments = [];
$kpis = [
    'totalOrgs'           => 0,
    'liveOrgs'            => 0,
    'sandboxOrgs'         => 0,
    'pendingPayOrgs'      => 0,
    'openPollsOrgs'       => 0,
    'closedPollsOrgs'     => 0,
    'totalUsers'          => 0,
    'approvedUsers'       => 0,
    'pendingUsers'        => 0,
    'pendingPayments'     => 0,
    'totalVoters'         => 0,
    'totalBallots'        => 0,
    'overallTurnoutPct'   => 0.0,
];

$filterQuery = trim((string)($_GET['q'] ?? ''));
$filterStatus = strtolower(trim((string)($_GET['status'] ?? 'all')));
$filterMode = strtolower(trim((string)($_GET['mode'] ?? 'all')));
if (!in_array($filterStatus, ['all', 'active', 'pending_verification', 'sandbox', 'polls_open', 'polls_closed'], true)) {
    $filterStatus = 'all';
}
if (!in_array($filterMode, ['all', 'agm', 'standalone'], true)) {
    $filterMode = 'all';
}

if ($isSuperAdmin) {
    $data = $loadDashboardData();
    $existingTenants = $data['tenants'];
    $allUsers = $data['users'];
    $allPayments = $data['payments'];

    $kpis['totalOrgs'] = count($existingTenants);
    foreach ($existingTenants as $t) {
        $bs = (string)($t['billingStatus'] ?? 'sandbox');
        if ($bs === 'active') {
            $kpis['liveOrgs']++;
        } elseif ($bs === 'pending_verification') {
            $kpis['pendingPayOrgs']++;
        } else {
            $kpis['sandboxOrgs']++;
        }
        $ps = (string)($t['pollsStatus'] ?? 'scheduled');
        if ($ps === 'open') {
            $kpis['openPollsOrgs']++;
        } elseif ($ps === 'closed') {
            $kpis['closedPollsOrgs']++;
        }
        $kpis['totalVoters'] += (int)($t['votersCount'] ?? 0);
        $kpis['totalBallots'] += (int)($t['ballotsCast'] ?? 0);
    }
    $kpis['overallTurnoutPct'] = $kpis['totalVoters'] > 0
        ? round(($kpis['totalBallots'] / $kpis['totalVoters']) * 100, 1)
        : 0.0;

    $kpis['totalUsers'] = count($allUsers);
    foreach ($allUsers as $u) {
        if (($u['status'] ?? '') === 'pending') {
            $kpis['pendingUsers']++;
        } elseif (($u['status'] ?? '') === 'approved') {
            $kpis['approvedUsers']++;
        }
    }
    foreach ($allPayments as $p) {
        $pStKpi = (string)($p['status'] ?? '');
        $pPhaseKpi = (string)($p['activation_phase'] ?? '');
        if ($pStKpi === 'pending' || ($pStKpi === 'approved' && $pPhaseKpi === 'payment_approved')) {
            $kpis['pendingPayments']++;
        }
    }
}

$pendingActionTotal = $kpis['pendingUsers'] + $kpis['pendingPayments'];
?>
<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Super-Admin Dashboard &mdash; Societies Elections Platform</title>
    <link rel="stylesheet" href="/assets/css/fonts.css">
    <link rel="stylesheet" href="/assets/css/style.css?v=<?= htmlspecialchars(EE_APP_VERSION) ?>">
</head>
<body>

<header class="site-header">
    <div class="header-container">
        <div class="crest-icon">&#128737;</div>
        <h1 class="site-title">Societies Elections Platform</h1>
        <p class="site-subtitle">
            <?= $isSuperAdmin ? 'Platform Super-Admin Dashboard' : 'Super-Admin Sign-In' ?>
        </p>
        <div class="header-badges">
            <?php if ($isSuperAdmin): ?>
                <a href="/setup" class="ro-badge-btn" style="background:var(--brand-accent);color:var(--brand-primary-dark);border-color:var(--brand-accent);font-weight:700;">+ New Election Instance</a>
            <?php else: ?>
                <a href="/setup" class="ro-badge-btn">Organizer Sign-In / Register</a>
            <?php endif; ?>
            <a href="/" class="ro-badge-btn">&larr; Presentation Demo</a>
            <?php if ($isSuperAdmin): ?>
                <form method="POST" action="/admin" style="display:inline;margin:0;">
                    <input type="hidden" name="csrf_token" value="<?= htmlspecialchars($adminCsrf) ?>">
                    <input type="hidden" name="admin_action" value="logout">
                    <button type="submit" class="ro-badge-btn" style="cursor:pointer;">Sign Out</button>
                </form>
            <?php endif; ?>
        </div>
    </div>
</header>

<main class="main-content admin-main">

<?php if (!$isSuperAdmin): ?>
    <div class="card card-gold" style="max-width: 520px; margin: 1.5rem auto;">
        <h2 class="ballot-title" style="margin-bottom:0.5rem;">Platform Super-Admin Sign-In</h2>
        <p style="color:var(--text-secondary);font-size:0.9rem;margin-bottom:1.15rem;">
            Sign in to view all signed-up organizations, manage election instances, verify payments, and approve client organizers.
        </p>

        <?php if (!$adminConfigured): ?>
            <div class="alert alert-danger" style="margin-bottom:1rem;">
                <strong>Not Configured:</strong> Configure <code>PLATFORM_ADMIN_HASH</code> or <code>PLATFORM_ADMIN_PASSWORD</code> in server environment variables or <code>../elections_secrets.php</code>.
            </div>
        <?php endif; ?>

        <?php if ($authError !== ''): ?>
            <div class="alert alert-danger" style="margin-bottom:1rem;"><?= htmlspecialchars($authError) ?></div>
        <?php endif; ?>

        <form method="POST" action="/admin">
            <input type="hidden" name="login_csrf_token" value="<?= htmlspecialchars($loginCsrf) ?>">
            <input type="hidden" name="auth_action" value="super_admin_login">
            <div class="form-field">
                <label for="admin-platform-password">Platform Super-Admin Password</label>
                <div class="password-input-wrap">
                    <input id="admin-platform-password" name="platform_password" type="password" required autocomplete="current-password" <?= (!$adminConfigured || $isLockedOut) ? 'disabled' : '' ?> placeholder="Enter Super-Admin password">
                    <button type="button" class="password-toggle-btn" data-target="admin-platform-password" aria-pressed="false" aria-label="Show password">Show</button>
                </div>
            </div>
            <button type="submit" class="btn btn-primary" style="width:100%;" <?= (!$adminConfigured || $isLockedOut) ? 'disabled' : '' ?>>
                Open Super-Admin Dashboard &rarr;
            </button>
        </form>

        <div style="margin-top:1.1rem;padding-top:0.85rem;border-top:1px solid var(--border-color);font-size:0.84rem;color:var(--text-muted);text-align:center;">
            Signing in as a Client Organizer or requesting an account? <a href="/setup" style="color:var(--brand-primary);font-weight:600;">Go to Setup Portal &rarr;</a>
        </div>
    </div>

<?php else: ?>

    <?php if ($flashSuccess !== ''): ?>
        <div class="alert alert-success" style="margin-bottom: 1.25rem;"><?= htmlspecialchars($flashSuccess) ?></div>
    <?php endif; ?>
    <?php if ($flashError !== ''): ?>
        <div class="alert alert-danger" style="margin-bottom: 1.25rem;"><?= htmlspecialchars($flashError) ?></div>
    <?php endif; ?>

    <?php if ($pendingActionTotal > 0): ?>
        <div class="admin-attention-bar" role="region" aria-label="Pending Approvals">
            <div>
                <strong><?= $pendingActionTotal ?> Pending Action<?= $pendingActionTotal === 1 ? '' : 's' ?> Requiring Review:</strong>
                <?php if ($kpis['pendingPayments'] > 0): ?>
                    <span><?= $kpis['pendingPayments'] ?> proof-of-payment submission<?= $kpis['pendingPayments'] === 1 ? '' : 's' ?></span>
                <?php endif; ?>
                <?php if ($kpis['pendingPayments'] > 0 && $kpis['pendingUsers'] > 0): ?> &bull; <?php endif; ?>
                <?php if ($kpis['pendingUsers'] > 0): ?>
                    <span><?= $kpis['pendingUsers'] ?> organizer signup<?= $kpis['pendingUsers'] === 1 ? '' : 's' ?> awaiting approval</span>
                <?php endif; ?>
            </div>
            <div style="display:flex;gap:0.45rem;flex-wrap:wrap;">
                <?php if ($kpis['pendingPayments'] > 0): ?>
                    <a href="#payments" class="btn btn-primary" style="padding:0.32rem 0.7rem;font-size:0.8rem;">Review Payments &darr;</a>
                <?php endif; ?>
                <?php if ($kpis['pendingUsers'] > 0): ?>
                    <a href="#organizers" class="btn btn-secondary" style="padding:0.32rem 0.7rem;font-size:0.8rem;">Approve Organizers &darr;</a>
                <?php endif; ?>
            </div>
        </div>
    <?php endif; ?>

    <!-- KPI Overview Grid -->
    <section class="admin-kpi-grid" aria-label="Platform Overview Metrics">
        <div class="metric-card admin-kpi-card">
            <div class="metric-value"><?= $kpis['totalOrgs'] ?></div>
            <div class="metric-label">Signed-Up Organizations</div>
            <div class="admin-kpi-sub"><?= $kpis['liveOrgs'] ?> Live &bull; <?= $kpis['sandboxOrgs'] ?> Sandbox &bull; <?= $kpis['pendingPayOrgs'] ?> Pay Pending</div>
        </div>
        <div class="metric-card admin-kpi-card admin-kpi-live">
            <div class="metric-value"><?= $kpis['liveOrgs'] ?></div>
            <div class="metric-label">Live Active Instances</div>
            <div class="admin-kpi-sub"><?= $kpis['openPollsOrgs'] ?> Polls Open &bull; <?= $kpis['closedPollsOrgs'] ?> Closed</div>
        </div>
        <div class="metric-card admin-kpi-card<?= $pendingActionTotal > 0 ? ' admin-kpi-alert' : '' ?>">
            <div class="metric-value"><?= $pendingActionTotal ?></div>
            <div class="metric-label">Pending Reviews</div>
            <div class="admin-kpi-sub"><?= $kpis['pendingPayments'] ?> Payments &bull; <?= $kpis['pendingUsers'] ?> Organizers</div>
        </div>
        <div class="metric-card admin-kpi-card">
            <div class="metric-value"><?= $kpis['totalUsers'] ?></div>
            <div class="metric-label">Organizer Accounts</div>
            <div class="admin-kpi-sub"><?= $kpis['approvedUsers'] ?> Approved &bull; <?= $kpis['pendingUsers'] ?> Pending</div>
        </div>
        <div class="metric-card admin-kpi-card">
            <div class="metric-value"><?= number_format($kpis['totalVoters']) ?></div>
            <div class="metric-label">Total Accredited Voters</div>
            <div class="admin-kpi-sub">Across all provisioned instances</div>
        </div>
        <div class="metric-card admin-kpi-card">
            <div class="metric-value"><?= number_format($kpis['totalBallots']) ?></div>
            <div class="metric-label">Total Ballots Cast</div>
            <div class="admin-kpi-sub"><?= number_format($kpis['overallTurnoutPct'], 1) ?>% aggregate turnout</div>
        </div>
    </section>

    <?php
    $overdueRetentionTenants = [];
    $retentionInspectionErrors = [];
    foreach ($existingTenants as $et) {
        $etSlug = strtolower(trim((string)($et['slug'] ?? '')));
        if ($etSlug === '') {
            continue;
        }
        $etOrgName = (string)($et['orgName'] ?? $etSlug);
        try {
            $etObj = TenantManager::loadTenant($etSlug);
            if ($etObj === null) {
                $retentionInspectionErrors[] = [
                    'slug'    => $etSlug,
                    'orgName' => $etOrgName,
                    'error'   => 'Tenant configuration could not be loaded.',
                ];
                continue;
            }
            $retStatus = VoteEngine::inspectPiiRetentionReadOnly($etObj);
            if (($retStatus['status'] ?? '') !== 'ok') {
                $retentionInspectionErrors[] = [
                    'slug'    => $etSlug,
                    'orgName' => $etOrgName,
                    'error'   => (string)($retStatus['error'] ?? 'Retention store unavailable.'),
                ];
            } elseif (!empty($retStatus['overdue'])) {
                $overdueRetentionTenants[] = [
                    'slug'                  => $etSlug,
                    'orgName'               => $etOrgName,
                    'pending_voter_rows'    => (int)$retStatus['pending_voter_rows'],
                    'pending_dispatch_rows' => (int)$retStatus['pending_dispatch_rows'],
                    'seed_file_present'     => !empty($retStatus['seed_file_present']),
                    'effective_end_at'      => (string)$retStatus['effective_end_at'],
                ];
            }
        } catch (\Throwable $retUiErr) {
            $retentionInspectionErrors[] = [
                'slug'    => $etSlug,
                'orgName' => $etOrgName,
                'error'   => $retUiErr->getMessage(),
            ];
        }
    }
    ?>

    <?php if (!empty($retentionInspectionErrors)): ?>
        <div class="alert alert-error" role="alert" style="margin-bottom:1.25rem;">
            <strong>&#9888;&#65039; PII Retention Inspection Unavailable (<?= count($retentionInspectionErrors) ?> organization<?= count($retentionInspectionErrors) === 1 ? '' : 's' ?>):</strong>
            <?php
                $errItems = array_map(static fn(array $e): string => $e['orgName'] . ' (/' . $e['slug'] . '/): ' . $e['error'], $retentionInspectionErrors);
            ?>
            <span><?= htmlspecialchars(implode('; ', $errItems)) ?></span>
        </div>
    <?php endif; ?>

    <?php if (!empty($overdueRetentionTenants)): ?>
        <div class="alert" role="alert" style="background:#fffbeb;border:1px solid #f59e0b;color:#92400e;margin-bottom:1.25rem;display:flex;flex-wrap:wrap;justify-content:space-between;align-items:center;gap:0.75rem;">
            <div>
                <strong>&#9888;&#65039; Kenya DPA 2019 Post-Election PII Retention Overdue (<?= count($overdueRetentionTenants) ?> organization<?= count($overdueRetentionTenants) === 1 ? '' : 's' ?>):</strong>
                <?php
                    $overdueNames = array_map(static fn(array $o): string => $o['orgName'] . ' (/' . $o['slug'] . '/)', $overdueRetentionTenants);
                ?>
                <span><?= htmlspecialchars(implode(', ', $overdueNames)) ?> still hold post-election voter contact PII past their retention window.</span>
            </div>
            <form method="POST" action="/admin" style="display:inline;margin:0;">
                <input type="hidden" name="csrf_token" value="<?= htmlspecialchars($adminCsrf) ?>">
                <input type="hidden" name="admin_action" value="run_pii_retention">
                <input type="hidden" name="slug" value="__all_overdue__">
                <button type="submit" class="btn btn-primary admin-btn-xs">Scrub Overdue PII Now</button>
            </form>
        </div>
    <?php endif; ?>

    <!-- Section 1: Signed-Up Organizations & Election Instances -->
    <section id="organizations" class="card" style="margin-bottom: 1.75rem;">
        <div class="admin-section-header">
            <div>
                <h2 class="ballot-title" style="margin-bottom:0.2rem;">
                    Signed-Up Organizations &amp; Election Instances (<?= count($existingTenants) ?>)
                </h2>
                <p style="font-size:0.86rem;color:var(--text-secondary);">
                    All organizations provisioned on the platform, ordered newest first, with billing status, turnout, rules documents, and instance controls.
                </p>
            </div>
            <div class="admin-section-actions">
                <a href="/admin?export=orgs_csv" class="btn btn-secondary" style="padding:0.42rem 0.85rem;font-size:0.82rem;">&#11015; Export Orgs CSV</a>
                <a href="/setup" class="btn btn-primary" style="padding:0.42rem 0.9rem;font-size:0.82rem;">+ New Election Instance</a>
            </div>
        </div>

        <!-- Search & Filter Bar -->
        <form method="GET" action="/admin" class="admin-filter-bar" id="org-filter-form">
            <div class="admin-search-wrap">
                <input
                    id="org-search-input"
                    name="q"
                    type="search"
                    value="<?= htmlspecialchars($filterQuery) ?>"
                    placeholder="Search organization, /slug, short code, organizer email, or election title..."
                    aria-label="Search signed-up organizations"
                >
            </div>
            <div class="admin-filter-chips" role="group" aria-label="Filter organizations by status">
                <?php
                    $statusChips = [
                        'all'                  => 'All (' . $kpis['totalOrgs'] . ')',
                        'active'               => 'Live (' . $kpis['liveOrgs'] . ')',
                        'pending_verification' => 'Pay Pending (' . $kpis['pendingPayOrgs'] . ')',
                        'sandbox'              => 'Sandbox (' . $kpis['sandboxOrgs'] . ')',
                        'polls_open'           => 'Polls Open (' . $kpis['openPollsOrgs'] . ')',
                        'polls_closed'         => 'Closed (' . $kpis['closedPollsOrgs'] . ')',
                    ];
                ?>
                <?php foreach ($statusChips as $chipKey => $chipLabel): ?>
                    <button
                        type="button"
                        class="admin-chip<?= $filterStatus === $chipKey ? ' active' : '' ?>"
                        data-org-status="<?= htmlspecialchars($chipKey) ?>"
                    ><?= htmlspecialchars($chipLabel) ?></button>
                <?php endforeach; ?>
            </div>
            <div class="admin-filter-right">
                <select id="org-mode-filter" name="mode" aria-label="Filter by election mode">
                    <option value="all"<?= $filterMode === 'all' ? ' selected' : '' ?>>All Modes</option>
                    <option value="agm"<?= $filterMode === 'agm' ? ' selected' : '' ?>>AGM Mode</option>
                    <option value="standalone"<?= $filterMode === 'standalone' ? ' selected' : '' ?>>Standalone Mode</option>
                </select>
                <span class="admin-filter-count" id="org-visible-count">Showing <?= count($existingTenants) ?> of <?= count($existingTenants) ?></span>
            </div>
        </form>

        <?php if (empty($existingTenants)): ?>
            <div style="text-align:center;padding:2rem 1rem;color:var(--text-muted);">
                <p style="margin-bottom:0.85rem;">No organizations have signed up or been provisioned yet.</p>
                <a href="/setup" class="btn btn-primary">Provision First Election Instance &rarr;</a>
            </div>
        <?php else: ?>
            <div class="admin-table-wrap">
                <table class="admin-table" id="orgs-directory-table">
                    <thead>
                        <tr>
                            <th>Organization &amp; Election</th>
                            <th>Organizer / Owner</th>
                            <th>Dates</th>
                            <th>Status &amp; Mode</th>
                            <th style="text-align:right;">Turnout &amp; Activity</th>
                            <th>Actions</th>
                        </tr>
                    </thead>
                    <tbody>
                        <?php foreach ($existingTenants as $t): ?>
                            <?php
                                $bStatus = (string)($t['billingStatus'] ?? 'sandbox');
                                $pStatus = (string)($t['pollsStatus'] ?? 'scheduled');
                                $tMode = (string)($t['electionMode'] ?? 'agm');
                                $bClass = match ($bStatus) {
                                    'active'               => 'admin-pill-live',
                                    'pending_verification' => 'admin-pill-pending',
                                    default                => 'admin-pill-sandbox',
                                };
                                $bLabel = match ($bStatus) {
                                    'active'               => 'Live Active',
                                    'pending_verification' => 'Payment Pending',
                                    default                => 'Sandbox',
                                };
                                $pClass = match ($pStatus) {
                                    'open'        => 'admin-pill-open',
                                    'closed'      => 'admin-pill-closed',
                                    'unavailable' => 'admin-pill-pending',
                                    default       => 'admin-pill-scheduled',
                                };
                                $pLabel = match ($pStatus) {
                                    'open'        => 'Polls Open',
                                    'closed'      => 'Polls Closed',
                                    'unavailable' => 'DB Unavailable',
                                    default       => 'Scheduled',
                                };
                                $searchBlob = strtolower(implode(' ', [
                                    (string)$t['orgName'],
                                    (string)$t['slug'],
                                    (string)$t['shortCode'],
                                    (string)$t['electionTitle'],
                                    (string)($t['ownerName'] ?? ''),
                                    (string)($t['ownerEmail'] ?? ''),
                                    (string)($t['governingRule'] ?? ''),
                                ]));
                                $serverVisible = true;
                                if ($filterQuery !== '' && !str_contains($searchBlob, strtolower($filterQuery))) {
                                    $serverVisible = false;
                                }
                                if ($filterStatus !== 'all') {
                                    if ($filterStatus === 'polls_open' && $pStatus !== 'open') {
                                        $serverVisible = false;
                                    } elseif ($filterStatus === 'polls_closed' && $pStatus !== 'closed') {
                                        $serverVisible = false;
                                    } elseif (in_array($filterStatus, ['active', 'pending_verification', 'sandbox'], true) && $bStatus !== $filterStatus) {
                                        $serverVisible = false;
                                    }
                                }
                                if ($filterMode !== 'all' && $tMode !== $filterMode) {
                                    $serverVisible = false;
                                }
                                $turnoutPct = (float)($t['turnoutPercent'] ?? 0.0);
                                $slugSafe = (string)$t['slug'];
                            ?>
                            <tr
                                class="admin-org-row"
                                data-search="<?= htmlspecialchars($searchBlob) ?>"
                                data-billing="<?= htmlspecialchars($bStatus) ?>"
                                data-poll="<?= htmlspecialchars($pStatus) ?>"
                                data-mode="<?= htmlspecialchars($tMode) ?>"
                                <?= !$serverVisible ? 'hidden' : '' ?>
                            >
                                <td>
                                    <div class="admin-org-title">
                                        <span class="admin-color-swatch" style="background:<?= htmlspecialchars((string)$t['primaryColor']) ?>;" aria-hidden="true"></span>
                                        <strong><?= htmlspecialchars((string)$t['orgName']) ?></strong>
                                    </div>
                                    <div class="admin-org-meta">
                                        <code>/<?= htmlspecialchars($slugSafe) ?></code>
                                        &bull; <span><?= htmlspecialchars((string)$t['shortCode']) ?></span>
                                        &bull; <span><?= htmlspecialchars((string)$t['electionTitle']) ?></span>
                                    </div>
                                    <div class="admin-org-meta" style="margin-top:0.25rem;">
                                        <?php if (!empty($t['governingDocumentUrl'])): ?>
                                            <a href="<?= htmlspecialchars((string)$t['governingDocumentUrl']) ?>" target="_blank" rel="noopener" class="admin-doc-link" title="Open uploaded constitution / election rules file">
                                                &#128196; <?= htmlspecialchars((string)($t['governingDocumentName'] ?: $t['governingRule'])) ?>
                                            </a>
                                        <?php else: ?>
                                            <span style="color:var(--text-muted);"><?= htmlspecialchars((string)($t['governingRule'] ?? 'Society Constitution & Election Bylaws')) ?></span>
                                        <?php endif; ?>
                                    </div>
                                </td>
                                <td>
                                    <strong><?= htmlspecialchars((string)($t['ownerName'] ?? 'Platform Admin')) ?></strong>
                                    <?php if (!empty($t['ownerEmail']) && $t['ownerEmail'] !== 'super-admin'): ?>
                                        <div class="admin-org-meta"><?= htmlspecialchars((string)$t['ownerEmail']) ?></div>
                                    <?php endif; ?>
                                </td>
                                <td>
                                    <div class="admin-date-line"><strong>Signed up:</strong> <?= htmlspecialchars((string)($t['createdLabel'] ?? 'Legacy')) ?></div>
                                    <div class="admin-org-meta"><strong>Polls:</strong> <?= htmlspecialchars((string)($t['pollsOpenLabel'] ?? '')) ?></div>
                                </td>
                                <td>
                                    <div class="admin-pill-stack">
                                        <span class="status-pill admin-pill <?= $bClass ?>"><?= $bLabel ?></span>
                                        <span class="status-pill admin-pill <?= $pClass ?>"><?= $pLabel ?></span>
                                        <?php
                                            $dStatus = (string)($t['designStatus'] ?? 'review');
                                            $dEditable = !empty($t['isDesignEditable']);
                                            $dPillStyle = $dStatus === 'finalized'
                                                ? 'background:#f0fdf4;color:#15803d;border:1px solid #86efac;'
                                                : ($dEditable
                                                    ? 'background:#eff6ff;color:#1d4ed8;border:1px solid #93c5fd;'
                                                    : 'background:#fff7ed;color:#c2410c;border:1px solid #fdba74;');
                                            $dPillLabel = $dStatus === 'finalized'
                                                ? 'Finalized'
                                                : ($dEditable ? 'Review Mode' : 'Deadline Locked');
                                        ?>
                                        <span class="status-pill admin-pill" style="<?= $dPillStyle ?>"><?= $dPillLabel ?></span>
                                        <span class="status-pill admin-pill admin-pill-mode"><?= $tMode === 'standalone' ? 'Standalone' : 'AGM' ?></span>
                                    </div>
                                    <?php if (!empty($t['editDeadlineAt']) && $dStatus !== 'finalized'): ?>
                                        <div class="admin-org-meta" style="margin-top:0.2rem;">Freeze: <?= htmlspecialchars((string)$t['editDeadlineLabel']) ?></div>
                                    <?php endif; ?>
                                    <?php if (!empty($t['paymentReference'])): ?>
                                        <div class="admin-org-meta" style="margin-top:0.25rem;">Ref: <code><?= htmlspecialchars((string)$t['paymentReference']) ?></code></div>
                                    <?php endif; ?>
                                </td>
                                <td style="text-align:right;">
                                    <div><strong><?= (int)$t['ballotsCast'] ?></strong> / <?= (int)$t['votersCount'] ?> <span class="admin-org-meta">(<?= number_format($turnoutPct, 1) ?>%)</span></div>
                                    <div class="admin-turnout-track" aria-hidden="true">
                                        <div class="admin-turnout-fill" style="width:<?= min(100, max(0, $turnoutPct)) ?>%;"></div>
                                    </div>
                                    <div class="admin-org-meta" style="margin-top:0.2rem;">
                                        <?= (int)$t['positionsCount'] ?> pos &bull; <?= (int)$t['candidatesCount'] ?> cand &bull; <?= (int)($t['trafficHits'] ?? 0) ?> hits
                                    </div>
                                </td>
                                <td>
                                    <div class="admin-action-group">
                                        <a href="<?= htmlspecialchars((string)$t['url']) ?>" target="_blank" rel="noopener" class="btn btn-secondary admin-btn-xs">Portal</a>
                                        <a href="<?= htmlspecialchars((string)('/' . $slugSafe . '/nominations')) ?>" target="_blank" rel="noopener" class="btn btn-secondary admin-btn-xs">Committee</a>
                                        <a href="<?= htmlspecialchars((string)$t['resultsUrl']) ?>" target="_blank" rel="noopener" class="btn btn-secondary admin-btn-xs">RO</a>
                                        <a href="<?= htmlspecialchars((string)$t['telemetryUrl']) ?>" target="_blank" rel="noopener" class="btn btn-secondary admin-btn-xs">Telemetry</a>
                                        <?php if ($dEditable): ?>
                                            <button type="button" class="btn btn-secondary admin-btn-xs toggle-doc-upload-btn" data-doc-target="voter-drawer-<?= htmlspecialchars($slugSafe) ?>">+ Add Voters</button>
                                        <?php elseif ($dStatus !== 'finalized' && empty($t['pollsClosed']) && (int)$t['ballotsCast'] === 0): ?>
                                            <button type="button" class="btn btn-secondary admin-btn-xs toggle-doc-upload-btn" data-doc-target="deadline-drawer-<?= htmlspecialchars($slugSafe) ?>">Adjust Freeze</button>
                                        <?php endif; ?>
                                        <?php if ($dStatus !== 'finalized' && empty($t['pollsClosed'])): ?>
                                            <form method="POST" action="/admin" data-confirm="Confirm design and bake <?= htmlspecialchars((string)$t['orgName']) ?> in stone? Any rehearsal ballots will be cleared and all future edits to voters, candidates, and timings will be permanently locked." style="display:inline;margin:0;">
                                                <input type="hidden" name="csrf_token" value="<?= htmlspecialchars($adminCsrf) ?>">
                                                <input type="hidden" name="admin_action" value="finalize_design">
                                                <input type="hidden" name="slug" value="<?= htmlspecialchars($slugSafe) ?>">
                                                <input type="hidden" name="reset_test_data" value="1">
                                                <button type="submit" class="btn btn-primary admin-btn-xs">&#128274; Confirm Design</button>
                                            </form>
                                        <?php endif; ?>
                                        <?php if ($bStatus === 'active'): ?>
                                            <a href="/admin?download=dispatch_csv&amp;slug=<?= urlencode($slugSafe) ?>" class="btn btn-primary admin-btn-xs">Dispatch CSV</a>
                                            <a href="/admin?download=standalone_zip&amp;slug=<?= urlencode($slugSafe) ?>" class="btn btn-secondary admin-btn-xs">ZIP</a>
                                        <?php else: ?>
                                            <a href="/admin?download=standalone_zip&amp;slug=<?= urlencode($slugSafe) ?>" class="btn btn-secondary admin-btn-xs" title="Super-Admin ZIP override">ZIP</a>
                                        <?php endif; ?>
                                        <button type="button" class="btn btn-secondary admin-btn-xs toggle-doc-upload-btn" data-doc-target="doc-drawer-<?= htmlspecialchars($slugSafe) ?>">
                                            <?= !empty($t['governingDocumentUrl']) ? 'Update Rules Doc' : '+ Rules Doc' ?>
                                        </button>
                                        <form method="POST" action="/admin" style="display:inline;margin:0;">
                                            <input type="hidden" name="csrf_token" value="<?= htmlspecialchars($adminCsrf) ?>">
                                            <input type="hidden" name="admin_action" value="toggle_billing">
                                            <input type="hidden" name="slug" value="<?= htmlspecialchars($slugSafe) ?>">
                                            <input type="hidden" name="target_status" value="<?= $bStatus === 'active' ? 'sandbox' : 'active' ?>">
                                            <button type="submit" class="btn btn-secondary admin-btn-xs"><?= $bStatus === 'active' ? 'Set Sandbox' : 'Activate Live' ?></button>
                                        </form>
                                        <button type="button" class="btn btn-secondary admin-btn-xs" style="color:#b91c1c;border-color:#fca5a5;"
                                            data-open-purge-modal="1"
                                            data-purge-slug="<?= htmlspecialchars($slugSafe) ?>"
                                            data-purge-org-name="<?= htmlspecialchars((string)$t['orgName']) ?>"
                                            data-purge-instance-id="<?= htmlspecialchars((string)($t['instanceId'] ?? '')) ?>"
                                            data-purge-action-url="/admin">Purge</button>
                                    </div>
                                    <?php if ($dEditable): ?>
                                    <div id="voter-drawer-<?= htmlspecialchars($slugSafe) ?>" class="admin-doc-drawer" hidden>
                                        <form method="POST" action="/admin" class="admin-doc-form">
                                            <input type="hidden" name="csrf_token" value="<?= htmlspecialchars($adminCsrf) ?>">
                                            <input type="hidden" name="admin_action" value="add_voters">
                                            <input type="hidden" name="slug" value="<?= htmlspecialchars($slugSafe) ?>">
                                            <div class="admin-doc-form-row" style="align-items:flex-start;">
                                                <textarea name="voter_csv_text" rows="2" required placeholder="E.G,egmgem@gmail.com,Y&#10;or Name,Email,Phone,Group,Y" style="flex:1;min-width:220px;font-size:0.8rem;" aria-label="Voter rows to add"></textarea>
                                                <button type="submit" class="btn btn-primary admin-btn-xs">Add Voter(s)</button>
                                            </div>
                                        </form>
                                    </div>
                                    <?php endif; ?>
                                    <?php if (!$dEditable && $dStatus !== 'finalized' && empty($t['pollsClosed']) && (int)$t['ballotsCast'] === 0): ?>
                                    <div id="deadline-drawer-<?= htmlspecialchars($slugSafe) ?>" class="admin-doc-drawer" hidden>
                                        <form method="POST" action="/admin" class="admin-doc-form">
                                            <input type="hidden" name="csrf_token" value="<?= htmlspecialchars($adminCsrf) ?>">
                                            <input type="hidden" name="admin_action" value="adjust_deadline">
                                            <input type="hidden" name="slug" value="<?= htmlspecialchars($slugSafe) ?>">
                                            <div class="admin-doc-form-row">
                                                <input type="datetime-local" name="edit_deadline_at" aria-label="New constitutional freeze deadline (leave blank to clear)" title="New Freeze Deadline (leave blank to allow edits until confirmation)">
                                                <input type="datetime-local" name="polls_open_at" aria-label="Optional updated Polls Opening time" title="Optional new Polls Opening time">
                                                <button type="submit" class="btn btn-primary admin-btn-xs">Save Freeze Deadline</button>
                                            </div>
                                        </form>
                                    </div>
                                    <?php endif; ?>
                                    <div id="doc-drawer-<?= htmlspecialchars($slugSafe) ?>" class="admin-doc-drawer" hidden>
                                        <form method="POST" action="/admin" enctype="multipart/form-data" class="admin-doc-form">
                                            <input type="hidden" name="csrf_token" value="<?= htmlspecialchars($adminCsrf) ?>">
                                            <input type="hidden" name="admin_action" value="upload_governing_doc">
                                            <input type="hidden" name="slug" value="<?= htmlspecialchars($slugSafe) ?>">
                                            <div class="admin-doc-form-row">
                                                <input type="text" name="governing_rule" value="<?= htmlspecialchars((string)($t['governingRule'] ?? '')) ?>" placeholder="Governing Rule / Bylaw Citation" aria-label="Governing rule citation">
                                                <input type="file" name="governing_doc" accept=".pdf,.docx,.txt,application/pdf,application/vnd.openxmlformats-officedocument.wordprocessingml.document,text/plain" required aria-label="Constitution or election rules file">
                                                <button type="submit" class="btn btn-primary admin-btn-xs">Upload Rules File</button>
                                            </div>
                                        </form>
                                    </div>
                                </td>
                            </tr>
                        <?php endforeach; ?>
                    </tbody>
                </table>
                <p id="orgs-empty-filter-msg" style="display:none;text-align:center;padding:1.25rem;color:var(--text-muted);font-size:0.9rem;">
                    No organizations match your current search or filter criteria.
                </p>
            </div>
        <?php endif; ?>
    </section>

    <!-- Section 2: Proof-of-Payment Verification Queue -->
    <section id="payments" class="card card-gold" style="margin-bottom: 1.75rem;">
        <div class="admin-section-header">
            <div>
                <h2 class="ballot-title" style="margin-bottom:0.2rem;">
                    Proof-of-Payment Verification Queue
                    <?php if ($kpis['pendingPayments'] > 0): ?>
                        <span class="status-pill" style="background:#fef2f2;color:#b91c1c;border:1px solid #fecaca;font-size:0.78rem;margin-left:0.5rem;"><?= $kpis['pendingPayments'] ?> Pending</span>
                    <?php endif; ?>
                </h2>
                <p style="font-size:0.86rem;color:var(--text-secondary);">
                    Review M-Pesa, EFT, and Pesalink payment proofs to activate Sandbox organizations into Live Production.
                </p>
            </div>
            <?php $orphanedReceipts = PlatformAuth::listOrphanedUnapprovedReceipts(); ?>
            <?php if (!empty($orphanedReceipts)): ?>
                <form method="POST" action="/admin" style="margin:0;">
                    <input type="hidden" name="csrf_token" value="<?= htmlspecialchars($adminCsrf) ?>">
                    <input type="hidden" name="admin_action" value="retry_receipt_cleanup">
                    <button type="submit" class="btn btn-secondary admin-btn-xs" style="border-color:#d97706;color:#92400e;">&#8635; Retry Cleanup (<?= count($orphanedReceipts) ?> Orphaned Receipt<?= count($orphanedReceipts) === 1 ? '' : 's' ?>)</button>
                </form>
            <?php endif; ?>
        </div>
        <?php if (empty($allPayments)): ?>
            <p style="color:var(--text-muted);font-size:0.9rem;">No payment proofs submitted yet.</p>
        <?php else: ?>
            <div class="admin-table-wrap">
                <table class="admin-table">
                    <thead>
                        <tr>
                            <th>Organization / Submitted By</th>
                            <th>Method &amp; Reference</th>
                            <th>Amount &amp; Payer</th>
                            <th>Submitted</th>
                            <th>Status</th>
                            <th>Review</th>
                        </tr>
                    </thead>
                    <tbody>
                        <?php foreach ($allPayments as $p): ?>
                            <?php
                                $pSt = (string)($p['status'] ?? 'pending');
                                $pPhase = trim((string)($p['activation_phase'] ?? ''));
                                $needsActivationResume = ($pSt === 'approved' && $pPhase === 'payment_approved');
                                $pPillClass = match (true) {
                                    $needsActivationResume => 'admin-pill-pending',
                                    $pSt === 'approved'    => 'admin-pill-live',
                                    $pSt === 'rejected'    => 'admin-pill-rejected',
                                    default                => 'admin-pill-pending',
                                };
                                $pStatusLabel = $needsActivationResume ? 'Approved — Finalization Pending' : ucfirst($pSt);
                            ?>
                            <tr>
                                <td>
                                    <strong>/<?= htmlspecialchars((string)$p['tenant_slug']) ?></strong>
                                    <div class="admin-org-meta"><?= htmlspecialchars((string)$p['submitted_by_email']) ?></div>
                                </td>
                                <td>
                                    <?= htmlspecialchars((string)$p['payment_method']) ?>: <code><?= htmlspecialchars((string)$p['transaction_ref']) ?></code>
                                    <?php if (!empty($p['receipt_filename'])): ?>
                                        <div><a href="/admin?download=payment_receipt&amp;id=<?= (int)$p['id'] ?>" target="_blank" rel="noopener" class="admin-doc-link">View Uploaded Receipt &rarr;</a></div>
                                    <?php endif; ?>
                                    <?php if (!empty($p['notes'])): ?>
                                        <div class="admin-org-meta"><?= htmlspecialchars((string)$p['notes']) ?></div>
                                    <?php endif; ?>
                                </td>
                                <td>
                                    <strong><?= htmlspecialchars((string)$p['amount_kes']) ?></strong>
                                    <div class="admin-org-meta"><?= htmlspecialchars((string)$p['payer_name']) ?></div>
                                </td>
                                <td class="admin-org-meta"><?= htmlspecialchars((string)($p['submitted_at'] ?? '')) ?></td>
                                <td><span class="status-pill admin-pill <?= $pPillClass ?>"><?= htmlspecialchars($pStatusLabel) ?></span></td>
                                <td>
                                    <?php if ($pSt === 'pending'): ?>
                                        <div class="admin-action-group">
                                            <form method="POST" action="/admin" style="display:inline;margin:0;">
                                                <input type="hidden" name="csrf_token" value="<?= htmlspecialchars($adminCsrf) ?>">
                                                <input type="hidden" name="admin_action" value="review_payment">
                                                <input type="hidden" name="payment_id" value="<?= (int)$p['id'] ?>">
                                                <input type="hidden" name="decision" value="approved">
                                                <button type="submit" class="btn btn-primary admin-btn-xs">&#10003; Confirm &amp; Activate</button>
                                            </form>
                                            <form method="POST" action="/admin" style="display:inline;margin:0;">
                                                <input type="hidden" name="csrf_token" value="<?= htmlspecialchars($adminCsrf) ?>">
                                                <input type="hidden" name="admin_action" value="review_payment">
                                                <input type="hidden" name="payment_id" value="<?= (int)$p['id'] ?>">
                                                <input type="hidden" name="decision" value="rejected">
                                                <button type="submit" class="btn btn-secondary admin-btn-xs" style="color:#b91c1c;">Reject</button>
                                            </form>
                                        </div>
                                    <?php elseif ($needsActivationResume): ?>
                                        <div class="admin-action-group">
                                            <form method="POST" action="/admin" style="display:inline;margin:0;">
                                                <input type="hidden" name="csrf_token" value="<?= htmlspecialchars($adminCsrf) ?>">
                                                <input type="hidden" name="admin_action" value="review_payment">
                                                <input type="hidden" name="payment_id" value="<?= (int)$p['id'] ?>">
                                                <input type="hidden" name="decision" value="approved">
                                                <button type="submit" class="btn btn-primary admin-btn-xs">&#8635; Resume Activation</button>
                                            </form>
                                        </div>
                                    <?php else: ?>
                                        <span class="admin-org-meta">Reviewed <?= htmlspecialchars((string)($p['reviewed_at'] ?? '')) ?></span>
                                    <?php endif; ?>
                                </td>
                            </tr>
                        <?php endforeach; ?>
                    </tbody>
                </table>
            </div>
        <?php endif; ?>
    </section>

    <!-- Section 3: Organizer Signups & Accounts -->
    <section id="organizers" class="card">
        <div class="admin-section-header">
            <div>
                <h2 class="ballot-title" style="margin-bottom:0.2rem;">
                    Organizer Signups &amp; Accounts (<?= count($allUsers) ?>)
                    <?php if ($kpis['pendingUsers'] > 0): ?>
                        <span class="status-pill" style="background:#fffbeb;color:#b45309;border:1px solid #fcd34d;font-size:0.78rem;margin-left:0.5rem;"><?= $kpis['pendingUsers'] ?> Pending Approval</span>
                    <?php endif; ?>
                </h2>
                <p style="font-size:0.86rem;color:var(--text-secondary);">
                    Client organizers who registered to run elections, along with their provisioned instances and approval controls.
                </p>
            </div>
            <div class="admin-section-actions">
                <a href="/admin?export=organizers_csv" class="btn btn-secondary" style="padding:0.42rem 0.85rem;font-size:0.82rem;">&#11015; Export Organizers CSV</a>
                <button type="button" class="btn btn-primary" id="toggle-create-organizer-btn" style="padding:0.42rem 0.85rem;font-size:0.82rem;">+ Create Organizer</button>
            </div>
        </div>

        <div id="create-organizer-drawer" class="admin-create-drawer" hidden>
            <form method="POST" action="/admin">
                <input type="hidden" name="csrf_token" value="<?= htmlspecialchars($adminCsrf) ?>">
                <input type="hidden" name="admin_action" value="create_user">
                <strong style="display:block;margin-bottom:0.65rem;color:var(--brand-primary-dark);">Create New Organizer Account (Approved Immediately)</strong>
                <div class="wizard-grid-2">
                    <div class="form-field"><label for="admin-new-user-name">Full Name *</label><input id="admin-new-user-name" name="new_user_name" type="text" required placeholder="e.g. Mary Wanjiku"></div>
                    <div class="form-field"><label for="admin-new-user-email">Email Address *</label><input id="admin-new-user-email" name="new_user_email" type="email" required placeholder="mary@society.org"></div>
                    <div class="form-field"><label for="admin-new-user-org">Organization</label><input id="admin-new-user-org" name="new_user_org" type="text" placeholder="e.g. AGAA"></div>
                    <div class="form-field">
                        <label for="admin-new-user-password">Initial Password * (min 8 chars)</label>
                        <div class="password-input-wrap">
                            <input id="admin-new-user-password" name="new_user_password" type="password" required minlength="8" autocomplete="new-password" placeholder="Set initial password">
                            <button type="button" class="password-toggle-btn" data-target="admin-new-user-password" aria-pressed="false" aria-label="Show password">Show</button>
                        </div>
                    </div>
                </div>
                <button type="submit" class="btn btn-primary" style="padding:0.45rem 1rem;font-size:0.85rem;">+ Create &amp; Approve Account</button>
            </form>
        </div>

        <?php if (!empty($allUsers)): ?>
            <div class="admin-filter-bar" style="margin-bottom:0.9rem;">
                <div class="admin-search-wrap">
                    <input id="organizer-search-input" type="search" placeholder="Search organizer name, email, or organization..." aria-label="Search organizer accounts">
                </div>
                <div class="admin-filter-chips" role="group" aria-label="Filter organizers by account status">
                    <button type="button" class="admin-chip active" data-user-status="all">All (<?= count($allUsers) ?>)</button>
                    <button type="button" class="admin-chip" data-user-status="pending">Pending (<?= $kpis['pendingUsers'] ?>)</button>
                    <button type="button" class="admin-chip" data-user-status="approved">Approved (<?= $kpis['approvedUsers'] ?>)</button>
                    <button type="button" class="admin-chip" data-user-status="suspended">Suspended</button>
                </div>
            </div>

            <div class="admin-table-wrap">
                <table class="admin-table" id="organizers-table">
                    <thead>
                        <tr>
                            <th>Organizer</th>
                            <th>Organization</th>
                            <th>Signed Up</th>
                            <th>Instances</th>
                            <th>Status</th>
                            <th>Actions</th>
                        </tr>
                    </thead>
                    <tbody>
                        <?php foreach ($allUsers as $u): ?>
                            <?php
                                $uSt = (string)($u['status'] ?? 'pending');
                                $uPillClass = match ($uSt) {
                                    'approved'  => 'admin-pill-live',
                                    'suspended' => 'admin-pill-rejected',
                                    default     => 'admin-pill-sandbox',
                                };
                                $uSearch = strtolower(implode(' ', [
                                    (string)$u['full_name'],
                                    (string)$u['email'],
                                    (string)($u['organization_hint'] ?? ''),
                                ]));
                            ?>
                            <tr class="admin-user-row" data-search="<?= htmlspecialchars($uSearch) ?>" data-status="<?= htmlspecialchars($uSt) ?>">
                                <td>
                                    <strong><?= htmlspecialchars((string)$u['full_name']) ?></strong>
                                    <div class="admin-org-meta"><?= htmlspecialchars((string)$u['email']) ?> &bull; <?= htmlspecialchars((string)$u['created_by']) ?></div>
                                </td>
                                <td><?= htmlspecialchars((string)($u['organization_hint'] ?: '—')) ?></td>
                                <td class="admin-org-meta">
                                    <div><?= htmlspecialchars((string)($u['created_at'] ?? '')) ?></div>
                                    <?php if (!empty($u['approved_at'])): ?>
                                        <div>Approved: <?= htmlspecialchars((string)$u['approved_at']) ?></div>
                                    <?php endif; ?>
                                </td>
                                <td>
                                    <?php if (empty($u['instances'])): ?>
                                        <span class="admin-org-meta">0 instances</span>
                                    <?php else: ?>
                                        <div style="display:flex;flex-wrap:wrap;gap:0.25rem;">
                                            <?php foreach ($u['instances'] as $inst): ?>
                                                <a href="<?= htmlspecialchars((string)$inst['url']) ?>" target="_blank" rel="noopener" class="admin-instance-tag">/<?= htmlspecialchars((string)$inst['slug']) ?></a>
                                            <?php endforeach; ?>
                                        </div>
                                    <?php endif; ?>
                                </td>
                                <td><span class="status-pill admin-pill <?= $uPillClass ?>"><?= htmlspecialchars(ucfirst($uSt)) ?></span></td>
                                <td>
                                    <div class="admin-action-group">
                                        <?php if ($uSt !== 'approved'): ?>
                                            <form method="POST" action="/admin" style="display:inline;margin:0;">
                                                <input type="hidden" name="csrf_token" value="<?= htmlspecialchars($adminCsrf) ?>">
                                                <input type="hidden" name="admin_action" value="set_user_status">
                                                <input type="hidden" name="user_id" value="<?= (int)$u['id'] ?>">
                                                <input type="hidden" name="status" value="approved">
                                                <button type="submit" class="btn btn-primary admin-btn-xs">Approve</button>
                                            </form>
                                        <?php else: ?>
                                            <form method="POST" action="/admin" style="display:inline;margin:0;">
                                                <input type="hidden" name="csrf_token" value="<?= htmlspecialchars($adminCsrf) ?>">
                                                <input type="hidden" name="admin_action" value="set_user_status">
                                                <input type="hidden" name="user_id" value="<?= (int)$u['id'] ?>">
                                                <input type="hidden" name="status" value="suspended">
                                                <button type="submit" class="btn btn-secondary admin-btn-xs" style="color:#b91c1c;">Suspend</button>
                                            </form>
                                        <?php endif; ?>
                                        <form method="POST" action="/admin" style="display:inline-flex;gap:0.25rem;align-items:center;margin:0;">
                                            <input type="hidden" name="csrf_token" value="<?= htmlspecialchars($adminCsrf) ?>">
                                            <input type="hidden" name="admin_action" value="reset_user_password">
                                            <input type="hidden" name="user_id" value="<?= (int)$u['id'] ?>">
                                            <div class="password-input-wrap">
                                                <input id="admin-reset-pw-<?= (int)$u['id'] ?>" name="new_password" type="password" minlength="8" required placeholder="New pass (8+)" style="width:155px;padding:0.2rem 0.4rem;font-size:0.74rem;border:1px solid var(--border-color);border-radius:4px;">
                                                <button type="button" class="password-toggle-btn" data-target="admin-reset-pw-<?= (int)$u['id'] ?>" aria-pressed="false" aria-label="Show password" style="font-size:0.68rem;padding:0.12rem 0.38rem;">Show</button>
                                            </div>
                                            <button type="submit" class="btn btn-secondary admin-btn-xs">Set Pass</button>
                                        </form>
                                    </div>
                                </td>
                            </tr>
                        <?php endforeach; ?>
                    </tbody>
                </table>
            </div>
        <?php else: ?>
            <p style="color:var(--text-muted);font-size:0.9rem;">No client organizers have signed up yet.</p>
        <?php endif; ?>
    </section>

    <?= ee_render_purge_confirm_modal($adminCsrf, '/admin', 'admin_action', 'purge_tenant') ?>

<?php endif; ?>

<script src="/assets/js/password-toggle.js?v=<?= htmlspecialchars(EE_APP_VERSION) ?>"></script>
<script src="/assets/js/purge-confirm-modal.js?v=<?= htmlspecialchars(EE_APP_VERSION) ?>"></script>
<script src="/assets/js/admin.js?v=<?= htmlspecialchars(EE_APP_VERSION) ?>"></script>
</main>
</body>
</html>
