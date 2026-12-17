<?php
/**
 * Platform & Client Organizer Portal (/setup).
 *
 * Roles:
 *  - Super-Admin (elections_secrets.php PLATFORM_ADMIN_HASH): creates/approves client accounts,
 *    reviews proof-of-payment submissions, activates orgs from Sandbox to Live, and manages all tenants.
 *  - Client Organizer (approved platform_users row): builds custom-branded organizations in Sandbox/Demo
 *    mode, plays around freely, submits proof of payment, and unlocks Live voting + Dispatch CSV + ZIP once verified.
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
$authSuccess = '';
$activeAuthTab = 'admin';

$clearSetupSession = static function (): void {
    ee_clear_platform_session();
};

// Enforce session idle & absolute timeouts
if (ee_session_get('__platform__', 'setup_authenticated', false)) {
    $authAt = (int)ee_session_get('__platform__', 'setup_auth_at', 0);
    $lastAct = (int)ee_session_get('__platform__', 'setup_last_activity', 0);
    if ($authAt <= 0 || ($now - $authAt) > $absTimeout || ($lastAct > 0 && ($now - $lastAct) > $idleTimeout)) {
        $clearSetupSession();
        $authError = 'Your session expired due to inactivity. Please sign in again.';
    } else {
        ee_session_set('__platform__', 'setup_last_activity', $now);
    }
}

$establishSession = static function (string $role, ?int $userId, string $email, string $name, int $sessionVersion = 1) use ($now, $clearSetupSession): void {
    $clearSetupSession();
    if (php_sapi_name() !== 'cli' && session_status() === PHP_SESSION_ACTIVE) {
        session_regenerate_id(true);
    }
    ee_session_set('__platform__', 'setup_authenticated', true);
    ee_session_set('__platform__', 'setup_role', $role);
    ee_session_set('__platform__', 'setup_user_id', $userId);
    ee_session_set('__platform__', 'setup_user_email', $email);
    ee_session_set('__platform__', 'setup_user_name', $name);
    ee_session_set('__platform__', 'setup_session_version', $sessionVersion);
    ee_session_set('__platform__', 'setup_auth_at', $now);
    ee_session_set('__platform__', 'setup_last_activity', $now);
    ee_session_set('__platform__', 'setup_csrf', bin2hex(random_bytes(24)));
    ee_session_set('__platform__', 'setup_login_csrf', bin2hex(random_bytes(24)));
};

// Handle Unauthenticated POST Actions (Super-Admin Sign-In, Client Sign-In, Self-Registration)
if (($_SERVER['REQUEST_METHOD'] ?? '') === 'POST' && !ee_session_get('__platform__', 'setup_authenticated', false)) {
    $authAction = is_string($_POST['auth_action'] ?? null) ? $_POST['auth_action'] : '';
    // Backward compatibility with v0.1.x POSTs submitting platform_password directly without auth_action
    if ($authAction === '' && array_key_exists('platform_password', $_POST)) {
        $authAction = 'super_admin_login';
    }

    $postedCsrf = (isset($_POST['login_csrf_token']) && is_string($_POST['login_csrf_token'])) ? $_POST['login_csrf_token'] : '';
    if ($postedCsrf === '' || !hash_equals($loginCsrf, $postedCsrf)) {
        http_response_code(403);
        $authError = 'Security session expired. Please refresh the page and try again.';
    } elseif ($authAction === 'super_admin_login') {
        $activeAuthTab = 'admin';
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
                $establishSession('super_admin', null, 'super-admin', 'Platform Administrator');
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
    } elseif ($authAction === 'client_login') {
        $activeAuthTab = 'client';
        $email = is_string($_POST['client_email'] ?? null) ? trim($_POST['client_email']) : '';
        $pass = is_string($_POST['client_password'] ?? null) ? $_POST['client_password'] : '';
        $res = VoteEngine::reservePlatformAuthAttempt('setup_login', $clientIp, $lockoutWindow, $maxAttempts);
        if (!$res['allowed']) {
            $isLockedOut = true;
            $remainingLockout = (int)$res['retry_after'];
            http_response_code(429);
            $authError = sprintf('Too many failed sign-in attempts. Locked for %d minute(s).', max(1, (int)ceil($remainingLockout / 60)));
        } else {
            $check = PlatformAuth::authenticateClient($email, $pass);
            if ($check['ok']) {
                VoteEngine::clearPlatformAuthFailures('setup_login', $clientIp);
                $u = $check['user'];
                $establishSession('client', (int)$u['id'], (string)$u['email'], (string)$u['full_name'], (int)($u['session_version'] ?? 1));
            } elseif ($check['reason'] === 'pending') {
                VoteEngine::clearPlatformAuthFailures('setup_login', $clientIp);
                $authError = 'Your organizer account is pending administrator approval. You will be able to sign in once approved.';
            } elseif ($check['reason'] === 'suspended') {
                $authError = 'This organizer account is currently suspended. Please contact the platform administrator.';
            } else {
                $rem = (int)$res['remaining'];
                if ($rem <= 0) {
                    $isLockedOut = true;
                    http_response_code(429);
                    $authError = 'Too many failed sign-in attempts. Locked for 15 minutes.';
                } else {
                    $authError = sprintf('Invalid email or password. (%d attempt%s remaining)', $rem, $rem === 1 ? '' : 's');
                }
            }
        }
    } elseif ($authAction === 'self_register') {
        $activeAuthTab = 'register';
        // Never allow EE_SKIP_REG_DELAY in production; permit delay skip strictly under local test harnesses (#223 M-01)
        $isLocalTestHarness = defined('EE_TESTING') || (EE_APP_ENV === 'development' && php_sapi_name() === 'cli-server');
        $enforceDelay = !($isLocalTestHarness && (defined('EE_TESTING') || ee_cfg('EE_SKIP_REG_DELAY') === '1'));
        if (trim((string)($_POST['website'] ?? '')) !== '') {
            // Silently drop honeypot bots with generic confirmation
            $authSuccess = 'Registration request received. Once reviewed and approved by the administrator, you will be able to sign in.';
        } elseif (($_POST['reg_privacy_consent'] ?? '') !== '1') {
            http_response_code(400);
            $authError = 'You must acknowledge the Data Protection & Privacy Notice (Kenya DPA 2019 s.29) before creating an organizer account.';
        } elseif (($_POST['reg_dpa_terms'] ?? '') !== '1') {
            http_response_code(400);
            $authError = 'You must accept the contractual Data Processing Terms (Kenya DPA 2019 s.30(1)(b)(i) & s.42) on behalf of your organization before creating an organizer account.';
        } else {
            $spamReason = PlatformAuth::verifyRegistrationAntiSpam($_POST, $clientIp, $enforceDelay);
            if ($spamReason === 'spam_honeypot' || stripos((string)$spamReason, 'too many') !== false) {
                // Silently drop honeypot & quota-exceeded bursts with identical generic confirmation
                $authSuccess = 'Registration request received. Once reviewed and approved by the administrator, you will be able to sign in.';
            } elseif ($spamReason !== null) {
                http_response_code(400);
                $authError = $spamReason;
            } else {
                try {
                    $acceptTs = date('Y-m-d H:i:s');
                    PlatformAuth::createUser(
                        (string)($_POST['reg_email'] ?? ''),
                        (string)($_POST['reg_name'] ?? ''),
                        (string)($_POST['reg_org'] ?? ''),
                        (string)($_POST['reg_password'] ?? ''),
                        'self',
                        false,
                        PlatformAuth::CURRENT_PRIVACY_POLICY_VERSION,
                        $acceptTs,
                        PlatformAuth::CURRENT_DPA_TERMS_VERSION,
                        $acceptTs
                    );
                    $authSuccess = 'Account request submitted! Your account is now pending administrator approval. Once approved, sign in under Organizer Sign-In to configure your sandbox election.';
                } catch (\Throwable $e) {
                    $authError = $e->getMessage();
                }
            }
        }
    }
}

$isAuthenticated = (bool)ee_session_get('__platform__', 'setup_authenticated', false);
$currentRole = (string)ee_session_get('__platform__', 'setup_role', '');
$isSuperAdmin = ($isAuthenticated && $currentRole === 'super_admin');
$currentUserId = ee_session_get('__platform__', 'setup_user_id', null);
$currentUserId = ($currentUserId !== null && $currentUserId !== '') ? (int)$currentUserId : null;
$currentUserEmail = (string)ee_session_get('__platform__', 'setup_user_email', '');
$currentUserName = (string)ee_session_get('__platform__', 'setup_user_name', '');

// If a client user was suspended or had their password reset while signed in, immediately terminate their session
if ($isAuthenticated && !$isSuperAdmin && $currentUserId !== null) {
    $freshUser = PlatformAuth::getUserById($currentUserId);
    $sessVer = (int)ee_session_get('__platform__', 'setup_session_version', 0);
    if (!$freshUser || $freshUser['status'] !== 'approved' || (int)($freshUser['session_version'] ?? 1) !== $sessVer) {
        $clearSetupSession();
        $isAuthenticated = false;
        $authError = 'Your organizer session is no longer valid (account status or password changed). Please sign in again.';
    }
}

$setupCsrf = ee_csrf_token('__platform__', 'setup_csrf');

// Authenticated JSON Slug Availability Endpoint (GET /setup?check_slug=<slug>)
if (($_SERVER['REQUEST_METHOD'] ?? 'GET') === 'GET' && array_key_exists('check_slug', $_GET)) {
    header('Content-Type: application/json; charset=utf-8');
    header('Cache-Control: no-store, no-cache, must-revalidate, max-age=0');
    if (!$isAuthenticated) {
        http_response_code(401);
        echo json_encode(['error' => 'Authentication required.'], JSON_UNESCAPED_SLASHES);
        exit;
    }
    $rawCheckSlug = is_string($_GET['check_slug']) ? $_GET['check_slug'] : '';
    if (strlen($rawCheckSlug) > 120) {
        $rawCheckSlug = substr($rawCheckSlug, 0, 120);
    }
    http_response_code(200);
    echo json_encode(TenantManager::checkSlugAvailability($rawCheckSlug), JSON_UNESCAPED_SLASHES);
    exit;
}

$currentActorKey = $isAuthenticated
    ? ($isSuperAdmin ? 'super_admin' : ('user:' . (int)$currentUserId . ':v' . (int)ee_session_get('__platform__', 'setup_session_version', 1)))
    : '';

$flashSuccess = (string)ee_session_get('__platform__', 'setup_flash_ok', '');
$flashError = (string)ee_session_get('__platform__', 'setup_flash_err', '');
$setupDraft = ee_session_get('__platform__', 'setup_wizard_draft', null);
ee_session_unset('__platform__', 'setup_flash_ok', 'setup_flash_err', 'setup_wizard_draft');
if (
    !is_array($setupDraft)
    || !$isAuthenticated
    || (string)($setupDraft['actor_key'] ?? '') !== $currentActorKey
    || (int)($setupDraft['expires_at'] ?? 0) < $now
) {
    $setupDraft = null;
}

$captureSetupWizardDraft = static function (array $post, array $files, string $actorKey) use ($now): array {
    $str = static function (string $key, int $maxLen = 500) use ($post): string {
        $val = isset($post[$key]) && is_string($post[$key]) ? $post[$key] : '';
        return mb_substr($val, 0, $maxLen);
    };
    $positions = [];
    if (isset($post['positions']) && is_array($post['positions'])) {
        $count = 0;
        foreach ($post['positions'] as $pData) {
            if (!is_array($pData)) {
                continue;
            }
            if ($count >= TenantConfig::MAX_POSITIONS) {
                break;
            }
            $positions[] = [
                'slate_key'   => preg_replace('/[^a-z0-9_]/', '', strtolower(trim((string)($pData['slate_key'] ?? '')))),
                'title'       => mb_substr(trim((string)($pData['title'] ?? '')), 0, 160),
                'description' => mb_substr(trim((string)($pData['description'] ?? '')), 0, 400),
                'seats'       => (string)max(1, min(TenantConfig::MAX_SEATS_PER_POSITION, (int)($pData['seats'] ?? 1))),
                'min'         => (string)max(0, min(TenantConfig::MAX_SEATS_PER_POSITION, (int)($pData['min'] ?? 1))),
                'max'         => (string)max(1, min(TenantConfig::MAX_SEATS_PER_POSITION, (int)($pData['max'] ?? 1))),
            ];
            $count++;
        }
    }
    $reattachFiles = [];
    foreach (['org_logo', 'governing_doc', 'voter_csv_file'] as $fileKey) {
        if (
            isset($files[$fileKey])
            && is_array($files[$fileKey])
            && ($files[$fileKey]['error'] ?? UPLOAD_ERR_NO_FILE) !== UPLOAD_ERR_NO_FILE
        ) {
            $rawName = is_string($files[$fileKey]['name'] ?? null) ? $files[$fileKey]['name'] : '';
            $cleanName = preg_replace('/[\x00-\x1F\x7F]+/', '', basename(trim($rawName))) ?: 'attached file';
            $reattachFiles[$fileKey] = mb_substr($cleanName, 0, 120);
        }
    }
    $rawMode = strtolower(trim($str('election_mode', 32)));
    $mode = in_array($rawMode, TenantConfig::ELECTION_MODES, true) ? $rawMode : 'agm';
    $rawReportMode = strtolower(trim($str('public_report_mode', 32)));
    $reportMode = in_array($rawReportMode, TenantConfig::PUBLIC_REPORT_MODES, true) ? $rawReportMode : 'full_tally';

    // Never silently truncate pasted voter rosters over the 256 KB session cap (#186 D-05):
    // omit oversize text and warn the organizer explicitly so no voters are silently dropped on resubmit.
    $rawVoterCsv = (isset($post['voter_csv_text']) && is_string($post['voter_csv_text'])) ? $post['voter_csv_text'] : '';
    $voterCsvOmittedOversize = false;
    $voterCsvOriginalRows = 0;
    if (strlen($rawVoterCsv) > 262144) {
        $voterCsvOmittedOversize = true;
        $lines = preg_split('/\R/', trim($rawVoterCsv)) ?: [];
        $voterCsvOriginalRows = count(array_filter($lines, static fn($l) => trim($l) !== ''));
        $savedVoterCsv = '';
    } else {
        $savedVoterCsv = $rawVoterCsv;
    }

    $rawPrimaryColor = (isset($post['primary_color']) && is_string($post['primary_color'])) ? $post['primary_color'] : null;
    $rawAccentColor = (isset($post['accent_color']) && is_string($post['accent_color'])) ? $post['accent_color'] : null;

    return [
        'actor_key'                => $actorKey,
        'expires_at'               => $now + 900,
        'election_mode'            => $mode,
        'org_name'                 => $str('org_name', 200),
        'tenant_slug'              => $str('tenant_slug', 80),
        'short_code'               => $str('short_code', 16),
        'election_title'           => $str('election_title', 200),
        'tagline'                  => $str('tagline', 240),
        'timezone'                 => $str('timezone', 64),
        'primary_color'            => TenantConfig::sanitizeHexColor($rawPrimaryColor, '#1b4332'),
        'accent_color'             => TenantConfig::sanitizeHexColor($rawAccentColor, '#d4a017'),
        'governing_rule'           => $str('governing_rule', 240),
        'contact_label'            => $str('contact_label', 240),
        'privacy_law'              => $str('privacy_law', 240),
        'polls_open_at'            => $str('polls_open_at', 40),
        'voting_window_hours'      => $str('voting_window_hours', 16),
        'polls_close_at'           => $str('polls_close_at', 40),
        'tally_reveal_delay_min'   => $str('tally_reveal_delay_min', 16),
        'public_report_mode'       => $reportMode,
        'quorum_preset'            => $str('quorum_preset', 16),
        'max_proxies_per_holder'   => $str('max_proxies_per_holder', 4),
        'polls_status_override'    => $str('polls_status_override', 16),
        'edit_deadline_at'         => $str('edit_deadline_at', 40),
        'edit_deadline_note'       => $str('edit_deadline_note', 220),
        'initial_billing_status'   => ($str('initial_billing_status', 16) === 'sandbox') ? 'sandbox' : 'active',
        'allow_early_voting'       => !empty($post['allow_early_voting']),
        'enable_runoffs'           => !empty($post['enable_runoffs']),
        'mod_nominees'             => !empty($post['mod_nominees']),
        'mod_nominations'          => !empty($post['mod_nominations']),
        'mod_register'                 => !empty($post['mod_register']),
        'controller_adult_eligibility' => !empty($post['controller_adult_eligibility']),
        'allow_self_nomination'    => !array_key_exists('allow_self_nomination_present', $post) || !empty($post['allow_self_nomination']),
        'mod_guide'                => !array_key_exists('mod_guide_present', $post) || !empty($post['mod_guide']),
        'mod_safeguards'           => !empty($post['mod_safeguards']),
        'mod_practice'             => !empty($post['mod_practice']),
        'guide_nominations_window' => $str('guide_nominations_window', 180),
        'guide_support_contact'    => $str('guide_support_contact', 300),
        'guide_custom_notices'     => $str('guide_custom_notices', 4000),
        'voter_csv_text'           => $savedVoterCsv,
        'voter_csv_omitted_oversize' => $voterCsvOmittedOversize,
        'voter_csv_original_rows'  => $voterCsvOriginalRows,
        // Never persist registrar_pin plaintext in session or HTML; only record whether it was provided.
        'had_registrar_pin'        => isset($post['registrar_pin']) && is_string($post['registrar_pin']) && $post['registrar_pin'] !== '',
        'positions'                => $positions,
        'reattach_files'           => $reattachFiles,
    ];
};

$portalOrigin = ee_canonical_base_url();

$canManageTenant = static function (TenantConfig $t) use ($isSuperAdmin, $currentUserId): bool {
    if ($isSuperAdmin) {
        return true;
    }
    return $currentUserId !== null && $t->ownerUserId === $currentUserId;
};

$lastCreated = ee_session_get('__platform__', 'last_created_tenant', null);
$lastCreatedValid = false;
if ($isAuthenticated && is_array($lastCreated) && !empty($lastCreated['slug']) && !empty($lastCreated['instanceId'])) {
    $liveCreated = TenantManager::loadTenant((string)$lastCreated['slug']);
    if (
        $liveCreated !== null
        && $canManageTenant($liveCreated)
        && hash_equals($liveCreated->instanceId, (string)$lastCreated['instanceId'])
    ) {
        $lastCreatedValid = true;
    }
}
if (!$lastCreatedValid) {
    $lastCreated = null;
    ee_session_unset('__platform__', 'last_created_tenant', 'last_dispatch_rows', 'last_dispatch_slug');
}

// Authenticated GET Downloads (Dispatch CSV, Standalone ZIP, Payment Receipt)
if ($isAuthenticated && isset($_GET['download']) && is_string($_GET['download'])) {
    if ($_GET['download'] === 'dispatch_csv') {
        $slug = strtolower(trim((string)($_GET['slug'] ?? ee_session_get('__platform__', 'last_dispatch_slug', ''))));
        $tenantObj = $slug !== '' ? TenantManager::loadTenant($slug) : null;
        if ($tenantObj === null || !$canManageTenant($tenantObj)) {
            http_response_code(403);
            exit('Access denied for that organization.');
        }
        if ($tenantObj->isSandbox()) {
            http_response_code(403);
            exit('Voter Dispatch CSV is locked while this organization is in Unpaid Sandbox mode. Submit proof of payment to activate.');
        }

        // Rebuild deterministically under the shared tenant lock (re-verifies instance, ownership, billing & DB voters)
        try {
            $dispatchRows = TenantManager::rebuildDispatchRows($tenantObj, $portalOrigin, $isSuperAdmin ? null : $currentUserId);
        } catch (\Throwable $dispErr) {
            http_response_code(403);
            exit($dispErr->getMessage());
        }
        if (empty($dispatchRows)) {
            http_response_code(404);
            exit('No voter dispatch roster found for this organization.');
        }

        header('Content-Type: text/csv; charset=utf-8');
        header('Content-Disposition: attachment; filename="' . preg_replace('/[^a-zA-Z0-9_-]/', '_', $slug) . '_voter_dispatch_' . date('Ymd_His') . '.csv"');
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
        if ($tenantObj === null || !$canManageTenant($tenantObj)) {
            http_response_code(403);
            exit('Access denied for that organization.');
        }
        if ($tenantObj->isSandbox() && !$isSuperAdmin) {
            http_response_code(403);
            exit('Standalone deployment ZIP is locked until payment is verified.');
        }
        try {
            $zipPath = TenantManager::buildStandaloneExportZip(
                $slug,
                $isSuperAdmin,
                $tenantObj->instanceId,
                $isSuperAdmin ? null : $currentUserId
            );
            header('Content-Type: application/zip');
            header('Content-Disposition: attachment; filename="' . $slug . '-standalone-pack.zip"');
            header('Content-Length: ' . (string)filesize($zipPath));
            readfile($zipPath);
            @unlink($zipPath);
            exit;
        } catch (\Throwable $e) {
            http_response_code(400);
            exit('Unable to build standalone export: ' . $e->getMessage());
        }
    }

    if ($_GET['download'] === 'payment_receipt' && isset($_GET['id'])) {
        if (!$isSuperAdmin) {
            http_response_code(403);
            exit('Forbidden.');
        }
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

// Authenticated POST Actions
if ($isAuthenticated && ($_SERVER['REQUEST_METHOD'] ?? '') === 'POST' && isset($_POST['setup_action'])) {
    $act = is_string($_POST['setup_action']) ? $_POST['setup_action'] : '';
    $postedCsrf = (isset($_POST['csrf_token']) && is_string($_POST['csrf_token'])) ? $_POST['csrf_token'] : '';
    if ($postedCsrf === '' || !hash_equals($setupCsrf, $postedCsrf)) {
        ee_session_set('__platform__', 'setup_flash_err', 'Security token expired. Please try again.');
        header('Location: /setup', true, 303);
        exit;
    }

    try {
        if ($act === 'logout') {
            ee_session_unset('__platform__', 'setup_authenticated', 'setup_role', 'setup_user_id', 'setup_user_email', 'setup_user_name', 'setup_auth_at', 'setup_last_activity', 'setup_csrf', 'last_dispatch_rows', 'last_dispatch_slug', 'last_created_tenant', 'setup_wizard_draft');
            if (php_sapi_name() !== 'cli' && session_status() === PHP_SESSION_ACTIVE) {
                session_regenerate_id(true);
            }
            header('Location: /setup', true, 303);
            exit;
        }

        // ---- Super-Admin Only Actions ----
        if (in_array($act, ['purge_tenant', 'create_user', 'set_user_status', 'reset_user_password', 'review_payment', 'toggle_billing', 'adjust_deadline'], true)) {
            if (!$isSuperAdmin) {
                http_response_code(403);
                throw new \RuntimeException('Administrator privilege required for this action.');
            }

            if ($act === 'purge_tenant') {
                $slug = strtolower(trim((string)($_POST['slug'] ?? '')));
                $expectedInstanceId = trim((string)($_POST['expected_instance_id'] ?? ''));
                if ($expectedInstanceId === '') {
                    throw new \RuntimeException("Missing instance verification token for '{$slug}'. Please refresh the workspace and try again.");
                }
                $liveTenant = TenantManager::loadTenant($slug);
                if ($liveTenant === null || $liveTenant->instanceId === '' || !hash_equals($liveTenant->instanceId, $expectedInstanceId)) {
                    throw new \RuntimeException("Tenant '{$slug}' could not be found, has changed, or could not be purged.");
                }
                $typedConfirm = trim((string)($_POST['confirm_org_name'] ?? ''));
                if ($typedConfirm === '' || !hash_equals(trim($liveTenant->orgName), $typedConfirm)) {
                    throw new \RuntimeException('Purge cancelled: You must type the exact organization name to confirm permanent purge.');
                }
                $purgeSummary = TenantManager::purgeTenantWithSummary($slug, $expectedInstanceId);
                if (empty($purgeSummary['purged'])) {
                    throw new \RuntimeException("Tenant '{$slug}' could not be found, has changed, or could not be purged.");
                }
                $cachedCreated = ee_session_get('__platform__', 'last_created_tenant', null);
                if (is_array($cachedCreated) && strtolower((string)($cachedCreated['slug'] ?? '')) === $slug) {
                    ee_session_unset('__platform__', 'last_created_tenant', 'last_dispatch_rows', 'last_dispatch_slug');
                }
                $inventoryParts = [
                    "Organization '{$slug}' and its portal store (SQLite database, config, seed file, uploaded media) have been permanently purged.",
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
                    $inventoryParts[] = 'Warning: manual cleanup required for unremoved receipt file(s): ' . implode(', ', $purgeSummary['receipts_failed']) . '.';
                }
                if ($purgeSummary['approved_retained_count'] > 0) {
                    $inventoryParts[] = sprintf(
                        'Statutory retention: %d approved payment record(s) (%d receipt file(s)) retained in platform billing ledger under 7-year tax rules.',
                        (int)$purgeSummary['approved_retained_count'],
                        (int)$purgeSummary['approved_receipts_retained']
                    );
                }
                $inventoryParts[] = (string)$purgeSummary['offline_custody_note'];
                ee_session_set('__platform__', 'setup_flash_ok', implode(' ', $inventoryParts));
            } elseif ($act === 'adjust_deadline') {
                $slug = strtolower(trim((string)($_POST['slug'] ?? '')));
                $newDeadline = trim((string)($_POST['edit_deadline_at'] ?? ''));
                $newOpen = trim((string)($_POST['polls_open_at'] ?? ''));
                $updated = TenantManager::adminAdjustEditDeadline($slug, $newDeadline, $newOpen !== '' ? $newOpen : null, null);
                ee_session_set('__platform__', 'setup_flash_ok', sprintf(
                    'Updated modification freeze deadline for %s (%s). Review Mode edits are now unlocked.',
                    $updated->orgName,
                    $updated->editDeadlineLabel()
                ));
            } elseif ($act === 'create_user') {
                $created = PlatformAuth::createUser(
                    (string)($_POST['new_user_email'] ?? ''),
                    (string)($_POST['new_user_name'] ?? ''),
                    (string)($_POST['new_user_org'] ?? ''),
                    (string)($_POST['new_user_password'] ?? ''),
                    'admin',
                    true
                );
                ee_session_set('__platform__', 'setup_flash_ok', "Organizer account created and approved for {$created['full_name']} ({$created['email']}).");
            } elseif ($act === 'set_user_status') {
                $uid = (int)($_POST['user_id'] ?? 0);
                $st = (string)($_POST['status'] ?? '');
                if (!PlatformAuth::setUserStatus($uid, $st)) {
                    throw new \InvalidArgumentException('Organizer account not found; status was not changed.');
                }
                ee_session_set('__platform__', 'setup_flash_ok', "Organizer account status updated to '{$st}'.");
            } elseif ($act === 'reset_user_password') {
                $uid = (int)($_POST['user_id'] ?? 0);
                $newPw = (string)($_POST['new_password'] ?? '');
                if (!PlatformAuth::resetUserPassword($uid, $newPw)) {
                    throw new \InvalidArgumentException('Organizer account not found; password was not changed.');
                }
                ee_session_set('__platform__', 'setup_flash_ok', 'Organizer password updated successfully (prior sessions revoked).');
            } elseif ($act === 'review_payment') {
                $pid = (int)($_POST['payment_id'] ?? 0);
                $decision = (string)($_POST['decision'] ?? '');
                $note = (string)($_POST['review_note'] ?? '');
                $reviewed = PlatformAuth::reviewPaymentSubmission($pid, $decision, $note);
                ee_session_set('__platform__', 'setup_flash_ok', $decision === 'approved'
                    ? "Payment verified for /{$reviewed['tenant_slug']}/! Organization is now LIVE ACTIVE (sandbox data cleared; Voter Dispatch CSV and Standalone ZIP unlocked)."
                    : "Payment submission marked rejected; /{$reviewed['tenant_slug']}/ remains in Sandbox mode.");
            } elseif ($act === 'toggle_billing') {
                $slug = strtolower(trim((string)($_POST['slug'] ?? '')));
                $targetStatus = (string)($_POST['target_status'] ?? 'sandbox');
                if ($targetStatus === 'active') {
                    TenantManager::activateTenantAfterPayment($slug, 'ADMIN-MANUAL');
                    ee_session_set('__platform__', 'setup_flash_ok', "Organization '/{$slug}/' manually activated to Live Production.");
                } else {
                    TenantManager::updateBillingStatus($slug, 'sandbox', '');
                    ee_session_set('__platform__', 'setup_flash_ok', "Organization '/{$slug}/' moved back to Sandbox / Demo mode.");
                }
            }

            header('Location: /setup', true, 303);
            exit;
        }

        // ---- Upload / Update Constitution or Election Rules Document (Owner or Super-Admin) ----
        if ($act === 'upload_governing_doc') {
            $slug = strtolower(trim((string)($_POST['slug'] ?? '')));
            $tenantObj = $slug !== '' ? TenantManager::loadTenant($slug) : null;
            if ($tenantObj === null || !$canManageTenant($tenantObj)) {
                http_response_code(403);
                throw new \RuntimeException('You do not have permission to update documents for that organization.');
            }
            if (
                !isset($_FILES['governing_doc'])
                || !is_array($_FILES['governing_doc'])
                || ($_FILES['governing_doc']['error'] ?? UPLOAD_ERR_NO_FILE) !== UPLOAD_ERR_OK
            ) {
                throw new \InvalidArgumentException('Please choose a valid PDF, DOCX, or TXT constitution / election rules file to upload.');
            }
            $ruleTitle = trim((string)($_POST['governing_rule'] ?? ''));
            $docRes = TenantManager::uploadAndAttachGoverningDocument(
                $slug,
                (string)$_FILES['governing_doc']['tmp_name'],
                (string)($_FILES['governing_doc']['name'] ?? ''),
                $ruleTitle !== '' ? $ruleTitle : null,
                $tenantObj->instanceId,
                $isSuperAdmin ? null : $currentUserId
            );
            $stored = $docRes['stored'];
            ee_session_set('__platform__', 'setup_flash_ok', "Constitution / election rules document '{$stored['name']}' attached to {$docRes['tenant']->orgName}.");
            header('Location: /setup', true, 303);
            exit;
        }

        // ---- Add Voters During Review Mode (Owner or Super-Admin) ----
        if ($act === 'add_voters') {
            $slug = strtolower(trim((string)($_POST['slug'] ?? '')));
            $tenantObj = $slug !== '' ? TenantManager::loadTenant($slug) : null;
            if ($tenantObj === null || !$canManageTenant($tenantObj)) {
                http_response_code(403);
                throw new \RuntimeException('You do not have permission to modify the voter roll for that organization.');
            }
            $csvLines = trim((string)($_POST['voter_csv_text'] ?? ''));
            $addedRes = TenantManager::addVotersToTenant(
                $slug,
                $csvLines,
                $portalOrigin,
                $tenantObj->instanceId,
                $isSuperAdmin ? null : $currentUserId
            );
            $msg = sprintf(
                'Added %d accredited voter%s to %s (total roll: %d).',
                $addedRes['added'],
                $addedRes['added'] === 1 ? '' : 's',
                $tenantObj->orgName,
                $addedRes['voters_total']
            );
            if ($addedRes['skipped'] > 0) {
                $msg .= sprintf(' (%d duplicate%s skipped.)', $addedRes['skipped'], $addedRes['skipped'] === 1 ? '' : 's');
            }
            ee_session_set('__platform__', 'setup_flash_ok', $msg);
            header('Location: /setup', true, 303);
            exit;
        }

        // ---- Confirm Design & Finalize Portal (Owner or Super-Admin) ----
        if ($act === 'finalize_design') {
            $slug = strtolower(trim((string)($_POST['slug'] ?? '')));
            $tenantObj = $slug !== '' ? TenantManager::loadTenant($slug) : null;
            if ($tenantObj === null || !$canManageTenant($tenantObj)) {
                http_response_code(403);
                throw new \RuntimeException('You do not have permission to finalize that organization.');
            }
            $resetTest = !isset($_POST['reset_test_data']) || $_POST['reset_test_data'] !== '0';
            $actor = $isSuperAdmin ? 'Platform Administrator' : ($currentUserName . ' (' . $currentUserEmail . ')');
            TenantManager::finalizeTenantDesign(
                $slug,
                $actor,
                $resetTest,
                $tenantObj->instanceId,
                $isSuperAdmin ? null : $currentUserId
            );
            ee_session_set('__platform__', 'setup_flash_ok', "Design confirmed and baked in stone for {$tenantObj->orgName}. Pre-election edits are now permanently locked.");
            header('Location: /setup', true, 303);
            exit;
        }

        // ---- Submit Proof of Payment (Client Owner or Super-Admin) ----
        if ($act === 'submit_payment') {
            $slug = strtolower(trim((string)($_POST['tenant_slug'] ?? '')));
            $tenantObj = TenantManager::loadTenant($slug);
            if ($tenantObj === null || !$canManageTenant($tenantObj)) {
                http_response_code(403);
                throw new \RuntimeException('You do not have permission to submit payment for that organization.');
            }
            if (!$tenantObj->isSandbox()) {
                throw new \InvalidArgumentException('This organization is already active for live elections.');
            }

            // Validate required payment fields BEFORE writing any uploaded receipt file to disk
            $txRefRaw = strtoupper(trim((string)($_POST['transaction_ref'] ?? '')));
            $amtRaw = trim((string)($_POST['amount_kes'] ?? ''));
            $payerRaw = trim((string)($_POST['payer_name'] ?? $currentUserName));
            if (strlen($txRefRaw) < 4 || strlen($txRefRaw) > 80) {
                throw new \InvalidArgumentException('Please enter a valid transaction / M-Pesa reference code.');
            }
            if ($amtRaw === '' || $payerRaw === '') {
                throw new \InvalidArgumentException('Amount paid and payer name are required.');
            }

            $receiptFile = null;
            if (isset($_FILES['payment_receipt']) && is_array($_FILES['payment_receipt']) && ($_FILES['payment_receipt']['error'] ?? UPLOAD_ERR_NO_FILE) === UPLOAD_ERR_OK) {
                $receiptFile = PlatformAuth::storePaymentProofFile((string)$_FILES['payment_receipt']['tmp_name'], $slug);
            }

            try {
                PlatformAuth::submitPaymentProof(
                    $slug,
                    $currentUserId,
                    $currentUserEmail ?: 'admin',
                    (string)($_POST['payment_method'] ?? 'M-Pesa'),
                    $txRefRaw,
                    $amtRaw,
                    $payerRaw,
                    (string)($_POST['payment_notes'] ?? ''),
                    $receiptFile,
                    $tenantObj->instanceId,
                    $isSuperAdmin ? null : $currentUserId
                );
            } catch (\Throwable $payErr) {
                if ($receiptFile !== null) {
                    $proofPath = PlatformAuth::paymentProofsDir() . '/' . basename($receiptFile);
                    if (is_file($proofPath)) {
                        @unlink($proofPath);
                    }
                }
                throw $payErr;
            }
            ee_session_set('__platform__', 'setup_flash_ok', "Proof of payment submitted for {$tenantObj->orgName}. Your portal remains in Sandbox mode until the administrator verifies payment and activates live voting.");
            header('Location: /setup', true, 303);
            exit;
        }

        // ---- Instantiate Organization (Both Roles; Client Organizers ALWAYS Forced to 'sandbox') ----
        if ($act === 'instantiate_tenant') {
            $slug = strtolower(trim((string)($_POST['tenant_slug'] ?? '')));
            if (!TenantConfig::isValidSlug($slug, false)) {
                throw new \InvalidArgumentException('Please enter a valid URL slug (3–50 lowercase letters, numbers, and hyphens; reserved names are disallowed).');
            }
            $orgName = trim((string)($_POST['org_name'] ?? ''));
            if ($orgName === '') {
                throw new \InvalidArgumentException('Organization Name is required.');
            }
            $rawElectionMode = strtolower(trim((string)($_POST['election_mode'] ?? 'agm')));
            $electionMode = in_array($rawElectionMode, TenantConfig::ELECTION_MODES, true) ? $rawElectionMode : 'agm';
            $defaultTagline = $electionMode === 'standalone' ? 'Official Electronic Voting Portal' : 'Annual General Meeting & Elections';
            $shortCode = TenantConfig::sanitizeShortCode((string)($_POST['short_code'] ?? $slug), 'VOTE');
            $tagline = trim((string)($_POST['tagline'] ?? $defaultTagline)) ?: $defaultTagline;
            $electionTitle = trim((string)($_POST['election_title'] ?? 'Executive & Committee Elections')) ?: 'Executive & Committee Elections';
            $rawPrimaryCol = (isset($_POST['primary_color']) && is_string($_POST['primary_color'])) ? $_POST['primary_color'] : null;
            $rawAccentCol = (isset($_POST['accent_color']) && is_string($_POST['accent_color'])) ? $_POST['accent_color'] : null;
            $primaryColor = TenantConfig::sanitizeHexColor($rawPrimaryCol, '#1a2b4c');
            $accentColor = TenantConfig::sanitizeHexColor($rawAccentCol, '#c59b27');
            $timezone = trim((string)($_POST['timezone'] ?? 'Africa/Nairobi')) ?: 'Africa/Nairobi';
            $governingRule = trim((string)($_POST['governing_rule'] ?? 'Society Constitution & Election Bylaws')) ?: 'Society Constitution & Election Bylaws';
            $contactLabel = trim((string)($_POST['contact_label'] ?? 'the Secretariat or Returning Officer')) ?: 'the Secretariat or Returning Officer';
            $regNumber = trim((string)($_POST['registration_number'] ?? ''));
            $privacyLaw = trim((string)($_POST['privacy_law'] ?? 'Kenya Data Protection Act, 2019 (Sections 29 & 32)'));

            $pollsOpenRaw = trim((string)($_POST['polls_open_at'] ?? ''));
            $tzObj = new \DateTimeZone($timezone);
            if ($pollsOpenRaw !== '') {
                $openTsParsed = TenantConfig::parseScheduleTimestamp($pollsOpenRaw, $tzObj);
                if ($openTsParsed === null) {
                    throw new \InvalidArgumentException("Invalid Polls Opening date/time: '{$pollsOpenRaw}'.");
                }
                $pollsOpenIso = (new \DateTimeImmutable('@' . $openTsParsed))->setTimezone($tzObj)->format('c');
            } else {
                $pollsOpenIso = (new \DateTimeImmutable('+1 hour', $tzObj))->format('c');
            }
            $tallyDelayMin = max(0, min(1440, (int)($_POST['tally_reveal_delay_min'] ?? 30)));
            $statusOverride = trim((string)($_POST['polls_status_override'] ?? ''));
            $votingWindowHrs = isset($_POST['voting_window_hours']) && trim((string)$_POST['voting_window_hours']) !== ''
                ? max(0, min(720, (int)$_POST['voting_window_hours']))
                : 0;
            $pollsCloseRaw = trim((string)($_POST['polls_close_at'] ?? ''));
            $pollsCloseIso = '';
            $openCheckTsW = strtotime($pollsOpenIso);
            if ($pollsCloseRaw !== '') {
                $closeTsParsed = TenantConfig::parseScheduleTimestamp($pollsCloseRaw, $tzObj);
                if ($closeTsParsed === null) {
                    throw new \InvalidArgumentException("Invalid Polls Closing date/time: '{$pollsCloseRaw}'.");
                }
                if ($openCheckTsW !== false && $closeTsParsed <= $openCheckTsW) {
                    throw new \InvalidArgumentException('Scheduled Polls Closing time must be later than Polls Opening time.');
                }
                $pollsCloseIso = (new \DateTimeImmutable('@' . $closeTsParsed))->setTimezone($tzObj)->format('c');
                if ($openCheckTsW !== false) {
                    $votingWindowHrs = max(1, (int)round(($closeTsParsed - $openCheckTsW) / 3600));
                }
            } elseif ($votingWindowHrs > 0 && $openCheckTsW !== false) {
                $pollsCloseIso = (new \DateTimeImmutable('@' . ($openCheckTsW + $votingWindowHrs * 3600)))->setTimezone($tzObj)->format('c');
            }
            $publicReportModeIn = strtolower(trim((string)($_POST['public_report_mode'] ?? 'full_tally')));
            if (!in_array($publicReportModeIn, TenantConfig::PUBLIC_REPORT_MODES, true)) {
                $publicReportModeIn = 'full_tally';
            }
            $allowSelfNomIn = !array_key_exists('allow_self_nomination_present', $_POST) || !empty($_POST['allow_self_nomination']);

            $editDeadlineRaw = trim((string)($_POST['edit_deadline_at'] ?? ''));
            $editDeadlineIso = '';
            if ($editDeadlineRaw !== '') {
                $deadTsParsed = TenantConfig::parseScheduleTimestamp($editDeadlineRaw, $tzObj);
                if ($deadTsParsed === null) {
                    throw new \InvalidArgumentException("Invalid Constitutional Modification Deadline date/time: '{$editDeadlineRaw}'.");
                }
                $dDt = (new \DateTimeImmutable('@' . $deadTsParsed))->setTimezone($tzObj);
                $editDeadlineIso = $dDt->format('c');
                $openCheckTs = strtotime($pollsOpenIso);
                if ($openCheckTs !== false && $deadTsParsed > $openCheckTs && $statusOverride !== 'open') {
                    $openDtLocal = (new \DateTimeImmutable('@' . $openCheckTs))->setTimezone($tzObj);
                    throw new \InvalidArgumentException(sprintf(
                        'Constitutional modification deadline (%s) cannot be later than the scheduled Polls Opening time (%s). Move Polls Opening later, select "Open Immediately Upon Activation", or leave the freeze deadline blank.',
                        $dDt->format('j M Y H:i T'),
                        $openDtLocal->format('j M Y H:i T')
                    ));
                }
            }
            $editDeadlineNote = mb_substr(trim((string)($_POST['edit_deadline_note'] ?? '')), 0, 220);

            // Atomically reserve the brand-new slug BEFORE storing ANY tenant-scoped uploads
            $reservedNewSlug = false;
            TenantManager::reserveNewTenantSlug($slug);
            $reservedNewSlug = true;

            try {
                $logoUrl = '';
                if (isset($_FILES['org_logo']) && is_array($_FILES['org_logo']) && ($_FILES['org_logo']['error'] ?? UPLOAD_ERR_NO_FILE) !== UPLOAD_ERR_NO_FILE) {
                    if (($_FILES['org_logo']['error'] ?? UPLOAD_ERR_NO_FILE) !== UPLOAD_ERR_OK) {
                        throw new \InvalidArgumentException('Organization logo upload failed. Please try again with a PNG, JPEG, or WebP image under 5 MB.');
                    }
                    $logoUrl = TenantManager::storeSanitizedImage((string)$_FILES['org_logo']['tmp_name'], $slug, 'org_logo');
                }

                $governingDocumentUrl = '';
                $governingDocumentName = '';
                if (isset($_FILES['governing_doc']) && is_array($_FILES['governing_doc']) && ($_FILES['governing_doc']['error'] ?? UPLOAD_ERR_NO_FILE) !== UPLOAD_ERR_NO_FILE) {
                    if (($_FILES['governing_doc']['error'] ?? UPLOAD_ERR_NO_FILE) !== UPLOAD_ERR_OK) {
                        throw new \InvalidArgumentException('Constitution / election rules upload failed. Please try again with a file under 10 MB.');
                    }
                    $storedDoc = TenantManager::storeGoverningDocument(
                        (string)$_FILES['governing_doc']['tmp_name'],
                        $slug,
                        (string)($_FILES['governing_doc']['name'] ?? '')
                    );
                    $governingDocumentUrl = $storedDoc['url'];
                    $governingDocumentName = $storedDoc['name'];
                }

                $quorumPreset = trim((string)($_POST['quorum_preset'] ?? '2/3'));
                $quorumEnabled = ($quorumPreset !== 'none');
                [$qNum, $qDen] = match ($quorumPreset) {
                    '1/2'   => [1, 2],
                    '1/3'   => [1, 3],
                    '1/4'   => [1, 4],
                    default => [2, 3],
                };

                $registrarPin = trim((string)($_POST['registrar_pin'] ?? ''));
                $scrutineerPin = trim((string)($_POST['scrutineer_pin'] ?? ''));
                $maxProxiesIn = isset($_POST['max_proxies_per_holder']) && $_POST['max_proxies_per_holder'] !== ''
                    ? max(0, min(50, (int)$_POST['max_proxies_per_holder']))
                    : 3;

                $rawPositions = $_POST['positions'] ?? [];
                if (!is_array($rawPositions) || empty($rawPositions)) {
                    throw new \InvalidArgumentException('Add at least one election position.');
                }
                if (count($rawPositions) > TenantConfig::MAX_POSITIONS) {
                    throw new \InvalidArgumentException('Too many election positions configured (maximum ' . TenantConfig::MAX_POSITIONS . ').');
                }
                $positions = [];
                $seenNewPosIds = [];
                $totalSeatsSum = 0;
                foreach ($rawPositions as $pIdx => $pData) {
                    if (!is_array($pData)) continue;
                    $pTitle = trim((string)($pData['title'] ?? ''));
                    if ($pTitle === '') continue;
                    $pDesc = trim((string)($pData['description'] ?? ''));
                    $pSeats = max(1, (int)($pData['seats'] ?? 1));
                    if ($pSeats > TenantConfig::MAX_SEATS_PER_POSITION) {
                        throw new \InvalidArgumentException("Position '{$pTitle}' exceeds the maximum of " . TenantConfig::MAX_SEATS_PER_POSITION . ' seats.');
                    }
                    $totalSeatsSum += $pSeats;
                    if ($totalSeatsSum > 150) {
                        throw new \InvalidArgumentException('Total seats across all positions cannot exceed 150.');
                    }
                    $pMin = max(0, (int)($pData['min'] ?? 1));
                    $pMax = max(1, min(TenantConfig::MAX_SEATS_PER_POSITION, (int)($pData['max'] ?? $pSeats)));

                    $cands = [];
                    $pendingSetupPhotos = [];
                    $rawCands = $pData['candidates'] ?? [];
                    if (is_array($rawCands)) {
                        foreach ($rawCands as $cIdx => $cData) {
                            if (!is_array($cData)) continue;
                            $cName = trim((string)($cData['name'] ?? ''));
                            if ($cName === '') continue;
                            if (
                                isset($_FILES['positions']['error'][$pIdx]['candidates'][$cIdx]['photo'])
                                && $_FILES['positions']['error'][$pIdx]['candidates'][$cIdx]['photo'] === UPLOAD_ERR_OK
                            ) {
                                $pendingSetupPhotos[count($cands)] = [
                                    'tmp'  => (string)$_FILES['positions']['tmp_name'][$pIdx]['candidates'][$cIdx]['photo'],
                                    'base' => 'cand_' . $pIdx . '_' . $cIdx,
                                ];
                            }
                            $cands[] = [
                                'id'        => 'p' . $pIdx . '_c' . $cIdx,
                                'name'      => $cName,
                                'subtitle'  => trim((string)($cData['subtitle'] ?? '')),
                                'manifesto' => trim((string)($cData['manifesto'] ?? '')),
                                'photoUrl'  => '',
                            ];
                        }
                    }
                    // Validate candidate-name uniqueness BEFORE decoding/writing any uploaded candidate photos
                    if (!empty($cands)) {
                        TenantConfig::assertUniqueCandidateNames($cands, $pTitle);
                        foreach ($pendingSetupPhotos as $candArrIdx => $upInfo) {
                            $cands[$candArrIdx]['photoUrl'] = TenantManager::storeSanitizedImage($upInfo['tmp'], $slug, $upInfo['base']);
                        }
                    }
                    $positions[] = [
                        'id'            => TenantConfig::canonicalizePositionId($pTitle, (int)$pIdx, $seenNewPosIds),
                        'title'         => $pTitle,
                        'description'   => $pDesc,
                        'seats'         => empty($cands) ? $pSeats : min($pSeats, count($cands)),
                        'minSelections' => empty($cands) ? min($pMin, $pMax) : min($pMin, count($cands)),
                        'maxSelections' => empty($cands) ? $pMax : min($pMax, count($cands)),
                        'candidates'    => $cands,
                    ];
                }
                if (empty($positions)) {
                    throw new \InvalidArgumentException('Add at least one election position with a title.');
                }

                $voterCsv = trim((string)($_POST['voter_csv_text'] ?? ''));
                if (isset($_FILES['voter_csv_file']) && is_array($_FILES['voter_csv_file']) && ($_FILES['voter_csv_file']['error'] ?? UPLOAD_ERR_NO_FILE) !== UPLOAD_ERR_NO_FILE) {
                    if (($_FILES['voter_csv_file']['error'] ?? UPLOAD_ERR_NO_FILE) !== UPLOAD_ERR_OK) {
                        throw new \InvalidArgumentException('Voter roster CSV upload failed. Please try again with a valid .csv file under 5 MB.');
                    }
                    $csvTmpPath = (string)$_FILES['voter_csv_file']['tmp_name'];
                    if (is_file($csvTmpPath) && filesize($csvTmpPath) > 5 * 1024 * 1024) {
                        throw new \InvalidArgumentException('Uploaded voter roster CSV exceeds the 5 MB limit.');
                    }
                    $uploadedCsv = is_file($csvTmpPath) ? file_get_contents($csvTmpPath) : false;
                    if (!is_string($uploadedCsv) || trim($uploadedCsv) === '') {
                        throw new \InvalidArgumentException('Uploaded voter roster CSV file is empty.');
                    }
                    $voterCsv = trim($uploadedCsv);
                }
                if ($voterCsv === '') {
                    throw new \InvalidArgumentException('Please upload or paste at least one accredited voter row in Step 2.');
                }
                $adultEligibilityConfirmed = !empty($_POST['controller_adult_eligibility']);
                if (!empty($_POST['mod_register']) && !$adultEligibilityConfirmed) {
                    throw new \InvalidArgumentException('Enabling the Public Register requires confirming the Data Controller adult-eligibility / Kenya DPA s.33 guardian-consent declaration in Step 2.');
                }

                $configPayload = [
                    'tenantId'     => $slug,
                    'isDemo'       => false,
                    'organization' => [
                        'name'               => $orgName,
                        'shortCode'          => $shortCode,
                        'tagline'            => $tagline,
                        'electionTitle'      => $electionTitle,
                        'logoUrl'            => $logoUrl,
                        'crestIcon'          => "\u{2696}",
                        'primaryColor'       => $primaryColor,
                        'accentColor'        => $accentColor,
                        'timezone'           => $timezone,
                        'contactLabel'       => $contactLabel,
                        'registrationNumber' => $regNumber,
                        'governingRule'         => $governingRule,
                        'governingDocumentUrl'  => $governingDocumentUrl,
                        'governingDocumentName' => $governingDocumentName,
                        'privacyLawName'        => $privacyLaw,
                        'footerLinks'        => [],
                    ],
                    'schedule' => [
                        'pollsOpenAt'             => $pollsOpenIso,
                        'pollsCloseAt'            => $pollsCloseIso,
                        'votingWindowHours'       => $votingWindowHrs,
                        'tallyRevealDelaySeconds' => $tallyDelayMin * 60,
                        'statusOverride'          => $statusOverride,
                    ],
                    'design' => [
                        'status'           => 'review',
                        'finalizedAt'      => '',
                        'finalizedBy'      => '',
                        'editDeadlineAt'   => $editDeadlineIso,
                        'editDeadlineNote' => $editDeadlineNote,
                    ],
                    'governance' => [
                        'electionMode'        => $electionMode,
                        'quorumEnabled'       => $quorumEnabled,
                        'quorumNumerator'     => $qNum,
                        'quorumDenominator'   => $qDen,
                        'quorumRuleLabel'     => $quorumEnabled
                            ? ($electionMode === 'standalone' ? "{$qNum}/{$qDen} minimum voter turnout" : "{$qNum}/{$qDen} of accredited voting members")
                            : 'Disabled',
                        'allowEarlyVoting'    => !empty($_POST['allow_early_voting']),
                        'enableRunoffs'       => !empty($_POST['enable_runoffs']),
                        'allowSelfNomination' => $allowSelfNomIn,
                        'publicReportMode'                    => $publicReportModeIn,
                        'maxProxiesPerHolder'                 => $maxProxiesIn,
                        'controllerAdultEligibilityConfirmed' => $adultEligibilityConfirmed,
                    ],
                    'modules' => [
                        'nominees'    => !empty($_POST['mod_nominees']),
                        'nominations' => !empty($_POST['mod_nominations']),
                        'register'    => !empty($_POST['mod_register']),
                        'jd'          => !empty($_POST['mod_jd']),
                        'safeguards'  => !empty($_POST['mod_safeguards']),
                        'guide'       => !array_key_exists('mod_guide_present', $_POST) || !empty($_POST['mod_guide']),
                        'practice'    => !empty($_POST['mod_practice']),
                    ],
                    'voterGuide' => [
                        'nominationsWindowLabel' => mb_substr(trim((string)($_POST['guide_nominations_window'] ?? '')), 0, 180),
                        'customNotices'          => mb_substr(trim((string)($_POST['guide_custom_notices'] ?? '')), 0, 4000),
                        'supportContactNote'     => mb_substr(trim((string)($_POST['guide_support_contact'] ?? '')), 0, 300),
                    ],
                    'positions' => $positions,
                ];
                if ($scrutineerPin !== '') {
                    $configPayload['_scrutineerPin'] = $scrutineerPin;
                }

                // Security Enforcement: Client Organizers ALWAYS start strictly in 'sandbox' (unpaid demo state)
                $initialBilling = $isSuperAdmin
                    ? (($_POST['initial_billing_status'] ?? 'active') === 'sandbox' ? 'sandbox' : 'active')
                    : 'sandbox';

                $result = TenantManager::instantiateTenant(
                    $configPayload,
                    $registrarPin,
                    $voterCsv,
                    $portalOrigin,
                    false,
                    $initialBilling,
                    $currentUserId,
                    $currentUserEmail
                );
                $reservedNewSlug = false;
            } catch (\Throwable $createErr) {
                if ($reservedNewSlug) {
                    TenantManager::releaseFailedTenantReservation($slug);
                }
                throw $createErr;
            }
            $newTenant = $result['tenant'];

            if (!$newTenant->isSandbox()) {
                ee_session_set('__platform__', 'last_dispatch_slug', $newTenant->tenantId);
                ee_session_unset('__platform__', 'last_dispatch_rows');
            } else {
                ee_session_unset('__platform__', 'last_dispatch_rows', 'last_dispatch_slug');
            }

            ee_session_set('__platform__', 'last_created_tenant', [
                'slug'          => $newTenant->tenantId,
                'instanceId'    => $newTenant->instanceId,
                'ownerUserId'   => $newTenant->ownerUserId,
                'orgName'       => $newTenant->orgName,
                'shortCode'     => $newTenant->shortCode,
                'testToken'     => $newTenant->testVoterToken,
                'votersSeeded'  => $result['voters_seeded'],
                'isSandbox'     => $newTenant->isSandbox(),
                'portalUrl'     => $newTenant->url(),
                'practiceUrl'   => $newTenant->url('practice'),
                'resultsUrl'    => $newTenant->url('results'),
            ]);
            ee_session_unset('__platform__', 'setup_wizard_draft');
            ee_session_set('__platform__', 'setup_flash_ok', $newTenant->isSandbox()
                ? "Sandbox portal created for '{$newTenant->orgName}' at /{$newTenant->tenantId}/! Test freely using {$newTenant->testVoterToken}, then submit Proof of Payment below to unlock live voting and voter links."
                : "Organization '{$newTenant->orgName}' instantiated LIVE at /{$newTenant->tenantId}/ with {$result['voters_seeded']} accredited voters.");
            header('Location: /setup', true, 303);
            exit;
        }
    } catch (\Throwable $e) {
        if ($act === 'instantiate_tenant') {
            ee_session_unset('__platform__', 'last_created_tenant');
            try {
                ee_session_set('__platform__', 'setup_wizard_draft', $captureSetupWizardDraft($_POST, $_FILES, $currentActorKey));
            } catch (\Throwable $draftErr) {
                error_log('Setup wizard draft capture failed: ' . $draftErr->getMessage());
            }
        }
        ee_session_set('__platform__', 'setup_flash_err', $e->getMessage());
        header('Location: /setup', true, 303);
        exit;
    }
}

$existingTenants = $isAuthenticated ? TenantManager::listTenants($isSuperAdmin ? null : $currentUserId) : [];
$allUsers = $isSuperAdmin ? PlatformAuth::listUsers() : [];
$allPayments = $isSuperAdmin ? PlatformAuth::listPaymentSubmissions() : [];
$pendingUsersCount = count(array_filter($allUsers, static fn($u) => ($u['status'] ?? '') === 'pending'));
$pendingPaymentsCount = count(array_filter($allPayments, static fn($p) => ($p['status'] ?? '') === 'pending'));
$regTrap = !$isAuthenticated ? PlatformAuth::mintRegistrationTrap() : ['trap' => '', 'human' => ''];
$defaultOpenInput = date('Y-m-d\TH:i', time() + 3600);
?>
<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Setup &amp; Instantiation Portal &mdash; Societies Elections Platform</title>
    <link rel="stylesheet" href="/assets/css/fonts.css">
    <link rel="stylesheet" href="/assets/css/style.css?v=<?= htmlspecialchars(EE_APP_VERSION) ?>">
</head>
<body>

<header class="site-header">
    <div class="header-container">
        <div class="crest-icon">&#9881;</div>
        <h1 class="site-title">Societies Elections Platform</h1>
        <p class="site-subtitle">
            <?= $isAuthenticated
                ? ($isSuperAdmin ? 'Platform Super-Admin Console' : ('Organizer Workspace — ' . htmlspecialchars($currentUserName)))
                : 'Organization Configuration &amp; Instantiation Portal' ?>
        </p>
        <div class="header-badges">
            <?php if ($isSuperAdmin): ?>
                <a href="/admin" class="ro-badge-btn" style="background:var(--brand-accent);color:var(--brand-primary-dark);border-color:var(--brand-accent);font-weight:700;">&larr; Super-Admin Dashboard</a>
            <?php endif; ?>
            <a href="/" class="ro-badge-btn">&larr; Presentation Demo</a>
            <?php if ($isAuthenticated): ?>
                <form method="POST" action="/setup" style="display:inline;margin:0;">
                    <input type="hidden" name="csrf_token" value="<?= htmlspecialchars($setupCsrf) ?>">
                    <input type="hidden" name="setup_action" value="logout">
                    <button type="submit" class="ro-badge-btn" style="cursor:pointer;">Sign Out</button>
                </form>
            <?php endif; ?>
        </div>
    </div>
</header>

<main class="main-content" style="max-width: 960px;">

<?php if (!$isAuthenticated): ?>
    <div class="card card-gold" style="max-width: 560px; margin: 0 auto;">
        <div class="auth-tabs-nav" style="display:grid;grid-template-columns:repeat(3,1fr);gap:0.45rem;margin-bottom:1.25rem;" role="tablist">
            <button type="button" class="wizard-step-tab auth-tab-btn <?= $activeAuthTab === 'admin' ? 'active' : '' ?>" data-auth-tab="admin" style="text-align:center;">Super-Admin</button>
            <button type="button" class="wizard-step-tab auth-tab-btn <?= $activeAuthTab === 'client' ? 'active' : '' ?>" data-auth-tab="client" style="text-align:center;">Organizer Sign-In</button>
            <button type="button" class="wizard-step-tab auth-tab-btn <?= $activeAuthTab === 'register' ? 'active' : '' ?>" data-auth-tab="register" style="text-align:center;">Request Account</button>
        </div>

        <?php if ($authSuccess !== ''): ?>
            <div class="alert alert-success" role="status" style="margin-bottom:1rem;"><?= htmlspecialchars($authSuccess) ?></div>
        <?php endif; ?>
        <?php if ($authError !== ''): ?>
            <div class="alert alert-error" role="alert" style="margin-bottom:1rem;"><?= htmlspecialchars($authError) ?></div>
        <?php endif; ?>

        <!-- TAB 1: Platform Super-Admin Sign-In -->
        <div class="auth-panel <?= $activeAuthTab === 'admin' ? 'active' : '' ?>" data-auth-panel="admin" style="<?= $activeAuthTab === 'admin' ? '' : 'display:none;' ?>">
            <h2 class="ballot-title" style="text-align:center;margin-bottom:0.4rem;">Platform Administrator Sign-In</h2>
            <p style="text-align:center;color:var(--text-secondary);font-size:0.88rem;margin-bottom:1.15rem;">
                Manage organizer accounts, verify proofs of payment, and activate live client elections.
            </p>
            <?php if (!$adminConfigured): ?>
                <div class="alert alert-error">
                    <strong>Setup Locked (Fail-Closed):</strong> Provision <code>PLATFORM_ADMIN_HASH</code> inside <code>../elections_secrets.php</code> before signing in as Super-Admin.
                </div>
            <?php elseif ($isLockedOut): ?>
                <div class="alert alert-error">Lockout active. Try again in <?= max(1, (int)ceil($remainingLockout / 60)) ?> minute(s).</div>
            <?php else: ?>
                <form method="POST" action="/setup">
                    <input type="hidden" name="login_csrf_token" value="<?= htmlspecialchars($loginCsrf) ?>">
                    <input type="hidden" name="auth_action" value="super_admin_login">
                    <div class="form-field">
                        <label for="platform-password">Platform Admin Password</label>
                        <div class="password-input-wrap">
                            <input id="platform-password" name="platform_password" type="password" required autocomplete="off" placeholder="Enter Platform Admin password">
                            <button type="button" class="password-toggle-btn" data-target="platform-password" aria-pressed="false" aria-label="Show password">Show</button>
                        </div>
                    </div>
                    <button type="submit" class="btn btn-primary" style="width:100%;">Unlock Setup Wizard &rarr;</button>
                </form>
            <?php endif; ?>
        </div>

        <!-- TAB 2: Client Organizer Sign-In -->
        <div class="auth-panel <?= $activeAuthTab === 'client' ? 'active' : '' ?>" data-auth-panel="client" style="<?= $activeAuthTab === 'client' ? '' : 'display:none;' ?>">
            <h2 class="ballot-title" style="text-align:center;margin-bottom:0.4rem;">Organizer Sign-In</h2>
            <p style="text-align:center;color:var(--text-secondary);font-size:0.88rem;margin-bottom:1.15rem;">
                Configure your organization&rsquo;s sandbox election, preview it with your committee, and submit proof of payment when ready to go live.
            </p>
            <?php if ($isLockedOut): ?>
                <div class="alert alert-error">Lockout active. Try again in <?= max(1, (int)ceil($remainingLockout / 60)) ?> minute(s).</div>
            <?php else: ?>
                <form method="POST" action="/setup">
                    <input type="hidden" name="login_csrf_token" value="<?= htmlspecialchars($loginCsrf) ?>">
                    <input type="hidden" name="auth_action" value="client_login">
                    <div class="form-field">
                        <label for="client-email">Email Address</label>
                        <input id="client-email" name="client_email" type="email" required autocomplete="email" placeholder="secretary@yourorganization.org">
                    </div>
                    <div class="form-field">
                        <label for="client-password">Password</label>
                        <div class="password-input-wrap">
                            <input id="client-password" name="client_password" type="password" required autocomplete="current-password" placeholder="Enter your password">
                            <button type="button" class="password-toggle-btn" data-target="client-password" aria-pressed="false" aria-label="Show password">Show</button>
                        </div>
                    </div>
                    <button type="submit" class="btn btn-primary" style="width:100%;">Sign In to Organizer Workspace &rarr;</button>
                </form>
            <?php endif; ?>
        </div>

        <!-- TAB 3: Public Self-Registration (Requires Admin Approval + 7-Layer Anti-Spam) -->
        <div class="auth-panel <?= $activeAuthTab === 'register' ? 'active' : '' ?>" data-auth-panel="register" style="<?= $activeAuthTab === 'register' ? '' : 'display:none;' ?>">
            <h2 class="ballot-title" style="text-align:center;margin-bottom:0.4rem;">Request an Organizer Account</h2>
            <p style="text-align:center;color:var(--text-secondary);font-size:0.88rem;margin-bottom:1.15rem;">
                Create an account to test-drive your own organization&rsquo;s election in Sandbox mode. New accounts are reviewed and approved by the administrator before sign-in.
            </p>
            <form id="self-register-form" method="POST" action="/setup" data-human-proof="<?= htmlspecialchars($regTrap['human']) ?>">
                <input type="hidden" name="login_csrf_token" value="<?= htmlspecialchars($loginCsrf) ?>">
                <input type="hidden" name="auth_action" value="self_register">
                <input type="hidden" name="reg_trap" value="<?= htmlspecialchars($regTrap['trap']) ?>">
                <input type="hidden" id="reg-human-input" name="reg_human" value="">
                <div style="position:absolute;left:-9999px;width:1px;height:1px;overflow:hidden;" aria-hidden="true">
                    <label for="reg-website">Website</label>
                    <input id="reg-website" name="website" type="text" tabindex="-1" autocomplete="nope" value="">
                </div>

                <div class="form-field">
                    <label for="reg-name">Full Name *</label>
                    <input id="reg-name" name="reg_name" type="text" required placeholder="e.g. Jane Wanjiku">
                </div>
                <div class="form-field">
                    <label for="reg-org">Organization Name *</label>
                    <input id="reg-org" name="reg_org" type="text" required placeholder="e.g. Kilimani Residents Association">
                </div>
                <div class="form-field">
                    <label for="reg-email">Work / Committee Email *</label>
                    <input id="reg-email" name="reg_email" type="email" required placeholder="jane@organization.org">
                </div>
                <div class="form-field">
                    <label for="reg-password">Create Password * (min 8 characters)</label>
                    <div class="password-input-wrap">
                        <input id="reg-password" name="reg_password" type="password" required minlength="8" autocomplete="new-password" placeholder="Choose a strong password">
                        <button type="button" class="password-toggle-btn" data-target="reg-password" aria-pressed="false" aria-label="Show password">Show</button>
                    </div>
                </div>
                <div class="form-field" style="margin-top:0.4rem;">
                    <label style="display:flex;align-items:flex-start;gap:0.5rem;font-weight:500;font-size:0.84rem;line-height:1.45;cursor:pointer;">
                        <input id="reg-privacy-consent" name="reg_privacy_consent" type="checkbox" value="1" required style="margin-top:0.2rem;flex:0 0 auto;">
                        <span>I confirm I have read the <a href="/privacy" target="_blank" rel="noopener">Data Protection &amp; Privacy Notice</a> (Kenya DPA 2019 s.29) explaining how organizer account and election data are processed. *</span>
                    </label>
                </div>
                <div class="form-field" style="margin-top:0.35rem;">
                    <label style="display:flex;align-items:flex-start;gap:0.5rem;font-weight:500;font-size:0.84rem;line-height:1.45;cursor:pointer;">
                        <input id="reg-dpa-terms" name="reg_dpa_terms" type="checkbox" value="1" required style="margin-top:0.2rem;flex:0 0 auto;">
                        <span>I accept the <a href="/privacy#data-processing-terms" target="_blank" rel="noopener">Platform Data Processing Terms</a> (<?= htmlspecialchars(PlatformAuth::CURRENT_DPA_TERMS_VERSION) ?>, Kenya DPA 2019 s.30(1)(b)(i) &amp; s.42) on behalf of my organization as Data Controller. *</span>
                    </label>
                </div>
                <button type="submit" class="btn btn-primary" style="width:100%;">Submit Account Request &rarr;</button>
            </form>
        </div>
    </div>

<?php else: ?>

    <?php
        $esc = static fn(string $v): string => htmlspecialchars($v, ENT_QUOTES, 'UTF-8');
        $hasSetupDraft = is_array($setupDraft);
        $dStr = static function (string $key, string $default) use ($setupDraft, $hasSetupDraft): string {
            if (!$hasSetupDraft || !array_key_exists($key, $setupDraft) || !is_string($setupDraft[$key])) {
                return $default;
            }
            return $setupDraft[$key];
        };
        $dBool = static function (string $key, bool $default) use ($setupDraft, $hasSetupDraft): bool {
            if (!$hasSetupDraft || !array_key_exists($key, $setupDraft)) {
                return $default;
            }
            return !empty($setupDraft[$key]);
        };

        $draftElectionMode = $dStr('election_mode', 'agm');
        if (!in_array($draftElectionMode, TenantConfig::ELECTION_MODES, true)) {
            $draftElectionMode = 'agm';
        }
        $draftOrgName = $dStr('org_name', '');
        $draftSlug = $dStr('tenant_slug', '');
        $draftShortCode = $dStr('short_code', '');
        $draftElectionTitle = $dStr('election_title', 'Annual General Meeting Elections');
        $draftTagline = $dStr('tagline', 'Official Electronic Voting Portal');
        $draftTimezone = $dStr('timezone', 'Africa/Nairobi');
        $draftPrimaryColor = TenantConfig::sanitizeHexColor($dStr('primary_color', '#1b4332'), '#1b4332');
        $draftAccentColor = TenantConfig::sanitizeHexColor($dStr('accent_color', '#d4a017'), '#d4a017');
        $draftGoverningRule = $dStr('governing_rule', 'Society Constitution & Election Bylaws');
        $draftContactLabel = $dStr('contact_label', 'the Honorary Secretary or Returning Officer');
        $draftPrivacyLaw = $dStr('privacy_law', 'Kenya Data Protection Act, 2019 (Sections 29 & 32)');

        $draftPollsOpen = $dStr('polls_open_at', $defaultOpenInput);
        $draftVotingWindowHrs = $dStr('voting_window_hours', '');
        $draftPollsClose = $dStr('polls_close_at', '');
        $draftTallyDelay = $dStr('tally_reveal_delay_min', '30');
        $draftPublicReportMode = $dStr('public_report_mode', 'full_tally');
        $draftQuorumPreset = $dStr('quorum_preset', '2/3');
        $draftStatusOverride = $dStr('polls_status_override', '');
        $draftEditDeadlineAt = $dStr('edit_deadline_at', '');
        $draftEditDeadlineNote = $dStr('edit_deadline_note', '');
        $draftInitialBilling = $dStr('initial_billing_status', 'active');

        $draftAllowEarly = $dBool('allow_early_voting', true);
        $draftEnableRunoffs = $dBool('enable_runoffs', true);
        $draftModNominees = $dBool('mod_nominees', true);
        $draftModNominations = $dBool('mod_nominations', true);
        $draftModRegister = $dBool('mod_register', false);
        $draftAdultEligibility = $dBool('controller_adult_eligibility', false);
        $draftAllowSelfNom = $dBool('allow_self_nomination', true);
        $draftModGuide = $dBool('mod_guide', true);
        $draftModSafeguards = $dBool('mod_safeguards', true);
        $draftModPractice = $dBool('mod_practice', true);

        $draftGuideNomWindow = $dStr('guide_nominations_window', '');
        $draftGuideSupport = $dStr('guide_support_contact', '');
        $draftGuideNotices = $dStr('guide_custom_notices', '');
        $draftVoterCsvText = $dStr('voter_csv_text', '');
        $draftHadPin = $dBool('had_registrar_pin', false);
        $reattachFiles = ($hasSetupDraft && is_array($setupDraft['reattach_files'] ?? null)) ? $setupDraft['reattach_files'] : [];

        $standardSlatePreset = [
            ['key' => 'chairperson', 'title' => 'Chairperson', 'desc' => 'Presides over all society and committee meetings', 'seats' => 1],
            ['key' => 'vice_chairperson', 'title' => 'Vice Chairperson', 'desc' => 'Deputizes for the Chairperson', 'seats' => 1],
            ['key' => 'secretary', 'title' => 'Secretary', 'desc' => 'Maintains society records, minutes, and correspondence', 'seats' => 1],
            ['key' => 'assistant_secretary', 'title' => 'Assistant Secretary', 'desc' => 'Deputizes for the Secretary', 'seats' => 1],
            ['key' => 'treasurer', 'title' => 'Treasurer', 'desc' => 'Oversees financial stewardship and audited accounts', 'seats' => 1],
            ['key' => 'assistant_treasurer', 'title' => 'Assistant Treasurer', 'desc' => 'Deputizes for the Treasurer', 'seats' => 1],
            ['key' => 'executive_committee', 'title' => 'Executive Committee', 'desc' => 'General Executive Committee members', 'seats' => 3],
        ];
        $standardSlateByKey = [];
        $standardSlateKeyByTitle = [];
        foreach ($standardSlatePreset as $item) {
            $standardSlateByKey[$item['key']] = $item;
            $standardSlateKeyByTitle[strtolower($item['title'])] = $item['key'];
        }

        $renderPositions = [];
        $activeSlateKeys = [];
        if ($hasSetupDraft) {
            $draftPosList = is_array($setupDraft['positions'] ?? null) ? $setupDraft['positions'] : [];
            foreach ($draftPosList as $dp) {
                if (!is_array($dp)) {
                    continue;
                }
                $sKey = is_string($dp['slate_key'] ?? null) ? $dp['slate_key'] : '';
                $pTitle = is_string($dp['title'] ?? null) ? $dp['title'] : '';
                // Trust explicit submitted slate_key on draft restore so custom positions are never wrongly re-bound (#196 D-22)
                if ($sKey !== '' && isset($standardSlateByKey[$sKey]) && !isset($activeSlateKeys[$sKey])) {
                    $resolvedKey = $sKey;
                } else {
                    $resolvedKey = '';
                }
                if ($resolvedKey !== '') {
                    $activeSlateKeys[$resolvedKey] = true;
                }
                $renderPositions[] = [
                    'slate_key'   => $resolvedKey,
                    'title'       => $pTitle,
                    'description' => is_string($dp['description'] ?? null) ? $dp['description'] : '',
                    'seats'       => (string)max(1, (int)($dp['seats'] ?? 1)),
                    'min'         => (string)max(0, (int)($dp['min'] ?? 1)),
                    'max'         => (string)max(1, (int)($dp['max'] ?? 1)),
                ];
            }
        } else {
            foreach ($standardSlatePreset as $item) {
                $activeSlateKeys[$item['key']] = true;
                $renderPositions[] = [
                    'slate_key'   => $item['key'],
                    'title'       => $item['title'],
                    'description' => $item['desc'],
                    'seats'       => (string)$item['seats'],
                    'min'         => '1',
                    'max'         => (string)$item['seats'],
                ];
            }
        }

        $timezoneOptions = [
            'Africa/Nairobi'      => 'Africa/Nairobi (EAT, UTC+3)',
            'UTC'                 => 'UTC',
            'Europe/London'       => 'Europe/London (GMT/BST)',
            'America/New_York'    => 'America/New_York (ET)',
            'Africa/Johannesburg' => 'Africa/Johannesburg (SAST)',
            'Africa/Lagos'        => 'Africa/Lagos (WAT)',
        ];
        if (!array_key_exists($draftTimezone, $timezoneOptions)) {
            $draftTimezone = 'Africa/Nairobi';
        }
    ?>

    <?php if ($flashSuccess !== ''): ?>
        <div class="alert alert-success" role="status" style="margin-bottom:1.25rem;"><?= $esc($flashSuccess) ?></div>
    <?php endif; ?>
    <?php if ($flashError !== ''): ?>
        <div id="setup-flash-error" class="alert alert-error" role="alert" style="margin-bottom:1.25rem;">
            <div><?= $esc($flashError) ?></div>
            <?php if ($hasSetupDraft): ?>
                <?php $csvOversizeOmitted = !empty($setupDraft['voter_csv_omitted_oversize']); ?>
                <div style="margin-top:0.45rem;font-size:0.86rem;font-weight:500;">
                    <?php if ($csvOversizeOmitted): ?>
                        Your Step 1&ndash;3 settings have been preserved, EXCEPT your large pasted Voter Roster CSV (<?= (int)($setupDraft['voter_csv_original_rows'] ?? 0) ?> lines, over 256 KB) was NOT stored in session to prevent silent truncation. Please re-paste or upload your complete CSV file in Step 2 before submitting again.
                    <?php elseif (!empty($reattachFiles)): ?>
                        Your entries across Steps 1&ndash;3 have been preserved. Because browsers clear file selectors after a form submission, please re-select any file you previously attached before submitting again.
                    <?php else: ?>
                        Your entries across Steps 1&ndash;3 have been preserved &mdash; please fix the flagged issue and submit again.
                    <?php endif; ?>
                </div>
            <?php endif; ?>
        </div>
    <?php endif; ?>

    <?php if (is_array($lastCreated)): ?>
        <div class="card card-gold" style="margin-bottom:1.5rem;background:<?= !empty($lastCreated['isSandbox']) ? '#fffbeb;border-color:#f59e0b;' : 'var(--success-bg);border-color:#86efac;' ?>">
            <h2 class="ballot-title" style="color:<?= !empty($lastCreated['isSandbox']) ? '#92400e' : 'var(--success)' ?>;margin-bottom:0.4rem;">
                <?= !empty($lastCreated['isSandbox']) ? '&#129514; Sandbox Election Ready: ' : '&#10003; Live Election Ready: ' ?><?= htmlspecialchars((string)$lastCreated['orgName']) ?>
            </h2>
            <?php if (!empty($lastCreated['isSandbox'])): ?>
                <p style="color:#92400e;margin-bottom:1rem;">
                    Your portal at <code><?= htmlspecialchars((string)$lastCreated['portalUrl']) ?></code> is currently in <strong>Unpaid Sandbox / Demo Mode</strong>. You can preview your branding, candidates, Returning Officer dashboard, and cast unlimited test ballots using code <code><?= htmlspecialchars((string)$lastCreated['testToken']) ?></code>. Submit proof of payment in the table below to unlock official voter codes, Dispatch CSV, and Standalone ZIP export.
                </p>
                <div style="display:flex;flex-wrap:wrap;gap:0.55rem;">
                    <a href="<?= htmlspecialchars('/' . (string)$lastCreated['slug'] . '/nominations') ?>" target="_blank" rel="noopener" class="btn btn-primary">&#128221; Committee Nominations Console &rarr;</a>
                    <a href="<?= htmlspecialchars('/' . (string)$lastCreated['slug'] . '/nominate') ?>" target="_blank" rel="noopener" class="btn btn-secondary">Member Nomination Form</a>
                    <a href="<?= htmlspecialchars((string)$lastCreated['portalUrl'] . '?token=' . urlencode((string)$lastCreated['testToken'])) ?>" target="_blank" rel="noopener" class="btn btn-secondary">Test Sandbox Ballot &rarr;</a>
                    <a href="<?= htmlspecialchars((string)$lastCreated['resultsUrl']) ?>" target="_blank" rel="noopener" class="btn btn-secondary">Open RO Dashboard &rarr;</a>
                </div>
            <?php else: ?>
                <p style="color:var(--text-secondary);margin-bottom:1rem;">
                    Instantiated LIVE at <code><?= htmlspecialchars((string)$lastCreated['portalUrl']) ?></code> with <strong><?= (int)$lastCreated['votersSeeded'] ?></strong> accredited voter tokens (prefix <code><?= htmlspecialchars((string)$lastCreated['shortCode']) ?>-</code>). Populate vetted nominees through the Nominations Process before confirming design.
                </p>
                <div style="display:flex;flex-wrap:wrap;gap:0.55rem;">
                    <a href="<?= htmlspecialchars('/' . (string)$lastCreated['slug'] . '/nominations') ?>" target="_blank" rel="noopener" class="btn btn-primary">&#128221; Open Committee Nominations Console</a>
                    <a href="<?= htmlspecialchars('/' . (string)$lastCreated['slug'] . '/nominate') ?>" target="_blank" rel="noopener" class="btn btn-secondary">Member Nomination Form</a>
                    <a href="/setup?download=dispatch_csv&amp;slug=<?= urlencode((string)$lastCreated['slug']) ?>" class="btn btn-secondary">&#11015; Download Voter Dispatch CSV</a>
                    <a href="/setup?download=standalone_zip&amp;slug=<?= urlencode((string)$lastCreated['slug']) ?>" class="btn btn-secondary">&#128230; Export Standalone ZIP</a>
                    <a href="<?= htmlspecialchars((string)$lastCreated['portalUrl']) ?>" target="_blank" rel="noopener" class="btn btn-secondary">Open Voter Portal &rarr;</a>
                    <a href="<?= htmlspecialchars((string)$lastCreated['resultsUrl']) ?>" target="_blank" rel="noopener" class="btn btn-secondary">RO Dashboard &rarr;</a>
                </div>
            <?php endif; ?>
        </div>
    <?php endif; ?>

    <!-- 4-Step Instantiation Wizard -->
    <div class="card card-gold" style="margin-bottom: 1.75rem;">
        <h2 class="ballot-title" style="margin-bottom: 0.35rem;">
            <?= $isSuperAdmin ? 'Instantiate a New Organization Election' : 'Configure Your Organization Election (Sandbox Preview)' ?>
        </h2>
        <p style="color: var(--text-secondary); margin-bottom: 1.25rem; font-size: 0.92rem;">
            <?= $isSuperAdmin
                ? 'Complete all four steps to launch an isolated, custom-branded election portal.'
                : 'Build and test your complete organization portal freely in Sandbox mode. Once you submit proof of payment and it is confirmed, official voting and voter dispatch links unlock automatically.' ?>
        </p>

        <div class="wizard-steps-nav" role="tablist">
            <button type="button" class="wizard-step-tab active" data-step="1"><div class="wizard-step-num">Step 1</div><div>Organization Identity</div></button>
            <button type="button" class="wizard-step-tab" data-step="2"><div class="wizard-step-num">Step 2</div><div>Voter Rules &amp; Roster</div></button>
            <button type="button" class="wizard-step-tab" data-step="3"><div class="wizard-step-num">Step 3</div><div>Election Positions</div></button>
            <button type="button" class="wizard-step-tab" data-step="4"><div class="wizard-step-num">Step 4</div><div>Review &amp; Create</div></button>
        </div>

        <form id="setup-wizard-form" method="POST" action="/setup" enctype="multipart/form-data" novalidate<?= $hasSetupDraft ? ' data-has-draft="1"' : '' ?>>
            <input type="hidden" name="csrf_token" value="<?= $esc($setupCsrf) ?>">
            <input type="hidden" name="setup_action" value="instantiate_tenant">
            <div id="wizard-validation-alert" class="alert alert-error" role="alert" style="margin-bottom:1rem;" hidden></div>

            <!-- STEP 1 -->
            <div class="wizard-panel active" data-panel="1">
                <div class="form-field" style="margin-bottom: 1.25rem;">
                    <label style="margin-bottom: 0.5rem;">How will this election be conducted? *</label>
                    <div class="election-mode-picker" role="radiogroup" aria-label="Election conduct format">
                        <label class="election-mode-option<?= $draftElectionMode === 'standalone' ? ' selected' : '' ?>" data-mode="standalone">
                            <input type="radio" name="election_mode" id="election-mode-standalone" value="standalone"<?= $draftElectionMode === 'standalone' ? ' checked' : '' ?>>
                            <div class="election-mode-copy">
                                <strong>Standalone Election</strong>
                                <span>Voting happens on its own (online window, board, or club election). No AGM attendance roll, proxy tracking, or meeting check-in.</span>
                            </div>
                        </label>
                        <label class="election-mode-option<?= $draftElectionMode !== 'standalone' ? ' selected' : '' ?>" data-mode="agm">
                            <input type="radio" name="election_mode" id="election-mode-agm" value="agm"<?= $draftElectionMode !== 'standalone' ? ' checked' : '' ?>>
                            <div class="election-mode-copy">
                                <strong>Part of an AGM / General Meeting</strong>
                                <span>Voting occurs during an AGM or SGM. Includes live attendance tracking (Present / Proxy / Apology), auto check-in, and meeting quorum enforcement.</span>
                            </div>
                        </label>
                    </div>
                </div>

                <div class="wizard-grid-2">
                    <div class="form-field">
                        <label for="org-name">Organization Name *</label>
                        <input id="org-name" name="org_name" type="text" required value="<?= $esc($draftOrgName) ?>" placeholder="e.g. Alliance Girls Alumni Association">
                    </div>
                    <div class="form-field">
                        <?php $slugPreviewHost = preg_replace('#^https?://#i', '', rtrim($portalOrigin, '/')) ?: 'elections.ericgitonga.com'; ?>
                        <label for="tenant-slug">URL Slug *</label>
                        <div class="slug-input-group" id="tenant-slug-group">
                            <span class="slug-url-prefix" aria-hidden="true"><?= $esc($slugPreviewHost) ?>/</span>
                            <input id="tenant-slug" name="tenant_slug" type="text" required pattern="[a-z0-9][a-z0-9-]{1,48}[a-z0-9]" value="<?= $esc($draftSlug) ?>" placeholder="e.g. agaa-2027" autocomplete="off" spellcheck="false" aria-describedby="tenant-slug-status">
                        </div>
                        <div id="tenant-slug-status" class="form-help slug-status" role="status" aria-live="polite" hidden></div>
                    </div>
                    <div class="form-field">
                        <label for="short-code">Token / Receipt Short Code *</label>
                        <input id="short-code" name="short_code" type="text" required maxlength="8" value="<?= $esc($draftShortCode) ?>" placeholder="e.g. AGAA">
                    </div>
                    <div class="form-field">
                        <label for="election-title">Election Title *</label>
                        <input id="election-title" name="election_title" type="text" required value="<?= $esc($draftElectionTitle) ?>">
                    </div>
                    <div class="form-field">
                        <label for="tagline">Portal Tagline / Subtitle</label>
                        <input id="tagline" name="tagline" type="text" value="<?= $esc($draftTagline) ?>">
                    </div>
                    <div class="form-field">
                        <label for="timezone">Timezone</label>
                        <select id="timezone" name="timezone">
                            <?php foreach ($timezoneOptions as $tzVal => $tzLabel): ?>
                                <option value="<?= $esc($tzVal) ?>"<?= $draftTimezone === $tzVal ? ' selected' : '' ?>><?= $esc($tzLabel) ?></option>
                            <?php endforeach; ?>
                        </select>
                    </div>
                    <div class="form-field">
                        <label for="primary-color">Primary Brand Color</label>
                        <input id="primary-color" name="primary_color" type="color" value="<?= $esc($draftPrimaryColor) ?>" style="width:100%;height:42px;cursor:pointer;">
                    </div>
                    <div class="form-field">
                        <label for="accent-color">Accent Brand Color</label>
                        <input id="accent-color" name="accent_color" type="color" value="<?= $esc($draftAccentColor) ?>" style="width:100%;height:42px;cursor:pointer;">
                    </div>
                    <div class="form-field">
                        <label for="org-logo">Organization Logo (Optional PNG/JPEG/WebP, max 5 MB)</label>
                        <input id="org-logo" name="org_logo" type="file" accept="image/png,image/jpeg,image/webp" aria-describedby="org-logo-status<?= isset($reattachFiles['org_logo']) ? ' org-logo-reattach-note' : '' ?>">
                        <div id="org-logo-status" class="form-help file-validation-status" role="status" aria-live="polite" hidden></div>
                        <?php if (isset($reattachFiles['org_logo'])): ?>
                            <div id="org-logo-reattach-note" class="file-reattach-note" role="note">Please re-select your Organization Logo file (previously attached: <?= $esc((string)$reattachFiles['org_logo']) ?>) before submitting again.</div>
                        <?php endif; ?>
                    </div>
                    <div class="form-field">
                        <label for="governing-rule">Governing Rule / Bylaw Citation</label>
                        <input id="governing-rule" name="governing_rule" type="text" value="<?= $esc($draftGoverningRule) ?>">
                    </div>
                    <div class="form-field">
                        <label for="governing-doc">Constitution / Election Rules File (Optional PDF, DOCX, or TXT, max 10 MB)</label>
                        <input id="governing-doc" name="governing_doc" type="file" accept=".pdf,.docx,.txt,application/pdf,application/vnd.openxmlformats-officedocument.wordprocessingml.document,text/plain" aria-describedby="governing-doc-status<?= isset($reattachFiles['governing_doc']) ? ' governing-doc-reattach-note' : '' ?>">
                        <div id="governing-doc-status" class="form-help file-validation-status" role="status" aria-live="polite" hidden></div>
                        <?php if (isset($reattachFiles['governing_doc'])): ?>
                            <div id="governing-doc-reattach-note" class="file-reattach-note" role="note">Please re-select your Constitution / Election Rules file (previously attached: <?= $esc((string)$reattachFiles['governing_doc']) ?>) before submitting again.</div>
                        <?php endif; ?>
                    </div>
                    <div class="form-field">
                        <label for="contact-label">Secretariat / Support Contact Label</label>
                        <input id="contact-label" name="contact_label" type="text" value="<?= $esc($draftContactLabel) ?>">
                    </div>
                    <div class="form-field">
                        <label for="privacy-law">Data Protection Citation</label>
                        <input id="privacy-law" name="privacy_law" type="text" value="<?= $esc($draftPrivacyLaw) ?>">
                    </div>
                </div>

                <div id="brand-preview" class="brand-preview-bar" style="background: <?= $esc($draftPrimaryColor) ?>; border-bottom: 4px solid <?= $esc($draftAccentColor) ?>;">
                    <div id="preview-org-title" style="font-family:var(--font-heading);font-size:1.2rem;text-transform:uppercase;"><?= $esc($draftOrgName !== '' ? $draftOrgName : 'Your Organization Name') ?></div>
                    <div id="preview-org-tagline" style="font-family:var(--font-subheading);font-style:italic;opacity:0.9;color:#f3d26b;"><?= $esc($draftTagline !== '' ? $draftTagline : 'Official Electronic Voting Portal') ?></div>
                </div>

                <div style="display:flex;justify-content:flex-end;margin-top:1.25rem;">
                    <button type="button" class="btn btn-primary wizard-next-btn" data-next="2">Next: Voter Rules &amp; Roster &rarr;</button>
                </div>
            </div>

            <!-- STEP 2 -->
            <div class="wizard-panel" data-panel="2" data-testid="setup-step-2-panel">
                <div id="election-mode-step2-note" class="alert" style="background:var(--brand-accent-subtle);border:1px solid var(--brand-accent-border);color:var(--brand-primary-dark);margin-bottom:1rem;font-size:0.86rem;">
                    <strong>AGM Mode Active:</strong> Live meeting attendance (Present, Proxy, Apology), automatic voter check-in, and deliberative quorum gating will be enabled for this instance.
                </div>
                <div class="wizard-grid-2">
                    <div class="form-field">
                        <label for="polls-open-at">Polls Opening Date &amp; Time *</label>
                        <input id="polls-open-at" name="polls_open_at" type="datetime-local" value="<?= $esc($draftPollsOpen) ?>">
                    </div>
                    <div class="form-field">
                        <label for="voting-window-hours">Voting Window Duration in Hours (Optional)</label>
                        <input id="voting-window-hours" name="voting_window_hours" type="number" min="0" max="720" step="1" value="<?= $esc($draftVotingWindowHrs) ?>" placeholder="e.g. 24 or 48 (0 / blank = manual close)">
                        <div class="form-help">Enter any duration (e.g. <code>24</code> for 1 day, <code>48</code> for 2 days across global time zones, <code>72</code> for 3 days) or leave blank for manual RO closure.</div>
                    </div>
                    <div class="form-field">
                        <label for="polls-close-at">Or Exact Polls Closing Date &amp; Time (Optional)</label>
                        <input id="polls-close-at" name="polls_close_at" type="datetime-local" value="<?= $esc($draftPollsClose) ?>">
                        <div class="form-help">If set, overrides the hours field above and automatically closes voting at this exact timestamp.</div>
                    </div>
                    <div class="form-field">
                        <label for="tally-delay">Ballot Box Seal Delay After Opening (Minutes)</label>
                        <input id="tally-delay" name="tally_reveal_delay_min" type="number" min="0" max="1440" value="<?= $esc($draftTallyDelay) ?>">
                    </div>
                    <div class="form-field">
                        <label for="public-report-mode">Public Member Results Display</label>
                        <select id="public-report-mode" name="public_report_mode">
                            <option value="winners_only"<?= $draftPublicReportMode === 'winners_only' ? ' selected' : '' ?>>Winners Only (Hide candidate vote counts from public)</option>
                            <option value="full_tally"<?= $draftPublicReportMode !== 'winners_only' ? ' selected' : '' ?>>Full Tally &amp; Written Report (Show all candidate counts)</option>
                        </select>
                    </div>
                    <div class="form-field">
                        <label id="quorum-preset-label" for="quorum-preset">Constitutional Quorum Threshold</label>
                        <select id="quorum-preset" name="quorum_preset">
                            <option value="2/3"<?= $draftQuorumPreset === '2/3' ? ' selected' : '' ?>>Two-Thirds (2/3 &mdash; 66.7%)</option>
                            <option value="1/2"<?= $draftQuorumPreset === '1/2' ? ' selected' : '' ?>>Simple Majority (1/2 &mdash; 50%)</option>
                            <option value="1/3"<?= $draftQuorumPreset === '1/3' ? ' selected' : '' ?>>One-Third (1/3 &mdash; 33.3%)</option>
                            <option value="1/4"<?= $draftQuorumPreset === '1/4' ? ' selected' : '' ?>>One-Quarter (1/4 &mdash; 25%)</option>
                            <option value="none"<?= $draftQuorumPreset === 'none' ? ' selected' : '' ?>>No Quorum Gate</option>
                        </select>
                    </div>
                    <div class="form-field">
                        <label for="registrar-pin">Returning Officer PIN / Password * (min 6 chars)</label>
                        <div class="password-input-wrap">
                            <input id="registrar-pin" name="registrar_pin" type="password" required minlength="6" autocomplete="new-password" placeholder="Strong PIN or passphrase"<?= $draftHadPin ? ' aria-describedby="registrar-pin-reenter-note"' : '' ?>>
                            <button type="button" class="password-toggle-btn" data-target="registrar-pin" aria-pressed="false" aria-label="Show password">Show</button>
                        </div>
                        <div class="form-help">Stored strictly as a bcrypt hash; never persisted in plaintext.</div>
                        <?php if ($draftHadPin): ?>
                            <div id="registrar-pin-reenter-note" class="file-reattach-note" role="note">For security, your Returning Officer PIN is not echoed back &mdash; please re-enter it before submitting again.</div>
                        <?php endif; ?>
                    </div>
                    <div class="form-field">
                        <label for="scrutineer-pin">Independent Scrutineer PIN (Optional, min 6 chars)</label>
                        <div class="password-input-wrap">
                            <input id="scrutineer-pin" name="scrutineer_pin" type="password" minlength="6" autocomplete="new-password" placeholder="Optional read-only observer PIN">
                            <button type="button" class="password-toggle-btn" data-target="scrutineer-pin" aria-pressed="false" aria-label="Show password">Show</button>
                        </div>
                        <div class="form-help">Enables the read-only Scrutineer Live Audit Console (<code>/&lt;slug&gt;/scrutineer</code>) for accredited observers with zero access to interim tallies or member emails.</div>
                    </div>
                    <div class="form-field">
                        <label for="max-proxies-per-holder">Constitutional Proxy Cap per Holder (AGM Mode)</label>
                        <input id="max-proxies-per-holder" name="max_proxies_per_holder" type="number" min="0" max="50" value="<?= $esc($dStr('max_proxies_per_holder', '3')) ?>">
                        <div class="form-help">Maximum proxy mandates one member may hold (default 3; enter 0 for unlimited). Self-proxy is always blocked.</div>
                    </div>
                    <div class="form-field">
                        <label for="polls-status-override">Initial Poll Activation Mode</label>
                        <select id="polls-status-override" name="polls_status_override">
                            <option value=""<?= $draftStatusOverride !== 'open' ? ' selected' : '' ?>>Automatic Time-Bar (Opens at Scheduled Time)</option>
                            <option value="open"<?= $draftStatusOverride === 'open' ? ' selected' : '' ?>>Open Immediately Upon Activation</option>
                        </select>
                    </div>
                    <div class="form-field">
                        <label for="edit-deadline-at">Constitutional Design Freeze Deadline (Optional)</label>
                        <input id="edit-deadline-at" name="edit_deadline_at" type="datetime-local" value="<?= $esc($draftEditDeadlineAt) ?>">
                        <div class="form-help">Last date/time voters, candidates, or timings may be changed per your constitution/election rules (must be on or before Polls Opening; leave blank to allow edits until polls open or design is confirmed).</div>
                        <div id="edit-deadline-error" class="form-help" style="color:#b91c1c;font-weight:600;" hidden></div>
                    </div>
                    <div class="form-field">
                        <label for="edit-deadline-note">Freeze Deadline Rule Citation (Optional)</label>
                        <input id="edit-deadline-note" name="edit_deadline_note" type="text" maxlength="220" value="<?= $esc($draftEditDeadlineNote) ?>" placeholder="e.g. Constitution Art. 5.2 — changes freeze 7 days before polls">
                    </div>
                    <?php if ($isSuperAdmin): ?>
                    <div class="form-field">
                        <label for="initial-billing-status">Initial Billing / Deployment State</label>
                        <select id="initial-billing-status" name="initial_billing_status">
                            <option value="active"<?= $draftInitialBilling !== 'sandbox' ? ' selected' : '' ?>>Live Active (Payment Confirmed / White-Glove)</option>
                            <option value="sandbox"<?= $draftInitialBilling === 'sandbox' ? ' selected' : '' ?>>Unpaid Sandbox / Demo Mode (Requires Payment)</option>
                        </select>
                    </div>
                    <?php endif; ?>
                </div>

                <div class="form-field">
                    <label>Enabled Governance &amp; Portal Modules</label>
                    <div style="display:flex;flex-wrap:wrap;gap:0.75rem;padding-top:0.25rem;font-size:0.86rem;">
                        <label style="display:inline-flex;align-items:center;gap:0.3rem;font-weight:500;"><input type="checkbox" id="allow-early-voting" name="allow_early_voting" value="1"<?= $draftAllowEarly ? ' checked' : '' ?>> <span id="allow-early-voting-label">Early/Absentee Voting</span></label>
                        <label style="display:inline-flex;align-items:center;gap:0.3rem;font-weight:500;"><input type="checkbox" name="enable_runoffs" value="1"<?= $draftEnableRunoffs ? ' checked' : '' ?>> Tie-Break Run-Offs</label>
                        <label style="display:inline-flex;align-items:center;gap:0.3rem;font-weight:500;"><input type="checkbox" name="mod_nominees" value="1"<?= $draftModNominees ? ' checked' : '' ?>> Candidates Page</label>
                        <label style="display:inline-flex;align-items:center;gap:0.3rem;font-weight:500;"><input type="checkbox" name="mod_nominations" value="1"<?= $draftModNominations ? ' checked' : '' ?>> Nominations Module</label>
                        <label style="display:inline-flex;align-items:center;gap:0.3rem;font-weight:500;"><input type="checkbox" name="mod_register" value="1"<?= $draftModRegister ? ' checked' : '' ?>> Public Register (publishes member names &amp; eligibility &mdash; enable only with lawful basis &amp; member notice)</label>
                        <input type="hidden" name="allow_self_nomination_present" value="1">
                        <input type="hidden" name="mod_guide_present" value="1">
                        <label style="display:inline-flex;align-items:center;gap:0.3rem;font-weight:500;"><input type="checkbox" name="allow_self_nomination" value="1"<?= $draftAllowSelfNom ? ' checked' : '' ?>> Allow Self-Nomination</label>
                        <label style="display:inline-flex;align-items:center;gap:0.3rem;font-weight:500;"><input type="checkbox" name="mod_guide" value="1"<?= $draftModGuide ? ' checked' : '' ?>> Voter Guide Hub</label>
                        <label style="display:inline-flex;align-items:center;gap:0.3rem;font-weight:500;"><input type="checkbox" name="mod_safeguards" value="1"<?= $draftModSafeguards ? ' checked' : '' ?>> Safeguards Guide</label>
                        <label style="display:inline-flex;align-items:center;gap:0.3rem;font-weight:500;"><input type="checkbox" name="mod_practice" value="1"<?= $draftModPractice ? ' checked' : '' ?>> Practice Sandbox</label>
                    </div>
                    <div style="margin-top:0.55rem;padding:0.65rem 0.8rem;background:#f8fafc;border:1px solid var(--border-color);border-radius:var(--radius-sm, 6px);">
                        <label style="display:flex;align-items:flex-start;gap:0.5rem;font-weight:500;font-size:0.82rem;line-height:1.45;cursor:pointer;margin:0;">
                            <input id="controller-adult-eligibility" type="checkbox" name="controller_adult_eligibility" value="1"<?= $draftAdultEligibility ? ' checked' : '' ?> style="margin-top:0.18rem;flex:0 0 auto;">
                            <span><strong>Data Controller Eligibility Declaration (Kenya DPA s.33):</strong> I confirm that our organization&rsquo;s electoral roll and any published member register or candidate profiles contain adult members (18+), or that verifiable parental/guardian consent has been obtained where any minor participates. <em>(Required when Public Register is enabled.)</em></span>
                        </label>
                    </div>
                </div>

                <div class="form-field">
                    <label>Voter &amp; Civic Education Hub Content (Optional &mdash; Editable Later in Review Mode)</label>
                    <div class="wizard-grid-2" style="gap:0.75rem;margin-top:0.35rem;">
                        <div class="form-field" style="margin:0;">
                            <label for="guide-nominations-window" style="font-size:0.8rem;">Nominations Window Label</label>
                            <input id="guide-nominations-window" name="guide_nominations_window" type="text" maxlength="180" value="<?= $esc($draftGuideNomWindow) ?>" placeholder="e.g. Jan 15 – Feb 10, 2027">
                        </div>
                        <div class="form-field" style="margin:0;">
                            <label for="guide-support-contact" style="font-size:0.8rem;">Member Support / Helpdesk Note</label>
                            <input id="guide-support-contact" name="guide_support_contact" type="text" maxlength="300" value="<?= $esc($draftGuideSupport) ?>" placeholder="e.g. Email elections@organization.org or call Secretariat">
                        </div>
                    </div>
                    <div class="form-field" style="margin-top:0.55rem;margin-bottom:0;">
                        <label for="guide-custom-notices" style="font-size:0.8rem;">Electoral Committee Notices / Civic Education Notes</label>
                        <textarea id="guide-custom-notices" name="guide_custom_notices" rows="2" placeholder="Key dates, eligibility reminders, or civic education guidance shown on /guide..."><?= $esc($draftGuideNotices) ?></textarea>
                    </div>
                </div>

                <div class="form-field">
                    <label for="voter-csv-file">Upload Accredited Voter Roster CSV (Optional if pasting below)</label>
                    <input id="voter-csv-file" name="voter_csv_file" type="file" accept=".csv,text/csv" aria-describedby="voter-csv-file-status<?= isset($reattachFiles['voter_csv_file']) ? ' voter-csv-file-reattach-note' : '' ?>">
                    <div id="voter-csv-file-status" class="form-help file-validation-status" role="status" aria-live="polite" hidden></div>
                    <?php if (isset($reattachFiles['voter_csv_file'])): ?>
                        <div id="voter-csv-file-reattach-note" class="file-reattach-note" role="note">Please re-select your Voter Roster CSV file (previously attached: <?= $esc((string)$reattachFiles['voter_csv_file']) ?>) or paste the voter rows below before submitting again.</div>
                    <?php endif; ?>
                </div>
                <div class="form-field">
                    <label for="voter-csv-text">Or Paste Voter Roster CSV *</label>
                    <?php if ($hasSetupDraft && !empty($setupDraft['voter_csv_omitted_oversize'])): ?>
                        <div id="voter-csv-oversize-note" class="file-reattach-note" role="alert" style="margin-bottom:0.5rem;">
                            Your previously pasted CSV (<?= (int)($setupDraft['voter_csv_original_rows'] ?? 0) ?> lines) exceeded the 256 KB draft limit and was omitted instead of truncated. Please upload the CSV file above or paste the complete roster below so no voters are lost.
                        </div>
                    <?php endif; ?>
                    <textarea id="voter-csv-text" name="voter_csv_text" rows="5" placeholder="Name,Email,Phone,Group,Eligible&#10;Jane Wanjiku,jane@example.org,+254700000001,Full Member,Y&#10;Peter Otieno,peter@example.org,+254700000002,Full Member,Y"><?= $esc($draftVoterCsvText) ?></textarea>
                    <div id="voter-csv-text-status" class="form-help file-validation-status" role="status" aria-live="polite" hidden></div>
                    <div id="csv-preview-count" class="form-help">0 voter rows detected.</div>
                </div>

                <div style="display:flex;justify-content:space-between;margin-top:1.25rem;">
                    <button type="button" class="btn btn-secondary wizard-prev-btn" data-prev="1">&larr; Back</button>
                    <button type="button" class="btn btn-primary wizard-next-btn" data-next="3">Next: Election Positions &rarr;</button>
                </div>
            </div>

            <!-- STEP 3 -->
            <div class="wizard-panel" data-panel="3">
                <div style="display:flex;justify-content:space-between;align-items:center;flex-wrap:wrap;gap:0.5rem;margin-bottom:0.85rem;">
                    <div>
                        <h3 style="font-family:var(--font-heading);font-size:1.1rem;color:var(--brand-primary-dark);">Positions Being Vied For</h3>
                        <p style="font-size:0.84rem;color:var(--text-secondary);">All Standard Slate offices are pre-selected &mdash; click any office below to unselect those you don&rsquo;t need, or add custom positions.</p>
                    </div>
                    <div style="display:flex;flex-wrap:wrap;gap:0.45rem;">
                        <button type="button" id="add-position-btn" class="btn btn-secondary" style="padding:0.45rem 0.9rem;font-size:0.85rem;">+ Add Position</button>
                    </div>
                </div>

                <div class="alert" style="background:#eff6ff;border:1px solid #93c5fd;color:#1e3a8a;margin-bottom:1rem;font-size:0.85rem;line-height:1.55;">
                    <strong>Nominees Populated After Setup:</strong> You do not need to enter candidates manually here. Once this portal is created, members nominate eligible candidates in good standing via the online Nomination Form, the Electoral Committee checks <strong>Accept / Decline</strong> and uploads the nominees&rsquo; passport photos &amp; write-ups folder, and pressing <strong>Submit</strong> auto-populates the official candidates list and ballot.
                </div>

                <div id="standard-slate-picker" class="standard-slate-picker">
                    <div class="standard-slate-header">
                        <div>
                            <div class="standard-slate-title">Standard Slate (Chair &rarr; Exec Comm)</div>
                            <div class="standard-slate-subtitle">All offices start selected. Click any office to unselect or re-add it in ballot order.</div>
                        </div>
                        <div class="standard-slate-actions">
                            <button type="button" id="load-exec-slate-btn" class="btn btn-secondary" style="padding:0.32rem 0.7rem;font-size:0.78rem;">Select All (7)</button>
                            <button type="button" id="clear-exec-slate-btn" class="btn btn-secondary" style="padding:0.32rem 0.7rem;font-size:0.78rem;">Clear Slate</button>
                        </div>
                    </div>
                    <div class="standard-slate-pills" role="group" aria-label="Standard Slate Positions">
                        <?php foreach ($standardSlatePreset as $slateItem): ?>
                            <?php $isPillSelected = isset($activeSlateKeys[$slateItem['key']]); ?>
                            <label class="slate-pill-option<?= $isPillSelected ? ' is-selected' : '' ?>" data-slate-key="<?= $esc($slateItem['key']) ?>">
                                <input type="checkbox" class="standard-slate-checkbox" data-slate-key="<?= $esc($slateItem['key']) ?>"<?= $isPillSelected ? ' checked' : '' ?>>
                                <span><?= $esc($slateItem['title']) ?></span>
                                <?php if ((int)$slateItem['seats'] > 1): ?>
                                    <span class="slate-pill-seats">(<?= (int)$slateItem['seats'] ?> seats)</span>
                                <?php endif; ?>
                            </label>
                        <?php endforeach; ?>
                    </div>
                </div>

                <div id="positions-builder-container">
                    <?php foreach ($renderPositions as $idx => $posItem): ?>
                        <div class="builder-position-card" data-pos-idx="<?= (int)$idx ?>"<?= $posItem['slate_key'] !== '' ? (' data-slate-key="' . $esc($posItem['slate_key']) . '"') : '' ?>>
                            <input type="hidden" class="position-slate-key-input" name="positions[<?= (int)$idx ?>][slate_key]" value="<?= $esc($posItem['slate_key']) ?>">
                            <div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:0.75rem;">
                                <strong class="position-card-heading" style="color:var(--brand-primary-dark);">Position #<?= (int)$idx + 1 ?></strong>
                                <button type="button" class="btn btn-secondary remove-position-btn" style="padding:0.2rem 0.55rem;font-size:0.76rem;">Remove</button>
                            </div>
                            <div class="wizard-grid-2">
                                <div class="form-field"><label>Position Title *</label><input name="positions[<?= (int)$idx ?>][title]" type="text" required value="<?= $esc($posItem['title']) ?>"></div>
                                <div class="form-field"><label>Description</label><input name="positions[<?= (int)$idx ?>][description]" type="text" value="<?= $esc($posItem['description']) ?>" placeholder="Optional role guidance"></div>
                            </div>
                            <div style="display:grid;grid-template-columns:repeat(3,1fr);gap:0.75rem;">
                                <div class="form-field"><label>Seats to Fill</label><input name="positions[<?= (int)$idx ?>][seats]" type="number" min="1" value="<?= $esc($posItem['seats']) ?>"></div>
                                <div class="form-field"><label>Min Selections (0 = abstain)</label><input name="positions[<?= (int)$idx ?>][min]" type="number" min="0" value="<?= $esc($posItem['min']) ?>"></div>
                                <div class="form-field"><label>Max Selections</label><input name="positions[<?= (int)$idx ?>][max]" type="number" min="1" value="<?= $esc($posItem['max']) ?>"></div>
                            </div>
                        </div>
                    <?php endforeach; ?>
                </div>
                <div id="positions-empty-hint" class="positions-empty-hint"<?= empty($renderPositions) ? '' : ' hidden' ?>>
                    No positions selected yet. Click any office in the Standard Slate above or press <strong>+ Add Position</strong>.
                </div>

                <div style="display:flex;justify-content:space-between;margin-top:1.25rem;">
                    <button type="button" class="btn btn-secondary wizard-prev-btn" data-prev="2">&larr; Back</button>
                    <button type="button" class="btn btn-primary wizard-next-btn" data-next="4">Next: Review &amp; Create &rarr;</button>
                </div>
            </div>

            <!-- STEP 4 -->
            <div class="wizard-panel" data-panel="4">
                <h3 style="font-family:var(--font-heading);font-size:1.15rem;color:var(--brand-primary-dark);margin-bottom:0.75rem;">Review Configuration</h3>
                <div id="wizard-review-summary" style="background:var(--brand-accent-subtle);border:1px solid var(--brand-accent-border);border-radius:var(--radius-md);padding:1.25rem;margin-bottom:1.25rem;font-size:0.92rem;line-height:1.7;">
                    Complete steps 1–3 to review your configuration.
                </div>
                <div class="alert" style="background:#eff6ff;border:1px solid #93c5fd;color:#1e3a8a;margin-bottom:1.1rem;font-size:0.86rem;">
                    <strong>Starts in Review Mode:</strong> Your portal will launch in Review Mode so you can test voting &amp; email dispatch, add/remove voters, or tweak candidates and timings before clicking <strong>Confirm Design &amp; Finalize Portal</strong> to bake it in stone.
                </div>
                <div style="display:flex;justify-content:space-between;align-items:center;flex-wrap:wrap;gap:0.75rem;">
                    <button type="button" class="btn btn-secondary wizard-prev-btn" data-prev="3">&larr; Back</button>
                    <button type="submit" id="instantiate-submit-btn" class="btn btn-primary" style="min-width:240px;">
                        <?= $isSuperAdmin ? '&#128640; Instantiate Election Portal' : '&#129514; Create Sandbox Election Portal' ?>
                    </button>
                </div>
            </div>
        </form>
    </div>

    <!-- Instantiated Organizations Table + Proof of Payment Submission -->
    <div class="card" style="margin-bottom: 1.75rem;">
        <h3 class="ballot-title" style="margin-bottom:0.75rem;">
            <?= $isSuperAdmin ? 'All Organization Portals' : 'My Organization Portals' ?> (<?= count($existingTenants) ?>)
        </h3>
        <?php if (empty($existingTenants)): ?>
            <p style="color:var(--text-muted);font-size:0.9rem;">No organizations configured yet. Use the 4-step wizard above to build your first portal.</p>
        <?php else: ?>
            <div style="overflow-x:auto;">
                <table style="width:100%;border-collapse:collapse;font-size:0.86rem;">
                    <thead>
                        <tr>
                            <th style="text-align:left;padding:0.55rem;">Organization</th>
                            <th style="text-align:left;padding:0.55rem;">Status</th>
                            <th style="text-align:right;padding:0.55rem;">Voters / Cast</th>
                            <th style="text-align:left;padding:0.55rem;">Actions</th>
                        </tr>
                    </thead>
                    <tbody>
                        <?php foreach ($existingTenants as $t): ?>
                            <?php
                                $bStatus = (string)($t['billingStatus'] ?? 'sandbox');
                                $bStyle = match ($bStatus) {
                                    'active'               => 'background:#f0fdf4;color:#15803d;border:1px solid #86efac;',
                                    'pending_verification' => 'background:#eff6ff;color:#1d4ed8;border:1px solid #93c5fd;',
                                    default                => 'background:#fffbeb;color:#b45309;border:1px solid #fcd34d;',
                                };
                                $bLabel = match ($bStatus) {
                                    'active'               => 'Live Active',
                                    'pending_verification' => 'Payment Pending',
                                    default                => 'Sandbox (Unpaid)',
                                };
                            ?>
                            <tr style="border-top:1px solid var(--border-color);">
                                <td style="padding:0.55rem;">
                                    <strong><?= htmlspecialchars((string)$t['orgName']) ?></strong>
                                    <div style="font-size:0.78rem;color:var(--text-muted);font-family:monospace;">/<?= htmlspecialchars((string)$t['slug']) ?><?= $isSuperAdmin && !empty($t['ownerEmail']) ? (' &bull; ' . htmlspecialchars((string)$t['ownerEmail'])) : '' ?></div>
                                    <?php if (!empty($t['governingDocumentUrl'])): ?>
                                        <div style="margin-top:0.2rem;"><a href="<?= htmlspecialchars((string)$t['governingDocumentUrl']) ?>" target="_blank" rel="noopener" class="admin-doc-link">&#128196; <?= htmlspecialchars((string)($t['governingDocumentName'] ?: $t['governingRule'])) ?></a></div>
                                    <?php endif; ?>
                                </td>
                                <td style="padding:0.55rem;">
                                    <span class="status-pill" style="font-size:0.74rem;padding:0.2rem 0.55rem;<?= $bStyle ?>"><?= $bLabel ?></span>
                                    <?php
                                        $dStatus = (string)($t['designStatus'] ?? 'review');
                                        $dEditable = !empty($t['isDesignEditable']);
                                        $dStyle = $dStatus === 'finalized'
                                            ? 'background:#f0fdf4;color:#15803d;border:1px solid #86efac;'
                                            : ($dEditable
                                                ? 'background:#eff6ff;color:#1d4ed8;border:1px solid #93c5fd;'
                                                : 'background:#fff7ed;color:#c2410c;border:1px solid #fdba74;');
                                        $dLabel = $dStatus === 'finalized'
                                            ? 'Finalized'
                                            : ($dEditable ? 'Review Mode' : 'Deadline Locked');
                                    ?>
                                    <span class="status-pill" style="font-size:0.72rem;padding:0.18rem 0.5rem;margin-left:0.25rem;<?= $dStyle ?>"><?= $dLabel ?></span>
                                    <?php $tMode = (string)($t['electionMode'] ?? 'agm'); ?>
                                    <span class="status-pill" style="font-size:0.72rem;padding:0.18rem 0.5rem;margin-left:0.25rem;background:#f1f5f9;color:#334155;border:1px solid #cbd5e1;"><?= $tMode === 'standalone' ? 'Standalone' : 'AGM' ?></span>
                                </td>
                                <td style="padding:0.55rem;text-align:right;"><?= (int)$t['votersCount'] ?> / <?= (int)$t['ballotsCast'] ?></td>
                                <td style="padding:0.55rem;display:flex;flex-wrap:wrap;gap:0.35rem;">
                                    <a href="<?= htmlspecialchars((string)$t['url']) ?>" target="_blank" rel="noopener" class="btn btn-secondary" style="padding:0.25rem 0.55rem;font-size:0.75rem;">Portal</a>
                                    <a href="<?= htmlspecialchars((string)('/' . $t['slug'] . '/nominations')) ?>" target="_blank" rel="noopener" class="btn btn-secondary" style="padding:0.25rem 0.55rem;font-size:0.75rem;">Committee</a>
                                    <a href="<?= htmlspecialchars((string)$t['resultsUrl']) ?>" target="_blank" rel="noopener" class="btn btn-secondary" style="padding:0.25rem 0.55rem;font-size:0.75rem;">RO</a>
                                    <?php if ($dEditable): ?>
                                        <button type="button" class="btn btn-secondary toggle-doc-upload-btn" data-doc-target="setup-voter-drawer-<?= htmlspecialchars((string)$t['slug']) ?>" style="padding:0.25rem 0.55rem;font-size:0.75rem;">+ Add Voters</button>
                                    <?php elseif ($isSuperAdmin && $dStatus !== 'finalized' && empty($t['pollsClosed']) && (int)$t['ballotsCast'] === 0): ?>
                                        <button type="button" class="btn btn-secondary toggle-doc-upload-btn" data-doc-target="setup-deadline-drawer-<?= htmlspecialchars((string)$t['slug']) ?>" style="padding:0.25rem 0.55rem;font-size:0.75rem;">Adjust Freeze</button>
                                    <?php endif; ?>
                                    <?php if ($dStatus !== 'finalized' && empty($t['pollsClosed'])): ?>
                                        <form method="POST" action="/setup" data-confirm="Confirm design and bake <?= htmlspecialchars((string)$t['orgName']) ?> in stone? Any rehearsal ballots will be cleared and all future edits to voters, candidates, and timings will be permanently locked." style="display:inline;margin:0;">
                                            <input type="hidden" name="csrf_token" value="<?= htmlspecialchars($setupCsrf) ?>">
                                            <input type="hidden" name="setup_action" value="finalize_design">
                                            <input type="hidden" name="slug" value="<?= htmlspecialchars((string)$t['slug']) ?>">
                                            <input type="hidden" name="reset_test_data" value="1">
                                            <button type="submit" class="btn btn-primary" style="padding:0.25rem 0.55rem;font-size:0.75rem;">&#128274; Confirm Design</button>
                                        </form>
                                    <?php endif; ?>
                                    <?php if ($isSuperAdmin): ?>
                                        <a href="<?= htmlspecialchars((string)($t['telemetryUrl'] ?? ('/' . $t['slug'] . '/telemetry'))) ?>" target="_blank" rel="noopener" class="btn btn-secondary" style="padding:0.25rem 0.55rem;font-size:0.75rem;">Telemetry</a>
                                    <?php endif; ?>
                                    <?php if ($bStatus === 'active'): ?>
                                        <a href="/setup?download=dispatch_csv&amp;slug=<?= urlencode((string)$t['slug']) ?>" class="btn btn-primary" style="padding:0.25rem 0.55rem;font-size:0.75rem;">Dispatch CSV</a>
                                        <a href="/setup?download=standalone_zip&amp;slug=<?= urlencode((string)$t['slug']) ?>" class="btn btn-secondary" style="padding:0.25rem 0.55rem;font-size:0.75rem;">ZIP</a>
                                    <?php else: ?>
                                        <span style="font-size:0.74rem;color:var(--text-muted);align-self:center;">CSV/ZIP locked until paid</span>
                                    <?php endif; ?>
                                    <button type="button" class="btn btn-secondary toggle-doc-upload-btn" data-doc-target="setup-doc-drawer-<?= htmlspecialchars((string)$t['slug']) ?>" style="padding:0.25rem 0.55rem;font-size:0.75rem;"><?= !empty($t['governingDocumentUrl']) ? 'Update Rules Doc' : '+ Rules Doc' ?></button>

                                    <?php if ($isSuperAdmin): ?>
                                        <form method="POST" action="/setup" style="display:inline;margin:0;">
                                            <input type="hidden" name="csrf_token" value="<?= htmlspecialchars($setupCsrf) ?>">
                                            <input type="hidden" name="setup_action" value="toggle_billing">
                                            <input type="hidden" name="slug" value="<?= htmlspecialchars((string)$t['slug']) ?>">
                                            <input type="hidden" name="target_status" value="<?= $bStatus === 'active' ? 'sandbox' : 'active' ?>">
                                            <button type="submit" class="btn btn-secondary" style="padding:0.25rem 0.55rem;font-size:0.75rem;"><?= $bStatus === 'active' ? 'Set Sandbox' : 'Activate Live' ?></button>
                                        </form>
                                        <button type="button" class="btn btn-secondary" style="padding:0.25rem 0.55rem;font-size:0.75rem;color:#b91c1c;border-color:#fca5a5;"
                                            data-open-purge-modal="1"
                                            data-purge-slug="<?= htmlspecialchars((string)$t['slug']) ?>"
                                            data-purge-org-name="<?= htmlspecialchars((string)$t['orgName']) ?>"
                                            data-purge-instance-id="<?= htmlspecialchars((string)($t['instanceId'] ?? '')) ?>"
                                            data-purge-action-url="/setup">Purge</button>
                                    <?php endif; ?>
                                    <?php if ($dEditable): ?>
                                    <div id="setup-voter-drawer-<?= htmlspecialchars((string)$t['slug']) ?>" class="admin-doc-drawer" style="width:100%;" hidden>
                                        <form method="POST" action="/setup" class="admin-doc-form">
                                            <input type="hidden" name="csrf_token" value="<?= htmlspecialchars($setupCsrf) ?>">
                                            <input type="hidden" name="setup_action" value="add_voters">
                                            <input type="hidden" name="slug" value="<?= htmlspecialchars((string)$t['slug']) ?>">
                                            <div class="admin-doc-form-row" style="align-items:flex-start;">
                                                <textarea name="voter_csv_text" rows="2" required placeholder="E.G,egmgem@gmail.com,Y&#10;or Name,Email,Phone,Group,Y" style="flex:1;min-width:220px;font-size:0.8rem;" aria-label="Voter rows to add"></textarea>
                                                <button type="submit" class="btn btn-primary admin-btn-xs">Add Voter(s)</button>
                                            </div>
                                        </form>
                                    </div>
                                    <?php endif; ?>
                                    <?php if ($isSuperAdmin && !$dEditable && $dStatus !== 'finalized' && empty($t['pollsClosed']) && (int)$t['ballotsCast'] === 0): ?>
                                    <div id="setup-deadline-drawer-<?= htmlspecialchars((string)$t['slug']) ?>" class="admin-doc-drawer" style="width:100%;" hidden>
                                        <form method="POST" action="/setup" class="admin-doc-form">
                                            <input type="hidden" name="csrf_token" value="<?= htmlspecialchars($setupCsrf) ?>">
                                            <input type="hidden" name="setup_action" value="adjust_deadline">
                                            <input type="hidden" name="slug" value="<?= htmlspecialchars((string)$t['slug']) ?>">
                                            <div class="admin-doc-form-row">
                                                <input type="datetime-local" name="edit_deadline_at" aria-label="New constitutional freeze deadline (leave blank to clear)" title="New Freeze Deadline (leave blank to allow edits until confirmation)">
                                                <input type="datetime-local" name="polls_open_at" aria-label="Optional updated Polls Opening time" title="Optional new Polls Opening time">
                                                <button type="submit" class="btn btn-primary admin-btn-xs">Save Freeze Deadline</button>
                                            </div>
                                        </form>
                                    </div>
                                    <?php endif; ?>
                                    <div id="setup-doc-drawer-<?= htmlspecialchars((string)$t['slug']) ?>" class="admin-doc-drawer" style="width:100%;" hidden>
                                        <form method="POST" action="/setup" enctype="multipart/form-data" class="admin-doc-form">
                                            <input type="hidden" name="csrf_token" value="<?= htmlspecialchars($setupCsrf) ?>">
                                            <input type="hidden" name="setup_action" value="upload_governing_doc">
                                            <input type="hidden" name="slug" value="<?= htmlspecialchars((string)$t['slug']) ?>">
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
            </div>

            <?php $sandboxTenants = array_values(array_filter($existingTenants, static fn($t) => !empty($t['isSandbox']))); ?>
            <?php if (!empty($sandboxTenants)): ?>
                <div style="margin-top:1.5rem;padding-top:1.25rem;border-top:2px solid var(--brand-accent-subtle);">
                    <h4 style="font-family:var(--font-heading);color:var(--brand-primary-dark);margin-bottom:0.4rem;">Submit Proof of Payment to Activate Live Election</h4>
                    <p style="font-size:0.86rem;color:var(--text-secondary);margin-bottom:1rem;">
                        Ready to graduate a Sandbox organization to Live Production? Submit your M-Pesa, Bank Transfer, or Pesalink payment reference (and optional receipt). Once verified by the administrator, official voting, Voter Dispatch CSV, and Standalone ZIP export unlock immediately.
                    </p>
                    <form method="POST" action="/setup" enctype="multipart/form-data">
                        <input type="hidden" name="csrf_token" value="<?= htmlspecialchars($setupCsrf) ?>">
                        <input type="hidden" name="setup_action" value="submit_payment">
                        <div class="wizard-grid-2">
                            <div class="form-field">
                                <label for="pay-tenant">Organization to Activate *</label>
                                <select id="pay-tenant" name="tenant_slug" required>
                                    <?php foreach ($sandboxTenants as $st): ?>
                                        <option value="<?= htmlspecialchars((string)$st['slug']) ?>"><?= htmlspecialchars((string)$st['orgName']) ?> (/<?= htmlspecialchars((string)$st['slug']) ?>)</option>
                                    <?php endforeach; ?>
                                </select>
                            </div>
                            <div class="form-field">
                                <label for="pay-method">Payment Method *</label>
                                <select id="pay-method" name="payment_method" required>
                                    <option value="M-Pesa">M-Pesa</option>
                                    <option value="Bank Transfer / EFT">Bank Transfer / EFT</option>
                                    <option value="Pesalink">Pesalink</option>
                                    <option value="Cheque / Cash">Cheque / Cash</option>
                                    <option value="Other">Other</option>
                                </select>
                            </div>
                            <div class="form-field">
                                <label for="pay-ref">Transaction / M-Pesa Reference Code *</label>
                                <input id="pay-ref" name="transaction_ref" type="text" required placeholder="e.g. SJL8K4M2P9">
                            </div>
                            <div class="form-field">
                                <label for="pay-amount">Amount Paid (KES) *</label>
                                <input id="pay-amount" name="amount_kes" type="text" required placeholder="e.g. KES 35,000">
                            </div>
                            <div class="form-field">
                                <label for="pay-payer">Payer Name / Phone *</label>
                                <input id="pay-payer" name="payer_name" type="text" required value="<?= htmlspecialchars($currentUserName) ?>" placeholder="Name on M-Pesa / Bank receipt">
                            </div>
                            <div class="form-field">
                                <label for="pay-receipt">Receipt Screenshot or PDF (Optional, max 5 MB)</label>
                                <input id="pay-receipt" name="payment_receipt" type="file" accept="image/png,image/jpeg,image/webp,application/pdf">
                            </div>
                        </div>
                        <div class="form-field">
                            <label for="pay-notes">Additional Notes (Optional)</label>
                            <input id="pay-notes" name="payment_notes" type="text" placeholder="Any invoice number or scheduling note">
                        </div>
                        <button type="submit" class="btn btn-primary">Submit Proof of Payment for Verification &rarr;</button>
                    </form>
                </div>
            <?php endif; ?>
        <?php endif; ?>
    </div>

    <?php if ($isSuperAdmin): ?>
    <div class="card card-gold" style="display:flex;flex-wrap:wrap;justify-content:space-between;align-items:center;gap:0.85rem;">
        <div>
            <h3 class="ballot-title" style="margin-bottom:0.25rem;">Platform Oversight &amp; Approvals</h3>
            <p style="font-size:0.88rem;color:var(--text-secondary);margin:0;">
                View all signed-up organizations, search &amp; filter instances, verify proof-of-payment submissions (<strong><?= $pendingPaymentsCount ?> pending</strong>), manage organizer signups (<strong><?= $pendingUsersCount ?> pending</strong>), and export CSV reports on the dedicated Super-Admin Dashboard.
            </p>
        </div>
        <a href="/admin" class="btn btn-primary" style="white-space:nowrap;">Open Super-Admin Dashboard &rarr;</a>
    </div>
    <?= ee_render_purge_confirm_modal($setupCsrf, '/setup', 'setup_action', 'purge_tenant') ?>
    <?php endif; ?>

<?php endif; ?>

<script src="/assets/js/password-toggle.js?v=<?= htmlspecialchars(EE_APP_VERSION) ?>"></script>
<script src="/assets/js/purge-confirm-modal.js?v=<?= htmlspecialchars(EE_APP_VERSION) ?>"></script>
<script src="/assets/js/setup.js?v=<?= htmlspecialchars(EE_APP_VERSION) ?>"></script>
</main>
</body>
</html>
