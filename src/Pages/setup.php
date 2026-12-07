<?php
/**
 * Platform-Admin-Gated 4-Step Setup & Instantiation Wizard (/setup).
 * Creates isolated live organization tenants under /<org-slug>/ and exports standalone deployment packs.
 */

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

if (ee_session_get('__platform__', 'setup_authenticated', false)) {
    $authAt = (int)ee_session_get('__platform__', 'setup_auth_at', 0);
    $lastAct = (int)ee_session_get('__platform__', 'setup_last_activity', 0);
    if ($authAt <= 0 || ($now - $authAt) > $absTimeout || ($lastAct > 0 && ($now - $lastAct) > $idleTimeout)) {
        ee_session_unset('__platform__', 'setup_authenticated', 'setup_auth_at', 'setup_last_activity', 'setup_csrf');
        $authError = 'Platform Admin session expired due to inactivity. Please sign in again.';
    } else {
        ee_session_set('__platform__', 'setup_last_activity', $now);
    }
}

// POST-only Platform Admin Login
if (($_SERVER['REQUEST_METHOD'] ?? '') === 'POST' && array_key_exists('platform_password', $_POST)) {
    $postedCsrf = (isset($_POST['login_csrf_token']) && is_string($_POST['login_csrf_token'])) ? $_POST['login_csrf_token'] : '';
    if (!$adminConfigured) {
        http_response_code(503);
        $authError = 'Platform Admin credentials are not configured on this server.';
    } elseif ($postedCsrf === '' || !hash_equals($loginCsrf, $postedCsrf)) {
        http_response_code(403);
        $authError = 'Security session expired. Please refresh and try again.';
    } elseif (!is_string($_POST['platform_password'])) {
        http_response_code(400);
        $authError = 'Invalid password format.';
    } else {
        $res = VoteEngine::reservePlatformAuthAttempt('setup_login', $clientIp, $lockoutWindow, $maxAttempts);
        if (!$res['allowed']) {
            $isLockedOut = true;
            $remainingLockout = (int)$res['retry_after'];
            http_response_code(429);
            $authError = sprintf('Too many failed sign-in attempts. Locked for %d minute(s).', max(1, (int)ceil($remainingLockout / 60)));
        } elseif (ee_verify_platform_admin($_POST['platform_password'])) {
            VoteEngine::clearPlatformAuthFailures('setup_login', $clientIp);
            if (php_sapi_name() !== 'cli' && session_status() === PHP_SESSION_ACTIVE) {
                session_regenerate_id(true);
            }
            ee_session_set('__platform__', 'setup_authenticated', true);
            ee_session_set('__platform__', 'setup_auth_at', $now);
            ee_session_set('__platform__', 'setup_last_activity', $now);
            ee_session_set('__platform__', 'setup_csrf', bin2hex(random_bytes(24)));
            ee_session_set('__platform__', 'setup_login_csrf', bin2hex(random_bytes(24)));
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

$isAuthenticated = (bool)ee_session_get('__platform__', 'setup_authenticated', false);
$setupCsrf = ee_csrf_token('__platform__', 'setup_csrf');

$flashSuccess = (string)ee_session_get('__platform__', 'setup_flash_ok', '');
$flashError = (string)ee_session_get('__platform__', 'setup_flash_err', '');
$lastCreated = ee_session_get('__platform__', 'last_created_tenant', null);
ee_session_unset('__platform__', 'setup_flash_ok', 'setup_flash_err');

// Authenticated GET Downloads (Dispatch CSV from session OR Standalone ZIP)
if ($isAuthenticated && isset($_GET['download']) && is_string($_GET['download'])) {
    if ($_GET['download'] === 'dispatch_csv') {
        $dispatchRows = ee_session_get('__platform__', 'last_dispatch_rows', []);
        $dispatchSlug = (string)ee_session_get('__platform__', 'last_dispatch_slug', 'election');
        if (!is_array($dispatchRows) || empty($dispatchRows)) {
            http_response_code(404);
            exit('No dispatch roster is available in the current admin session.');
        }
        header('Content-Type: text/csv; charset=utf-8');
        header('Content-Disposition: attachment; filename="' . preg_replace('/[^a-zA-Z0-9_-]/', '_', $dispatchSlug) . '_voter_dispatch_' . date('Ymd_His') . '.csv"');
        $out = fopen('php://output', 'w');
        $writeRow = static fn(array $c) => fputcsv($out, array_map([VoteEngine::class, 'sanitizeCsvCell'], $c));
        $writeRow(['Member Name', 'Email', 'Telephone', 'Group', 'Voting Eligible', 'Access Code', 'Personal Voting Link']);
        foreach ($dispatchRows as $r) {
            $writeRow([
                $r['member_name'] ?? '',
                $r['email'] ?? '',
                $r['telephone'] ?? '',
                $r['member_group'] ?? '',
                $r['voting_eligible'] ?? '',
                $r['access_code'] ?? '',
                $r['voting_link'] ?? '',
            ]);
        }
        fclose($out);
        exit;
    }

    if ($_GET['download'] === 'standalone_zip' && isset($_GET['slug']) && is_string($_GET['slug'])) {
        $slug = strtolower(trim($_GET['slug']));
        try {
            $zipPath = TenantManager::buildStandaloneExportZip($slug);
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
            ee_session_unset('__platform__', 'setup_authenticated', 'setup_auth_at', 'setup_last_activity', 'setup_csrf', 'last_dispatch_rows', 'last_dispatch_slug', 'last_created_tenant');
            if (php_sapi_name() !== 'cli' && session_status() === PHP_SESSION_ACTIVE) {
                session_regenerate_id(true);
            }
            header('Location: /setup', true, 303);
            exit;
        }

        if ($act === 'purge_tenant') {
            $slug = strtolower(trim((string)($_POST['slug'] ?? '')));
            if (!TenantManager::purgeTenant($slug)) {
                throw new \RuntimeException("Tenant '{$slug}' could not be found or purged.");
            }
            ee_session_set('__platform__', 'setup_flash_ok', "Organization '{$slug}' and all of its election records have been permanently purged.");
            header('Location: /setup', true, 303);
            exit;
        }

        if ($act === 'instantiate_tenant') {
            $slug = strtolower(trim((string)($_POST['tenant_slug'] ?? '')));
            if (!TenantConfig::isValidSlug($slug, false)) {
                throw new \InvalidArgumentException('Please enter a valid URL slug (3–50 lowercase letters, numbers, and hyphens; reserved names are disallowed).');
            }
            $orgName = trim((string)($_POST['org_name'] ?? ''));
            if ($orgName === '') {
                throw new \InvalidArgumentException('Organization Name is required.');
            }
            $shortCode = TenantConfig::sanitizeShortCode((string)($_POST['short_code'] ?? $slug), 'VOTE');
            $tagline = trim((string)($_POST['tagline'] ?? 'Annual General Meeting & Elections')) ?: 'Annual General Meeting & Elections';
            $electionTitle = trim((string)($_POST['election_title'] ?? 'Executive & Committee Elections')) ?: 'Executive & Committee Elections';
            $primaryColor = TenantConfig::sanitizeHexColor($_POST['primary_color'] ?? null, '#1a2b4c');
            $accentColor = TenantConfig::sanitizeHexColor($_POST['accent_color'] ?? null, '#c59b27');
            $timezone = trim((string)($_POST['timezone'] ?? 'Africa/Nairobi')) ?: 'Africa/Nairobi';
            $governingRule = trim((string)($_POST['governing_rule'] ?? 'Society Constitution & Election Bylaws')) ?: 'Society Constitution & Election Bylaws';
            $contactLabel = trim((string)($_POST['contact_label'] ?? 'the Secretariat or Returning Officer')) ?: 'the Secretariat or Returning Officer';
            $regNumber = trim((string)($_POST['registration_number'] ?? ''));
            $privacyLaw = trim((string)($_POST['privacy_law'] ?? 'Kenya Data Protection Act, 2019 (Sections 29 & 32)'));

            // Optional Logo Upload
            $logoUrl = '';
            if (isset($_FILES['org_logo']) && is_array($_FILES['org_logo']) && ($_FILES['org_logo']['error'] ?? UPLOAD_ERR_NO_FILE) === UPLOAD_ERR_OK) {
                $logoUrl = TenantManager::storeSanitizedImage((string)$_FILES['org_logo']['tmp_name'], $slug, 'org_logo');
            }

            // Schedule & Governance
            $pollsOpenRaw = trim((string)($_POST['polls_open_at'] ?? ''));
            $tzObj = new \DateTimeZone($timezone);
            if ($pollsOpenRaw !== '') {
                $dt = new \DateTimeImmutable($pollsOpenRaw, $tzObj);
                $pollsOpenIso = $dt->format('c');
            } else {
                $pollsOpenIso = (new \DateTimeImmutable('+1 hour', $tzObj))->format('c');
            }
            $tallyDelayMin = max(0, min(1440, (int)($_POST['tally_reveal_delay_min'] ?? 30)));
            $statusOverride = trim((string)($_POST['polls_status_override'] ?? ''));

            $quorumPreset = trim((string)($_POST['quorum_preset'] ?? '2/3'));
            $quorumEnabled = ($quorumPreset !== 'none');
            [$qNum, $qDen] = match ($quorumPreset) {
                '1/2'   => [1, 2],
                '1/3'   => [1, 3],
                '1/4'   => [1, 4],
                default => [2, 3],
            };

            $registrarPin = trim((string)($_POST['registrar_pin'] ?? ''));

            // Parse Ballot Builder Positions & Candidates
            $rawPositions = $_POST['positions'] ?? [];
            if (!is_array($rawPositions) || empty($rawPositions)) {
                throw new \InvalidArgumentException('Add at least one election position with candidates.');
            }
            $positions = [];
            foreach ($rawPositions as $pIdx => $pData) {
                if (!is_array($pData)) continue;
                $pTitle = trim((string)($pData['title'] ?? ''));
                if ($pTitle === '') continue;
                $pDesc = trim((string)($pData['description'] ?? ''));
                $pSeats = max(1, (int)($pData['seats'] ?? 1));
                $pMin = max(0, (int)($pData['min'] ?? 1));
                $pMax = max(1, (int)($pData['max'] ?? $pSeats));

                $cands = [];
                $rawCands = $pData['candidates'] ?? [];
                if (is_array($rawCands)) {
                    foreach ($rawCands as $cIdx => $cData) {
                        if (!is_array($cData)) continue;
                        $cName = trim((string)($cData['name'] ?? ''));
                        if ($cName === '') continue;
                        $photoUrl = '';
                        if (
                            isset($_FILES['positions']['error'][$pIdx]['candidates'][$cIdx]['photo'])
                            && $_FILES['positions']['error'][$pIdx]['candidates'][$cIdx]['photo'] === UPLOAD_ERR_OK
                        ) {
                            $tmpPhoto = (string)$_FILES['positions']['tmp_name'][$pIdx]['candidates'][$cIdx]['photo'];
                            $photoUrl = TenantManager::storeSanitizedImage($tmpPhoto, $slug, 'cand_' . $pIdx . '_' . $cIdx);
                        }
                        $cands[] = [
                            'id'        => 'p' . $pIdx . '_c' . $cIdx,
                            'name'      => $cName,
                            'subtitle'  => trim((string)($cData['subtitle'] ?? '')),
                            'manifesto' => trim((string)($cData['manifesto'] ?? '')),
                            'photoUrl'  => $photoUrl,
                        ];
                    }
                }
                if (empty($cands)) {
                    throw new \InvalidArgumentException("Position '{$pTitle}' must include at least one candidate.");
                }
                $positions[] = [
                    'id'            => strtolower(preg_replace('/[^a-z0-9]+/i', '_', $pTitle)),
                    'title'         => $pTitle,
                    'description'   => $pDesc,
                    'seats'         => min($pSeats, count($cands)),
                    'minSelections' => min($pMin, count($cands)),
                    'maxSelections' => min($pMax, count($cands)),
                    'candidates'    => $cands,
                ];
            }

            // Voter Roster CSV (uploaded file takes precedence over pasted textarea)
            $voterCsv = trim((string)($_POST['voter_csv_text'] ?? ''));
            if (isset($_FILES['voter_csv_file']) && is_array($_FILES['voter_csv_file']) && ($_FILES['voter_csv_file']['error'] ?? UPLOAD_ERR_NO_FILE) === UPLOAD_ERR_OK) {
                $uploadedCsv = file_get_contents((string)$_FILES['voter_csv_file']['tmp_name']);
                if (is_string($uploadedCsv) && trim($uploadedCsv) !== '') {
                    $voterCsv = trim($uploadedCsv);
                }
            }
            if ($voterCsv === '') {
                throw new \InvalidArgumentException('Please upload or paste at least one accredited voter row in Step 2.');
            }

            $scheme = ((!empty($_SERVER['HTTPS']) && $_SERVER['HTTPS'] !== 'off') || (($_SERVER['SERVER_PORT'] ?? '') == '443')) ? 'https' : 'http';
            $host = (isset($_SERVER['HTTP_HOST']) && is_string($_SERVER['HTTP_HOST']) && preg_match('/^[a-zA-Z0-9.:-]+$/', $_SERVER['HTTP_HOST']))
                ? $_SERVER['HTTP_HOST']
                : 'elections.ericgitonga.com';
            $portalOrigin = $scheme . '://' . $host;

            $configPayload = [
                'tenantId'     => $slug,
                'isDemo'       => false,
                'organization' => [
                    'name'               => $orgName,
                    'shortCode'          => $shortCode,
                    'tagline'            => $tagline,
                    'electionTitle'      => $electionTitle,
                    'logoUrl'            => $logoUrl,
                    'crestIcon'          => '&#9878;',
                    'primaryColor'       => $primaryColor,
                    'accentColor'        => $accentColor,
                    'timezone'           => $timezone,
                    'contactLabel'       => $contactLabel,
                    'registrationNumber' => $regNumber,
                    'governingRule'      => $governingRule,
                    'privacyLawName'     => $privacyLaw,
                    'footerLinks'        => [],
                ],
                'schedule' => [
                    'pollsOpenAt'             => $pollsOpenIso,
                    'tallyRevealDelaySeconds' => $tallyDelayMin * 60,
                    'statusOverride'          => $statusOverride,
                ],
                'governance' => [
                    'quorumEnabled'     => $quorumEnabled,
                    'quorumNumerator'   => $qNum,
                    'quorumDenominator' => $qDen,
                    'quorumRuleLabel'   => $quorumEnabled ? "{$qNum}/{$qDen} of accredited voting members" : 'Disabled',
                    'allowEarlyVoting'  => !empty($_POST['allow_early_voting']),
                    'enableRunoffs'     => !empty($_POST['enable_runoffs']),
                ],
                'modules' => [
                    'nominees'   => !empty($_POST['mod_nominees']),
                    'register'   => !empty($_POST['mod_register']),
                    'jd'         => !empty($_POST['mod_jd']),
                    'safeguards' => !empty($_POST['mod_safeguards']),
                    'practice'   => !empty($_POST['mod_practice']),
                ],
                'positions' => $positions,
            ];

            $result = TenantManager::instantiateTenant($configPayload, $registrarPin, $voterCsv, $portalOrigin, false);
            $newTenant = $result['tenant'];

            ee_session_set('__platform__', 'last_dispatch_rows', $result['dispatch_rows']);
            ee_session_set('__platform__', 'last_dispatch_slug', $newTenant->tenantId);
            ee_session_set('__platform__', 'last_created_tenant', [
                'slug'          => $newTenant->tenantId,
                'orgName'       => $newTenant->orgName,
                'shortCode'     => $newTenant->shortCode,
                'votersSeeded'  => $result['voters_seeded'],
                'portalUrl'     => $newTenant->url(),
                'practiceUrl'   => $newTenant->url('practice'),
                'resultsUrl'    => $newTenant->url('results'),
                'nomineesUrl'   => $newTenant->url('nominees'),
                'registerUrl'   => $newTenant->url('register'),
            ]);
            ee_session_set('__platform__', 'setup_flash_ok', "Organization '{$newTenant->orgName}' instantiated live at /{$newTenant->tenantId}/ with {$result['voters_seeded']} accredited voters.");
            header('Location: /setup', true, 303);
            exit;
        }
    } catch (\Throwable $e) {
        ee_session_set('__platform__', 'setup_flash_err', $e->getMessage());
        header('Location: /setup', true, 303);
        exit;
    }
}

$existingTenants = $isAuthenticated ? TenantManager::listTenants() : [];
$defaultOpenInput = date('Y-m-d\TH:i', time() + 3600);
?>
<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Setup &amp; Instantiation Wizard &mdash; Societies Elections Platform</title>
    <link rel="stylesheet" href="/assets/css/fonts.css">
    <link rel="stylesheet" href="/assets/css/style.css?v=<?= htmlspecialchars(EE_APP_VERSION) ?>">
</head>
<body>

<header class="site-header">
    <div class="header-container">
        <div class="crest-icon">&#9881;</div>
        <h1 class="site-title">Societies Elections Platform</h1>
        <p class="site-subtitle">Organization Configuration &amp; Instantiation Wizard</p>
        <div class="header-badges">
            <a href="/" class="ro-badge-btn">&larr; Presentation Demo</a>
            <?php if ($isAuthenticated): ?>
                <form method="POST" action="/setup" style="display:inline;margin:0;">
                    <input type="hidden" name="csrf_token" value="<?= htmlspecialchars($setupCsrf) ?>">
                    <input type="hidden" name="setup_action" value="logout">
                    <button type="submit" class="ro-badge-btn" style="cursor:pointer;">Sign Out Admin</button>
                </form>
            <?php endif; ?>
        </div>
    </div>
</header>

<main class="main-content" style="max-width: 920px;">

<?php if (!$isAuthenticated): ?>
    <div class="card card-gold" style="max-width: 500px; margin: 0 auto;">
        <h2 class="ballot-title" style="text-align:center;margin-bottom:0.5rem;">Platform Administrator Sign-In</h2>
        <p style="text-align:center;color:var(--text-secondary);font-size:0.9rem;margin-bottom:1.25rem;">
            Sign in with your Platform Admin password to instantiate new organization voting portals or export standalone packages.
        </p>

        <?php if (!$adminConfigured): ?>
            <div class="alert alert-error">
                <strong>Setup Locked (Fail-Closed):</strong> Provision <code>PLATFORM_ADMIN_HASH</code> inside <code>../elections_secrets.php</code> or server environment variables before using <code>/setup</code>.
            </div>
        <?php else: ?>
            <?php if ($authError !== ''): ?>
                <div class="alert alert-error" role="alert" style="margin-bottom:1rem;"><?= htmlspecialchars($authError) ?></div>
            <?php endif; ?>
            <?php if ($isLockedOut): ?>
                <div class="alert alert-error" role="alert">
                    Lockout active. Try again in <?= max(1, (int)ceil($remainingLockout / 60)) ?> minute(s).
                </div>
            <?php else: ?>
                <form method="POST" action="/setup">
                    <input type="hidden" name="login_csrf_token" value="<?= htmlspecialchars($loginCsrf) ?>">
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
        <?php endif; ?>
    </div>

<?php else: ?>

    <?php if ($flashSuccess !== ''): ?>
        <div class="alert alert-success" style="margin-bottom:1.25rem;"><?= htmlspecialchars($flashSuccess) ?></div>
    <?php endif; ?>
    <?php if ($flashError !== ''): ?>
        <div class="alert alert-error" style="margin-bottom:1.25rem;"><?= htmlspecialchars($flashError) ?></div>
    <?php endif; ?>

    <?php if (is_array($lastCreated)): ?>
        <div class="card card-gold" style="margin-bottom:1.5rem;background:var(--success-bg);border-color:#86efac;">
            <h2 class="ballot-title" style="color:var(--success);margin-bottom:0.4rem;">&#10003; Organization Ready: <?= htmlspecialchars((string)$lastCreated['orgName']) ?></h2>
            <p style="color:var(--text-secondary);margin-bottom:1rem;">
                Instantiated at <code><?= htmlspecialchars((string)$lastCreated['portalUrl']) ?></code> with <strong><?= (int)$lastCreated['votersSeeded'] ?></strong> accredited voter tokens (prefix <code><?= htmlspecialchars((string)$lastCreated['shortCode']) ?>-</code>). Download the Voter Dispatch CSV now—plaintext voter access codes are never persisted on disk.
            </p>
            <div style="display:flex;flex-wrap:wrap;gap:0.55rem;">
                <a href="/setup?download=dispatch_csv" class="btn btn-primary">&#11015; Download Voter Dispatch CSV</a>
                <a href="/setup?download=standalone_zip&amp;slug=<?= urlencode((string)$lastCreated['slug']) ?>" class="btn btn-secondary">&#128230; Export Standalone ZIP</a>
                <a href="<?= htmlspecialchars((string)$lastCreated['portalUrl']) ?>" target="_blank" rel="noopener" class="btn btn-secondary">Open Voter Portal &rarr;</a>
                <a href="<?= htmlspecialchars((string)$lastCreated['practiceUrl']) ?>" target="_blank" rel="noopener" class="btn btn-secondary">Practice Sandbox &rarr;</a>
                <a href="<?= htmlspecialchars((string)$lastCreated['resultsUrl']) ?>" target="_blank" rel="noopener" class="btn btn-secondary">RO Dashboard &rarr;</a>
            </div>
        </div>
    <?php endif; ?>

    <!-- 4-Step Instantiation Wizard -->
    <div class="card card-gold" style="margin-bottom: 1.75rem;">
        <h2 class="ballot-title" style="margin-bottom: 0.35rem;">Instantiate a New Organization Election</h2>
        <p style="color: var(--text-secondary); margin-bottom: 1.25rem; font-size: 0.92rem;">
            Complete all four steps to launch an isolated, custom-branded election portal with its own SQLite database, cryptographic signing key, and Returning Officer dashboard.
        </p>

        <div class="wizard-steps-nav" role="tablist">
            <button type="button" class="wizard-step-tab active" data-step="1">
                <div class="wizard-step-num">Step 1</div>
                <div>Organization Identity</div>
            </button>
            <button type="button" class="wizard-step-tab" data-step="2">
                <div class="wizard-step-num">Step 2</div>
                <div>Voter Rules &amp; Roster</div>
            </button>
            <button type="button" class="wizard-step-tab" data-step="3">
                <div class="wizard-step-num">Step 3</div>
                <div>Ballot Builder</div>
            </button>
            <button type="button" class="wizard-step-tab" data-step="4">
                <div class="wizard-step-num">Step 4</div>
                <div>Review &amp; Instantiate</div>
            </button>
        </div>

        <form id="setup-wizard-form" method="POST" action="/setup" enctype="multipart/form-data">
            <input type="hidden" name="csrf_token" value="<?= htmlspecialchars($setupCsrf) ?>">
            <input type="hidden" name="setup_action" value="instantiate_tenant">

            <!-- STEP 1: Organization Identity & Branding -->
            <div class="wizard-panel active" data-panel="1">
                <div class="wizard-grid-2">
                    <div class="form-field">
                        <label for="org-name">Organization Name *</label>
                        <input id="org-name" name="org_name" type="text" required placeholder="e.g. Alliance Girls Alumni Association">
                    </div>
                    <div class="form-field">
                        <label for="tenant-slug">URL Slug * (elections.ericgitonga.com/&lt;slug&gt;)</label>
                        <input id="tenant-slug" name="tenant_slug" type="text" required pattern="[a-z0-9][a-z0-9-]{1,48}[a-z0-9]" placeholder="e.g. agaa-2027">
                        <div class="form-help">Lowercase letters, digits, hyphens (3–50 chars).</div>
                    </div>
                    <div class="form-field">
                        <label for="short-code">Token / Receipt Short Code *</label>
                        <input id="short-code" name="short_code" type="text" required maxlength="8" placeholder="e.g. AGAA">
                        <div class="form-help">Used as prefix for voter codes (e.g. AGAA-XXXX-XXXX).</div>
                    </div>
                    <div class="form-field">
                        <label for="election-title">Election Title *</label>
                        <input id="election-title" name="election_title" type="text" required value="Annual General Meeting Elections">
                    </div>
                    <div class="form-field">
                        <label for="tagline">Portal Tagline / Subtitle</label>
                        <input id="tagline" name="tagline" type="text" value="Official Electronic Voting Portal">
                    </div>
                    <div class="form-field">
                        <label for="timezone">Timezone</label>
                        <select id="timezone" name="timezone">
                            <option value="Africa/Nairobi" selected>Africa/Nairobi (EAT, UTC+3)</option>
                            <option value="UTC">UTC</option>
                            <option value="Europe/London">Europe/London (GMT/BST)</option>
                            <option value="America/New_York">America/New_York (ET)</option>
                            <option value="Africa/Johannesburg">Africa/Johannesburg (SAST)</option>
                            <option value="Africa/Lagos">Africa/Lagos (WAT)</option>
                        </select>
                    </div>
                    <div class="form-field">
                        <label for="primary-color">Primary Brand Color</label>
                        <input id="primary-color" name="primary_color" type="color" value="#1b4332" style="width:100%;height:42px;cursor:pointer;">
                    </div>
                    <div class="form-field">
                        <label for="accent-color">Accent Brand Color</label>
                        <input id="accent-color" name="accent_color" type="color" value="#d4a017" style="width:100%;height:42px;cursor:pointer;">
                    </div>
                    <div class="form-field">
                        <label for="org-logo">Organization Logo (Optional PNG/JPEG/WebP, max 5 MB)</label>
                        <input id="org-logo" name="org_logo" type="file" accept="image/png,image/jpeg,image/webp">
                    </div>
                    <div class="form-field">
                        <label for="governing-rule">Governing Rule / Bylaw Citation</label>
                        <input id="governing-rule" name="governing_rule" type="text" value="Society Constitution & Election Bylaws">
                    </div>
                    <div class="form-field">
                        <label for="contact-label">Secretariat / Support Contact Label</label>
                        <input id="contact-label" name="contact_label" type="text" value="the Honorary Secretary or Returning Officer">
                    </div>
                    <div class="form-field">
                        <label for="privacy-law">Data Protection Citation</label>
                        <input id="privacy-law" name="privacy_law" type="text" value="Kenya Data Protection Act, 2019 (Sections 29 & 32)">
                    </div>
                </div>

                <div id="brand-preview" class="brand-preview-bar" style="background: #1b4332; border-bottom: 4px solid #d4a017;">
                    <div id="preview-org-title" style="font-family:var(--font-heading);font-size:1.2rem;text-transform:uppercase;">Your Organization Name</div>
                    <div id="preview-org-tagline" style="font-family:var(--font-subheading);font-style:italic;opacity:0.9;color:#f3d26b;">Official Electronic Voting Portal</div>
                </div>

                <div style="display:flex;justify-content:flex-end;margin-top:1.25rem;">
                    <button type="button" class="btn btn-primary wizard-next-btn" data-next="2">Next: Voter Rules &amp; Roster &rarr;</button>
                </div>
            </div>

            <!-- STEP 2: Voter Rules, Schedule & Roster CSV -->
            <div class="wizard-panel" data-panel="2">
                <div class="wizard-grid-2">
                    <div class="form-field">
                        <label for="polls-open-at">Polls Opening Date &amp; Time *</label>
                        <input id="polls-open-at" name="polls_open_at" type="datetime-local" value="<?= htmlspecialchars($defaultOpenInput) ?>">
                    </div>
                    <div class="form-field">
                        <label for="tally-delay">Ballot Box Seal Delay After Opening (Minutes)</label>
                        <input id="tally-delay" name="tally_reveal_delay_min" type="number" min="0" max="1440" value="30">
                        <div class="form-help">Keeps standings sealed for N minutes after polls open (0 = reveal immediately upon closure).</div>
                    </div>
                    <div class="form-field">
                        <label for="quorum-preset">Constitutional Quorum Threshold</label>
                        <select id="quorum-preset" name="quorum_preset">
                            <option value="2/3" selected>Two-Thirds (2/3 &mdash; 66.7%)</option>
                            <option value="1/2">Simple Majority (1/2 &mdash; 50%)</option>
                            <option value="1/3">One-Third (1/3 &mdash; 33.3%)</option>
                            <option value="1/4">One-Quarter (1/4 &mdash; 25%)</option>
                            <option value="none">No Quorum Gate</option>
                        </select>
                    </div>
                    <div class="form-field">
                        <label for="registrar-pin">Returning Officer PIN / Password * (min 6 chars)</label>
                        <div class="password-input-wrap">
                            <input id="registrar-pin" name="registrar_pin" type="password" required minlength="6" autocomplete="new-password" placeholder="Strong PIN or passphrase">
                            <button type="button" class="password-toggle-btn" data-target="registrar-pin" aria-pressed="false" aria-label="Show password">Show</button>
                        </div>
                        <div class="form-help">Stored strictly as a bcrypt hash; never persisted in plaintext.</div>
                    </div>
                    <div class="form-field">
                        <label for="polls-status-override">Initial Poll Activation Mode</label>
                        <select id="polls-status-override" name="polls_status_override">
                            <option value="" selected>Automatic Time-Bar (Opens at Scheduled Time)</option>
                            <option value="open">Open Immediately Upon Instantiation</option>
                        </select>
                    </div>
                    <div class="form-field">
                        <label>Enabled Governance &amp; Portal Modules</label>
                        <div style="display:flex;flex-wrap:wrap;gap:0.75rem;padding-top:0.35rem;font-size:0.86rem;">
                            <label style="display:inline-flex;align-items:center;gap:0.3rem;font-weight:500;"><input type="checkbox" name="allow_early_voting" value="1" checked> Early/Absentee Voting</label>
                            <label style="display:inline-flex;align-items:center;gap:0.3rem;font-weight:500;"><input type="checkbox" name="enable_runoffs" value="1" checked> Tie-Break Run-Offs</label>
                            <label style="display:inline-flex;align-items:center;gap:0.3rem;font-weight:500;"><input type="checkbox" name="mod_nominees" value="1" checked> Candidates Page</label>
                            <label style="display:inline-flex;align-items:center;gap:0.3rem;font-weight:500;"><input type="checkbox" name="mod_register" value="1" checked> Public Register</label>
                            <label style="display:inline-flex;align-items:center;gap:0.3rem;font-weight:500;"><input type="checkbox" name="mod_safeguards" value="1" checked> Safeguards Guide</label>
                            <label style="display:inline-flex;align-items:center;gap:0.3rem;font-weight:500;"><input type="checkbox" name="mod_practice" value="1" checked> Practice Sandbox</label>
                        </div>
                    </div>
                </div>

                <div class="form-field">
                    <label for="voter-csv-file">Upload Accredited Voter Roster CSV (Optional if pasting below)</label>
                    <input id="voter-csv-file" name="voter_csv_file" type="file" accept=".csv,text/csv">
                    <div class="form-help">Columns: <code>Name, Email, Phone, Group, Eligible (Y/N)</code></div>
                </div>

                <div class="form-field">
                    <label for="voter-csv-text">Or Paste Voter Roster CSV *</label>
                    <textarea id="voter-csv-text" name="voter_csv_text" rows="6" placeholder="Name,Email,Phone,Group,Eligible&#10;Jane Wanjiku,jane@example.org,+254700000001,Full Member,Y&#10;Peter Otieno,peter@example.org,+254700000002,Full Member,Y&#10;Grace Njeri,grace@example.org,+254700000003,Associate,N"></textarea>
                    <div id="csv-preview-count" class="form-help">0 voter rows detected.</div>
                </div>

                <div style="display:flex;justify-content:space-between;margin-top:1.25rem;">
                    <button type="button" class="btn btn-secondary wizard-prev-btn" data-prev="1">&larr; Back</button>
                    <button type="button" class="btn btn-primary wizard-next-btn" data-next="3">Next: Ballot Builder &rarr;</button>
                </div>
            </div>

            <!-- STEP 3: Dynamic Ballot Builder -->
            <div class="wizard-panel" data-panel="3">
                <div style="display:flex;justify-content:space-between;align-items:center;flex-wrap:wrap;gap:0.5rem;margin-bottom:1rem;">
                    <div>
                        <h3 style="font-family:var(--font-heading);font-size:1.1rem;color:var(--brand-primary-dark);">Positions &amp; Candidates</h3>
                        <p style="font-size:0.84rem;color:var(--text-secondary);">Add single-seat offices (e.g. Chairperson) or multi-seat slates (e.g. General Committee, pick 1–5).</p>
                    </div>
                    <button type="button" id="add-position-btn" class="btn btn-secondary" style="padding:0.45rem 0.9rem;font-size:0.85rem;">+ Add Position</button>
                </div>

                <div id="positions-builder-container">
                    <!-- Initial Position Card (index 0) -->
                    <div class="builder-position-card" data-pos-idx="0">
                        <div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:0.75rem;">
                            <strong style="color:var(--brand-primary-dark);">Position #1</strong>
                            <button type="button" class="btn btn-secondary remove-position-btn" style="padding:0.2rem 0.55rem;font-size:0.76rem;">Remove</button>
                        </div>
                        <div class="wizard-grid-2">
                            <div class="form-field">
                                <label>Position Title *</label>
                                <input name="positions[0][title]" type="text" required value="Chairperson">
                            </div>
                            <div class="form-field">
                                <label>Description</label>
                                <input name="positions[0][description]" type="text" placeholder="Optional role guidance">
                            </div>
                        </div>
                        <div style="display:grid;grid-template-columns:repeat(3,1fr);gap:0.75rem;">
                            <div class="form-field">
                                <label>Seats to Fill</label>
                                <input name="positions[0][seats]" type="number" min="1" value="1">
                            </div>
                            <div class="form-field">
                                <label>Min Selections (0 = allow abstain)</label>
                                <input name="positions[0][min]" type="number" min="0" value="1">
                            </div>
                            <div class="form-field">
                                <label>Max Selections</label>
                                <input name="positions[0][max]" type="number" min="1" value="1">
                            </div>
                        </div>
                        <div class="candidates-list" data-pos-idx="0">
                            <div class="builder-candidate-row" data-cand-idx="0">
                                <div class="wizard-grid-2">
                                    <div class="form-field" style="margin-bottom:0.5rem;">
                                        <label>Candidate Name *</label>
                                        <input name="positions[0][candidates][0][name]" type="text" required placeholder="e.g. Jane Doe">
                                    </div>
                                    <div class="form-field" style="margin-bottom:0.5rem;">
                                        <label>Portrait Photo (Optional)</label>
                                        <input name="positions[0][candidates][0][photo]" type="file" accept="image/png,image/jpeg,image/webp">
                                    </div>
                                </div>
                                <div class="form-field" style="margin-bottom:0;">
                                    <label>Short Statement / Manifesto</label>
                                    <textarea name="positions[0][candidates][0][manifesto]" rows="2" placeholder="Optional candidate profile"></textarea>
                                </div>
                            </div>
                            <div class="builder-candidate-row" data-cand-idx="1">
                                <div class="wizard-grid-2">
                                    <div class="form-field" style="margin-bottom:0.5rem;">
                                        <label>Candidate Name *</label>
                                        <input name="positions[0][candidates][1][name]" type="text" required placeholder="e.g. John Kamau">
                                    </div>
                                    <div class="form-field" style="margin-bottom:0.5rem;">
                                        <label>Portrait Photo (Optional)</label>
                                        <input name="positions[0][candidates][1][photo]" type="file" accept="image/png,image/jpeg,image/webp">
                                    </div>
                                </div>
                                <div class="form-field" style="margin-bottom:0;">
                                    <label>Short Statement / Manifesto</label>
                                    <textarea name="positions[0][candidates][1][manifesto]" rows="2" placeholder="Optional candidate profile"></textarea>
                                </div>
                            </div>
                        </div>
                        <button type="button" class="btn btn-secondary add-candidate-btn" data-pos-idx="0" style="margin-top:0.75rem;padding:0.35rem 0.75rem;font-size:0.8rem;">+ Add Candidate</button>
                    </div>
                </div>

                <div style="display:flex;justify-content:space-between;margin-top:1.25rem;">
                    <button type="button" class="btn btn-secondary wizard-prev-btn" data-prev="2">&larr; Back</button>
                    <button type="button" class="btn btn-primary wizard-next-btn" data-next="4">Next: Review &amp; Instantiate &rarr;</button>
                </div>
            </div>

            <!-- STEP 4: Review & Instantiate -->
            <div class="wizard-panel" data-panel="4">
                <h3 style="font-family:var(--font-heading);font-size:1.15rem;color:var(--brand-primary-dark);margin-bottom:0.75rem;">Review Configuration Before Instantiating</h3>
                <div id="wizard-review-summary" style="background:var(--brand-accent-subtle);border:1px solid var(--brand-accent-border);border-radius:var(--radius-md);padding:1.25rem;margin-bottom:1.25rem;font-size:0.92rem;line-height:1.7;">
                    Complete steps 1–3 to review your organization configuration.
                </div>

                <div style="display:flex;justify-content:space-between;align-items:center;flex-wrap:wrap;gap:0.75rem;">
                    <button type="button" class="btn btn-secondary wizard-prev-btn" data-prev="3">&larr; Back</button>
                    <button type="submit" class="btn btn-primary" style="min-width:240px;">&#128640; Instantiate Live Election Portal</button>
                </div>
            </div>
        </form>
    </div>

    <!-- Existing Instantiated Organizations -->
    <div class="card">
        <h3 class="ballot-title" style="margin-bottom:0.75rem;">Instantiated Organization Portals (<?= count($existingTenants) ?>)</h3>
        <?php if (empty($existingTenants)): ?>
            <p style="color:var(--text-muted);font-size:0.9rem;">No live client organizations instantiated yet. Use the wizard above to create your first election portal.</p>
        <?php else: ?>
            <div style="overflow-x:auto;">
                <table style="width:100%;border-collapse:collapse;font-size:0.88rem;">
                    <thead>
                        <tr>
                            <th style="text-align:left;padding:0.55rem;">Organization</th>
                            <th style="text-align:left;padding:0.55rem;">Slug</th>
                            <th style="text-align:right;padding:0.55rem;">Positions</th>
                            <th style="text-align:right;padding:0.55rem;">Voters / Cast</th>
                            <th style="text-align:left;padding:0.55rem;">Actions</th>
                        </tr>
                    </thead>
                    <tbody>
                        <?php foreach ($existingTenants as $t): ?>
                            <tr style="border-top:1px solid var(--border-color);">
                                <td style="padding:0.55rem;font-weight:600;">
                                    <span style="display:inline-block;width:10px;height:10px;border-radius:50%;background:<?= htmlspecialchars((string)$t['primaryColor']) ?>;margin-right:0.35rem;"></span>
                                    <?= htmlspecialchars((string)$t['orgName']) ?>
                                </td>
                                <td style="padding:0.55rem;font-family:monospace;">/<?= htmlspecialchars((string)$t['slug']) ?></td>
                                <td style="padding:0.55rem;text-align:right;"><?= (int)$t['positionsCount'] ?> (<?= (int)$t['candidatesCount'] ?> cands)</td>
                                <td style="padding:0.55rem;text-align:right;"><?= (int)$t['votersCount'] ?> / <?= (int)$t['ballotsCast'] ?></td>
                                <td style="padding:0.55rem;display:flex;flex-wrap:wrap;gap:0.35rem;">
                                    <a href="<?= htmlspecialchars((string)$t['url']) ?>" target="_blank" rel="noopener" class="btn btn-secondary" style="padding:0.25rem 0.55rem;font-size:0.76rem;">Portal</a>
                                    <a href="<?= htmlspecialchars((string)$t['resultsUrl']) ?>" target="_blank" rel="noopener" class="btn btn-secondary" style="padding:0.25rem 0.55rem;font-size:0.76rem;">RO</a>
                                    <a href="/setup?download=standalone_zip&amp;slug=<?= urlencode((string)$t['slug']) ?>" class="btn btn-secondary" style="padding:0.25rem 0.55rem;font-size:0.76rem;">ZIP</a>
                                    <form method="POST" action="/setup" data-confirm="Permanently purge all election records and media for <?= htmlspecialchars((string)$t['orgName']) ?>?" style="display:inline;margin:0;">
                                        <input type="hidden" name="csrf_token" value="<?= htmlspecialchars($setupCsrf) ?>">
                                        <input type="hidden" name="setup_action" value="purge_tenant">
                                        <input type="hidden" name="slug" value="<?= htmlspecialchars((string)$t['slug']) ?>">
                                        <button type="submit" class="btn btn-secondary" style="padding:0.25rem 0.55rem;font-size:0.76rem;color:#b91c1c;border-color:#fca5a5;">Purge</button>
                                    </form>
                                </td>
                            </tr>
                        <?php endforeach; ?>
                    </tbody>
                </table>
            </div>
        <?php endif; ?>
    </div>

    <script src="/assets/js/setup.js?v=<?= htmlspecialchars(EE_APP_VERSION) ?>"></script>
<?php endif; ?>

<script src="/assets/js/password-toggle.js?v=<?= htmlspecialchars(EE_APP_VERSION) ?>"></script>
</main>
</body>
</html>
