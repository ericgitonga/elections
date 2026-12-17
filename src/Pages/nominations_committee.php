<?php
/**
 * Electoral Committee-Only Nominations Console (/<slug>/nominations).
 * Strictly restricted to authenticated Electoral Committee / Returning Officer sessions.
 *
 * Features:
 *  - Nomination Period Open / Close control
 *  - Confidential Nominations Register (Chair -> ... -> Exec Comm) with Accept / Decline checkboxes
 *  - Accepted Nominees Passport Photo & Goals Write-Up email requests + CSV checklist
 *  - Folder (webkitdirectory) & ZIP archive upload with automatic nominee matching
 *  - Final Submit button processing accepted online nominations + uploaded folder to auto-populate /nominees & ballot
 *
 * Expected variable from router.php:
 *   \ElectionEngine\TenantConfig $tenant
 */

use ElectionEngine\NominationEngine;
use ElectionEngine\VoteEngine;
use ElectionEngine\Mailer;
use ElectionEngine\ElectionRuleException;

ee_start_session(true);

if (empty($tenant->modules['nominations'])) {
    ee_send_security_headers(true);
    http_response_code(404);
    echo '<!DOCTYPE html><html lang="en"><head><meta charset="UTF-8"><meta name="viewport" content="width=device-width,initial-scale=1.0"><title>Nominations Disabled</title><link rel="stylesheet" href="/assets/css/fonts.css"><link rel="stylesheet" href="/assets/css/style.css"></head><body><main class="main-content" style="max-width:560px;margin:3rem auto;text-align:center;"><div class="card"><h1>Nominations Module Disabled</h1><p style="margin:0.85rem 0;color:#475569;">Nominations are not enabled for this organization.</p><a href="' . htmlspecialchars($tenant->url()) . '" class="btn btn-primary">Return to Portal &rarr;</a></div></main></body></html>';
    exit;
}

$voteEngine = new VoteEngine($tenant);
$nomEngine = new NominationEngine($tenant);
$sessKey = $tenant->sessionKey();
$clientIp = VoteEngine::getTrustedClientIp();
$committeeUrl = $tenant->url('nominations');
$nominateUrl = $tenant->url('nominate');

$now = time();
$lockoutWindow = 900;
$maxPerIpAttempts = 5;
$roIdleTimeout = 1800;
$roAbsoluteTimeout = 14400;

$roLoginCsrfToken = ee_csrf_token($sessKey, 'ro_login_csrf');
$rateLimit = $voteEngine->checkRateLimit('ro_login', $clientIp, $lockoutWindow, $maxPerIpAttempts);
$isLockedOut = !$rateLimit['allowed'];
$remainingLockout = (int)$rateLimit['retry_after'];
$authError = '';

// Enforce RO / Electoral Committee session idle & absolute expiry (scoped to tenant instance)
$wasAuthedBeforeCheck = (bool)ee_session_get($sessKey, 'registrar_authenticated', false);
$isAuthenticated = ee_is_ro_session($sessKey, $roIdleTimeout, $roAbsoluteTimeout);
if ($wasAuthedBeforeCheck && !$isAuthenticated) {
    $authError = 'Your Electoral Committee session expired due to inactivity. Please sign in again.';
}

// POST-only PIN Authentication
if (($_SERVER['REQUEST_METHOD'] ?? '') === 'POST' && array_key_exists('pin', $_POST)) {
    $postedLoginCsrf = is_string($_POST['login_csrf_token'] ?? null) ? $_POST['login_csrf_token'] : '';
    if ($postedLoginCsrf === '' || !hash_equals($roLoginCsrfToken, $postedLoginCsrf)) {
        http_response_code(403);
        $authError = 'Security session expired. Please refresh and enter your PIN again.';
    } elseif (!is_string($_POST['pin'])) {
        http_response_code(400);
        $authError = 'Invalid PIN format.';
    } else {
        $reservation = $voteEngine->reserveAuthAttempt('ro_login', $clientIp, $lockoutWindow, $maxPerIpAttempts);
        if (!$reservation['allowed']) {
            $isLockedOut = true;
            $remainingLockout = (int)$reservation['retry_after'];
            http_response_code(429);
            $authError = sprintf('Security lockout active. Try again in %d minute(s).', max(1, (int)ceil($remainingLockout / 60)));
        } elseif ($tenant->verifyRegistrarPin($_POST['pin'])) {
            $voteEngine->clearAuthFailures('ro_login', $clientIp);
            $isLockedOut = false;
            if (php_sapi_name() !== 'cli' && session_status() === PHP_SESSION_ACTIVE) {
                session_regenerate_id(true);
            }
            ee_session_set($sessKey, 'registrar_authenticated', true);
            ee_session_set($sessKey, 'ro_auth_at', $now);
            ee_session_set($sessKey, 'ro_last_activity', $now);
            ee_session_set($sessKey, 'ro_csrf_token', bin2hex(random_bytes(24)));
            ee_session_set($sessKey, 'ro_login_csrf', bin2hex(random_bytes(24)));
            header('Location: ' . $committeeUrl, true, 303);
            exit;
        } else {
            $remaining = (int)$reservation['remaining'];
            if ($remaining <= 0) {
                $isLockedOut = true;
                http_response_code(429);
                $authError = 'Too many failed attempts. Locked for 15 minutes.';
            } else {
                $authError = sprintf('Invalid Electoral Committee / RO PIN. (%d attempt%s remaining)', $remaining, $remaining === 1 ? '' : 's');
            }
        }
    }
}

$isAuthenticated = ee_is_ro_session($sessKey, $roIdleTimeout, $roAbsoluteTimeout);
$roCsrfToken = ee_csrf_token($sessKey, 'ro_csrf_token');
$isEditable = ($tenant->isDemo || (!$voteEngine->isPollsFormallyClosed() && (!$tenant->isLiveProduction() || !$voteEngine->hasOfficialBallots()) && $tenant->isDesignEditable()));
$canResetNominations = $nomEngine->canResetNominations();

$isAjaxRequest = (
    strtolower((string)($_SERVER['HTTP_X_REQUESTED_WITH'] ?? '')) === 'xmlhttprequest'
    || str_contains(strtolower((string)($_SERVER['HTTP_ACCEPT'] ?? '')), 'application/json')
);
$sendJson = static function (int $statusCode, array $payload): void {
    http_response_code($statusCode);
    header('Content-Type: application/json; charset=utf-8');
    echo json_encode($payload, JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES);
    exit;
};

// Strictly block unauthenticated AJAX or CSV export attempts
if (!$isAuthenticated) {
    if ($isAjaxRequest && ($_SERVER['REQUEST_METHOD'] ?? '') === 'POST') {
        $sendJson(401, ['ok' => false, 'error' => 'Electoral Committee authentication required.']);
    }
    if (isset($_GET['export'])) {
        ee_send_security_headers(true);
        http_response_code(403);
        header('Content-Type: text/plain; charset=utf-8');
        exit('Forbidden: Electoral Committee authentication required.');
    }
}

// Accepted Nominees Checklist CSV Export (Committee Only)
if ($isAuthenticated && isset($_GET['export']) && $_GET['export'] === 'accepted_csv') {
    $reg = $nomEngine->getCommitteeNominationsByPosition();
    header('Content-Type: text/csv; charset=utf-8');
    header('Content-Disposition: attachment; filename="' . preg_replace('/[^a-zA-Z0-9_-]/', '_', $tenant->tenantId) . '_accepted_nominees_' . date('Ymd_His') . '.csv"');
    header('X-Content-Type-Options: nosniff');
    $out = fopen('php://output', 'w');
    $writeRow = static fn(array $cols) => fputcsv($out, array_map([VoteEngine::class, 'sanitizeCsvCell'], $cols), ',', '"', '');
    $writeRow(['Position', 'Nominee Name', 'Member Group', 'Email', 'Online Nominations', 'Photo Ready', 'Write-Up Ready', 'Suggested Photo Filename', 'Suggested Write-Up Filename']);
    foreach ($reg['positions'] as $posBlock) {
        foreach ($posBlock['nominees'] as $nom) {
            if ($nom['status'] !== 'accepted') {
                continue;
            }
            $stem = trim((string)preg_replace('/[^A-Za-z0-9]+/', '_', (string)$nom['member_name']), '_') ?: 'Nominee';
            $writeRow([
                $posBlock['position_title'],
                $nom['member_name'],
                $nom['member_group'],
                $nom['email'],
                (string)$nom['nomination_count'],
                $nom['photo_url'] !== '' ? 'Yes' : 'Pending',
                $nom['writeup_text'] !== '' ? 'Yes' : 'Pending',
                $stem . '.jpg',
                $stem . '.txt',
            ]);
        }
    }
    fclose($out);
    exit;
}

$flashOk = (string)ee_session_get($sessKey, 'nomc_flash_ok', '');
$flashErr = (string)ee_session_get($sessKey, 'nomc_flash_err', '');
$lastUploadReport = ee_session_get($sessKey, 'nomc_upload_report', null);
$lastEmailPreview = ee_session_get($sessKey, 'nomc_email_preview', null);
$lastNoticePreview = ee_session_get($sessKey, 'nomc_notice_preview', null);
ee_session_unset($sessKey, 'nomc_flash_ok', 'nomc_flash_err', 'nomc_upload_report', 'nomc_email_preview', 'nomc_notice_preview');

// Authenticated Electoral Committee POST Actions
if ($isAuthenticated && ($_SERVER['REQUEST_METHOD'] ?? '') === 'POST' && isset($_POST['committee_action'])) {
    $act = is_string($_POST['committee_action']) ? $_POST['committee_action'] : '';
    $postedCsrf = is_string($_POST['csrf_token'] ?? null) ? $_POST['csrf_token'] : '';
    if ($postedCsrf === '' || !hash_equals($roCsrfToken, $postedCsrf)) {
        if ($isAjaxRequest) {
            $sendJson(403, ['ok' => false, 'error' => 'Security token expired. Please refresh and try again.']);
        }
        ee_session_set($sessKey, 'nomc_flash_err', 'Security token expired. Please try again.');
        header('Location: ' . $committeeUrl, true, 303);
        exit;
    }

    $anchor = '';
    try {
        switch ($act) {
            case 'toggle_nominations_open':
                $open = (($_POST['open_state'] ?? '0') === '1');
                $nomEngine->setNominationsOpen($open);
                ee_session_set($sessKey, 'nomc_flash_ok', $open
                    ? 'Nominations period is now OPEN. Members in good standing may submit nominations.'
                    : 'Nominations period is now CLOSED. You may now confirm Accept/Decline responses with each nominee.');
                break;

            case 'set_decision':
                $anchor = '#nominations-register';
                $posId = trim((string)($_POST['position_id'] ?? ''));
                $nomId = (int)($_POST['nominee_voter_id'] ?? 0);
                $status = trim((string)($_POST['decision_status'] ?? 'pending'));
                $consentBasis = trim((string)($_POST['consent_basis'] ?? ''));
                if ($status === 'accepted' && $consentBasis === '') {
                    $consentBasis = 'committee_verified_acceptance';
                }
                $summary = $nomEngine->setNomineeDecision($posId, $nomId, $status, $consentBasis);
                $msg = $status === 'accepted'
                    ? 'Nominee marked Accepted.'
                    : ($status === 'declined' ? 'Nominee marked Declined.' : 'Nominee decision reset to Pending.');
                if ($isAjaxRequest) {
                    $sendJson(200, ['ok' => true, 'status' => $status, 'message' => $msg, 'summary' => $summary]);
                }
                ee_session_set($sessKey, 'nomc_flash_ok', $msg);
                break;

            case 'add_committee_nomination':
                $anchor = '#nominations-register';
                $posId = trim((string)($_POST['position_id'] ?? ''));
                $nomId = (int)($_POST['nominee_voter_id'] ?? 0);
                if ($posId === '' || $nomId <= 0) {
                    throw new \InvalidArgumentException('Please select both a position and a member in good standing.');
                }
                $nomEngine->submitNominationForm(0, [$posId => [$nomId]], 'committee');
                ee_session_set($sessKey, 'nomc_flash_ok', 'Committee / floor nomination recorded on the register.');
                break;

            case 'send_nominee_notice':
                $anchor = '#nominations-register';
                $scope = trim((string)($_POST['notice_scope'] ?? 'single'));
                $targetPos = trim((string)($_POST['position_id'] ?? ''));
                $targetNomId = (int)($_POST['nominee_voter_id'] ?? 0);

                // Acquire tenant lock strictly to validate mutable state and snapshot recipients;
                // never hold exclusive flock across synchronous outbound SMTP/Resend network calls.
                $snapshotNoticeTargetsFn = static function () use ($tenant, $nomEngine, $scope, $targetPos, $targetNomId): array {
                    $activeTenant = $tenant;
                    $activeNom = $nomEngine;
                    if (!$tenant->isDemo && is_file($tenant->tenantDir . '/config.json')) {
                        $reloaded = \ElectionEngine\TenantManager::loadTenant($tenant->tenantId, $tenant->baseUrlPath);
                        if ($reloaded === null) {
                            throw new ElectionRuleException('Target organization portal no longer exists.');
                        }
                        $activeTenant = $reloaded;
                        $activeNom = new NominationEngine($reloaded);
                    }
                    $activeNom->assertNominationsMutable('Nominee notification emails');
                    $reg = $activeNom->getCommitteeNominationsByPosition();

                    $targets = [];
                    foreach ($reg['positions'] as $posBlock) {
                        foreach ($posBlock['nominees'] as $nom) {
                            if ($nom['status'] === 'declined') {
                                continue;
                            }
                            if ($scope === 'single') {
                                if ($posBlock['position_id'] !== $targetPos || (int)$nom['nominee_voter_id'] !== $targetNomId) {
                                    continue;
                                }
                            } else {
                                if ($nom['notified_at'] !== '' || $nom['email'] === '') {
                                    continue;
                                }
                            }
                            $targets[] = [
                                'position_id'    => $posBlock['position_id'],
                                'position_title' => $posBlock['position_title'],
                                'nom'            => $nom,
                            ];
                        }
                    }
                    return [
                        'tenant'  => $activeTenant,
                        'nom'     => $activeNom,
                        'targets' => $targets,
                    ];
                };

                $snapshot = $tenant->isDemo
                    ? $snapshotNoticeTargetsFn()
                    : \ElectionEngine\TenantManager::withTenantLock($tenant->tenantId, $snapshotNoticeTargetsFn);
                /** @var \ElectionEngine\TenantConfig $activeTenant */
                $activeTenant = $snapshot['tenant'];
                /** @var NominationEngine $activeNom */
                $activeNom = $snapshot['nom'];
                $expectedInstanceId = $activeTenant->instanceId;

                $sent = 0;
                $failed = 0;
                $skipped = 0;
                $firstErr = '';
                $preview = null;

                foreach ($snapshot['targets'] as $item) {
                    $nom = $item['nom'];
                    $posId = (string)$item['position_id'];
                    $nomVoterId = (int)$nom['nominee_voter_id'];

                    // Revalidate tenant instance, mutability, live nominee status, AND atomically claim
                    // a send-before-dispatch slot in nominee_dispatch_log (#226 M-04) so concurrent RO clicks cannot double-send.
                    $claimNoticeFn = static function () use ($activeTenant, $activeNom, $expectedInstanceId, $posId, $nomVoterId, $scope): ?array {
                        $curTenant = $activeTenant;
                        $curNom = $activeNom;
                        if (!$activeTenant->isDemo) {
                            if (!is_file($activeTenant->tenantDir . '/config.json')) {
                                return null;
                            }
                            $fresh = \ElectionEngine\TenantManager::loadTenant($activeTenant->tenantId, $activeTenant->baseUrlPath);
                            if ($fresh === null || !hash_equals($expectedInstanceId, $fresh->instanceId)) {
                                return null;
                            }
                            $curTenant = $fresh;
                            $curNom = new NominationEngine($fresh);
                        }
                        try {
                            $curNom->assertNominationsMutable('Nominee notification emails');
                        } catch (\Throwable $e) {
                            return null;
                        }
                        $liveReg = $curNom->getCommitteeNominationsByPosition();
                        foreach ($liveReg['positions'] as $pb) {
                            if ($pb['position_id'] !== $posId) {
                                continue;
                            }
                            foreach ($pb['nominees'] as $ln) {
                                if ((int)$ln['nominee_voter_id'] !== $nomVoterId) {
                                    continue;
                                }
                                if ($ln['status'] === 'declined') {
                                    return null;
                                }
                                if ($scope !== 'single' && $ln['notified_at'] !== '') {
                                    return null;
                                }
                                $skipReason = null;
                                $slotId = $curNom->claimNomineeDispatchSlot(
                                    $posId,
                                    $nomVoterId,
                                    'notice',
                                    (string)($ln['email'] ?? ''),
                                    '',
                                    $scope !== 'single',
                                    $skipReason
                                );
                                if ($slotId === null) {
                                    return null;
                                }
                                return [
                                    'tenant'         => $curTenant,
                                    'position_title' => (string)$pb['position_title'],
                                    'nom'            => $ln,
                                    'slot_id'        => $slotId,
                                ];
                            }
                        }
                        return null;
                    };

                    $liveTarget = $activeTenant->isDemo
                        ? $claimNoticeFn()
                        : \ElectionEngine\TenantManager::withTenantLock($activeTenant->tenantId, $claimNoticeFn);
                    if ($liveTarget === null) {
                        $skipped++;
                        continue;
                    }

                    $slotId = (int)$liveTarget['slot_id'];
                    try {
                        $res = Mailer::sendNomineeNotification(
                            $liveTarget['tenant'],
                            array_merge($liveTarget['nom'], ['position_title' => $liveTarget['position_title']])
                        );
                    } catch (\Throwable $mailErr) {
                        // Thrown transport errors leave delivery uncertain (remote relay may have accepted before socket drop)
                        $res = [
                            'ok'        => false,
                            'status'    => 'unknown_delivery',
                            'transport' => '',
                            'message'   => 'Mail transport interrupted; verify delivery before manually resending.',
                            'preview'   => null,
                        ];
                    }
                    if (is_array($res['preview'] ?? null)) {
                        $preview = array_merge($res['preview'], ['status' => $res['status'], 'transport' => $res['transport']]);
                    }

                    $finalizeNoticeFn = static function () use ($activeTenant, $activeNom, $expectedInstanceId, $posId, $nomVoterId, $slotId, $res): bool {
                        $curNom = $activeNom;
                        if (!$activeTenant->isDemo) {
                            if (!is_file($activeTenant->tenantDir . '/config.json')) {
                                return false;
                            }
                            $fresh = \ElectionEngine\TenantManager::loadTenant($activeTenant->tenantId, $activeTenant->baseUrlPath);
                            if ($fresh === null || !hash_equals($expectedInstanceId, $fresh->instanceId)) {
                                return false;
                            }
                            $curNom = new NominationEngine($fresh);
                        }
                        $finalStatus = (string)($res['status'] ?? ($res['ok'] ? 'sent' : 'failed'));
                        // Never store raw mail messages (which may embed recipient email addresses) in nominee_dispatch_log.note
                        $safeNote = 'result=' . preg_replace('/[^a-z0-9_]+/', '_', strtolower($finalStatus));
                        $curNom->finalizeNomineeDispatchSlot(
                            $slotId,
                            $finalStatus,
                            (string)($res['transport'] ?? ''),
                            $safeNote
                        );
                        if (!empty($res['ok'])) {
                            return $curNom->recordNomineeNotifiedAfterDispatch($posId, $nomVoterId);
                        }
                        return false;
                    };

                    $recorded = $activeTenant->isDemo
                        ? $finalizeNoticeFn()
                        : (bool)\ElectionEngine\TenantManager::withTenantLock($activeTenant->tenantId, $finalizeNoticeFn);

                    if (!empty($res['ok'])) {
                        if ($recorded) {
                            $sent++;
                        } else {
                            $failed++;
                            if ($firstErr === '') {
                                $firstErr = 'Email was delivered, but nomination record was modified or withdrawn before delivery timestamp could be recorded.';
                            }
                        }
                    } else {
                        $failed++;
                        if ($firstErr === '') {
                            $firstErr = (string)($res['message'] ?? 'Email delivery failed.');
                        }
                        if (($res['status'] ?? '') === 'unconfigured' || ($res['status'] ?? '') === 'locked') {
                            break;
                        }
                    }
                }

                if ($preview !== null) {
                    ee_session_set($sessKey, 'nomc_notice_preview', $preview);
                }
                if ($sent > 0 && $failed === 0) {
                    $skipNote = $skipped > 0 ? sprintf(' (%d skipped due to updated status)', $skipped) : '';
                    ee_session_set($sessKey, 'nomc_flash_ok', sprintf('Nomination congratulation & acceptance notice sent to %d nominee%s%s.', $sent, $sent === 1 ? '' : 's', $skipNote));
                } elseif ($sent > 0) {
                    ee_session_set($sessKey, 'nomc_flash_ok', sprintf('Sent %d nomination notice%s (%d failed: %s).', $sent, $sent === 1 ? '' : 's', $failed, $firstErr));
                } else {
                    ee_session_set($sessKey, 'nomc_flash_err', $firstErr !== '' ? $firstErr : 'No eligible nominees needed a nomination notification email.');
                }
                break;

            case 'request_nominee_profile':
                $anchor = '#accepted-nominees';
                $scope = trim((string)($_POST['request_scope'] ?? 'single'));
                $targetPos = trim((string)($_POST['position_id'] ?? ''));
                $targetNomId = (int)($_POST['nominee_voter_id'] ?? 0);

                // Acquire tenant lock strictly to validate mutable state and snapshot recipients;
                // never hold exclusive flock across synchronous outbound SMTP/Resend network calls.
                $snapshotTargetsFn = static function () use ($tenant, $nomEngine, $scope, $targetPos, $targetNomId): array {
                    $activeTenant = $tenant;
                    $activeNom = $nomEngine;
                    if (!$tenant->isDemo && is_file($tenant->tenantDir . '/config.json')) {
                        $reloaded = \ElectionEngine\TenantManager::loadTenant($tenant->tenantId, $tenant->baseUrlPath);
                        if ($reloaded === null) {
                            throw new ElectionRuleException('Target organization portal no longer exists.');
                        }
                        $activeTenant = $reloaded;
                        $activeNom = new NominationEngine($reloaded);
                    }
                    $activeNom->assertNominationsMutable('Nominee profile requests');
                    $reg = $activeNom->getCommitteeNominationsByPosition();

                    $targets = [];
                    foreach ($reg['positions'] as $posBlock) {
                        foreach ($posBlock['nominees'] as $nom) {
                            if ($nom['status'] !== 'accepted') {
                                continue;
                            }
                            if ($scope === 'single') {
                                if ($posBlock['position_id'] !== $targetPos || (int)$nom['nominee_voter_id'] !== $targetNomId) {
                                    continue;
                                }
                            } elseif ($nom['photo_url'] !== '' && $nom['writeup_text'] !== '') {
                                continue;
                            }
                            $targets[] = [
                                'position_id'    => $posBlock['position_id'],
                                'position_title' => $posBlock['position_title'],
                                'nom'            => $nom,
                            ];
                        }
                    }
                    return [
                        'tenant'  => $activeTenant,
                        'nom'     => $activeNom,
                        'targets' => $targets,
                    ];
                };

                $snapshot = $tenant->isDemo
                    ? $snapshotTargetsFn()
                    : \ElectionEngine\TenantManager::withTenantLock($tenant->tenantId, $snapshotTargetsFn);
                /** @var \ElectionEngine\TenantConfig $activeTenant */
                $activeTenant = $snapshot['tenant'];
                /** @var NominationEngine $activeNom */
                $activeNom = $snapshot['nom'];
                $expectedInstanceId = $activeTenant->instanceId;

                $sent = 0;
                $failed = 0;
                $skipped = 0;
                $firstErr = '';
                $preview = null;

                foreach ($snapshot['targets'] as $item) {
                    $nom = $item['nom'];
                    $posId = (string)$item['position_id'];
                    $nomVoterId = (int)$nom['nominee_voter_id'];

                    // Revalidate tenant instance, nomination mutability, live nominee status/contact, AND atomically claim
                    // a send-before-dispatch slot in nominee_dispatch_log (#189 D-11, #226 M-04) so concurrent RO clicks cannot double-send.
                    $claimProfileFn = static function () use ($activeTenant, $activeNom, $expectedInstanceId, $posId, $nomVoterId, $scope): ?array {
                        $curTenant = $activeTenant;
                        $curNom = $activeNom;
                        if (!$activeTenant->isDemo) {
                            if (!is_file($activeTenant->tenantDir . '/config.json')) {
                                return null;
                            }
                            $fresh = \ElectionEngine\TenantManager::loadTenant($activeTenant->tenantId, $activeTenant->baseUrlPath);
                            if ($fresh === null || !hash_equals($expectedInstanceId, $fresh->instanceId)) {
                                return null;
                            }
                            $curTenant = $fresh;
                            $curNom = new NominationEngine($fresh);
                        }
                        try {
                            $curNom->assertNominationsMutable('Nominee profile requests');
                        } catch (\Throwable $e) {
                            return null;
                        }
                        $liveReg = $curNom->getCommitteeNominationsByPosition();
                        foreach ($liveReg['positions'] as $pb) {
                            if ($pb['position_id'] !== $posId) {
                                continue;
                            }
                            foreach ($pb['nominees'] as $ln) {
                                if ((int)$ln['nominee_voter_id'] !== $nomVoterId) {
                                    continue;
                                }
                                if ($ln['status'] !== 'accepted') {
                                    return null;
                                }
                                if ($scope !== 'single' && $ln['photo_url'] !== '' && $ln['writeup_text'] !== '') {
                                    return null;
                                }
                                $skipReason = null;
                                // Bulk profile-request dispatch skips already-requested or in-flight nominees;
                                // single-nominee resend permits deliberate reminders while blocking concurrent in-flight sends.
                                $slotId = $curNom->claimNomineeDispatchSlot(
                                    $posId,
                                    $nomVoterId,
                                    'profile_request',
                                    (string)($ln['email'] ?? ''),
                                    '',
                                    $scope !== 'single',
                                    $skipReason
                                );
                                if ($slotId === null) {
                                    return null;
                                }
                                return [
                                    'tenant'         => $curTenant,
                                    'position_title' => (string)$pb['position_title'],
                                    'nom'            => $ln,
                                    'slot_id'        => $slotId,
                                ];
                            }
                        }
                        return null;
                    };

                    $liveTarget = $activeTenant->isDemo
                        ? $claimProfileFn()
                        : \ElectionEngine\TenantManager::withTenantLock($activeTenant->tenantId, $claimProfileFn);
                    if ($liveTarget === null) {
                        $skipped++;
                        continue;
                    }

                    $slotId = (int)$liveTarget['slot_id'];
                    try {
                        $res = Mailer::sendNomineeProfileRequest(
                            $liveTarget['tenant'],
                            array_merge($liveTarget['nom'], ['position_title' => $liveTarget['position_title']])
                        );
                    } catch (\Throwable $mailErr) {
                        // Thrown transport errors leave delivery uncertain (remote relay may have accepted before socket drop)
                        $res = [
                            'ok'        => false,
                            'status'    => 'unknown_delivery',
                            'transport' => '',
                            'message'   => 'Mail transport interrupted; verify delivery before manually resending.',
                            'preview'   => null,
                        ];
                    }
                    if (is_array($res['preview'] ?? null)) {
                        $preview = array_merge($res['preview'], ['status' => $res['status'], 'transport' => $res['transport']]);
                    }

                    // Acquire exclusive lock directly (no shared-to-exclusive conversion, #189 D-12) and finalize/record delivery
                    // independently of concurrent nomination window freeze/close (#189 D-13, #226 M-04).
                    $finalizeProfileFn = static function () use ($activeTenant, $activeNom, $expectedInstanceId, $posId, $nomVoterId, $slotId, $res): bool {
                        $curNom = $activeNom;
                        if (!$activeTenant->isDemo) {
                            if (!is_file($activeTenant->tenantDir . '/config.json')) {
                                return false;
                            }
                            $fresh = \ElectionEngine\TenantManager::loadTenant($activeTenant->tenantId, $activeTenant->baseUrlPath);
                            if ($fresh === null || !hash_equals($expectedInstanceId, $fresh->instanceId)) {
                                return false;
                            }
                            $curNom = new NominationEngine($fresh);
                        }
                        $finalStatus = (string)($res['status'] ?? ($res['ok'] ? 'sent' : 'failed'));
                        // Never store raw mail messages (which may embed recipient email addresses) in nominee_dispatch_log.note
                        $safeNote = 'result=' . preg_replace('/[^a-z0-9_]+/', '_', strtolower($finalStatus));
                        $curNom->finalizeNomineeDispatchSlot(
                            $slotId,
                            $finalStatus,
                            (string)($res['transport'] ?? ''),
                            $safeNote
                        );
                        if (!empty($res['ok'])) {
                            return $curNom->recordProfileRequestSentAfterDispatch($posId, $nomVoterId);
                        }
                        return false;
                    };

                    $recorded = $activeTenant->isDemo
                        ? $finalizeProfileFn()
                        : (bool)\ElectionEngine\TenantManager::withTenantLock($activeTenant->tenantId, $finalizeProfileFn);

                    if (!empty($res['ok'])) {
                        if ($recorded) {
                            $sent++;
                        } else {
                            $failed++;
                            if ($firstErr === '') {
                                $firstErr = 'Email was delivered, but nomination record was modified or withdrawn before delivery timestamp could be recorded.';
                            }
                        }
                    } else {
                        $failed++;
                        if ($firstErr === '') {
                            $firstErr = (string)($res['message'] ?? 'Email delivery failed.');
                        }
                        if (($res['status'] ?? '') === 'unconfigured' || ($res['status'] ?? '') === 'locked') {
                            break;
                        }
                    }
                }

                if ($preview !== null) {
                    ee_session_set($sessKey, 'nomc_email_preview', $preview);
                }
                if ($sent > 0 && $failed === 0) {
                    $skipNote = $skipped > 0 ? sprintf(' (%d skipped due to updated status)', $skipped) : '';
                    ee_session_set($sessKey, 'nomc_flash_ok', sprintf('Passport photo & goals write-up request sent to %d accepted nominee%s%s.', $sent, $sent === 1 ? '' : 's', $skipNote));
                } elseif ($sent > 0) {
                    ee_session_set($sessKey, 'nomc_flash_ok', sprintf('Sent %d request%s (%d failed: %s).', $sent, $sent === 1 ? '' : 's', $failed, $firstErr));
                } else {
                    ee_session_set($sessKey, 'nomc_flash_err', $firstErr !== '' ? $firstErr : 'No accepted nominees needed a profile request email.');
                }
                break;

            case 'upload_nominee_folder':
                $anchor = '#folder-upload';
                $folderItems = NominationEngine::normalizeUploadedFilesArray($_FILES['nominee_folder_files'] ?? null);
                $zipTmp = null;
                if (
                    isset($_FILES['nominee_bundle_zip'])
                    && is_array($_FILES['nominee_bundle_zip'])
                    && ($_FILES['nominee_bundle_zip']['error'] ?? UPLOAD_ERR_NO_FILE) === UPLOAD_ERR_OK
                ) {
                    $zipTmp = (string)$_FILES['nominee_bundle_zip']['tmp_name'];
                }
                $report = $nomEngine->ingestNomineeFolderUploads($folderItems, $zipTmp);
                ee_session_set($sessKey, 'nomc_upload_report', $report);
                ee_session_set(
                    $sessKey,
                    'nomc_flash_ok',
                    sprintf(
                        'Folder processed: matched %d passport photo%s and %d goals write-up%s to accepted nominees.',
                        $report['matched_photos'],
                        $report['matched_photos'] === 1 ? '' : 's',
                        $report['matched_writeups'],
                        $report['matched_writeups'] === 1 ? '' : 's'
                    )
                );
                break;

            case 'update_nominee_manual':
                $anchor = '#accepted-nominees';
                $posId = trim((string)($_POST['position_id'] ?? ''));
                $nomId = (int)($_POST['nominee_voter_id'] ?? 0);
                $writeup = array_key_exists('writeup_text', $_POST) ? (string)$_POST['writeup_text'] : null;
                $photoTmp = null;
                if (
                    isset($_FILES['nominee_photo'])
                    && is_array($_FILES['nominee_photo'])
                    && ($_FILES['nominee_photo']['error'] ?? UPLOAD_ERR_NO_FILE) === UPLOAD_ERR_OK
                ) {
                    $photoTmp = (string)$_FILES['nominee_photo']['tmp_name'];
                }
                $nomEngine->updateNomineeProfileManual($posId, $nomId, $writeup, $photoTmp);
                ee_session_set($sessKey, 'nomc_flash_ok', 'Accepted nominee photo/write-up updated.');
                break;

            case 'submit_populate_nominees':
                $anchor = '#folder-upload';
                $popRes = $nomEngine->processAndPopulateNomineesList(ee_is_super_admin_session() ? 'Platform Administrator' : 'Electoral Committee');
                $msg = sprintf(
                    'Official Nominees list & ballot auto-populated with %d accepted candidate%s across %d position%s (%d photo%s, %d write-up%s attached).',
                    $popRes['populated_candidates'],
                    $popRes['populated_candidates'] === 1 ? '' : 's',
                    $popRes['populated_positions'],
                    $popRes['populated_positions'] === 1 ? '' : 's',
                    $popRes['photos_attached'],
                    $popRes['photos_attached'] === 1 ? '' : 's',
                    $popRes['writeups_attached'],
                    $popRes['writeups_attached'] === 1 ? '' : 's'
                );
                if (!empty($popRes['cleared_positions'])) {
                    $msg .= ' Stale nomination candidates were cleared from: ' . implode(', ', $popRes['cleared_positions']) . '.';
                }
                if (!empty($popRes['unchanged_positions'])) {
                    $msg .= ' Positions with no accepted nominations yet were left unchanged: ' . implode(', ', $popRes['unchanged_positions']) . '.';
                }
                ee_session_set($sessKey, 'nomc_flash_ok', $msg);
                break;

            case 'reset_nominations':
                $res = $nomEngine->resetNominationsState(ee_is_super_admin_session() ? 'Platform Administrator' : 'Electoral Committee');
                $parts = [
                    sprintf('%d nomination entr%s', $res['cleared_nominations'], $res['cleared_nominations'] === 1 ? 'y' : 'ies'),
                    sprintf('%d nominee decision%s', $res['cleared_decisions'], $res['cleared_decisions'] === 1 ? '' : 's'),
                    sprintf('%d uploaded photo%s', $res['deleted_photos'], $res['deleted_photos'] === 1 ? '' : 's'),
                    sprintf('%d bio%s', $res['cleared_bios'], $res['cleared_bios'] === 1 ? '' : 's'),
                ];
                if (!$tenant->isDemo) {
                    $parts[] = sprintf('%d populated ballot candidate%s', $res['cleared_candidates'], $res['cleared_candidates'] === 1 ? '' : 's');
                }
                ee_session_set(
                    $sessKey,
                    'nomc_flash_ok',
                    'All nominations reset cleanly (removed ' . implode(', ', $parts) . '). Nominations period is now open for fresh testing.'
                );
                break;
        }
    } catch (\Throwable $e) {
        if ($isAjaxRequest) {
            $sendJson(400, ['ok' => false, 'error' => $e->getMessage()]);
        }
        ee_session_set($sessKey, 'nomc_flash_err', $e->getMessage());
    }

    header('Location: ' . $committeeUrl . $anchor, true, 303);
    exit;
}

$nominationsOpen = $nomEngine->isNominationsOpen();
$lastProcessedAt = $nomEngine->getLastProcessedAt();
$register = $isAuthenticated ? $nomEngine->getCommitteeNominationsByPosition() : null;
$goodStanding = $isAuthenticated ? $nomEngine->getGoodStandingMembers(false) : [];
$mailMode = Mailer::transportMode($tenant);

$pageTitle = 'Electoral Committee — Nominations';
$pageSubtitle = 'Electoral Committee Portal';
$showRoHeaderBtn = true;
require EE_ROOT . '/src/Views/layout_top.php';
?>

<nav class="breadcrumb-nav" aria-label="Breadcrumb">
    <ol class="breadcrumb-list">
        <li><a href="<?= htmlspecialchars($tenant->url()) ?>">Home</a></li>
        <li><a href="<?= htmlspecialchars($tenant->url('results')) ?>">Returning Officer</a></li>
        <li aria-current="page">Electoral Committee Nominations</li>
    </ol>
</nav>

<?php if (!$isAuthenticated): ?>
    <div class="card card-gold" style="max-width: 490px; margin: 0 auto;">
        <h2 class="ballot-title" style="text-align: center; margin-bottom: 0.5rem;">Electoral Committee Sign-In</h2>
        <p style="text-align: center; color: var(--text-secondary); font-size: 0.9rem; margin-bottom: 1.25rem; line-height: 1.55;">
            The Nominations Register, Accept/Decline tracker, and Nominee Folder processor are strictly visible only to the Electoral Committee for <strong><?= htmlspecialchars($tenant->orgName) ?></strong>.
        </p>

        <?php if ($tenant->isDemo): ?>
            <div class="alert" style="background: var(--brand-accent-subtle); border: 1px solid var(--brand-accent-border); color: var(--brand-primary-dark); margin-bottom: 1rem;">
                <strong>Demo Committee / RO PIN:</strong> <code>246810</code>
            </div>
        <?php endif; ?>

        <?php if ($authError !== ''): ?>
            <div class="alert alert-error" role="alert" style="margin-bottom: 1rem;"><?= htmlspecialchars($authError) ?></div>
        <?php endif; ?>

        <?php if ($isLockedOut): ?>
            <div class="alert alert-error" role="alert">Lockout active. Try again in <?= max(1, (int)ceil($remainingLockout / 60)) ?> minute(s).</div>
        <?php else: ?>
            <form method="POST" action="<?= htmlspecialchars($committeeUrl) ?>">
                <input type="hidden" name="login_csrf_token" value="<?= htmlspecialchars($roLoginCsrfToken) ?>">
                <div class="form-field">
                    <label for="committee-pin-input">Electoral Committee / Returning Officer PIN</label>
                    <div class="password-input-wrap">
                        <input id="committee-pin-input" name="pin" type="password" required autocomplete="off" placeholder="Enter Committee PIN">
                        <button type="button" class="password-toggle-btn" data-target="committee-pin-input" aria-pressed="false" aria-label="Show password">Show</button>
                    </div>
                </div>
                <button type="submit" class="btn btn-primary" style="width: 100%;">Unlock Electoral Committee Console &rarr;</button>
            </form>
        <?php endif; ?>
        <div style="text-align:center;margin-top:1rem;">
            <a href="<?= htmlspecialchars($nominateUrl) ?>" style="font-size:0.84rem;color:var(--brand-primary);">Looking to submit a member nomination? Open Nomination Form &rarr;</a>
        </div>
    </div>

<?php else: ?>
    <?php
        $summary = $register['summary'];
        $acceptedFlat = [];
        $unnotifiedWithEmailCount = 0;
        foreach ($register['positions'] as $pb) {
            foreach ($pb['nominees'] as $nm) {
                if ($nm['status'] === 'accepted') {
                    $acceptedFlat[] = array_merge($nm, ['position_title' => $pb['position_title']]);
                }
                if ($nm['status'] !== 'declined' && $nm['email'] !== '' && $nm['notified_at'] === '') {
                    $unnotifiedWithEmailCount++;
                }
            }
        }
    ?>

    <?php if ($flashOk !== ''): ?>
        <div class="alert alert-success" style="margin-bottom: 1rem;" role="status"><?= htmlspecialchars($flashOk) ?></div>
    <?php endif; ?>
    <?php if ($flashErr !== ''): ?>
        <div class="alert alert-error" style="margin-bottom: 1rem;" role="alert"><?= htmlspecialchars($flashErr) ?></div>
    <?php endif; ?>

    <!-- Top Command Bar -->
    <div class="card" style="display:flex;flex-wrap:wrap;justify-content:space-between;align-items:center;gap:0.75rem;margin-bottom:1.25rem;">
        <div style="display:flex;flex-wrap:wrap;gap:0.5rem;align-items:center;">
            <span class="status-pill" style="font-size:0.78rem;<?= $nominationsOpen ? 'background:#f0fdf4;color:#15803d;border:1px solid #86efac;' : 'background:#fef2f2;color:#b91c1c;border:1px solid #fecaca;' ?>">
                <?= $nominationsOpen ? '&#128994; Nominations Open' : '&#128274; Nominations Closed' ?>
            </span>
            <a href="<?= htmlspecialchars($nominateUrl) ?>" target="_blank" rel="noopener" class="btn btn-secondary" style="padding:0.4rem 0.8rem;font-size:0.82rem;">&#128221; Open Member Nomination Form</a>
            <a href="<?= htmlspecialchars($tenant->url('nominees')) ?>" target="_blank" rel="noopener" class="btn btn-secondary" style="padding:0.4rem 0.8rem;font-size:0.82rem;">&#128101; View Official Nominees</a>
            <a href="<?= htmlspecialchars($tenant->url('results')) ?>" class="btn btn-primary" style="padding:0.4rem 0.85rem;font-size:0.82rem;">&#9878; Returning Officer Dashboard</a>
        </div>
        <div style="display:flex;flex-wrap:wrap;gap:0.5rem;align-items:center;">
            <?php if ($isEditable): ?>
                <form method="POST" action="<?= htmlspecialchars($committeeUrl) ?>" style="display:inline;margin:0;">
                    <input type="hidden" name="csrf_token" value="<?= htmlspecialchars($roCsrfToken) ?>">
                    <input type="hidden" name="committee_action" value="toggle_nominations_open">
                    <input type="hidden" name="open_state" value="<?= $nominationsOpen ? '0' : '1' ?>">
                    <button type="submit" class="btn <?= $nominationsOpen ? 'btn-primary' : 'btn-secondary' ?>" style="padding:0.42rem 0.85rem;font-size:0.82rem;<?= $nominationsOpen ? 'background:#b45309;border-color:#b45309;' : '' ?>">
                        <?= $nominationsOpen ? '&#128274; Close Nominations Period' : '&#128275; Reopen Nominations Period' ?>
                    </button>
                </form>
            <?php else: ?>
                <span class="status-pill" style="background:#f0fdf4;color:#15803d;border:1px solid #86efac;font-size:0.76rem;">&#128274; Portal Finalized / Locked</span>
            <?php endif; ?>
            <?php if ($canResetNominations): ?>
                <button type="button" id="open-reset-nominations-modal-btn" class="btn btn-secondary" style="padding:0.42rem 0.85rem;font-size:0.82rem;background:#fef2f2;color:#b91c1c;border-color:#fca5a5;" title="Testing period only: clear all nominees, uploaded photos, bios, and populated ballot candidates">
                    &#8635; Reset All Nominations
                </button>
            <?php endif; ?>
        </div>
    </div>

    <!-- KPI Row -->
    <div class="metrics-grid" style="margin-bottom:1.5rem;grid-template-columns:repeat(auto-fit,minmax(135px,1fr));">
        <div class="metric-card">
            <div class="metric-value"><?= (int)$summary['total_entries'] ?></div>
            <div class="metric-label">Nominated Candidates</div>
        </div>
        <div class="metric-card" style="border-left:4px solid var(--success);">
            <div id="nom-kpi-accepted" class="metric-value" style="color:var(--success);"><?= (int)$summary['accepted_count'] ?></div>
            <div class="metric-label">Accepted</div>
        </div>
        <div class="metric-card" style="border-left:4px solid #b91c1c;">
            <div id="nom-kpi-declined" class="metric-value" style="color:#b91c1c;"><?= (int)$summary['declined_count'] ?></div>
            <div class="metric-label">Declined</div>
        </div>
        <div class="metric-card">
            <div id="nom-kpi-pending" class="metric-value"><?= (int)$summary['pending_count'] ?></div>
            <div class="metric-label">Awaiting Response</div>
        </div>
        <div class="metric-card">
            <div class="metric-value"><span id="nom-kpi-photos"><?= (int)$summary['photos_ready_count'] ?></span> / <span id="nom-kpi-writeups"><?= (int)$summary['writeups_ready_count'] ?></span></div>
            <div class="metric-label">Photos / Write-Ups</div>
        </div>
    </div>

    <!-- SECTION 1: Confidential Nominations Register (Accept / Decline Checkboxes) -->
    <section id="nominations-register" class="card card-gold" style="margin-bottom:1.5rem;">
        <div style="display:flex;flex-wrap:wrap;justify-content:space-between;align-items:flex-start;gap:0.75rem;margin-bottom:0.85rem;">
            <div>
                <h2 class="ballot-title" style="margin:0 0 0.2rem;">1. Confidential Nominations Register (Electoral Committee Only)</h2>
                <p style="font-size:0.85rem;color:var(--text-secondary);margin:0;">
                    Positions are listed in ballot order (Chair down to Executive Committee). Email nominees to congratulate them, ask whether they accept or decline, and invite accepting nominees to share their write-up and passport photograph—then check <strong>Accept</strong> or <strong>Decline</strong>.
                </p>
            </div>
            <?php if ($isEditable && $unnotifiedWithEmailCount > 0 && $mailMode !== 'locked_sandbox'): ?>
                <form method="POST" action="<?= htmlspecialchars($committeeUrl) ?>" style="display:inline;margin:0;">
                    <input type="hidden" name="csrf_token" value="<?= htmlspecialchars($roCsrfToken) ?>">
                    <input type="hidden" name="committee_action" value="send_nominee_notice">
                    <input type="hidden" name="notice_scope" value="all_unnotified">
                    <button type="submit" class="btn btn-primary" style="padding:0.35rem 0.8rem;font-size:0.8rem;">&#9993; Email All Unnotified Nominees (<?= $unnotifiedWithEmailCount ?>)</button>
                </form>
            <?php endif; ?>
        </div>

        <?php if (is_array($lastNoticePreview) && !empty($lastNoticePreview['subject'])): ?>
            <div class="card card-gold" style="margin-bottom:1rem;padding:0.9rem;background:#fffdf7;">
                <strong style="font-size:0.88rem;color:var(--brand-primary-dark);">&#9993; Last Nomination Notice Email (<?= htmlspecialchars((string)($lastNoticePreview['status'] ?? '')) ?>)</strong>
                <div style="font-size:0.8rem;color:var(--text-secondary);margin:0.35rem 0 0.5rem;">
                    <strong>To:</strong> <?= htmlspecialchars((string)$lastNoticePreview['member_name']) ?> &lt;<?= htmlspecialchars((string)$lastNoticePreview['to']) ?>&gt; &bull;
                    <strong>Subject:</strong> <?= htmlspecialchars((string)$lastNoticePreview['subject']) ?>
                </div>
                <pre style="margin:0;padding:0.65rem;background:#ffffff;border:1px solid var(--border-color);border-radius:6px;font-size:0.75rem;white-space:pre-wrap;"><?= htmlspecialchars((string)$lastNoticePreview['text']) ?></pre>
            </div>
        <?php endif; ?>

        <?php if ($isEditable): ?>
            <div style="margin-bottom:1.1rem;padding:0.85rem 1rem;background:#f8fafc;border:1px solid var(--border-color);border-radius:var(--radius-sm);">
                <form method="POST" action="<?= htmlspecialchars($committeeUrl) ?>" style="display:flex;flex-wrap:wrap;gap:0.55rem;align-items:flex-end;">
                    <input type="hidden" name="csrf_token" value="<?= htmlspecialchars($roCsrfToken) ?>">
                    <input type="hidden" name="committee_action" value="add_committee_nomination">
                    <div class="form-field" style="margin:0;min-width:190px;">
                        <label for="comm-add-pos" style="font-size:0.78rem;">Record Committee / Floor Nomination (Position)</label>
                        <select id="comm-add-pos" name="position_id" required>
                            <?php foreach ($register['positions'] as $pb): ?>
                                <option value="<?= htmlspecialchars($pb['position_id']) ?>"><?= htmlspecialchars($pb['position_title']) ?></option>
                            <?php endforeach; ?>
                        </select>
                    </div>
                    <div class="form-field nom-member-picker" style="margin:0;flex:1;min-width:220px;">
                        <label for="comm-add-member" style="font-size:0.78rem;">Member in Good Standing</label>
                        <select id="comm-add-member" name="nominee_voter_id" class="nom-native-select" required>
                            <option value="">-- Select member --</option>
                            <?php foreach ($goodStanding as $gm): ?>
                                <option value="<?= (int)$gm['id'] ?>"><?= htmlspecialchars((string)$gm['member_name']) ?></option>
                            <?php endforeach; ?>
                        </select>
                    </div>
                    <button type="submit" class="btn btn-secondary" style="padding:0.48rem 0.85rem;font-size:0.82rem;">+ Add Nomination</button>
                </form>
            </div>
        <?php endif; ?>

        <?php foreach ($register['positions'] as $pIdx => $posBlock): ?>
            <div class="nom-committee-pos-block">
                <div class="nom-committee-pos-header">
                    <strong><?= ($pIdx + 1) . '. ' . htmlspecialchars($posBlock['position_title']) ?></strong>
                    <span style="font-size:0.78rem;color:var(--text-secondary);"><?= (int)$posBlock['seats'] ?> seat<?= (int)$posBlock['seats'] === 1 ? '' : 's' ?> &bull; <?= count($posBlock['nominees']) ?> nominee<?= count($posBlock['nominees']) === 1 ? '' : 's' ?></span>
                </div>
                <?php if (empty($posBlock['nominees'])): ?>
                    <p style="font-size:0.84rem;color:var(--text-muted);margin:0.5rem 0 0.25rem;font-style:italic;">No nominations received for this position yet.</p>
                <?php else: ?>
                    <div style="overflow-x:auto;">
                        <table style="width:100%;border-collapse:collapse;font-size:0.85rem;">
                            <thead>
                                <tr>
                                    <th style="text-align:left;padding:0.45rem;">Candidate</th>
                                    <th style="text-align:center;padding:0.45rem;">Nominations</th>
                                    <th style="text-align:center;padding:0.45rem;">Accept / Decline</th>
                                    <th style="text-align:center;padding:0.45rem;">Outreach</th>
                                    <th style="text-align:right;padding:0.45rem;">Status</th>
                                </tr>
                            </thead>
                            <tbody>
                                <?php foreach ($posBlock['nominees'] as $nom): ?>
                                    <?php
                                        $st = (string)$nom['status'];
                                        $stLabel = $st === 'accepted' ? 'Accepted' : ($st === 'declined' ? 'Declined' : 'Pending');
                                    ?>
                                    <tr class="nom-decision-row" style="border-top:1px solid var(--border-color);">
                                        <td style="padding:0.5rem 0.45rem;">
                                            <strong><?= htmlspecialchars($nom['member_name']) ?></strong>
                                            <?php if ($nom['member_group'] !== '' && $nom['member_group'] !== 'Member'): ?>
                                                <span style="font-size:0.76rem;color:var(--text-muted);"> (<?= htmlspecialchars($nom['member_group']) ?>)</span>
                                            <?php endif; ?>
                                            <?php if ($nom['email'] !== ''): ?>
                                                <div style="font-size:0.74rem;color:var(--text-muted);"><?= htmlspecialchars($nom['email']) ?></div>
                                            <?php endif; ?>
                                        </td>
                                        <td style="padding:0.5rem 0.45rem;text-align:center;font-family:monospace;font-weight:700;">
                                            <?= (int)$nom['nomination_count'] ?>
                                        </td>
                                        <td style="padding:0.5rem 0.45rem;text-align:center;">
                                            <form method="POST" action="<?= htmlspecialchars($committeeUrl) ?>" class="nom-decision-form" style="display:inline-flex;gap:0.85rem;align-items:center;justify-content:center;margin:0;">
                                                <input type="hidden" name="csrf_token" value="<?= htmlspecialchars($roCsrfToken) ?>">
                                                <input type="hidden" name="committee_action" value="set_decision">
                                                <input type="hidden" name="position_id" value="<?= htmlspecialchars($posBlock['position_id']) ?>">
                                                <input type="hidden" name="nominee_voter_id" value="<?= (int)$nom['nominee_voter_id'] ?>">
                                                <input type="hidden" name="decision_status" value="<?= htmlspecialchars($st) ?>">

                                                <label class="nom-check-label nom-check-accept">
                                                    <input type="checkbox" class="nom-decision-checkbox" data-choice="accepted" <?= $st === 'accepted' ? 'checked' : '' ?> <?= $isEditable ? '' : 'disabled' ?>>
                                                    <span>Accept</span>
                                                </label>
                                                <label class="nom-check-label nom-check-decline">
                                                    <input type="checkbox" class="nom-decision-checkbox" data-choice="declined" <?= $st === 'declined' ? 'checked' : '' ?> <?= $isEditable ? '' : 'disabled' ?>>
                                                    <span>Decline</span>
                                                </label>
                                                <noscript>
                                                    <button type="submit" class="btn btn-secondary" style="padding:0.15rem 0.45rem;font-size:0.72rem;">Save</button>
                                                </noscript>
                                            </form>
                                        </td>
                                        <td style="padding:0.5rem 0.45rem;text-align:center;">
                                            <?php if ($nom['email'] === ''): ?>
                                                <span style="font-size:0.74rem;color:var(--text-muted);">No email on file</span>
                                            <?php elseif ($mailMode === 'locked_sandbox'): ?>
                                                <span style="font-size:0.74rem;color:var(--text-muted);">Unlocks when Live</span>
                                            <?php elseif (!$isEditable): ?>
                                                <span style="font-size:0.74rem;color:var(--text-muted);"><?= $nom['notified_at'] !== '' ? 'Notified ' . htmlspecialchars($nom['notified_at']) : 'Locked' ?></span>
                                            <?php else: ?>
                                                <form method="POST" action="<?= htmlspecialchars($committeeUrl) ?>" style="display:inline;margin:0;">
                                                    <input type="hidden" name="csrf_token" value="<?= htmlspecialchars($roCsrfToken) ?>">
                                                    <input type="hidden" name="committee_action" value="send_nominee_notice">
                                                    <input type="hidden" name="notice_scope" value="single">
                                                    <input type="hidden" name="position_id" value="<?= htmlspecialchars($posBlock['position_id']) ?>">
                                                    <input type="hidden" name="nominee_voter_id" value="<?= (int)$nom['nominee_voter_id'] ?>">
                                                    <button type="submit" class="btn btn-secondary nom-notice-btn" style="padding:0.2rem 0.55rem;font-size:0.74rem;" <?= $st === 'declined' ? 'disabled title="Declined nominees are not emailed"' : '' ?>><?= $nom['notified_at'] !== '' ? 'Resend Notice' : '&#9993; Email Nominee' ?></button>
                                                </form>
                                                <?php if ($nom['notified_at'] !== ''): ?>
                                                    <div style="font-size:0.7rem;color:#15803d;margin-top:0.18rem;">Sent <?= htmlspecialchars($nom['notified_at']) ?></div>
                                                <?php endif; ?>
                                            <?php endif; ?>
                                        </td>
                                        <td style="padding:0.5rem 0.45rem;text-align:right;">
                                            <span class="status-pill nom-status-badge nom-status-<?= htmlspecialchars($st) ?>"><?= $stLabel ?></span>
                                        </td>
                                    </tr>
                                <?php endforeach; ?>
                            </tbody>
                        </table>
                    </div>
                <?php endif; ?>
            </div>
        <?php endforeach; ?>
    </section>

    <!-- SECTION 2: Accepted Nominees — Request Passport Photos & Goals Write-Ups -->
    <section id="accepted-nominees" class="card" style="margin-bottom:1.5rem;">
        <div style="display:flex;flex-wrap:wrap;justify-content:space-between;align-items:flex-start;gap:0.75rem;margin-bottom:0.85rem;">
            <div>
                <h2 class="ballot-title" style="margin:0 0 0.2rem;">2. Accepted Nominees &mdash; Passport Photos &amp; Goals Write-Ups</h2>
                <p style="font-size:0.85rem;color:var(--text-secondary);margin:0;">
                    Request each accepted nominee&rsquo;s passport photograph and brief write-up of their goals in office, then save them in one folder for upload below.
                </p>
            </div>
            <?php if (!empty($acceptedFlat)): ?>
                <div style="display:flex;flex-wrap:wrap;gap:0.45rem;">
                    <a href="<?= htmlspecialchars($committeeUrl . '?export=accepted_csv') ?>" class="btn btn-secondary" style="padding:0.35rem 0.75rem;font-size:0.8rem;">&#11015; Accepted Checklist CSV</a>
                    <?php if ($mailMode !== 'locked_sandbox'): ?>
                        <form method="POST" action="<?= htmlspecialchars($committeeUrl) ?>" style="display:inline;margin:0;">
                            <input type="hidden" name="csrf_token" value="<?= htmlspecialchars($roCsrfToken) ?>">
                            <input type="hidden" name="committee_action" value="request_nominee_profile">
                            <input type="hidden" name="request_scope" value="all_accepted">
                            <button type="submit" class="btn btn-primary" style="padding:0.35rem 0.8rem;font-size:0.8rem;">&#9993; Request Photo &amp; Bio From All Accepted</button>
                        </form>
                    <?php endif; ?>
                </div>
            <?php endif; ?>
        </div>

        <?php if (is_array($lastEmailPreview) && !empty($lastEmailPreview['subject'])): ?>
            <div class="card card-gold" style="margin-bottom:1rem;padding:0.9rem;background:#fffdf7;">
                <strong style="font-size:0.88rem;color:var(--brand-primary-dark);">&#9993; Last Nominee Profile Request Email (<?= htmlspecialchars((string)($lastEmailPreview['status'] ?? '')) ?>)</strong>
                <div style="font-size:0.8rem;color:var(--text-secondary);margin:0.35rem 0 0.5rem;">
                    <strong>To:</strong> <?= htmlspecialchars((string)$lastEmailPreview['member_name']) ?> &lt;<?= htmlspecialchars((string)$lastEmailPreview['to']) ?>&gt; &bull;
                    <strong>Subject:</strong> <?= htmlspecialchars((string)$lastEmailPreview['subject']) ?>
                </div>
                <pre style="margin:0;padding:0.65rem;background:#ffffff;border:1px solid var(--border-color);border-radius:6px;font-size:0.75rem;white-space:pre-wrap;"><?= htmlspecialchars((string)$lastEmailPreview['text']) ?></pre>
            </div>
        <?php endif; ?>

        <?php if (empty($acceptedFlat)): ?>
            <p style="font-size:0.86rem;color:var(--text-muted);margin:0;">Check <strong>Accept</strong> next to nominees in Section 1 above to populate the accepted nominees checklist.</p>
        <?php else: ?>
            <div style="overflow-x:auto;">
                <table style="width:100%;border-collapse:collapse;font-size:0.84rem;">
                    <thead>
                        <tr>
                            <th style="text-align:left;padding:0.45rem;">Position</th>
                            <th style="text-align:left;padding:0.45rem;">Accepted Nominee</th>
                            <th style="text-align:left;padding:0.45rem;">Passport Photo</th>
                            <th style="text-align:left;padding:0.45rem;">Goals Write-Up</th>
                            <th style="text-align:right;padding:0.45rem;">Actions</th>
                        </tr>
                    </thead>
                    <tbody>
                        <?php foreach ($acceptedFlat as $idx => $an): ?>
                            <?php $manualId = 'nom-manual-' . $idx; ?>
                            <tr style="border-top:1px solid var(--border-color);">
                                <td style="padding:0.5rem 0.45rem;font-weight:600;color:var(--brand-primary-dark);"><?= htmlspecialchars($an['position_title']) ?></td>
                                <td style="padding:0.5rem 0.45rem;">
                                    <strong><?= htmlspecialchars($an['member_name']) ?></strong>
                                    <?php if ($an['email'] !== ''): ?>
                                        <div style="font-size:0.75rem;color:var(--text-muted);"><?= htmlspecialchars($an['email']) ?></div>
                                    <?php endif; ?>
                                </td>
                                <td style="padding:0.5rem 0.45rem;">
                                    <?php if ($an['photo_url'] !== ''): ?>
                                        <div style="display:flex;align-items:center;gap:0.45rem;">
                                            <img src="<?= htmlspecialchars($an['photo_url']) ?>" alt="<?= htmlspecialchars($an['member_name']) ?>" style="width:36px;height:36px;border-radius:50%;object-fit:cover;border:1px solid var(--border-color);">
                                            <span style="color:#15803d;font-weight:600;font-size:0.78rem;">&#10003; Matched</span>
                                        </div>
                                    <?php else: ?>
                                        <span style="color:var(--text-muted);font-size:0.78rem;">Pending upload</span>
                                    <?php endif; ?>
                                </td>
                                <td style="padding:0.5rem 0.45rem;max-width:260px;">
                                    <?php if ($an['writeup_text'] !== ''): ?>
                                        <span style="color:#15803d;font-weight:600;font-size:0.78rem;">&#10003; Ready</span>
                                        <div style="font-size:0.75rem;color:var(--text-secondary);white-space:nowrap;overflow:hidden;text-overflow:ellipsis;max-width:240px;"><?= htmlspecialchars(mb_substr($an['writeup_text'], 0, 120)) ?></div>
                                    <?php else: ?>
                                        <span style="color:var(--text-muted);font-size:0.78rem;">Pending upload</span>
                                    <?php endif; ?>
                                </td>
                                <td style="padding:0.5rem 0.45rem;text-align:right;white-space:nowrap;">
                                    <?php if ($an['email'] !== '' && $mailMode !== 'locked_sandbox'): ?>
                                        <form method="POST" action="<?= htmlspecialchars($committeeUrl) ?>" style="display:inline;margin:0;">
                                            <input type="hidden" name="csrf_token" value="<?= htmlspecialchars($roCsrfToken) ?>">
                                            <input type="hidden" name="committee_action" value="request_nominee_profile">
                                            <input type="hidden" name="request_scope" value="single">
                                            <input type="hidden" name="position_id" value="<?= htmlspecialchars($an['position_id']) ?>">
                                            <input type="hidden" name="nominee_voter_id" value="<?= (int)$an['nominee_voter_id'] ?>">
                                            <button type="submit" class="btn btn-secondary" style="padding:0.2rem 0.5rem;font-size:0.74rem;"><?= $an['request_sent_at'] !== '' ? 'Resend Request' : 'Request Photo/Bio' ?></button>
                                        </form>
                                    <?php endif; ?>
                                    <?php if ($isEditable): ?>
                                        <button type="button" class="btn btn-secondary nom-manual-toggle-btn" data-target="<?= htmlspecialchars($manualId) ?>" style="padding:0.2rem 0.5rem;font-size:0.74rem;">Manual Edit</button>
                                    <?php endif; ?>
                                </td>
                            </tr>
                            <?php if ($isEditable): ?>
                            <tr id="<?= htmlspecialchars($manualId) ?>" hidden style="background:#f8fafc;">
                                <td colspan="5" style="padding:0.75rem;">
                                    <form method="POST" action="<?= htmlspecialchars($committeeUrl) ?>" enctype="multipart/form-data">
                                        <input type="hidden" name="csrf_token" value="<?= htmlspecialchars($roCsrfToken) ?>">
                                        <input type="hidden" name="committee_action" value="update_nominee_manual">
                                        <input type="hidden" name="position_id" value="<?= htmlspecialchars($an['position_id']) ?>">
                                        <input type="hidden" name="nominee_voter_id" value="<?= (int)$an['nominee_voter_id'] ?>">
                                        <div class="wizard-grid-2" style="gap:0.65rem;">
                                            <div class="form-field" style="margin:0;">
                                                <label style="font-size:0.78rem;">Upload Passport Photo (PNG/JPEG/WebP)</label>
                                                <input type="file" name="nominee_photo" accept="image/png,image/jpeg,image/webp">
                                            </div>
                                            <div class="form-field" style="margin:0;">
                                                <label style="font-size:0.78rem;">Brief Write-Up of Goals in Office</label>
                                                <textarea name="writeup_text" rows="2" placeholder="Candidate's goals in office..."><?= htmlspecialchars($an['writeup_text']) ?></textarea>
                                            </div>
                                        </div>
                                        <div style="display:flex;justify-content:flex-end;margin-top:0.55rem;">
                                            <button type="submit" class="btn btn-primary" style="padding:0.32rem 0.75rem;font-size:0.78rem;">Save Nominee Profile</button>
                                        </div>
                                    </form>
                                </td>
                            </tr>
                            <?php endif; ?>
                        <?php endforeach; ?>
                    </tbody>
                </table>
            </div>
        <?php endif; ?>
    </section>

    <!-- SECTION 3: Upload Nominees Folder & Final Submit to Auto-Populate Official Nominees -->
    <section id="folder-upload" class="card" style="margin-bottom:1.5rem;border-left:4px solid var(--brand-primary);">
        <h2 class="ballot-title" style="margin:0 0 0.3rem;">3. Upload Nominees Folder &amp; Submit to Auto-Populate Nominees List</h2>
        <p style="font-size:0.86rem;color:var(--text-secondary);margin-bottom:1rem;line-height:1.55;">
            Upload the folder containing accepted nominees&rsquo; passport photographs (<code>.jpg</code>, <code>.png</code>, <code>.webp</code>) and goals write-ups (<code>.txt</code>, <code>.md</code>, <code>.docx</code>).
            Files are matched automatically by nominee filename (e.g. <code>Jane_Wanjiku.jpg</code> + <code>Jane_Wanjiku.txt</code>) or per-nominee subfolders (e.g. <code>Jane Wanjiku/photo.jpg</code> + <code>goals.docx</code>).
        </p>

        <?php if (is_array($lastUploadReport)): ?>
            <div class="alert" style="background:#eff6ff;border:1px solid #93c5fd;color:#1e3a8a;margin-bottom:1rem;font-size:0.84rem;">
                <strong>Last Folder Upload Summary:</strong>
                Matched <strong><?= (int)$lastUploadReport['matched_photos'] ?></strong> photo(s) and <strong><?= (int)$lastUploadReport['matched_writeups'] ?></strong> write-up(s).
                <?php if (!empty($lastUploadReport['unmatched_files'])): ?>
                    <div style="margin-top:0.35rem;color:#92400e;"><strong>Unmatched files:</strong> <?= htmlspecialchars(implode(', ', $lastUploadReport['unmatched_files'])) ?></div>
                <?php endif; ?>
                <?php if (!empty($lastUploadReport['errors'])): ?>
                    <div style="margin-top:0.35rem;color:#b91c1c;"><strong>Issues:</strong> <?= htmlspecialchars(implode(' | ', $lastUploadReport['errors'])) ?></div>
                <?php endif; ?>
            </div>
        <?php endif; ?>

        <?php if ($isEditable): ?>
            <form method="POST" action="<?= htmlspecialchars($committeeUrl) ?>" enctype="multipart/form-data" style="padding:1rem;background:#f8fafc;border:1px solid var(--border-color);border-radius:var(--radius-sm);margin-bottom:1.15rem;">
                <input type="hidden" name="csrf_token" value="<?= htmlspecialchars($roCsrfToken) ?>">
                <input type="hidden" name="committee_action" value="upload_nominee_folder">
                <div class="wizard-grid-2" style="gap:0.85rem;">
                    <div class="form-field" style="margin:0;">
                        <label for="nominee-folder-input">Select Nominees Folder (Desktop Browser)</label>
                        <input id="nominee-folder-input" type="file" name="nominee_folder_files[]" webkitdirectory directory multiple>
                        <div id="nominee-folder-count" class="form-help">Pick the local folder containing photos &amp; write-ups.</div>
                    </div>
                    <div class="form-field" style="margin:0;">
                        <label for="nominee-zip-input">Or Upload Zipped Nominees Folder (.zip)</label>
                        <input id="nominee-zip-input" type="file" name="nominee_bundle_zip" accept=".zip,application/zip">
                        <div class="form-help">Works on all browsers &amp; mobile devices (flat or subfolder structure).</div>
                    </div>
                </div>
                <div style="display:flex;justify-content:flex-end;margin-top:0.85rem;">
                    <button type="submit" class="btn btn-secondary" <?= empty($acceptedFlat) ? 'disabled title="Accept at least one nominee first"' : '' ?>>&#128193; Upload &amp; Match Nominees Folder</button>
                </div>
            </form>

            <div style="display:flex;flex-wrap:wrap;justify-content:space-between;align-items:center;gap:0.85rem;padding:1rem;background:#f0fdf4;border:1px solid #86efac;border-radius:var(--radius-sm);">
                <div>
                    <strong style="color:#15803d;font-size:0.95rem;">Ready to Process Online Nominations &amp; Uploaded Folder?</strong>
                    <p style="font-size:0.83rem;color:#166534;margin:0.25rem 0 0;">
                        Pressing <strong>Submit</strong> processes all <strong><?= count($acceptedFlat) ?> accepted nominee<?= count($acceptedFlat) === 1 ? '' : 's' ?></strong> together with their matched passport photos and goals write-ups to auto-populate the official <strong>Meet the Candidates</strong> page and voter ballot.
                        <?php if ($lastProcessedAt !== ''): ?>
                            <br><em>Last processed: <?= htmlspecialchars($lastProcessedAt) ?></em>
                        <?php endif; ?>
                    </p>
                </div>
                <button type="button" id="open-populate-nominees-modal-btn" class="btn btn-primary" style="background:#15803d;border-color:#15803d;min-width:220px;" <?= (empty($acceptedFlat) && !$tenant->hasPopulatedCandidates()) ? 'disabled' : '' ?>>
                    &#10003; <?= empty($acceptedFlat) ? 'Clear Stale Nominees' : 'Submit &amp; Auto-Populate Nominees' ?>
                </button>
            </div>
        <?php else: ?>
            <div class="alert" style="background:#fff7ed;border:1px solid #fdba74;color:#9a3412;margin:0;">
                <strong>Portal Locked:</strong> <?= htmlspecialchars($tenant->designLockReason() ?: 'Nominees list is locked.') ?>
            </div>
        <?php endif; ?>
    </section>

    <?php if ($isEditable && (!empty($acceptedFlat) || $tenant->hasPopulatedCandidates())): ?>
    <div id="populate-nominees-modal" class="modal-overlay" role="dialog" aria-modal="true" aria-labelledby="populate-nominees-title">
        <div class="modal-content">
            <h3 id="populate-nominees-title" class="ballot-title" style="margin-bottom:0.5rem;">Process Nominations &amp; Auto-Populate Nominees List</h3>
            <p style="color:var(--text-secondary);margin-bottom:1rem;line-height:1.55;">
                This will process <strong><?= count($acceptedFlat) ?> accepted nominee<?= count($acceptedFlat) === 1 ? '' : 's' ?></strong> (with <strong><?= (int)$summary['photos_ready_count'] ?></strong> passport photo<?= (int)$summary['photos_ready_count'] === 1 ? '' : 's' ?> and <strong><?= (int)$summary['writeups_ready_count'] ?></strong> write-up<?= (int)$summary['writeups_ready_count'] === 1 ? '' : 's' ?>), close the nominations period, and auto-populate the official <strong>Meet the Candidates</strong> list and ballot. Declined and pending nominees will be excluded.
            </p>
            <div style="display:flex;gap:0.75rem;justify-content:flex-end;">
                <button type="button" id="populate-nominees-modal-cancel" class="btn btn-secondary">Cancel</button>
                <form method="POST" action="<?= htmlspecialchars($committeeUrl) ?>" style="display:inline;margin:0;">
                    <input type="hidden" name="csrf_token" value="<?= htmlspecialchars($roCsrfToken) ?>">
                    <input type="hidden" name="committee_action" value="submit_populate_nominees">
                    <button type="submit" class="btn btn-primary" style="background:#15803d;border-color:#15803d;">Confirm &amp; Submit</button>
                </form>
            </div>
        </div>
    </div>
    <?php endif; ?>

    <?php if ($canResetNominations): ?>
    <div id="reset-nominations-modal" class="modal-overlay" role="dialog" aria-modal="true" aria-labelledby="reset-nominations-title">
        <div class="modal-content">
            <h3 id="reset-nominations-title" class="ballot-title" style="margin-bottom:0.5rem;color:#b91c1c;">Reset All Nominations (Testing Period)</h3>
            <p style="color:var(--text-secondary);margin-bottom:0.85rem;line-height:1.55;">
                This will remove <strong>all nomination entries</strong>, <strong>Accept / Decline decisions</strong>, <strong>uploaded nominee passport photos</strong>, and <strong>goals write-up bios</strong><?= $tenant->isDemo ? '' : ', clear all populated candidates from <strong>Meet the Candidates</strong> and the ballot' ?>, and reopen the nominations period for a clean test run.
            </p>
            <p style="font-size:0.82rem;color:var(--text-muted);margin-bottom:1rem;line-height:1.5;">
                The accredited voter roll, election positions, organization logo, and governing rules remain untouched. This testing-period reset is permanently disabled once the portal is finalized.
            </p>
            <div style="display:flex;gap:0.75rem;justify-content:flex-end;">
                <button type="button" id="reset-nominations-modal-cancel" class="btn btn-secondary">Cancel</button>
                <form method="POST" action="<?= htmlspecialchars($committeeUrl) ?>" style="display:inline;margin:0;">
                    <input type="hidden" name="csrf_token" value="<?= htmlspecialchars($roCsrfToken) ?>">
                    <input type="hidden" name="committee_action" value="reset_nominations">
                    <button type="submit" id="confirm-reset-nominations-btn" class="btn btn-primary" style="background:#b91c1c;border-color:#b91c1c;">Confirm &amp; Reset All Nominations</button>
                </form>
            </div>
        </div>
    </div>
    <?php endif; ?>

    <div id="nom-committee-toast" class="ro-toast" role="status" aria-live="polite" hidden></div>
    <script src="/assets/js/nominations.js?v=<?= htmlspecialchars(EE_APP_VERSION) ?>"></script>
<?php endif; ?>

<script src="/assets/js/password-toggle.js?v=<?= htmlspecialchars(EE_APP_VERSION) ?>"></script>
<?php require EE_ROOT . '/src/Views/layout_bottom.php'; ?>
