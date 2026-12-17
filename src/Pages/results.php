<?php
/**
 * Returning Officer & Scrutineer Command Center (Multi-Position, Quorum, Sealed Tally, Tie-Break Run-Offs).
 * Expected variable from router.php:
 *   \ElectionEngine\TenantConfig $tenant
 */

use ElectionEngine\VoteEngine;
use ElectionEngine\NominationEngine;
use ElectionEngine\ElectionRuleException;
use ElectionEngine\TenantManager;
use ElectionEngine\Mailer;
use ElectionEngine\ReportGenerator;

ee_start_session(true);

$engine = new VoteEngine($tenant);
$sessKey = $tenant->sessionKey();
$clientIp = VoteEngine::getTrustedClientIp();
$resultsUrl = $tenant->url('results');

$now = time();
$lockoutWindow = 900;
$maxPerIpAttempts = 5;
$roIdleTimeout = 1800;
$roAbsoluteTimeout = 14400;

$roLoginCsrfToken = ee_csrf_token($sessKey, 'ro_login_csrf');
$rateLimit = $engine->checkRateLimit('ro_login', $clientIp, $lockoutWindow, $maxPerIpAttempts);
$isLockedOut = !$rateLimit['allowed'];
$remainingLockout = (int)$rateLimit['retry_after'];
$authError = (string)ee_session_get($sessKey, 'ro_auth_error', '');
if ($authError !== '') {
    ee_session_unset($sessKey, 'ro_auth_error');
}

// Enforce RO session idle & absolute expiry (scoped to tenant instance)
$wasRoAuthed = (bool)ee_session_get($sessKey, 'registrar_authenticated', false);
$isAuthenticated = ee_is_ro_session($sessKey, $roIdleTimeout, $roAbsoluteTimeout);
if ($wasRoAuthed && !$isAuthenticated) {
    $authError = 'Your Returning Officer session expired due to inactivity. Please sign in again.';
}

// POST-only PIN Authentication
if (($_SERVER['REQUEST_METHOD'] ?? '') === 'POST' && array_key_exists('pin', $_POST)) {
    $postedLoginCsrf = (isset($_POST['login_csrf_token']) && is_string($_POST['login_csrf_token'])) ? $_POST['login_csrf_token'] : '';
    if ($postedLoginCsrf === '' || !hash_equals($roLoginCsrfToken, $postedLoginCsrf)) {
        http_response_code(403);
        $authError = 'Security session expired. Please refresh the page and enter your PIN again.';
    } elseif (!is_string($_POST['pin'])) {
        http_response_code(400);
        $authError = 'Invalid PIN submission format.';
    } else {
        $reservation = $engine->reserveAuthAttempt('ro_login', $clientIp, $lockoutWindow, $maxPerIpAttempts);
        if (!$reservation['allowed']) {
            $isLockedOut = true;
            $remainingLockout = (int)$reservation['retry_after'];
            http_response_code(429);
            $authError = sprintf('Security lockout active due to excessive failed attempts. Try again in %d minute(s).', max(1, (int)ceil($remainingLockout / 60)));
        } elseif ($tenant->verifyRegistrarPin($_POST['pin'])) {
            $engine->clearAuthFailures('ro_login', $clientIp);
            $isLockedOut = false;
            if (php_sapi_name() !== 'cli' && session_status() === PHP_SESSION_ACTIVE) {
                session_regenerate_id(true);
            }
            ee_session_set($sessKey, 'registrar_authenticated', true);
            ee_session_set($sessKey, 'ro_auth_at', $now);
            ee_session_set($sessKey, 'ro_last_activity', $now);
            ee_session_set($sessKey, 'ro_csrf_token', bin2hex(random_bytes(24)));
            ee_session_set($sessKey, 'ro_login_csrf', bin2hex(random_bytes(24)));
            $roLoginCsrfToken = ee_csrf_token($sessKey, 'ro_login_csrf');
        } else {
            $remaining = (int)$reservation['remaining'];
            if ($remaining <= 0) {
                $isLockedOut = true;
                http_response_code(429);
                $authError = 'Too many failed attempts. Returning Officer portal is locked for 15 minutes.';
            } else {
                $authError = sprintf('Invalid Security PIN. (%d attempt%s remaining)', $remaining, $remaining === 1 ? '' : 's');
            }
        }
    }
}

$isAuthenticated = ee_is_ro_session($sessKey, $roIdleTimeout, $roAbsoluteTimeout);
$isSuperAdmin = ee_is_super_admin_session();
$isAgmMode = $tenant->isAgmMode();
$roCsrfToken = ee_csrf_token($sessKey, 'ro_csrf_token');
$isDesignEditable = (!$tenant->isDemo && !$engine->isPollsFormallyClosed() && (!$tenant->isLiveProduction() || !$engine->hasOfficialBallots()) && $tenant->isDesignEditable());
$canResetElection = ($tenant->isDemo || $tenant->isSandbox() || EE_APP_ENV === 'preview' || EE_APP_ENV === 'development');
$nomEngine = !empty($tenant->modules['nominations']) ? new NominationEngine($tenant) : null;
$canResetNominations = ($nomEngine !== null && $nomEngine->canResetNominations());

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

if (!$isAuthenticated && $isAjaxRequest && ($_SERVER['REQUEST_METHOD'] ?? '') === 'POST' && isset($_POST['action'])) {
    $sendJson(401, [
        'ok'              => false,
        'error'           => 'Your Returning Officer session expired. Please sign in again.',
        'session_expired' => true,
    ]);
}

$flashMsg = (string)ee_session_get($sessKey, 'ro_flash_msg', '');
$flashErr = (string)ee_session_get($sessKey, 'ro_flash_err', '');
$lastEmailPreview = ee_session_get($sessKey, 'ro_last_email_preview', null);
ee_session_unset($sessKey, 'ro_flash_msg', 'ro_flash_err', 'ro_last_email_preview');

$portalOrigin = ee_canonical_base_url();

// Handle Authenticated POST Actions
if ($isAuthenticated && ($_SERVER['REQUEST_METHOD'] ?? '') === 'POST' && isset($_POST['action'])) {
    $action = is_string($_POST['action']) ? $_POST['action'] : '';
    $postedCsrf = (isset($_POST['csrf_token']) && is_string($_POST['csrf_token'])) ? $_POST['csrf_token'] : '';
    if ($postedCsrf === '' || !hash_equals($roCsrfToken, $postedCsrf)) {
        if ($isAjaxRequest) {
            $sendJson(403, ['ok' => false, 'error' => 'Security token expired. Please refresh and try again.']);
        }
        ee_session_set($sessKey, 'ro_flash_err', 'Security token expired. Please try that action again.');
        header('Location: ' . $resultsUrl, true, 303);
        exit;
    }

    $redirectAnchor = '';
    $ajaxSuccessMsg = '';
    $ajaxErrorMsg = '';
    $ajaxVoterId = 0;

    try {
        switch ($action) {
            case 'logout':
                ee_session_unset($sessKey, 'registrar_authenticated', 'ro_auth_at', 'ro_last_activity', 'ro_csrf_token');
                if (php_sapi_name() !== 'cli' && session_status() === PHP_SESSION_ACTIVE) {
                    session_regenerate_id(true);
                }
                ee_session_set($sessKey, 'ro_login_csrf', bin2hex(random_bytes(24)));
                break;

            case 'close_polls':
                if (!$engine->setPollsClosed(true, true, $tenant->isDemo || EE_APP_ENV === 'preview')) {
                    throw new \RuntimeException('Unable to persist poll closure right now. Please try again.');
                }
                ee_session_set($sessKey, 'ro_flash_msg', 'Polls formally closed. Winners\' Dashboard, full written report, PDF download, and certified CSV exports are now unlocked.');
                break;

            case 'publish_results':
                $pub = (($_POST['publish_state'] ?? '0') === '1');
                $reqMode = isset($_POST['public_report_mode']) && is_string($_POST['public_report_mode'])
                    ? trim($_POST['public_report_mode'])
                    : null;
                $engine->setResultsPublished($pub, $reqMode);
                $effMode = $engine->getPublicReportMode();
                ee_session_set($sessKey, 'ro_flash_msg', $pub
                    ? ($effMode === 'winners_only'
                        ? 'Official Winners-Only Dashboard is now published to members (candidate vote counts stay hidden from public) at ' . $tenant->url('report') . '.'
                        : 'Official Winners\' Dashboard and full written election report are now published and shareable with members at ' . $tenant->url('report') . '.')
                    : 'Official results report set back to Returning Officer preview only (hidden from public members).');
                break;

            case 'reopen_polls':
                if (!$engine->setPollsClosed(false, false, true)) {
                    throw new \RuntimeException('Unable to reopen polls right now. Please try again.');
                }
                ee_session_set($sessKey, 'ro_flash_msg', 'Polls reopened (available in Demo/Preview mode only).');
                break;

            case 'reset_election':
                if ($tenant->isDemo) {
                    $engine->resetElectionState(true);
                } else {
                    $expectedInst = $tenant->instanceId;
                    TenantManager::withTenantLock($tenant->tenantId, static function () use ($tenant, $expectedInst): void {
                        $fresh = TenantManager::loadTenant($tenant->tenantId, $tenant->baseUrlPath);
                        if ($fresh === null || !hash_equals($expectedInst, $fresh->instanceId)) {
                            throw new ElectionRuleException('This organization instance has changed or been activated; please refresh the dashboard.');
                        }
                        $freshEng = new VoteEngine($fresh);
                        $allowFreshReset = $fresh->isSandbox() || EE_APP_ENV === 'preview' || EE_APP_ENV === 'development' || $fresh->isDesignEditable();
                        $freshEng->resetElectionState($allowFreshReset);
                    });
                }
                ee_session_set(
                    $sessKey,
                    'ro_flash_msg',
                    $isAgmMode
                        ? 'All test votes, turnout, run-offs, and attendance records have been reset cleanly.'
                        : 'All test votes, turnout, and run-offs have been reset cleanly.'
                );
                break;

            case 'reset_nominations':
                if ($nomEngine === null) {
                    throw new ElectionRuleException('Nominations module is not enabled for this organization.');
                }
                $nomReset = $nomEngine->resetNominationsState($isSuperAdmin ? 'Platform Administrator' : 'Returning Officer');
                $nomParts = [
                    sprintf('%d nomination entr%s', $nomReset['cleared_nominations'], $nomReset['cleared_nominations'] === 1 ? 'y' : 'ies'),
                    sprintf('%d nominee decision%s', $nomReset['cleared_decisions'], $nomReset['cleared_decisions'] === 1 ? '' : 's'),
                    sprintf('%d uploaded photo%s', $nomReset['deleted_photos'], $nomReset['deleted_photos'] === 1 ? '' : 's'),
                    sprintf('%d bio%s', $nomReset['cleared_bios'], $nomReset['cleared_bios'] === 1 ? '' : 's'),
                ];
                if (!$tenant->isDemo) {
                    $nomParts[] = sprintf('%d populated ballot candidate%s', $nomReset['cleared_candidates'], $nomReset['cleared_candidates'] === 1 ? '' : 's');
                }
                ee_session_set(
                    $sessKey,
                    'ro_flash_msg',
                    'All nominations reset cleanly (removed ' . implode(', ', $nomParts) . '). Nominations period is now open for fresh testing.'
                );
                break;

            case 'add_voters':
                $redirectAnchor = (string)($_POST['return_anchor'] ?? '#voter-dispatch');
                if (!preg_match('/^#[a-z0-9_-]+$/i', $redirectAnchor)) {
                    $redirectAnchor = '#voter-dispatch';
                }
                $csvInput = trim((string)($_POST['voter_csv_text'] ?? ''));
                if ($csvInput === '') {
                    $singleName = trim((string)($_POST['voter_name'] ?? ''));
                    $singleEmail = trim((string)($_POST['voter_email'] ?? ''));
                    $singlePhone = trim((string)($_POST['voter_phone'] ?? ''));
                    $singleGroup = trim((string)($_POST['voter_group'] ?? 'Member')) ?: 'Member';
                    $singleElig = trim((string)($_POST['voter_eligible'] ?? 'Y')) ?: 'Y';
                    if ($singleName !== '') {
                        $buf = fopen('php://temp', 'r+');
                        fputcsv($buf, [$singleName, $singleEmail, $singlePhone, $singleGroup, $singleElig], ',', '"', '');
                        rewind($buf);
                        $csvInput = trim((string)stream_get_contents($buf));
                        fclose($buf);
                    }
                }
                $addedRes = TenantManager::addVotersToTenant($tenant->tenantId, $csvInput, $portalOrigin, $tenant->instanceId);
                $addedMsg = sprintf(
                    'Added %d accredited voter%s (total roll: %d). Existing voter access codes were unchanged.',
                    $addedRes['added'],
                    $addedRes['added'] === 1 ? '' : 's',
                    $addedRes['voters_total']
                );
                if ($addedRes['skipped'] > 0) {
                    $addedMsg .= sprintf(' (%d duplicate%s skipped.)', $addedRes['skipped'], $addedRes['skipped'] === 1 ? '' : 's');
                }
                ee_session_set($sessKey, 'ro_flash_msg', $addedMsg);
                break;

            case 'remove_voter':
                $redirectAnchor = '#portal-review';
                $targetId = (int)($_POST['voter_id'] ?? 0);
                $remRes = TenantManager::removeVoterFromTenant($tenant->tenantId, $targetId, $tenant->instanceId);
                ee_session_set(
                    $sessKey,
                    'ro_flash_msg',
                    sprintf('Removed "%s" from the accredited voter roll (remaining voters: %d).', $remRes['removed_name'], $remRes['voters_total'])
                );
                break;

            case 'update_timings':
                $redirectAnchor = '#portal-review';
                TenantManager::updateTenantTimingsAndRules($tenant->tenantId, [
                    'org_name'               => (string)($_POST['org_name'] ?? ''),
                    'election_title'         => (string)($_POST['election_title'] ?? ''),
                    'governing_rule'         => (string)($_POST['governing_rule'] ?? ''),
                    'timezone'               => (string)($_POST['timezone'] ?? $tenant->timezone),
                    'polls_open_at'            => (string)($_POST['polls_open_at'] ?? ''),
                    'voting_window_hours'      => (string)($_POST['voting_window_hours'] ?? ''),
                    'polls_close_at'           => (string)($_POST['polls_close_at'] ?? ''),
                    'tally_reveal_delay_min'   => (string)($_POST['tally_reveal_delay_min'] ?? ''),
                    'polls_status_override'    => (string)($_POST['polls_status_override'] ?? ''),
                    'edit_deadline_at'         => (string)($_POST['edit_deadline_at'] ?? ''),
                    'edit_deadline_note'       => (string)($_POST['edit_deadline_note'] ?? ''),
                    'quorum_preset'            => (string)($_POST['quorum_preset'] ?? ''),
                    'public_report_mode'       => (string)($_POST['public_report_mode'] ?? ''),
                    'allow_early_voting'       => !empty($_POST['allow_early_voting']),
                    'enable_runoffs'           => !empty($_POST['enable_runoffs']),
                    'allow_self_nomination'    => !empty($_POST['allow_self_nomination']),
                    'guide_nominations_window' => (string)($_POST['guide_nominations_window'] ?? ''),
                    'guide_custom_notices'     => (string)($_POST['guide_custom_notices'] ?? ''),
                    'guide_support_contact'    => (string)($_POST['guide_support_contact'] ?? ''),
                ], $tenant->instanceId);
                ee_session_set($sessKey, 'ro_flash_msg', 'Election timings, schedule, and constitutional modification deadline updated.');
                break;

            case 'update_candidates':
                $redirectAnchor = '#portal-review';
                $rawPositions = isset($_POST['positions']) && is_array($_POST['positions']) ? $_POST['positions'] : [];
                $posFiles = isset($_FILES['positions']) && is_array($_FILES['positions']) ? $_FILES['positions'] : [];
                TenantManager::updateTenantPositionsAndCandidates($tenant->tenantId, $rawPositions, $posFiles, $tenant->instanceId);
                ee_session_set($sessKey, 'ro_flash_msg', 'Ballot positions and candidates updated successfully.');
                break;

            case 'finalize_design':
                $redirectAnchor = '#portal-review';
                $resetTest = !isset($_POST['reset_test_data']) || $_POST['reset_test_data'] !== '0';
                $actor = $isSuperAdmin ? 'Platform Administrator' : 'Returning Officer';
                TenantManager::finalizeTenantDesign($tenant->tenantId, $actor, $resetTest, $tenant->instanceId);
                ee_session_set(
                    $sessKey,
                    'ro_flash_msg',
                    $resetTest
                        ? 'Portal design formally confirmed and baked in stone! Rehearsal ballots and counts were reset cleanly, and all pre-election edits are now permanently locked.'
                        : 'Portal design formally confirmed and baked in stone! All pre-election edits are now permanently locked.'
                );
                break;

            case 'set_attendance':
                $voterId = (int)($_POST['voter_id'] ?? 0);
                $ajaxVoterId = $voterId;
                $redirectAnchor = $voterId > 0 ? ('#voter-row-' . $voterId) : '';
                $status = is_string($_POST['status'] ?? null) ? $_POST['status'] : '';
                $proxyHolder = is_string($_POST['proxy_holder'] ?? null) ? $_POST['proxy_holder'] : null;
                if (!$engine->setAttendanceStatus($voterId, $status, $proxyHolder)) {
                    $ajaxErrorMsg = 'Unable to update member attendance right now (invalid status or database write failed).';
                    if (!$isAjaxRequest) {
                        ee_session_set($sessKey, 'ro_flash_err', $ajaxErrorMsg);
                    }
                    break;
                }
                $ajaxSuccessMsg = 'Member attendance updated.';
                if (!$isAjaxRequest) {
                    ee_session_set($sessKey, 'ro_flash_msg', $ajaxSuccessMsg);
                }
                break;

            case 'toggle_early_vote':
                $voterId = (int)($_POST['voter_id'] ?? 0);
                $ajaxVoterId = $voterId;
                $redirectAnchor = $voterId > 0 ? ('#voter-row-' . $voterId) : '';
                $allow = (($_POST['allow'] ?? '0') === '1');
                if ($engine->setEarlyVoteAllowed($voterId, $allow)) {
                    $ajaxSuccessMsg = $allow
                        ? ($isAgmMode ? 'Early / absentee voting unlocked for member.' : 'Early voting unlocked for member.')
                        : 'Early voting access revoked.';
                    if (!$isAjaxRequest) {
                        ee_session_set($sessKey, 'ro_flash_msg', $ajaxSuccessMsg);
                    }
                } else {
                    $ajaxErrorMsg = 'Unable to update early voting permission (member may have already voted or polls are closed).';
                    if (!$isAjaxRequest) {
                        ee_session_set($sessKey, 'ro_flash_err', $ajaxErrorMsg);
                    }
                }
                break;

            case 'launch_runoff':
                $posId = is_string($_POST['position_id'] ?? null) ? $_POST['position_id'] : null;
                $launched = $engine->launchRunoffFromTie($posId);
                ee_session_set($sessKey, 'ro_flash_msg', sprintf(
                    'Tie-Break Run-Off Round %d opened for %s (%d seat%s).',
                    $launched['round_number'],
                    $launched['position_title'],
                    $launched['seats_to_fill'],
                    $launched['seats_to_fill'] === 1 ? '' : 's'
                ));
                break;

            case 'close_runoff':
                $roundId = (int)($_POST['round_id'] ?? 0);
                if (!$engine->closeRunoffRound($roundId)) {
                    throw new \RuntimeException('Unable to close the specified tie-break run-off round (it may already be closed).');
                }
                ee_session_set($sessKey, 'ro_flash_msg', 'Tie-break run-off round formally closed. Results are now unlocked.');
                break;

            case 'send_voter_email':
                $redirectAnchor = '#voter-dispatch';
                if ($tenant->isSandbox()) {
                    throw new ElectionRuleException('Voter email dispatch is locked while this organization is in Unpaid Sandbox mode. Activate the organization to unlock live dispatch.');
                }
                $dispatchRows = TenantManager::buildDispatchRowsForInstance($tenant, $portalOrigin, false);
                if (empty($dispatchRows)) {
                    throw new ElectionRuleException('No accredited voter dispatch roster found for this organization.');
                }
                $qData = $engine->getQuorumStats();
                $rosterById = [];
                foreach ($qData['roster'] as $rm) {
                    $rosterById[(int)$rm['id']] = $rm;
                }
                $scope = (string)($_POST['dispatch_scope'] ?? 'single');
                $targetVoterId = (int)($_POST['voter_id'] ?? 0);
                $transportMode = Mailer::transportMode($tenant);

                $sentCount = 0;
                $failCount = 0;
                $inFlightSkipped = 0;
                $lastPreview = null;
                $firstError = '';

                foreach ($dispatchRows as $dr) {
                    $vid = isset($dr['voter_id']) ? (int)$dr['voter_id'] : 0;
                    $matched = ($vid > 0 && isset($rosterById[$vid])) ? $rosterById[$vid] : null;
                    if ($vid <= 0 || $matched === null) {
                        continue;
                    }
                    if ($scope === 'single') {
                        if ($vid !== $targetVoterId || $targetVoterId <= 0) {
                            continue;
                        }
                    } else {
                        if (!empty($matched['consumed'])) {
                            continue;
                        }
                    }
                    // Atomically claim dispatch slot under exclusive DB lock so concurrent RO sessions cannot double-send
                    $skipReason = null;
                    $slotId = $engine->claimDispatchSlot($vid, (string)($dr['email'] ?? ''), $transportMode, $scope !== 'single', $skipReason);
                    if ($slotId === null) {
                        if ($skipReason === 'sending') {
                            $inFlightSkipped++;
                        }
                        if ($scope === 'single') {
                            break;
                        }
                        continue;
                    }
                    // Mint a fresh single-use revocable invite strictly for this dispatched voter (#218 H-01)
                    if (!empty($dr['token_hash'])) {
                        $inviteBase = rtrim(ee_canonical_base_url(), '/') . ($tenant->baseUrlPath !== '' ? $tenant->baseUrlPath : '');
                        $freshInvite = $engine->mintSignedInviteToken($vid, (string)$dr['token_hash'], true);
                        $dr['voting_link'] = $inviteBase . '/?invite=' . rawurlencode($freshInvite);
                    }
                    $res = Mailer::sendInvitation($tenant, $dr);
                    $engine->finalizeDispatchSlot($slotId, $res['status'], $res['transport'], $res['message']);
                    $lastPreview = array_merge($res['preview'], [
                        'status'    => $res['status'],
                        'transport' => $res['transport'],
                    ]);
                    if ($res['ok']) {
                        $sentCount++;
                    } else {
                        $failCount++;
                        if ($firstError === '') {
                            $firstError = $res['message'];
                        }
                        if ($res['status'] === 'unconfigured') {
                            break;
                        }
                    }
                    if ($scope === 'single') {
                        break;
                    }
                }

                if ($lastPreview !== null) {
                    ee_session_set($sessKey, 'ro_last_email_preview', $lastPreview);
                }
                if ($sentCount > 0) {
                    $verb = ($tenant->isDemo || EE_APP_ENV === 'preview') ? 'Simulated live delivery of' : 'Dispatched';
                    $suffix = $inFlightSkipped > 0
                        ? " ({$inFlightSkipped} pending-confirmation slot" . ($inFlightSkipped === 1 ? '' : 's') . ' skipped to prevent duplicate delivery.)'
                        : '';
                    ee_session_set($sessKey, 'ro_flash_msg', "{$verb} {$sentCount} voter invitation email" . ($sentCount === 1 ? '' : 's') . '. Review the live email preview below.' . $suffix);
                } elseif ($firstError !== '') {
                    ee_session_set($sessKey, 'ro_flash_err', $firstError);
                } elseif ($inFlightSkipped > 0) {
                    ee_session_set(
                        $sessKey,
                        'ro_flash_msg',
                        "Skipped {$inFlightSkipped} invitation" . ($inFlightSkipped === 1 ? '' : 's') . ' currently pending delivery confirmation. Wait 10 minutes and use single-member Resend if delivery was interrupted.'
                    );
                } else {
                    ee_session_set($sessKey, 'ro_flash_msg', 'All eligible unvoted members with email addresses have already been dispatched.');
                }
                break;
        }
    } catch (ElectionRuleException $e) {
        $ajaxErrorMsg = $e->getMessage();
        if (!$isAjaxRequest) {
            ee_session_set($sessKey, 'ro_flash_err', $ajaxErrorMsg);
        }
    } catch (\Throwable $e) {
        error_log('RO action error: ' . $e->getMessage());
        $ajaxErrorMsg = 'Action failed. Please try again.';
        if (!$isAjaxRequest) {
            ee_session_set($sessKey, 'ro_flash_err', $ajaxErrorMsg);
        }
    }

    if ($isAjaxRequest) {
        if ($ajaxErrorMsg !== '') {
            $sendJson(422, ['ok' => false, 'error' => $ajaxErrorMsg]);
        }
        $freshQuorum = $engine->getQuorumStats();
        $freshQuorumSatisfied = !empty($freshQuorum['is_quorum_met']);
        $freshPollsFormallyClosed = $engine->isPollsFormallyClosed();
        $freshBeforeTallyReveal = (!$tenant->isDemo && EE_APP_ENV !== 'preview' && $tenant->tallyRevealDelaySeconds > 0 && time() < $tenant->tallyRevealTimestamp);
        $freshCanClosePolls = !$freshPollsFormallyClosed && ($tenant->isDemo || EE_APP_ENV === 'preview' || (!$freshBeforeTallyReveal && $freshQuorumSatisfied));

        $updatedVoter = null;
        foreach ($freshQuorum['roster'] as $row) {
            if ((int)$row['id'] === $ajaxVoterId) {
                $updatedVoter = [
                    'id'                 => (int)$row['id'],
                    'member_name'        => (string)$row['member_name'],
                    'attendance_status'  => (string)($row['attendance_status'] ?? 'Pending'),
                    'proxy_holder'       => (string)($row['proxy_holder'] ?? ''),
                    'early_vote_allowed' => !empty($row['early_vote_allowed']),
                    'consumed'           => !empty($row['consumed']),
                ];
                break;
            }
        }

        $sendJson(200, [
            'ok'      => true,
            'message' => $ajaxSuccessMsg !== '' ? $ajaxSuccessMsg : 'Updated.',
            'voter'   => $updatedVoter,
            'quorum'  => [
                'is_agm_mode'        => $isAgmMode,
                'quorum_enabled'     => $tenant->quorumEnabled,
                'quorum_rule_label'  => $tenant->quorumRuleLabel,
                'quorum_count'       => (int)$freshQuorum['quorum_count'],
                'deliberative_count' => (int)$freshQuorum['deliberative_count'],
                'required_count'     => (int)$freshQuorum['required_count'],
                'ballots_cast'       => (int)$freshQuorum['ballots_cast'],
                'total_voters'       => (int)$freshQuorum['total_voters'],
                'quorum_satisfied'   => $freshQuorumSatisfied,
                'can_close_polls'    => $freshCanClosePolls,
            ],
        ]);
    }

    header('Location: ' . $resultsUrl . $redirectAnchor, true, 303);
    exit;
}

$pollsClosed = $engine->isPollsClosed();
$pollsFormallyClosed = $engine->isPollsFormallyClosed();
$quorum = $isAuthenticated ? $engine->getQuorumStats() : null;
$verifiedQuorum = ($quorum && $isAgmMode) ? $engine->getVerifiedMeetingQuorum((int)$quorum['required_count']) : null;
$quorumSatisfied = !$tenant->quorumEnabled || ($quorum !== null && !empty($quorum['is_quorum_met']));

$isBeforeTallyReveal = (!$tenant->isDemo && EE_APP_ENV !== 'preview' && $tenant->tallyRevealDelaySeconds > 0 && time() < $tenant->tallyRevealTimestamp);
$isTallySealed = $isBeforeTallyReveal || !$pollsFormallyClosed;
$canClosePolls = !$pollsFormallyClosed && ($tenant->isDemo || EE_APP_ENV === 'preview' || (!$isBeforeTallyReveal && $quorumSatisfied));

// CSV Exports (authenticated only; strict RFC 4180 CRLF & rectangular rows)
if ($isAuthenticated && isset($_GET['export']) && is_string($_GET['export'])) {
    $exportType = $_GET['export'];
    $writeRow = static function ($stream, array $cells, int $padCols = 0): void {
        if ($padCols > 0 && count($cells) < $padCols) {
            $cells = array_pad($cells, $padCols, '');
        }
        fputcsv($stream, array_map([VoteEngine::class, 'sanitizeCsvCell'], $cells), ',', '"', '', "\r\n");
    };
    $slugPrefix = strtoupper($tenant->shortCode);

    if ($exportType === 'csv') {
        $csvSnap = $engine->runInReadSnapshot(static function () use ($engine, $isBeforeTallyReveal): ?array {
            if ($isBeforeTallyReveal || !$engine->isPollsFormallyClosed()) {
                return null;
            }
            return $engine->getResults();
        });
        if ($csvSnap === null) {
            http_response_code(403);
            exit('Candidate results CSV remains sealed until polls are formally closed.');
        }
        $res = $csvSnap;
        header('Content-Type: text/csv; charset=utf-8');
        header('Content-Disposition: attachment; filename="' . $slugPrefix . '_Election_Results_' . date('Ymd_His') . '.csv"');
        $out = fopen('php://output', 'w');
        $writeRow($out, ['Position', 'Rank', 'Candidate Name', 'Votes', '% of Ballots', 'Status']);
        foreach ($res['positions'] as $posRes) {
            foreach ($posRes['classified']['rows'] as $row) {
                $statusLabel = match ($row['seat_status']) {
                    'elected'     => 'Elected',
                    'tied_cutoff' => 'Tied at Cutoff',
                    default       => 'Runner-Up',
                };
                $writeRow($out, [$posRes['title'], $row['display_rank'], $row['name'], $row['tally'], $row['percent'] . '%', $statusLabel]);
            }
        }
        fclose($out);
        exit;
    }

    if ($exportType === 'quorum') {
        $rows = $engine->getAllQuorumForExport();
        header('Content-Type: text/csv; charset=utf-8');
        $fileBase = $isAgmMode ? '_Quorum_Register_' : '_Voter_Turnout_';
        header('Content-Disposition: attachment; filename="' . $slugPrefix . $fileBase . date('Ymd_His') . '.csv"');
        $out = fopen('php://output', 'w');
        if ($isAgmMode) {
            $writeRow($out, ['ID', 'Member Name', 'Group', 'Attendance Status', 'Proxy Holder', 'Checked In At', 'Ballot Cast', 'Consumed Hour']);
            foreach ($rows as $r) {
                $writeRow($out, [$r['id'], $r['member_name'], $r['member_group'], $r['attendance_status'], $r['proxy_holder'] ?? '', $r['checked_in_at'] ?? '', !empty($r['consumed']) ? 'Yes' : 'No', $r['consumed_at'] ?? '']);
            }
        } else {
            $writeRow($out, ['ID', 'Member Name', 'Group', 'Ballot Cast', 'Consumed Hour']);
            foreach ($rows as $r) {
                $writeRow($out, [$r['id'], $r['member_name'], $r['member_group'], !empty($r['consumed']) ? 'Yes' : 'No', $r['consumed_at'] ?? '']);
            }
        }
        fclose($out);
        exit;
    }

    if ($exportType === 'dispatch') {
        if ($tenant->isSandbox()) {
            http_response_code(403);
            exit('Voter Codes CSV is locked while this organization is in Unpaid Sandbox mode. Activate the organization to unlock official voter codes.');
        }
        $dispatchRows = TenantManager::buildDispatchRowsForInstance($tenant, $portalOrigin);
        if (empty($dispatchRows)) {
            http_response_code(404);
            exit('No voter dispatch roster found for this organization.');
        }
        header('Content-Type: text/csv; charset=utf-8');
        header('Content-Disposition: attachment; filename="' . preg_replace('/[^a-zA-Z0-9_-]/', '_', $tenant->tenantId) . '_voter_dispatch_' . date('Ymd_His') . '.csv"');
        header('X-Content-Type-Options: nosniff');
        $out = fopen('php://output', 'w');
        $writeRow($out, ['Member Name', 'Email', 'Telephone', 'Group', 'Voting Eligible', 'Access Code', 'Personal Voting Link']);
        foreach ($dispatchRows as $r) {
            $writeRow($out, [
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

    if ($exportType === 'runoff_csv') {
        $roundNum = (int)($_GET['round'] ?? 0);
        $snap = $engine->runInReadSnapshot(static function () use ($engine, $roundNum): ?array {
            $round = $engine->getRunoffRoundByNumber($roundNum);
            if ($round === null || $round['status'] !== 'closed') {
                return null;
            }
            $roRes = $engine->getRunoffResults($round['id']);
            if (!is_array($roRes) || !is_array($roRes['classified']['rows'] ?? null)) {
                return null;
            }
            return ['round' => $round, 'roRes' => $roRes];
        });
        if ($snap === null) {
            http_response_code(403);
            exit('Run-off CSV export is available only after the round is formally closed.');
        }
        $round = $snap['round'];
        $roRes = $snap['roRes'];
        header('Content-Type: text/csv; charset=utf-8');
        header('Content-Disposition: attachment; filename="' . $slugPrefix . '_RunOff_Round_' . $roundNum . '_' . date('Ymd_His') . '.csv"');
        $out = fopen('php://output', 'w');
        $writeRow($out, ['Position', 'Round', 'Rank', 'Candidate Name', 'Votes', '% of Ballots', 'Status']);
        foreach ($roRes['classified']['rows'] as $row) {
            $writeRow($out, [$round['position_title'], $roundNum, $row['display_rank'], $row['name'], $row['tally'], $row['percent'] . '%', $row['seat_status']]);
        }
        fclose($out);
        exit;
    }
}

$results = $isAuthenticated ? ($isTallySealed ? $engine->getAggregateTurnout() : $engine->getResults()) : null;
$activeRunoff = $isAuthenticated ? $engine->getActiveRunoffRound() : null;
$allRunoffs = $isAuthenticated ? $engine->getAllRunoffRounds() : [];
$pendingTies = ($isAuthenticated && !$isTallySealed) ? $engine->getPendingCutoffTies() : [];
$reportData = ($isAuthenticated && !$isTallySealed) ? ReportGenerator::buildReportData($tenant, $engine) : null;
$isResultsPublished = $isAuthenticated ? $engine->isResultsPublished() : false;
$reportUrl = $tenant->url('report');

$pageTitle = 'Returning Officer Dashboard';
$pageSubtitle = 'Official Scrutineer & Governance Portal';
$isRunoffActive = $activeRunoff !== null;
require EE_ROOT . '/src/Views/layout_top.php';
?>

<nav class="breadcrumb-nav" aria-label="Breadcrumb">
    <ol class="breadcrumb-list">
        <li><a href="<?= htmlspecialchars($tenant->url()) ?>">Home</a></li>
        <li aria-current="page">Returning Officer Dashboard</li>
    </ol>
</nav>

<?php if (!$isAuthenticated): ?>
    <div class="card card-gold" style="max-width: 480px; margin: 0 auto;">
        <h2 class="ballot-title" style="text-align: center; margin-bottom: 0.5rem;">Returning Officer Sign-In</h2>
        <p style="text-align: center; color: var(--text-secondary); font-size: 0.9rem; margin-bottom: 1.25rem;">
            Restricted to accredited scrutineers and the Returning Officer for <strong><?= htmlspecialchars($tenant->orgName) ?></strong>.
        </p>

        <?php if ($tenant->isDemo): ?>
            <div class="alert" style="background: var(--brand-accent-subtle); border: 1px solid var(--brand-accent-border); color: var(--brand-primary-dark); margin-bottom: 1rem;">
                <strong>Demo Scrutineer PIN:</strong> <code>246810</code>
            </div>
        <?php endif; ?>

        <?php if ($authError !== ''): ?>
            <div class="alert alert-error" role="alert" style="margin-bottom: 1rem;"><?= htmlspecialchars($authError) ?></div>
        <?php endif; ?>

        <?php if ($isLockedOut): ?>
            <div class="alert alert-error" role="alert">
                Lockout active. Try again in <?= max(1, (int)ceil($remainingLockout / 60)) ?> minute(s).
            </div>
        <?php else: ?>
            <form method="POST" action="<?= htmlspecialchars($resultsUrl) ?>">
                <input type="hidden" name="login_csrf_token" value="<?= htmlspecialchars($roLoginCsrfToken) ?>">
                <div class="form-field">
                    <label for="ro-pin-input">Security PIN / Password</label>
                    <div class="password-input-wrap">
                        <input id="ro-pin-input" name="pin" type="password" required autocomplete="off" placeholder="Enter Returning Officer PIN">
                        <button type="button" class="password-toggle-btn" data-target="ro-pin-input" aria-pressed="false" aria-label="Show password">Show</button>
                    </div>
                </div>
                <button type="submit" class="btn btn-primary" style="width: 100%;">Unlock Scrutineer Dashboard &rarr;</button>
            </form>
        <?php endif; ?>
    </div>

<?php else: ?>
    <?php if ($flashMsg !== ''): ?>
        <div class="alert alert-success" style="margin-bottom: 1rem;"><?= htmlspecialchars($flashMsg) ?></div>
    <?php endif; ?>
    <?php if ($flashErr !== ''): ?>
        <div class="alert alert-error" style="margin-bottom: 1rem;"><?= htmlspecialchars($flashErr) ?></div>
    <?php endif; ?>

    <!-- Action Toolbar -->
    <div class="card" style="display: flex; flex-wrap: wrap; justify-content: space-between; align-items: center; gap: 0.75rem; margin-bottom: 1.25rem;">
        <div style="display: flex; flex-wrap: wrap; gap: 0.5rem; align-items: center;">
            <span class="status-pill" style="background: <?= $pollsFormallyClosed ? '#fef2f2; color: #b91c1c' : '#f0fdf4; color: #15803d' ?>;">
                <?= $pollsFormallyClosed ? '&#128274; Polls Formally Closed' : '&#128994; Polls Open' ?>
            </span>
            <button type="button" id="ro-refresh-btn" class="btn btn-secondary" style="padding: 0.45rem 0.85rem; font-size: 0.85rem;">&#8635; Refresh</button>
            <?php if ($isSuperAdmin): ?>
                <a href="<?= htmlspecialchars($tenant->url('telemetry')) ?>" class="btn btn-secondary" style="padding: 0.45rem 0.85rem; font-size: 0.85rem;">&#128202; Telemetry</a>
            <?php endif; ?>
            <?php if (!empty($tenant->modules['nominations'])): ?>
                <a href="<?= htmlspecialchars($tenant->url('nominations')) ?>" class="btn btn-secondary" style="padding: 0.45rem 0.85rem; font-size: 0.85rem;">&#128221; Nominations Committee</a>
            <?php endif; ?>
            <a href="<?= htmlspecialchars($resultsUrl . '?export=quorum') ?>" class="btn btn-secondary" style="padding: 0.45rem 0.85rem; font-size: 0.85rem;">&#11015; <?= $isAgmMode ? 'Quorum CSV' : 'Turnout CSV' ?></a>
            <a href="<?= htmlspecialchars($reportUrl . '?download=audit_pdf') ?>" class="btn btn-secondary" style="padding: 0.45rem 0.85rem; font-size: 0.85rem;">&#128220; Operations &amp; Audit PDF</a>
            <?php if (!$tenant->isSandbox()): ?>
                <a href="<?= htmlspecialchars($resultsUrl . '?export=dispatch') ?>" class="btn btn-secondary" style="padding: 0.45rem 0.85rem; font-size: 0.85rem;">&#11015; Voter Codes CSV</a>
                <a href="#voter-dispatch" class="btn btn-secondary" style="padding: 0.45rem 0.85rem; font-size: 0.85rem;">&#9993; Email Dispatch</a>
            <?php else: ?>
                <span class="status-pill" style="background:#fffbeb;color:#b45309;border:1px solid #fcd34d;font-size:0.78rem;" title="Voter codes and email dispatch unlock once this organization is activated to Live Production">&#128274; Voter Codes &amp; Email (Sandbox)</span>
            <?php endif; ?>
            <?php if (!$isTallySealed): ?>
                <a href="<?= htmlspecialchars($reportUrl) ?>" target="_blank" rel="noopener" class="btn btn-primary" style="padding: 0.45rem 0.85rem; font-size: 0.85rem;">&#128196; Full Written Report</a>
                <a href="<?= htmlspecialchars($reportUrl . '?download=pdf') ?>" class="btn btn-secondary" style="padding: 0.45rem 0.85rem; font-size: 0.85rem;">&#11015; Report PDF</a>
                <a href="<?= htmlspecialchars($resultsUrl . '?export=csv') ?>" class="btn btn-secondary" style="padding: 0.45rem 0.85rem; font-size: 0.85rem;">&#11015; Results CSV</a>
            <?php endif; ?>
        </div>

        <div style="display: flex; flex-wrap: wrap; gap: 0.5rem; align-items: center;">
            <?php if (!$pollsFormallyClosed): ?>
                <button type="button" id="open-close-polls-modal-btn" class="btn btn-primary" <?= $canClosePolls ? '' : 'disabled title="Requires quorum and tally seal window"' ?> style="background: #b91c1c; border-color: #b91c1c; padding: 0.45rem 0.9rem; font-size: 0.85rem;">
                    &#128274; Close Polls &amp; Reveal Tally
                </button>
            <?php elseif ($canResetElection): ?>
                <form method="POST" action="<?= htmlspecialchars($resultsUrl) ?>" style="display:inline;">
                    <input type="hidden" name="csrf_token" value="<?= htmlspecialchars($roCsrfToken) ?>">
                    <input type="hidden" name="action" value="reopen_polls">
                    <button type="submit" class="btn btn-secondary" style="padding: 0.45rem 0.85rem; font-size: 0.85rem;">Reopen Polls (Demo/Preview)</button>
                </form>
            <?php endif; ?>

            <?php if ($canResetElection): ?>
                <form method="POST" action="<?= htmlspecialchars($resultsUrl) ?>" data-confirm="<?= $isAgmMode ? 'Reset all ballots, turnout, attendance, and run-offs back to zero?' : 'Reset all ballots, turnout, and run-offs back to zero?' ?>" style="display:inline;">
                    <input type="hidden" name="csrf_token" value="<?= htmlspecialchars($roCsrfToken) ?>">
                    <input type="hidden" name="action" value="reset_election">
                    <button type="submit" class="btn btn-secondary" style="padding: 0.45rem 0.85rem; font-size: 0.85rem;">&#8635; Reset Counts</button>
                </form>
            <?php endif; ?>

            <?php if ($canResetNominations): ?>
                <form method="POST" action="<?= htmlspecialchars($resultsUrl) ?>" data-confirm="Testing period reset: remove all nomination entries, accepted/declined decisions, uploaded nominee photos, goals write-up bios<?= $tenant->isDemo ? '' : ', and populated ballot candidates' ?>? Voter roll, positions, logo, and rules will stay untouched." style="display:inline;">
                    <input type="hidden" name="csrf_token" value="<?= htmlspecialchars($roCsrfToken) ?>">
                    <input type="hidden" name="action" value="reset_nominations">
                    <button type="submit" class="btn btn-secondary" style="padding: 0.45rem 0.85rem; font-size: 0.85rem; background:#fef2f2; color:#b91c1c; border-color:#fca5a5;">&#8635; Reset Nominations</button>
                </form>
            <?php endif; ?>

            <form method="POST" action="<?= htmlspecialchars($resultsUrl) ?>" style="display:inline;">
                <input type="hidden" name="csrf_token" value="<?= htmlspecialchars($roCsrfToken) ?>">
                <input type="hidden" name="action" value="logout">
                <button type="submit" class="btn btn-secondary" style="padding: 0.45rem 0.85rem; font-size: 0.85rem;">Sign Out</button>
            </form>
        </div>
    </div>

    <!-- KPI Grid -->
    <div class="metrics-grid" style="margin-bottom: 1.5rem;">
        <div class="metric-card">
            <div class="metric-value"><?= (int)$results['total_voters'] ?></div>
            <div class="metric-label">Accredited Voters</div>
        </div>
        <div class="metric-card">
            <div class="metric-value"><?= (int)$results['ballots_cast'] ?></div>
            <div class="metric-label">Ballots Cast</div>
        </div>
        <div class="metric-card">
            <div class="metric-value"><?= htmlspecialchars((string)$results['turnout_pct']) ?>%</div>
            <div class="metric-label">Voter Turnout</div>
        </div>
        <?php if ($tenant->quorumEnabled): ?>
            <div id="ro-quorum-card" class="metric-card" style="border-left: 4px solid <?= $quorumSatisfied ? 'var(--success)' : 'var(--error)' ?>;">
                <div id="ro-quorum-value" class="metric-value" style="color: <?= $quorumSatisfied ? 'var(--success)' : 'var(--error)' ?>;">
                    <?= (int)$quorum['quorum_count'] . ' / ' . (int)$quorum['required_count'] ?>
                </div>
                <div id="ro-quorum-label" class="metric-label">
                    <?= ($isAgmMode ? ($quorumSatisfied ? 'Quorum Met' : 'Quorum Pending') : ($quorumSatisfied ? 'Turnout Quorum Met' : 'Turnout Quorum Pending')) . ' (' . htmlspecialchars($tenant->quorumRuleLabel) . ')' ?>
                </div>
            </div>
        <?php elseif (!$isAgmMode): ?>
            <div id="ro-quorum-card" class="metric-card">
                <div id="ro-quorum-value" class="metric-value">
                    <?= max(0, (int)$results['total_voters'] - (int)$results['ballots_cast']) ?>
                </div>
                <div id="ro-quorum-label" class="metric-label">Remaining Voters</div>
            </div>
        <?php else: ?>
            <div id="ro-quorum-card" class="metric-card" style="border-left: 4px solid var(--success);">
                <div id="ro-quorum-value" class="metric-value" style="color: var(--success);">N/A</div>
                <div id="ro-quorum-label" class="metric-label">Quorum Gate Disabled</div>
            </div>
        <?php endif; ?>
    </div>

    <?php if (!$tenant->isDemo): ?>
    <?php
        $tzObjUi = new \DateTimeZone($tenant->timezone);
        $pollsOpenInputVal = (new \DateTimeImmutable('@' . $tenant->pollsOpenTimestamp))->setTimezone($tzObjUi)->format('Y-m-d\TH:i');
        $pollsCloseInputVal = $tenant->pollsCloseTimestamp !== null
            ? (new \DateTimeImmutable('@' . $tenant->pollsCloseTimestamp))->setTimezone($tzObjUi)->format('Y-m-d\TH:i')
            : '';
        $editDeadlineInputVal = $tenant->editDeadlineTimestamp !== null
            ? (new \DateTimeImmutable('@' . $tenant->editDeadlineTimestamp))->setTimezone($tzObjUi)->format('Y-m-d\TH:i')
            : '';
        $currentQuorumPreset = !$tenant->quorumEnabled ? 'none' : ($tenant->quorumNumerator . '/' . $tenant->quorumDenominator);
    ?>
    <section id="portal-review" class="card review-console-card" style="margin-bottom: 1.5rem; border-left: 4px solid <?= $tenant->isDesignFinalized() ? 'var(--success)' : ($isDesignEditable ? '#2563eb' : '#d97706') ?>;">
        <div style="display:flex;flex-wrap:wrap;justify-content:space-between;align-items:flex-start;gap:0.75rem;">
            <div>
                <div style="display:flex;flex-wrap:wrap;align-items:center;gap:0.5rem;margin-bottom:0.3rem;">
                    <h2 class="ballot-title" style="margin:0;font-size:1.1rem;">
                        <?php if ($tenant->isDesignFinalized()): ?>
                            &#128274; Portal Design Confirmed &amp; Baked in Stone
                        <?php elseif ($isDesignEditable): ?>
                            &#128221; Portal in Review Mode &mdash; Pre-Finalization Testing &amp; Edits
                        <?php else: ?>
                            &#128274; Design Edits Locked &mdash; Constitutional Freeze Active
                        <?php endif; ?>
                    </h2>
                    <span class="status-pill" style="font-size:0.74rem;padding:0.2rem 0.6rem;<?= $tenant->isDesignFinalized() ? 'background:#f0fdf4;color:#15803d;border:1px solid #86efac;' : ($isDesignEditable ? 'background:#eff6ff;color:#1d4ed8;border:1px solid #93c5fd;' : 'background:#fff7ed;color:#c2410c;border:1px solid #fdba74;') ?>">
                        <?= $tenant->isDesignFinalized() ? 'Finalized (Immutable)' : ($isDesignEditable ? 'Review Mode' : 'Deadline Locked') ?>
                    </span>
                </div>
                <p style="font-size:0.86rem;color:var(--text-secondary);margin:0;line-height:1.5;">
                    <?php if ($tenant->isDesignFinalized()): ?>
                        <?= htmlspecialchars($tenant->designLockReason()) ?> Voter roll, candidates, and election timings are permanently locked.
                    <?php elseif ($isDesignEditable): ?>
                        Test email dispatch and voting freely, add or remove voters, update candidate profiles, or adjust election timings before finalizing.
                        <?php if ($tenant->effectiveEditDeadlineTimestamp() !== null): ?>
                            <br><strong>Constitutional Modification Deadline:</strong> <?= htmlspecialchars($tenant->editDeadlineLabel()) ?><?= $tenant->editDeadlineNote !== '' ? (' &mdash; <em>' . htmlspecialchars($tenant->editDeadlineNote) . '</em>') : '' ?>
                        <?php elseif ($tenant->editDeadlineNote !== ''): ?>
                            <br><strong>Rule Citation:</strong> <em><?= htmlspecialchars($tenant->editDeadlineNote) ?></em>
                        <?php endif; ?>
                    <?php else: ?>
                        <?= htmlspecialchars($tenant->designLockReason() ?: 'Pre-election edits are locked.') ?>
                    <?php endif; ?>
                </p>
            </div>
            <div style="display:flex;flex-wrap:wrap;gap:0.45rem;align-items:center;">
                <?php if ($isDesignEditable): ?>
                    <button type="button" class="btn btn-secondary review-panel-toggle-btn" data-review-target="review-add-voter-panel" style="padding:0.4rem 0.78rem;font-size:0.82rem;">+ Add Voter(s)</button>
                    <button type="button" class="btn btn-secondary review-panel-toggle-btn" data-review-target="review-timings-panel" style="padding:0.4rem 0.78rem;font-size:0.82rem;">&#9200; Edit Timings &amp; Rules</button>
                    <button type="button" class="btn btn-secondary review-panel-toggle-btn" data-review-target="review-candidates-panel" style="padding:0.4rem 0.78rem;font-size:0.82rem;">&#128101; Edit Candidates</button>
                <?php endif; ?>
                <?php if ($tenant->isInReviewMode() && !$pollsFormallyClosed): ?>
                    <?php $hasAllCands = $tenant->hasPopulatedCandidates(); ?>
                    <button type="button" id="open-finalize-design-modal-btn" class="btn btn-primary" style="padding:0.42rem 0.88rem;font-size:0.82rem;background:#15803d;border-color:#15803d;" <?= $hasAllCands ? '' : 'disabled title="Complete the Nominations Process so every position has vetted candidates first"' ?>>
                        &#10003; Confirm Design &amp; Finalize Portal
                    </button>
                <?php endif; ?>
            </div>
        </div>

        <?php if ($tenant->isInReviewMode() && !$pollsFormallyClosed):
            $preFlight = $engine->runPreFlightDiagnostics();
        ?>
            <div style="margin-top:0.85rem;padding:0.85rem 1rem;border-radius:8px;background:#f8fafc;border:1px solid <?= $preFlight['ready'] ? '#bbf7d0' : '#fecaca' ?>;">
                <div style="display:flex;flex-wrap:wrap;justify-content:space-between;align-items:center;gap:0.5rem;margin-bottom:0.55rem;">
                    <strong style="font-size:0.86rem;color:var(--brand-primary-dark);">&#9989; Pre-Flight Election Day Readiness Check</strong>
                    <span class="status-pill" style="font-size:0.74rem;padding:0.16rem 0.55rem;<?= $preFlight['ready'] ? 'background:#f0fdf4;color:#15803d;border:1px solid #86efac;' : 'background:#fef2f2;color:#b91c1c;border:1px solid #fecaca;' ?>">
                        <?= $preFlight['ready']
                            ? ('Ready to Finalize' . ($preFlight['warnings'] > 0 ? (' (' . $preFlight['warnings'] . ' warning' . ($preFlight['warnings'] === 1 ? '' : 's') . ')') : ''))
                            : ($preFlight['errors'] . ' blocking issue' . ($preFlight['errors'] === 1 ? '' : 's')) ?>
                    </span>
                </div>
                <ul style="margin:0;padding-left:1.15rem;font-size:0.8rem;line-height:1.6;color:var(--text-secondary);">
                    <?php foreach ($preFlight['checks'] as $pf): ?>
                        <?php
                            $pfColor = match ($pf['status']) {
                                'pass'  => '#15803d',
                                'warn'  => '#b45309',
                                default => '#b91c1c',
                            };
                            $pfIcon = match ($pf['status']) {
                                'pass'  => '&#10003;',
                                'warn'  => '&#9888;',
                                default => '&#10007;',
                            };
                        ?>
                        <li><strong style="color:<?= $pfColor ?>;"><?= $pfIcon ?> <?= htmlspecialchars((string)$pf['label']) ?>:</strong> <?= htmlspecialchars((string)$pf['detail']) ?></li>
                    <?php endforeach; ?>
                </ul>
            </div>
        <?php endif; ?>

        <?php if ($isDesignEditable && !$tenant->hasPopulatedCandidates()): ?>
            <div class="alert" style="background:#fffbeb;border:1px solid #fcd34d;color:#92400e;margin-top:0.85rem;margin-bottom:0;font-size:0.84rem;display:flex;flex-wrap:wrap;justify-content:space-between;align-items:center;gap:0.65rem;">
                <div>
                    <strong>Awaiting Nominees via Nominations Process:</strong>
                    <?= htmlspecialchars(implode(', ', $tenant->positionsPendingCandidates())) ?> currently <?= count($tenant->positionsPendingCandidates()) === 1 ? 'has' : 'have' ?> no vetted candidates yet. Collect &amp; process accepted nominations to auto-populate the ballot before confirming design.
                </div>
                <a href="<?= htmlspecialchars($tenant->url('nominations')) ?>" class="btn btn-primary" style="padding:0.35rem 0.75rem;font-size:0.78rem;white-space:nowrap;">Open Nominations Console &rarr;</a>
            </div>
        <?php endif; ?>

        <?php if ($isDesignEditable): ?>
            <!-- Panel 1: Add Voter(s) -->
            <div id="review-add-voter-panel" class="review-subpanel" hidden>
                <h3 class="review-subpanel-title">Add Accredited Voter(s)</h3>
                <p style="font-size:0.82rem;color:var(--text-secondary);margin-bottom:0.75rem;">
                    Add a single voter below or paste one or more CSV lines (e.g. <code>E.G,egmgem@gmail.com,Y</code>). Existing voters keep their original access codes unchanged.
                </p>
                <form method="POST" action="<?= htmlspecialchars($resultsUrl) ?>">
                    <input type="hidden" name="csrf_token" value="<?= htmlspecialchars($roCsrfToken) ?>">
                    <input type="hidden" name="action" value="add_voters">
                    <input type="hidden" name="return_anchor" value="#voter-dispatch">
                    <div class="form-field" style="margin-bottom:0.75rem;">
                        <label for="ro-add-voter-csv">Paste Voter CSV Line(s) (Quick Entry)</label>
                        <textarea id="ro-add-voter-csv" name="voter_csv_text" rows="2" placeholder="E.G,egmgem@gmail.com,Y&#10;or Name,Email,Phone,Group,Y"></textarea>
                    </div>
                    <div style="font-size:0.78rem;color:var(--text-muted);text-transform:uppercase;letter-spacing:0.05em;margin-bottom:0.5rem;">Or fill in a single voter</div>
                    <div class="wizard-grid-2" style="gap:0.65rem;">
                        <div class="form-field" style="margin-bottom:0.45rem;">
                            <label for="ro-single-voter-name">Member Name</label>
                            <input id="ro-single-voter-name" name="voter_name" type="text" placeholder="e.g. E.G">
                        </div>
                        <div class="form-field" style="margin-bottom:0.45rem;">
                            <label for="ro-single-voter-email">Email Address</label>
                            <input id="ro-single-voter-email" name="voter_email" type="email" placeholder="e.g. egmgem@gmail.com">
                        </div>
                        <div class="form-field" style="margin-bottom:0.45rem;">
                            <label for="ro-single-voter-phone">Telephone (Optional)</label>
                            <input id="ro-single-voter-phone" name="voter_phone" type="text" placeholder="+254700000000">
                        </div>
                        <div class="form-field" style="margin-bottom:0.45rem;">
                            <label for="ro-single-voter-group">Member Group</label>
                            <input id="ro-single-voter-group" name="voter_group" type="text" value="Member">
                        </div>
                    </div>
                    <input type="hidden" name="voter_eligible" value="Y">
                    <div style="display:flex;justify-content:flex-end;margin-top:0.75rem;">
                        <button type="submit" class="btn btn-primary" style="padding:0.42rem 0.9rem;font-size:0.84rem;">+ Add Voter(s) to Roll</button>
                    </div>
                </form>
            </div>

            <!-- Panel 2: Edit Timings, Schedule & Constitutional Freeze Deadline -->
            <div id="review-timings-panel" class="review-subpanel" hidden>
                <h3 class="review-subpanel-title">Edit Election Timings, Schedule &amp; Constitutional Deadline</h3>
                <form method="POST" action="<?= htmlspecialchars($resultsUrl) ?>">
                    <input type="hidden" name="csrf_token" value="<?= htmlspecialchars($roCsrfToken) ?>">
                    <input type="hidden" name="action" value="update_timings">
                    <div class="wizard-grid-2" style="gap:0.75rem;">
                        <div class="form-field">
                            <label for="ro-edit-org-name">Organization Name</label>
                            <input id="ro-edit-org-name" name="org_name" type="text" required value="<?= htmlspecialchars($tenant->orgName) ?>">
                        </div>
                        <div class="form-field">
                            <label for="ro-edit-election-title">Election Title</label>
                            <input id="ro-edit-election-title" name="election_title" type="text" required value="<?= htmlspecialchars($tenant->electionTitle) ?>">
                        </div>
                        <div class="form-field">
                            <label for="ro-edit-polls-open">Polls Opening Date &amp; Time</label>
                            <input id="ro-edit-polls-open" name="polls_open_at" type="datetime-local" required value="<?= htmlspecialchars($pollsOpenInputVal) ?>">
                        </div>
                        <div class="form-field">
                            <label for="ro-edit-voting-window">Voting Window Duration (Hours)</label>
                            <input id="ro-edit-voting-window" name="voting_window_hours" type="number" min="0" max="720" step="1" value="<?= $tenant->votingWindowHours > 0 ? (int)$tenant->votingWindowHours : '' ?>" placeholder="e.g. 24 or 48 (0 / blank = manual)">
                            <div class="form-help">Enter any number of hours (e.g. 24, 48, 72) or leave blank for manual closure.</div>
                        </div>
                        <div class="form-field">
                            <label for="ro-edit-polls-close">Or Exact Polls Closing Date &amp; Time</label>
                            <input id="ro-edit-polls-close" name="polls_close_at" type="datetime-local" value="<?= htmlspecialchars($pollsCloseInputVal) ?>">
                            <div class="form-help">If set, overrides hours above and closes voting automatically at this timestamp.</div>
                        </div>
                        <div class="form-field">
                            <label for="ro-edit-tally-delay">Ballot Box Seal Delay (Minutes)</label>
                            <input id="ro-edit-tally-delay" name="tally_reveal_delay_min" type="number" min="0" max="1440" value="<?= (int)round($tenant->tallyRevealDelaySeconds / 60) ?>">
                        </div>
                        <div class="form-field">
                            <label for="ro-edit-public-mode">Public Member Results Display</label>
                            <select id="ro-edit-public-mode" name="public_report_mode">
                                <option value="winners_only" <?= $tenant->publicReportMode === 'winners_only' ? 'selected' : '' ?>>Winners Only (Hide candidate vote counts from public)</option>
                                <option value="full_tally" <?= $tenant->publicReportMode === 'full_tally' ? 'selected' : '' ?>>Full Tally &amp; Written Report (Show all candidate counts)</option>
                            </select>
                        </div>
                        <div class="form-field">
                            <label for="ro-edit-deadline">Constitutional Modification Deadline</label>
                            <input id="ro-edit-deadline" name="edit_deadline_at" type="datetime-local" value="<?= htmlspecialchars($editDeadlineInputVal) ?>">
                            <div class="form-help">All design edits auto-lock at this date/time per your constitution (must be on or before polls opening).</div>
                        </div>
                        <div class="form-field">
                            <label for="ro-edit-deadline-note">Constitutional Freeze Rule Citation</label>
                            <input id="ro-edit-deadline-note" name="edit_deadline_note" type="text" maxlength="220" value="<?= htmlspecialchars($tenant->editDeadlineNote) ?>" placeholder="e.g. Constitution Art. 5.2 — 7 days before polls">
                        </div>
                        <div class="form-field">
                            <label for="ro-edit-status-override">Poll Activation Mode</label>
                            <select id="ro-edit-status-override" name="polls_status_override">
                                <option value="" <?= $tenant->pollsStatusOverride === '' ? 'selected' : '' ?>>Automatic Time-Bar (Opens at Scheduled Time)</option>
                                <option value="open" <?= $tenant->pollsStatusOverride === 'open' ? 'selected' : '' ?>>Open Immediately Upon Activation</option>
                                <option value="coming_soon" <?= $tenant->pollsStatusOverride === 'coming_soon' ? 'selected' : '' ?>>Hold Closed (Coming Soon)</option>
                            </select>
                        </div>
                        <div class="form-field">
                            <label for="ro-edit-quorum">Quorum Threshold</label>
                            <select id="ro-edit-quorum" name="quorum_preset">
                                <?php foreach (['2/3' => 'Two-Thirds (2/3)', '1/2' => 'Simple Majority (1/2)', '1/3' => 'One-Third (1/3)', '1/4' => 'One-Quarter (1/4)', 'none' => 'No Quorum Gate'] as $qKey => $qLbl): ?>
                                    <option value="<?= $qKey ?>" <?= $currentQuorumPreset === $qKey ? 'selected' : '' ?>><?= $qLbl ?></option>
                                <?php endforeach; ?>
                            </select>
                        </div>
                        <div class="form-field">
                            <label for="ro-edit-timezone">Timezone</label>
                            <select id="ro-edit-timezone" name="timezone">
                                <?php foreach (['Africa/Nairobi', 'UTC', 'Europe/London', 'America/New_York', 'Africa/Johannesburg', 'Africa/Lagos', 'Asia/Dubai'] as $tzOpt): ?>
                                    <option value="<?= $tzOpt ?>" <?= $tenant->timezone === $tzOpt ? 'selected' : '' ?>><?= $tzOpt ?></option>
                                <?php endforeach; ?>
                            </select>
                        </div>
                        <div class="form-field">
                            <label for="ro-edit-rule">Governing Rule / Bylaw Citation</label>
                            <input id="ro-edit-rule" name="governing_rule" type="text" value="<?= htmlspecialchars($tenant->governingRule) ?>">
                        </div>
                        <div class="form-field">
                            <label for="ro-edit-nom-window">Nominations Window Label (Voter Guide)</label>
                            <input id="ro-edit-nom-window" name="guide_nominations_window" type="text" maxlength="180" value="<?= htmlspecialchars((string)($tenant->voterGuide['nominationsWindowLabel'] ?? '')) ?>" placeholder="e.g. Jan 15 – Feb 10, 2027">
                        </div>
                        <div class="form-field">
                            <label for="ro-edit-guide-support">Member Support / Helpdesk Note (Voter Guide)</label>
                            <input id="ro-edit-guide-support" name="guide_support_contact" type="text" maxlength="300" value="<?= htmlspecialchars((string)($tenant->voterGuide['supportContactNote'] ?? '')) ?>" placeholder="e.g. Email elections@organization.org">
                        </div>
                    </div>
                    <div class="form-field" style="margin-top:0.5rem;">
                        <label for="ro-edit-guide-notices">Voter Education / Committee Notices (Optional — shown on /guide)</label>
                        <textarea id="ro-edit-guide-notices" name="guide_custom_notices" rows="2" placeholder="Important dates, nomination eligibility reminders, or committee contact instructions..."><?= htmlspecialchars((string)($tenant->voterGuide['customNotices'] ?? '')) ?></textarea>
                    </div>
                    <div style="display:flex;flex-wrap:wrap;gap:1rem;margin:0.5rem 0 0.85rem;font-size:0.85rem;">
                        <label style="display:inline-flex;align-items:center;gap:0.35rem;"><input type="checkbox" name="allow_early_voting" value="1" <?= $tenant->allowEarlyVoting ? 'checked' : '' ?>> Allow Early Voting</label>
                        <label style="display:inline-flex;align-items:center;gap:0.35rem;"><input type="checkbox" name="enable_runoffs" value="1" <?= $tenant->enableRunoffs ? 'checked' : '' ?>> Enable Tie-Break Run-Offs</label>
                        <label style="display:inline-flex;align-items:center;gap:0.35rem;"><input type="checkbox" name="allow_self_nomination" value="1" <?= $tenant->allowSelfNomination ? 'checked' : '' ?>> Allow Self-Nomination</label>
                    </div>
                    <div style="display:flex;justify-content:flex-end;">
                        <button type="submit" class="btn btn-primary" style="padding:0.42rem 0.9rem;font-size:0.84rem;">Save Timings &amp; Rules</button>
                    </div>
                </form>
            </div>

            <!-- Panel 3: Edit Positions & Candidates -->
            <div id="review-candidates-panel" class="review-subpanel" hidden>
                <div style="display:flex;flex-wrap:wrap;justify-content:space-between;align-items:center;gap:0.5rem;margin-bottom:0.75rem;">
                    <h3 class="review-subpanel-title" style="margin:0;">Edit Ballot Positions &amp; Candidates</h3>
                    <button type="button" id="ro-add-position-btn" class="btn btn-secondary" style="padding:0.3rem 0.7rem;font-size:0.78rem;">+ Add Position</button>
                </div>
                <form method="POST" action="<?= htmlspecialchars($resultsUrl) ?>" enctype="multipart/form-data">
                    <input type="hidden" name="csrf_token" value="<?= htmlspecialchars($roCsrfToken) ?>">
                    <input type="hidden" name="action" value="update_candidates">
                    <div id="ro-positions-editor-list">
                        <?php foreach ($tenant->positions as $pIdx => $pos): ?>
                            <div class="builder-position-card ro-pos-card" data-pos-idx="<?= (int)$pIdx ?>">
                                <div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:0.65rem;">
                                    <strong style="color:var(--brand-primary-dark);">Position #<?= (int)$pIdx + 1 ?></strong>
                                    <button type="button" class="btn btn-secondary ro-remove-pos-btn" style="padding:0.18rem 0.5rem;font-size:0.74rem;">Remove Position</button>
                                </div>
                                <input type="hidden" name="positions[<?= (int)$pIdx ?>][id]" value="<?= htmlspecialchars((string)$pos['id']) ?>">
                                <div class="wizard-grid-2" style="gap:0.65rem;">
                                    <div class="form-field"><label>Position Title *</label><input name="positions[<?= (int)$pIdx ?>][title]" type="text" required value="<?= htmlspecialchars((string)$pos['title']) ?>"></div>
                                    <div class="form-field"><label>Description</label><input name="positions[<?= (int)$pIdx ?>][description]" type="text" value="<?= htmlspecialchars((string)($pos['description'] ?? '')) ?>"></div>
                                </div>
                                <div style="display:grid;grid-template-columns:repeat(3,1fr);gap:0.65rem;">
                                    <div class="form-field"><label>Seats</label><input name="positions[<?= (int)$pIdx ?>][seats]" type="number" min="1" value="<?= (int)$pos['seats'] ?>"></div>
                                    <div class="form-field"><label>Min Selections</label><input name="positions[<?= (int)$pIdx ?>][min]" type="number" min="0" value="<?= (int)$pos['minSelections'] ?>"></div>
                                    <div class="form-field"><label>Max Selections</label><input name="positions[<?= (int)$pIdx ?>][max]" type="number" min="1" value="<?= (int)$pos['maxSelections'] ?>"></div>
                                </div>
                                <div class="ro-candidates-list" data-pos-idx="<?= (int)$pIdx ?>">
                                    <?php foreach ($pos['candidates'] as $cIdx => $cand): ?>
                                        <div class="builder-candidate-row ro-cand-row" data-cand-idx="<?= (int)$cIdx ?>">
                                            <input type="hidden" name="positions[<?= (int)$pIdx ?>][candidates][<?= (int)$cIdx ?>][id]" value="<?= htmlspecialchars((string)$cand['id']) ?>">
                                            <input type="hidden" name="positions[<?= (int)$pIdx ?>][candidates][<?= (int)$cIdx ?>][existing_photo]" value="<?= htmlspecialchars((string)($cand['photo'] ?? '')) ?>">
                                            <div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:0.4rem;">
                                                <span style="font-size:0.78rem;font-weight:600;color:var(--text-secondary);">Candidate</span>
                                                <button type="button" class="btn btn-secondary ro-remove-cand-btn" style="padding:0.15rem 0.45rem;font-size:0.72rem;">Remove</button>
                                            </div>
                                            <div class="wizard-grid-2" style="gap:0.55rem;">
                                                <div class="form-field" style="margin-bottom:0.45rem;"><label>Candidate Name *</label><input name="positions[<?= (int)$pIdx ?>][candidates][<?= (int)$cIdx ?>][name]" type="text" required value="<?= htmlspecialchars((string)$cand['name']) ?>"></div>
                                                <div class="form-field" style="margin-bottom:0.45rem;"><label>Subtitle / Role (Optional)</label><input name="positions[<?= (int)$pIdx ?>][candidates][<?= (int)$cIdx ?>][subtitle]" type="text" value="<?= htmlspecialchars((string)($cand['subtitle'] ?? '')) ?>"></div>
                                            </div>
                                            <div class="wizard-grid-2" style="gap:0.55rem;">
                                                <div class="form-field" style="margin-bottom:0.45rem;">
                                                    <label>Replace Portrait Photo (Optional)</label>
                                                    <input name="positions[<?= (int)$pIdx ?>][candidates][<?= (int)$cIdx ?>][photo]" type="file" accept="image/png,image/jpeg,image/webp">
                                                    <?php if (!empty($cand['photo'])): ?>
                                                        <div class="form-help">Current photo kept if none uploaded.</div>
                                                    <?php endif; ?>
                                                </div>
                                                <div class="form-field" style="margin-bottom:0.45rem;">
                                                    <label>Manifesto / Statement</label>
                                                    <textarea name="positions[<?= (int)$pIdx ?>][candidates][<?= (int)$cIdx ?>][manifesto]" rows="2"><?= htmlspecialchars(implode("\n\n", is_array($cand['statements'] ?? null) ? $cand['statements'] : [])) ?></textarea>
                                                </div>
                                            </div>
                                        </div>
                                    <?php endforeach; ?>
                                </div>
                                <button type="button" class="btn btn-secondary ro-add-cand-btn" data-pos-idx="<?= (int)$pIdx ?>" style="margin-top:0.55rem;padding:0.3rem 0.7rem;font-size:0.78rem;">+ Add Candidate</button>
                            </div>
                        <?php endforeach; ?>
                    </div>
                    <div style="display:flex;justify-content:flex-end;margin-top:0.85rem;">
                        <button type="submit" class="btn btn-primary" style="padding:0.42rem 0.9rem;font-size:0.84rem;">Save Positions &amp; Candidates</button>
                    </div>
                </form>
            </div>
        <?php endif; ?>
    </section>
    <?php endif; ?>

    <!-- Candidate Standings (Sealed vs Revealed) -->
    <?php if ($isTallySealed): ?>
        <div class="card card-gold" style="margin-bottom: 1.5rem; text-align: center;">
            <div style="font-size: 2.25rem; margin-bottom: 0.5rem;">&#128274;</div>
            <h2 class="ballot-title" style="margin-bottom: 0.4rem;">Ballot Box Sealed While Voting Is Active</h2>
            <p style="color: var(--text-secondary); max-width: 580px; margin: 0 auto;">
                To protect ballot secrecy and prevent live tally inference, candidate standings and the Certified Results CSV remain locked until polls are formally closed
                <?= $isBeforeTallyReveal ? (' after ' . htmlspecialchars($tenant->tallyRevealLabel())) : '' ?>.
                Aggregate turnout and quorum remain live above.
            </p>
        </div>
    <?php else: ?>
        <!-- Official Winners' Dashboard (Successful Candidates) -->
        <?php if (is_array($reportData)): ?>
            <?php $winnersList = $reportData['winners'] ?? []; ?>
            <section id="ro-winners-dashboard" class="card winners-dashboard-card" style="margin-bottom: 1.5rem;">
                <div style="display:flex;flex-wrap:wrap;justify-content:space-between;align-items:flex-start;gap:0.75rem;margin-bottom:1rem;">
                    <div>
                        <div style="display:flex;flex-wrap:wrap;align-items:center;gap:0.5rem;margin-bottom:0.25rem;">
                            <h2 class="ballot-title" style="margin:0;color:#15803d;">&#127942; Winners&rsquo; Dashboard &mdash; Successful Candidates</h2>
                            <span class="status-pill" style="font-size:0.74rem;padding:0.18rem 0.6rem;<?= $isResultsPublished ? 'background:#f0fdf4;color:#15803d;border:1px solid #86efac;' : 'background:#eff6ff;color:#1d4ed8;border:1px solid #93c5fd;' ?>">
                                <?= $isResultsPublished ? 'Shared with Members' : 'RO Preview Only' ?>
                            </span>
                        </div>
                        <p style="font-size:0.85rem;color:var(--text-secondary);margin:0;">
                            Summary of elected office bearers, their positions, and certified votes received &mdash; ready to share with members or download as an official PDF report.
                        </p>
                    </div>
                    <div style="display:flex;flex-wrap:wrap;gap:0.45rem;align-items:center;">
                        <a href="<?= htmlspecialchars($reportUrl) ?>" target="_blank" rel="noopener" class="btn btn-primary" style="padding:0.4rem 0.85rem;font-size:0.82rem;">&#128196; Open Full Written Report &#8599;</a>
                        <a href="<?= htmlspecialchars($reportUrl . '?download=pdf') ?>" class="btn btn-secondary" style="padding:0.4rem 0.82rem;font-size:0.82rem;">&#11015; Download Report PDF</a>
                        <?php $pubModeCur = $engine->getPublicReportMode(); ?>
                        <?php if (!$isResultsPublished): ?>
                            <form method="POST" action="<?= htmlspecialchars($resultsUrl) ?>" style="display:inline;margin:0;">
                                <input type="hidden" name="csrf_token" value="<?= htmlspecialchars($roCsrfToken) ?>">
                                <input type="hidden" name="action" value="publish_results">
                                <input type="hidden" name="publish_state" value="1">
                                <input type="hidden" name="public_report_mode" value="winners_only">
                                <button type="submit" class="btn btn-primary" style="padding:0.4rem 0.82rem;font-size:0.82rem;background:#15803d;border-color:#15803d;">
                                    &#127942; Publish Winners Only
                                </button>
                            </form>
                            <form method="POST" action="<?= htmlspecialchars($resultsUrl) ?>" style="display:inline;margin:0;">
                                <input type="hidden" name="csrf_token" value="<?= htmlspecialchars($roCsrfToken) ?>">
                                <input type="hidden" name="action" value="publish_results">
                                <input type="hidden" name="publish_state" value="1">
                                <input type="hidden" name="public_report_mode" value="full_tally">
                                <button type="submit" class="btn btn-secondary" style="padding:0.4rem 0.82rem;font-size:0.82rem;">
                                    &#128227; Publish Results to Members
                                </button>
                            </form>
                        <?php else: ?>
                            <form method="POST" action="<?= htmlspecialchars($resultsUrl) ?>" style="display:inline;margin:0;">
                                <input type="hidden" name="csrf_token" value="<?= htmlspecialchars($roCsrfToken) ?>">
                                <input type="hidden" name="action" value="publish_results">
                                <input type="hidden" name="publish_state" value="1">
                                <input type="hidden" name="public_report_mode" value="<?= $pubModeCur === 'winners_only' ? 'full_tally' : 'winners_only' ?>">
                                <button type="submit" class="btn btn-secondary" style="padding:0.4rem 0.82rem;font-size:0.82rem;">
                                    <?= $pubModeCur === 'winners_only' ? 'Switch to Full Tally' : 'Switch to Winners Only' ?>
                                </button>
                            </form>
                            <form method="POST" action="<?= htmlspecialchars($resultsUrl) ?>" style="display:inline;margin:0;">
                                <input type="hidden" name="csrf_token" value="<?= htmlspecialchars($roCsrfToken) ?>">
                                <input type="hidden" name="action" value="publish_results">
                                <input type="hidden" name="publish_state" value="0">
                                <button type="submit" class="btn btn-secondary" style="padding:0.4rem 0.82rem;font-size:0.82rem;">
                                    &#128274; Unpublish from Members
                                </button>
                            </form>
                        <?php endif; ?>
                    </div>
                </div>

                <?php if ($isResultsPublished): ?>
                    <div class="alert alert-success" style="font-size:0.84rem;margin-bottom:1rem;padding:0.65rem 0.9rem;">
                        <strong>Live Shareable Member Link (<?= $pubModeCur === 'winners_only' ? 'Winners Only — Vote Counts Hidden' : 'Full Tally &amp; Written Report' ?>):</strong>
                        <a href="<?= htmlspecialchars($reportUrl) ?>" target="_blank" rel="noopener" style="font-weight:700;text-decoration:underline;"><?= htmlspecialchars($portalOrigin . $reportUrl) ?></a>
                        &mdash; <?= $pubModeCur === 'winners_only' ? 'members see only elected winners and aggregate turnout/quorum.' : 'members can view the Winners&rsquo; Dashboard, full written report, and download the PDF.' ?>
                    </div>
                <?php endif; ?>

                <?php if (empty($winnersList)): ?>
                    <p style="color:var(--text-muted);font-style:italic;margin:0;">No candidates have been declared elected yet (zero ballots cast or a tie-break run-off is pending).</p>
                <?php else: ?>
                    <div class="winners-cards-grid">
                        <?php foreach ($winnersList as $w): ?>
                            <article class="winner-card">
                                <div class="winner-card-avatar">
                                    <?php if (!empty($w['photo'])): ?>
                                        <img src="<?= htmlspecialchars((string)$w['photo']) ?>" alt="<?= htmlspecialchars((string)$w['candidate_name']) ?>" class="winner-avatar-img">
                                    <?php else: ?>
                                        <div class="winner-avatar-initials"><?= htmlspecialchars(mb_strtoupper(mb_substr((string)$w['candidate_name'], 0, 2, 'UTF-8'), 'UTF-8')) ?></div>
                                    <?php endif; ?>
                                </div>
                                <div class="winner-card-body">
                                    <div class="winner-card-pos"><?= htmlspecialchars((string)$w['position_title']) ?></div>
                                    <div class="winner-card-name"><?= htmlspecialchars((string)$w['candidate_name']) ?></div>
                                    <div class="winner-card-votes">
                                        <strong><?= (int)$w['votes'] ?> vote<?= (int)$w['votes'] === 1 ? '' : 's' ?></strong>
                                        <span>(<?= number_format((float)$w['percent'], 1) ?>%)</span>
                                        <?php if ($w['basis'] !== 'Primary Round'): ?>
                                            <span class="winner-runoff-tag"><?= htmlspecialchars((string)$w['basis']) ?></span>
                                        <?php endif; ?>
                                    </div>
                                </div>
                            </article>
                        <?php endforeach; ?>
                    </div>
                <?php endif; ?>

                <?php if (!empty($reportData['pending_ties'])): ?>
                    <div class="alert" style="background:#fffbeb;border:1px solid #fcd34d;color:#92400e;margin-top:0.85rem;margin-bottom:0;font-size:0.84rem;">
                        <strong>Pending Cutoff Tie-Break Run-Off:</strong> <?= htmlspecialchars(implode(', ', $reportData['pending_ties'])) ?>.
                    </div>
                <?php endif; ?>
            </section>
        <?php endif; ?>

        <?php foreach ($results['positions'] as $posId => $posRes): ?>
            <div class="card card-gold" style="margin-bottom: 1.5rem;">
                <div style="display: flex; flex-wrap: wrap; justify-content: space-between; align-items: baseline; gap: 0.5rem; margin-bottom: 1rem;">
                    <h2 class="ballot-title"><?= htmlspecialchars($posRes['title']) ?></h2>
                    <span class="status-pill status-pill-gold">
                        <?= (int)$posRes['seats'] ?> Seat<?= (int)$posRes['seats'] === 1 ? '' : 's' ?> to Fill
                    </span>
                </div>

                <?php if (!empty($posRes['classified']['has_cutoff_tie'])): ?>
                    <div class="alert" style="background: #fffbeb; border: 1px solid #f59e0b; color: #92400e; margin-bottom: 1rem;">
                        <strong>Cutoff Tie Detected:</strong> Multiple candidates are tied at <?= (int)$posRes['classified']['cutoff_tally'] ?> vote(s) across the seat cutoff.
                        <?php if (isset($pendingTies[$posId])): ?>
                            <form method="POST" action="<?= htmlspecialchars($resultsUrl) ?>" style="margin-top: 0.6rem;">
                                <input type="hidden" name="csrf_token" value="<?= htmlspecialchars($roCsrfToken) ?>">
                                <input type="hidden" name="action" value="launch_runoff">
                                <input type="hidden" name="position_id" value="<?= htmlspecialchars($posId) ?>">
                                <button type="submit" class="btn btn-primary" style="padding: 0.4rem 0.9rem; font-size: 0.84rem;">
                                    &#9889; Launch Tie-Break Run-Off (Round <?= (int)$pendingTies[$posId]['next_round_number'] ?>)
                                </button>
                            </form>
                        <?php endif; ?>
                    </div>
                <?php endif; ?>

                <div style="overflow-x: auto;">
                    <table class="data-table" style="width: 100%; border-collapse: collapse;">
                        <thead>
                            <tr>
                                <th style="text-align:left;padding:0.6rem;">Rank</th>
                                <th style="text-align:left;padding:0.6rem;">Candidate</th>
                                <th style="text-align:right;padding:0.6rem;">Votes</th>
                                <th style="text-align:right;padding:0.6rem;">Share</th>
                                <th style="text-align:left;padding:0.6rem;">Standing</th>
                            </tr>
                        </thead>
                        <tbody>
                            <?php foreach ($posRes['classified']['rows'] as $row): ?>
                                <?php
                                    $badgeStyle = match ($row['seat_status']) {
                                        'elected'     => 'background:#f0fdf4;color:#15803d;border:1px solid #86efac;',
                                        'tied_cutoff' => 'background:#fffbeb;color:#b45309;border:1px solid #fcd34d;',
                                        default       => 'background:#f1f5f9;color:#475569;border:1px solid #cbd5e1;',
                                    };
                                    $badgeText = match ($row['seat_status']) {
                                        'elected'     => 'Elected',
                                        'tied_cutoff' => 'Tied at Cutoff',
                                        default       => 'Runner-Up',
                                    };
                                ?>
                                <tr style="border-top: 1px solid var(--border-color);">
                                    <td style="padding:0.6rem;font-weight:700;">#<?= (int)$row['display_rank'] ?></td>
                                    <td style="padding:0.6rem;font-weight:600;"><?= htmlspecialchars($row['name']) ?></td>
                                    <td style="padding:0.6rem;text-align:right;font-family:monospace;font-weight:700;"><?= (int)$row['tally'] ?></td>
                                    <td style="padding:0.6rem;text-align:right;"><?= htmlspecialchars((string)$row['percent']) ?>%</td>
                                    <td style="padding:0.6rem;">
                                        <span class="status-pill" style="font-size:0.75rem;padding:0.2rem 0.6rem;<?= $badgeStyle ?>"><?= $badgeText ?></span>
                                    </td>
                                </tr>
                            <?php endforeach; ?>
                        </tbody>
                    </table>
                </div>
            </div>
        <?php endforeach; ?>
    <?php endif; ?>

    <!-- Tie-Break Run-Off Rounds Section -->
    <?php if (!empty($allRunoffs)): ?>
        <div class="card" style="margin-bottom: 1.5rem;">
            <h3 class="ballot-title" style="margin-bottom: 1rem;">Tie-Break Run-Off Rounds</h3>
            <?php foreach ($allRunoffs as $ro): ?>
                <?php $roData = $engine->getRunoffResults($ro['id']); ?>
                <div style="border: 1px solid var(--border-color); border-radius: var(--radius-sm); padding: 1rem; margin-bottom: 1rem;">
                    <div style="display:flex;flex-wrap:wrap;justify-content:space-between;align-items:center;gap:0.5rem;margin-bottom:0.75rem;">
                        <strong>Round <?= (int)$ro['round_number'] ?>: <?= htmlspecialchars($ro['position_title']) ?> (<?= (int)$ro['seats_to_fill'] ?> seat<?= (int)$ro['seats_to_fill'] === 1 ? '' : 's' ?>)</strong>
                        <div style="display:flex;gap:0.5rem;align-items:center;">
                            <?php
                                $roCast = (int)$roData['ballots_cast'];
                                $roPillText = $ro['status'] === 'open'
                                    ? 'Open (' . $roCast . ' cast)'
                                    : ($ro['status'] === 'void'
                                        ? ($roCast > 0 ? 'Void — All Abstentions (' . $roCast . ' cast)' : 'Void (0 cast)')
                                        : 'Closed (' . $roCast . ' cast)');
                            ?>
                            <span class="status-pill" style="font-size:0.78rem;"><?= htmlspecialchars($roPillText) ?></span>
                            <?php if ($ro['status'] === 'open'): ?>
                                <form method="POST" action="<?= htmlspecialchars($resultsUrl) ?>" style="display:inline;">
                                    <input type="hidden" name="csrf_token" value="<?= htmlspecialchars($roCsrfToken) ?>">
                                    <input type="hidden" name="action" value="close_runoff">
                                    <input type="hidden" name="round_id" value="<?= (int)$ro['id'] ?>">
                                    <button type="submit" class="btn btn-primary" style="padding:0.35rem 0.75rem;font-size:0.8rem;background:#b91c1c;border-color:#b91c1c;">Close Run-Off</button>
                                </form>
                            <?php elseif ($ro['status'] === 'closed'): ?>
                                <a href="<?= htmlspecialchars($resultsUrl . '?export=runoff_csv&round=' . (int)$ro['round_number']) ?>" class="btn btn-secondary" style="padding:0.35rem 0.75rem;font-size:0.8rem;">&#11015; Export CSV</a>
                            <?php endif; ?>
                        </div>
                    </div>
                    <?php if ($ro['status'] === 'closed'): ?>
                        <table style="width:100%;border-collapse:collapse;">
                            <?php foreach ($roData['classified']['rows'] as $rRow): ?>
                                <tr style="border-top:1px solid var(--border-color);">
                                    <td style="padding:0.45rem;">#<?= (int)$rRow['display_rank'] ?> <?= htmlspecialchars($rRow['name']) ?></td>
                                    <td style="padding:0.45rem;text-align:right;font-family:monospace;font-weight:700;"><?= (int)$rRow['tally'] ?></td>
                                    <td style="padding:0.45rem;text-align:right;"><?= htmlspecialchars($rRow['seat_status']) ?></td>
                                </tr>
                            <?php endforeach; ?>
                        </table>
                    <?php elseif ($ro['status'] === 'void'): ?>
                        <?php if ($roCast > 0): ?>
                            <p style="font-size:0.86rem;color:#92400e;"><strong>Void Round (All Abstentions &mdash; <?= $roCast ?> ballot<?= $roCast === 1 ? '' : 's' ?> cast, 0 candidate votes):</strong> No candidate received votes; the prior cutoff tie remains open and a new run-off can be launched above.</p>
                        <?php else: ?>
                            <p style="font-size:0.86rem;color:#92400e;"><strong>Void Round (0 Ballots Cast):</strong> Closed without ballots; the prior cutoff tie remains open and a new run-off can be launched above.</p>
                        <?php endif; ?>
                    <?php else: ?>
                        <p style="font-size:0.86rem;color:var(--text-secondary);">Ballot box sealed while run-off voting is open. Members can reuse their existing personal voting link to cast a run-off ballot.</p>
                    <?php endif; ?>
                </div>
            <?php endforeach; ?>
        </div>
    <?php endif; ?>

    <!-- Electorate Roster (AGM Attendance & Early Voting, or Standalone Turnout) -->
    <?php
        $hasExistingEarlyGrants = !$pollsFormallyClosed && !empty(array_filter(
            $quorum['roster'],
            static fn(array $row): bool => empty($row['consumed']) && !empty($row['early_vote_allowed'])
        ));
        $showEarlyVoteCol = !$pollsFormallyClosed && ($tenant->allowEarlyVoting || $hasExistingEarlyGrants);
        $rosterHeading = $isAgmMode
            ? ($showEarlyVoteCol ? 'Accredited Electorate, Attendance &amp; Early Voting' : 'Accredited Electorate &amp; Attendance')
            : ($showEarlyVoteCol ? 'Accredited Voters &amp; Early Voting' : 'Accredited Voters &amp; Ballot Status');
        $rosterTableClasses = 'roster-table ' . ($isAgmMode ? 'mode-agm' : 'mode-standalone') . ($showEarlyVoteCol ? ' has-early-col' : ' no-early-col');
    ?>
    <div class="card roster-card" style="margin-bottom: 1.5rem;">
        <div style="display:flex;flex-wrap:wrap;justify-content:space-between;align-items:baseline;gap:0.5rem;margin-bottom:0.75rem;">
            <h3 class="ballot-title" style="margin:0;"><?= $rosterHeading ?></h3>
            <span class="status-pill" style="font-size:0.74rem;padding:0.18rem 0.55rem;background:#f1f5f9;color:#334155;border:1px solid #cbd5e1;">
                <?= $isAgmMode ? 'AGM / Meeting Election' : 'Standalone Election' ?>
                <?php if ($isAgmMode && $tenant->maxProxiesPerHolder > 0): ?>
                    &bull; Max <?= (int)$tenant->maxProxiesPerHolder ?> Prox<?= (int)$tenant->maxProxiesPerHolder === 1 ? 'y' : 'ies' ?> / Holder
                <?php endif; ?>
            </span>
            <div style="display:flex;gap:0.45rem;flex-wrap:wrap;margin-top:0.35rem;">
                <a href="<?= htmlspecialchars($tenant->url('verify')) ?>" class="btn btn-secondary" style="padding:0.25rem 0.6rem;font-size:0.76rem;">&#128274; Verification Board</a>
                <?php if ($tenant->hasScrutineerAccess()): ?>
                    <a href="<?= htmlspecialchars($tenant->url('scrutineer')) ?>" class="btn btn-secondary" style="padding:0.25rem 0.6rem;font-size:0.76rem;">&#128065; Scrutineer Console</a>
                <?php endif; ?>
            </div>
        </div>
        <div class="roster-table-wrap">
            <table class="<?= $rosterTableClasses ?>">
                <thead>
                    <tr>
                        <th>Member</th>
                        <th>Group</th>
                        <?php if ($isAgmMode): ?>
                            <th>Attendance</th>
                        <?php endif; ?>
                        <th>Ballot Status</th>
                        <?php if ($showEarlyVoteCol): ?>
                            <th>Early Vote</th>
                        <?php endif; ?>
                        <?php if ($isDesignEditable): ?>
                            <th style="text-align:right;">Review</th>
                        <?php endif; ?>
                    </tr>
                </thead>
                <tbody>
                    <?php foreach ($quorum['roster'] as $m): ?>
                        <tr id="voter-row-<?= (int)$m['id'] ?>" class="roster-row" data-voter-id="<?= (int)$m['id'] ?>">
                            <td class="roster-cell roster-cell-member" data-label="Member">
                                <span class="roster-member-name"><?= htmlspecialchars($m['member_name']) ?></span>
                            </td>
                            <td class="roster-cell roster-cell-group" data-label="Group">
                                <?= htmlspecialchars((string)$m['member_group']) ?>
                            </td>
                            <?php if ($isAgmMode): ?>
                                <td class="roster-cell roster-cell-attendance" data-label="Attendance">
                                    <form method="POST" action="<?= htmlspecialchars($resultsUrl) ?>" class="roster-attendance-form">
                                        <input type="hidden" name="csrf_token" value="<?= htmlspecialchars($roCsrfToken) ?>">
                                        <input type="hidden" name="action" value="set_attendance">
                                        <input type="hidden" name="voter_id" value="<?= (int)$m['id'] ?>">
                                        <input type="hidden" name="proxy_holder" value="<?= htmlspecialchars((string)($m['proxy_holder'] ?? '')) ?>">
                                        <select name="status" class="attendance-status-select" aria-label="Attendance for <?= htmlspecialchars($m['member_name']) ?>" data-member-name="<?= htmlspecialchars($m['member_name']) ?>" data-current-status="<?= htmlspecialchars((string)$m['attendance_status']) ?>"<?= $pollsFormallyClosed ? ' disabled title="Attendance is locked after formal poll closure"' : '' ?>>
                                            <?php foreach (['Pending', 'Present', 'Proxy', 'Apology'] as $st): ?>
                                                <option value="<?= $st ?>" <?= ($m['attendance_status'] === $st) ? 'selected' : '' ?>><?= $st ?></option>
                                            <?php endforeach; ?>
                                        </select>
                                    </form>
                                    <span class="roster-proxy-note"<?= empty($m['proxy_holder']) ? ' hidden' : '' ?>><?= !empty($m['proxy_holder']) ? '(Proxy: ' . htmlspecialchars((string)$m['proxy_holder']) . ')' : '' ?></span>
                                </td>
                            <?php endif; ?>
                            <td class="roster-cell roster-cell-ballot" data-label="Ballot">
                                <?= !empty($m['consumed']) ? '<span class="roster-ballot-voted">&#10003; Voted</span>' : '<span class="roster-ballot-pending">Not Yet Voted</span>' ?>
                            </td>
                            <?php if ($showEarlyVoteCol): ?>
                                <td class="roster-cell roster-cell-early" data-label="Early Vote">
                                    <?php if (empty($m['consumed']) && ($tenant->allowEarlyVoting || !empty($m['early_vote_allowed']))): ?>
                                        <form method="POST" action="<?= htmlspecialchars($resultsUrl) ?>" class="roster-early-form" data-allow-early-voting="<?= $tenant->allowEarlyVoting ? '1' : '0' ?>">
                                            <input type="hidden" name="csrf_token" value="<?= htmlspecialchars($roCsrfToken) ?>">
                                            <input type="hidden" name="action" value="toggle_early_vote">
                                            <input type="hidden" name="voter_id" value="<?= (int)$m['id'] ?>">
                                            <input type="hidden" name="allow" value="<?= !empty($m['early_vote_allowed']) ? '0' : '1' ?>">
                                            <button type="submit" class="btn btn-secondary roster-early-btn<?= !empty($m['early_vote_allowed']) ? ' is-early-allowed' : '' ?>">
                                                <?= !empty($m['early_vote_allowed']) ? 'Revoke Early' : 'Allow Early' ?>
                                            </button>
                                        </form>
                                    <?php else: ?>
                                        <span class="roster-early-na">&mdash;</span>
                                    <?php endif; ?>
                                </td>
                            <?php endif; ?>
                            <?php if ($isDesignEditable): ?>
                                <td class="roster-cell" data-label="Review" style="text-align:right;">
                                    <form method="POST" action="<?= htmlspecialchars($resultsUrl) ?>" data-confirm="Remove <?= htmlspecialchars((string)$m['member_name']) ?> from the accredited voter roll?" style="display:inline;margin:0;">
                                        <input type="hidden" name="csrf_token" value="<?= htmlspecialchars($roCsrfToken) ?>">
                                        <input type="hidden" name="action" value="remove_voter">
                                        <input type="hidden" name="voter_id" value="<?= (int)$m['id'] ?>">
                                        <button type="submit" class="btn btn-secondary" style="padding:0.18rem 0.5rem;font-size:0.72rem;color:#b91c1c;border-color:#fca5a5;">Remove</button>
                                    </form>
                                </td>
                            <?php endif; ?>
                        </tr>
                    <?php endforeach; ?>
                </tbody>
            </table>
        </div>
    </div>

    <!-- Voter Invitation & Email Dispatch Console -->
    <?php
        $mailMode = Mailer::transportMode($tenant);
        $mailModeLabel = Mailer::transportLabel($mailMode);
        $dispatchRowsForUi = !$tenant->isSandbox() ? TenantManager::buildDispatchRowsForInstance($tenant, $portalOrigin, false) : [];
        $dispatchById = [];
        foreach ($dispatchRowsForUi as $dr) {
            if (!empty($dr['voter_id'])) {
                $dispatchById[(int)$dr['voter_id']] = $dr;
            }
        }
        $latestDispatches = $engine->getLatestDispatchesByVoter();
        $emailableCount = 0;
        $dispatchedCount = 0;
        foreach ($quorum['roster'] as $rm) {
            $dr = $dispatchById[(int)$rm['id']] ?? null;
            $em = trim((string)($dr['email'] ?? ($rm['email'] ?? '')));
            if ($em !== '') {
                $emailableCount++;
            }
            $log = $latestDispatches[(int)$rm['id']] ?? null;
            if ($log && in_array((string)$log['status'], ['sent', 'simulated'], true)) {
                $dispatchedCount++;
            }
        }
    ?>
    <section id="voter-dispatch" class="card" style="margin-bottom: 1.5rem;">
        <div style="display:flex;flex-wrap:wrap;justify-content:space-between;align-items:flex-start;gap:0.75rem;margin-bottom:0.85rem;">
            <div>
                <h3 class="ballot-title" style="margin-bottom:0.2rem;">Voter Access Codes &amp; Email Dispatch</h3>
                <p style="font-size:0.84rem;color:var(--text-secondary);margin:0;">
                    Plaintext voting codes are never stored on disk; they are computed on demand from the encrypted organization key and dispatched via CSV or 1-click email.
                </p>
            </div>
            <span class="status-pill" style="font-size:0.74rem;padding:0.22rem 0.6rem;background:<?= $mailMode === 'locked_sandbox' ? '#fffbeb;color:#b45309;border:1px solid #fcd34d;' : ($mailMode === 'simulated' ? '#eff6ff;color:#1d4ed8;border:1px solid #93c5fd;' : '#f0fdf4;color:#15803d;border:1px solid #86efac;') ?>">
                <?= htmlspecialchars($mailModeLabel) ?>
            </span>
        </div>

        <?php if ($tenant->isSandbox()): ?>
            <div class="alert" style="background:#fffbeb;border:1px solid #fcd34d;color:#92400e;font-size:0.86rem;margin:0;">
                <strong>Locked in Unpaid Sandbox:</strong> Official Voter Codes CSV download and 1-click Email Dispatch unlock immediately once your organization is activated to Live Production. Use your sandbox code <code><?= htmlspecialchars($tenant->testVoterToken) ?></code> to rehearse voting.
            </div>
        <?php else: ?>
            <?php if ($isDesignEditable): ?>
                <form method="POST" action="<?= htmlspecialchars($resultsUrl) ?>" style="display:flex;flex-wrap:wrap;gap:0.5rem;align-items:center;padding:0.65rem 0.85rem;background:#eff6ff;border:1px solid #bfdbfe;border-radius:var(--radius-sm);margin-bottom:0.85rem;">
                    <input type="hidden" name="csrf_token" value="<?= htmlspecialchars($roCsrfToken) ?>">
                    <input type="hidden" name="action" value="add_voters">
                    <input type="hidden" name="return_anchor" value="#voter-dispatch">
                    <input type="text" name="voter_csv_text" required placeholder="Quick add voter: E.G,egmgem@gmail.com,Y" aria-label="Quick add voter CSV row" style="flex:1;min-width:220px;padding:0.38rem 0.65rem;font-size:0.83rem;border:1px solid #93c5fd;border-radius:6px;background:#ffffff;">
                    <button type="submit" class="btn btn-primary" style="padding:0.38rem 0.8rem;font-size:0.8rem;">+ Add Voter</button>
                </form>
            <?php endif; ?>
            <div style="display:flex;flex-wrap:wrap;justify-content:space-between;align-items:center;gap:0.65rem;padding:0.75rem 0.9rem;background:#f8fafc;border:1px solid var(--border-color);border-radius:var(--radius-sm);margin-bottom:1rem;">
                <div style="font-size:0.85rem;color:var(--text-secondary);">
                    <strong><?= $dispatchedCount ?></strong> of <strong><?= $emailableCount ?></strong> accredited voters with email dispatched
                </div>
                <div style="display:flex;flex-wrap:wrap;gap:0.5rem;">
                    <a href="<?= htmlspecialchars($resultsUrl . '?export=dispatch') ?>" class="btn btn-secondary" style="padding:0.38rem 0.8rem;font-size:0.82rem;">&#11015; Download Voter Codes CSV</a>
                    <form method="POST" action="<?= htmlspecialchars($resultsUrl) ?>" style="display:inline;margin:0;">
                        <input type="hidden" name="csrf_token" value="<?= htmlspecialchars($roCsrfToken) ?>">
                        <input type="hidden" name="action" value="send_voter_email">
                        <input type="hidden" name="dispatch_scope" value="all_pending">
                        <button type="submit" class="btn btn-primary" style="padding:0.38rem 0.85rem;font-size:0.82rem;">
                            <?= $mailMode === 'simulated' ? '&#9993; Simulate Sending All Pending' : '&#9993; Email All Pending Voters' ?>
                        </button>
                    </form>
                </div>
            </div>

            <?php if (is_array($lastEmailPreview) && !empty($lastEmailPreview['subject'])): ?>
                <div class="card card-gold" style="margin-bottom:1rem;padding:1rem;background:#fffdf7;">
                    <div style="display:flex;flex-wrap:wrap;justify-content:space-between;align-items:center;gap:0.5rem;margin-bottom:0.6rem;">
                        <strong style="color:var(--brand-primary-dark);font-size:0.9rem;">
                            &#9993; <?= ($lastEmailPreview['status'] ?? '') === 'simulated' ? 'Live Demo Email Preview (Simulated Delivery)' : 'Last Dispatched Invitation Email' ?>
                        </strong>
                        <?php if (!empty($lastEmailPreview['voting_link'])): ?>
                            <a href="<?= htmlspecialchars((string)$lastEmailPreview['voting_link']) ?>" target="_blank" rel="noopener" class="btn btn-primary" style="padding:0.28rem 0.7rem;font-size:0.78rem;">Open Voter&rsquo;s Personal Link &rarr;</a>
                        <?php endif; ?>
                    </div>
                    <div style="font-size:0.8rem;color:var(--text-secondary);margin-bottom:0.55rem;line-height:1.5;word-break:break-word;">
                        <div><strong>To:</strong> <?= htmlspecialchars((string)($lastEmailPreview['member_name'] ?? '')) ?> &lt;<?= htmlspecialchars((string)($lastEmailPreview['to'] ?? '')) ?>&gt;</div>
                        <div><strong>Subject:</strong> <?= htmlspecialchars((string)($lastEmailPreview['subject'] ?? '')) ?></div>
                        <div><strong>Access Code:</strong> <code><?= htmlspecialchars((string)($lastEmailPreview['access_code'] ?? '')) ?></code></div>
                    </div>
                    <pre style="margin:0;padding:0.75rem;background:#ffffff;border:1px solid var(--border-color);border-radius:6px;font-size:0.76rem;line-height:1.5;white-space:pre-wrap;word-break:break-word;color:var(--text-primary);"><?= htmlspecialchars((string)($lastEmailPreview['text'] ?? '')) ?></pre>
                </div>
            <?php endif; ?>

            <div style="overflow-x:auto;max-width:100%;">
                <table style="width:100%;border-collapse:collapse;font-size:0.83rem;">
                    <thead>
                        <tr>
                            <th style="text-align:left;padding:0.45rem;">Member</th>
                            <th style="text-align:left;padding:0.45rem;">Email</th>
                            <th style="text-align:left;padding:0.45rem;">Dispatch Status</th>
                            <th style="text-align:right;padding:0.45rem;">Action</th>
                        </tr>
                    </thead>
                    <tbody>
                        <?php foreach ($quorum['roster'] as $m): ?>
                            <?php
                                $vid = (int)$m['id'];
                                $dr = $dispatchById[$vid] ?? null;
                                $memberEmail = trim((string)($dr['email'] ?? ($m['email'] ?? '')));
                                $dLog = $latestDispatches[$vid] ?? null;
                                $dStatus = $dLog ? (string)$dLog['status'] : 'not_sent';
                            ?>
                            <tr style="border-top:1px solid var(--border-color);">
                                <td style="padding:0.45rem;"><strong><?= htmlspecialchars((string)$m['member_name']) ?></strong></td>
                                <td style="padding:0.45rem;color:var(--text-secondary);word-break:break-word;"><?= $memberEmail !== '' ? htmlspecialchars($memberEmail) : '<span style="color:var(--text-muted);">No email</span>' ?></td>
                                <td style="padding:0.45rem;">
                                    <?php if ($dStatus === 'sent'): ?>
                                        <span style="color:#15803d;font-weight:600;">&#10003; Sent</span> <span style="font-size:0.74rem;color:var(--text-muted);"><?= htmlspecialchars((string)$dLog['dispatched_at']) ?></span>
                                    <?php elseif ($dStatus === 'simulated'): ?>
                                        <span style="color:#1d4ed8;font-weight:600;">&#10003; Simulated</span> <span style="font-size:0.74rem;color:var(--text-muted);"><?= htmlspecialchars((string)$dLog['dispatched_at']) ?></span>
                                    <?php elseif ($dStatus === 'sending'): ?>
                                        <span style="color:#b45309;font-weight:600;">&#9203; Pending Confirmation</span> <span style="font-size:0.74rem;color:var(--text-muted);"><?= htmlspecialchars((string)$dLog['dispatched_at']) ?></span>
                                    <?php elseif ($dStatus === 'failed'): ?>
                                        <span style="color:#b91c1c;font-weight:600;">Failed</span>
                                    <?php else: ?>
                                        <span style="color:var(--text-muted);">Not Sent</span>
                                    <?php endif; ?>
                                </td>
                                <td style="padding:0.45rem;text-align:right;white-space:nowrap;">
                                    <?php if ($memberEmail !== '' && empty($m['consumed'])): ?>
                                        <form method="POST" action="<?= htmlspecialchars($resultsUrl) ?>" style="display:inline;margin:0;">
                                            <input type="hidden" name="csrf_token" value="<?= htmlspecialchars($roCsrfToken) ?>">
                                            <input type="hidden" name="action" value="send_voter_email">
                                            <input type="hidden" name="dispatch_scope" value="single">
                                            <input type="hidden" name="voter_id" value="<?= $vid ?>">
                                            <button type="submit" class="btn btn-secondary" style="padding:0.22rem 0.55rem;font-size:0.75rem;">
                                                <?= in_array($dStatus, ['sent', 'simulated'], true) ? 'Resend' : ($mailMode === 'simulated' ? 'Send Demo Email' : 'Send Email') ?>
                                            </button>
                                        </form>
                                    <?php elseif (!empty($m['consumed'])): ?>
                                        <span style="font-size:0.75rem;color:var(--text-muted);">Voted</span>
                                    <?php else: ?>
                                        <span style="font-size:0.75rem;color:var(--text-muted);">&mdash;</span>
                                    <?php endif; ?>
                                </td>
                            </tr>
                        <?php endforeach; ?>
                    </tbody>
                </table>
            </div>
        <?php endif; ?>
    </section>

    <div id="ro-toast" class="ro-toast" role="status" aria-live="polite" hidden></div>

    <!-- Confirm Design & Finalize Portal Modal -->
    <?php if (!$tenant->isDemo && $tenant->isInReviewMode() && !$pollsFormallyClosed): ?>
    <div id="finalize-design-modal" class="modal-overlay" role="dialog" aria-modal="true" aria-labelledby="finalize-design-title">
        <div class="modal-content">
            <h3 id="finalize-design-title" class="ballot-title" style="margin-bottom: 0.5rem;">Confirm Design &amp; Bake Portal in Stone</h3>
            <p style="color: var(--text-secondary); margin-bottom: 0.85rem; line-height: 1.55;">
                Once you confirm design for <strong><?= htmlspecialchars($tenant->orgName) ?></strong>, your <strong>voter roll (<?= (int)$results['total_voters'] ?> voters)</strong>, <strong>ballot candidates</strong>, and <strong>election timings</strong> will be permanently locked and can no longer be edited.
            </p>
            <form method="POST" action="<?= htmlspecialchars($resultsUrl) ?>">
                <input type="hidden" name="csrf_token" value="<?= htmlspecialchars($roCsrfToken) ?>">
                <input type="hidden" name="action" value="finalize_design">
                <input type="hidden" name="reset_test_data" value="0">
                <label style="display:flex;align-items:flex-start;gap:0.5rem;padding:0.65rem 0.75rem;background:#f8fafc;border:1px solid var(--border-color);border-radius:6px;margin-bottom:1rem;font-size:0.84rem;color:var(--text-primary);">
                    <input type="checkbox" name="reset_test_data" value="1" checked style="margin-top:0.2rem;">
                    <span>Clear any rehearsal/test ballots, attendance marks, and test dispatch logs before locking (Recommended).</span>
                </label>
                <div style="display:flex;gap:0.75rem;justify-content:flex-end;">
                    <button type="button" id="finalize-design-modal-cancel" class="btn btn-secondary">Cancel</button>
                    <button type="submit" class="btn btn-primary" style="background:#15803d;border-color:#15803d;">&#128274; Confirm &amp; Finalize Portal</button>
                </div>
            </form>
        </div>
    </div>
    <?php endif; ?>

    <!-- Close Polls Confirmation Modal -->
    <div id="close-polls-modal" class="modal-overlay" role="dialog" aria-modal="true" aria-labelledby="close-polls-title">
        <div class="modal-content">
            <h3 id="close-polls-title" class="ballot-title" style="margin-bottom: 0.5rem;">Confirm Formal Poll Closure</h3>
            <p style="color: var(--text-secondary); margin-bottom: 1rem;">
                <strong><?= (int)$results['ballots_cast'] ?></strong> of <strong><?= (int)$results['total_voters'] ?></strong> accredited voters have cast ballots (<strong><?= max(0, (int)$results['total_voters'] - (int)$results['ballots_cast']) ?></strong> remaining).
                <?= !$canResetElection ? ' On production, closing polls is permanent and cannot be undone.' : ' Closing polls will unlock the final candidate standings.' ?>
            </p>
            <div style="display:flex;gap:0.75rem;justify-content:flex-end;">
                <button type="button" id="close-polls-modal-cancel" class="btn btn-secondary">Cancel</button>
                <form method="POST" action="<?= htmlspecialchars($resultsUrl) ?>" style="display:inline;">
                    <input type="hidden" name="csrf_token" value="<?= htmlspecialchars($roCsrfToken) ?>">
                    <input type="hidden" name="action" value="close_polls">
                    <button type="submit" class="btn btn-primary" style="background:#b91c1c;border-color:#b91c1c;">Confirm &amp; Close Polls</button>
                </form>
            </div>
        </div>
    </div>

    <script src="/assets/js/results.js?v=<?= htmlspecialchars(EE_APP_VERSION) ?>"></script>
<?php endif; ?>

<script src="/assets/js/password-toggle.js?v=<?= htmlspecialchars(EE_APP_VERSION) ?>"></script>
<?php require EE_ROOT . '/src/Views/layout_bottom.php'; ?>
