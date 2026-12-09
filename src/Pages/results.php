<?php
/**
 * Returning Officer & Scrutineer Command Center (Multi-Position, Quorum, Sealed Tally, Tie-Break Run-Offs).
 * Expected variable from router.php:
 *   \ElectionEngine\TenantConfig $tenant
 */

use ElectionEngine\VoteEngine;
use ElectionEngine\ElectionRuleException;
use ElectionEngine\TenantManager;
use ElectionEngine\Mailer;

ee_start_session(true);

$engine = new VoteEngine($tenant);
$clientIp = VoteEngine::getTrustedClientIp();
$resultsUrl = $tenant->url('results');

$now = time();
$lockoutWindow = 900;
$maxPerIpAttempts = 5;
$roIdleTimeout = 1800;
$roAbsoluteTimeout = 14400;

$roLoginCsrfToken = ee_csrf_token($tenant->tenantId, 'ro_login_csrf');
$rateLimit = $engine->checkRateLimit('ro_login', $clientIp, $lockoutWindow, $maxPerIpAttempts);
$isLockedOut = !$rateLimit['allowed'];
$remainingLockout = (int)$rateLimit['retry_after'];
$authError = (string)ee_session_get($tenant->tenantId, 'ro_auth_error', '');
if ($authError !== '') {
    ee_session_unset($tenant->tenantId, 'ro_auth_error');
}

// Enforce RO session idle & absolute expiry
if (ee_session_get($tenant->tenantId, 'registrar_authenticated', false)) {
    $authAt = (int)ee_session_get($tenant->tenantId, 'ro_auth_at', 0);
    $lastActivity = (int)ee_session_get($tenant->tenantId, 'ro_last_activity', 0);
    if ($authAt <= 0 || ($now - $authAt) > $roAbsoluteTimeout || ($lastActivity > 0 && ($now - $lastActivity) > $roIdleTimeout)) {
        ee_session_unset($tenant->tenantId, 'registrar_authenticated', 'ro_auth_at', 'ro_last_activity', 'ro_csrf_token');
        $authError = 'Your Returning Officer session expired due to inactivity. Please sign in again.';
    } else {
        ee_session_set($tenant->tenantId, 'ro_last_activity', $now);
    }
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
            ee_session_set($tenant->tenantId, 'registrar_authenticated', true);
            ee_session_set($tenant->tenantId, 'ro_auth_at', $now);
            ee_session_set($tenant->tenantId, 'ro_last_activity', $now);
            ee_session_set($tenant->tenantId, 'ro_csrf_token', bin2hex(random_bytes(24)));
            ee_session_set($tenant->tenantId, 'ro_login_csrf', bin2hex(random_bytes(24)));
            $roLoginCsrfToken = ee_csrf_token($tenant->tenantId, 'ro_login_csrf');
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

$isAuthenticated = (bool)ee_session_get($tenant->tenantId, 'registrar_authenticated', false);
$isSuperAdmin = ee_is_super_admin_session();
$isAgmMode = $tenant->isAgmMode();
$roCsrfToken = ee_csrf_token($tenant->tenantId, 'ro_csrf_token');
$canResetElection = ($tenant->isDemo || EE_APP_ENV === 'preview' || EE_APP_ENV === 'development');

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

$flashMsg = (string)ee_session_get($tenant->tenantId, 'ro_flash_msg', '');
$flashErr = (string)ee_session_get($tenant->tenantId, 'ro_flash_err', '');
$lastEmailPreview = ee_session_get($tenant->tenantId, 'ro_last_email_preview', null);
ee_session_unset($tenant->tenantId, 'ro_flash_msg', 'ro_flash_err', 'ro_last_email_preview');

$scheme = ((!empty($_SERVER['HTTPS']) && $_SERVER['HTTPS'] !== 'off') || (($_SERVER['SERVER_PORT'] ?? '') == '443')) ? 'https' : 'http';
$host = (isset($_SERVER['HTTP_HOST']) && is_string($_SERVER['HTTP_HOST']) && preg_match('/^[a-zA-Z0-9.:-]+$/', $_SERVER['HTTP_HOST']))
    ? $_SERVER['HTTP_HOST']
    : 'elections.ericgitonga.com';
$portalOrigin = $scheme . '://' . $host;

// Handle Authenticated POST Actions
if ($isAuthenticated && ($_SERVER['REQUEST_METHOD'] ?? '') === 'POST' && isset($_POST['action'])) {
    $action = is_string($_POST['action']) ? $_POST['action'] : '';
    $postedCsrf = (isset($_POST['csrf_token']) && is_string($_POST['csrf_token'])) ? $_POST['csrf_token'] : '';
    if ($postedCsrf === '' || !hash_equals($roCsrfToken, $postedCsrf)) {
        if ($isAjaxRequest) {
            $sendJson(403, ['ok' => false, 'error' => 'Security token expired. Please refresh and try again.']);
        }
        ee_session_set($tenant->tenantId, 'ro_flash_err', 'Security token expired. Please try that action again.');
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
                ee_session_unset($tenant->tenantId, 'registrar_authenticated', 'ro_auth_at', 'ro_last_activity', 'ro_csrf_token');
                if (php_sapi_name() !== 'cli' && session_status() === PHP_SESSION_ACTIVE) {
                    session_regenerate_id(true);
                }
                ee_session_set($tenant->tenantId, 'ro_login_csrf', bin2hex(random_bytes(24)));
                break;

            case 'close_polls':
                $engine->setPollsClosed(true, true, $tenant->isDemo || EE_APP_ENV === 'preview');
                ee_session_set($tenant->tenantId, 'ro_flash_msg', 'Polls formally closed. Final candidate standings and certified CSV exports are now unlocked.');
                break;

            case 'reopen_polls':
                $engine->setPollsClosed(false, false, true);
                ee_session_set($tenant->tenantId, 'ro_flash_msg', 'Polls reopened (available in Demo/Preview mode only).');
                break;

            case 'reset_election':
                $engine->resetElectionState($tenant->isDemo);
                ee_session_set(
                    $tenant->tenantId,
                    'ro_flash_msg',
                    $isAgmMode
                        ? 'All test votes, turnout, run-offs, and attendance records have been reset cleanly.'
                        : 'All test votes, turnout, and run-offs have been reset cleanly.'
                );
                break;

            case 'set_attendance':
                $voterId = (int)($_POST['voter_id'] ?? 0);
                $ajaxVoterId = $voterId;
                $redirectAnchor = $voterId > 0 ? ('#voter-row-' . $voterId) : '';
                $status = is_string($_POST['status'] ?? null) ? $_POST['status'] : '';
                $proxyHolder = is_string($_POST['proxy_holder'] ?? null) ? $_POST['proxy_holder'] : null;
                $engine->setAttendanceStatus($voterId, $status, $proxyHolder);
                $ajaxSuccessMsg = 'Member attendance updated.';
                if (!$isAjaxRequest) {
                    ee_session_set($tenant->tenantId, 'ro_flash_msg', $ajaxSuccessMsg);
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
                        ee_session_set($tenant->tenantId, 'ro_flash_msg', $ajaxSuccessMsg);
                    }
                } else {
                    $ajaxErrorMsg = 'Unable to update early voting permission (member may have already voted or polls are closed).';
                    if (!$isAjaxRequest) {
                        ee_session_set($tenant->tenantId, 'ro_flash_err', $ajaxErrorMsg);
                    }
                }
                break;

            case 'launch_runoff':
                $posId = is_string($_POST['position_id'] ?? null) ? $_POST['position_id'] : null;
                $launched = $engine->launchRunoffFromTie($posId);
                ee_session_set($tenant->tenantId, 'ro_flash_msg', sprintf(
                    'Tie-Break Run-Off Round %d opened for %s (%d seat%s).',
                    $launched['round_number'],
                    $launched['position_title'],
                    $launched['seats_to_fill'],
                    $launched['seats_to_fill'] === 1 ? '' : 's'
                ));
                break;

            case 'close_runoff':
                $roundId = (int)($_POST['round_id'] ?? 0);
                $engine->closeRunoffRound($roundId);
                ee_session_set($tenant->tenantId, 'ro_flash_msg', 'Tie-break run-off round formally closed. Results are now unlocked.');
                break;

            case 'send_voter_email':
                $redirectAnchor = '#voter-dispatch';
                if ($tenant->isSandbox()) {
                    throw new ElectionRuleException('Voter email dispatch is locked while this organization is in Unpaid Sandbox mode. Activate the organization to unlock live dispatch.');
                }
                $dispatchRows = TenantManager::buildDispatchRowsForInstance($tenant, $portalOrigin);
                if (empty($dispatchRows)) {
                    throw new ElectionRuleException('No accredited voter dispatch roster found for this organization.');
                }
                $qData = $engine->getQuorumStats();
                $rosterByName = [];
                $rosterById = [];
                foreach ($qData['roster'] as $rm) {
                    $rosterById[(int)$rm['id']] = $rm;
                    $rosterByName[strtolower(trim((string)$rm['member_name']))] = $rm;
                }
                $existingLog = $engine->getLatestDispatchesByVoter();
                $scope = (string)($_POST['dispatch_scope'] ?? 'single');
                $targetVoterId = (int)($_POST['voter_id'] ?? 0);

                $sentCount = 0;
                $failCount = 0;
                $lastPreview = null;
                $firstError = '';

                foreach ($dispatchRows as $dr) {
                    $matched = $rosterByName[strtolower(trim((string)$dr['member_name']))] ?? null;
                    $vid = $matched ? (int)$matched['id'] : 0;
                    if ($scope === 'single') {
                        if ($vid !== $targetVoterId || $targetVoterId <= 0) {
                            continue;
                        }
                    } else {
                        // Batch 'all_pending': skip already sent/simulated or already voted
                        if ($vid > 0 && isset($existingLog[$vid]) && in_array((string)$existingLog[$vid]['status'], ['sent', 'simulated'], true)) {
                            continue;
                        }
                        if ($matched && !empty($matched['consumed'])) {
                            continue;
                        }
                    }
                    $res = Mailer::sendInvitation($tenant, $dr);
                    if ($vid > 0) {
                        $engine->recordDispatchEvent($vid, (string)($dr['email'] ?? ''), $res['status'], $res['transport'], $res['message']);
                    }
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
                    ee_session_set($tenant->tenantId, 'ro_last_email_preview', $lastPreview);
                }
                if ($sentCount > 0) {
                    $verb = ($tenant->isDemo || EE_APP_ENV === 'preview') ? 'Simulated live delivery of' : 'Dispatched';
                    ee_session_set($tenant->tenantId, 'ro_flash_msg', "{$verb} {$sentCount} voter invitation email" . ($sentCount === 1 ? '' : 's') . '. Review the live email preview below.');
                } elseif ($firstError !== '') {
                    ee_session_set($tenant->tenantId, 'ro_flash_err', $firstError);
                } else {
                    ee_session_set($tenant->tenantId, 'ro_flash_msg', 'All eligible unvoted members with email addresses have already been dispatched.');
                }
                break;
        }
    } catch (ElectionRuleException $e) {
        $ajaxErrorMsg = $e->getMessage();
        if (!$isAjaxRequest) {
            ee_session_set($tenant->tenantId, 'ro_flash_err', $ajaxErrorMsg);
        }
    } catch (\Throwable $e) {
        error_log('RO action error: ' . $e->getMessage());
        $ajaxErrorMsg = 'Action failed. Please try again.';
        if (!$isAjaxRequest) {
            ee_session_set($tenant->tenantId, 'ro_flash_err', $ajaxErrorMsg);
        }
    }

    if ($isAjaxRequest) {
        if ($ajaxErrorMsg !== '') {
            $sendJson(422, ['ok' => false, 'error' => $ajaxErrorMsg]);
        }
        $freshQuorum = $engine->getQuorumStats();
        $freshVerified = $isAgmMode ? $engine->getVerifiedMeetingQuorum((int)$freshQuorum['required_count']) : null;
        $freshQuorumSatisfied = !$tenant->quorumEnabled || (
            $freshQuorum['required_count'] <= 0
            || $freshQuorum['ballots_cast'] >= $freshQuorum['required_count']
            || ($isAgmMode && ($freshQuorum['deliberative_count'] >= $freshQuorum['required_count'] || $freshVerified !== null))
        );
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
$quorumSatisfied = !$tenant->quorumEnabled || ($quorum !== null && (
    $quorum['required_count'] <= 0
    || $quorum['ballots_cast'] >= $quorum['required_count']
    || ($isAgmMode && ($quorum['deliberative_count'] >= $quorum['required_count'] || $verifiedQuorum !== null))
));

$isBeforeTallyReveal = (!$tenant->isDemo && EE_APP_ENV !== 'preview' && $tenant->tallyRevealDelaySeconds > 0 && time() < $tenant->tallyRevealTimestamp);
$isTallySealed = $isBeforeTallyReveal || !$pollsFormallyClosed;
$canClosePolls = !$pollsFormallyClosed && ($tenant->isDemo || EE_APP_ENV === 'preview' || (!$isBeforeTallyReveal && $quorumSatisfied));

// CSV Exports (authenticated only)
if ($isAuthenticated && isset($_GET['export']) && is_string($_GET['export'])) {
    $exportType = $_GET['export'];
    $writeRow = static function ($stream, array $cells): void {
        fputcsv($stream, array_map([VoteEngine::class, 'sanitizeCsvCell'], $cells));
    };
    $slugPrefix = strtoupper($tenant->shortCode);

    if ($exportType === 'csv') {
        if ($isTallySealed) {
            http_response_code(403);
            exit('Candidate results CSV remains sealed until polls are formally closed.');
        }
        $res = $engine->getResults();
        header('Content-Type: text/csv; charset=utf-8');
        header('Content-Disposition: attachment; filename="' . $slugPrefix . '_Election_Results_' . date('Ymd_His') . '.csv"');
        $out = fopen('php://output', 'w');
        $writeRow($out, [$tenant->orgName . ' — Certified Election Results']);
        $writeRow($out, ['Election', $tenant->electionTitle]);
        $writeRow($out, ['Exported At', date('Y-m-d H:i:s') . ' ' . $tenant->timezoneAbbr]);
        $writeRow($out, ['Accredited Voters', $res['total_voters'], 'Ballots Cast', $res['ballots_cast'], 'Turnout %', $res['turnout_pct'] . '%']);
        fputcsv($out, []);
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
        $writeRow($out, [$tenant->orgName . ($isAgmMode ? ' — Quorum & Attendance Register' : ' — Accredited Voter Turnout Register')]);
        $writeRow($out, ['Exported At', date('Y-m-d H:i:s') . ' ' . $tenant->timezoneAbbr]);
        fputcsv($out, []);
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
        $round = $engine->getRunoffRoundByNumber($roundNum);
        if ($round === null || $round['status'] !== 'closed') {
            http_response_code(403);
            exit('Run-off CSV export is available only after the round is formally closed.');
        }
        $roRes = $engine->getRunoffResults($round['id']);
        header('Content-Type: text/csv; charset=utf-8');
        header('Content-Disposition: attachment; filename="' . $slugPrefix . '_RunOff_Round_' . $roundNum . '_' . date('Ymd_His') . '.csv"');
        $out = fopen('php://output', 'w');
        $writeRow($out, [$tenant->orgName . " — Tie-Break Run-Off Round {$roundNum} ({$round['position_title']})"]);
        $writeRow($out, ['Seats to Fill', $round['seats_to_fill'], 'Ballots Cast', $roRes['ballots_cast'], 'Turnout %', $roRes['turnout_pct'] . '%']);
        fputcsv($out, []);
        $writeRow($out, ['Rank', 'Candidate Name', 'Votes', '% of Ballots', 'Status']);
        foreach ($roRes['classified']['rows'] as $row) {
            $writeRow($out, [$row['display_rank'], $row['name'], $row['tally'], $row['percent'] . '%', $row['seat_status']]);
        }
        fclose($out);
        exit;
    }
}

$results = $isAuthenticated ? ($isTallySealed ? $engine->getAggregateTurnout() : $engine->getResults()) : null;
$activeRunoff = $isAuthenticated ? $engine->getActiveRunoffRound() : null;
$allRunoffs = $isAuthenticated ? $engine->getAllRunoffRounds() : [];
$pendingTies = ($isAuthenticated && !$isTallySealed) ? $engine->getPendingCutoffTies() : [];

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
            <a href="<?= htmlspecialchars($resultsUrl . '?export=quorum') ?>" class="btn btn-secondary" style="padding: 0.45rem 0.85rem; font-size: 0.85rem;">&#11015; <?= $isAgmMode ? 'Quorum CSV' : 'Turnout CSV' ?></a>
            <?php if (!$tenant->isSandbox()): ?>
                <a href="<?= htmlspecialchars($resultsUrl . '?export=dispatch') ?>" class="btn btn-secondary" style="padding: 0.45rem 0.85rem; font-size: 0.85rem;">&#11015; Voter Codes CSV</a>
                <a href="#voter-dispatch" class="btn btn-secondary" style="padding: 0.45rem 0.85rem; font-size: 0.85rem;">&#9993; Email Dispatch</a>
            <?php else: ?>
                <span class="status-pill" style="background:#fffbeb;color:#b45309;border:1px solid #fcd34d;font-size:0.78rem;" title="Voter codes and email dispatch unlock once this organization is activated to Live Production">&#128274; Voter Codes &amp; Email (Sandbox)</span>
            <?php endif; ?>
            <?php if (!$isTallySealed): ?>
                <a href="<?= htmlspecialchars($resultsUrl . '?export=csv') ?>" class="btn btn-primary" style="padding: 0.45rem 0.85rem; font-size: 0.85rem;">&#11015; Certified Results CSV</a>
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
                            <span class="status-pill" style="font-size:0.78rem;"><?= $ro['status'] === 'open' ? 'Open (' . (int)$roData['ballots_cast'] . ' cast)' : 'Closed (' . (int)$roData['ballots_cast'] . ' cast)' ?></span>
                            <?php if ($ro['status'] === 'open'): ?>
                                <form method="POST" action="<?= htmlspecialchars($resultsUrl) ?>" style="display:inline;">
                                    <input type="hidden" name="csrf_token" value="<?= htmlspecialchars($roCsrfToken) ?>">
                                    <input type="hidden" name="action" value="close_runoff">
                                    <input type="hidden" name="round_id" value="<?= (int)$ro['id'] ?>">
                                    <button type="submit" class="btn btn-primary" style="padding:0.35rem 0.75rem;font-size:0.8rem;background:#b91c1c;border-color:#b91c1c;">Close Run-Off</button>
                                </form>
                            <?php else: ?>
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
                    <?php else: ?>
                        <p style="font-size:0.86rem;color:var(--text-secondary);">Ballot box sealed while run-off voting is open. Members can reuse their existing personal voting link to cast a run-off ballot.</p>
                    <?php endif; ?>
                </div>
            <?php endforeach; ?>
        </div>
    <?php endif; ?>

    <!-- Electorate Roster (AGM Attendance & Early Voting, or Standalone Turnout) -->
    <?php
        $showEarlyVoteCol = ($tenant->allowEarlyVoting && !$pollsFormallyClosed);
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
            </span>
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
                                        <select name="status" class="attendance-status-select" aria-label="Attendance for <?= htmlspecialchars($m['member_name']) ?>" data-member-name="<?= htmlspecialchars($m['member_name']) ?>" data-current-status="<?= htmlspecialchars((string)$m['attendance_status']) ?>">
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
                                    <?php if (empty($m['consumed'])): ?>
                                        <form method="POST" action="<?= htmlspecialchars($resultsUrl) ?>" class="roster-early-form">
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
        $dispatchRowsForUi = !$tenant->isSandbox() ? TenantManager::buildDispatchRowsForInstance($tenant, $portalOrigin) : [];
        $dispatchByName = [];
        foreach ($dispatchRowsForUi as $dr) {
            $dispatchByName[strtolower(trim((string)$dr['member_name']))] = $dr;
        }
        $latestDispatches = $engine->getLatestDispatchesByVoter();
        $emailableCount = 0;
        $dispatchedCount = 0;
        foreach ($quorum['roster'] as $rm) {
            $dr = $dispatchByName[strtolower(trim((string)$rm['member_name']))] ?? null;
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
                                $dr = $dispatchByName[strtolower(trim((string)$m['member_name']))] ?? null;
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
