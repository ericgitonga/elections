<?php
/**
 * Voter Portal & Multi-Position Ballot Interface (Official + Practice Sandbox).
 * Expected variables from router.php:
 *   \ElectionEngine\TenantConfig $tenant
 *   bool $isPractice
 */

use ElectionEngine\VoteEngine;

ee_start_session(false);

$engine = new VoteEngine($tenant);
$sessKey = $tenant->sessionKey();
$clientIp = VoteEngine::getTrustedClientIp();
$selfCleanUrl = $isPractice ? $tenant->url('practice') : $tenant->url();
$submitUrl = $isPractice ? $tenant->url('practice/submit') : $tenant->url('submit');
$tokenSessionKey = $isPractice ? 'practice_voter_token' : 'verified_voter_token';
$hashSessionKey = $isPractice ? 'practice_voter_token_hash' : 'verified_voter_token_hash';
$csrfToken = ee_csrf_token($sessKey, 'csrf_token');

$incomingGetToken = (isset($_GET['token']) && is_string($_GET['token'])) ? trim($_GET['token']) : '';
$incomingGetInvite = (isset($_GET['invite']) && is_string($_GET['invite'])) ? trim($_GET['invite']) : '';
$incomingPostToken = (isset($_POST['token']) && is_string($_POST['token'])) ? trim($_POST['token']) : '';
$incomingPostInvite = (isset($_POST['invite_token']) && is_string($_POST['invite_token'])) ? trim($_POST['invite_token']) : '';
$incomingPostPart1 = (isset($_POST['token_part1']) && is_string($_POST['token_part1'])) ? trim($_POST['token_part1']) : '';
$incomingPostPart2 = (isset($_POST['token_part2']) && is_string($_POST['token_part2'])) ? trim($_POST['token_part2']) : '';
if ($incomingPostPart1 !== '' || $incomingPostPart2 !== '') {
    $prefixClean = VoteEngine::cleanToken($tenant->shortCode);
    $p1Clean = VoteEngine::cleanToken($incomingPostPart1);
    $p2Clean = VoteEngine::cleanToken($incomingPostPart2);
    $combinedParts = $p1Clean . $p2Clean;
    if ($combinedParts !== '') {
        // Only strip a duplicated org prefix when the user typed/pasted the prefix + full code (>12 chars or single-box paste),
        // NOT when a valid 2-block payload happens to start with the org prefix (e.g. ABCDEF-234567 -> ABCDEF-ABCDEF-234567).
        $isTwoBlockPayload = ($p1Clean !== '' && $p2Clean !== '' && strlen($p1Clean) <= 6 && strlen($p2Clean) <= 7);
        if (!$isTwoBlockPayload && $prefixClean !== '' && str_starts_with($combinedParts, $prefixClean) && strlen($combinedParts) > 8 && $combinedParts !== 'TESTPREVIEW') {
            $incomingPostToken = $combinedParts;
        } elseif ($isTwoBlockPayload && $prefixClean !== '' && str_starts_with($combinedParts, $prefixClean) && strlen($combinedParts) > 12 && $combinedParts !== 'TESTPREVIEW') {
            $incomingPostToken = $combinedParts;
        } else {
            $incomingPostToken = $tenant->shortCode . '-' . $p1Clean . '-' . $p2Clean;
        }
    }
}
$sessionToken = ee_session_get($sessKey, $tokenSessionKey, '');
$sessionToken = is_string($sessionToken) ? trim($sessionToken) : '';
$sessionTokenHash = ee_session_get($sessKey, $hashSessionKey, '');
$sessionTokenHash = is_string($sessionTokenHash) ? trim($sessionTokenHash) : '';
$isOperaMini = ee_is_opera_mini_ua();
$entryProofPurpose = $isPractice ? 'entry_practice' : 'entry_official';

$errorMessage = '';
$sessErr = ee_session_get($sessKey, 'vote_error', '');
if (is_string($sessErr) && $sessErr !== '') {
    $errorMessage = trim($sessErr);
    ee_session_unset($sessKey, 'vote_error');
} elseif (isset($_GET['errp']) && is_string($_GET['errp'])) {
    $errPayload = ee_verify_stateless_proof($tenant->appSecret, $sessKey, $_GET['errp'], 'vote_error');
    if (is_array($errPayload) && !empty($errPayload['m']) && is_string($errPayload['m'])) {
        $errorMessage = trim($errPayload['m']);
    }
}

$voter = null;
$tokenInvalid = false;
$tokenRateLimited = false;
$pendingConfirmInvite = '';
$pendingConfirmToken = '';
$pendingConfirmName = '';
$primaryPollsClosed = (!$isPractice && $engine->isPollsClosed());
$activeRunoff = (!$isPractice && $primaryPollsClosed) ? $engine->getActiveRunoffRound() : null;
$isRunoffActive = ($activeRunoff !== null);
$pollsClosed = ($primaryPollsClosed && !$isRunoffActive);
$windowExpired = (!$isPractice && !$pollsClosed && !$isRunoffActive && $tenant->isVotingWindowExpired());
$inEditableReviewMode = (!$isPractice && !$tenant->isDemo && !$tenant->isSandbox() && $tenant->isDesignEditable());
$scheduleOpen = $tenant->isPollsOpenBySchedule($isPractice);

$isAuthPost = (($_SERVER['REQUEST_METHOD'] ?? '') === 'POST' && ($incomingPostToken !== '' || $incomingPostInvite !== ''));
if ($isAuthPost) {
    $postedCsrf = (isset($_POST['csrf_token']) && is_string($_POST['csrf_token'])) ? $_POST['csrf_token'] : '';
    $postedFormProof = (isset($_POST['form_proof']) && is_string($_POST['form_proof'])) ? $_POST['form_proof'] : '';
    $sessionCsrfOk = ($postedCsrf !== '' && hash_equals($csrfToken, $postedCsrf));
    $statelessProofOk = (!$sessionCsrfOk && $postedFormProof !== '' && ee_is_same_origin_post()
        && ee_verify_stateless_proof($tenant->appSecret, $sessKey, $postedFormProof, $entryProofPurpose) !== null);
    if (!$sessionCsrfOk && !$statelessProofOk) {
        $errorMessage = 'Security session expired or browser cookies were blocked. Please refresh this page and try again.';
    } else {
        $isDryRunSubmit = ($incomingPostToken !== '' && $engine->isDryRunToken($incomingPostToken));
        $needsOfficialThrottle = (!$isPractice && !$isDryRunSubmit);
        $rl = $needsOfficialThrottle
            ? $engine->reserveAuthAttempt('token_lookup', $clientIp, 900, 15)
            : ['allowed' => true, 'retry_after' => 0];

        if (!$rl['allowed']) {
            http_response_code(429);
            $tokenRateLimited = true;
            $errorMessage = sprintf(
                'Too many invalid access code attempts. Please wait %d minute(s) and try again.',
                max(1, (int)ceil($rl['retry_after'] / 60))
            );
        } else {
            $verified = null;
            $verifiedHash = '';
            $verifiedRawToken = '';

            if ($incomingPostInvite !== '') {
                if ($isPractice) {
                    $errorMessage = 'Personal voting invitation links are for official ballots only. Use the Practice Ballot code below to rehearse.';
                } else {
                    // Atomically consume single-use signed invite token on confirmed POST (#218 H-01)
                    $verified = $engine->consumeSignedInviteToken($incomingPostInvite);
                    if (is_array($verified) && !empty($verified['token_hash'])) {
                        $verifiedHash = (string)$verified['token_hash'];
                    } else {
                        $errorMessage = 'This personal voting invitation link has already been used, revoked, or expired. Please enter your personal access code below or contact ' . $tenant->contactLabel . ' for a fresh invitation link.';
                    }
                }
            } elseif ($incomingPostToken !== '') {
                $verified = $engine->verifyToken($incomingPostToken, $isPractice);
                if (is_array($verified)) {
                    $verifiedRawToken = $incomingPostToken;
                    $verifiedHash = !empty($verified['is_test'])
                        ? ''
                        : VoteEngine::hashTokenWithSecret($incomingPostToken, $tenant->appSecret);
                }
            }

            if ($verified) {
                if ($needsOfficialThrottle) {
                    $engine->clearAuthFailures('token_lookup', $clientIp);
                }
                if (php_sapi_name() !== 'cli' && session_status() === PHP_SESSION_ACTIVE) {
                    session_regenerate_id(true);
                }
                ee_session_set($sessKey, 'csrf_token', bin2hex(random_bytes(24)));
                // Clear any prior voter's confirmation receipt from session on shared devices (#182 D-01)
                ee_session_unset($sessKey, 'last_receipt', 'authorized_receipt_id', 'practice_last_receipt', 'practice_authorized_receipt_id');
                ee_session_set($sessKey, $tokenSessionKey, $verifiedRawToken);
                ee_session_set($sessKey, $hashSessionKey, $verifiedHash);
                if (!$isPractice) {
                    ee_session_set($sessKey, 'verified_voter_scope', !empty($verified['is_test']) ? 'dry_run' : 'official');
                }
                // Record AGM attendance strictly on confirmed POST while primary polls remain open (#169 R7-B2)
                if ($tenant->isAgmMode() && $scheduleOpen && !$primaryPollsClosed && !empty($verified['id'])) {
                    $engine->recordCheckIn((int)$verified['id']);
                }
                $sessionToken = $verifiedRawToken;
                $sessionTokenHash = $verifiedHash;
            } else {
                $tokenInvalid = true;
                ee_session_unset($sessKey, $tokenSessionKey, $hashSessionKey, 'last_receipt', 'authorized_receipt_id', 'practice_last_receipt', 'practice_authorized_receipt_id');
                if (!$isPractice) {
                    ee_session_unset($sessKey, 'verified_voter_scope');
                }
                $sessionToken = '';
                $sessionTokenHash = '';
            }
        }
    }
} elseif ($incomingGetInvite !== '') {
    if ($isPractice) {
        $errorMessage = 'Personal voting invitation links cannot be used in the Practice Sandbox. Please use your practice code below.';
    } else {
        // GET invite link: read-only preview — NEVER mutates session or marks attendance until confirmed via POST
        $previewVoter = $engine->verifySignedInviteToken($incomingGetInvite);
        if (is_array($previewVoter)) {
            $pendingConfirmInvite = $incomingGetInvite;
            $pendingConfirmName = (string)($previewVoter['member_name'] ?? 'Accredited Member');
        } else {
            $tokenInvalid = true;
            $errorMessage = 'This personal voting invitation link has already been used, revoked, or has expired. Please enter your personal access code below or contact ' . $tenant->contactLabel . '.';
        }
    }
} elseif ($incomingGetToken !== '') {
    // GET ?token=: allow confirmation POST interstitial ONLY for dry-run practice tokens or bundled demo;
    // reject raw official voting credentials in URLs for live organizations
    if ($isPractice || $tenant->isDemo || $engine->isDryRunToken($incomingGetToken)) {
        $previewVoter = $engine->verifyToken($incomingGetToken, $isPractice);
        if (is_array($previewVoter)) {
            $pendingConfirmToken = $incomingGetToken;
            $pendingConfirmName = (string)($previewVoter['member_name'] ?? 'Sample Voter');
        } else {
            $tokenInvalid = true;
        }
    } else {
        $errorMessage = 'For your security, personal access codes are not accepted via URL links. Please enter your access code in the form below or use your signed invitation link.';
    }
}

$token = $sessionToken;
$tokenHashActive = $isPractice ? '' : $sessionTokenHash;
$reqMethod = strtoupper((string)($_SERVER['REQUEST_METHOD'] ?? 'GET'));
$isPassivePreviewRead = (in_array($reqMethod, ['GET', 'HEAD'], true) && ($incomingGetInvite !== '' || $incomingGetToken !== ''));
if (!$isPassivePreviewRead) {
    $visitTokenMarker = $token !== '' ? $token : ($tokenHashActive !== '' ? 'verified_invite' : '');
    $engine->recordVisit($_SERVER['REQUEST_URI'] ?? $selfCleanUrl, $visitTokenMarker);
}

if (!$tokenInvalid && !$tokenRateLimited) {
    if ($token !== '') {
        $voter = $engine->verifyToken($token, $isPractice);
        if (!$voter) {
            $tokenInvalid = true;
            ee_session_unset($sessKey, $tokenSessionKey, $hashSessionKey);
            if (!$isPractice) {
                ee_session_unset($sessKey, 'verified_voter_scope');
            }
            $token = '';
            $tokenHashActive = '';
        }
    } elseif ($tokenHashActive !== '') {
        $voter = $engine->verifyVoterByHash($tokenHashActive);
        if (!$voter) {
            $tokenInvalid = true;
            ee_session_unset($sessKey, $tokenSessionKey, $hashSessionKey);
            if (!$isPractice) {
                ee_session_unset($sessKey, 'verified_voter_scope');
            }
            $tokenHashActive = '';
        }
    }
}

$earlyVotingPermittedByDesign = ($tenant->isDemo || $tenant->isSandbox() || $tenant->isDesignFinalized() || $tenant->pollsStatusOverride === 'open');
$isApprovedEarlyVoter = ($voter !== null && $tenant->allowEarlyVoting && !empty($voter['early_vote_allowed']) && !$pollsClosed && !$isRunoffActive && !$inEditableReviewMode && $earlyVotingPermittedByDesign);
$canVoteNow = $isRunoffActive || ((!$pollsClosed) && ($scheduleOpen || $isApprovedEarlyVoter));
$voterAlreadyVoted = false;
if ($voter !== null && empty($voter['is_test'])) {
    $voterAlreadyVoted = $isRunoffActive
        ? $engine->hasVoterConsumedRunoff((int)$activeRunoff['id'], (int)$voter['id'])
        : !empty($voter['consumed']);
}

$ballotPositions = $isPractice ? $tenant->getPracticePositions() : $tenant->positions;
if ($isRunoffActive) {
    $pos = $tenant->getPosition($activeRunoff['position_id']);
    $candLookup = [];
    if ($pos) {
        foreach ($pos['candidates'] as $c) {
            $candLookup[$c['name']] = $c;
        }
    }
    $runoffCands = [];
    foreach ($activeRunoff['candidates'] as $idx => $tiedName) {
        $runoffCands[] = $candLookup[$tiedName] ?? ['id' => 'ro_' . ($idx + 1), 'name' => $tiedName, 'photo' => '', 'subtitle' => ''];
    }
    $ballotPositions = [[
        'id'            => $activeRunoff['position_id'],
        'title'         => 'Tie-Break Run-Off Round ' . (int)$activeRunoff['round_number'] . ' — ' . $activeRunoff['position_title'],
        'description'   => 'Select up to ' . (int)$activeRunoff['seats_to_fill'] . ' candidate(s) to break the cutoff tie.',
        'seats'         => max(1, (int)$activeRunoff['seats_to_fill']),
        'minSelections' => 1,
        'maxSelections' => max(1, (int)$activeRunoff['seats_to_fill']),
        'candidates'    => $runoffCands,
    ]];
}

$csrfToken = ee_csrf_token($sessKey, 'csrf_token');
$entryFormProof = ee_sign_stateless_proof($tenant->appSecret, $sessKey, $entryProofPurpose, ['tp' => $isPractice ? 1 : 0], 1800);
$ballotType = $isRunoffActive ? 'runoff' : 'primary';
$runoffRoundId = $isRunoffActive ? (int)$activeRunoff['id'] : 0;
$ballotProof = '';
if ($voter !== null && ($token !== '' || $tokenHashActive !== '')) {
    $ballotScope = ($isPractice || !empty($voter['is_test'])) ? 'dry_run' : 'official';
    $proofTh = ($isPractice || $tokenHashActive === '')
        ? VoteEngine::hashTokenWithSecret($token, $tenant->appSecret)
        : $tokenHashActive;
    $ballotProof = ee_sign_stateless_proof($tenant->appSecret, $sessKey, 'ballot_submit', [
        'th'   => $proofTh,
        'sc'   => $ballotScope,
        'tp'   => $isPractice ? 1 : 0,
        'bt'   => $ballotType,
        'rrid' => $runoffRoundId,
    ], 1800);
}

$pageTitle = $isPractice ? 'Practice Ballot Sandbox' : $tenant->tagline;
$scrubUrlToken = ($incomingGetToken !== '' || $incomingGetInvite !== '');
$scrubUrlTarget = $selfCleanUrl;
require EE_ROOT . '/src/Views/layout_top.php';
?>

<?php if ($isPractice): ?>
<nav class="breadcrumb-nav" aria-label="Breadcrumb">
    <ol class="breadcrumb-list">
        <li><a href="<?= htmlspecialchars($tenant->url()) ?>">Home</a></li>
        <li aria-current="page">Practice Sandbox</li>
    </ol>
</nav>
<?php endif; ?>

<?php if ($tenant->hasScheduledClose() && !$isPractice && !$pollsClosed && !$windowExpired): ?>
<div class="card" style="margin-bottom: 1.25rem; padding: 0.85rem 1.15rem; background: #f8fafc; border-left: 4px solid var(--brand-accent); display: flex; flex-wrap: wrap; justify-content: space-between; align-items: center; gap: 0.65rem;">
    <div style="font-size: 0.85rem; color: var(--text-primary); line-height: 1.5;">
        <strong>&#127760; <?= htmlspecialchars(ucfirst($tenant->votingWindowSummaryLabel())) ?>:</strong>
        Opens <?= htmlspecialchars($tenant->pollsOpenLabel()) ?> &bull; Closes <?= htmlspecialchars($tenant->pollsCloseLabel()) ?>
        <div class="ee-local-tz-hint" data-open-iso="<?= htmlspecialchars($tenant->pollsOpenAt) ?>" data-close-iso="<?= htmlspecialchars($tenant->pollsCloseAt) ?>" hidden style="font-size: 0.78rem; color: var(--text-muted); margin-top: 0.15rem;"></div>
    </div>
    <?php if ($scheduleOpen): ?>
        <span id="poll-close-countdown" data-close-ts="<?= (int)$tenant->pollsCloseTimestamp ?>" class="status-pill status-pill-gold" style="font-size: 0.78rem; font-family: monospace; font-weight: 700;"></span>
    <?php endif; ?>
</div>
<?php endif; ?>

<?php if ($isOperaMini): ?>
<div class="alert" style="background: #fffbeb; border: 1px solid #fcd34d; color: #92400e; margin-bottom: 1.25rem;">
    <strong>Lightweight Mobile Browser Mode Active:</strong> Your browser is using proxy/data-savings mode. Direct stateless verification is automatically enabled so your ballot submits cleanly without requiring session cookies.
</div>
<?php endif; ?>

<?php if ($errorMessage !== ''): ?>
<div class="alert alert-error" role="alert" style="margin-bottom: 1.25rem;">
    <strong>Notice:</strong> <?= htmlspecialchars($errorMessage) ?>
</div>
<?php endif; ?>

<?php if ($pollsClosed): ?>
    <div class="card card-gold" style="text-align: center;">
        <div style="font-size: 2.75rem; color: var(--brand-primary); margin-bottom: 0.5rem;">&#128274;</div>
        <h2 class="ballot-title" style="margin-bottom: 0.5rem;">Polls Have Formally Closed</h2>
        <p style="color: var(--text-secondary); max-width: 540px; margin: 0 auto 1.5rem;">
            Electronic voting for <strong><?= htmlspecialchars($tenant->electionTitle) ?></strong> at <?= htmlspecialchars($tenant->orgName) ?> has concluded.<?= $engine->isResultsPublished() ? ' Official election results have been published by the Returning Officer.' : ' Official results will be announced by the Electoral Committee.' ?>
        </p>
        <div style="display:flex;justify-content:center;gap:0.65rem;flex-wrap:wrap;">
            <?php if ($engine->isResultsPublished()): ?>
                <a href="<?= htmlspecialchars($tenant->url('report')) ?>" class="btn btn-primary">&#127942; <?= $engine->getPublicReportMode() === 'winners_only' ? 'View Official Winners' : 'View Official Winners &amp; Report' ?> &rarr;</a>
                <a href="<?= htmlspecialchars($tenant->url('report?download=pdf')) ?>" class="btn btn-secondary">&#11015; <?= $engine->getPublicReportMode() === 'winners_only' ? 'Download Winners PDF' : 'Download Report PDF' ?></a>
            <?php endif; ?>
            <?php if (!empty($tenant->modules['nominees'])): ?>
                <a href="<?= htmlspecialchars($tenant->url('nominees')) ?>" class="btn btn-secondary">Meet the Candidates</a>
            <?php endif; ?>
        </div>
    </div>

<?php elseif ($windowExpired): ?>
    <div class="card card-gold" style="text-align: center;">
        <div style="font-size: 2.75rem; color: var(--brand-primary); margin-bottom: 0.5rem;">&#9200;</div>
        <h2 class="ballot-title" style="margin-bottom: 0.5rem;">Scheduled Voting Window Has Ended</h2>
        <p style="color: var(--text-secondary); max-width: 560px; margin: 0 auto 1.15rem; line-height: 1.6;">
            The <?= htmlspecialchars($tenant->votingWindowSummaryLabel() ?: 'scheduled voting window') ?> for <strong><?= htmlspecialchars($tenant->electionTitle) ?></strong> closed on <strong><?= htmlspecialchars($tenant->pollsCloseLabel()) ?></strong>. The Returning Officer is finalizing verification and official certification.
        </p>
        <div class="ee-local-tz-hint" data-open-iso="<?= htmlspecialchars($tenant->pollsOpenAt) ?>" data-close-iso="<?= htmlspecialchars($tenant->pollsCloseAt) ?>" hidden style="font-size:0.82rem;color:var(--text-muted);margin-bottom:1.25rem;"></div>
        <div style="display:flex;justify-content:center;gap:0.65rem;flex-wrap:wrap;">
            <?php if (!empty($tenant->modules['nominees'])): ?>
                <a href="<?= htmlspecialchars($tenant->url('nominees')) ?>" class="btn btn-secondary">Meet the Candidates</a>
            <?php endif; ?>
            <?php if (!empty($tenant->modules['guide'])): ?>
                <a href="<?= htmlspecialchars($tenant->url('guide')) ?>" class="btn btn-secondary">Voter Guide</a>
            <?php endif; ?>
        </div>
    </div>

<?php elseif (!$isPractice && !$tenant->hasPopulatedCandidates()): ?>
    <div class="card card-gold" style="text-align: center;">
        <div style="font-size: 2.5rem; margin-bottom: 0.5rem;">&#128221;</div>
        <h2 class="ballot-title" style="margin-bottom: 0.5rem;">Nominations in Progress</h2>
        <p style="color: var(--text-secondary); max-width: 540px; margin: 0 auto 1.25rem; line-height: 1.6;">
            Vetted candidates for <strong><?= htmlspecialchars($tenant->electionTitle) ?></strong> are currently being assembled through the official Nominations Process. Once the Electoral Committee confirms accepted nominees, the official secret ballot will open here.
        </p>
        <div style="display:flex;justify-content:center;gap:0.65rem;flex-wrap:wrap;">
            <?php if (!empty($tenant->modules['nominations'])): ?>
                <a href="<?= htmlspecialchars($tenant->url('nominate')) ?>" class="btn btn-primary">&#128221; Open Nomination Form &rarr;</a>
            <?php endif; ?>
            <?php if (!empty($tenant->modules['practice'])): ?>
                <a href="<?= htmlspecialchars($tenant->url('practice')) ?>" class="btn btn-secondary">Try Practice Sandbox</a>
            <?php endif; ?>
        </div>
    </div>

<?php elseif ($inEditableReviewMode): ?>
    <div class="card card-gold" style="text-align: center;">
        <div style="font-size: 2.5rem; margin-bottom: 0.5rem;">&#128736;</div>
        <h2 class="ballot-title" style="margin-bottom: 0.5rem;">Election Portal in Review Mode</h2>
        <p style="color: var(--text-secondary); max-width: 560px; margin: 0 auto 1.25rem; line-height: 1.6;">
            <strong><?= htmlspecialchars($tenant->electionTitle) ?></strong> is currently in pre-election design review<?= $tenant->effectiveEditDeadlineTimestamp() !== null ? (' (freeze deadline: ' . htmlspecialchars($tenant->editDeadlineLabel()) . ')') : '' ?>. Official ballots remain sealed until the portal design is confirmed and polls open on <strong><?= htmlspecialchars($tenant->electionDateLabel()) ?></strong>.
        </p>
        <div style="display:flex;justify-content:center;gap:0.65rem;flex-wrap:wrap;">
            <?php if (!empty($tenant->modules['practice'])): ?>
                <a href="<?= htmlspecialchars($tenant->url('practice')) ?>" class="btn btn-primary">&#127919; Rehearse on Practice Ballot &rarr;</a>
            <?php endif; ?>
            <?php if (!empty($tenant->modules['nominations'])): ?>
                <a href="<?= htmlspecialchars($tenant->url('nominate')) ?>" class="btn btn-secondary">&#128221; Nominations Form</a>
            <?php endif; ?>
        </div>
    </div>

<?php elseif ($pendingConfirmInvite !== '' || $pendingConfirmToken !== ''): ?>
    <div class="card card-gold" style="max-width: 540px; margin: 0 auto; text-align: center;">
        <span class="status-pill status-pill-gold" style="margin-bottom: 0.75rem;">&#128274; Confirm Voter Sign-In</span>
        <h2 class="ballot-title" style="margin-bottom: 0.5rem;">Welcome, <?= htmlspecialchars($pendingConfirmName) ?></h2>
        <p style="color: var(--text-secondary); margin-bottom: 1.25rem; line-height: 1.6;">
            <?php if ($voter !== null): ?>
                Another voter session (<strong><?= htmlspecialchars((string)$voter['member_name']) ?></strong>) is currently active in this browser. Confirm below to switch sessions<?= $tenant->isAgmMode() ? ' and record your attendance' : '' ?>.
            <?php else: ?>
                Tap the button below to confirm your identity<?= $tenant->isAgmMode() ? ', mark your AGM attendance,' : '' ?> and open your secret ballot for <strong><?= htmlspecialchars($tenant->electionTitle) ?></strong>.
            <?php endif; ?>
        </p>
        <form method="POST" action="<?= htmlspecialchars($selfCleanUrl) ?>" style="display:inline-block;">
            <input type="hidden" name="csrf_token" value="<?= htmlspecialchars($csrfToken) ?>">
            <input type="hidden" name="form_proof" value="<?= htmlspecialchars($entryFormProof) ?>">
            <?php if ($pendingConfirmInvite !== ''): ?>
                <input type="hidden" name="invite_token" value="<?= htmlspecialchars($pendingConfirmInvite) ?>">
            <?php else: ?>
                <input type="hidden" name="token" value="<?= htmlspecialchars($pendingConfirmToken) ?>">
            <?php endif; ?>
            <button type="submit" class="btn btn-primary" style="min-width: 240px;">Continue to My Secret Ballot &rarr;</button>
        </form>
    </div>

<?php elseif ($voter === null): ?>
    <?php if (!$scheduleOpen && !$isPractice): ?>
        <div class="card card-gold" style="text-align: center; margin-bottom: 1.5rem;">
            <span class="status-pill status-pill-gold" style="margin-bottom: 0.75rem;">&#9203; Polls Scheduled</span>
            <h2 class="ballot-title" style="margin-bottom: 0.5rem;"><?= htmlspecialchars($tenant->electionTitle) ?></h2>
            <p style="color: var(--text-secondary); margin-bottom: 1rem;">
                Voting opens automatically on <strong><?= htmlspecialchars($tenant->electionDateLabel()) ?></strong>.
            </p>
            <div id="poll-countdown" data-open-ts="<?= (int)$tenant->pollsOpenTimestamp ?>" style="font-size: 1.35rem; font-weight: 700; color: var(--brand-primary-dark); font-family: monospace; margin-bottom: 1rem;">
                Opening <?= htmlspecialchars($tenant->electionDateLabel()) ?>
            </div>
            <?php if (!empty($tenant->modules['practice'])): ?>
                <a href="<?= htmlspecialchars($tenant->url('practice')) ?>" class="btn btn-secondary">Try Practice Sandbox Before Polls Open &rarr;</a>
            <?php endif; ?>
        </div>
    <?php endif; ?>

    <div class="card card-gold">
        <div style="text-align: center; margin-bottom: 1.5rem;">
            <h2 class="ballot-title"><?= $isPractice ? 'Practice & Rehearsal Ballot Portal' : 'Member Voter Access Portal' ?></h2>
            <p style="color: var(--text-secondary); max-width: 560px; margin: 0.5rem auto 0;">
                <?php if ($isPractice): ?>
                    Rehearse casting a ballot using neutral demonstration candidates. No official vote counts are modified, and the practice code can be reused indefinitely.
                <?php else: ?>
                    Enter your personal single-use access code to unlock your secret ballot for <strong><?= htmlspecialchars($tenant->electionTitle) ?></strong>.
                <?php endif; ?>
            </p>
        </div>

        <?php if ($tokenInvalid): ?>
            <div class="alert alert-error" role="alert" style="margin-bottom: 1rem;">
                <strong>Invalid Access Code:</strong> That code was not recognized on the accredited voter roll. Please check your invitation link or contact <?= htmlspecialchars($tenant->contactLabel) ?>.
            </div>
        <?php endif; ?>

        <?php
            $prefillPart1 = '';
            $prefillPart2 = '';
            if ($isPractice) {
                $prefillPart1 = 'TEST';
                $prefillPart2 = 'PREVIEW';
            } elseif ($tokenInvalid && ($incomingPostPart1 !== '' || $incomingPostPart2 !== '')) {
                $prefillPart1 = substr(VoteEngine::cleanToken($incomingPostPart1), 0, 4);
                $prefillPart2 = substr(VoteEngine::cleanToken($incomingPostPart2), 0, 8);
            }
            $prefillFullToken = ($prefillPart1 !== '' || $prefillPart2 !== '')
                ? ($tenant->shortCode . '-' . $prefillPart1 . '-' . $prefillPart2)
                : '';
        ?>
        <form method="POST" action="<?= htmlspecialchars($selfCleanUrl) ?>" class="token-form" style="max-width: 460px; margin: 0 auto;">
            <input type="hidden" name="csrf_token" value="<?= htmlspecialchars($csrfToken) ?>">
            <input type="hidden" name="form_proof" value="<?= htmlspecialchars($entryFormProof) ?>">
            <input type="hidden" id="token-input" name="token" value="<?= htmlspecialchars($prefillFullToken) ?>">
            <div class="form-field">
                <label for="token-part-1">Personal Voter Access Code</label>
                <div
                    class="token-code-group"
                    data-token-prefix="<?= htmlspecialchars($tenant->shortCode) ?>"
                    data-allow-long-second="<?= ($isPractice || $tenant->isSandbox()) ? '1' : '0' ?>"
                    data-seg1-len="<?= ($tenant->isDemo || $isPractice) ? '4' : '6' ?>"
                >
                    <span class="token-code-prefix" aria-hidden="true"><?= htmlspecialchars($tenant->shortCode) ?></span>
                    <span class="token-code-dash" aria-hidden="true">-</span>
                    <input
                        id="token-part-1"
                        name="token_part1"
                        type="text"
                        required
                        autocomplete="off"
                        autocapitalize="characters"
                        spellcheck="false"
                        inputmode="text"
                        maxlength="24"
                        placeholder="<?= ($tenant->isDemo || $isPractice) ? 'XXXX' : 'XXXXXX' ?>"
                        aria-label="Access code first block (after <?= htmlspecialchars($tenant->shortCode) ?>-)"
                        value="<?= htmlspecialchars($prefillPart1) ?>"
                        class="token-code-segment"
                    >
                    <span class="token-code-dash" aria-hidden="true">-</span>
                    <input
                        id="token-part-2"
                        name="token_part2"
                        type="text"
                        required
                        autocomplete="off"
                        autocapitalize="characters"
                        spellcheck="false"
                        inputmode="text"
                        maxlength="24"
                        placeholder="<?= ($tenant->isDemo || $isPractice) ? 'XXXX' : 'XXXXXX' ?>"
                        aria-label="Access code second block"
                        value="<?= htmlspecialchars($prefillPart2) ?>"
                        class="token-code-segment"
                    >
                </div>
            </div>
            <button type="submit" class="btn btn-primary" style="width: 100%;">
                <?= $isPractice ? 'Open Practice Ballot &rarr;' : 'Verify Access Code & Open Ballot &rarr;' ?>
            </button>
        </form>
        <script src="/assets/js/token-input.js?v=<?= htmlspecialchars(EE_APP_VERSION) ?>"></script>

        <?php if ($tenant->isDemo && !$isPractice): ?>
            <div style="margin-top: 1.5rem; padding: 1rem; background: var(--brand-accent-subtle); border: 1px solid var(--brand-accent-border); border-radius: var(--radius-sm); font-size: 0.86rem;">
                <strong>Presentation Demo Voter Codes:</strong> Use <code>DEMO-VOTR-0001</code> through <code>DEMO-VOTR-0018</code> to cast real demo ballots (each usable once to demonstrate anti-double-voting), or click <strong>Try Sample Voter</strong> in the top bar.
            </div>
        <?php elseif ($tenant->isSandbox() && !$isPractice): ?>
            <div style="margin-top: 1.5rem; padding: 1rem; background: #fffbeb; border: 1px solid #f59e0b; border-radius: var(--radius-sm); font-size: 0.86rem; color: #92400e;">
                <strong>Unpaid Sandbox / Demo Mode:</strong> Official single-use voter codes remain locked until proof of payment is verified in <a href="/setup" style="color:#78350f;font-weight:700;">/setup</a>. To test your custom-branded ballot right now, use the simulation code <code><?= htmlspecialchars($tenant->testVoterToken) ?></code>.
            </div>
        <?php elseif (!$isPractice): ?>
            <p style="text-align: center; font-size: 0.84rem; color: var(--text-muted); margin-top: 1.25rem;">
                Need help locating your personal link? Contact <?= htmlspecialchars($tenant->contactLabel) ?>.
            </p>
        <?php endif; ?>
    </div>

<?php elseif (!$canVoteNow): ?>
    <div class="card card-gold" style="text-align: center;">
        <span class="status-pill status-pill-gold" style="margin-bottom: 0.75rem;">&#10003; Accredited Voter Verified</span>
        <h2 class="ballot-title">Welcome, <?= htmlspecialchars($voter['member_name']) ?></h2>
        <p style="color: var(--text-secondary); max-width: 540px; margin: 0.75rem auto 1.25rem;">
            Your personal voting key is verified and active. Official voting opens on <strong><?= htmlspecialchars($tenant->electionDateLabel()) ?></strong>. Keep this link handy—you do not need a new code when polls open.
        </p>
        <?php if (!empty($tenant->modules['practice'])): ?>
            <a href="<?= htmlspecialchars($tenant->url('practice')) ?>" class="btn btn-primary">Rehearse in Practice Sandbox &rarr;</a>
        <?php endif; ?>
    </div>

<?php elseif ($voterAlreadyVoted): ?>
    <div class="card card-gold" style="text-align: center;">
        <div style="font-size: 3rem; color: var(--success); margin-bottom: 0.5rem;">&#10003;</div>
        <h2 class="ballot-title" style="color: var(--success);">Ballot Already Recorded</h2>
        <p style="color: var(--text-secondary); max-width: 520px; margin: 0.75rem auto 1.25rem;">
            Thank you, <strong><?= htmlspecialchars($voter['member_name']) ?></strong>. Your single-use ballot for <?= $isRunoffActive ? ('Tie-Break Run-Off Round ' . (int)$activeRunoff['round_number']) : htmlspecialchars($tenant->electionTitle) ?> has already been sealed. To protect election integrity, each voting code can be used only once.
        </p>
        <?php if (!empty($tenant->modules['nominees'])): ?>
            <a href="<?= htmlspecialchars($tenant->url('nominees')) ?>" class="btn btn-secondary">Meet the Candidates</a>
        <?php endif; ?>
    </div>

<?php elseif (!$isPractice && $tenant->hasAmbiguousCandidateNames()): ?>
    <div class="card card-gold" style="text-align: center;">
        <h2 class="ballot-title" style="color: var(--danger);">Ballot Slate Requires Reconciliation</h2>
        <p style="color: var(--text-secondary); max-width: 560px; margin: 0.75rem auto 1rem;">
            One or more contested positions contain duplicate candidate display names. Official voting is paused until <?= htmlspecialchars($tenant->contactLabel) ?> reconciles the candidate slate.
        </p>
    </div>

<?php else: ?>
    <div class="card card-gold">
        <div style="display: flex; flex-wrap: wrap; justify-content: space-between; align-items: center; gap: 0.75rem; margin-bottom: 1.25rem; padding-bottom: 1rem; border-bottom: 1px solid var(--border-color);">
            <div>
                <div style="font-size: 0.8rem; text-transform: uppercase; letter-spacing: 0.04em; color: var(--text-muted);">Accredited Voter</div>
                <div style="font-size: 1.1rem; font-weight: 700; color: var(--brand-primary-dark);">
                    <?= htmlspecialchars($voter['member_name']) ?>
                    <?php if (!empty($voter['member_group'])): ?>
                        <span style="font-size: 0.82rem; font-weight: 500; color: var(--text-secondary);">&bull; <?= htmlspecialchars($voter['member_group']) ?></span>
                    <?php endif; ?>
                </div>
            </div>
            <?php if (!empty($voter['is_test'])): ?>
                <span class="status-pill" style="background: #eef2ff; color: #3730a3; border: 1px solid #c7d2fe;">&#129514; Simulation / Practice Mode</span>
            <?php elseif ($isApprovedEarlyVoter && !$scheduleOpen): ?>
                <span class="status-pill status-pill-gold">&#9992; <?= $tenant->isAgmMode() ? 'Approved Early / Absentee Ballot' : 'Approved Early Ballot' ?></span>
            <?php else: ?>
                <span class="status-pill" style="background: var(--success-bg); color: var(--success); border: 1px solid #86efac;">&#128274; Secret Ballot Active</span>
            <?php endif; ?>
        </div>

        <h2 class="ballot-title" style="margin-bottom: 0.35rem;">
            <?= $isRunoffActive ? ('Tie-Break Run-Off Ballot — Round ' . (int)$activeRunoff['round_number']) : htmlspecialchars($tenant->electionTitle) ?>
        </h2>
        <p style="color: var(--text-secondary); margin-bottom: 1.5rem; font-size: 0.94rem;">
            Select your preferred candidate(s) in each section below, then click <strong>Review &amp; Cast Ballot</strong>. Your choices are recorded anonymously and cannot be traced back to your identity.
        </p>

        <form id="ballot-form" method="POST" action="<?= htmlspecialchars($submitUrl) ?>">
            <input type="hidden" name="csrf_token" value="<?= htmlspecialchars($csrfToken) ?>">
            <input type="hidden" name="token" value="<?= htmlspecialchars($token) ?>">
            <input type="hidden" name="ballot_proof" value="<?= htmlspecialchars($ballotProof) ?>">
            <input type="hidden" name="ballot_type" value="<?= htmlspecialchars($ballotType) ?>">
            <input type="hidden" name="runoff_round_id" value="<?= (int)$runoffRoundId ?>">
            <input type="hidden" name="selections_present" value="1">
            <?php if ($isRunoffActive): ?>
                <input type="hidden" name="is_runoff" value="1">
            <?php endif; ?>

            <?php foreach ($ballotPositions as $pos): ?>
                <?php
                    $posId = $pos['id'];
                    $minSel = (int)$pos['minSelections'];
                    $maxSel = (int)$pos['maxSelections'];
                    $inputName = $isRunoffActive
                        ? 'runoff_candidates[]'
                        : 'selections[' . $posId . '][]';
                    $abstainInputName = $isRunoffActive
                        ? 'runoff_abstain'
                        : 'abstain[' . $posId . ']';
                    $ruleText = ($minSel === $maxSel)
                        ? ("Select {$minSel} or Abstain")
                        : ($minSel === 0 ? "Select up to {$maxSel} or Abstain" : "Select {$minSel} to {$maxSel} or Abstain");
                ?>
                <section
                    class="position-section"
                    data-position-id="<?= htmlspecialchars($posId) ?>"
                    data-title="<?= htmlspecialchars($pos['title']) ?>"
                    data-min="<?= $minSel ?>"
                    data-max="<?= $maxSel ?>"
                >
                    <div class="position-section-header">
                        <div>
                            <h3 class="position-section-title"><?= htmlspecialchars($pos['title']) ?></h3>
                            <?php if (!empty($pos['description'])): ?>
                                <p style="font-size: 0.86rem; color: var(--text-secondary); margin-top: 0.2rem;"><?= htmlspecialchars($pos['description']) ?></p>
                            <?php endif; ?>
                        </div>
                        <div class="position-counter-badge">
                            <span class="position-rule-text"><?= htmlspecialchars($ruleText) ?></span> &bull; <span class="position-status-text">Selected: <span class="position-counter-current">0</span>/<?= $maxSel ?></span>
                        </div>
                    </div>

                    <div class="candidate-grid">
                        <?php foreach ($pos['candidates'] as $cand): ?>
                            <label class="candidate-card">
                                <input
                                    type="checkbox"
                                    class="candidate-checkbox"
                                    name="<?= htmlspecialchars($inputName) ?>"
                                    value="<?= htmlspecialchars($cand['name']) ?>"
                                >
                                <div class="candidate-photo-wrap">
                                    <?php if (!empty($cand['photo'])): ?>
                                        <img src="<?= htmlspecialchars($cand['photo']) ?>" alt="<?= htmlspecialchars($cand['name']) ?>" class="candidate-photo" loading="lazy">
                                    <?php else: ?>
                                        <div class="candidate-photo" style="display:flex;align-items:center;justify-content:center;background:var(--brand-accent-subtle);color:var(--brand-primary);font-weight:700;font-size:1.35rem;">
                                            <?= htmlspecialchars(mb_strtoupper(mb_substr((string)$cand['name'], 0, 2, 'UTF-8'), 'UTF-8')) ?>
                                        </div>
                                    <?php endif; ?>
                                </div>
                                <div class="candidate-info">
                                    <div class="candidate-name"><?= htmlspecialchars($cand['name']) ?></div>
                                    <?php if (!empty($cand['subtitle'])): ?>
                                        <div class="candidate-voice"><?= htmlspecialchars($cand['subtitle']) ?></div>
                                    <?php endif; ?>
                                </div>
                                <div class="selection-indicator" aria-hidden="true">&#10003;</div>
                            </label>
                        <?php endforeach; ?>
                    </div>

                    <div class="abstain-option-wrap">
                        <label class="abstain-card">
                            <input
                                type="checkbox"
                                class="abstain-checkbox"
                                name="<?= htmlspecialchars($abstainInputName) ?>"
                                value="1"
                            >
                            <div class="abstain-card-body">
                                <div class="abstain-card-title">Abstain</div>
                                <div class="abstain-card-desc">Choose not to vote for any candidate for <?= htmlspecialchars($pos['title']) ?></div>
                            </div>
                            <div class="selection-indicator" aria-hidden="true">&#10003;</div>
                        </label>
                    </div>
                </section>
            <?php endforeach; ?>

            <div id="ballot-validation-warning" class="alert alert-error ballot-validation-warning" role="alert" hidden></div>

            <div style="text-align: center; margin-top: 1.5rem;">
                <button type="submit" id="cast-vote-btn" class="btn btn-primary" style="min-width: 260px;">
                    Review &amp; Cast Secret Ballot &rarr;
                </button>
            </div>
            <input type="hidden" name="require_explicit_decision" value="1">
            <input type="hidden" name="ballot_form_tail" value="1">
        </form>
    </div>

    <!-- Confirmation Modal -->
    <div id="confirm-modal" class="modal-overlay" role="dialog" aria-modal="true" aria-labelledby="confirm-modal-title" hidden>
        <div class="modal-content modal-content-ballot" tabindex="-1">
            <h3 id="confirm-modal-title" class="ballot-title" style="margin-bottom: 0.5rem;">Confirm Your Secret Ballot</h3>
            <p style="color: var(--text-secondary); font-size: 0.9rem; margin-bottom: 1rem;">
                Please review your selections carefully. Once cast, your ballot is permanently sealed and cannot be altered.
            </p>
            <ul id="modal-candidate-list" data-testid="confirm-modal-selections" class="modal-selections-list" style="background: var(--brand-accent-subtle); border: 1px solid var(--brand-accent-border); border-radius: var(--radius-sm); padding: 1rem 1.5rem; margin-bottom: 1.25rem; text-align: left;"></ul>
            <div class="modal-actions-bar" style="display: flex; gap: 0.75rem; justify-content: flex-end; flex-wrap: wrap;">
                <button type="button" id="modal-cancel-btn" class="btn btn-secondary">Change Selections</button>
                <button type="button" id="modal-confirm-btn" class="btn btn-primary">Confirm &amp; Seal Ballot</button>
            </div>
        </div>
    </div>

    <script src="/assets/js/vote.js?v=<?= htmlspecialchars(EE_APP_VERSION) ?>"></script>
<?php endif; ?>

<?php if (!$scheduleOpen && !$isPractice): ?>
<script>
(function () {
    var el = document.getElementById('poll-countdown');
    if (!el) return;
    var openTs = parseInt(el.getAttribute('data-open-ts') || '0', 10) * 1000;
    function tick() {
        var diff = openTs - Date.now();
        if (diff <= 0) {
            el.textContent = 'Polls are now open! Refreshing...';
            window.location.reload();
            return;
        }
        var d = Math.floor(diff / 86400000);
        var h = Math.floor((diff % 86400000) / 3600000);
        var m = Math.floor((diff % 3600000) / 60000);
        var s = Math.floor((diff % 60000) / 1000);
        var parts = [];
        if (d > 0) parts.push(d + 'd');
        parts.push(String(h).padStart(2, '0') + 'h');
        parts.push(String(m).padStart(2, '0') + 'm');
        parts.push(String(s).padStart(2, '0') + 's');
        el.textContent = 'Opens in ' + parts.join(' : ');
    }
    tick();
    window.setInterval(tick, 1000);
})();
</script>
<?php endif; ?>

<?php if ($tenant->hasScheduledClose() && !$isPractice): ?>
<script src="/assets/js/schedule-clock.js?v=<?= htmlspecialchars(EE_APP_VERSION) ?>"></script>
<?php endif; ?>

<?php require EE_ROOT . '/src/Views/layout_bottom.php'; ?>
