<?php
/**
 * Concurrency-Safe Atomic Ballot Submission Handler (Multi-Position + Tie-Break Run-Off).
 * Expected variables from router.php:
 *   \ElectionEngine\TenantConfig $tenant
 *   bool $isPractice
 */

use ElectionEngine\VoteEngine;
use ElectionEngine\ElectionRuleException;

ee_start_session(true);

$sessKey = $tenant->sessionKey();
$homeUrl = $isPractice ? $tenant->url('practice') : $tenant->url();
$receiptUrl = ($isPractice ? $tenant->url('practice/receipt') : $tenant->url('receipt')) . '?id=';

$redirectWithError = static function (string $message, bool $stateless = false) use ($homeUrl, $tenant, $sessKey): void {
    ee_session_set($sessKey, 'vote_error', $message);
    if ($stateless) {
        $errProof = ee_sign_stateless_proof($tenant->appSecret, $sessKey, 'vote_error', ['m' => $message], 300);
        if ($errProof !== '') {
            header('Location: ' . $homeUrl . '?errp=' . urlencode($errProof), true, 303);
            exit;
        }
    }
    header('Location: ' . $homeUrl, true, 303);
    exit;
};

if (($_SERVER['REQUEST_METHOD'] ?? '') !== 'POST') {
    header('Location: ' . $homeUrl, true, 303);
    exit;
}

$submittedCsrf = (isset($_POST['csrf_token']) && is_string($_POST['csrf_token'])) ? $_POST['csrf_token'] : '';
$sessionCsrf = ee_session_get($sessKey, 'csrf_token', '');
$sessionCsrf = is_string($sessionCsrf) ? $sessionCsrf : '';
$postToken = (isset($_POST['token']) && is_string($_POST['token'])) ? trim($_POST['token']) : '';
$ballotProofRaw = (isset($_POST['ballot_proof']) && is_string($_POST['ballot_proof'])) ? trim($_POST['ballot_proof']) : '';

// Bind ballot submission strictly to ballot type (primary vs runoff) and exact run-off round ID
$postedBallotType = (isset($_POST['ballot_type']) && is_string($_POST['ballot_type'])) ? trim($_POST['ballot_type']) : '';
if ($postedBallotType === '') {
    $postedBallotType = !empty($_POST['is_runoff']) ? 'runoff' : 'primary';
}
$postedRoundId = (isset($_POST['runoff_round_id']) && is_numeric($_POST['runoff_round_id'])) ? (int)$_POST['runoff_round_id'] : 0;

$hasValidSessionCsrf = ($submittedCsrf !== '' && $sessionCsrf !== '' && hash_equals($sessionCsrf, $submittedCsrf));
$usedStatelessFallback = false;
$token = '';
$tokenHashOnly = '';

if ($hasValidSessionCsrf) {
    if (!$isPractice) {
        $sessionToken = ee_session_get($sessKey, 'verified_voter_token', '');
        $sessionTokenHash = ee_session_get($sessKey, 'verified_voter_token_hash', '');
        $sessionScope = ee_session_get($sessKey, 'verified_voter_scope', '');
        $sessionToken = is_string($sessionToken) ? trim($sessionToken) : '';
        $sessionTokenHash = is_string($sessionTokenHash) ? trim($sessionTokenHash) : '';
        $sessionScope = is_string($sessionScope) ? $sessionScope : '';
        if (($sessionToken === '' && $sessionTokenHash === '') || ($sessionScope !== 'official' && $sessionScope !== 'dry_run')) {
            $redirectWithError('Please open your personal voting link or verify your access code before submitting a ballot.');
        }
        if ($sessionToken !== '' && $postToken !== '' && VoteEngine::cleanToken($postToken) !== VoteEngine::cleanToken($sessionToken)) {
            $redirectWithError('Voter session mismatch detected. Please reopen your personal voting link.');
        }
        $token = $sessionToken;
        $tokenHashOnly = ($sessionToken === '' && $sessionTokenHash !== '') ? $sessionTokenHash : '';
    } else {
        $practiceToken = ee_session_get($sessKey, 'practice_voter_token', '');
        $practiceToken = is_string($practiceToken) ? trim($practiceToken) : '';
        $token = $practiceToken !== '' ? $practiceToken : $postToken;
    }
    // If ballot_proof field was supplied, strictly verify it and bind voter hash, scope, portal mode & round ID
    if (array_key_exists('ballot_proof', $_POST)) {
        if (!is_string($_POST['ballot_proof']) || trim($_POST['ballot_proof']) === '') {
            $redirectWithError('Ballot security proof is missing or malformed. Please refresh the ballot page and try again.');
        }
        $pCheck = ee_verify_stateless_proof($tenant->appSecret, $sessKey, $ballotProofRaw, 'ballot_submit');
        if (!is_array($pCheck)) {
            $redirectWithError('Ballot security proof expired or invalid. Please refresh the ballot page and try again.');
        }
        if ((int)($pCheck['tp'] ?? -1) !== ($isPractice ? 1 : 0)) {
            $redirectWithError('Ballot portal mode mismatch detected. Please refresh the ballot page.');
        }
        $expectedProofScope = $isPractice ? 'dry_run' : (string)ee_session_get($sessKey, 'verified_voter_scope', '');
        if ($expectedProofScope !== '' && (string)($pCheck['sc'] ?? '') !== $expectedProofScope) {
            $redirectWithError('Ballot voter scope mismatch detected. Please refresh the ballot page.');
        }
        $activeHash = $tokenHashOnly !== '' ? $tokenHashOnly : ($token !== '' ? VoteEngine::hashTokenWithSecret($token, $tenant->appSecret) : '');
        $proofHashSession = (string)($pCheck['th'] ?? '');
        if ($activeHash !== '' && ($proofHashSession === '' || !hash_equals($activeHash, $proofHashSession))) {
            $redirectWithError('Ballot voter identity mismatch detected. Please refresh the ballot page.');
        }
        if (isset($pCheck['bt']) && $pCheck['bt'] !== $postedBallotType) {
            $redirectWithError('Ballot form type mismatch detected. Please refresh the ballot page.');
        }
        if (isset($pCheck['rrid']) && (int)$pCheck['rrid'] !== $postedRoundId) {
            $redirectWithError('Run-off round mismatch detected. Please refresh the ballot page.');
        }
    }
} else {
    $proofData = ($ballotProofRaw !== '' && ee_is_same_origin_post())
        ? ee_verify_stateless_proof($tenant->appSecret, $sessKey, $ballotProofRaw, 'ballot_submit')
        : null;
    $expectedTp = $isPractice ? 1 : 0;
    $proofScope = is_array($proofData) ? (string)($proofData['sc'] ?? '') : '';
    $proofHash = is_array($proofData) ? (string)($proofData['th'] ?? '') : '';
    $proofBt = is_array($proofData) ? (string)($proofData['bt'] ?? 'primary') : '';
    $proofRrid = is_array($proofData) ? (int)($proofData['rrid'] ?? 0) : 0;
    $postTokenHash = ($postToken !== '') ? VoteEngine::hashTokenWithSecret($postToken, $tenant->appSecret) : '';

    $hashValid = ($postToken !== '' && $proofHash !== '' && hash_equals($proofHash, $postTokenHash));
    // Practice portal NEVER permits official scope or hash-only invite ballot submission
    $inviteHashValid = (!$isPractice && $postToken === '' && $proofScope === 'official' && preg_match('/^[0-9a-f]{64}$/', $proofHash));
    $scopeAllowed = $isPractice ? ($proofScope === 'dry_run') : ($proofScope === 'official' || $proofScope === 'dry_run');

    if (
        !is_array($proofData)
        || (int)($proofData['tp'] ?? -1) !== $expectedTp
        || !$scopeAllowed
        || (!$hashValid && !$inviteHashValid)
        || $proofBt !== $postedBallotType
        || $proofRrid !== $postedRoundId
    ) {
        $redirectWithError('Security session expired. Please refresh and try again.', $ballotProofRaw !== '' || ee_is_opera_mini_ua());
    }
    $token = $postToken;
    $tokenHashOnly = $inviteHashValid ? $proofHash : '';
    $usedStatelessFallback = true;
}

$engine = new VoteEngine($tenant);

// Detect PHP max_input_vars form truncation: ballot_form_tail sits at the very end of every ballot form
// (including intentional all-abstention submissions) so truncated payloads can never silently cast an empty ballot.
if ((string)($_POST['ballot_form_tail'] ?? '') !== '1') {
    $redirectWithError(
        'Your ballot submission was truncated before all selections were received. Please retry or contact ' . $tenant->contactLabel . '.',
        $usedStatelessFallback
    );
}

try {
    $activeRunoff = !$isPractice ? $engine->getActiveRunoffRound() : null;
    if ($postedBallotType === 'runoff') {
        if ($isPractice) {
            $redirectWithError('Tie-break run-off voting is not available on the Practice Sandbox.', $usedStatelessFallback);
        }
        if ($activeRunoff === null) {
            $redirectWithError('This tie-break run-off round has closed or is no longer active. Please refresh the portal.', $usedStatelessFallback);
        }
        if ($postedRoundId <= 0) {
            $redirectWithError('Your run-off ballot form is missing a valid round reference. Please refresh the portal and try again.', $usedStatelessFallback);
        }
        $expectedRoundId = $postedRoundId;
        $runoffAbstain = VoteEngine::parseStrictBoolFlag($_POST['runoff_abstain'] ?? null, 'run-off abstention');
        $rawRunoff = $_POST['runoff_candidates'] ?? ($_POST['candidates'] ?? ($runoffAbstain ? [] : null));
        if (!is_array($rawRunoff)) {
            $redirectWithError('Invalid run-off ballot submission format.', $usedStatelessFallback);
        }
        $receipt = $tokenHashOnly !== ''
            ? $engine->castRunoffBallotForHash($tokenHashOnly, $rawRunoff, $expectedRoundId, $runoffAbstain)
            : $engine->castRunoffBallot($token, $rawRunoff, $expectedRoundId, $runoffAbstain);
    } else {
        if ($activeRunoff !== null) {
            $redirectWithError('A tie-break run-off round is currently open; your primary ballot form is no longer active. Please refresh the portal.', $usedStatelessFallback);
        }
        if (array_key_exists('selections', $_POST)) {
            if (!is_array($_POST['selections'])) {
                $redirectWithError('Invalid ballot selections payload format.', $usedStatelessFallback);
            }
            $selectionsInput = $_POST['selections'];
        } elseif (array_key_exists('candidates', $_POST)) {
            if (!is_array($_POST['candidates'])) {
                $redirectWithError('Invalid ballot candidates payload format.', $usedStatelessFallback);
            }
            $selectionsInput = $_POST['candidates'];
        } else {
            // Allow empty array (all-abstention ballot) when form legitimately submitted with zero boxes checked
            $selectionsInput = [];
        }
        if (array_key_exists('abstain', $_POST) && !is_array($_POST['abstain'])) {
            $redirectWithError('Invalid ballot abstention payload format.', $usedStatelessFallback);
        }
        $abstainInput = (isset($_POST['abstain']) && is_array($_POST['abstain'])) ? $_POST['abstain'] : [];
        $requireExplicitDecision = (($_POST['require_explicit_decision'] ?? '') === '1');
        // Practice portal strictly routes through castBallot(..., true) — NEVER castBallotForHash()
        $receipt = (!$isPractice && $tokenHashOnly !== '')
            ? $engine->castBallotForHash($tokenHashOnly, $selectionsInput, null, $abstainInput, $requireExplicitDecision)
            : $engine->castBallot($token, $selectionsInput, $isPractice, null, $abstainInput, $requireExplicitDecision);
    }

    // Isolate practice vs official receipt session authorization keys and enforce a short absolute TTL
    // on ephemeral selections_summary (which is also consumed after its first authorized render, #182 D-01)
    $receipt['selections_expires_at'] = time() + 600;
    $receiptKey = $isPractice ? 'practice_last_receipt' : 'last_receipt';
    $authReceiptKey = $isPractice ? 'practice_authorized_receipt_id' : 'authorized_receipt_id';
    ee_session_set($sessKey, $receiptKey, $receipt);
    ee_session_set($sessKey, $authReceiptKey, $receipt['ballot_id']);

    if (!$isPractice) {
        ee_session_unset($sessKey, 'verified_voter_token', 'verified_voter_token_hash', 'verified_voter_scope');
    }
    ee_session_set($sessKey, 'csrf_token', bin2hex(random_bytes(24)));

    $destUrl = $receiptUrl . urlencode($receipt['ballot_id']);
    if ($usedStatelessFallback) {
        $receiptProof = ee_sign_stateless_proof($tenant->appSecret, $sessKey, 'receipt_view', [
            'id'   => (string)$receipt['ballot_id'],
            'ts'   => (string)($receipt['timestamp'] ?? date('Y-m-d H:i:s')),
            'tp'   => $isPractice ? 1 : 0,
            'test' => !empty($receipt['is_test']) ? 1 : 0,
            'ro'   => !empty($receipt['is_runoff']) ? 1 : 0,
            'rr'   => (int)($receipt['runoff_round'] ?? 0),
        ], 900);
        if ($receiptProof !== '') {
            $destUrl .= '&rp=' . urlencode($receiptProof);
        }
    }

    header('Location: ' . $destUrl, true, 303);
    exit;
} catch (ElectionRuleException $e) {
    $redirectWithError($e->getMessage(), $usedStatelessFallback);
} catch (\Throwable $e) {
    error_log('Unexpected ballot submission failure: ' . $e->getMessage());
    $redirectWithError('Unable to record your ballot right now. Please try again or contact ' . $tenant->contactLabel . '.', $usedStatelessFallback);
}
