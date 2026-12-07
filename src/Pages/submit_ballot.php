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

$homeUrl = $isPractice ? $tenant->url('practice') : $tenant->url();
$receiptUrl = ($isPractice ? $tenant->url('practice/receipt') : $tenant->url('receipt')) . '?id=';

$redirectWithError = static function (string $message, bool $stateless = false) use ($homeUrl, $tenant): void {
    ee_session_set($tenant->tenantId, 'vote_error', $message);
    if ($stateless) {
        $errProof = ee_sign_stateless_proof($tenant->appSecret, $tenant->tenantId, 'vote_error', ['m' => $message], 300);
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
$sessionCsrf = ee_session_get($tenant->tenantId, 'csrf_token', '');
$sessionCsrf = is_string($sessionCsrf) ? $sessionCsrf : '';
$postToken = (isset($_POST['token']) && is_string($_POST['token'])) ? trim($_POST['token']) : '';
$ballotProofRaw = (isset($_POST['ballot_proof']) && is_string($_POST['ballot_proof'])) ? trim($_POST['ballot_proof']) : '';

$hasValidSessionCsrf = ($submittedCsrf !== '' && $sessionCsrf !== '' && hash_equals($sessionCsrf, $submittedCsrf));
$usedStatelessFallback = false;
$token = '';

if ($hasValidSessionCsrf) {
    if (!$isPractice) {
        $sessionToken = ee_session_get($tenant->tenantId, 'verified_voter_token', '');
        $sessionScope = ee_session_get($tenant->tenantId, 'verified_voter_scope', '');
        $sessionToken = is_string($sessionToken) ? trim($sessionToken) : '';
        $sessionScope = is_string($sessionScope) ? $sessionScope : '';
        if ($sessionToken === '' || ($sessionScope !== 'official' && $sessionScope !== 'dry_run')) {
            $redirectWithError('Please open your personal voting link or verify your access code before submitting a ballot.');
        }
        if ($postToken !== '' && VoteEngine::cleanToken($postToken) !== VoteEngine::cleanToken($sessionToken)) {
            $redirectWithError('Voter session mismatch detected. Please reopen your personal voting link.');
        }
        $token = $sessionToken;
    } else {
        $practiceToken = ee_session_get($tenant->tenantId, 'practice_voter_token', '');
        $practiceToken = is_string($practiceToken) ? trim($practiceToken) : '';
        $token = $practiceToken !== '' ? $practiceToken : $postToken;
    }
} else {
    $proofData = ($ballotProofRaw !== '' && ee_is_same_origin_post())
        ? ee_verify_stateless_proof($tenant->appSecret, $tenant->tenantId, $ballotProofRaw, 'ballot_submit')
        : null;
    $expectedTp = $isPractice ? 1 : 0;
    $proofScope = is_array($proofData) ? (string)($proofData['sc'] ?? '') : '';
    $proofHash = is_array($proofData) ? (string)($proofData['th'] ?? '') : '';
    $postTokenHash = ($postToken !== '') ? VoteEngine::hashTokenWithSecret($postToken, $tenant->appSecret) : '';

    if (
        !is_array($proofData)
        || (int)($proofData['tp'] ?? -1) !== $expectedTp
        || ($proofScope !== 'official' && $proofScope !== 'dry_run')
        || $postToken === ''
        || $proofHash === ''
        || !hash_equals($proofHash, $postTokenHash)
    ) {
        $redirectWithError('Security session expired. Please refresh and try again.', $ballotProofRaw !== '' || ee_is_opera_mini_ua());
    }
    $token = $postToken;
    $usedStatelessFallback = true;
}

$engine = new VoteEngine($tenant);

try {
    $activeRunoff = !$isPractice ? $engine->getActiveRunoffRound() : null;
    if ($activeRunoff !== null) {
        $rawRunoff = $_POST['runoff_candidates'] ?? ($_POST['candidates'] ?? []);
        if (!is_array($rawRunoff)) {
            $redirectWithError('Invalid run-off ballot submission format.', $usedStatelessFallback);
        }
        $receipt = $engine->castRunoffBallot($token, $rawRunoff);
    } else {
        if (isset($_POST['selections']) && is_array($_POST['selections'])) {
            $selectionsInput = $_POST['selections'];
        } elseif (isset($_POST['candidates']) && is_array($_POST['candidates'])) {
            $selectionsInput = $_POST['candidates'];
        } else {
            $selectionsInput = [];
        }
        $receipt = $engine->castBallot($token, $selectionsInput, $isPractice);
    }

    ee_session_set($tenant->tenantId, 'last_receipt', $receipt);
    ee_session_set($tenant->tenantId, 'authorized_receipt_id', $receipt['ballot_id']);

    if (!$isPractice) {
        ee_session_unset($tenant->tenantId, 'verified_voter_token', 'verified_voter_scope');
    }
    ee_session_set($tenant->tenantId, 'csrf_token', bin2hex(random_bytes(24)));

    $destUrl = $receiptUrl . urlencode($receipt['ballot_id']);
    if ($usedStatelessFallback) {
        $receiptProof = ee_sign_stateless_proof($tenant->appSecret, $tenant->tenantId, 'receipt_view', [
            'id'   => (string)$receipt['ballot_id'],
            'ts'   => (string)($receipt['timestamp'] ?? date('Y-m-d H:i:s')),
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
