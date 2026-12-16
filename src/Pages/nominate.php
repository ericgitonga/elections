<?php
/**
 * Member-Facing Online Nomination Form (/<slug>/nominate).
 * Lists all positions in ballot order (Chair down to Exec Comm) with a searchable dropdown
 * of all members in good standing. Submitted nominations update the Committee-only register.
 *
 * Expected variable from router.php:
 *   \ElectionEngine\TenantConfig $tenant
 */

use ElectionEngine\NominationEngine;
use ElectionEngine\VoteEngine;
use ElectionEngine\ElectionRuleException;

ee_start_session(true);

if (empty($tenant->modules['nominations'])) {
    ee_send_security_headers(true);
    http_response_code(404);
    echo '<!DOCTYPE html><html lang="en"><head><meta charset="UTF-8"><meta name="viewport" content="width=device-width,initial-scale=1.0"><title>Nominations Disabled</title><link rel="stylesheet" href="/assets/css/fonts.css"><link rel="stylesheet" href="/assets/css/style.css"></head><body><main class="main-content" style="max-width:560px;margin:3rem auto;text-align:center;"><div class="card"><h1>Nominations Module Disabled</h1><p style="margin:0.85rem 0;color:#475569;">Online nominations are not enabled for this election portal.</p><a href="' . htmlspecialchars($tenant->url()) . '" class="btn btn-primary">Return to Portal &rarr;</a></div></main></body></html>';
    exit;
}

$nomEngine = new NominationEngine($tenant);
$voteEngine = new VoteEngine($tenant);
$sessKey = $tenant->sessionKey();
$currentOperatingMode = $tenant->isDemo ? 'demo' : ($tenant->isSandbox() ? 'sandbox' : 'live');
$clientIp = VoteEngine::getTrustedClientIp();
$nominateUrl = $tenant->url('nominate');
$nomCsrf = ee_csrf_token($sessKey, 'nominate_csrf');
$nominationsOpen = $nomEngine->isNominationsOpen();

$flashOk = (string)ee_session_get($sessKey, 'nom_flash_ok', '');
$flashErr = (string)ee_session_get($sessKey, 'nom_flash_err', '');
$lastSubmitted = ee_session_get($sessKey, 'nom_last_submitted', null);
ee_session_unset($sessKey, 'nom_flash_ok', 'nom_flash_err', 'nom_last_submitted');

// Resolve verified nominator from session (scoped to tenant instance & operating mode)
$verifiedNominatorId = (int)ee_session_get($sessKey, 'nominator_voter_id', 0);
$verifiedNominatorName = (string)ee_session_get($sessKey, 'nominator_voter_name', '');
$nominatorMode = (string)ee_session_get($sessKey, 'nominator_mode', '');
$nominatorIsTest = (bool)ee_session_get($sessKey, 'nominator_is_test', false);
if ($verifiedNominatorId > 0 && ($nominatorMode !== $currentOperatingMode || ($nominatorIsTest && $currentOperatingMode === 'live'))) {
    // Invalidate stale rehearsal/sandbox nomination sessions on activation or mode switch
    ee_session_unset($sessKey, 'nominator_voter_id', 'nominator_voter_name', 'nominator_mode', 'nominator_is_test');
    $verifiedNominatorId = 0;
    $verifiedNominatorName = '';
}
$loggedOutNominator = (bool)ee_session_get($sessKey, 'nominator_logged_out', false);
if ($verifiedNominatorId <= 0 && !$loggedOutNominator) {
    $existingVoterToken = (string)ee_session_get($sessKey, 'verified_voter_token', '');
    $existingVoterHash = (string)ee_session_get($sessKey, 'verified_voter_token_hash', '');
    $autoMember = null;
    if ($existingVoterToken !== '') {
        $autoMember = $nomEngine->verifyNominator($existingVoterToken);
    } elseif ($existingVoterHash !== '') {
        $vRow = $voteEngine->verifyVoterByHash($existingVoterHash);
        if (is_array($vRow) && !empty($vRow['id'])) {
            $autoMember = [
                'id'              => (int)$vRow['id'],
                'member_name'     => (string)$vRow['member_name'],
                'member_group'    => (string)($vRow['member_group'] ?? 'Member'),
                'voting_eligible' => 1,
                'is_test'         => false,
            ];
        }
    }
    if (is_array($autoMember) && !empty($autoMember['id'])) {
        $verifiedNominatorId = (int)$autoMember['id'];
        $verifiedNominatorName = (string)$autoMember['member_name'];
        ee_session_set($sessKey, 'nominator_voter_id', $verifiedNominatorId);
        ee_session_set($sessKey, 'nominator_voter_name', $verifiedNominatorName);
        ee_session_set($sessKey, 'nominator_mode', $currentOperatingMode);
        ee_session_set($sessKey, 'nominator_is_test', !empty($autoMember['is_test']));
    }
}

$verifyError = '';
$rl = $voteEngine->checkRateLimit('nomination_verify', $clientIp, 900, 15);
$isLockedOut = !$rl['allowed'];

// Handle POST actions (verify nominator, sign out nominator, submit nomination form)
if (($_SERVER['REQUEST_METHOD'] ?? '') === 'POST') {
    $act = is_string($_POST['nom_action'] ?? null) ? $_POST['nom_action'] : '';
    $postedCsrf = is_string($_POST['csrf_token'] ?? null) ? $_POST['csrf_token'] : '';

    if ($postedCsrf === '' || !hash_equals($nomCsrf, $postedCsrf)) {
        ee_session_set($sessKey, 'nom_flash_err', 'Security session expired. Please refresh the page and try again.');
        header('Location: ' . $nominateUrl, true, 303);
        exit;
    }

    try {
        if ($act === 'verify_nominator') {
            $cred = trim((string)($_POST['member_credential'] ?? ''));
            $res = $voteEngine->reserveAuthAttempt('nomination_verify', $clientIp, 900, 15);
            if (!$res['allowed']) {
                http_response_code(429);
                throw new ElectionRuleException(sprintf(
                    'Too many verification attempts. Please wait %d minute(s) and try again.',
                    max(1, (int)ceil($res['retry_after'] / 60))
                ));
            }
            if (str_contains($cred, '@')) {
                throw new ElectionRuleException('Please enter your Personal Access Code to verify your membership. Email addresses alone are not accepted to protect member identity.');
            }
            $member = $nomEngine->verifyNominator($cred);
            if ($member === null) {
                throw new ElectionRuleException('We could not verify that Personal Access Code against the list of members in good standing.');
            }
            $voteEngine->clearAuthFailures('nomination_verify', $clientIp);
            if (php_sapi_name() !== 'cli' && session_status() === PHP_SESSION_ACTIVE) {
                session_regenerate_id(true);
            }
            ee_session_unset($sessKey, 'nominator_logged_out');
            ee_session_set($sessKey, 'nominator_voter_id', (int)$member['id']);
            ee_session_set($sessKey, 'nominator_voter_name', (string)$member['member_name']);
            ee_session_set($sessKey, 'nominator_mode', $currentOperatingMode);
            ee_session_set($sessKey, 'nominator_is_test', !empty($member['is_test']));
            ee_session_set($sessKey, 'nominate_csrf', bin2hex(random_bytes(24)));
            header('Location: ' . $nominateUrl, true, 303);
            exit;
        }

        if ($act === 'logout_nominator') {
            ee_session_unset($sessKey, 'nominator_voter_id', 'nominator_voter_name', 'nominator_mode', 'nominator_is_test');
            ee_session_set($sessKey, 'nominator_logged_out', true);
            ee_session_set($sessKey, 'nominate_csrf', bin2hex(random_bytes(24)));
            header('Location: ' . $nominateUrl, true, 303);
            exit;
        }

        if ($act === 'submit_nomination') {
            if ($verifiedNominatorId <= 0) {
                throw new ElectionRuleException('Please verify your membership in good standing before submitting nominations.');
            }
            if (isset($_POST['nomination_form_head']) && (string)($_POST['nomination_form_tail'] ?? '') !== '1') {
                throw new ElectionRuleException('Your nomination form submission was truncated before all positions were received. Please retry or contact ' . $tenant->contactLabel . '.');
            }
            $rawSelections = isset($_POST['nominations']) && is_array($_POST['nominations']) ? $_POST['nominations'] : [];
            $submitted = $nomEngine->submitNominationForm($verifiedNominatorId, $rawSelections, 'online');
            ee_session_set($sessKey, 'nom_last_submitted', $submitted['entries']);
            if ($submitted['submitted_count'] === 0) {
                ee_session_set(
                    $sessKey,
                    'nom_flash_ok',
                    sprintf('Your previous online nominations have been cleared, %s.', $verifiedNominatorName)
                );
            } else {
                ee_session_set(
                    $sessKey,
                    'nom_flash_ok',
                    sprintf(
                        'Thank you, %s! Your %d nomination%s across %d position%s %s been recorded for the Electoral Committee.',
                        $verifiedNominatorName,
                        $submitted['submitted_count'],
                        $submitted['submitted_count'] === 1 ? '' : 's',
                        $submitted['positions_filled'],
                        $submitted['positions_filled'] === 1 ? '' : 's',
                        $submitted['submitted_count'] === 1 ? 'has' : 'have'
                    )
                );
            }
            header('Location: ' . $nominateUrl, true, 303);
            exit;
        }
    } catch (\Throwable $e) {
        ee_session_set($sessKey, 'nom_flash_err', $e->getMessage());
        header('Location: ' . $nominateUrl, true, 303);
        exit;
    }
}

$goodStanding = $nomEngine->getGoodStandingMembers(false);
$existingSelections = $verifiedNominatorId > 0 ? $nomEngine->getNominatorSelections($verifiedNominatorId) : [];

try {
    $voteEngine->recordVisit($_SERVER['REQUEST_URI'] ?? $nominateUrl, '');
} catch (\Throwable $ignored) {
}

$pageTitle = 'Nominations Form';
$pageSubtitle = $tenant->electionTitle . ' — Member Nominations';
require EE_ROOT . '/src/Views/layout_top.php';
?>

<nav class="breadcrumb-nav" aria-label="Breadcrumb">
    <ol class="breadcrumb-list">
        <li><a href="<?= htmlspecialchars($tenant->url()) ?>">Home</a></li>
        <li aria-current="page">Nominations Form</li>
    </ol>
</nav>

<section class="card card-gold" style="margin-bottom: 1.5rem;">
    <div style="display:flex;flex-wrap:wrap;justify-content:space-between;align-items:center;gap:0.65rem;margin-bottom:0.6rem;">
        <span class="status-pill" style="font-size:0.78rem;padding:0.25rem 0.7rem;<?= $nominationsOpen ? 'background:#f0fdf4;color:#15803d;border:1px solid #86efac;' : 'background:#fef2f2;color:#b91c1c;border:1px solid #fecaca;' ?>">
            <?= $nominationsOpen ? '&#128994; Nominations Period Open' : '&#128274; Nominations Period Closed' ?>
        </span>
        <div style="display:flex;flex-wrap:wrap;gap:0.5rem;">
            <a href="<?= htmlspecialchars($tenant->url()) ?>" class="btn btn-secondary" style="padding:0.35rem 0.75rem;font-size:0.8rem;">&larr; Ballot Portal</a>
        </div>
    </div>
    <h2 class="ballot-title" style="margin-bottom:0.35rem;">Submit Election Nominations</h2>
    <p style="color:var(--text-secondary);font-size:0.9rem;margin:0;line-height:1.55;">
        <?= $tenant->allowSelfNomination
            ? 'You may <strong>nominate yourself</strong> or any other eligible member in good standing for each vied-for position in '
            : 'Nominate another eligible member in good standing (self-nomination is disabled under your election rules) for each vied-for position in ' ?><strong><?= htmlspecialchars($tenant->electionTitle) ?></strong>.
        Submitted nominations are sent directly and confidentially to the Electoral Committee for candidate acceptance verification.
    </p>
</section>

<?php if ($flashOk !== ''): ?>
    <div class="alert alert-success" style="margin-bottom: 1.25rem;" role="status"><?= htmlspecialchars($flashOk) ?></div>
<?php endif; ?>
<?php if ($flashErr !== ''): ?>
    <div class="alert alert-error" style="margin-bottom: 1.25rem;" role="alert"><?= htmlspecialchars($flashErr) ?></div>
<?php endif; ?>

<?php if (is_array($lastSubmitted) && !empty($lastSubmitted)): ?>
    <div class="card" style="margin-bottom:1.5rem;border-left:4px solid var(--success);background:#f8fafc;">
        <h3 class="ballot-title" style="font-size:1.02rem;margin-bottom:0.55rem;">&#10003; Nomination Submission Confirmed</h3>
        <p style="font-size:0.86rem;color:var(--text-secondary);margin-bottom:0.65rem;">
            Your selections below have been recorded on the Electoral Committee&rsquo;s confidential nominations register:
        </p>
        <ul style="margin:0;padding-left:1.25rem;font-size:0.88rem;line-height:1.65;">
            <?php foreach ($lastSubmitted as $entry): ?>
                <li><strong><?= htmlspecialchars((string)$entry['position_title']) ?>:</strong> <?= htmlspecialchars((string)$entry['nominee_name']) ?></li>
            <?php endforeach; ?>
        </ul>
    </div>
<?php endif; ?>

<?php if (!$nominationsOpen): ?>
    <div class="card" style="text-align:center;padding:2rem 1.25rem;">
        <div style="font-size:2rem;margin-bottom:0.5rem;">&#128274;</div>
        <h3 class="ballot-title" style="margin-bottom:0.45rem;">Nominations Period Has Closed</h3>
        <p style="color:var(--text-secondary);max-width:520px;margin:0 auto 1rem;line-height:1.6;">
            The Electoral Committee is currently confirming nominee acceptances and preparing the official vetted candidates list.
        </p>
        <div style="display:flex;justify-content:center;gap:0.6rem;flex-wrap:wrap;">
            <?php if (!empty($tenant->modules['nominees'])): ?>
                <a href="<?= htmlspecialchars($tenant->url('nominees')) ?>" class="btn btn-primary">View Official Nominees &rarr;</a>
            <?php endif; ?>
            <a href="<?= htmlspecialchars($tenant->url()) ?>" class="btn btn-secondary">Return to Ballot Portal</a>
        </div>
    </div>

<?php elseif ($verifiedNominatorId <= 0): ?>
    <div class="card" style="max-width: 520px; margin: 0 auto;">
        <h3 class="ballot-title" style="margin-bottom:0.4rem;">Verify Membership in Good Standing</h3>
        <p style="color:var(--text-secondary);font-size:0.88rem;margin-bottom:1.1rem;line-height:1.55;">
            Enter your <strong>Personal Access Code</strong> (<code><?= htmlspecialchars($tenant->shortCode) ?>-XXXXXX-XXXXXX</code>) sent by the Secretariat to unlock the confidential nomination form.
        </p>
        <?php if ($tenant->isDemo): ?>
            <div class="alert" style="background:var(--brand-accent-subtle);border:1px solid var(--brand-accent-border);color:var(--brand-primary-dark);margin-bottom:1rem;font-size:0.84rem;">
                <strong>Demo Nominator Code:</strong> <code>DEMO-VOTR-0001</code>
            </div>
        <?php endif; ?>
        <?php if ($isLockedOut): ?>
            <div class="alert alert-error" role="alert">Too many failed attempts. Please wait a few minutes and try again.</div>
        <?php else: ?>
            <form method="POST" action="<?= htmlspecialchars($nominateUrl) ?>">
                <input type="hidden" name="csrf_token" value="<?= htmlspecialchars($nomCsrf) ?>">
                <input type="hidden" name="nom_action" value="verify_nominator">
                <div class="form-field">
                    <label for="member-credential">Personal Access Code</label>
                    <input id="member-credential" name="member_credential" type="text" required autocomplete="off" autocapitalize="characters" spellcheck="false" placeholder="e.g. <?= htmlspecialchars($tenant->shortCode) ?>-XXXXXX-XXXXXX">
                </div>
                <button type="submit" class="btn btn-primary" style="width:100%;">Continue to Nomination Form &rarr;</button>
            </form>
        <?php endif; ?>
    </div>

<?php else: ?>
    <div class="card" style="display:flex;flex-wrap:wrap;justify-content:space-between;align-items:center;gap:0.65rem;margin-bottom:1.25rem;padding:0.85rem 1.1rem;background:#f8fafc;">
        <div style="font-size:0.88rem;color:var(--text-primary);">
            Nominating as member in good standing: <strong><?= htmlspecialchars($verifiedNominatorName) ?></strong>
            <span style="color:var(--text-muted);"> &bull; <?= count($goodStanding) ?> eligible member<?= count($goodStanding) === 1 ? '' : 's' ?> available to nominate</span>
        </div>
        <form method="POST" action="<?= htmlspecialchars($nominateUrl) ?>" style="margin:0;">
            <input type="hidden" name="csrf_token" value="<?= htmlspecialchars($nomCsrf) ?>">
            <input type="hidden" name="nom_action" value="logout_nominator">
            <button type="submit" class="btn btn-secondary" style="padding:0.3rem 0.7rem;font-size:0.78rem;">Switch Member</button>
        </form>
    </div>

    <form method="POST" action="<?= htmlspecialchars($nominateUrl) ?>" id="nomination-form">
        <input type="hidden" name="csrf_token" value="<?= htmlspecialchars($nomCsrf) ?>">
        <input type="hidden" name="nom_action" value="submit_nomination">
        <input type="hidden" name="nomination_form_head" value="1">

        <?php foreach ($tenant->positions as $pIdx => $pos): ?>
            <?php
                $posId = (string)$pos['id'];
                $seats = max(1, min(\ElectionEngine\TenantConfig::MAX_SEATS_PER_POSITION, (int)($pos['configuredSeats'] ?? $pos['seats'])));
                $prevForPos = $existingSelections[$posId] ?? [];
            ?>
            <section class="position-section nom-position-card">
                <div class="position-section-header">
                    <div>
                        <span style="font-size:0.74rem;text-transform:uppercase;letter-spacing:0.06em;color:var(--text-muted);font-weight:700;">Position <?= $pIdx + 1 ?></span>
                        <h3 class="position-section-title" style="margin:0.1rem 0 0;"><?= htmlspecialchars((string)$pos['title']) ?></h3>
                        <?php if (!empty($pos['description'])): ?>
                            <p style="font-size:0.85rem;color:var(--text-secondary);margin:0.25rem 0 0;"><?= htmlspecialchars((string)$pos['description']) ?></p>
                        <?php endif; ?>
                    </div>
                    <div style="display:flex;flex-wrap:wrap;align-items:center;gap:0.45rem;">
                        <?php if ($tenant->allowSelfNomination && $verifiedNominatorId > 0): ?>
                            <button
                                type="button"
                                class="btn btn-secondary nom-self-btn"
                                data-self-id="<?= (int)$verifiedNominatorId ?>"
                                data-pos-key="<?= htmlspecialchars(preg_replace('/[^a-z0-9_-]/i', '_', $posId)) ?>"
                                style="padding:0.28rem 0.65rem;font-size:0.76rem;"
                            >&#9733; Nominate Myself</button>
                        <?php endif; ?>
                        <span class="position-counter-badge">
                            <?= $seats ?> Seat<?= $seats === 1 ? '' : 's' ?> Vied For
                        </span>
                    </div>
                </div>

                <div class="nom-slots-grid">
                    <?php for ($slot = 0; $slot < $seats; $slot++): ?>
                        <?php
                            $selectedId = isset($prevForPos[$slot]) ? (int)$prevForPos[$slot] : 0;
                            $slotInputId = 'nom-pos-' . preg_replace('/[^a-z0-9_-]/i', '_', $posId) . '-slot-' . $slot;
                        ?>
                        <div class="form-field nom-member-picker" data-picker-id="<?= htmlspecialchars($slotInputId) ?>">
                            <label for="<?= htmlspecialchars($slotInputId) ?>">
                                <?= $seats > 1 ? ('Nominee #' . ($slot + 1) . ' for ' . htmlspecialchars((string)$pos['title'])) : ('Nominee for ' . htmlspecialchars((string)$pos['title'])) ?>
                                <span style="font-weight:400;color:var(--text-muted);">(Optional)</span>
                            </label>
                            <select
                                id="<?= htmlspecialchars($slotInputId) ?>"
                                name="nominations[<?= htmlspecialchars($posId) ?>][]"
                                class="nom-native-select"
                            >
                                <option value="">-- Select a member in good standing --</option>
                                <?php foreach ($goodStanding as $m): ?>
                                    <?php
                                        $mId = (int)$m['id'];
                                        if (!$tenant->allowSelfNomination && $mId === $verifiedNominatorId) {
                                            continue;
                                        }
                                        $mName = (string)$m['member_name'];
                                        $mGrp = (string)($m['member_group'] ?? 'Member');
                                        $mLabel = ($mGrp !== '' && $mGrp !== 'Member') ? ($mName . ' (' . $mGrp . ')') : $mName;
                                        if ($mId === $verifiedNominatorId) {
                                            $mLabel .= ' — Yourself';
                                        }
                                    ?>
                                    <option value="<?= $mId ?>"<?= $selectedId === $mId ? ' selected' : '' ?>><?= htmlspecialchars($mLabel) ?></option>
                                <?php endforeach; ?>
                            </select>
                        </div>
                    <?php endfor; ?>
                </div>
            </section>
        <?php endforeach; ?>

        <div class="card" style="display:flex;flex-wrap:wrap;justify-content:space-between;align-items:center;gap:0.75rem;margin-top:1.25rem;">
            <p style="font-size:0.84rem;color:var(--text-secondary);margin:0;max-width:520px;">
                Once submitted, your nominations update the Electoral Committee&rsquo;s confidential nominations register immediately. You may revise your selections while nominations remain open.
            </p>
            <button type="submit" class="btn btn-primary" style="min-width:210px;">Submit Nominations &rarr;</button>
        </div>
        <input type="hidden" name="nomination_form_tail" value="1">
    </form>
<?php endif; ?>

<script src="/assets/js/nominations.js?v=<?= htmlspecialchars(EE_APP_VERSION) ?>"></script>
<?php require EE_ROOT . '/src/Views/layout_bottom.php'; ?>
