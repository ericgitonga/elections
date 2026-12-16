<?php
/**
 * Voter & Civic Education / Election Information Hub (/<slug>/guide & /<slug>/info).
 * Presents key election milestones, step-by-step nominations & voting guidance,
 * uploaded Election Rules link, Practice Sandbox entry, and committee notices/FAQs.
 *
 * Expected variable from router.php:
 *   \ElectionEngine\TenantConfig $tenant
 */

use ElectionEngine\VoteEngine;
use ElectionEngine\NominationEngine;

ee_start_session(false);

if (empty($tenant->modules['guide'])) {
    ee_send_security_headers(true);
    http_response_code(404);
    echo '<!DOCTYPE html><html lang="en"><head><meta charset="UTF-8"><meta name="viewport" content="width=device-width,initial-scale=1.0"><title>Voter Guide Unavailable</title><link rel="stylesheet" href="/assets/css/fonts.css"><link rel="stylesheet" href="/assets/css/style.css"></head><body><main class="main-content" style="max-width:560px;margin:3rem auto;text-align:center;"><div class="card"><h1>Voter Guide Disabled</h1><p style="margin:0.85rem 0;color:#475569;">The Voter &amp; Civic Education Guide is not enabled for this organization.</p><a href="' . htmlspecialchars($tenant->url()) . '" class="btn btn-primary">Return to Portal &rarr;</a></div></main></body></html>';
    exit;
}

$engine = new VoteEngine($tenant);
try {
    $engine->recordVisit($_SERVER['REQUEST_URI'] ?? $tenant->url('guide'), (string)ee_session_get($tenant->sessionKey(), 'verified_voter_token', ''));
} catch (\Throwable $ignored) {
}

$nomOpen = false;
if (!empty($tenant->modules['nominations'])) {
    try {
        $nomEngine = new NominationEngine($tenant);
        $nomOpen = $nomEngine->isNominationsOpen();
    } catch (\Throwable $ignored) {
    }
}

$pollsClosed = $engine->isPollsFormallyClosed();
$isPublished = $engine->isResultsPublished();
$guideMeta = is_array($tenant->voterGuide) ? $tenant->voterGuide : [];
$nomWindowLabel = trim((string)($guideMeta['nominationsWindowLabel'] ?? ''));
$customNotices = trim((string)($guideMeta['customNotices'] ?? ''));
$supportNote = trim((string)($guideMeta['supportContactNote'] ?? ''));

$pageTitle = 'Voter & Civic Education Guide';
$pageSubtitle = $tenant->electionTitle . ' — Election Information Hub';
require EE_ROOT . '/src/Views/layout_top.php';
?>

<nav class="breadcrumb-nav" aria-label="Breadcrumb">
    <ol class="breadcrumb-list">
        <li><a href="<?= htmlspecialchars($tenant->url()) ?>">Home</a></li>
        <li aria-current="page">Voter Guide</li>
    </ol>
</nav>

<!-- Hero Overview -->
<section class="card card-gold" style="margin-bottom: 1.5rem;">
    <div style="display:flex;flex-wrap:wrap;justify-content:space-between;align-items:center;gap:0.65rem;margin-bottom:0.65rem;">
        <span class="status-pill status-pill-gold"><?= count($tenant->positions) ?> Contested Position<?= count($tenant->positions) === 1 ? '' : 's' ?> &bull; <?= htmlspecialchars($tenant->isAgmMode() ? 'AGM Election' : 'Standalone Electronic Election') ?></span>
        <div style="display:flex;flex-wrap:wrap;gap:0.5rem;">
            <?php if ($tenant->governingDocumentUrl !== ''): ?>
                <a href="<?= htmlspecialchars($tenant->governingDocumentUrl) ?>" target="_blank" rel="noopener" class="btn btn-secondary" style="padding:0.38rem 0.8rem;font-size:0.82rem;">&#128220; Download Election Rules</a>
            <?php endif; ?>
            <?php if (!empty($tenant->modules['practice'])): ?>
                <a href="<?= htmlspecialchars($tenant->url('practice')) ?>" class="btn btn-primary" style="padding:0.38rem 0.85rem;font-size:0.82rem;">&#127919; Try Practice Ballot &rarr;</a>
            <?php endif; ?>
        </div>
    </div>
    <h2 class="ballot-title" style="margin-bottom:0.4rem;">Voter &amp; Civic Education Hub</h2>
    <p style="color:var(--text-secondary);line-height:1.6;margin:0;">
        Everything members of <strong><?= htmlspecialchars($tenant->orgName) ?></strong> need to participate confidently in <strong><?= htmlspecialchars($tenant->electionTitle) ?></strong> &mdash; governed by <?= htmlspecialchars($tenant->governingRule) ?>.
    </p>
</section>

<?php if ($customNotices !== ''): ?>
<section class="card" style="margin-bottom:1.5rem;border-left:4px solid var(--brand-accent);background:#fffdf7;">
    <h3 class="ballot-title" style="font-size:1.05rem;margin-bottom:0.45rem;">&#128227; Electoral Committee Notices</h3>
    <div style="color:var(--text-primary);font-size:0.9rem;line-height:1.65;white-space:pre-line;"><?= htmlspecialchars($customNotices) ?></div>
</section>
<?php endif; ?>

<!-- Election Timeline & Key Dates -->
<section class="card" style="margin-bottom:1.5rem;">
    <h3 class="ballot-title" style="font-size:1.1rem;margin-bottom:0.85rem;">1. Election Milestones &amp; Voting Window</h3>
    <div style="display:grid;grid-template-columns:repeat(auto-fit,minmax(220px,1fr));gap:0.85rem;">
        <?php if (!empty($tenant->modules['nominations'])): ?>
        <div style="padding:0.9rem;background:#f8fafc;border:1px solid var(--border-color);border-radius:var(--radius-sm);">
            <div style="font-size:0.74rem;text-transform:uppercase;letter-spacing:0.06em;color:var(--brand-accent);font-weight:700;margin-bottom:0.25rem;">Stage 1 &bull; Nominations</div>
            <strong style="display:block;margin-bottom:0.3rem;color:var(--brand-primary-dark);"><?= $nomWindowLabel !== '' ? htmlspecialchars($nomWindowLabel) : ($nomOpen ? 'Currently Open' : 'Committee Vetting') ?></strong>
            <p style="font-size:0.83rem;color:var(--text-secondary);margin:0;line-height:1.5;">
                Accredited members in good standing submit confidential nominations<?= $tenant->allowSelfNomination ? ' (self- and other-nomination permitted)' : ' for fellow members' ?>.
            </p>
        </div>
        <?php endif; ?>

        <div style="padding:0.9rem;background:#f8fafc;border:1px solid var(--border-color);border-radius:var(--radius-sm);">
            <div style="font-size:0.74rem;text-transform:uppercase;letter-spacing:0.06em;color:var(--brand-accent);font-weight:700;margin-bottom:0.25rem;">Stage 2 &bull; Verification &amp; Rehearsal</div>
            <strong style="display:block;margin-bottom:0.3rem;color:var(--brand-primary-dark);"><?= $tenant->effectiveEditDeadlineTimestamp() !== null ? ('Freeze: ' . htmlspecialchars($tenant->editDeadlineLabel())) : 'Pre-Election Rehearsal' ?></strong>
            <p style="font-size:0.83rem;color:var(--text-secondary);margin:0;line-height:1.5;">
                Inspect your name on the public Accredited Voter Register, review vetted candidates, and rehearse using the Practice Sandbox.
            </p>
        </div>

        <div style="padding:0.9rem;background:#f8fafc;border:1px solid var(--border-color);border-radius:var(--radius-sm);">
            <div style="font-size:0.74rem;text-transform:uppercase;letter-spacing:0.06em;color:var(--brand-accent);font-weight:700;margin-bottom:0.25rem;">Stage 3 &bull; Secret Voting</div>
            <strong style="display:block;margin-bottom:0.3rem;color:var(--brand-primary-dark);"><?= htmlspecialchars($tenant->electionDateLabel()) ?></strong>
            <p style="font-size:0.83rem;color:var(--text-secondary);margin:0;line-height:1.5;">
                <?php if ($tenant->hasScheduledClose()): ?>
                    <?= htmlspecialchars(ucfirst($tenant->votingWindowSummaryLabel())) ?> &mdash; closes <strong><?= htmlspecialchars($tenant->pollsCloseLabel()) ?></strong> so members across all time zones can vote comfortably.
                <?php else: ?>
                    Vote on any phone, tablet, or desktop using your personal single-use link until formal poll closure.
                <?php endif; ?>
            </p>
            <?php if ($tenant->hasScheduledClose()): ?>
                <div class="ee-local-tz-hint" data-open-iso="<?= htmlspecialchars($tenant->pollsOpenAt) ?>" data-close-iso="<?= htmlspecialchars($tenant->pollsCloseAt) ?>" hidden style="font-size:0.76rem;color:var(--brand-primary);margin-top:0.35rem;font-weight:600;"></div>
            <?php endif; ?>
        </div>

        <div style="padding:0.9rem;background:#f8fafc;border:1px solid var(--border-color);border-radius:var(--radius-sm);">
            <div style="font-size:0.74rem;text-transform:uppercase;letter-spacing:0.06em;color:var(--brand-accent);font-weight:700;margin-bottom:0.25rem;">Stage 4 &bull; Certification</div>
            <strong style="display:block;margin-bottom:0.3rem;color:var(--brand-primary-dark);"><?= $isPublished ? 'Results Published' : ($pollsClosed ? 'Pending Release' : 'Upon Poll Closure') ?></strong>
            <p style="font-size:0.83rem;color:var(--text-secondary);margin:0;line-height:1.5;">
                The Returning Officer certifies results from the sealed ballot box and publishes the official Winners&rsquo; Dashboard.
            </p>
        </div>
    </div>
</section>

<!-- Step-by-Step Member Participation Guide -->
<section class="card" style="margin-bottom:1.5rem;">
    <h3 class="ballot-title" style="font-size:1.1rem;margin-bottom:0.85rem;">2. How to Participate in Three Simple Steps</h3>
    <ol style="margin:0;padding-left:1.35rem;color:var(--text-primary);font-size:0.9rem;line-height:1.7;">
        <li style="margin-bottom:0.65rem;">
            <strong>Confirm Good Standing &amp; Submit Nominations:</strong>
            <?php if (!empty($tenant->modules['register'])): ?>
                Check the <a href="<?= htmlspecialchars($tenant->url('register')) ?>" style="color:var(--brand-primary);font-weight:600;">Accredited Voter Register</a> to verify your eligibility.
            <?php else: ?>
                Confirm your good standing with <?= htmlspecialchars($tenant->contactLabel) ?>.
            <?php endif; ?>
            <?php if (!empty($tenant->modules['nominations'])): ?>
                While nominations are open, visit the <a href="<?= htmlspecialchars($tenant->url('nominate')) ?>" style="color:var(--brand-primary);font-weight:600;">Online Nomination Form</a> with your Personal Access Code<?= $tenant->allowSelfNomination ? ' to nominate yourself or another member in good standing' : ' to nominate a fellow member in good standing' ?>. Nominee lists remain confidential until the Electoral Committee confirms candidate acceptances.
            <?php endif; ?>
        </li>
        <li style="margin-bottom:0.65rem;">
            <strong>Review Candidates &amp; Rehearse Before Voting Day:</strong>
            <?php if (!empty($tenant->modules['nominees'])): ?>
                Read candidate profiles and goals on <a href="<?= htmlspecialchars($tenant->url('nominees')) ?>" style="color:var(--brand-primary);font-weight:600;">Meet the Candidates</a><?= !empty($tenant->modules['practice']) ? ', and test the voting screen on your own phone using the <a href="' . htmlspecialchars($tenant->url('practice')) . '" style="color:var(--brand-primary);font-weight:600;">Practice Sandbox</a> (neutral sample names &mdash; zero effect on official counts).' : '.' ?>
            <?php elseif (!empty($tenant->modules['practice'])): ?>
                Test the voting screen on your own phone using the <a href="<?= htmlspecialchars($tenant->url('practice')) ?>" style="color:var(--brand-primary);font-weight:600;">Practice Sandbox</a> (neutral sample names &mdash; zero effect on official counts).
            <?php else: ?>
                Review the contested offices and voting window above ahead of voting day.
            <?php endif; ?>
        </li>
        <li>
            <strong>Cast Your Secret 30-Second Ballot:</strong>
            <?php if ($tenant->isSandbox()): ?>
                This portal is currently in <strong>Unpaid Sandbox / Preview Mode</strong>. Test the full ballot flow on the <a href="<?= htmlspecialchars($tenant->url()) ?>" style="color:var(--brand-primary);font-weight:600;">Ballot Portal</a> using the sandbox preview code (<code><?= htmlspecialchars($tenant->testVoterToken) ?></code>). Once activated for live voting, accredited members receive unique single-use email links and personal 12-character codes.
            <?php else: ?>
                When voting opens, tap your unique single-use link sent by email (or enter <?= $tenant->isDemo ? 'your 8-character demo code' : ('your personal access code (<code>' . htmlspecialchars($tenant->shortCode) . '-XXXXXX-XXXXXX</code>)') ?> on the <a href="<?= htmlspecialchars($tenant->url()) ?>" style="color:var(--brand-primary);font-weight:600;">Ballot Portal</a>). No app downloads or passwords are required. Review your selections in the confirmation dialog, seal your ballot, and view your private confirmation receipt.
            <?php endif; ?>
        </li>
    </ol>
</section>

<!-- Contested Offices Summary -->
<section class="card" style="margin-bottom:1.5rem;">
    <h3 class="ballot-title" style="font-size:1.1rem;margin-bottom:0.75rem;">3. Contested Offices &amp; Ballot Rules</h3>
    <div style="overflow-x:auto;">
        <table style="width:100%;border-collapse:collapse;font-size:0.86rem;">
            <thead>
                <tr>
                    <th style="text-align:left;padding:0.5rem;">Office / Position</th>
                    <th style="text-align:center;padding:0.5rem;">Seats</th>
                    <th style="text-align:center;padding:0.5rem;">Selections Allowed</th>
                    <th style="text-align:left;padding:0.5rem;">Role Summary</th>
                </tr>
            </thead>
            <tbody>
                <?php foreach ($tenant->positions as $pos): ?>
                    <tr style="border-top:1px solid var(--border-color);">
                        <td style="padding:0.55rem 0.5rem;font-weight:700;color:var(--brand-primary-dark);"><?= htmlspecialchars((string)$pos['title']) ?></td>
                        <td style="padding:0.55rem 0.5rem;text-align:center;"><?= (int)$pos['seats'] ?></td>
                        <td style="padding:0.55rem 0.5rem;text-align:center;"><?= (int)$pos['minSelections'] === (int)$pos['maxSelections'] ? (int)$pos['minSelections'] : ((int)$pos['minSelections'] . '&ndash;' . (int)$pos['maxSelections']) ?></td>
                        <td style="padding:0.55rem 0.5rem;color:var(--text-secondary);"><?= htmlspecialchars((string)($pos['description'] ?: 'Elected under ' . $tenant->governingRule)) ?></td>
                    </tr>
                <?php endforeach; ?>
            </tbody>
        </table>
    </div>
</section>

<!-- Frequently Asked Questions & Privacy -->
<section class="card" style="margin-bottom:1.5rem;">
    <h3 class="ballot-title" style="font-size:1.1rem;margin-bottom:0.85rem;">4. Key Member Questions &amp; Safeguards</h3>
    <div style="display:grid;gap:0.85rem;font-size:0.88rem;line-height:1.6;">
        <div>
            <strong style="color:var(--brand-primary-dark);">Can the Electoral Committee or Returning Officer see how I voted?</strong>
            <p style="margin:0.2rem 0 0;color:var(--text-secondary);">No. Your voter accreditation record is physically separated from your anonymous ballot selections. Your recorded selections are displayed once on-screen immediately after submission for your private verification and are automatically excluded from printed or saved PDF receipts&mdash;never stored against your identity or viewable by the Returning Officer or any administrator.<?php if (!empty($tenant->modules['safeguards'])): ?> Read full technical details on our <a href="<?= htmlspecialchars($tenant->url('safeguards')) ?>" style="color:var(--brand-primary);font-weight:600;">Election Safeguards &amp; Privacy Assurance</a> page.<?php endif; ?></p>
        </div>
        <div>
            <strong style="color:var(--brand-primary-dark);">What if I am travelling or living in a different time zone?</strong>
            <p style="margin:0.2rem 0 0;color:var(--text-secondary);">The portal works on any phone, tablet, or desktop browser worldwide (including data-saving browsers like Opera Mini) with no app download required.<?= $tenant->hasScheduledClose() ? (' The ' . htmlspecialchars($tenant->votingWindowSummaryLabel()) . ' ensures every member across global time zones has ample time to vote.') : '' ?></p>
        </div>
        <div>
            <strong style="color:var(--brand-primary-dark);">Need assistance with your membership status or personal voting link?</strong>
            <p style="margin:0.2rem 0 0;color:var(--text-secondary);"><?= $supportNote !== '' ? htmlspecialchars($supportNote) : ('Please contact ' . htmlspecialchars($tenant->contactLabel) . ' ahead of the voter roll freeze so your accreditation details can be verified.') ?></p>
        </div>
    </div>
</section>

<?php if ($tenant->hasScheduledClose()): ?>
<script src="/assets/js/schedule-clock.js?v=<?= htmlspecialchars(EE_APP_VERSION) ?>"></script>
<?php endif; ?>
<?php require EE_ROOT . '/src/Views/layout_bottom.php'; ?>
