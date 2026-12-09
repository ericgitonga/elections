<?php
/**
 * Election Safeguards & Privacy Assurance Guide (Organization-Parameterized).
 * Expected variable from router.php:
 *   \ElectionEngine\TenantConfig $tenant
 */

use ElectionEngine\VoteEngine;

ee_start_session(true);
try {
    $engine = new VoteEngine($tenant);
    $engine->recordVisit($_SERVER['REQUEST_URI'] ?? $tenant->url('safeguards'), (string)ee_session_get($tenant->tenantId, 'verified_voter_token', ''));
} catch (\Throwable $ignored) {
}

$pageTitle = 'Election Safeguards & Privacy Assurance';
$pageSubtitle = 'How Every Ballot Is Protected';
require EE_ROOT . '/src/Views/layout_top.php';
?>

<nav class="breadcrumb-nav" aria-label="Breadcrumb">
    <ol class="breadcrumb-list">
        <li><a href="<?= htmlspecialchars($tenant->url()) ?>">Home</a></li>
        <li aria-current="page">Election Safeguards &amp; Privacy</li>
    </ol>
</nav>

<article class="card card-gold">
    <div style="display:flex;flex-wrap:wrap;justify-content:space-between;align-items:center;gap:0.75rem;margin-bottom:1rem;">
        <span class="status-pill status-pill-gold">Free, Fair &amp; Private Electronic Voting</span>
        <a href="<?= htmlspecialchars($tenant->url()) ?>" class="btn btn-secondary" style="padding:0.4rem 0.85rem;font-size:0.84rem;">&larr; Ballot Portal</a>
    </div>

    <h2 class="ballot-title" style="margin-bottom: 0.5rem;">How Your Vote Is Protected at <?= htmlspecialchars($tenant->orgName) ?></h2>
    <p style="color: var(--text-secondary); margin-bottom: 1.5rem;">
        Every election held on this portal enforces three concrete guarantees under <strong><?= htmlspecialchars($tenant->governingRule) ?></strong>:
    </p>

    <?php if ($tenant->governingDocumentUrl !== ''): ?>
    <div class="governing-doc-callout">
        <div>
            <strong style="color:var(--brand-primary-dark);display:block;font-size:0.92rem;">Governing Constitution &amp; Election Rules</strong>
            <span style="font-size:0.82rem;color:var(--text-secondary);"><?= htmlspecialchars($tenant->governingRule) ?><?= $tenant->governingDocumentName !== '' ? (' &mdash; ' . htmlspecialchars($tenant->governingDocumentName)) : '' ?></span>
        </div>
        <a href="<?= htmlspecialchars($tenant->governingDocumentUrl) ?>" target="_blank" rel="noopener" class="btn btn-primary" style="padding:0.42rem 0.9rem;font-size:0.84rem;">&#128196; View / Download Rules &rarr;</a>
    </div>
    <?php endif; ?>

    <div style="background: var(--brand-accent-subtle); border: 1px solid var(--brand-accent-border); border-radius: var(--radius-md); padding: 1.25rem; margin-bottom: 1.5rem;">
        <ol style="padding-left: 1.25rem; line-height: 1.7;">
            <li><strong>Only accredited members can vote</strong> &mdash; no outsiders, no forwarded-link reuse, and no double voting.</li>
            <li><strong>Your ballot is truly secret</strong> &mdash; neither the Executive Committee, the Returning Officer, nor the system operator can trace your selections back to your name.</li>
            <li><strong>Every valid vote is counted accurately</strong> &mdash; with zero spoilt ballots and zero manual tally errors.</li>
        </ol>
    </div>

    <section style="margin-bottom: 1.25rem;">
        <h3 style="font-family:var(--font-heading);font-size:1.1rem;color:var(--brand-primary-dark);margin-bottom:0.45rem;">1. Cryptographic Single-Use Keys &amp; Zero Plaintext Storage</h3>
        <p style="color: var(--text-secondary); line-height: 1.65;">
            Each accredited voter receives a unique personal access code (format <code><?= htmlspecialchars($tenant->shortCode) ?>-XXXX-XXXX</code>). The server never stores raw voting codes; it stores only one-way HMAC-SHA256 hashes. As soon as your ballot is sealed inside an exclusive database transaction, your key is marked consumed so a second submission is impossible.
        </p>
    </section>

    <section style="margin-bottom: 1.25rem;">
        <h3 style="font-family:var(--font-heading);font-size:1.1rem;color:var(--brand-primary-dark);margin-bottom:0.45rem;">2. Physical Decoupling Between Voter Roll and Cast Ballots</h3>
        <p style="color: var(--text-secondary); line-height: 1.65;">
            Your voter record stores only whether you have voted (with an hour-rounded timestamp) and never stores who you selected. Your anonymous ballot selections are stored in a separate table with a random reference code and a calendar date only—eliminating even timing-correlation attacks.
        </p>
    </section>

    <section style="margin-bottom: 1.25rem;">
        <h3 style="font-family:var(--font-heading);font-size:1.1rem;color:var(--brand-primary-dark);margin-bottom:0.45rem;">3. <?= $tenant->quorumEnabled ? 'Sealed Ballot Box, Quorum Enforcement &amp; Tie-Break Run-Offs' : 'Sealed Ballot Box &amp; Tie-Break Run-Offs' ?></h3>
        <p style="color: var(--text-secondary); line-height: 1.65;">
            While voting is in progress, the Returning Officer can monitor live turnout<?= $tenant->quorumEnabled ? (' and ' . ($tenant->isAgmMode() ? 'constitutional quorum' : 'turnout quorum') . ' (' . htmlspecialchars($tenant->quorumRuleLabel) . ')') : ' and participation' ?>, while candidate standings stay locked until formal poll closure. If a tie occurs across any seat cutoff, the Returning Officer can open a dedicated tie-break run-off round reusing accredited member keys without exposing primary ballots.
        </p>
    </section>

    <section>
        <h3 style="font-family:var(--font-heading);font-size:1.1rem;color:var(--brand-primary-dark);margin-bottom:0.45rem;">4. Privacy &amp; Data Minimization</h3>
        <p style="color: var(--text-secondary); line-height: 1.65;">
            This portal loads zero third-party analytics, zero external font trackers, and masks visitor IP addresses before logging operational telemetry, aligned with <strong><?= htmlspecialchars($tenant->privacyLawName ?: 'modern data protection principles') ?></strong>. For questions or accreditation updates, contact <?= htmlspecialchars($tenant->contactLabel) ?>.
        </p>
    </section>
</article>

<?php require EE_ROOT . '/src/Views/layout_bottom.php'; ?>
