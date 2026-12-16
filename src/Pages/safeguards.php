<?php
/**
 * Election Safeguards & Privacy Assurance Guide (Organization-Parameterized).
 * Expected variable from router.php:
 *   \ElectionEngine\TenantConfig $tenant
 */

use ElectionEngine\VoteEngine;

ee_start_session(true);
if (empty($tenant->modules['safeguards'])) {
    ee_send_security_headers(true);
    http_response_code(404);
    echo '<!DOCTYPE html><html lang="en"><head><meta charset="UTF-8"><meta name="viewport" content="width=device-width,initial-scale=1.0"><title>Safeguards Guide Disabled</title><link rel="stylesheet" href="/assets/css/fonts.css"><link rel="stylesheet" href="/assets/css/style.css"></head><body><main class="main-content" style="max-width:560px;margin:3rem auto;text-align:center;"><div class="card"><h1>Safeguards Guide Disabled</h1><p style="margin:0.85rem 0;color:#475569;">The Election Safeguards guide is not enabled for this election portal.</p><a href="' . htmlspecialchars($tenant->url()) . '" class="btn btn-primary">Return to Portal &rarr;</a></div></main></body></html>';
    exit;
}
try {
    $engine = new VoteEngine($tenant);
    $engine->recordVisit($_SERVER['REQUEST_URI'] ?? $tenant->url('safeguards'), (string)ee_session_get($tenant->sessionKey(), 'verified_voter_token', ''));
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
            <li><strong>Only accredited members can vote</strong> &mdash; each accredited member receives a confidential, single-use personal access code and signed invitation link (keep it private and never forward it to anyone else), preventing unauthorized voting and double voting.</li>
            <li><strong>Your ballot choices stay separated from your identity</strong> &mdash; the portal records voter participation separately from cast ballot selections, so the Executive Committee, Returning Officer, and reports cannot view who you voted for.</li>
            <li><strong>Every valid vote is counted accurately</strong> &mdash; with zero spoilt ballots and zero manual tally errors.</li>
        </ol>
    </div>

    <section style="margin-bottom: 1.25rem;">
        <h3 style="font-family:var(--font-heading);font-size:1.1rem;color:var(--brand-primary-dark);margin-bottom:0.45rem;">1. Cryptographic Single-Use Keys &amp; Zero Plaintext Database Storage</h3>
        <p style="color: var(--text-secondary); line-height: 1.65;">
            Each accredited voter receives a unique personal access code (format <code><?= htmlspecialchars($tenant->shortCode) ?>-<?= $tenant->isDemo ? 'XXXX-XXXX' : 'XXXXXX-XXXXXX' ?></code>). The election database never stores raw voting codes; it stores only one-way HMAC-SHA256 hashes (ephemeral session state is cleared as soon as your ballot is recorded). As soon as your ballot is sealed inside an exclusive database transaction, your key is marked consumed so a second submission is impossible.
        </p>
    </section>

    <section style="margin-bottom: 1.25rem;">
        <h3 style="font-family:var(--font-heading);font-size:1.1rem;color:var(--brand-primary-dark);margin-bottom:0.45rem;">2. Schema-Level Separation Between Voter Roll and Cast Ballots</h3>
        <p style="color: var(--text-secondary); line-height: 1.65;">
            Your voter record stores only whether you have voted (with an hour-rounded timestamp) and never stores a foreign key to your ballot or who you selected. Anonymous ballot selections are persisted in separate ballot tables keyed by random 64-bit reference codes with calendar dates only (using SQLite <code>WITHOUT ROWID</code> / composite primary keys to remove sequential row-ID ordering from stored ballot tables; standard hosted-application trust boundaries apply at the server infrastructure layer).
        </p>
    </section>

    <section style="margin-bottom: 1.25rem;">
        <h3 style="font-family:var(--font-heading);font-size:1.1rem;color:var(--brand-primary-dark);margin-bottom:0.45rem;">3. <?= $tenant->quorumEnabled ? 'Sealed Ballot Box, Quorum Enforcement &amp; Tie-Break Run-Offs' : 'Sealed Ballot Box &amp; Tie-Break Run-Offs' ?></h3>
        <p style="color: var(--text-secondary); line-height: 1.65;">
            While voting is in progress, the Returning Officer can monitor live turnout<?= $tenant->quorumEnabled ? (' and ' . ($tenant->isAgmMode() ? 'constitutional quorum' : 'turnout quorum') . ' (' . htmlspecialchars($tenant->quorumRuleLabel) . ')') : ' and participation' ?>, while candidate standings stay locked until formal poll closure. If a tie occurs across any seat cutoff, the Returning Officer can open a dedicated tie-break run-off round reusing accredited member keys without exposing primary ballots.
        </p>
    </section>

    <section style="margin-bottom: 1.25rem;">
        <h3 style="font-family:var(--font-heading);font-size:1.1rem;color:var(--brand-primary-dark);margin-bottom:0.45rem;">4. Privacy, Operational Telemetry &amp; Data Protection Rights</h3>
        <p style="color: var(--text-secondary); line-height: 1.65;">
            This portal loads zero third-party analytics and zero external font trackers, aligned with <strong><?= htmlspecialchars($tenant->privacyLawName ?: 'modern data protection principles') ?></strong>. For portal security and availability monitoring, page requests record the requested route, timestamp, masked IP address, browser user agent/device category, and credential category (such as Member Token, Practice Sandbox, or No Token)&mdash;never raw voting codes or ballot choices. Operational telemetry is accessible only to authorized platform administrators and is automatically pruned after 90 days (or 5,000 entries, whichever comes first). Read the full <a href="<?= htmlspecialchars($tenant->url('privacy')) ?>">Section 29 Privacy &amp; Data Protection Notice</a> for the retention schedule, sub-processor register, and your statutory rights, or contact <?= htmlspecialchars($tenant->contactLabel) ?>.
        </p>
    </section>

    <section>
        <h3 style="font-family:var(--font-heading);font-size:1.1rem;color:var(--brand-primary-dark);margin-bottom:0.45rem;">5. Pre-Published Cryptographic Verification Key &amp; Hash-Chained Ledger</h3>
        <p style="color: var(--text-secondary); line-height: 1.65; margin-bottom: 0.65rem;">
            Every ballot cast in this election is chained with SHA-256 to its predecessor and sealed at poll closure using this organization&rsquo;s dedicated <strong><?= htmlspecialchars($tenant->signingAlgorithm) ?></strong> keypair (fingerprint <code><?= htmlspecialchars($tenant->signingPublicKeyFingerprint()) ?></code>). Any member or auditor can verify ballot receipt inclusion and the signed tally certificate on the <a href="<?= htmlspecialchars($tenant->url('verify')) ?>">Public Cryptographic Verification Board</a>.
        </p>
        <?php if ($tenant->signingPublicKey !== ''): ?>
        <div style="background:#0f172a;color:#e2e8f0;border-radius:8px;padding:0.75rem 0.95rem;font-family:monospace;font-size:0.76rem;overflow-x:auto;">
            <strong style="color:#f6c95e;"><?= htmlspecialchars($tenant->signingAlgorithm) ?> PUBLIC KEY:</strong> <?= htmlspecialchars($tenant->signingPublicKey) ?>
        </div>
        <?php endif; ?>
    </section>
</article>

<?php require EE_ROOT . '/src/Views/layout_bottom.php'; ?>
