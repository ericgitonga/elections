<?php
/**
 * Public PII-Free Accredited Voter Register.
 * Expected variable from router.php:
 *   \ElectionEngine\TenantConfig $tenant
 */

use ElectionEngine\VoteEngine;

ee_start_session(true);
if (empty($tenant->modules['register']) || (!$tenant->isDemo && !$tenant->controllerAdultEligibilityConfirmed)) {
    ee_send_security_headers(true);
    http_response_code(404);
    $regReason = empty($tenant->modules['register'])
        ? 'The public accredited voter register is not enabled for this election portal.'
        : 'The public accredited voter register is withheld until the Data Controller confirms the Kenya DPA s.33 adult-eligibility / guardian-consent declaration.';
    echo '<!DOCTYPE html><html lang="en"><head><meta charset="UTF-8"><meta name="viewport" content="width=device-width,initial-scale=1.0"><title>Voter Register Unavailable</title><link rel="stylesheet" href="/assets/css/fonts.css"><link rel="stylesheet" href="/assets/css/style.css"></head><body><main class="main-content" style="max-width:560px;margin:3rem auto;text-align:center;"><div class="card"><h1>Public Voter Register Unavailable</h1><p style="margin:0.85rem 0;color:#475569;">' . htmlspecialchars($regReason) . '</p><a href="' . htmlspecialchars($tenant->url()) . '" class="btn btn-primary">Return to Portal &rarr;</a></div></main></body></html>';
    exit;
}
$engine = new VoteEngine($tenant);
try {
    $engine->recordVisit($_SERVER['REQUEST_URI'] ?? $tenant->url('register'), (string)ee_session_get($tenant->sessionKey(), 'verified_voter_token', ''));
} catch (\Throwable $ignored) {
}

$members = [];
if (!empty($tenant->publicRegisterMeta['members']) && is_array($tenant->publicRegisterMeta['members'])) {
    $members = $tenant->publicRegisterMeta['members'];
} else {
    foreach ($engine->getPublicRegisterFromDb() as $row) {
        $members[] = [
            'name'            => $row['name'],
            'member_group'    => $row['member_group'] ?? 'Member',
            'voting_eligible' => !empty($row['voting_eligible']),
        ];
    }
}

$totalListed = count($members);
$votingCount = count(array_filter($members, static fn($m) => !empty($m['voting_eligible'])));
$observerCount = $totalListed - $votingCount;
$quorumRequired = $tenant->quorumRequired($votingCount);
$updatedLabel = trim((string)($tenant->publicRegisterMeta['updatedLabel'] ?? date('j F Y')));

$pageTitle = 'Accredited Voter Register';
$pageSubtitle = 'Organization Inspection Copy (Contact Details & Access Codes Excluded)';
require EE_ROOT . '/src/Views/layout_top.php';
?>

<nav class="breadcrumb-nav" aria-label="Breadcrumb">
    <ol class="breadcrumb-list">
        <li><a href="<?= htmlspecialchars($tenant->url()) ?>">Home</a></li>
        <li aria-current="page">Voter Register</li>
    </ol>
</nav>

<section class="card card-gold" style="margin-bottom: 1.5rem;">
    <div style="display:flex;flex-wrap:wrap;justify-content:space-between;align-items:center;gap:0.75rem;margin-bottom:0.75rem;">
        <span class="status-pill status-pill-gold">&#128203; Public Inspection Copy &bull; Updated <?= htmlspecialchars($updatedLabel) ?></span>
        <a href="<?= htmlspecialchars($tenant->url()) ?>" class="btn btn-secondary" style="padding:0.4rem 0.85rem;font-size:0.84rem;">&larr; Ballot Portal</a>
    </div>
    <h2 class="ballot-title" style="margin-bottom: 0.45rem;">Accredited Members Register</h2>
    <p style="color: var(--text-secondary); margin-bottom: 1.25rem;">
        Published by the organization for member accreditation verification ahead of voting. Under the data minimization principles of <strong><?= htmlspecialchars($tenant->privacyLawName ?: 'applicable data protection law') ?></strong>, contact details (phone numbers and email addresses), national ID numbers, and personal voting codes are excluded&mdash;only member names, membership category, and voting eligibility appear below. For corrections or privacy inquiries, contact <?= htmlspecialchars($tenant->contactLabel) ?>.
    </p>

    <div class="metrics-grid">
        <div class="metric-card">
            <div class="metric-value"><?= (int)$totalListed ?></div>
            <div class="metric-label">Total Listed</div>
        </div>
        <div class="metric-card" style="border-left: 4px solid var(--success);">
            <div class="metric-value" style="color: var(--success);"><?= (int)$votingCount ?></div>
            <div class="metric-label">Accredited Voters</div>
        </div>
        <div class="metric-card">
            <div class="metric-value"><?= (int)$observerCount ?></div>
            <div class="metric-label">Non-Voting Observers</div>
        </div>
        <?php if ($tenant->quorumEnabled): ?>
        <div class="metric-card">
            <div class="metric-value"><?= (int)$quorumRequired ?></div>
            <div class="metric-label"><?= $tenant->isAgmMode() ? 'Quorum Target' : 'Turnout Quorum Target' ?> (<?= htmlspecialchars($tenant->quorumRuleLabel) ?>)</div>
        </div>
        <?php endif; ?>
    </div>
</section>

<section class="card">
    <div style="overflow-x: auto;">
        <table style="width: 100%; border-collapse: collapse; font-size: 0.9rem;">
            <thead>
                <tr>
                    <th style="text-align:left;padding:0.55rem;">#</th>
                    <th style="text-align:left;padding:0.55rem;">Member Name</th>
                    <th style="text-align:left;padding:0.55rem;">Category / Group</th>
                    <th style="text-align:left;padding:0.55rem;">Voting Eligibility</th>
                </tr>
            </thead>
            <tbody>
                <?php foreach ($members as $idx => $m): ?>
                    <tr style="border-top: 1px solid var(--border-color);">
                        <td style="padding:0.55rem;color:var(--text-muted);"><?= $idx + 1 ?></td>
                        <td style="padding:0.55rem;font-weight:600;"><?= htmlspecialchars((string)$m['name']) ?></td>
                        <td style="padding:0.55rem;color:var(--text-secondary);"><?= htmlspecialchars((string)($m['member_group'] ?? 'Member')) ?></td>
                        <td style="padding:0.55rem;">
                            <?php if (!empty($m['voting_eligible'])): ?>
                                <span style="color:var(--success);font-weight:600;">&#10003; Accredited Voter</span>
                            <?php else: ?>
                                <span style="color:var(--text-muted);">Observer (Non-Voting)</span>
                            <?php endif; ?>
                        </td>
                    </tr>
                <?php endforeach; ?>
            </tbody>
        </table>
    </div>
</section>

<?php require EE_ROOT . '/src/Views/layout_bottom.php'; ?>
