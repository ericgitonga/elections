<?php
/**
 * Dynamic Candidates / Nominees Showcase (Grouped by Position).
 * Expected variable from router.php:
 *   \ElectionEngine\TenantConfig $tenant
 */

use ElectionEngine\VoteEngine;

ee_start_session(true);
if (empty($tenant->modules['nominees'])) {
    ee_send_security_headers(true);
    http_response_code(404);
    echo '<!DOCTYPE html><html lang="en"><head><meta charset="UTF-8"><meta name="viewport" content="width=device-width,initial-scale=1.0"><title>Candidates Page Disabled</title><link rel="stylesheet" href="/assets/css/fonts.css"><link rel="stylesheet" href="/assets/css/style.css"></head><body><main class="main-content" style="max-width:560px;margin:3rem auto;text-align:center;"><div class="card"><h1>Candidates Showcase Disabled</h1><p style="margin:0.85rem 0;color:#475569;">The public candidates showcase is not enabled for this election portal.</p><a href="' . htmlspecialchars($tenant->url()) . '" class="btn btn-primary">Return to Portal &rarr;</a></div></main></body></html>';
    exit;
}
try {
    $engine = new VoteEngine($tenant);
    $engine->recordVisit($_SERVER['REQUEST_URI'] ?? $tenant->url('nominees'), (string)ee_session_get($tenant->sessionKey(), 'verified_voter_token', ''));
} catch (\Throwable $ignored) {
}

$totalCandidates = count($tenant->getAllCandidates());
$pageTitle = 'Meet the Candidates';
$pageSubtitle = $tenant->electionTitle . ' — Candidate Profiles';
require EE_ROOT . '/src/Views/layout_top.php';
?>

<nav class="breadcrumb-nav" aria-label="Breadcrumb">
    <ol class="breadcrumb-list">
        <li><a href="<?= htmlspecialchars($tenant->url()) ?>">Home</a></li>
        <li aria-current="page">Meet the Candidates</li>
    </ol>
</nav>

<section class="card card-gold" style="margin-bottom: 1.5rem;">
    <div style="display:flex;flex-wrap:wrap;justify-content:space-between;align-items:center;gap:0.75rem;margin-bottom:0.75rem;">
        <span class="status-pill status-pill-gold"><?= (int)$totalCandidates ?> Vetted Candidate<?= $totalCandidates === 1 ? '' : 's' ?> &bull; <?= count($tenant->positions) ?> Position<?= count($tenant->positions) === 1 ? '' : 's' ?></span>
        <div style="display:flex;gap:0.5rem;flex-wrap:wrap;">
            <?php if (!empty($tenant->modules['jd'])): ?>
                <a href="<?= htmlspecialchars($tenant->url('jd')) ?>" class="btn btn-secondary" style="padding:0.4rem 0.85rem;font-size:0.84rem;">Role Profile / JD</a>
            <?php endif; ?>
            <a href="<?= htmlspecialchars($tenant->url()) ?>" class="btn btn-primary" style="padding:0.4rem 0.85rem;font-size:0.84rem;">&larr; Ballot Portal</a>
        </div>
    </div>
    <h2 class="ballot-title" style="margin-bottom: 0.4rem;">Meet the Candidates</h2>
    <p style="color: var(--text-secondary);">
        Review each vetted candidate&rsquo;s profile and statement for <strong><?= htmlspecialchars($tenant->electionTitle) ?></strong> governed by <?= htmlspecialchars($tenant->governingRule) ?>.
    </p>
</section>

<?php foreach ($tenant->positions as $pos): ?>
    <section style="margin-bottom: 2rem;">
        <div class="nominees-section-heading" style="display:flex;justify-content:space-between;align-items:baseline;flex-wrap:wrap;margin-bottom:0.85rem;">
            <h3 style="font-family:var(--font-heading);color:var(--brand-primary-dark);font-size:1.25rem;"><?= htmlspecialchars($pos['title']) ?></h3>
            <span style="font-size:0.85rem;color:var(--text-secondary);">
                <?= (int)$pos['seats'] ?> seat<?= (int)$pos['seats'] === 1 ? '' : 's' ?> &bull; Select <?= (int)$pos['minSelections'] === (int)$pos['maxSelections'] ? (int)$pos['minSelections'] : ((int)$pos['minSelections'] . '–' . (int)$pos['maxSelections']) ?>
            </span>
        </div>

        <div class="nominee-profiles-list">
            <?php if (empty($pos['candidates'])): ?>
                <div class="card" style="text-align:center;padding:1.4rem 1.1rem;color:var(--text-secondary);">
                    <p style="margin:0 0 0.65rem;font-size:0.92rem;">
                        <strong>Nominations in Progress</strong> &mdash; vetted candidates for <strong><?= htmlspecialchars($pos['title']) ?></strong> will appear here once the Electoral Committee processes accepted nominations.
                    </p>
                    <?php if (!empty($tenant->modules['nominations']) && ($tenant->isDemo || $tenant->isDesignEditable())): ?>
                        <a href="<?= htmlspecialchars($tenant->url('nominate')) ?>" class="btn btn-secondary" style="padding:0.35rem 0.8rem;font-size:0.82rem;">Open Member Nomination Form &rarr;</a>
                    <?php endif; ?>
                </div>
            <?php else: ?>
            <?php foreach ($pos['candidates'] as $cand): ?>
                <article class="card nominee-profile-card" style="margin-bottom: 1rem;">
                    <div class="nominee-profile-top">
                        <div class="nominee-portrait-frame">
                            <?php if (!empty($cand['photo'])): ?>
                                <img src="<?= htmlspecialchars($cand['photo']) ?>" alt="<?= htmlspecialchars($cand['name']) ?>" class="nominee-portrait" loading="lazy">
                            <?php else: ?>
                                <div class="nominee-portrait nominee-portrait-initials">
                                    <?= htmlspecialchars(mb_strtoupper(mb_substr((string)$cand['name'], 0, 2, 'UTF-8'), 'UTF-8')) ?>
                                </div>
                            <?php endif; ?>
                        </div>
                        <h4 class="nominee-profile-name">
                            <?= htmlspecialchars($cand['name']) ?>
                        </h4>
                        <div class="nominee-name-rule" aria-hidden="true"></div>
                        <?php if (!empty($cand['subtitle'])): ?>
                            <p style="font-size:0.86rem;color:var(--text-muted);margin-top:0.45rem;"><?= htmlspecialchars($cand['subtitle']) ?></p>
                        <?php endif; ?>
                    </div>
                    <div class="nominee-writeup">
                        <?php if (!empty($cand['statements'])): ?>
                            <?php foreach ($cand['statements'] as $para): ?>
                                <p><?= htmlspecialchars($para) ?></p>
                            <?php endforeach; ?>
                        <?php else: ?>
                            <p style="color:var(--text-muted);font-style:italic;text-align:center;">Candidate statement pending publication.</p>
                        <?php endif; ?>
                    </div>
                </article>
            <?php endforeach; ?>
            <?php endif; ?>
        </div>
    </section>
<?php endforeach; ?>

<?php require EE_ROOT . '/src/Views/layout_bottom.php'; ?>
