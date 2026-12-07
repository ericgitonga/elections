<?php
/**
 * Dynamic Candidates / Nominees Showcase (Grouped by Position).
 * Expected variable from router.php:
 *   \ElectionEngine\TenantConfig $tenant
 */

use ElectionEngine\VoteEngine;

ee_start_session(true);
try {
    $engine = new VoteEngine($tenant);
    $engine->recordVisit($_SERVER['REQUEST_URI'] ?? $tenant->url('nominees'), (string)ee_session_get($tenant->tenantId, 'verified_voter_token', ''));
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
            <?php foreach ($pos['candidates'] as $cand): ?>
                <article class="card nominee-profile-card" style="margin-bottom: 1rem;">
                    <div class="nominee-profile-top" style="display:flex;gap:1.25rem;align-items:flex-start;flex-wrap:wrap;">
                        <div class="nominee-portrait-frame" style="flex:0 0 110px;">
                            <?php if (!empty($cand['photo'])): ?>
                                <img src="<?= htmlspecialchars($cand['photo']) ?>" alt="<?= htmlspecialchars($cand['name']) ?>" class="nominee-portrait" style="width:110px;height:110px;object-fit:cover;border-radius:10px;border:2px solid var(--brand-accent-border);" loading="lazy">
                            <?php else: ?>
                                <div style="width:110px;height:110px;border-radius:10px;background:var(--brand-accent-subtle);border:2px solid var(--brand-accent-border);display:flex;align-items:center;justify-content:center;font-weight:700;font-size:1.75rem;color:var(--brand-primary);">
                                    <?= htmlspecialchars(strtoupper(substr($cand['name'], 0, 2))) ?>
                                </div>
                            <?php endif; ?>
                        </div>
                        <div style="flex:1;min-width:220px;">
                            <h4 style="font-family:var(--font-heading);font-size:1.15rem;color:var(--brand-primary-dark);margin-bottom:0.25rem;">
                                <?= htmlspecialchars($cand['name']) ?>
                            </h4>
                            <?php if (!empty($cand['subtitle'])): ?>
                                <p style="font-size:0.84rem;color:var(--text-muted);margin-bottom:0.5rem;"><?= htmlspecialchars($cand['subtitle']) ?></p>
                            <?php endif; ?>
                            <?php if (!empty($cand['statements'])): ?>
                                <?php foreach ($cand['statements'] as $para): ?>
                                    <p style="color:var(--text-secondary);margin-bottom:0.55rem;line-height:1.6;"><?= htmlspecialchars($para) ?></p>
                                <?php endforeach; ?>
                            <?php else: ?>
                                <p style="color:var(--text-muted);font-style:italic;">Candidate statement pending publication.</p>
                            <?php endif; ?>
                        </div>
                    </div>
                </article>
            <?php endforeach; ?>
        </div>
    </section>
<?php endforeach; ?>

<?php require EE_ROOT . '/src/Views/layout_bottom.php'; ?>
