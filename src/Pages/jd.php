<?php
/**
 * Dynamic Role Profile / Terms of Reference (JD) Page.
 * Expected variable from router.php:
 *   \ElectionEngine\TenantConfig $tenant
 */

ee_start_session(true);

$profile = $tenant->roleProfile;
$docTitle = trim((string)($profile['title'] ?? ($tenant->electionTitle . ' — Role Profile & Terms of Reference')));
$docSummary = trim((string)($profile['summary'] ?? 'Outline of responsibilities, fiduciary duties, and eligibility requirements for elected office bearers and committee members.'));
$sections = is_array($profile['sections'] ?? null) ? $profile['sections'] : [];
$pdfUrl = trim((string)($profile['pdfUrl'] ?? ''));

$pageTitle = 'Role Profile & Terms of Reference';
$pageSubtitle = $docTitle;
require EE_ROOT . '/src/Views/layout_top.php';
?>

<nav class="breadcrumb-nav" aria-label="Breadcrumb">
    <ol class="breadcrumb-list">
        <li><a href="<?= htmlspecialchars($tenant->url()) ?>">Home</a></li>
        <?php if (!empty($tenant->modules['nominees'])): ?>
            <li><a href="<?= htmlspecialchars($tenant->url('nominees')) ?>">Meet the Candidates</a></li>
        <?php endif; ?>
        <li aria-current="page">Role Profile</li>
    </ol>
</nav>

<article class="card card-gold">
    <div style="display:flex;flex-wrap:wrap;justify-content:space-between;align-items:center;gap:0.75rem;margin-bottom:1rem;">
        <span class="status-pill status-pill-gold"><?= htmlspecialchars($tenant->governingRule) ?></span>
        <div style="display:flex;gap:0.5rem;">
            <?php if ($pdfUrl !== ''): ?>
                <a href="<?= htmlspecialchars($pdfUrl) ?>" download class="btn btn-primary" style="padding:0.4rem 0.85rem;font-size:0.84rem;">&#11015; Download PDF</a>
            <?php endif; ?>
            <a href="<?= htmlspecialchars($tenant->url()) ?>" class="btn btn-secondary" style="padding:0.4rem 0.85rem;font-size:0.84rem;">&larr; Ballot Portal</a>
        </div>
    </div>

    <h2 class="ballot-title" style="margin-bottom: 0.6rem;"><?= htmlspecialchars($docTitle) ?></h2>
    <p style="color: var(--text-secondary); margin-bottom: 1.5rem;"><?= htmlspecialchars($docSummary) ?></p>

    <?php if (!empty($sections)): ?>
        <?php foreach ($sections as $sec): ?>
            <section style="margin-bottom: 1.25rem; padding-top: 1rem; border-top: 1px solid var(--border-color);">
                <h3 style="font-family:var(--font-heading);font-size:1.1rem;color:var(--brand-primary-dark);margin-bottom:0.5rem;">
                    <?= htmlspecialchars((string)($sec['heading'] ?? 'Section')) ?>
                </h3>
                <?php if (!empty($sec['items']) && is_array($sec['items'])): ?>
                    <ul style="padding-left: 1.25rem; color: var(--text-secondary); line-height: 1.65;">
                        <?php foreach ($sec['items'] as $item): ?>
                            <li style="margin-bottom: 0.35rem;"><?= htmlspecialchars((string)$item) ?></li>
                        <?php endforeach; ?>
                    </ul>
                <?php elseif (!empty($sec['body'])): ?>
                    <p style="color: var(--text-secondary); line-height: 1.65;"><?= htmlspecialchars((string)$sec['body']) ?></p>
                <?php endif; ?>
            </section>
        <?php endforeach; ?>
    <?php else: ?>
        <p style="color: var(--text-muted);">No role profile sections have been published for this election yet.</p>
    <?php endif; ?>
</article>

<?php require EE_ROOT . '/src/Views/layout_bottom.php'; ?>
