<?php
/**
 * Shared top layout partial: <head>, dynamic org theme CSS variables, Demo Presentation Bar, and site header.
 * Expected variables:
 *   \ElectionEngine\TenantConfig $tenant
 *   string $pageTitle
 *   string $pageSubtitle (optional)
 *   bool   $isPractice (optional)
 *   bool   $isRunoffActive (optional)
 *   array  $activeRunoff (optional)
 *   bool   $showHeaderNav (optional, default true)
 *   bool   $scrubUrlToken (optional)
 *   string $scrubUrlTarget (optional)
 *   string $extraHeadHtml (optional)
 */
$pageSubtitle = $pageSubtitle ?? ($isPractice ?? false ? ($tenant->tagline . ' — Practice Sandbox') : $tenant->tagline);
$showHeaderNav = $showHeaderNav ?? true;
$showRoHeaderBtn = $showRoHeaderBtn ?? false;
$isPracticeFlag = !empty($isPractice);
$sessKey = $tenant->sessionKey();
$isCommitteeOrAdmin = (
    ee_is_ro_session($sessKey)
    || ee_is_super_admin_session()
);
$isTenantOperator = $tenant->isDemo || ee_is_tenant_operator_session($tenant);
$themeVars = $tenant->cssThemeVariables();
$demoResetCsrf = ($tenant->isDemo || ($tenant->isSandbox() && $isTenantOperator)) ? ee_csrf_token($sessKey, 'demo_reset_csrf') : '';
$demoFlash = ($tenant->isDemo || $tenant->isSandbox()) ? ee_session_get($sessKey, 'demo_flash', '') : '';
if ($demoFlash !== '') {
    ee_session_unset($sessKey, 'demo_flash');
}
?>
<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title><?= htmlspecialchars($pageTitle) ?> &mdash; <?= htmlspecialchars($tenant->orgName) ?></title>
    <link rel="stylesheet" href="/assets/css/fonts.css">
    <link rel="stylesheet" href="/assets/css/style.css?v=<?= htmlspecialchars(EE_APP_VERSION) ?>">
    <style>
        :root {
<?php foreach ($themeVars as $varName => $varHex): ?>
            <?= $varName ?>: <?= $varHex ?>;
<?php endforeach; ?>
        }
    </style>
    <?php if (!empty($scrubUrlToken)): ?>
    <script>
        if (window.history && window.history.replaceState) {
            window.history.replaceState({}, document.title, <?= json_encode($scrubUrlTarget ?? '') ?> || window.location.pathname);
        }
    </script>
    <?php endif; ?>
    <?= $extraHeadHtml ?? '' ?>
</head>
<body id="top">

<?php if ($tenant->isDemo): ?>
<div class="demo-banner no-print" role="region" aria-label="Presentation Demo Controls">
    <div class="demo-banner-inner">
        <div class="demo-banner-tag">
            <span class="demo-pill">Presentation Demo</span>
            <span><?= htmlspecialchars($tenant->orgName) ?> &bull; Mock Candidates &bull; RO PIN: <code>246810</code></span>
        </div>
        <div class="demo-banner-actions">
            <a href="<?= htmlspecialchars($tenant->url('?token=DEMO-VOTR-0001')) ?>" class="demo-action-btn demo-action-btn-accent">Try Sample Voter</a>
            <a href="<?= htmlspecialchars($tenant->url('practice')) ?>" class="demo-action-btn">Practice Sandbox</a>
            <a href="<?= htmlspecialchars($tenant->url('nominate')) ?>" class="demo-action-btn">Nominate</a>
            <a href="<?= htmlspecialchars($tenant->url('nominations')) ?>" class="demo-action-btn">Committee</a>
            <a href="<?= htmlspecialchars($tenant->url('results')) ?>" class="demo-action-btn">RO Dashboard</a>
            <a href="/setup" class="demo-action-btn">Configure Organization</a>
            <form method="POST" action="<?= htmlspecialchars($tenant->url('demo-reset')) ?>" style="display:inline;margin:0;">
                <input type="hidden" name="demo_reset_csrf" value="<?= htmlspecialchars($demoResetCsrf) ?>">
                <button type="submit" class="demo-action-btn" title="Clear all demo ballots and reset turnout to zero">&#8635; Reset Demo</button>
            </form>
        </div>
    </div>
</div>
<?php elseif ($tenant->isSandbox()): ?>
<div class="demo-banner no-print" style="background:#78350f;border-bottom-color:#fbbf24;" role="region" aria-label="Unpaid Sandbox Notice">
    <div class="demo-banner-inner">
        <div class="demo-banner-tag">
            <span class="demo-pill" style="background:#fbbf24;color:#451a03;">
                <?= $tenant->billingStatus === 'pending_verification' ? 'Payment Pending Review' : 'Sandbox / Demo Mode' ?>
            </span>
            <span>Unpaid Preview &mdash; Official voting &amp; voter codes unlock once payment is confirmed.</span>
        </div>
        <div class="demo-banner-actions">
            <a href="<?= htmlspecialchars($tenant->url('?token=' . urlencode($tenant->testVoterToken))) ?>" class="demo-action-btn demo-action-btn-accent">Test Sandbox Ballot</a>
            <?php if ($isCommitteeOrAdmin): ?>
                <a href="<?= htmlspecialchars($tenant->url('nominations')) ?>" class="demo-action-btn">Committee Console</a>
                <a href="<?= htmlspecialchars($tenant->url('results#portal-review')) ?>" class="demo-action-btn">RO &amp; Review</a>
            <?php endif; ?>
            <a href="/setup" class="demo-action-btn">Submit Proof of Payment</a>
            <?php if ($isTenantOperator): ?>
            <form method="POST" action="<?= htmlspecialchars($tenant->url('demo-reset')) ?>" style="display:inline;margin:0;">
                <input type="hidden" name="demo_reset_csrf" value="<?= htmlspecialchars($demoResetCsrf) ?>">
                <button type="submit" class="demo-action-btn">&#8635; Reset Sandbox</button>
            </form>
            <?php endif; ?>
        </div>
    </div>
</div>
<?php elseif ($tenant->isInReviewMode()): ?>
<?php $reviewEditable = $tenant->isDesignEditable(); ?>
<div class="demo-banner no-print" style="background:<?= $reviewEditable ? '#1e3a8a;border-bottom-color:#93c5fd;' : '#7c2d12;border-bottom-color:#fdba74;' ?>" role="region" aria-label="Portal Review Mode Notice">
    <div class="demo-banner-inner">
        <div class="demo-banner-tag">
            <span class="demo-pill" style="background:<?= $reviewEditable ? '#dbeafe;color:#1e3a8a;' : '#ffedd5;color:#7c2d12;' ?>">
                <?= $reviewEditable ? 'Review Mode' : 'Edit Deadline Reached' ?>
            </span>
            <span>
                <?php if ($reviewEditable): ?>
                    Testing &amp; pre-finalization review open<?= $tenant->effectiveEditDeadlineTimestamp() !== null ? (' until ' . htmlspecialchars($tenant->editDeadlineLabel())) : '' ?>.
                <?php else: ?>
                    <?= htmlspecialchars($tenant->designLockReason()) ?>
                <?php endif; ?>
            </span>
        </div>
        <div class="demo-banner-actions">
            <?php if ($isCommitteeOrAdmin): ?>
                <a href="<?= htmlspecialchars($tenant->url('nominations')) ?>" class="demo-action-btn">Committee Console</a>
                <a href="<?= htmlspecialchars($tenant->url('results#portal-review')) ?>" class="demo-action-btn demo-action-btn-accent">RO &amp; Review</a>
            <?php endif; ?>
            <?php if (!empty($tenant->modules['practice'])): ?>
                <a href="<?= htmlspecialchars($tenant->url('practice')) ?>" class="demo-action-btn">Practice Sandbox</a>
            <?php endif; ?>
        </div>
    </div>
</div>
<?php endif; ?>

<header class="site-header">
    <div class="header-container">
        <?php if ($tenant->logoUrl !== ''): ?>
            <div class="crest-logo">
                <img src="<?= htmlspecialchars($tenant->logoUrl) ?>" alt="<?= htmlspecialchars($tenant->orgName) ?> logo">
            </div>
        <?php else: ?>
            <div class="crest-icon"><?= htmlspecialchars($tenant->crestIcon) ?></div>
        <?php endif; ?>
        <h1 class="site-title"><?= htmlspecialchars($tenant->orgName) ?></h1>
        <p class="site-subtitle"><?= htmlspecialchars($pageSubtitle) ?></p>
        <div class="header-badges no-print">
            <div class="election-badge">
                <span>&#128197;</span>
                <span><?= htmlspecialchars($tenant->electionDateLabel()) ?></span>
            </div>
            <?php if ($isPracticeFlag): ?>
                <div class="status-pill" style="background: #4338ca; color: #ffffff; font-weight: 600; padding: 0.4rem 0.85rem; display: inline-flex; align-items: center; gap: 0.4rem;">
                    <span>&#127919;</span>
                    <span>Practice Sandbox</span>
                </div>
                <a href="<?= htmlspecialchars($tenant->url()) ?>" class="ro-badge-btn">
                    <span>&larr;</span>
                    <span>Official Portal</span>
                </a>
            <?php elseif ($showHeaderNav): ?>
                <?php if (!empty($isRunoffActive) && !empty($activeRunoff)): ?>
                    <div class="status-pill" style="background: #d97706; color: #ffffff; font-weight: 600; padding: 0.4rem 0.85rem; display: inline-flex; align-items: center; gap: 0.4rem;">
                        <span>&#9889;</span>
                        <span>Tie-Break Run-Off (Round <?= (int)$activeRunoff['round_number'] ?>)</span>
                    </div>
                <?php endif; ?>
                <?php if (!empty($tenant->modules['nominees'])): ?>
                    <a href="<?= htmlspecialchars($tenant->url('nominees')) ?>" class="ro-badge-btn">
                        <span>&#128101;</span>
                        <span>Meet the Candidates</span>
                    </a>
                <?php endif; ?>
                <?php if (!empty($tenant->modules['nominations']) && ($tenant->isDemo || $tenant->isDesignEditable())): ?>
                    <a href="<?= htmlspecialchars($tenant->url('nominate')) ?>" class="ro-badge-btn">
                        <span>&#128221;</span>
                        <span>Nominate</span>
                    </a>
                <?php endif; ?>
                <?php if (!empty($tenant->modules['register'])): ?>
                    <a href="<?= htmlspecialchars($tenant->url('register')) ?>" class="ro-badge-btn">
                        <span>&#128203;</span>
                        <span>Voter Register</span>
                    </a>
                <?php endif; ?>
                <?php if (!empty($tenant->modules['guide'])): ?>
                    <a href="<?= htmlspecialchars($tenant->url('guide')) ?>" class="ro-badge-btn">
                        <span>&#128214;</span>
                        <span>Voter Guide</span>
                    </a>
                <?php endif; ?>
                <?php if (!empty($tenant->modules['safeguards'])): ?>
                    <a href="<?= htmlspecialchars($tenant->url('safeguards')) ?>" class="ro-badge-btn">
                        <span>&#128737;</span>
                        <span>Safeguards</span>
                    </a>
                <?php endif; ?>
                <?php if ($tenant->governingDocumentUrl !== ''): ?>
                    <a href="<?= htmlspecialchars($tenant->governingDocumentUrl) ?>" target="_blank" rel="noopener" class="ro-badge-btn" title="<?= htmlspecialchars($tenant->governingRule) ?>">
                        <span>&#128220;</span>
                        <span>Election Rules</span>
                    </a>
                <?php endif; ?>
                <?php if ($showRoHeaderBtn): ?>
                <a href="<?= htmlspecialchars($tenant->url('results')) ?>" class="ro-badge-btn ro-trigger-btn">
                    <span>&#9878;</span>
                    <span>Returning Officer</span>
                </a>
                <?php endif; ?>
                <?php
                    $adminHeaderUrl = $tenant->isDemo
                        ? '/admin'
                        : (!empty($tenant->modules['nominations']) ? $tenant->url('nominations') : $tenant->url('results'));
                ?>
                <?php if (!$showRoHeaderBtn || $tenant->isDemo): ?>
                <a href="<?= htmlspecialchars($adminHeaderUrl) ?>" class="ro-badge-btn admin-header-btn">
                    <span>&#9881;</span>
                    <span>Admin</span>
                </a>
                <?php endif; ?>
            <?php endif; ?>
        </div>
    </div>
</header>

<main class="main-content">
<?php if ($demoFlash !== ''): ?>
    <div class="alert alert-success" style="margin-bottom: 1.25rem;"><?= htmlspecialchars($demoFlash) ?></div>
<?php endif; ?>
