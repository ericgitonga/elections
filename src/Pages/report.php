<?php
/**
 * Official Written Election Results Report & Winners' Dashboard (/<slug>/report & ?download=pdf).
 * Strictly sealed until polls are formally closed.
 * Accessible to authenticated Returning Officers / Super-Admins immediately upon poll closure,
 * and publicly shareable with members once the RO publishes results.
 *
 * Expected variable from router.php:
 *   \ElectionEngine\TenantConfig $tenant
 */

use ElectionEngine\VoteEngine;
use ElectionEngine\ReportGenerator;
use ElectionEngine\PdfBuilder;

ee_start_session(true);

$engine = new VoteEngine($tenant);
$sessKey = $tenant->sessionKey();
$isRoOrAdmin = (
    ee_is_ro_session($sessKey)
    || ee_is_super_admin_session()
);

$isPdfDownload = (isset($_GET['download']) && $_GET['download'] === 'pdf');
$isAuditPdfDownload = (isset($_GET['download']) && $_GET['download'] === 'audit_pdf');
$isVerifyBundleDownload = (isset($_GET['download']) && $_GET['download'] === 'verify_bundle');
$reportUrl = $tenant->url('report');

// 0. Comprehensive System Operations & Audit Log PDF (?download=audit_pdf — strictly RO / Super-Admin only)
if ($isAuditPdfDownload) {
    if (!$isRoOrAdmin) {
        ee_send_security_headers(true);
        http_response_code(403);
        header('Content-Type: text/plain; charset=utf-8');
        exit('Forbidden: System operations & audit log PDF is restricted to authenticated Returning Officers and Platform Administrators.');
    }
    $auditData = $engine->runInReadSnapshot(static fn() => ReportGenerator::buildOperationalAuditData($tenant, $engine));
    $auditPdfBytes = PdfBuilder::renderOperationalAuditPdf($tenant, $auditData);
    $slugSafe = preg_replace('/[^a-zA-Z0-9_-]/', '_', $tenant->tenantId);
    $fileName = $slugSafe . '_System_Operations_Audit_Log_' . date('Ymd_His') . '.pdf';
    header('Content-Type: application/pdf');
    header('Content-Disposition: attachment; filename="' . $fileName . '"');
    header('Content-Length: ' . (string)strlen($auditPdfBytes));
    header('X-Content-Type-Options: nosniff');
    header('Cache-Control: no-store, private');
    echo $auditPdfBytes;
    exit;
}

// Read publication gate AND report tallies inside ONE single consistent DB snapshot so reopening polls cannot split-read
$snapshotResult = $engine->runInReadSnapshot(static function () use ($tenant, $engine, $isRoOrAdmin): array {
    $pubSnap = $engine->getPublicationSnapshot();
    $closed = $pubSnap['ok'] && $pubSnap['polls_closed'];
    $published = $pubSnap['ok'] && $pubSnap['results_published'];
    $mode = $pubSnap['public_report_mode'];
    if (!$closed) {
        return ['gate' => 'sealed', 'pub' => $pubSnap, 'report' => null];
    }
    if (!$isRoOrAdmin && !$published) {
        return ['gate' => 'unpublished', 'pub' => $pubSnap, 'report' => null];
    }
    return [
        'gate'   => 'allowed',
        'pub'    => $pubSnap,
        'report' => ReportGenerator::buildReportData($tenant, $engine, $pubSnap),
    ];
});
$pubSnap = $snapshotResult['pub'];
$pollsFormallyClosed = ($snapshotResult['gate'] !== 'sealed');
$isPublished = $pubSnap['ok'] && $pubSnap['results_published'];
$publicReportMode = $pubSnap['public_report_mode'];

// 1. Strict Seal Gate: NEVER disclose tallies or winners before formal poll closure
if ($snapshotResult['gate'] === 'sealed') {
    ee_send_security_headers(true);
    http_response_code(403);
    if ($isPdfDownload || $isVerifyBundleDownload) {
        header('Content-Type: text/plain; charset=utf-8');
        exit('Forbidden: Official election report and verification bundle are sealed until polls are formally closed.');
    }
    $pageTitle = 'Election Report Sealed';
    $pageSubtitle = 'Ballot Box Currently Sealed';
    require EE_ROOT . '/src/Views/layout_top.php';
    ?>
    <div class="card card-gold" style="max-width:560px;margin:1.5rem auto;text-align:center;">
        <div style="font-size:2.4rem;margin-bottom:0.5rem;">&#128274;</div>
        <h2 class="ballot-title" style="margin-bottom:0.5rem;">Official Results Report Is Sealed</h2>
        <p style="color:var(--text-secondary);line-height:1.6;margin-bottom:1.25rem;">
            To preserve ballot secrecy, the Winners&rsquo; Dashboard and full written election report remain strictly locked until polls are formally closed.
        </p>
        <a href="<?= htmlspecialchars($tenant->url()) ?>" class="btn btn-primary">&larr; Return to Ballot Portal</a>
    </div>
    <?php
    require EE_ROOT . '/src/Views/layout_bottom.php';
    exit;
}

// 2. Member Release Gate: RO/Admin always has access after closure; members have access once RO publishes
if ($snapshotResult['gate'] === 'unpublished') {
    ee_send_security_headers(true);
    http_response_code(403);
    if ($isPdfDownload || $isVerifyBundleDownload) {
        header('Content-Type: text/plain; charset=utf-8');
        exit('Forbidden: Official election results have not yet been published to members by the Returning Officer.');
    }
    $pageTitle = 'Results Pending Release';
    $pageSubtitle = $tenant->electionTitle;
    require EE_ROOT . '/src/Views/layout_top.php';
    ?>
    <div class="card card-gold" style="max-width:560px;margin:1.5rem auto;text-align:center;">
        <div style="font-size:2.4rem;margin-bottom:0.5rem;">&#9203;</div>
        <h2 class="ballot-title" style="margin-bottom:0.5rem;">Official Results Pending Member Release</h2>
        <p style="color:var(--text-secondary);line-height:1.6;margin-bottom:1.25rem;">
            Polls for <strong><?= htmlspecialchars($tenant->electionTitle) ?></strong> have closed. The Returning Officer is reviewing the certified tally before publishing the Winners&rsquo; Dashboard and written report to members.
        </p>
        <a href="<?= htmlspecialchars($tenant->url()) ?>" class="btn btn-secondary">&larr; Return to Ballot Portal</a>
    </div>
    <?php
    require EE_ROOT . '/src/Views/layout_bottom.php';
    exit;
}

$report = $snapshotResult['report'];
$isPublicWinnersOnly = (!$isRoOrAdmin && $publicReportMode === 'winners_only');

// 3b. Direct JSON Cryptographic Verification Bundle Download (?download=verify_bundle — #206)
if ($isVerifyBundleDownload) {
    $bundle = $engine->runInReadSnapshot(static fn() => $engine->getVerificationBundle(!$isPublicWinnersOnly));
    $jsonBytes = (string)json_encode($bundle, JSON_PRETTY_PRINT | JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES);
    $slugSafe = preg_replace('/[^a-zA-Z0-9_-]/', '_', $tenant->tenantId);
    $fileName = $slugSafe . '_Verification_Bundle_' . date('Ymd_His') . '.json';
    header('Content-Type: application/json; charset=utf-8');
    header('Content-Disposition: attachment; filename="' . $fileName . '"');
    header('Content-Length: ' . (string)strlen($jsonBytes));
    header('X-Content-Type-Options: nosniff');
    header('Cache-Control: no-store, private');
    echo $jsonBytes;
    exit;
}

// 3. Direct Binary PDF Download (?download=pdf)
if ($isPdfDownload) {
    $pdfBytes = PdfBuilder::renderElectionReportPdf($tenant, $report, $isPublicWinnersOnly);
    $slugSafe = preg_replace('/[^a-zA-Z0-9_-]/', '_', $tenant->tenantId);
    $fileName = $slugSafe . ($isPublicWinnersOnly ? '_Official_Winners_Certificate_' : '_Official_Election_Report_') . date('Ymd_His') . '.pdf';
    header('Content-Type: application/pdf');
    header('Content-Disposition: attachment; filename="' . $fileName . '"');
    header('Content-Length: ' . (string)strlen($pdfBytes));
    header('X-Content-Type-Options: nosniff');
    header('Cache-Control: no-store, private');
    echo $pdfBytes;
    exit;
}

$meta = $report['meta'];
$turnout = $report['turnout'];
$winners = $report['winners'];
$narrative = $report['narrative'];

$pageTitle = 'Official Written Election Results Report';
$pageSubtitle = $tenant->electionTitle . ' — Certified Results & Winners';
$showRoHeaderBtn = $isRoOrAdmin;
require EE_ROOT . '/src/Views/layout_top.php';
?>

<nav class="breadcrumb-nav no-print" aria-label="Breadcrumb">
    <ol class="breadcrumb-list">
        <li><a href="<?= htmlspecialchars($tenant->url()) ?>">Home</a></li>
        <?php if ($isRoOrAdmin): ?>
            <li><a href="<?= htmlspecialchars($tenant->url('results')) ?>">Returning Officer</a></li>
        <?php endif; ?>
        <li aria-current="page">Official Election Report</li>
    </ol>
</nav>

<!-- Action & Status Bar -->
<div class="card no-print" style="display:flex;flex-wrap:wrap;justify-content:space-between;align-items:center;gap:0.75rem;margin-bottom:1.35rem;">
    <div style="display:flex;flex-wrap:wrap;align-items:center;gap:0.5rem;">
        <span class="status-pill" style="font-size:0.78rem;padding:0.25rem 0.68rem;<?= $isPublished ? 'background:#f0fdf4;color:#15803d;border:1px solid #86efac;' : 'background:#eff6ff;color:#1d4ed8;border:1px solid #93c5fd;' ?>">
            <?= $isPublished
                ? ('&#10003; Published to Members (' . ($publicReportMode === 'winners_only' ? 'Winners Only' : 'Full Tally') . ')')
                : '&#128274; RO Preview (Not Yet Published to Members)' ?>
        </span>
        <span style="font-size:0.82rem;color:var(--text-secondary);">Polls Closed: <?= htmlspecialchars((string)$meta['polls_closed_label']) ?></span>
    </div>
    <div style="display:flex;flex-wrap:wrap;gap:0.5rem;align-items:center;">
        <a href="<?= htmlspecialchars($reportUrl . '?download=pdf') ?>" class="btn btn-primary" style="padding:0.45rem 0.95rem;font-size:0.84rem;">&#11015; <?= $isPublicWinnersOnly ? 'Download Winners PDF' : 'Download Report PDF' ?></a>
        <a href="<?= htmlspecialchars($reportUrl . '?download=verify_bundle') ?>" class="btn btn-secondary" style="padding:0.45rem 0.85rem;font-size:0.84rem;">&#128274; Verification JSON</a>
        <?php if ($isRoOrAdmin): ?>
            <a href="<?= htmlspecialchars($reportUrl . '?download=audit_pdf') ?>" class="btn btn-secondary" style="padding:0.45rem 0.85rem;font-size:0.84rem;">&#128220; Operations &amp; Audit PDF</a>
        <?php endif; ?>
        <button type="button" id="report-print-btn" class="btn btn-secondary" style="padding:0.45rem 0.85rem;font-size:0.84rem;">&#128438; Print</button>
        <?php if ($isRoOrAdmin): ?>
            <a href="<?= htmlspecialchars($tenant->url('results')) ?>" class="btn btn-secondary" style="padding:0.45rem 0.85rem;font-size:0.84rem;">&larr; RO Dashboard</a>
        <?php endif; ?>
    </div>
</div>

<!-- Report Title Header -->
<section class="card card-gold report-sheet-header" style="margin-bottom:1.5rem;">
    <div style="display:flex;flex-wrap:wrap;justify-content:space-between;align-items:flex-start;gap:0.75rem;">
        <div>
            <div style="font-size:0.75rem;text-transform:uppercase;letter-spacing:0.08em;color:var(--brand-accent);font-weight:700;margin-bottom:0.25rem;">
                Official Returning Officer Election Report
            </div>
            <h2 class="ballot-title" style="margin:0 0 0.35rem;font-size:1.4rem;"><?= htmlspecialchars((string)$meta['org_name']) ?> &mdash; <?= htmlspecialchars((string)$meta['election_title']) ?></h2>
            <p style="font-size:0.86rem;color:var(--text-secondary);margin:0;line-height:1.55;">
                <strong>Format:</strong> <?= htmlspecialchars((string)$meta['election_mode_label']) ?>
                &bull; <strong>Governing Rules:</strong> <?= htmlspecialchars((string)$meta['governing_rule']) ?>
                <?php if (!empty($meta['registration_number'])): ?>
                    &bull; <strong>Reg. No.:</strong> <?= htmlspecialchars((string)$meta['registration_number']) ?>
                <?php endif; ?>
                <br>
                <strong>Polls Schedule:</strong> <?= htmlspecialchars((string)$meta['polls_open_label']) ?>
                &bull; <strong>Polls Closed:</strong> <?= htmlspecialchars((string)$meta['polls_closed_label']) ?>
                &bull; <strong>Generated:</strong> <?= htmlspecialchars((string)$meta['generated_label']) ?>
            </p>
        </div>
    </div>
</section>

<!-- KPI Summary Strip -->
<div class="metrics-grid" style="margin-bottom:1.5rem;">
    <div class="metric-card">
        <div class="metric-value"><?= (int)$turnout['total_voters'] ?></div>
        <div class="metric-label">Accredited Voters</div>
    </div>
    <div class="metric-card">
        <div class="metric-value"><?= (int)$turnout['ballots_cast'] ?></div>
        <div class="metric-label">Ballots Cast</div>
    </div>
    <div class="metric-card">
        <div class="metric-value"><?= number_format((float)$turnout['turnout_pct'], 1) ?>%</div>
        <div class="metric-label">Voter Turnout</div>
    </div>
    <div class="metric-card" style="border-left:4px solid <?= (!$meta['quorum_enabled'] || $meta['quorum_satisfied']) ? 'var(--success)' : 'var(--error)' ?>;">
        <div class="metric-value" style="color:<?= (!$meta['quorum_enabled'] || $meta['quorum_satisfied']) ? 'var(--success)' : 'var(--error)' ?>;">
            <?= $meta['quorum_enabled'] ? ((int)$meta['quorum_count'] . ' / ' . (int)$meta['quorum_required']) : 'N/A' ?>
        </div>
        <div class="metric-label">
            <?= $meta['quorum_enabled'] ? (($meta['quorum_satisfied'] ? 'Quorum Met' : 'Quorum Pending') . ' (' . htmlspecialchars((string)$meta['quorum_rule_label']) . ')') : 'No Quorum Gate' ?>
        </div>
    </div>
</div>

<!-- SECTION 1: Winners' Dashboard (Successful Candidates) -->
<section id="winners-dashboard" class="card winners-dashboard-card" style="margin-bottom:1.5rem;">
    <div style="display:flex;flex-wrap:wrap;justify-content:space-between;align-items:baseline;gap:0.5rem;margin-bottom:1rem;">
        <div>
            <h2 class="ballot-title" style="margin:0 0 0.2rem;color:#15803d;">&#127942; Official Winners&rsquo; Dashboard &mdash; Successful Candidates</h2>
            <p style="font-size:0.85rem;color:var(--text-secondary);margin:0;">
                Duly elected office bearers certified from the sealed ballot box.
            </p>
        </div>
        <span class="status-pill" style="background:#f0fdf4;color:#15803d;border:1px solid #86efac;font-size:0.78rem;padding:0.22rem 0.65rem;">
            <?= count($winners) ?> Elected Winner<?= count($winners) === 1 ? '' : 's' ?>
        </span>
    </div>

    <?php if (empty($winners)): ?>
        <p style="color:var(--text-muted);font-style:italic;margin:0;">No successful candidates have been declared yet (pending ballots or tie-break run-off).</p>
    <?php else: ?>
        <div class="winners-cards-grid" style="margin-bottom:1.15rem;">
            <?php foreach ($winners as $w): ?>
                <article class="winner-card">
                    <div class="winner-card-avatar">
                        <?php if (!empty($w['photo'])): ?>
                            <img src="<?= htmlspecialchars((string)$w['photo']) ?>" alt="<?= htmlspecialchars((string)$w['candidate_name']) ?>" class="winner-avatar-img">
                        <?php else: ?>
                            <div class="winner-avatar-initials"><?= htmlspecialchars(mb_strtoupper(mb_substr((string)$w['candidate_name'], 0, 2, 'UTF-8'), 'UTF-8')) ?></div>
                        <?php endif; ?>
                    </div>
                    <div class="winner-card-body">
                        <div class="winner-card-pos"><?= htmlspecialchars((string)$w['position_title']) ?></div>
                        <div class="winner-card-name"><?= htmlspecialchars((string)$w['candidate_name']) ?></div>
                        <div class="winner-card-votes">
                            <?php if (!$isPublicWinnersOnly): ?>
                                <strong><?= (int)$w['votes'] ?> vote<?= (int)$w['votes'] === 1 ? '' : 's' ?></strong>
                                <span>(<?= number_format((float)$w['percent'], 1) ?>%)</span>
                            <?php else: ?>
                                <strong style="color:#15803d;">&#10003; Duly Elected</strong>
                            <?php endif; ?>
                            <?php if ($w['basis'] !== 'Primary Round'): ?>
                                <span class="winner-runoff-tag"><?= htmlspecialchars((string)$w['basis']) ?></span>
                            <?php endif; ?>
                        </div>
                    </div>
                </article>
            <?php endforeach; ?>
        </div>

        <div style="overflow-x:auto;">
            <table style="width:100%;border-collapse:collapse;font-size:0.86rem;">
                <thead>
                    <tr style="background:#f0fdf4;">
                        <th style="text-align:left;padding:0.55rem;">Position</th>
                        <th style="text-align:left;padding:0.55rem;">Successful Candidate</th>
                        <?php if (!$isPublicWinnersOnly): ?>
                            <th style="text-align:right;padding:0.55rem;">Votes Received</th>
                            <th style="text-align:right;padding:0.55rem;">Vote Share</th>
                        <?php endif; ?>
                        <th style="text-align:left;padding:0.55rem;">Basis</th>
                    </tr>
                </thead>
                <tbody>
                    <?php foreach ($winners as $w): ?>
                        <tr style="border-top:1px solid var(--border-color);">
                            <td style="padding:0.55rem;font-weight:600;color:var(--brand-primary-dark);"><?= htmlspecialchars((string)$w['position_title']) ?></td>
                            <td style="padding:0.55rem;font-weight:700;"><?= htmlspecialchars((string)$w['candidate_name']) ?></td>
                            <?php if (!$isPublicWinnersOnly): ?>
                                <td style="padding:0.55rem;text-align:right;font-family:monospace;font-weight:700;color:#15803d;"><?= (int)$w['votes'] ?></td>
                                <td style="padding:0.55rem;text-align:right;"><?= number_format((float)$w['percent'], 1) ?>%</td>
                            <?php endif; ?>
                            <td style="padding:0.55rem;font-size:0.8rem;color:var(--text-secondary);"><?= htmlspecialchars((string)$w['basis']) ?></td>
                        </tr>
                    <?php endforeach; ?>
                </tbody>
            </table>
        </div>
    <?php endif; ?>

    <?php if (!empty($report['pending_ties'])): ?>
        <div class="alert" style="background:#fffbeb;border:1px solid #fcd34d;color:#92400e;margin-top:0.85rem;margin-bottom:0;font-size:0.85rem;">
            <strong>Pending Tie-Break Run-Off:</strong> <?= htmlspecialchars(implode(', ', $report['pending_ties'])) ?> still has a cutoff tie awaiting run-off resolution.
        </div>
    <?php endif; ?>
</section>

<!-- SECTION 2: Executive Written Report -->
<section class="card" style="margin-bottom:1.5rem;">
    <h2 class="ballot-title" style="margin-bottom:0.85rem;"><?= $isPublicWinnersOnly ? 'Official Winners Certification Summary' : 'Executive Written Report' ?></h2>
    <div class="report-narrative-prose">
        <p><?= htmlspecialchars((string)$narrative['overview']) ?></p>
        <?php $narPosLines = ($isPublicWinnersOnly && !empty($narrative['winners_only_positions'])) ? $narrative['winners_only_positions'] : $narrative['positions']; ?>
        <?php foreach ($narPosLines as $pPara): ?>
            <p><?= htmlspecialchars((string)$pPara) ?></p>
        <?php endforeach; ?>
        <p style="font-size:0.86rem;color:var(--text-secondary);border-top:1px solid var(--border-color);padding-top:0.85rem;margin-top:1rem;">
            <?= htmlspecialchars((string)$narrative['integrity']) ?>
        </p>
    </div>
</section>

<?php if (!$isPublicWinnersOnly): ?>
<!-- SECTION 3: Full Results Breakdown for All Candidates -->
<section class="card" style="margin-bottom:1.5rem;">
    <h2 class="ballot-title" style="margin-bottom:0.35rem;">Full Results Breakdown &mdash; All Candidates</h2>
    <p style="font-size:0.85rem;color:var(--text-secondary);margin-bottom:1.15rem;">
        Complete certified vote counts and standings for every candidate across all contested positions.
    </p>

    <?php foreach ($report['positions'] as $pos): ?>
        <div class="report-pos-block" style="margin-bottom:1.4rem;">
            <div style="display:flex;flex-wrap:wrap;justify-content:space-between;align-items:baseline;gap:0.5rem;padding-bottom:0.45rem;margin-bottom:0.55rem;border-bottom:2px solid var(--brand-accent-subtle);">
                <h3 style="font-family:var(--font-heading);font-size:1.08rem;color:var(--brand-primary-dark);margin:0;"><?= htmlspecialchars((string)$pos['title']) ?></h3>
                <span class="status-pill status-pill-gold" style="font-size:0.75rem;"><?= (int)$pos['seats'] ?> Seat<?= (int)$pos['seats'] === 1 ? '' : 's' ?></span>
            </div>

            <div style="overflow-x:auto;">
                <table style="width:100%;border-collapse:collapse;font-size:0.86rem;">
                    <thead>
                        <tr>
                            <th style="text-align:left;padding:0.5rem;">Rank</th>
                            <th style="text-align:left;padding:0.5rem;">Candidate</th>
                            <th style="text-align:right;padding:0.5rem;">Votes</th>
                            <th style="text-align:right;padding:0.5rem;">Share</th>
                            <th style="text-align:left;padding:0.5rem;">Official Standing</th>
                        </tr>
                    </thead>
                    <tbody>
                        <?php foreach ($pos['rows'] as $row): ?>
                            <?php
                                $st = (string)($row['seat_status'] ?? '');
                                $badgeStyle = match ($st) {
                                    'elected'     => 'background:#f0fdf4;color:#15803d;border:1px solid #86efac;',
                                    'tied_cutoff' => 'background:#fffbeb;color:#b45309;border:1px solid #fcd34d;',
                                    default       => 'background:#f1f5f9;color:#475569;border:1px solid #cbd5e1;',
                                };
                                $badgeText = match ($st) {
                                    'elected'     => 'Elected',
                                    'tied_cutoff' => 'Tied at Cutoff',
                                    default       => 'Runner-Up',
                                };
                            ?>
                            <tr style="border-top:1px solid var(--border-color);">
                                <td style="padding:0.5rem;font-weight:700;">#<?= (int)$row['display_rank'] ?></td>
                                <td style="padding:0.5rem;font-weight:600;"><?= htmlspecialchars((string)$row['name']) ?></td>
                                <td style="padding:0.5rem;text-align:right;font-family:monospace;font-weight:700;"><?= (int)$row['tally'] ?></td>
                                <td style="padding:0.5rem;text-align:right;"><?= number_format((float)$row['percent'], 1) ?>%</td>
                                <td style="padding:0.5rem;">
                                    <span class="status-pill" style="font-size:0.74rem;padding:0.18rem 0.55rem;<?= $badgeStyle ?>"><?= $badgeText ?></span>
                                </td>
                            </tr>
                        <?php endforeach; ?>
                    </tbody>
                </table>
            </div>

            <?php foreach ($pos['runoffs'] as $ro): ?>
                <?php if (($ro['status'] ?? '') !== 'closed') continue; ?>
                <div style="margin-top:0.75rem;padding:0.75rem;background:#fffdf7;border:1px solid #fcd34d;border-radius:var(--radius-sm);">
                    <strong style="font-size:0.84rem;color:#92400e;">Tie-Break Run-Off Round <?= (int)$ro['round_number'] ?> (<?= (int)$ro['seats_to_fill'] ?> seat<?= (int)$ro['seats_to_fill'] === 1 ? '' : 's' ?>, <?= (int)$ro['ballots_cast'] ?> ballots cast)</strong>
                    <table style="width:100%;border-collapse:collapse;font-size:0.83rem;margin-top:0.45rem;">
                        <?php foreach ($ro['classified']['rows'] as $rr): ?>
                            <tr style="border-top:1px solid #fde68a;">
                                <td style="padding:0.4rem;">#<?= (int)$rr['display_rank'] ?> <strong><?= htmlspecialchars((string)$rr['name']) ?></strong></td>
                                <td style="padding:0.4rem;text-align:right;font-family:monospace;font-weight:700;"><?= (int)$rr['tally'] ?></td>
                                <td style="padding:0.4rem;text-align:right;"><?= number_format((float)$rr['percent'], 1) ?>%</td>
                                <td style="padding:0.4rem;text-align:right;"><?= htmlspecialchars($rr['seat_status'] === 'elected' ? 'Elected (Run-Off)' : ($rr['seat_status'] === 'tied_cutoff' ? 'Tied' : 'Runner-Up')) ?></td>
                            </tr>
                        <?php endforeach; ?>
                    </table>
                </div>
            <?php endforeach; ?>
        </div>
    <?php endforeach; ?>
</section>
<?php endif; ?>

<?php $prov = is_array($report['provenance'] ?? null) ? $report['provenance'] : []; ?>
<?php if (!empty($prov)): ?>
<!-- SECTION 3b: Cryptographic Verification & Data Provenance Seal (#206, #211) -->
<section class="card" style="margin-bottom:1.5rem;">
    <div style="display:flex;flex-wrap:wrap;justify-content:space-between;align-items:center;gap:0.5rem;margin-bottom:0.65rem;">
        <h3 class="ballot-title" style="font-size:1.05rem;margin:0;">Cryptographic Verification &amp; Provenance Seal</h3>
        <a href="<?= htmlspecialchars($tenant->url('verify')) ?>" class="btn btn-secondary no-print" style="padding:0.35rem 0.75rem;font-size:0.8rem;">Open Verification Board &rarr;</a>
    </div>
    <p style="font-size:0.84rem;color:var(--text-secondary);margin-bottom:0.75rem;line-height:1.55;">
        Source Snapshot: <strong><?= htmlspecialchars((string)($prov['source_snapshot'] ?? '')) ?></strong>
        &bull; Invariants: <strong style="color:<?= !empty($prov['invariants_verified']) ? '#15803d' : '#b91c1c' ?>;"><?= !empty($prov['invariants_verified']) ? ('Verified (' . (int)($prov['invariants_count'] ?? 0) . '/' . (int)($prov['invariants_count'] ?? 0) . ')') : 'Failed' ?></strong>
        &bull; Seal: <strong style="color:<?= !empty($prov['signature_verified']) ? '#15803d' : '#475569' ?>;"><?= !empty($prov['signature_verified']) ? 'Authentic (' . htmlspecialchars((string)($prov['signature_algorithm'] ?? '')) . ')' : 'Pending' ?></strong>
    </p>
    <div style="background:#0f172a;color:#e2e8f0;border-radius:8px;padding:0.8rem 1rem;font-family:monospace;font-size:0.74rem;line-height:1.65;overflow-x:auto;">
        <div><strong style="color:#f6c95e;">KEY FINGERPRINT:</strong> <?= htmlspecialchars((string)($prov['key_fingerprint'] ?? '')) ?> (<?= htmlspecialchars((string)($prov['signature_algorithm'] ?? '')) ?>)</div>
        <div><strong style="color:#f6c95e;">MERKLE ROOT:</strong> <?= htmlspecialchars((string)($prov['merkle_root'] ?? '')) ?></div>
        <div><strong style="color:#f6c95e;">CHAIN TIP:</strong> <?= htmlspecialchars((string)($prov['chain_tip'] ?? '')) ?></div>
        <?php if (!empty($prov['signature'])): ?>
            <div><strong style="color:#86efac;">CLOSURE SIGNATURE:</strong> <?= htmlspecialchars((string)$prov['signature']) ?></div>
        <?php endif; ?>
    </div>
</section>
<?php endif; ?>

<!-- SECTION 4: Returning Officer Certification Block -->
<section class="card" style="margin-bottom:1.5rem;">
    <h3 class="ballot-title" style="font-size:1.05rem;margin-bottom:0.45rem;">Returning Officer Certification</h3>
    <p style="font-size:0.86rem;color:var(--text-secondary);line-height:1.55;margin-bottom:1.5rem;">
        I hereby certify that this report accurately records the outcomes of all sealed electronic ballots cast for <strong><?= htmlspecialchars((string)$meta['org_name']) ?> &mdash; <?= htmlspecialchars((string)$meta['election_title']) ?></strong> in accordance with <?= htmlspecialchars((string)$meta['governing_rule']) ?>.
    </p>
    <div style="display:grid;grid-template-columns:repeat(auto-fit,minmax(190px,1fr));gap:1.5rem;padding-top:1rem;">
        <div style="border-top:1px solid var(--text-secondary);padding-top:0.4rem;font-size:0.8rem;color:var(--text-secondary);">Returning Officer Name &amp; Signature</div>
        <div style="border-top:1px solid var(--text-secondary);padding-top:0.4rem;font-size:0.8rem;color:var(--text-secondary);">Scrutineer / Witness</div>
        <div style="border-top:1px solid var(--text-secondary);padding-top:0.4rem;font-size:0.8rem;color:var(--text-secondary);">Date</div>
    </div>
</section>

<script src="/assets/js/results.js?v=<?= htmlspecialchars(EE_APP_VERSION) ?>"></script>
<?php require EE_ROOT . '/src/Views/layout_bottom.php'; ?>
