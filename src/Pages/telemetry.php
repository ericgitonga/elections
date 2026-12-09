<?php
/**
 * Privacy-Preserving Portal Telemetry Dashboard (Platform Super-Admin Only).
 * Expected variable from router.php:
 *   \ElectionEngine\TenantConfig $tenant
 */

use ElectionEngine\VoteEngine;

ee_start_session(true);

$resultsUrl = $tenant->url('results');
$telemetryUrl = $tenant->url('telemetry');

if (!ee_is_super_admin_session()) {
    http_response_code(403);
    if (($_GET['export'] ?? '') === 'traffic') {
        header('Content-Type: text/plain; charset=utf-8');
        exit('Forbidden: Portal telemetry is restricted to the Platform Super-Admin.');
    }
    $pageTitle = 'Access Restricted';
    $pageSubtitle = 'Super-Admin Authorization Required';
    require EE_ROOT . '/src/Views/layout_top.php';
    ?>
    <div class="card card-gold" style="max-width: 540px; margin: 1.5rem auto; text-align: center;">
        <h2 class="ballot-title" style="margin-bottom: 0.5rem;">Portal Telemetry Restricted</h2>
        <p style="color: var(--text-secondary); margin-bottom: 1.25rem;">
            Portal traffic telemetry is currently restricted to the Platform Super-Admin. Organization administrators and Returning Officers do not have access to this view.
        </p>
        <div style="display:flex;justify-content:center;gap:0.65rem;flex-wrap:wrap;">
            <a href="<?= htmlspecialchars($resultsUrl) ?>" class="btn btn-secondary">&larr; Returning Officer Dashboard</a>
            <a href="/setup" class="btn btn-primary">Super-Admin Sign-In</a>
        </div>
    </div>
    <?php
    require EE_ROOT . '/src/Views/layout_bottom.php';
    exit;
}

$engine = new VoteEngine($tenant);

if (($_GET['export'] ?? '') === 'traffic') {
    $visits = $engine->getAllVisitsForExport();
    header('Content-Type: text/csv; charset=utf-8');
    header('Content-Disposition: attachment; filename="' . strtoupper($tenant->shortCode) . '_Traffic_Telemetry_' . date('Ymd_His') . '.csv"');
    $out = fopen('php://output', 'w');
    $writeRow = static fn($cells) => fputcsv($out, array_map([VoteEngine::class, 'sanitizeCsvCell'], $cells));
    $writeRow([$tenant->orgName . ' — Portal Access Telemetry']);
    $writeRow(['Exported At', date('Y-m-d H:i:s') . ' ' . $tenant->timezoneAbbr]);
    fputcsv($out, []);
    $writeRow(['ID', 'Timestamp', 'Route', 'Access Type', 'Masked IP', 'Classification', 'Device', 'User Agent']);
    foreach ($visits as $v) {
        $writeRow([$v['id'], $v['visited_at'], $v['route'], $v['token_label'], $v['ip_address'], $v['country'], $v['device_type'], $v['user_agent']]);
    }
    fclose($out);
    exit;
}

$stats = $engine->getTrafficStats();
$pageTitle = 'Portal Telemetry';
$pageSubtitle = 'First-Party, Masked-IP Access Analytics';
require EE_ROOT . '/src/Views/layout_top.php';
?>

<nav class="breadcrumb-nav" aria-label="Breadcrumb">
    <ol class="breadcrumb-list">
        <li><a href="<?= htmlspecialchars($tenant->url()) ?>">Home</a></li>
        <li><a href="<?= htmlspecialchars($resultsUrl) ?>">Returning Officer</a></li>
        <li aria-current="page">Telemetry</li>
    </ol>
</nav>

<div class="card" style="display:flex;flex-wrap:wrap;justify-content:space-between;align-items:center;gap:0.75rem;margin-bottom:1.25rem;">
    <div>
        <h2 class="ballot-title">Portal Access Telemetry</h2>
        <p style="font-size:0.86rem;color:var(--text-secondary);">Zero third-party trackers, masked IP storage, physically decoupled from ballot votes.</p>
    </div>
    <div style="display:flex;gap:0.5rem;flex-wrap:wrap;">
        <a href="<?= htmlspecialchars($telemetryUrl . '?export=traffic') ?>" class="btn btn-primary" style="padding:0.45rem 0.85rem;font-size:0.85rem;">&#11015; Export Traffic CSV</a>
        <a href="<?= htmlspecialchars($resultsUrl) ?>" class="btn btn-secondary" style="padding:0.45rem 0.85rem;font-size:0.85rem;">&larr; RO Dashboard</a>
        <a href="/admin" class="btn btn-secondary" style="padding:0.45rem 0.85rem;font-size:0.85rem;">&larr; Super-Admin Dashboard</a>
        <a href="/setup" class="btn btn-secondary" style="padding:0.45rem 0.85rem;font-size:0.85rem;">Setup Wizard</a>
    </div>
</div>

<div class="metrics-grid" style="margin-bottom: 1.5rem;">
    <div class="metric-card">
        <div class="metric-value"><?= (int)$stats['total_visits'] ?></div>
        <div class="metric-label">Logged Page Hits</div>
    </div>
    <div class="metric-card">
        <div class="metric-value"><?= (int)$stats['unique_ips'] ?></div>
        <div class="metric-label">Distinct Masked Subnets</div>
    </div>
    <div class="metric-card">
        <div class="metric-value"><?= (int)$stats['test_hits'] ?></div>
        <div class="metric-label">Practice Sandbox Hits</div>
    </div>
</div>

<div class="card">
    <h3 class="ballot-title" style="margin-bottom: 0.75rem;">Recent Access Events</h3>
    <div style="overflow-x:auto;">
        <table style="width:100%;border-collapse:collapse;font-size:0.86rem;">
            <thead>
                <tr>
                    <th style="text-align:left;padding:0.5rem;">Time</th>
                    <th style="text-align:left;padding:0.5rem;">Route</th>
                    <th style="text-align:left;padding:0.5rem;">Access Type</th>
                    <th style="text-align:left;padding:0.5rem;">Masked IP</th>
                    <th style="text-align:left;padding:0.5rem;">Device</th>
                </tr>
            </thead>
            <tbody>
                <?php foreach ($stats['recent_visits'] as $v): ?>
                    <tr style="border-top:1px solid var(--border-color);">
                        <td style="padding:0.5rem;font-family:monospace;"><?= htmlspecialchars((string)$v['visited_at']) ?></td>
                        <td style="padding:0.5rem;"><?= htmlspecialchars((string)$v['route']) ?></td>
                        <td style="padding:0.5rem;"><?= htmlspecialchars((string)$v['token_label']) ?></td>
                        <td style="padding:0.5rem;font-family:monospace;"><?= htmlspecialchars((string)$v['ip_address']) ?></td>
                        <td style="padding:0.5rem;"><?= htmlspecialchars((string)$v['device_type']) ?></td>
                    </tr>
                <?php endforeach; ?>
            </tbody>
        </table>
    </div>
</div>

<?php require EE_ROOT . '/src/Views/layout_bottom.php'; ?>
