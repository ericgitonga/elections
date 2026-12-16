#!/usr/bin/env php
<?php
/**
 * Scheduled / On-Demand Operational Telemetry Retention Sweep (#190, Kenya DPA 2019 s.25/s.39).
 *
 * Prunes page_visits rows older than VoteEngine::MAX_PAGE_VISIT_AGE_DAYS (90 days) or exceeding
 * VoteEngine::MAX_PAGE_VISITS (5,000 rows) across ALL tenants — including closed and inactive
 * organizations that receive no web traffic.
 *
 * Usage:
 *   php scripts/prune_telemetry.php
 */

if (PHP_SAPI !== 'cli') {
    http_response_code(403);
    exit('CLI only.');
}

require_once dirname(__DIR__) . '/bootstrap.php';
require_once EE_ROOT . '/src/TenantConfig.php';
require_once EE_ROOT . '/src/Database.php';
require_once EE_ROOT . '/src/PlatformAuth.php';
require_once EE_ROOT . '/src/TenantManager.php';
require_once EE_ROOT . '/src/VoteEngine.php';

use ElectionEngine\TenantManager;
use ElectionEngine\VoteEngine;

$tenantsSwept = 0;
$totalPruned = 0;
$failures = 0;

// 1. Bundled Demo tenant
try {
    $demo = TenantManager::loadDemo('/');
    $engine = new VoteEngine($demo);
    $pruned = $engine->pruneExpiredVisits(true);
    $tenantsSwept++;
    $totalPruned += $pruned;
} catch (\Throwable $e) {
    $failures++;
    fwrite(STDERR, "[demo] prune failed: " . $e->getMessage() . "\n");
}

// 2. All instantiated organizations (active, closed, sandbox, inactive).
// Scan EE_TENANTS_DIR directly rather than TenantManager::listTenants() so corrupt/unreadable
// tenant databases are never silently skipped and always surface as nonzero maintenance failures (#190, R2-05).
$entries = [];
if (is_dir(EE_TENANTS_DIR)) {
    $scanned = @scandir(EE_TENANTS_DIR);
    if ($scanned === false) {
        $failures++;
        fwrite(STDERR, '[tenants] failed to scan tenants directory: ' . EE_TENANTS_DIR . "\n");
    } else {
        $entries = $scanned;
    }
}
foreach ($entries as $entry) {
    if ($entry === '.' || $entry === '..' || $entry === 'demo') {
        continue;
    }
    $dir = EE_TENANTS_DIR . '/' . $entry;
    if (!is_dir($dir) || !is_file($dir . '/config.json')) {
        continue;
    }
    $slug = strtolower(trim($entry));
    if (!\ElectionEngine\TenantConfig::isValidSlug($slug)) {
        continue;
    }
    try {
        $pruned = (int)TenantManager::withTenantSharedLock($slug, static function () use ($slug): int {
            $tenant = TenantManager::loadTenant($slug);
            if ($tenant === null) {
                throw new \RuntimeException("Failed to load tenant configuration for '{$slug}'.");
            }
            $engine = new VoteEngine($tenant);
            return $engine->pruneExpiredVisits(true);
        });
        $tenantsSwept++;
        $totalPruned += $pruned;
    } catch (\Throwable $e) {
        $failures++;
        fwrite(STDERR, "[{$slug}] prune failed: " . $e->getMessage() . "\n");
    }
}

printf(
    "Telemetry retention sweep complete: %d tenant(s) checked, %d expired row(s) pruned, %d failure(s).\n",
    $tenantsSwept,
    $totalPruned,
    $failures
);
exit($failures > 0 ? 1 : 0);
