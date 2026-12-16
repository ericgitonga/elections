#!/usr/bin/env php
<?php
/**
 * Scheduled / On-Demand Post-Election PII Retention Anonymization Sweep (#202, Kenya DPA 2019 s.39).
 *
 * Scans all instantiated organizations under EE_TENANTS_DIR (excluding bundled demo). For every
 * organization whose polls have remained formally closed for at least its configured retention
 * period (default 30 days), scrubs voter contact PII (email, telephone, dispatch_log recipient
 * emails, seed_voters.json) while strictly preserving ballots, tallies, hash chains, and certified
 * closure snapshots.
 *
 * Usage:
 *   php scripts/enforce_retention.php [--days=30] [--force]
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

use ElectionEngine\TenantConfig;
use ElectionEngine\TenantManager;
use ElectionEngine\VoteEngine;

$overrideDays = null;
$force = false;
foreach (array_slice($argv ?? [], 1) as $arg) {
    if ($arg === '--force') {
        $force = true;
    } elseif (preg_match('/^--days=(\d+)$/', (string)$arg, $m)) {
        $overrideDays = (int)$m[1];
    }
}

$tenantsChecked = 0;
$tenantsScrubbed = 0;
$rowsScrubbedTotal = 0;
$failures = 0;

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
    if (!TenantConfig::isValidSlug($slug)) {
        continue;
    }
    try {
        $result = TenantManager::withTenantLock($slug, static function () use ($slug, $overrideDays, $force): array {
            $tenant = TenantManager::loadTenant($slug);
            if ($tenant === null) {
                throw new \RuntimeException("Failed to load tenant configuration for '{$slug}'.");
            }
            $engine = new VoteEngine($tenant);
            return $engine->anonymizePostElectionPii($overrideDays, $force);
        });
        $tenantsChecked++;
        if (!empty($result['scrubbed'])) {
            $tenantsScrubbed++;
            $rowsScrubbedTotal += (int)($result['rows_scrubbed'] ?? 0);
        }
    } catch (\Throwable $e) {
        $failures++;
        fwrite(STDERR, "[{$slug}] retention sweep failed: " . $e->getMessage() . "\n");
    }
}

printf(
    "Post-election PII retention sweep complete: %d tenant(s) checked, %d scrubbed, %d voter row(s) anonymized, %d failure(s).\n",
    $tenantsChecked,
    $tenantsScrubbed,
    $rowsScrubbedTotal,
    $failures
);
exit($failures > 0 ? 1 : 0);
