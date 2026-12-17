#!/usr/bin/env php
<?php
/**
 * Scheduled / On-Demand Post-Election PII Retention Anonymization Sweep (#202, #221 H-04, Kenya DPA 2019 s.39).
 *
 * Scans all instantiated organizations under EE_TENANTS_DIR (excluding bundled demo). For every
 * organization whose polls have ended (formally closed OR elapsed scheduled close) for at least its
 * configured retention period (default 30 days), scrubs voter contact PII (voters.email/telephone,
 * dispatch_log.recipient_email, seed_voters.json) and runs a SQLite WAL truncate checkpoint while
 * strictly preserving ballots, tallies, hash chains, and certified closure snapshots.
 *
 * Recommended daily production cron (02:15 EAT / 23:15 UTC):
 *   15 23 * * * /usr/bin/php /path/to/elections/html/scripts/enforce_retention.php --json >> /path/to/elections/data/retention_sweep.log 2>&1
 *
 * Usage:
 *   php scripts/enforce_retention.php [--days=30] [--force] [--check-overdue] [--json]
 *
 * Exit codes:
 *   0 = clean (all checked tenants processed without failure; none overdue in --check-overdue mode)
 *   1 = one or more tenant sweeps failed
 *   2 = one or more tenants have overdue unscrubbed PII (--check-overdue mode only)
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
$checkOverdueOnly = false;
$jsonOutput = false;
foreach (array_slice($argv ?? [], 1) as $arg) {
    if ($arg === '--force') {
        $force = true;
    } elseif ($arg === '--check-overdue') {
        $checkOverdueOnly = true;
    } elseif ($arg === '--json') {
        $jsonOutput = true;
    } elseif (preg_match('/^--days=(\d+)$/', (string)$arg, $m)) {
        $overrideDays = (int)$m[1];
    }
}

$tenantsChecked = 0;
$tenantsScrubbed = 0;
$tenantsOverdue = 0;
$rowsScrubbedTotal = 0;
$dispatchScrubbedTotal = 0;
$seedsRemovedTotal = 0;
$failures = 0;
$perTenant = [];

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
        if ($checkOverdueOnly) {
            $result = TenantManager::withTenantSharedLock($slug, static function () use ($slug, $overrideDays): array {
                $tenant = TenantManager::loadTenant($slug);
                if ($tenant === null) {
                    throw new \RuntimeException("Failed to load tenant configuration for '{$slug}'.");
                }
                return VoteEngine::inspectPiiRetentionReadOnly($tenant, $overrideDays);
            });
            $tenantsChecked++;
            if (($result['status'] ?? '') !== 'ok') {
                $failures++;
                fwrite(STDERR, "[{$slug}] retention store unavailable: " . (string)($result['error'] ?? 'unknown error') . "\n");
            } elseif (!empty($result['overdue'])) {
                $tenantsOverdue++;
            }
            $perTenant[$slug] = $result;
        } else {
            $result = TenantManager::withTenantLock($slug, static function () use ($slug, $overrideDays, $force): array {
                $tenant = TenantManager::loadTenant($slug);
                if ($tenant === null) {
                    throw new \RuntimeException("Failed to load tenant configuration for '{$slug}'.");
                }
                // Maintenance sweep strictly requires an existing tenant DB — never provisions/seeds a replacement DB (#221 H-04)
                $maintPdo = \ElectionEngine\Database::openTenantExistingForMaintenance($tenant);
                if ($maintPdo === null) {
                    throw new \RuntimeException("Authoritative tenant database file is missing or unreadable for '{$slug}'.");
                }
                $engine = new VoteEngine($tenant, $maintPdo);
                $retRes = $engine->anonymizePostElectionPii($overrideDays, $force);
                // Independent retryable cleanup of any unreferenced withdrawn nominee portraits (#219 H-02)
                $mediaPrune = TenantManager::pruneUnreferencedNomineeMedia($slug);
                $retRes['media_pruned'] = (int)($mediaPrune['pruned'] ?? 0);
                $retRes['media_prune_failed'] = $mediaPrune['failed'] ?? [];
                return $retRes;
            });
            $tenantsChecked++;
            if (empty($result['completed']) || !empty($result['media_prune_failed'])) {
                $failures++;
                if (empty($result['completed'])) {
                    fwrite(STDERR, "[{$slug}] retention sweep incomplete: " . (string)($result['reason'] ?? 'incomplete') . "\n");
                }
                if (!empty($result['media_prune_failed'])) {
                    fwrite(STDERR, "[{$slug}] unreferenced media cleanup failed for " . count($result['media_prune_failed']) . " file(s)\n");
                }
            }
            if (!empty($result['scrubbed'])) {
                $tenantsScrubbed++;
                $rowsScrubbedTotal += (int)($result['rows_scrubbed'] ?? 0);
                $dispatchScrubbedTotal += (int)($result['dispatch_scrubbed'] ?? 0);
                if (!empty($result['seed_removed'])) {
                    $seedsRemovedTotal++;
                }
            }
            $perTenant[$slug] = $result;
        }
    } catch (\Throwable $e) {
        $failures++;
        $perTenant[$slug] = ['error' => $e->getMessage()];
        fwrite(STDERR, "[{$slug}] retention sweep failed: " . $e->getMessage() . "\n");
    }
}

if ($jsonOutput) {
    echo json_encode([
        'mode'                    => $checkOverdueOnly ? 'check_overdue' : 'sweep',
        'run_at'                  => date('c'),
        'tenants_checked'         => $tenantsChecked,
        'tenants_scrubbed'        => $tenantsScrubbed,
        'tenants_overdue'         => $tenantsOverdue,
        'rows_scrubbed_total'     => $rowsScrubbedTotal,
        'dispatch_scrubbed_total' => $dispatchScrubbedTotal,
        'seeds_removed_total'     => $seedsRemovedTotal,
        'failures'                => $failures,
        'tenants'                 => $perTenant,
    ], JSON_UNESCAPED_SLASHES) . "\n";
} elseif ($checkOverdueOnly) {
    printf(
        "Post-election PII retention check complete: %d tenant(s) checked, %d overdue, %d failure(s).\n",
        $tenantsChecked,
        $tenantsOverdue,
        $failures
    );
} else {
    printf(
        "Post-election PII retention sweep complete: %d tenant(s) checked, %d scrubbed, %d voter row(s) anonymized, %d dispatch row(s) redacted, %d seed file(s) removed, %d failure(s).\n",
        $tenantsChecked,
        $tenantsScrubbed,
        $rowsScrubbedTotal,
        $dispatchScrubbedTotal,
        $seedsRemovedTotal,
        $failures
    );
}

if ($failures > 0) {
    exit(1);
}
if ($checkOverdueOnly && $tenantsOverdue > 0) {
    exit(2);
}
exit(0);
