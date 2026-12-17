#!/usr/bin/env php
<?php
/**
 * Explicit Operator CLI Database Provisioner for Standalone Deployments (#231 M-10).
 *
 * Normal web requests refuse to auto-create a missing election.sqlite file so a missing or
 * unmounted database never silently resets a live election. When deploying a fresh standalone
 * export pack on a new host, run this script once to validate seed_voters.json, initialize a
 * temporary SQLite database, verify the seeded roster count, and atomically publish election.sqlite:
 *
 *   php scripts/init_tenant_db.php <tenant-slug>
 */

declare(strict_types=1);

if (PHP_SAPI !== 'cli') {
    http_response_code(403);
    exit("Forbidden: CLI only.\n");
}

require_once dirname(__DIR__) . '/bootstrap.php';
require_once EE_ROOT . '/src/TenantConfig.php';
require_once EE_ROOT . '/src/Database.php';
require_once EE_ROOT . '/src/VoteEngine.php';
require_once EE_ROOT . '/src/TenantManager.php';

use ElectionEngine\Database;
use ElectionEngine\TenantConfig;
use ElectionEngine\TenantManager;

$slug = strtolower(trim((string)($argv[1] ?? '')));
if ($slug === '' || !TenantConfig::isValidSlug($slug, false)) {
    fwrite(STDERR, "Usage: php scripts/init_tenant_db.php <tenant-slug>\n");
    exit(2);
}

$tenant = TenantManager::loadTenant($slug);
if ($tenant === null) {
    fwrite(STDERR, "Error: Organization '{$slug}' not found under " . EE_TENANTS_DIR . ".\n");
    exit(1);
}

if ($tenant->dbType !== 'sqlite') {
    fwrite(STDOUT, "Organization '{$slug}' uses {$tenant->dbType}; running schema initialization...\n");
    Database::forTenant($tenant, true);
    fwrite(STDOUT, "OK: Schema initialized for '{$slug}'.\n");
    exit(0);
}

clearstatcache(true, $tenant->sqlitePath);
if (is_file($tenant->sqlitePath)) {
    fwrite(STDERR, "Refusing to overwrite existing database at {$tenant->sqlitePath}.\n");
    exit(1);
}

try {
    $seededCount = TenantManager::withTenantLock($slug, static function () use ($slug): int {
        $fresh = TenantManager::loadTenant($slug);
        if ($fresh === null) {
            throw new \RuntimeException("Organization '{$slug}' disappeared during initialization.");
        }
        clearstatcache(true, $fresh->sqlitePath);
        if (is_file($fresh->sqlitePath)) {
            throw new \RuntimeException("Database file already exists at {$fresh->sqlitePath}.");
        }

        // 1. Strictly validate seed_voters.json schema & field types BEFORE creating any database file
        $seedFile = $fresh->tenantDir . '/seed_voters.json';
        if (!is_file($seedFile) || !is_readable($seedFile)) {
            throw new \RuntimeException("Missing or unreadable voter seed file: {$seedFile}");
        }
        $rawSeed = file_get_contents($seedFile);
        try {
            // Decode preserving JSON container types (associative: false) so objects like {"0":{}} are never mistaken for lists
            $decoded = is_string($rawSeed) ? json_decode($rawSeed, false, 16, JSON_THROW_ON_ERROR) : null;
        } catch (\JsonException $je) {
            throw new \RuntimeException('seed_voters.json contains invalid JSON: ' . $je->getMessage(), 0, $je);
        }
        if (!is_array($decoded) || empty($decoded)) {
            throw new \RuntimeException('seed_voters.json must be a non-empty JSON array (list) of voter objects.');
        }
        $validRows = [];
        $seenHashes = [];
        foreach ($decoded as $idx => $rawObj) {
            if (!($rawObj instanceof \stdClass)) {
                throw new \RuntimeException("Malformed voter seed entry at index {$idx}: expected JSON object.");
            }
            $v = get_object_vars($rawObj);
            if (!isset($v['token_hash']) || !is_string($v['token_hash'])) {
                throw new \RuntimeException("Voter seed entry at index {$idx} is missing a string token_hash.");
            }
            $h = strtolower(trim($v['token_hash']));
            if (!preg_match('/^[0-9a-f]{64}$/', $h)) {
                throw new \RuntimeException("Voter seed entry at index {$idx} has an invalid HMAC-SHA256 token_hash format.");
            }
            if (!isset($v['member_name']) || !is_string($v['member_name'])) {
                throw new \RuntimeException("Voter seed entry at index {$idx} is missing a string member_name.");
            }
            $name = trim($v['member_name']);
            if ($name === '' || mb_strlen($name) > 120) {
                throw new \RuntimeException("Voter seed entry at index {$idx} has an empty or oversized member_name.");
            }
            if (isset($seenHashes[$h])) {
                throw new \RuntimeException("Duplicate voter token_hash detected in seed_voters.json at index {$idx}.");
            }
            $seenHashes[$h] = true;

            // Validate voting_eligible strictly against explicit representations (0, 1, true, false, '0', '1')
            $elig = 1;
            if (array_key_exists('voting_eligible', $v)) {
                $rawElig = $v['voting_eligible'];
                if ($rawElig === 1 || $rawElig === true || $rawElig === '1') {
                    $elig = 1;
                } elseif ($rawElig === 0 || $rawElig === false || $rawElig === '0') {
                    $elig = 0;
                } else {
                    throw new \RuntimeException("Voter seed entry at index {$idx} has unsupported voting_eligible value.");
                }
            }

            // Validate optional member_group, email, and telephone types and bounds
            $group = 'Member';
            if (array_key_exists('member_group', $v) && $v['member_group'] !== null) {
                if (!is_string($v['member_group']) || mb_strlen(trim($v['member_group'])) > 60) {
                    throw new \RuntimeException("Voter seed entry at index {$idx} has invalid member_group.");
                }
                $trimmedGroup = trim($v['member_group']);
                if ($trimmedGroup !== '') {
                    $group = $trimmedGroup;
                }
            }

            $email = null;
            if (array_key_exists('email', $v) && $v['email'] !== null) {
                if (!is_string($v['email'])) {
                    throw new \RuntimeException("Voter seed entry at index {$idx} has non-string email.");
                }
                $trimmedEmail = trim($v['email']);
                if ($trimmedEmail !== '') {
                    if (mb_strlen($trimmedEmail) > 160 || filter_var($trimmedEmail, FILTER_VALIDATE_EMAIL) === false) {
                        throw new \RuntimeException("Voter seed entry at index {$idx} has invalid email format.");
                    }
                    $email = $trimmedEmail;
                }
            }

            $phone = null;
            if (array_key_exists('telephone', $v) && $v['telephone'] !== null) {
                if (!is_string($v['telephone'])) {
                    throw new \RuntimeException("Voter seed entry at index {$idx} has non-string telephone.");
                }
                $trimmedPhone = trim($v['telephone']);
                if ($trimmedPhone !== '') {
                    if (mb_strlen($trimmedPhone) > 32 || !preg_match('/^[0-9+\-\s()]{5,32}$/', $trimmedPhone)) {
                        throw new \RuntimeException("Voter seed entry at index {$idx} has invalid telephone format.");
                    }
                    $phone = $trimmedPhone;
                }
            }

            $validRows[] = [
                'token_hash'      => $h,
                'member_name'     => $name,
                'member_group'    => $group,
                'voting_eligible' => $elig,
                'email'           => $email,
                'telephone'       => $phone,
            ];
        }
        if (empty($validRows)) {
            throw new \RuntimeException('seed_voters.json contains zero valid voter records.');
        }

        // 2. Build, initialize, seed, and verify a temporary SQLite database in the same directory
        $dir = dirname($fresh->sqlitePath);
        if (!is_dir($dir) && !mkdir($dir, 0755, true) && !is_dir($dir)) {
            throw new \RuntimeException("Failed to create database directory: {$dir}");
        }
        $tmpPath = $dir . '/.election.init.' . bin2hex(random_bytes(6)) . '.sqlite.tmp';
        $cleanupTemp = static function () use ($tmpPath): void {
            @unlink($tmpPath);
            @unlink($tmpPath . '-wal');
            @unlink($tmpPath . '-shm');
        };

        try {
            $tmpPdo = new \PDO('sqlite:' . $tmpPath);
            Database::initTenantSchema($tmpPdo);

            $tmpPdo->exec('BEGIN IMMEDIATE');
            try {
                $stmt = $tmpPdo->prepare('
                    INSERT INTO voters (token_hash, member_name, member_group, voting_eligible, email, telephone)
                    VALUES (:hash, :name, :grp, :elig, :email, :phone)
                ');
                foreach ($validRows as $r) {
                    $stmt->execute([
                        ':hash'  => $r['token_hash'],
                        ':name'  => $r['member_name'],
                        ':grp'   => $r['member_group'],
                        ':elig'  => $r['voting_eligible'],
                        ':email' => $r['email'],
                        ':phone' => $r['telephone'],
                    ]);
                }
                $tmpPdo->exec('COMMIT');
            } catch (\Throwable $seedErr) {
                @$tmpPdo->exec('ROLLBACK');
                throw $seedErr;
            }

            $insertedCount = (int)$tmpPdo->query('SELECT COUNT(*) FROM voters')->fetchColumn();
            if ($insertedCount !== count($validRows)) {
                throw new \RuntimeException("Seed verification mismatch: expected " . count($validRows) . " voters, found {$insertedCount}.");
            }

            // Flush WAL and switch temp file to DELETE mode so rename publishes a single self-contained file
            $cp = $tmpPdo->query('PRAGMA wal_checkpoint(TRUNCATE)')->fetch(\PDO::FETCH_NUM);
            if (!is_array($cp) || (int)($cp[0] ?? 1) !== 0) {
                throw new \RuntimeException('Failed to checkpoint temporary SQLite database before publishing.');
            }
            $tmpPdo->exec('PRAGMA journal_mode = DELETE');
            $tmpPdo = null;

            @unlink($tmpPath . '-wal');
            @unlink($tmpPath . '-shm');

            // 3. Atomically publish the verified SQLite file under tenant lock
            if (!@rename($tmpPath, $fresh->sqlitePath)) {
                throw new \RuntimeException("Failed to atomically publish initialized database to {$fresh->sqlitePath}.");
            }
            @chmod($fresh->sqlitePath, 0640);
            return $insertedCount;
        } catch (\Throwable $e) {
            $tmpPdo = null;
            $cleanupTemp();
            throw $e;
        }
    });

    fwrite(STDOUT, "OK: Initialized {$tenant->sqlitePath} for '{$slug}' ({$seededCount} seeded voters).\n");
    exit(0);
} catch (\Throwable $e) {
    fwrite(STDERR, 'Error: ' . $e->getMessage() . "\n");
    exit(1);
}
