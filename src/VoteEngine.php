<?php
namespace ElectionEngine;

use PDO;
use Exception;

/**
 * Expected election rule / validation exception whose message is safe to display to voters or officers.
 */
class ElectionRuleException extends \RuntimeException {}

class VoteEngine {
    private TenantConfig $tenant;
    private PDO $db;
    private const MAX_PAGE_VISITS = 5000;
    public const MAX_PAGE_VISIT_AGE_DAYS = 90;

    public function __construct(TenantConfig $tenant, ?PDO $db = null) {
        $this->tenant = $tenant;
        $this->db = $db ?? Database::forTenant($tenant);
    }

    public function getTenant(): TenantConfig {
        return $this->tenant;
    }

    public function getDb(): PDO {
        return $this->db;
    }

    public const GENESIS_HASH = '0000000000000000000000000000000000000000000000000000000000000000';

    /**
     * Neutralize spreadsheet formula triggers across CSV exports.
     */
    public static function sanitizeCsvCell($value): string {
        $raw = (string)$value;
        $str = str_replace(["\r\n", "\r", "\n"], ' ', $raw);
        if ($str !== '' && (preg_match('/^[\x00-\x20]*[=+\-@|\t\r]/', $str) || preg_match('/^[\x00-\x20]*[=+\-@|\t\r]/', $raw))) {
            return "'" . $str;
        }
        return $str;
    }

    /**
     * Normalize an IP address and unwrap IPv4-mapped IPv6 addresses (e.g. ::ffff:104.21.66.51 -> 104.21.66.51).
     */
    public static function normalizeIp(string $ip): string {
        $ip = trim($ip);
        if ($ip === '') {
            return '';
        }
        $bin = @inet_pton($ip);
        if ($bin === false) {
            return '';
        }
        if (strlen($bin) === 16 && substr($bin, 0, 12) === "\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\xff\xff") {
            $v4 = @inet_ntop(substr($bin, 12));
            return $v4 !== false ? $v4 : '';
        }
        $norm = @inet_ntop($bin);
        return $norm !== false ? $norm : '';
    }

    /**
     * Check whether an IP falls within an IPv4 or IPv6 CIDR range.
     */
    public static function ipInCidr(string $ip, string $cidr): bool {
        $normIp = self::normalizeIp($ip);
        if ($normIp === '' || !str_contains($cidr, '/')) {
            return false;
        }
        [$subnet, $prefixStr] = explode('/', trim($cidr), 2);
        if ($prefixStr === '' || !ctype_digit($prefixStr)) {
            return false;
        }
        $normSubnet = self::normalizeIp($subnet);
        if ($normSubnet === '') {
            return false;
        }
        $ipBin = @inet_pton($normIp);
        $subnetBin = @inet_pton($normSubnet);
        if ($ipBin === false || $subnetBin === false || strlen($ipBin) !== strlen($subnetBin)) {
            return false;
        }
        $maxBits = strlen($ipBin) * 8;
        $prefix = (int)$prefixStr;
        if ($prefix < 0 || $prefix > $maxBits) {
            return false;
        }
        $fullBytes = intdiv($prefix, 8);
        $remBits = $prefix % 8;
        if ($fullBytes > 0 && substr($ipBin, 0, $fullBytes) !== substr($subnetBin, 0, $fullBytes)) {
            return false;
        }
        if ($remBits > 0) {
            $mask = (0xFF << (8 - $remBits)) & 0xFF;
            if ((ord($ipBin[$fullBytes]) & $mask) !== (ord($subnetBin[$fullBytes]) & $mask)) {
                return false;
            }
        }
        return true;
    }

    /**
     * Check whether the direct peer IP belongs to Cloudflare's published proxy CIDRs
     * (https://www.cloudflare.com/ips-v4 and https://www.cloudflare.com/ips-v6, #180).
     */
    public static function isTrustedCloudflareProxy(string $ip): bool {
        static $cfCidrs = [
            // Cloudflare IPv4
            '173.245.48.0/20',
            '103.21.244.0/22',
            '103.22.200.0/22',
            '103.31.4.0/22',
            '141.101.64.0/18',
            '108.162.192.0/18',
            '190.93.240.0/20',
            '188.114.96.0/20',
            '197.234.240.0/22',
            '198.41.128.0/17',
            '162.158.0.0/15',
            '104.16.0.0/13',
            '104.24.0.0/14',
            '172.64.0.0/13',
            '131.0.72.0/22',
            // Cloudflare IPv6
            '2400:cb00::/32',
            '2606:4700::/32',
            '2803:f800::/32',
            '2405:b500::/32',
            '2405:8100::/32',
            '2a06:98c0::/29',
            '2c0f:f248::/32',
        ];
        foreach ($cfCidrs as $cidr) {
            if (self::ipInCidr($ip, $cidr)) {
                return true;
            }
        }
        return false;
    }

    /**
     * Resolve client IP from server-authenticated REMOTE_ADDR, trusting HTTP_CF_CONNECTING_IP
     * strictly when REMOTE_ADDR belongs to Cloudflare's published proxy CIDRs (#180).
     */
    public static function getTrustedClientIp(): string {
        $remoteRaw = trim((string)($_SERVER['REMOTE_ADDR'] ?? ''));
        $remote = self::normalizeIp($remoteRaw);
        if ($remote === '' || filter_var($remote, FILTER_VALIDATE_IP) === false) {
            return '127.0.0.1';
        }
        if (self::isTrustedCloudflareProxy($remote)) {
            $cfIp = self::normalizeIp((string)($_SERVER['HTTP_CF_CONNECTING_IP'] ?? ''));
            if ($cfIp !== '' && filter_var($cfIp, FILTER_VALIDATE_IP) !== false) {
                return $cfIp;
            }
        }
        return $remote;
    }

    /**
     * Mask visitor IP address before persistence so raw voter IPs are never stored in telemetry.
     */
    public static function maskIpForStorage(string $ip): string {
        if (filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4)) {
            $octets = explode('.', $ip);
            return $octets[0] . '.' . $octets[1] . '.***.***';
        }
        if (filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_IPV6)) {
            $packed = @inet_pton($ip);
            if ($packed !== false) {
                $prefix = substr($packed, 0, 4) . str_repeat("\0", 12);
                $rendered = @inet_ntop($prefix);
                if ($rendered !== false) {
                    return $rendered . '/32';
                }
            }
            return 'ipv6:***';
        }
        return 'unknown';
    }

    private function beginExclusiveLock(): bool {
        $driver = $this->db->getAttribute(PDO::ATTR_DRIVER_NAME);
        if ($driver === 'sqlite') {
            $this->db->exec('BEGIN IMMEDIATE');
            return true;
        }
        $this->db->beginTransaction();
        $this->db->query("SELECT setting_value FROM election_settings WHERE setting_key = 'polls_closed' FOR UPDATE")->fetchColumn();
        return false;
    }

    private function commitExclusiveLock(bool $sqliteManual): void {
        if ($sqliteManual) {
            $this->db->exec('COMMIT');
        } else {
            $this->db->commit();
        }
    }

    private function rollbackExclusiveLock(bool $sqliteManual): void {
        try {
            if ($sqliteManual) {
                $this->db->exec('ROLLBACK');
            } elseif ($this->db->inTransaction()) {
                $this->db->rollBack();
            }
        } catch (\Throwable $ignored) {
        }
    }

    private function ensureAuthAttemptsTable(): void {
        $driver = $this->db->getAttribute(PDO::ATTR_DRIVER_NAME);
        if ($driver === 'sqlite') {
            $this->db->exec("
                CREATE TABLE IF NOT EXISTS auth_attempts (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    scope TEXT NOT NULL,
                    client_key TEXT NOT NULL,
                    attempted_at INTEGER NOT NULL
                );
            ");
        }
    }

    public function checkRateLimit(string $scope, string $clientIp, int $windowSec, int $maxPerIp): array {
        $now = time();
        $cutoff = $now - $windowSec;
        $clientKey = hash_hmac('sha256', $this->tenant->tenantId . ':' . $scope . ':' . $clientIp, $this->tenant->appSecret ?: EE_PLATFORM_SECRET);

        try {
            $this->ensureAuthAttemptsTable();
            $ipStmt = $this->db->prepare('SELECT COUNT(*), MIN(attempted_at) FROM auth_attempts WHERE scope = :scope AND client_key = :key AND attempted_at >= :cutoff');
            $ipStmt->execute([':scope' => $scope, ':key' => $clientKey, ':cutoff' => $cutoff]);
            $ipRow = $ipStmt->fetch(PDO::FETCH_NUM);
            $ipCount = (int)($ipRow[0] ?? 0);
            $oldestIp = (int)($ipRow[1] ?? $now);

            $ipBlocked = $ipCount >= $maxPerIp;
            $retryAfter = $ipBlocked ? max(0, ($oldestIp + $windowSec) - $now) : 0;

            return [
                'allowed'     => !$ipBlocked,
                'ip_count'    => $ipCount,
                'remaining'   => max(0, $maxPerIp - $ipCount),
                'retry_after' => $retryAfter,
            ];
        } catch (\Throwable $e) {
            error_log('checkRateLimit error (failing closed): ' . $e->getMessage());
            return ['allowed' => false, 'ip_count' => $maxPerIp, 'remaining' => 0, 'retry_after' => $windowSec];
        }
    }

    public function reserveAuthAttempt(string $scope, string $clientIp, int $windowSec, int $maxPerIp): array {
        $now = time();
        $cutoff = $now - $windowSec;
        $clientKey = hash_hmac('sha256', $this->tenant->tenantId . ':' . $scope . ':' . $clientIp, $this->tenant->appSecret ?: EE_PLATFORM_SECRET);

        try {
            $this->ensureAuthAttemptsTable();
            $sqliteManual = $this->beginExclusiveLock();
            try {
                $ipStmt = $this->db->prepare('SELECT COUNT(*), MIN(attempted_at) FROM auth_attempts WHERE scope = :scope AND client_key = :key AND attempted_at >= :cutoff');
                $ipStmt->execute([':scope' => $scope, ':key' => $clientKey, ':cutoff' => $cutoff]);
                $ipRow = $ipStmt->fetch(PDO::FETCH_NUM);
                $ipCount = (int)($ipRow[0] ?? 0);
                $oldestIp = (int)($ipRow[1] ?? $now);

                if ($ipCount >= $maxPerIp) {
                    $this->commitExclusiveLock($sqliteManual);
                    return [
                        'allowed'     => false,
                        'ip_count'    => $ipCount,
                        'remaining'   => 0,
                        'retry_after' => max(1, ($oldestIp + $windowSec) - $now),
                    ];
                }

                $ins = $this->db->prepare('INSERT INTO auth_attempts (scope, client_key, attempted_at) VALUES (:scope, :key, :at)');
                $ins->execute([':scope' => $scope, ':key' => $clientKey, ':at' => $now]);

                $pruneCutoff = $now - max($windowSec, 3600);
                $prune = $this->db->prepare('DELETE FROM auth_attempts WHERE attempted_at < :cutoff');
                $prune->execute([':cutoff' => $pruneCutoff]);

                $this->commitExclusiveLock($sqliteManual);
                $newCount = $ipCount + 1;
                return [
                    'allowed'     => true,
                    'ip_count'    => $newCount,
                    'remaining'   => max(0, $maxPerIp - $newCount),
                    'retry_after' => 0,
                ];
            } catch (\Throwable $inner) {
                $this->rollbackExclusiveLock($sqliteManual);
                throw $inner;
            }
        } catch (\Throwable $e) {
            error_log('reserveAuthAttempt error (failing closed): ' . $e->getMessage());
            return ['allowed' => false, 'ip_count' => $maxPerIp, 'remaining' => 0, 'retry_after' => $windowSec];
        }
    }

    public function clearAuthFailures(string $scope, string $clientIp): void {
        $clientKey = hash_hmac('sha256', $this->tenant->tenantId . ':' . $scope . ':' . $clientIp, $this->tenant->appSecret ?: EE_PLATFORM_SECRET);
        try {
            $this->ensureAuthAttemptsTable();
            $del = $this->db->prepare('DELETE FROM auth_attempts WHERE scope = :scope AND client_key = :key');
            $del->execute([':scope' => $scope, ':key' => $clientKey]);
        } catch (\Throwable $e) {
            error_log('clearAuthFailures error: ' . $e->getMessage());
        }
    }

    /**
     * Platform-level rate limiting for /setup admin authentication.
     */
    public static function checkPlatformRateLimit(string $scope, string $clientIp, int $windowSec, int $maxPerIp): array {
        $now = time();
        $cutoff = $now - $windowSec;
        $clientKey = hash_hmac('sha256', 'platform:' . $scope . ':' . $clientIp, EE_PLATFORM_SECRET);
        try {
            $pdo = Database::forPlatform();
            $stmt = $pdo->prepare('SELECT COUNT(*), MIN(attempted_at) FROM auth_attempts WHERE scope = :scope AND client_key = :key AND attempted_at >= :cutoff');
            $stmt->execute([':scope' => $scope, ':key' => $clientKey, ':cutoff' => $cutoff]);
            $row = $stmt->fetch(PDO::FETCH_NUM);
            $count = (int)($row[0] ?? 0);
            $oldest = (int)($row[1] ?? $now);
            $blocked = $count >= $maxPerIp;
            return [
                'allowed'     => !$blocked,
                'ip_count'    => $count,
                'remaining'   => max(0, $maxPerIp - $count),
                'retry_after' => $blocked ? max(1, ($oldest + $windowSec) - $now) : 0,
            ];
        } catch (\Throwable $e) {
            return ['allowed' => false, 'ip_count' => $maxPerIp, 'remaining' => 0, 'retry_after' => $windowSec];
        }
    }

    public static function reservePlatformAuthAttempt(string $scope, string $clientIp, int $windowSec, int $maxPerIp): array {
        $now = time();
        $cutoff = $now - $windowSec;
        $clientKey = hash_hmac('sha256', 'platform:' . $scope . ':' . $clientIp, EE_PLATFORM_SECRET);
        try {
            $pdo = Database::forPlatform();
            $pdo->exec('BEGIN IMMEDIATE');
            try {
                $stmt = $pdo->prepare('SELECT COUNT(*), MIN(attempted_at) FROM auth_attempts WHERE scope = :scope AND client_key = :key AND attempted_at >= :cutoff');
                $stmt->execute([':scope' => $scope, ':key' => $clientKey, ':cutoff' => $cutoff]);
                $row = $stmt->fetch(PDO::FETCH_NUM);
                $count = (int)($row[0] ?? 0);
                $oldest = (int)($row[1] ?? $now);
                if ($count >= $maxPerIp) {
                    $pdo->exec('COMMIT');
                    return ['allowed' => false, 'ip_count' => $count, 'remaining' => 0, 'retry_after' => max(1, ($oldest + $windowSec) - $now)];
                }
                $ins = $pdo->prepare('INSERT INTO auth_attempts (scope, client_key, attempted_at) VALUES (:scope, :key, :at)');
                $ins->execute([':scope' => $scope, ':key' => $clientKey, ':at' => $now]);
                $prune = $pdo->prepare('DELETE FROM auth_attempts WHERE attempted_at < :cutoff');
                $prune->execute([':cutoff' => $now - max($windowSec, 3600)]);
                $pdo->exec('COMMIT');
                $newCount = $count + 1;
                return ['allowed' => true, 'ip_count' => $newCount, 'remaining' => max(0, $maxPerIp - $newCount), 'retry_after' => 0];
            } catch (\Throwable $inner) {
                @$pdo->exec('ROLLBACK');
                throw $inner;
            }
        } catch (\Throwable $e) {
            return ['allowed' => false, 'ip_count' => $maxPerIp, 'remaining' => 0, 'retry_after' => $windowSec];
        }
    }

    public static function clearPlatformAuthFailures(string $scope, string $clientIp): void {
        $clientKey = hash_hmac('sha256', 'platform:' . $scope . ':' . $clientIp, EE_PLATFORM_SECRET);
        try {
            $pdo = Database::forPlatform();
            $del = $pdo->prepare('DELETE FROM auth_attempts WHERE scope = :scope AND client_key = :key');
            $del->execute([':scope' => $scope, ':key' => $clientKey]);
        } catch (\Throwable $e) {
        }
    }

    public static function cleanToken(string $token): string {
        return strtoupper(trim((string)preg_replace('/[^a-zA-Z0-9]/', '', $token)));
    }

    public static function hashTokenWithSecret(string $token, string $secret): string {
        $clean = self::cleanToken($token);
        if ($secret === '') {
            throw new Exception('Tenant security secret (APP_SECRET) is unconfigured.');
        }
        return hash_hmac('sha256', $clean, $secret);
    }

    public function hashToken(string $token): string {
        return self::hashTokenWithSecret($token, $this->tenant->appSecret);
    }

    public function isDryRunToken(string $token): bool {
        $clean = self::cleanToken($token);
        $configured = self::cleanToken($this->tenant->testVoterToken);
        $shortDryRun = self::cleanToken($this->tenant->shortCode . 'DRYRUN');
        return $clean !== '' && ($clean === $configured || $clean === $shortDryRun);
    }

    public function verifyToken(string $token, bool $isPractice = false): ?array {
        $clean = self::cleanToken($token);
        if (strlen($clean) < 6) {
            return null;
        }

        if ($isPractice || $this->isDryRunToken($token)) {
            return [
                'id'                 => 0,
                'member_name'        => $this->tenant->isSandbox() ? 'Sandbox Demo Voter (Unpaid Preview)' : ($this->isDryRunToken($token) ? 'Preview Test Voter (Simulation)' : 'Practice Sandbox Voter'),
                'member_group'       => $this->tenant->isSandbox() ? 'Sandbox' : 'Practice',
                'voting_eligible'    => 1,
                'consumed'           => 0,
                'consumed_at'        => null,
                'early_vote_allowed' => 0,
                'is_test'            => true,
            ];
        }

        // Unpaid sandbox tenants cannot redeem real single-use voter codes until payment is verified
        if ($this->tenant->isSandbox()) {
            return null;
        }

        $hash = $this->hashToken($clean);
        $stmt = $this->db->prepare('
            SELECT id, member_name, member_group, voting_eligible, consumed, consumed_at, early_vote_allowed
            FROM voters
            WHERE token_hash = :hash
        ');
        $stmt->execute([':hash' => $hash]);
        $voter = $stmt->fetch();
        if (!$voter || empty($voter['voting_eligible'])) {
            return null;
        }
        return $voter;
    }

    /**
     * Normalize incoming selections into ['position_id' => ['Candidate A', ...]].
     * Supports both multi-position associative arrays and single-position flat arrays.
     */
    private function normalizeSelectionsPayload(array $rawSelections, array $positions): array {
        $normalized = [];
        $isAssoc = false;
        foreach (array_keys($rawSelections) as $k) {
            if (is_string($k)) {
                $isAssoc = true;
                break;
            }
        }

        $hasNestedArray = false;
        foreach ($rawSelections as $v) {
            if (is_array($v)) {
                $hasNestedArray = true;
                break;
            }
        }

        if (!$isAssoc && !$hasNestedArray && count($positions) === 1) {
            $posId = $positions[0]['id'];
            $normalized[$posId] = $rawSelections;
        } else {
            foreach ($positions as $pos) {
                $posId = $pos['id'];
                $val = $rawSelections[$posId] ?? (ctype_digit((string)$posId) ? ($rawSelections[(int)$posId] ?? []) : []);
                if (is_string($val)) {
                    $val = trim($val) !== '' ? [$val] : [];
                }
                if (!is_array($val)) {
                    throw new ElectionRuleException('Invalid candidate selection format.');
                }
                $normalized[$posId] = $val;
            }
        }

        return $normalized;
    }

    /**
     * Strictly parse a boolean form flag (rejecting arrays or unsupported strings).
     */
    public static function parseStrictBoolFlag($raw, string $fieldLabel = 'abstention'): bool {
        if ($raw === null || $raw === false || $raw === 0 || $raw === '') {
            return false;
        }
        if ($raw === true || $raw === 1) {
            return true;
        }
        if (!is_string($raw)) {
            throw new ElectionRuleException("Invalid {$fieldLabel} flag format.");
        }
        $norm = strtolower(trim($raw));
        if ($norm === '' || $norm === '0' || $norm === 'false' || $norm === 'off') {
            return false;
        }
        if ($norm === '1' || $norm === 'true' || $norm === 'on') {
            return true;
        }
        throw new ElectionRuleException("Unsupported {$fieldLabel} flag value.");
    }

    /**
     * Normalize incoming per-position abstain flags into ['position_id' => bool].
     *
     * @return array<string, bool>
     */
    private function normalizeAbstainPayload(array $rawAbstain, array $positions): array {
        $normalized = [];
        foreach ($positions as $pos) {
            $posId = $pos['id'];
            $hasVal = array_key_exists($posId, $rawAbstain);
            $val = $hasVal ? $rawAbstain[$posId] : (ctype_digit((string)$posId) && array_key_exists((int)$posId, $rawAbstain) ? $rawAbstain[(int)$posId] : null);
            $normalized[$posId] = self::parseStrictBoolFlag($val, 'abstention');
        }
        return $normalized;
    }

    /**
     * Cast a secret ballot (single- or multi-position) with serialized admission gates and cryptographic decoupling.
     */
    /**
     * Validate normalized ballot selections against a specific TenantConfig's vetted slate.
     *
     * @return array{validated: array<string, array<int, string>>, total_selections: int}
     */
    private function validateSelectionsForPositions(
        array $selectionsInput,
        array $positions,
        bool $isPractice,
        array $abstainInput = [],
        bool $requireExplicitDecision = false
    ): array {
        $byPos = $this->normalizeSelectionsPayload($selectionsInput, $positions);
        $abstainByPos = $this->normalizeAbstainPayload($abstainInput, $positions);
        $validatedByPos = [];
        $totalSelections = 0;

        foreach ($positions as $pos) {
            $posId = $pos['id'];
            $posTitle = $pos['title'];
            $minSel = (int)$pos['minSelections'];
            $maxSel = (int)$pos['maxSelections'];
            $effectiveMinSel = $requireExplicitDecision ? max(1, $minSel) : $minSel;
            $isAbstained = !empty($abstainByPos[$posId]);
            $rawList = $byPos[$posId] ?? [];
            if (!is_array($rawList)) {
                throw new ElectionRuleException("Invalid selection payload for {$posTitle}.");
            }

            $cleanedList = [];
            foreach ($rawList as $rawCand) {
                if (!is_string($rawCand)) {
                    throw new ElectionRuleException("Invalid candidate selection format for {$posTitle}.");
                }
                $trimmed = trim($rawCand);
                if ($trimmed !== '') {
                    $cleanedList[] = $trimmed;
                }
            }

            $count = count($cleanedList);
            if ($isAbstained) {
                if ($count > 0) {
                    throw new ElectionRuleException("For {$posTitle}, you cannot select both Abstain and a candidate. Please choose either candidate(s) or Abstain.");
                }
                $validatedByPos[$posId] = [];
                continue;
            }

            if ($count < $effectiveMinSel || $count > $maxSel) {
                if ($effectiveMinSel === $maxSel) {
                    throw new ElectionRuleException(sprintf(
                        'For %s, please select exactly %d candidate%s (or check Abstain). You selected %d.',
                        $posTitle,
                        $effectiveMinSel,
                        $effectiveMinSel === 1 ? '' : 's',
                        $count
                    ));
                }
                throw new ElectionRuleException(sprintf(
                    'For %s, you must select between %d and %d candidates (or check Abstain). You selected %d.',
                    $posTitle,
                    $effectiveMinSel,
                    $maxSel,
                    $count
                ));
            }

            $unique = array_values(array_unique($cleanedList));
            if (count($unique) !== $count) {
                throw new ElectionRuleException("Duplicate candidate selections are not allowed in {$posTitle}.");
            }

            $validNames = array_column($pos['candidates'], 'name');
            foreach ($unique as $name) {
                if (!in_array($name, $validNames, true)) {
                    throw new ElectionRuleException("Candidate '{$name}' is not on the vetted ballot for {$posTitle}.");
                }
            }

            $validatedByPos[$posId] = $unique;
            $totalSelections += count($unique);
        }

        return ['validated' => $validatedByPos, 'total_selections' => $totalSelections];
    }

    /**
     * Build an ephemeral, voter-only selection summary ordered by ballot position
     * (returned strictly in-memory for the voter's own confirmation screen; never linked to voter identity in DB).
     *
     * @param array<string, array<int, string>> $validatedByPos
     * @param array<int, array<string, mixed>>  $positions
     * @return array<int, array{position_id: string, position_title: string, candidates: array<int, string>}>
     */
    private function buildSelectionsSummary(array $validatedByPos, array $positions): array {
        $summary = [];
        foreach ($positions as $pos) {
            $posId = (string)$pos['id'];
            $summary[] = [
                'position_id'    => $posId,
                'position_title' => (string)($pos['title'] ?? $posId),
                'candidates'     => array_values($validatedByPos[$posId] ?? []),
            ];
        }
        return $summary;
    }

    public function castBallot(
        string $token,
        array $selectionsInput,
        bool $isPractice = false,
        ?bool $generalPollsOpen = null,
        array $abstainInput = [],
        bool $requireExplicitDecision = false
    ): array {
        $clean = self::cleanToken($token);
        if ($clean === '') {
            throw new ElectionRuleException('Voter access token is required.');
        }

        // Handle dry-run / practice sandbox without recording in official votes table
        if ($isPractice || $this->isDryRunToken($token)) {
            $positions = $isPractice ? $this->tenant->getPracticePositions() : $this->tenant->positions;
            if (!$isPractice && !$this->tenant->hasPopulatedCandidates()) {
                $pendingPos = implode(', ', $this->tenant->positionsPendingCandidates());
                throw new ElectionRuleException(
                    'Official voting cannot begin until candidates have been populated through the Nominations Process (pending: ' . $pendingPos . ').'
                );
            }
            $valRes = $this->validateSelectionsForPositions($selectionsInput, $positions, $isPractice, $abstainInput, $requireExplicitDecision);
            $totalSelections = $valRes['total_selections'];
            $ballotId = $this->tenant->shortCode . '-TEST-' . strtoupper(bin2hex(random_bytes(6)));

            if (EE_APP_ENV === 'preview' || $this->tenant->isDemo || $this->tenant->isSandbox()) {
                try {
                    $auditStmt = $this->db->prepare('INSERT INTO audit_log (action, details, created_at) VALUES (:action, :details, :created_at)');
                    $auditStmt->execute([
                        ':action'     => 'TEST_BALLOT_CAST',
                        ':details'    => json_encode(['ballot_id' => $ballotId, 'selections_count' => $totalSelections, 'is_simulation' => true]),
                        ':created_at' => date('Y-m-d H:i:s'),
                    ]);
                } catch (\Throwable $ignored) {
                }
            }

            return [
                'success'            => true,
                'ballot_id'          => $ballotId,
                'timestamp'          => date('Y-m-d H:i:s'),
                'selections_count'   => $totalSelections,
                'selections_summary' => $this->buildSelectionsSummary($valRes['validated'], $positions),
                'is_test'            => true,
            ];
        }

        if ($this->tenant->isSandbox()) {
            throw new ElectionRuleException('This organization is in Unpaid Sandbox / Demo mode. Official voting is locked until payment is verified.');
        }

        $tokenHash = $this->hashToken($clean);
        return $this->commitBallotByHash($tokenHash, $selectionsInput, $generalPollsOpen, $abstainInput, $requireExplicitDecision);
    }

    /**
     * Cast an official primary ballot using a server-verified voter token hash (e.g. from signed invite exchange).
     */
    public function castBallotForHash(
        string $tokenHash,
        array $selectionsInput,
        ?bool $generalPollsOpen = null,
        array $abstainInput = [],
        bool $requireExplicitDecision = false
    ): array {
        if (!preg_match('/^[0-9a-f]{64}$/', $tokenHash)) {
            throw new ElectionRuleException('Invalid voter session state. Please re-verify your access code.');
        }
        if ($this->tenant->isSandbox()) {
            throw new ElectionRuleException('This organization is in Unpaid Sandbox / Demo mode. Official voting is locked until payment is verified.');
        }

        return $this->commitBallotByHash($tokenHash, $selectionsInput, $generalPollsOpen, $abstainInput, $requireExplicitDecision);
    }

    /**
     * Atomically verify slate, schedule/cutoff under shared tenant lock + exclusive DB write lock,
     * consume eligibility, and persist secret ballot.
     */
    private function commitBallotByHash(
        string $tokenHash,
        array $selectionsInput,
        ?bool $generalPollsOpen = null,
        array $abstainInput = [],
        bool $requireExplicitDecision = false
    ): array {
        $commitFn = function () use ($tokenHash, $selectionsInput, $generalPollsOpen, $abstainInput, $requireExplicitDecision): array {
            // Re-verify fresh tenant lifecycle AND vetted candidate slate under shared tenant lock
            $effectiveTenant = $this->tenant;
            if (!$this->tenant->isDemo && is_file($this->tenant->tenantDir . '/config.json')) {
                $reloaded = TenantManager::loadTenant($this->tenant->tenantId, $this->tenant->baseUrlPath);
                if ($reloaded === null) {
                    throw new ElectionRuleException('This election portal is no longer active.');
                }
                if ($reloaded->isSandbox()) {
                    throw new ElectionRuleException('This organization is in Unpaid Sandbox / Demo mode. Official voting is locked until payment is verified.');
                }
                $effectiveTenant = $reloaded;
            }

            if ($effectiveTenant->hasAmbiguousCandidateNames()) {
                throw new ElectionRuleException(
                    'Official voting cannot proceed because one or more positions contain duplicate candidate display names. The Returning Officer must reconcile candidate names first.'
                );
            }
            if (!$effectiveTenant->hasPopulatedCandidates()) {
                $pendingPos = implode(', ', $effectiveTenant->positionsPendingCandidates());
                throw new ElectionRuleException(
                    'Official voting cannot begin until candidates have been populated through the Nominations Process (pending: ' . $pendingPos . ').'
                );
            }
            $valRes = $this->validateSelectionsForPositions($selectionsInput, $effectiveTenant->positions, false, $abstainInput, $requireExplicitDecision);
            $validatedByPos = $valRes['validated'];
            $totalSelections = $valRes['total_selections'];
            $ballotId = $effectiveTenant->shortCode . '-' . strtoupper(bin2hex(random_bytes(8)));

            $sqliteManual = $this->beginExclusiveLock();
            try {
                // Capture a single authoritative instant AFTER acquiring the write lock
                $nowTs = time();
                $consumedBucket = date('Y-m-d H:00:00', $nowTs);
                $castDate = date('Y-m-d', $nowTs);

                // 1. Re-verify closure state under lock
                $closedVal = $this->db->query("SELECT setting_value FROM election_settings WHERE setting_key = 'polls_closed'")->fetchColumn();
                if ($closedVal !== '0') {
                    $this->rollbackExclusiveLock($sqliteManual);
                    throw new ElectionRuleException('Voting for this election has formally closed.');
                }

                // 1b. Block official voting while an active live tenant is still in editable Review Mode
                if (!$effectiveTenant->isDemo && !$effectiveTenant->isSandbox() && $effectiveTenant->isDesignEditable($nowTs)) {
                    $this->rollbackExclusiveLock($sqliteManual);
                    throw new ElectionRuleException('This portal is still in editable Review Mode. Finalize the portal design before official voting opens, or rehearse using the Practice Ballot.');
                }

                // 1c. Re-verify voting window expiration & schedule under lock using the single captured instant
                if ($generalPollsOpen === null && $effectiveTenant->isVotingWindowExpired($nowTs)) {
                    $this->rollbackExclusiveLock($sqliteManual);
                    throw new ElectionRuleException('The scheduled voting window for this election closed on ' . $effectiveTenant->pollsCloseLabel() . '.');
                }
                $pollsOpen = $generalPollsOpen ?? $effectiveTenant->isPollsOpenBySchedule(false, $nowTs);

                // 1d. Block unfinalized early voting before scheduled polls open even after editDeadlineAt passes
                if (
                    !$pollsOpen
                    && !$effectiveTenant->isDemo
                    && !$effectiveTenant->isSandbox()
                    && !$effectiveTenant->isDesignFinalized()
                    && $effectiveTenant->pollsStatusOverride !== 'open'
                ) {
                    $this->rollbackExclusiveLock($sqliteManual);
                    throw new ElectionRuleException('Early voting is not available while the portal design remains unfinalized in Review Mode.');
                }

                // 2. Re-verify voter existence, eligibility, consumption, and early-vote status under lock
                $voterStmt = $this->db->prepare('SELECT id, voting_eligible, consumed, early_vote_allowed FROM voters WHERE token_hash = :hash');
                $voterStmt->execute([':hash' => $tokenHash]);
                $voterRow = $voterStmt->fetch(PDO::FETCH_ASSOC);

                if (!$voterRow || empty($voterRow['voting_eligible'])) {
                    $this->rollbackExclusiveLock($sqliteManual);
                    throw new ElectionRuleException('Invalid or unrecognised voter access token.');
                }
                if (!empty($voterRow['consumed'])) {
                    $this->rollbackExclusiveLock($sqliteManual);
                    throw new ElectionRuleException('Your ballot has already been recorded for this election.');
                }
                if (!$pollsOpen && (!$effectiveTenant->allowEarlyVoting || empty($voterRow['early_vote_allowed']))) {
                    $this->rollbackExclusiveLock($sqliteManual);
                    throw new ElectionRuleException('Elections are not currently open. Voting opens on ' . $effectiveTenant->electionDateLabel());
                }

                // 3. Atomic single-use consumption
                $updateSql = $pollsOpen
                    ? 'UPDATE voters SET consumed = 1, consumed_at = :bucket WHERE token_hash = :hash AND consumed = 0 AND voting_eligible = 1'
                    : 'UPDATE voters SET consumed = 1, consumed_at = :bucket WHERE token_hash = :hash AND consumed = 0 AND voting_eligible = 1 AND early_vote_allowed = 1';
                $updateStmt = $this->db->prepare($updateSql);
                $updateStmt->execute([':bucket' => $consumedBucket, ':hash' => $tokenHash]);

                if ($updateStmt->rowCount() !== 1) {
                    $this->rollbackExclusiveLock($sqliteManual);
                    throw new ElectionRuleException('Your ballot could not be accepted. Please verify your eligibility and try again.');
                }

                // 4. Persist anonymous hash-chained ballot header (accounts for all-abstention ballots too) + secret selections
                $prevRow = $this->db->query('SELECT chain_seq, ballot_hash FROM ballots ORDER BY chain_seq DESC, ballot_id DESC LIMIT 1')->fetch(PDO::FETCH_ASSOC);
                $prevHash = (is_array($prevRow) && !empty($prevRow['ballot_hash'])) ? (string)$prevRow['ballot_hash'] : self::GENESIS_HASH;
                $chainSeq = is_array($prevRow) ? ((int)$prevRow['chain_seq'] + 1) : 1;
                $ballotHash = self::computeBallotHash($prevHash, $chainSeq, $ballotId, $validatedByPos, $castDate);

                $headerStmt = $this->db->prepare('
                    INSERT INTO ballots (ballot_id, cast_date, chain_seq, prev_hash, ballot_hash)
                    VALUES (:ballot_id, :cast_date, :chain_seq, :prev_hash, :ballot_hash)
                ');
                $headerStmt->execute([
                    ':ballot_id'   => $ballotId,
                    ':cast_date'   => $castDate,
                    ':chain_seq'   => $chainSeq,
                    ':prev_hash'   => $prevHash,
                    ':ballot_hash' => $ballotHash,
                ]);

                $voteStmt = $this->db->prepare('
                    INSERT INTO votes (ballot_id, position_id, candidate_name, cast_date)
                    VALUES (:ballot_id, :position_id, :candidate_name, :cast_date)
                ');
                foreach ($validatedByPos as $posId => $cands) {
                    foreach ($cands as $candidateName) {
                        $voteStmt->execute([
                            ':ballot_id'      => $ballotId,
                            ':position_id'    => $posId,
                            ':candidate_name' => $candidateName,
                            ':cast_date'      => $castDate,
                        ]);
                    }
                }

                // 5. Record anonymized aggregate audit entry (no ballot_id, no selection count, date-only)
                $auditStmt = $this->db->prepare('INSERT INTO audit_log (action, details, created_at) VALUES (:action, :details, :created_at)');
                $auditStmt->execute([
                    ':action'     => 'BALLOT_CAST',
                    ':details'    => json_encode(['status' => 'recorded']),
                    ':created_at' => $castDate . ' 00:00:00',
                ]);

                $this->commitExclusiveLock($sqliteManual);

                return [
                    'success'            => true,
                    'ballot_id'          => $ballotId,
                    'ballot_hash'        => $ballotHash,
                    'chain_seq'          => $chainSeq,
                    'timestamp'          => date('Y-m-d H:i:s', $nowTs),
                    'selections_count'   => $totalSelections,
                    'selections_summary' => $this->buildSelectionsSummary($validatedByPos, $effectiveTenant->positions),
                ];
            } catch (\Throwable $e) {
                $this->rollbackExclusiveLock($sqliteManual);
                throw $e;
            }
        };

        if (!$this->tenant->isDemo) {
            return TenantManager::withTenantSharedLock($this->tenant->tenantId, $commitFn);
        }
        return $commitFn();
    }

    /**
     * Returns true iff any official primary or run-off ballot has been cast in this tenant database.
     */
    public function hasOfficialBallots(): bool {
        try {
            if ((int)$this->db->query('SELECT COUNT(*) FROM voters WHERE consumed = 1')->fetchColumn() > 0) {
                return true;
            }
            if ((int)$this->db->query('SELECT COUNT(*) FROM ballots')->fetchColumn() > 0) {
                return true;
            }
            if ((int)$this->db->query('SELECT COUNT(*) FROM votes')->fetchColumn() > 0) {
                return true;
            }
            if ((int)$this->db->query('SELECT COUNT(*) FROM runoff_ballot_consumption')->fetchColumn() > 0) {
                return true;
            }
            if ((int)$this->db->query('SELECT COUNT(*) FROM runoff_votes')->fetchColumn() > 0) {
                return true;
            }
        } catch (\Throwable $e) {
            return true; // Fail safe (assume ballots may exist if DB read fails)
        }
        return false;
    }

    public const MAX_INVITE_TTL_SECONDS = 604800; // 7 days hard ceiling across all issuance paths (#218 H-01)

    /**
     * Mint a short-lived, single-use, revocable signed invitation token (#218 H-01).
     * Stores only the HMAC-SHA256 digest of the unique invite nonce (`jti`) in `voter_invites`
     * (never raw invite tokens or raw voting codes).
     *
     * Authoritative expiry policy:
     *  - Never exceeds MAX_INVITE_TTL_SECONDS (7 days) on any issuance path (including explicit overrides).
     *  - When pollsCloseTimestamp is configured on a non-demo tenant, capped to (pollsCloseTimestamp + 3600s);
     *    refuses minting once that closing grace window has already elapsed.
     */
    public function mintSignedInviteToken(
        int $voterId,
        string $tokenHash,
        bool $revokePrior = false,
        ?int $ttlOverride = null,
        ?int $nowTs = null
    ): string {
        $now = $nowTs ?? time();
        $maxAllowedTtl = self::MAX_INVITE_TTL_SECONDS;
        if (!$this->tenant->isDemo && $this->tenant->pollsCloseTimestamp !== null) {
            $closeGraceDeadline = $this->tenant->pollsCloseTimestamp + 3600;
            if ($now >= $closeGraceDeadline) {
                throw new ElectionRuleException('Cannot mint voting invitation after the scheduled voting window has closed.');
            }
            // Bound lifetime strictly to remaining time before the closing grace deadline (never exceeds deadline even in final 59s)
            $maxAllowedTtl = min(self::MAX_INVITE_TTL_SECONDS, $closeGraceDeadline - $now);
        }

        $ttl = $ttlOverride !== null
            ? max(1, min($maxAllowedTtl, $ttlOverride))
            : $maxAllowedTtl;

        $jti = bin2hex(random_bytes(16));
        $inviteHash = hash_hmac('sha256', $jti, $this->tenant->appSecret);
        $issuedAt = date('Y-m-d H:i:s', $now);
        $expiresAt = date('Y-m-d H:i:s', $now + $ttl);

        $sqliteManual = $this->beginExclusiveLock();
        try {
            if ($revokePrior) {
                $revStmt = $this->db->prepare('
                    UPDATE voter_invites
                    SET revoked_at = :now
                    WHERE voter_id = :vid AND consumed_at IS NULL AND revoked_at IS NULL
                ');
                $revStmt->execute([':now' => $issuedAt, ':vid' => $voterId]);
            }
            $insStmt = $this->db->prepare('
                INSERT INTO voter_invites (invite_hash, voter_id, issued_at, expires_at, consumed_at, revoked_at)
                VALUES (:ih, :vid, :iat, :exp, NULL, NULL)
            ');
            $insStmt->execute([
                ':ih'  => $inviteHash,
                ':vid' => $voterId,
                ':iat' => $issuedAt,
                ':exp' => $expiresAt,
            ]);
            $this->commitExclusiveLock($sqliteManual);
        } catch (\Throwable $e) {
            $this->rollbackExclusiveLock($sqliteManual);
            throw $e;
        }

        return ee_sign_stateless_proof(
            $this->tenant->appSecret,
            $this->tenant->sessionKey(),
            'voter_invite',
            ['vid' => $voterId, 'th' => $tokenHash, 'jti' => $jti],
            $ttl
        );
    }

    /**
     * Parse and cryptographically validate a signed invitation envelope (without DB consumption).
     *
     * @return array{vid: int, th: string, jti: string, invite_hash: string}|null
     */
    private function parseSignedInviteEnvelope(string $invite): ?array {
        $payload = ee_verify_stateless_proof(
            $this->tenant->appSecret,
            $this->tenant->sessionKey(),
            $invite,
            'voter_invite'
        );
        if (!is_array($payload)) {
            return null;
        }
        $vid = isset($payload['vid']) && is_numeric($payload['vid']) ? (int)$payload['vid'] : 0;
        $th = isset($payload['th']) && is_string($payload['th']) ? trim($payload['th']) : '';
        $jti = isset($payload['jti']) && is_string($payload['jti']) ? trim($payload['jti']) : '';
        if ($vid <= 0 || !preg_match('/^[0-9a-f]{64}$/', $th) || !preg_match('/^[0-9a-f]{32}$/', $jti)) {
            return null;
        }
        return [
            'vid'         => $vid,
            'th'          => $th,
            'jti'         => $jti,
            'invite_hash' => hash_hmac('sha256', $jti, $this->tenant->appSecret),
        ];
    }

    /**
     * Read-only verification of a signed invitation token (used for GET ?invite= preview; never consumes).
     * Strictly requires an active, unconsumed, unrevoked, unexpired digest in `voter_invites` (#218 H-01).
     */
    public function verifySignedInviteToken(string $invite): ?array {
        $parsed = $this->parseSignedInviteEnvelope($invite);
        if ($parsed === null) {
            return null;
        }
        $nowStr = date('Y-m-d H:i:s');
        $stmt = $this->db->prepare('
            SELECT id FROM voter_invites
            WHERE invite_hash = :ih
              AND voter_id = :vid
              AND consumed_at IS NULL
              AND revoked_at IS NULL
              AND expires_at >= :now
            LIMIT 1
        ');
        $stmt->execute([
            ':ih'  => $parsed['invite_hash'],
            ':vid' => $parsed['vid'],
            ':now' => $nowStr,
        ]);
        if ($stmt->fetchColumn() === false) {
            return null;
        }
        return $this->verifyVoterByIdAndHash($parsed['vid'], $parsed['th']);
    }

    /**
     * Atomically redeem (consume) a single-use signed voter invitation on confirmed POST (#218 H-01).
     * Rejects any replayed, already-consumed, revoked, or expired link, and revokes sibling
     * unconsumed invites for the same voter.
     */
    public function consumeSignedInviteToken(string $invite): ?array {
        $parsed = $this->parseSignedInviteEnvelope($invite);
        if ($parsed === null) {
            return null;
        }

        $nowStr = date('Y-m-d H:i:s');
        $sqliteManual = $this->beginExclusiveLock();
        try {
            $voter = $this->verifyVoterByIdAndHash($parsed['vid'], $parsed['th']);
            if ($voter === null) {
                $this->rollbackExclusiveLock($sqliteManual);
                return null;
            }
            $upd = $this->db->prepare('
                UPDATE voter_invites
                SET consumed_at = :now
                WHERE invite_hash = :ih
                  AND voter_id = :vid
                  AND consumed_at IS NULL
                  AND revoked_at IS NULL
                  AND expires_at >= :now
            ');
            $upd->execute([
                ':now' => $nowStr,
                ':ih'  => $parsed['invite_hash'],
                ':vid' => $parsed['vid'],
            ]);
            if ($upd->rowCount() !== 1) {
                $this->rollbackExclusiveLock($sqliteManual);
                return null;
            }
            // Revoke any other unconsumed invites previously issued for this voter
            $revOthers = $this->db->prepare('
                UPDATE voter_invites
                SET revoked_at = :now
                WHERE voter_id = :vid AND invite_hash != :ih AND consumed_at IS NULL AND revoked_at IS NULL
            ');
            $revOthers->execute([
                ':now' => $nowStr,
                ':vid' => $parsed['vid'],
                ':ih'  => $parsed['invite_hash'],
            ]);
            $audit = $this->db->prepare('INSERT INTO audit_log (action, details, created_at) VALUES (:action, :details, :at)');
            $audit->execute([
                ':action'  => 'INVITE_REDEEMED',
                ':details' => json_encode([
                    'voter_id'           => $parsed['vid'],
                    'invite_hash_prefix' => substr($parsed['invite_hash'], 0, 12),
                ]),
                ':at'      => $nowStr,
            ]);
            $this->commitExclusiveLock($sqliteManual);
            return $voter;
        } catch (\Throwable $e) {
            $this->rollbackExclusiveLock($sqliteManual);
            throw $e;
        }
    }

    /**
     * Revoke all outstanding unconsumed invitations for a voter (e.g. controlled reissue or compromise response).
     */
    public function revokeVoterInvites(int $voterId): int {
        if ($voterId <= 0) {
            return 0;
        }
        $nowStr = date('Y-m-d H:i:s');
        $sqliteManual = $this->beginExclusiveLock();
        try {
            $stmt = $this->db->prepare('
                UPDATE voter_invites
                SET revoked_at = :now
                WHERE voter_id = :vid AND consumed_at IS NULL AND revoked_at IS NULL
            ');
            $stmt->execute([':now' => $nowStr, ':vid' => $voterId]);
            $affected = $stmt->rowCount();
            $this->commitExclusiveLock($sqliteManual);
            return $affected;
        } catch (\Throwable $e) {
            $this->rollbackExclusiveLock($sqliteManual);
            throw $e;
        }
    }

    /**
     * Look up an eligible voter directly by server-verified (voter_id, token_hash) pair.
     */
    public function verifyVoterByIdAndHash(int $voterId, string $tokenHash): ?array {
        if ($voterId <= 0 || !preg_match('/^[0-9a-f]{64}$/', $tokenHash)) {
            return null;
        }
        $stmt = $this->db->prepare('
            SELECT id, token_hash, member_name, member_group, voting_eligible, consumed, consumed_at, attendance_status, early_vote_allowed
            FROM voters
            WHERE id = :id AND token_hash = :hash AND voting_eligible = 1
            LIMIT 1
        ');
        $stmt->execute([':id' => $voterId, ':hash' => $tokenHash]);
        $row = $stmt->fetch(PDO::FETCH_ASSOC);
        return $row ?: null;
    }

    /**
     * Look up an eligible voter directly by server-verified token_hash (from authenticated session).
     */
    public function verifyVoterByHash(string $tokenHash): ?array {
        if (!preg_match('/^[0-9a-f]{64}$/', $tokenHash)) {
            return null;
        }
        $stmt = $this->db->prepare('
            SELECT id, token_hash, member_name, member_group, voting_eligible, consumed, consumed_at, attendance_status, early_vote_allowed
            FROM voters
            WHERE token_hash = :hash AND voting_eligible = 1
            LIMIT 1
        ');
        $stmt->execute([':hash' => $tokenHash]);
        $row = $stmt->fetch(PDO::FETCH_ASSOC);
        return $row ?: null;
    }

    /**
     * Aggregate turnout metrics ONLY (never touches votes table while sealed).
     */
    public function getAggregateTurnout(): array {
        $totalVoters = (int)$this->db->query('SELECT COUNT(*) FROM voters WHERE voting_eligible = 1')->fetchColumn();
        $ballotsCast = (int)$this->db->query('SELECT COUNT(*) FROM voters WHERE voting_eligible = 1 AND consumed = 1')->fetchColumn();
        $turnoutPct = $totalVoters > 0 ? round(($ballotsCast / $totalVoters) * 100, 1) : 0.0;

        return [
            'total_voters'   => $totalVoters,
            'ballots_cast'   => $ballotsCast,
            'turnout_pct'    => $turnoutPct,
            'positions'      => [],
            'recent_ballots' => [],
        ];
    }

    /**
     * Classify candidate leaderboard rows against a seat cutoff without alphabetical tie bias.
     */
    public static function classifyCutoffSeats(array $tallies, int $seats = 1): array {
        $count = count($tallies);
        $cutoffTally = ($count >= $seats && $seats > 0) ? (int)$tallies[$seats - 1]['tally'] : 0;
        $hasCutoffTie = ($count > $seats && $cutoffTally > 0 && (int)$tallies[$seats]['tally'] === $cutoffTally);

        $annotated = [];
        $prevTally = null;
        $compRank = 0;
        foreach ($tallies as $idx => $row) {
            $pos = $idx + 1;
            $tally = (int)$row['tally'];
            if ($prevTally === null || $tally !== $prevTally) {
                $compRank = $pos;
                $prevTally = $tally;
            }

            if ($tally <= 0) {
                $seatStatus = 'runner_up';
            } elseif ($hasCutoffTie) {
                if ($tally > $cutoffTally) {
                    $seatStatus = 'elected';
                } elseif ($tally === $cutoffTally) {
                    $seatStatus = 'tied_cutoff';
                } else {
                    $seatStatus = 'runner_up';
                }
            } else {
                $seatStatus = ($pos <= $seats) ? 'elected' : 'runner_up';
            }

            $row['display_rank'] = $compRank;
            $row['seat_status'] = $seatStatus;
            $annotated[] = $row;
        }

        return [
            'has_cutoff_tie' => $hasCutoffTie,
            'cutoff_tally'   => $cutoffTally,
            'rows'           => $annotated,
        ];
    }

    /**
     * Full election results grouped by position, plus anonymous recent ballots audit ledger.
     */
    public function getResults(): array {
        $totalVoters = (int)$this->db->query('SELECT COUNT(*) FROM voters WHERE voting_eligible = 1')->fetchColumn();
        $ballotsCast = (int)$this->db->query('SELECT COUNT(*) FROM voters WHERE voting_eligible = 1 AND consumed = 1')->fetchColumn();
        $turnoutPct = $totalVoters > 0 ? round(($ballotsCast / $totalVoters) * 100, 1) : 0.0;

        $tallyRows = $this->db->query('
            SELECT position_id, candidate_name, COUNT(*) AS tally
            FROM votes
            GROUP BY position_id, candidate_name
        ')->fetchAll(PDO::FETCH_ASSOC);

        $tallyMap = [];
        foreach ($tallyRows as $r) {
            $tallyMap[(string)$r['position_id']][(string)$r['candidate_name']] = (int)$r['tally'];
        }

        $positionResults = [];
        foreach ($this->tenant->positions as $pos) {
            $posId = $pos['id'];
            $tallies = [];
            $seenNames = [];
            foreach ($pos['candidates'] as $cand) {
                $name = $cand['name'];
                // Deduplicate strictly by exact candidate_name (matching SQLite GROUP BY) so identical duplicates
                // never double-count while case-variant legacy names (e.g. "Alex" vs "ALEX") retain all stored votes.
                if (isset($seenNames[$name])) {
                    continue;
                }
                $seenNames[$name] = true;
                $count = $tallyMap[$posId][$name] ?? 0;
                $tallies[] = [
                    'name'    => $name,
                    'photo'   => $cand['photo'] ?? '',
                    'tally'   => $count,
                    'percent' => $ballotsCast > 0 ? round(($count / $ballotsCast) * 100, 1) : 0.0,
                ];
            }
            usort($tallies, fn($a, $b) => $b['tally'] <=> $a['tally'] ?: strcmp($a['name'], $b['name']));
            $classified = self::classifyCutoffSeats($tallies, (int)$pos['seats']);

            $positionResults[$posId] = [
                'id'                  => $posId,
                'title'               => $pos['title'],
                'seats'               => (int)$pos['seats'],
                'minSelections'       => (int)$pos['minSelections'],
                'maxSelections'       => (int)$pos['maxSelections'],
                'has_ambiguous_names' => !empty($this->tenant->ambiguousPositions[$posId]),
                'tallies'             => $tallies,
                'classified'          => $classified,
            ];
        }

        $ballotsStmt = $this->db->query('
            SELECT b.ballot_id, b.cast_date, COUNT(v.ballot_id) AS selections_count
            FROM ballots b
            LEFT JOIN votes v ON v.ballot_id = b.ballot_id
            GROUP BY b.ballot_id, b.cast_date
            ORDER BY b.ballot_id DESC
            LIMIT 50
        ');
        $recentBallots = $ballotsStmt->fetchAll(PDO::FETCH_ASSOC);

        return [
            'total_voters'   => $totalVoters,
            'ballots_cast'   => $ballotsCast,
            'turnout_pct'    => $turnoutPct,
            'positions'      => $positionResults,
            'recent_ballots' => $recentBallots,
        ];
    }

    public function recordVisit(?string $route = null, ?string $token = null, ?string $ipOverride = null, ?string $uaOverride = null): bool {
        try {
            $route = $route ?? ($_SERVER['REQUEST_URI'] ?? '/');
            $cleanRoute = strtok($route, '?') ?: '/';

            $tokenLabel = 'No Token';
            if (!empty($token) && is_string($token)) {
                $tokenLabel = $this->isDryRunToken($token) ? 'Practice Sandbox' : 'Member Token';
            }

            $ip = (is_string($ipOverride) && filter_var($ipOverride, FILTER_VALIDATE_IP))
                ? $ipOverride
                : self::getTrustedClientIp();

            $ua = is_string($uaOverride) ? $uaOverride : ((isset($_SERVER['HTTP_USER_AGENT']) && is_string($_SERVER['HTTP_USER_AGENT'])) ? $_SERVER['HTTP_USER_AGENT'] : 'Unknown');
            $deviceType = 'Desktop';
            if (preg_match('/(ipad|tablet|(android(?!.*mobile)))/i', $ua)) {
                $deviceType = 'Tablet';
            } elseif (preg_match('/(iphone|ipod|android.*mobile|blackberry|windows phone|mobile)/i', $ua)) {
                $deviceType = 'Mobile';
            }

            $isPrivate = !filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_NO_PRIV_RANGE | FILTER_FLAG_NO_RES_RANGE);
            $country = ($isPrivate || $ip === '127.0.0.1' || $ip === '::1') ? 'Local / Private Network' : 'Direct Connection';
            $code = ($isPrivate || $ip === '127.0.0.1' || $ip === '::1') ? 'LOC' : 'DIR';
            $maskedIp = self::maskIpForStorage($ip);

            $stmt = $this->db->prepare('
                INSERT INTO page_visits (visited_at, route, token_label, ip_address, country, country_code, city, isp, device_type, user_agent)
                VALUES (:visited_at, :route, :token_label, :ip_address, :country, :country_code, :city, :isp, :device_type, :user_agent)
            ');
            $stmt->execute([
                ':visited_at'   => date('Y-m-d H:i:s'),
                ':route'        => mb_substr($cleanRoute, 0, 120),
                ':token_label'  => $tokenLabel,
                ':ip_address'   => mb_substr($maskedIp, 0, 45),
                ':country'      => $country,
                ':country_code' => $code,
                ':city'         => 'Not Tracked',
                ':isp'          => 'Not Tracked',
                ':device_type'  => $deviceType,
                ':user_agent'   => mb_substr($ua, 0, 255),
            ]);

            $this->pruneExpiredVisits();
            return true;
        } catch (\Throwable $e) {
            error_log('recordVisit error: ' . $e->getMessage());
            return false;
        }
    }

    /**
     * Enforce both 90-day age retention and 5,000-row cap on operational telemetry.
     * Closes read probe cursors before opening short DELETE transactions so WAL promotion never collides (#190, #169 R7-C3).
     */
    public function pruneExpiredVisits(bool $throwOnError = false): int {
        $deleted = 0;
        try {
            $ageCutoff = date('Y-m-d H:i:s', time() - (self::MAX_PAGE_VISIT_AGE_DAYS * 86400));
            $hasOldStmt = $this->db->prepare('SELECT 1 FROM page_visits WHERE visited_at < :cutoff LIMIT 1');
            $hasOldStmt->execute([':cutoff' => $ageCutoff]);
            $hasOld = ($hasOldStmt->fetchColumn() !== false);
            $hasOldStmt->closeCursor();

            $countStmt = $this->db->query('SELECT COUNT(*) FROM page_visits');
            $count = (int)$countStmt->fetchColumn();
            $countStmt->closeCursor();

            if (!$hasOld && $count <= self::MAX_PAGE_VISITS) {
                return 0;
            }

            $pendingDeleted = 0;
            $sqliteManual = $this->beginExclusiveLock();
            try {
                if ($hasOld) {
                    $delOld = $this->db->prepare('DELETE FROM page_visits WHERE visited_at < :cutoff');
                    $delOld->execute([':cutoff' => $ageCutoff]);
                    $pendingDeleted += $delOld->rowCount();
                }

                $countLockedStmt = $this->db->query('SELECT COUNT(*) FROM page_visits');
                $countLocked = (int)$countLockedStmt->fetchColumn();
                $countLockedStmt->closeCursor();
                if ($countLocked > self::MAX_PAGE_VISITS) {
                    $cutoffStmt = $this->db->prepare('SELECT id FROM page_visits ORDER BY id DESC LIMIT 1 OFFSET :lim');
                    $cutoffStmt->bindValue(':lim', self::MAX_PAGE_VISITS, PDO::PARAM_INT);
                    $cutoffStmt->execute();
                    $cutoffId = $cutoffStmt->fetchColumn();
                    $cutoffStmt->closeCursor();
                    if ($cutoffId !== false) {
                        $del = $this->db->prepare('DELETE FROM page_visits WHERE id <= :id');
                        $del->execute([':id' => (int)$cutoffId]);
                        $pendingDeleted += $del->rowCount();
                    }
                }
                $this->commitExclusiveLock($sqliteManual);
                $deleted = $pendingDeleted;
            } catch (\Throwable $inner) {
                $this->rollbackExclusiveLock($sqliteManual);
                throw $inner;
            }
        } catch (\Throwable $e) {
            error_log('pruneExpiredVisits error: ' . $e->getMessage());
            if ($throwOnError) {
                throw $e;
            }
        }
        return $deleted;
    }

    public function getTrafficStats(): array {
        try {
            $this->pruneExpiredVisits();
            $ageCutoff = date('Y-m-d H:i:s', time() - (self::MAX_PAGE_VISIT_AGE_DAYS * 86400));

            $totStmt = $this->db->prepare('SELECT COUNT(*) FROM page_visits WHERE visited_at >= :cutoff');
            $totStmt->execute([':cutoff' => $ageCutoff]);
            $totalVisits = (int)$totStmt->fetchColumn();

            $ipStmt = $this->db->prepare('SELECT COUNT(DISTINCT ip_address) FROM page_visits WHERE visited_at >= :cutoff');
            $ipStmt->execute([':cutoff' => $ageCutoff]);
            $uniqueIps = (int)$ipStmt->fetchColumn();

            $testStmt = $this->db->prepare("SELECT COUNT(*) FROM page_visits WHERE visited_at >= :cutoff AND (route LIKE '%practice%' OR token_label = 'Practice Sandbox')");
            $testStmt->execute([':cutoff' => $ageCutoff]);
            $testHits = (int)$testStmt->fetchColumn();

            $devStmt = $this->db->prepare('SELECT device_type, COUNT(*) as hits FROM page_visits WHERE visited_at >= :cutoff GROUP BY device_type ORDER BY hits DESC');
            $devStmt->execute([':cutoff' => $ageCutoff]);
            $deviceStats = $devStmt->fetchAll(PDO::FETCH_ASSOC);

            $recStmt = $this->db->prepare('SELECT id, visited_at, route, token_label, ip_address, country, country_code, device_type FROM page_visits WHERE visited_at >= :cutoff ORDER BY id DESC LIMIT 50');
            $recStmt->execute([':cutoff' => $ageCutoff]);
            $recentVisits = $recStmt->fetchAll(PDO::FETCH_ASSOC);
            return [
                'total_visits'  => $totalVisits,
                'unique_ips'    => $uniqueIps,
                'test_hits'     => $testHits,
                'device_stats'  => $deviceStats,
                'recent_visits' => $recentVisits,
            ];
        } catch (\Throwable $e) {
            return ['total_visits' => 0, 'unique_ips' => 0, 'test_hits' => 0, 'device_stats' => [], 'recent_visits' => []];
        }
    }

    public function getAllVisitsForExport(): array {
        try {
            $this->pruneExpiredVisits();
            $ageCutoff = date('Y-m-d H:i:s', time() - (self::MAX_PAGE_VISIT_AGE_DAYS * 86400));
            $stmt = $this->db->prepare('SELECT id, visited_at, route, token_label, ip_address, country, country_code, device_type, user_agent FROM page_visits WHERE visited_at >= :cutoff ORDER BY id DESC');
            $stmt->execute([':cutoff' => $ageCutoff]);
            return $stmt->fetchAll(PDO::FETCH_ASSOC);
        } catch (\Throwable $e) {
            return [];
        }
    }

    public function recordCheckIn(int $voterId): bool {
        if ($voterId <= 0 || $this->tenant->isStandaloneMode()) {
            return false;
        }
        $sqliteManual = $this->beginExclusiveLock();
        try {
            // Never mutate AGM attendance once primary polls are formally closed (including during run-off check-in, #169 R7-B2)
            $closedVal = $this->db->query("SELECT setting_value FROM election_settings WHERE setting_key = 'polls_closed'")->fetchColumn();
            if ($closedVal === '1') {
                $this->rollbackExclusiveLock($sqliteManual);
                return false;
            }
            $now = date('Y-m-d H:i:s');
            $stmt = $this->db->prepare("
                UPDATE voters
                SET checked_in = 1,
                    checked_in_at = CASE WHEN checked_in_at IS NULL THEN :now1 ELSE checked_in_at END,
                    last_seen_at = :now2,
                    attendance_status = CASE WHEN attendance_status IS NULL OR attendance_status = 'Pending' THEN 'Present' ELSE attendance_status END
                WHERE id = :id
            ");
            $ok = $stmt->execute([':now1' => $now, ':now2' => $now, ':id' => $voterId]);
            $this->commitExclusiveLock($sqliteManual);
            return $ok;
        } catch (\Throwable $e) {
            $this->rollbackExclusiveLock($sqliteManual);
            return false;
        }
    }

    public function setAttendanceStatus(int $voterId, string $status, ?string $proxyHolder = null): bool {
        if ($this->tenant->isStandaloneMode()) {
            throw new ElectionRuleException('Meeting attendance tracking is disabled for standalone elections.');
        }
        $allowed = ['Present', 'Apology', 'Proxy', 'Pending'];
        if (!in_array($status, $allowed, true)) {
            throw new \InvalidArgumentException("Invalid attendance status: {$status}");
        }
        $sqliteManual = $this->beginExclusiveLock();
        try {
            $closedVal = $this->db->query("SELECT setting_value FROM election_settings WHERE setting_key = 'polls_closed'")->fetchColumn();
            if ($closedVal === '1') {
                $this->rollbackExclusiveLock($sqliteManual);
                throw new ElectionRuleException('Meeting attendance cannot be modified after polls have formally closed.');
            }
            $now = date('Y-m-d H:i:s');
            $proxyHolder = ($status === 'Proxy') ? trim((string)$proxyHolder) : null;
            if ($status === 'Proxy') {
                if ($proxyHolder === '') {
                    $this->rollbackExclusiveLock($sqliteManual);
                    throw new ElectionRuleException('Proxy holder name is required when marking a member as represented by proxy.');
                }
                $vStmt = $this->db->prepare('SELECT member_name FROM voters WHERE id = :id LIMIT 1');
                $vStmt->execute([':id' => $voterId]);
                $memberName = $vStmt->fetchColumn();
                if ($memberName === false) {
                    $this->rollbackExclusiveLock($sqliteManual);
                    return false;
                }
                $normHolder = mb_strtolower($proxyHolder, 'UTF-8');
                if (mb_strtolower(trim((string)$memberName), 'UTF-8') === $normHolder) {
                    $this->rollbackExclusiveLock($sqliteManual);
                    throw new ElectionRuleException('A member cannot hold a proxy mandate for themselves.');
                }
                $maxProxies = $this->tenant->maxProxiesPerHolder;
                if ($maxProxies > 0) {
                    $pStmt = $this->db->prepare("SELECT proxy_holder FROM voters WHERE voting_eligible = 1 AND attendance_status = 'Proxy' AND id != :id AND proxy_holder IS NOT NULL");
                    $pStmt->execute([':id' => $voterId]);
                    $heldCount = 0;
                    foreach ($pStmt->fetchAll(PDO::FETCH_COLUMN) as $existingHolder) {
                        if (mb_strtolower(trim((string)$existingHolder), 'UTF-8') === $normHolder) {
                            $heldCount++;
                        }
                    }
                    if ($heldCount >= $maxProxies) {
                        $this->rollbackExclusiveLock($sqliteManual);
                        $unit = $maxProxies === 1 ? 'proxy mandate' : 'proxy mandates';
                        throw new ElectionRuleException(sprintf(
                            'Constitutional proxy limit reached: "%s" already holds the maximum of %d %s.',
                            $proxyHolder,
                            $maxProxies,
                            $unit
                        ));
                    }
                }
            }
            $checkedIn = ($status === 'Present') ? 1 : 0;
            $stmt = $this->db->prepare("
                UPDATE voters
                SET attendance_status = :status,
                    proxy_holder = :proxy,
                    checked_in = CASE WHEN :checked_in = 1 THEN 1 ELSE checked_in END,
                    checked_in_at = CASE WHEN :checked_in2 = 1 AND checked_in_at IS NULL THEN :now ELSE checked_in_at END
                WHERE id = :id
            ");
            $ok = $stmt->execute([
                ':status'      => $status,
                ':proxy'       => $proxyHolder,
                ':checked_in'  => $checkedIn,
                ':checked_in2' => $checkedIn,
                ':now'         => $now,
                ':id'          => $voterId,
            ]);
            $updated = $ok && $stmt->rowCount() > 0;
            $this->commitExclusiveLock($sqliteManual);
            return $updated;
        } catch (\Throwable $e) {
            $this->rollbackExclusiveLock($sqliteManual);
            if ($e instanceof ElectionRuleException || $e instanceof \InvalidArgumentException) {
                throw $e;
            }
            return false;
        }
    }

    public function getQuorumStats(): array {
        $totalVoters = (int)$this->db->query('SELECT COUNT(*) FROM voters WHERE voting_eligible = 1')->fetchColumn();
        $requiredCount = $this->tenant->quorumRequired($totalVoters);

        $presentCount = (int)$this->db->query("SELECT COUNT(*) FROM voters WHERE voting_eligible = 1 AND attendance_status = 'Present'")->fetchColumn();
        $proxyCount = (int)$this->db->query("SELECT COUNT(*) FROM voters WHERE voting_eligible = 1 AND attendance_status = 'Proxy'")->fetchColumn();
        $apologyCount = (int)$this->db->query("SELECT COUNT(*) FROM voters WHERE voting_eligible = 1 AND attendance_status = 'Apology'")->fetchColumn();
        $pendingCount = (int)$this->db->query("SELECT COUNT(*) FROM voters WHERE voting_eligible = 1 AND (attendance_status = 'Pending' OR attendance_status IS NULL)")->fetchColumn();

        $deliberativeCount = $presentCount + $proxyCount;
        $deliberativePct = $totalVoters > 0 ? round(($deliberativeCount / $totalVoters) * 100, 1) : 0.0;

        $ballotsCast = (int)$this->db->query('SELECT COUNT(*) FROM voters WHERE voting_eligible = 1 AND consumed = 1')->fetchColumn();
        $turnoutPct = $totalVoters > 0 ? round(($ballotsCast / $totalVoters) * 100, 1) : 0.0;

        $isAgm = $this->tenant->isAgmMode();
        $verifiedQuorum = $isAgm ? $this->getVerifiedMeetingQuorum($requiredCount) : null;
        $quorumCount = $isAgm ? max($deliberativeCount, $ballotsCast) : $ballotsCast;
        $quorumBasis = $isAgm ? 'Deliberative attendance / ballots cast' : 'Ballots cast';
        if ($verifiedQuorum !== null) {
            $verCount = (int)($verifiedQuorum['total_count'] ?? 0);
            if ($verCount > $quorumCount) {
                $quorumCount = $verCount;
            }
            $quorumBasis = 'Verified meeting quorum';
        }
        $isQuorumMet = !$this->tenant->quorumEnabled || ($totalVoters > 0 && $requiredCount > 0 && (
            $isAgm
                ? ($deliberativeCount >= $requiredCount || $ballotsCast >= $requiredCount || $verifiedQuorum !== null)
                : ($ballotsCast >= $requiredCount)
        ));

        $roster = $this->db->query('
            SELECT id, member_name, member_group, attendance_status, proxy_holder, checked_in, checked_in_at, consumed, consumed_at, early_vote_allowed
            FROM voters
            WHERE voting_eligible = 1
            ORDER BY member_name ASC
        ')->fetchAll(PDO::FETCH_ASSOC);

        return [
            'election_mode'      => $this->tenant->electionMode,
            'is_agm_mode'        => $isAgm,
            'total_voters'       => $totalVoters,
            'quorum_enabled'     => $this->tenant->quorumEnabled,
            'threshold_pct'      => $this->tenant->quorumThresholdPercent,
            'required_count'     => $requiredCount,
            'quorum_count'       => $quorumCount,
            'quorum_basis'       => $quorumBasis,
            'verified_quorum'    => $verifiedQuorum,
            'present_live_count' => $presentCount,
            'proxy_count'        => $proxyCount,
            'deliberative_count' => $deliberativeCount,
            'deliberative_pct'   => $deliberativePct,
            'is_quorum_met'      => $isQuorumMet,
            'quorum_satisfied'   => $isQuorumMet,
            'apology_count'      => $apologyCount,
            'pending_count'      => $pendingCount,
            'ballots_cast'       => $ballotsCast,
            'turnout_pct'        => $turnoutPct,
            'roster'             => $roster,
        ];
    }

    public function getAllQuorumForExport(): array {
        return $this->db->query('
            SELECT id, member_name, member_group, attendance_status, proxy_holder, checked_in_at, consumed, consumed_at
            FROM voters
            WHERE voting_eligible = 1
            ORDER BY member_name ASC
        ')->fetchAll(PDO::FETCH_ASSOC);
    }

    public function getPublicRegisterFromDb(): array {
        return $this->db->query('
            SELECT member_name AS name, member_group, voting_eligible
            FROM voters
            ORDER BY member_name ASC
        ')->fetchAll(PDO::FETCH_ASSOC);
    }

    public function syncVoterRoll(array $voters, bool $allowForceDeleteInReview = false): array {
        if (empty($voters)) {
            throw new \InvalidArgumentException('Roster cannot be empty.');
        }

        $cleanRows = [];
        $validHashes = [];
        foreach ($voters as $v) {
            $hash = strtolower(trim((string)($v['token_hash'] ?? '')));
            $name = trim((string)($v['member_name'] ?? ''));
            if (!preg_match('/^[0-9a-f]{64}$/', $hash) || $name === '') {
                throw new \InvalidArgumentException('Invalid voter entry in sync payload.');
            }
            $cleanRows[$hash] = [
                'token_hash'      => $hash,
                'member_name'     => $name,
                'member_group'    => trim((string)($v['member_group'] ?? 'Member')) ?: 'Member',
                'voting_eligible' => array_key_exists('voting_eligible', $v) ? (int)!empty($v['voting_eligible']) : 1,
                'email'           => trim((string)($v['email'] ?? '')) ?: null,
                'telephone'       => trim((string)($v['telephone'] ?? '')) ?: null,
            ];
            $validHashes[] = $hash;
        }

        $inserted = 0;
        $updated = 0;
        $removed = 0;

        $sqliteManual = $this->beginExclusiveLock();
        try {
            $closedVal = $this->db->query("SELECT setting_value FROM election_settings WHERE setting_key = 'polls_closed'")->fetchColumn();
            if ($closedVal !== '0') {
                throw new ElectionRuleException('Voter roll cannot be modified after polls have closed.');
            }

            if (!$this->tenant->isDemo && !$this->tenant->isDesignEditable()) {
                $reason = $this->tenant->designLockReason();
                throw new ElectionRuleException(
                    $reason !== '' ? ('Voter roll is locked. ' . $reason) : 'Voter roll is locked and cannot be modified.'
                );
            }

            $isProdLive = ($this->tenant->isLiveProduction() && !$this->tenant->isDesignEditable() && EE_APP_ENV === 'production' && !defined('EE_TESTING'));
            if ($isProdLive) {
                $ballotsCast = (int)$this->db->query('SELECT COUNT(*) FROM voters WHERE consumed = 1')->fetchColumn();
                if ($this->tenant->isPollsOpenBySchedule(false) || $ballotsCast > 0) {
                    throw new ElectionRuleException('Production voter roll is frozen once voting has commenced.');
                }
            }

            $checkStmt = $this->db->prepare('SELECT id FROM voters WHERE token_hash = :hash');
            $insertStmt = $this->db->prepare('
                INSERT INTO voters (token_hash, member_name, member_group, voting_eligible, email, telephone)
                VALUES (:hash, :name, :grp, :elig, :email, :phone)
            ');
            $updateStmt = $this->db->prepare('
                UPDATE voters
                SET member_name = :name, member_group = :grp, voting_eligible = :elig, email = :email, telephone = :phone
                WHERE token_hash = :hash
            ');

            foreach ($cleanRows as $row) {
                $checkStmt->execute([':hash' => $row['token_hash']]);
                if ($checkStmt->fetchColumn()) {
                    $updateStmt->execute([
                        ':name'  => $row['member_name'],
                        ':grp'   => $row['member_group'],
                        ':elig'  => $row['voting_eligible'],
                        ':email' => $row['email'],
                        ':phone' => $row['telephone'],
                        ':hash'  => $row['token_hash'],
                    ]);
                    $updated++;
                } else {
                    $insertStmt->execute([
                        ':hash'  => $row['token_hash'],
                        ':name'  => $row['member_name'],
                        ':grp'   => $row['member_group'],
                        ':elig'  => $row['voting_eligible'],
                        ':email' => $row['email'],
                        ':phone' => $row['telephone'],
                    ]);
                    $inserted++;
                }
            }

            $placeholders = implode(',', array_fill(0, count($validHashes), '?'));
            // Capture voter IDs about to be removed so nominations/decisions can be reconciled atomically
            $delIdsStmt = $this->db->prepare("SELECT id FROM voters WHERE consumed = 0 AND token_hash NOT IN ({$placeholders})");
            $delIdsStmt->execute($validHashes);
            $removedIds = array_map('intval', $delIdsStmt->fetchAll(PDO::FETCH_COLUMN) ?: []);

            // NEVER delete voters who have already consumed an official ballot
            $delStmt = $this->db->prepare("DELETE FROM voters WHERE consumed = 0 AND token_hash NOT IN ({$placeholders})");
            $delStmt->execute($validHashes);
            $removed = $delStmt->rowCount();

            if (!empty($removedIds)) {
                $idPlaceholders = implode(',', array_fill(0, count($removedIds), '?'));
                $hasNomTable = false;
                if ($this->tenant->dbType === 'sqlite') {
                    $hasNomTable = (bool)$this->db->query("SELECT 1 FROM sqlite_master WHERE type='table' AND name='nominations'")->fetchColumn();
                } else {
                    $tblRes = $this->db->query("SHOW TABLES LIKE 'nominations'");
                    $hasNomTable = ($tblRes !== false && $tblRes->fetchColumn() !== false);
                }
                if ($hasNomTable) {
                    // Purge nominations cast by or for removed voters, plus their decisions (propagate any DB error so sync rolls back cleanly)
                    $this->db->prepare("DELETE FROM nominations WHERE nominator_voter_id IN ({$idPlaceholders}) OR nominee_voter_id IN ({$idPlaceholders})")
                        ->execute(array_merge($removedIds, $removedIds));
                    $this->db->prepare("DELETE FROM nomination_decisions WHERE nominee_voter_id IN ({$idPlaceholders})")
                        ->execute($removedIds);
                    // Invalidate any accepted decision whose last valid supporting nomination was removed
                    $this->db->exec("
                        DELETE FROM nomination_decisions
                        WHERE NOT EXISTS (
                            SELECT 1 FROM nominations n
                            WHERE n.position_id = nomination_decisions.position_id
                              AND n.nominee_voter_id = nomination_decisions.nominee_voter_id
                        )
                    ");
                }
            }

            $totalAfter = (int)$this->db->query('SELECT COUNT(*) FROM voters WHERE voting_eligible = 1')->fetchColumn();

            $auditStmt = $this->db->prepare('INSERT INTO audit_log (action, details, created_at) VALUES (:action, :details, :at)');
            $auditStmt->execute([
                ':action'  => 'ROSTER_SYNC',
                ':details' => json_encode(['inserted' => $inserted, 'updated' => $updated, 'removed' => $removed, 'total_voters' => $totalAfter]),
                ':at'      => date('Y-m-d H:i:s'),
            ]);

            $this->commitExclusiveLock($sqliteManual);
            return ['ok' => true, 'inserted' => $inserted, 'updated' => $updated, 'removed' => $removed, 'total_voters' => $totalAfter];
        } catch (\Throwable $e) {
            $this->rollbackExclusiveLock($sqliteManual);
            throw $e;
        }
    }

    public function setEarlyVoteAllowed(int $voterId, bool $allowed): bool {
        if ($voterId <= 0) {
            return false;
        }
        $doToggle = function () use ($voterId, $allowed): bool {
            // Reload fresh TenantConfig inside lock so a concurrent disable of allowEarlyVoting blocks stale grants
            $effectiveTenant = (!$this->tenant->isDemo && is_file($this->tenant->tenantDir . '/config.json'))
                ? (TenantManager::loadTenant($this->tenant->tenantId, $this->tenant->baseUrlPath) ?? $this->tenant)
                : $this->tenant;
            if ($allowed && !$effectiveTenant->allowEarlyVoting) {
                return false;
            }
            $sqliteManual = $this->beginExclusiveLock();
            try {
                $closedVal = $this->db->query("SELECT setting_value FROM election_settings WHERE setting_key = 'polls_closed'")->fetchColumn();
                if ($closedVal !== '0') {
                    $this->rollbackExclusiveLock($sqliteManual);
                    return false;
                }
                if ($allowed) {
                    if ($effectiveTenant->isAgmMode()) {
                        $stmt = $this->db->prepare("
                            UPDATE voters
                            SET early_vote_allowed = 1,
                                attendance_status = CASE WHEN attendance_status IS NULL OR attendance_status = '' OR attendance_status = 'Pending' THEN 'Apology' ELSE attendance_status END
                            WHERE id = :id AND consumed = 0
                        ");
                    } else {
                        $stmt = $this->db->prepare('UPDATE voters SET early_vote_allowed = 1 WHERE id = :id AND consumed = 0');
                    }
                } else {
                    $stmt = $this->db->prepare('UPDATE voters SET early_vote_allowed = 0 WHERE id = :id AND consumed = 0');
                }
                $stmt->execute([':id' => $voterId]);
                if ($stmt->rowCount() < 1) {
                    $this->rollbackExclusiveLock($sqliteManual);
                    return false;
                }
                $auditStmt = $this->db->prepare('INSERT INTO audit_log (action, details, created_at) VALUES (:action, :details, :at)');
                $auditStmt->execute([
                    ':action'  => $allowed ? 'EARLY_VOTE_GRANTED' : 'EARLY_VOTE_REVOKED',
                    ':details' => json_encode(['voter_id' => $voterId, 'early_vote_allowed' => $allowed ? 1 : 0]),
                    ':at'      => date('Y-m-d H:i:s'),
                ]);
                $this->commitExclusiveLock($sqliteManual);
                return true;
            } catch (\Throwable $e) {
                $this->rollbackExclusiveLock($sqliteManual);
                return false;
            }
        };

        if (!$this->tenant->isDemo) {
            return (bool)TenantManager::withTenantSharedLock($this->tenant->tenantId, $doToggle);
        }
        return $doToggle();
    }

    public function isPollsClosed(): bool {
        try {
            $val = $this->db->query("SELECT setting_value FROM election_settings WHERE setting_key = 'polls_closed'")->fetchColumn();
            return $val !== '0';
        } catch (\Throwable $e) {
            return true; // Fail closed
        }
    }

    public function isPollsFormallyClosed(): bool {
        try {
            return $this->db->query("SELECT setting_value FROM election_settings WHERE setting_key = 'polls_closed'")->fetchColumn() === '1';
        } catch (\Throwable $e) {
            return false; // Fail sealed
        }
    }

    public function getPollsClosedAt(): string {
        try {
            $row = $this->db->query("SELECT setting_value, updated_at FROM election_settings WHERE setting_key = 'polls_closed' LIMIT 1")->fetch(PDO::FETCH_ASSOC);
            if ($row && (string)$row['setting_value'] === '1') {
                return (string)($row['updated_at'] ?? '');
            }
            return '';
        } catch (\Throwable $e) {
            return '';
        }
    }

    public function isResultsPublished(): bool {
        if (!$this->isPollsFormallyClosed()) {
            return false;
        }
        try {
            return $this->db->query("SELECT setting_value FROM election_settings WHERE setting_key = 'results_published'")->fetchColumn() === '1';
        } catch (\Throwable $e) {
            return false;
        }
    }

    public function getPublicReportMode(): string {
        try {
            $val = $this->db->query("SELECT setting_value FROM election_settings WHERE setting_key = 'public_report_mode'")->fetchColumn();
            if (is_string($val) && in_array($val, TenantConfig::PUBLIC_REPORT_MODES, true)) {
                return $val;
            }
        } catch (\Throwable $ignored) {
        }
        return $this->tenant->publicReportMode;
    }

    /**
     * Atomically read formal poll closure, publication status, and public visibility mode in one snapshot.
     * Fails closed (unpublished, winners_only) if the policy cannot be read.
     *
     * @return array{polls_closed: bool, results_published: bool, public_report_mode: string, ok: bool}
     */
    public function getPublicationSnapshot(): array {
        try {
            $rows = $this->db->query("
                SELECT setting_key, setting_value
                FROM election_settings
                WHERE setting_key IN ('polls_closed', 'results_published', 'public_report_mode')
            ")->fetchAll(PDO::FETCH_KEY_PAIR);
            if (!is_array($rows)) {
                return ['polls_closed' => false, 'results_published' => false, 'public_report_mode' => 'winners_only', 'ok' => false];
            }
            $closed = (($rows['polls_closed'] ?? '') === '1');
            $published = $closed && (($rows['results_published'] ?? '') === '1');
            $rawMode = isset($rows['public_report_mode']) && is_string($rows['public_report_mode']) ? $rows['public_report_mode'] : '';
            $mode = in_array($rawMode, TenantConfig::PUBLIC_REPORT_MODES, true) ? $rawMode : $this->tenant->publicReportMode;
            return [
                'polls_closed'       => $closed,
                'results_published'  => $published,
                'public_report_mode' => $mode,
                'ok'                 => true,
            ];
        } catch (\Throwable $e) {
            return ['polls_closed' => false, 'results_published' => false, 'public_report_mode' => 'winners_only', 'ok' => false];
        }
    }

    public function setResultsPublished(bool $published, ?string $publicMode = null): bool {
        $sqliteManual = $this->beginExclusiveLock();
        try {
            $closedVal = $this->db->query("SELECT setting_value FROM election_settings WHERE setting_key = 'polls_closed'")->fetchColumn();
            if ($published && $closedVal !== '1') {
                $this->rollbackExclusiveLock($sqliteManual);
                throw new ElectionRuleException('Results cannot be published to members until polls are formally closed.');
            }
            $now = date('Y-m-d H:i:s');
            $val = $published ? '1' : '0';

            // Always update public_report_mode BEFORE flipping results_published=1 inside the same transaction
            $effectiveMode = $this->getPublicReportMode();
            if ($publicMode !== null && in_array($publicMode, TenantConfig::PUBLIC_REPORT_MODES, true)) {
                $effectiveMode = $publicMode;
                $mExists = $this->db->query("SELECT setting_key FROM election_settings WHERE setting_key = 'public_report_mode'")->fetchColumn();
                if ($mExists) {
                    $mStmt = $this->db->prepare("UPDATE election_settings SET setting_value = :val, updated_at = :at WHERE setting_key = 'public_report_mode'");
                } else {
                    $mStmt = $this->db->prepare("INSERT INTO election_settings (setting_key, setting_value, updated_at) VALUES ('public_report_mode', :val, :at)");
                }
                $mStmt->execute([':val' => $effectiveMode, ':at' => $now]);
            }

            $exists = $this->db->query("SELECT setting_key FROM election_settings WHERE setting_key = 'results_published'")->fetchColumn();
            if ($exists) {
                $stmt = $this->db->prepare("UPDATE election_settings SET setting_value = :val, updated_at = :at WHERE setting_key = 'results_published'");
            } else {
                $stmt = $this->db->prepare("INSERT INTO election_settings (setting_key, setting_value, updated_at) VALUES ('results_published', :val, :at)");
            }
            $stmt->execute([':val' => $val, ':at' => $now]);

            $auditStmt = $this->db->prepare('INSERT INTO audit_log (action, details, created_at) VALUES (:action, :details, :at)');
            $auditStmt->execute([
                ':action'  => $published ? 'RESULTS_PUBLISHED' : 'RESULTS_UNPUBLISHED',
                ':details' => json_encode(['results_published' => $published, 'public_report_mode' => $effectiveMode]),
                ':at'      => $now,
            ]);

            $this->commitExclusiveLock($sqliteManual);
            return true;
        } catch (\Throwable $e) {
            $this->rollbackExclusiveLock($sqliteManual);
            throw $e;
        }
    }

    /**
     * Return chronological operational audit log entries (strictly anonymized; zero voter-to-ballot linkage).
     * Pass $limit = null (or <= 0) for the complete unbounded ledger.
     *
     * @return array<int, array{id: int, action: string, details: string, created_at: string}>
     */
    public function getAuditLogEntries(?int $limit = null): array {
        try {
            if ($limit === null || $limit <= 0) {
                return $this->db->query('SELECT id, action, details, created_at FROM audit_log ORDER BY id ASC')->fetchAll(PDO::FETCH_ASSOC) ?: [];
            }
            $limit = max(1, min(10000, $limit));
            $stmt = $this->db->prepare('SELECT id, action, details, created_at FROM audit_log ORDER BY id ASC LIMIT :lim');
            $stmt->bindValue(':lim', $limit, PDO::PARAM_INT);
            $stmt->execute();
            return $stmt->fetchAll(PDO::FETCH_ASSOC) ?: [];
        } catch (\Throwable $e) {
            return [];
        }
    }

    public function getAuditLogTotalCount(): int {
        try {
            return (int)$this->db->query('SELECT COUNT(*) FROM audit_log')->fetchColumn();
        } catch (\Throwable $e) {
            return 0;
        }
    }

    /**
     * Execute a read-only callback inside a single consistent SQLite read snapshot transaction
     * so publication gates and report tallies always observe the exact same database state.
     */
    public function runInReadSnapshot(callable $callback): mixed {
        $driver = $this->db->getAttribute(PDO::ATTR_DRIVER_NAME);
        $started = false;
        if ($driver === 'sqlite') {
            $this->db->exec('BEGIN DEFERRED');
            $started = true;
        } elseif (!$this->db->inTransaction()) {
            $this->db->beginTransaction();
            $started = true;
        }
        try {
            $result = $callback();
            if ($started) {
                if ($driver === 'sqlite') {
                    $this->db->exec('COMMIT');
                } elseif ($this->db->inTransaction()) {
                    $this->db->commit();
                }
            }
            return $result;
        } catch (\Throwable $e) {
            if ($started) {
                try {
                    if ($driver === 'sqlite') {
                        $this->db->exec('ROLLBACK');
                    } elseif ($this->db->inTransaction()) {
                        $this->db->rollBack();
                    }
                } catch (\Throwable $ignored) {
                }
            }
            throw $e;
        }
    }

    /**
     * Return aggregate email dispatch statistics (zero PII / zero recipient addresses or access codes).
     *
     * @return array{total: int, sent: int, simulated: int, in_flight: int, failed: int, first_at: string, last_at: string}
     */
    public function getDispatchSummaryStats(): array {
        $empty = ['total' => 0, 'sent' => 0, 'simulated' => 0, 'in_flight' => 0, 'failed' => 0, 'first_at' => '', 'last_at' => ''];
        try {
            $this->ensureDispatchLogTable();
            $row = $this->db->query("
                SELECT
                    COUNT(*) AS total,
                    SUM(CASE WHEN status = 'sent' THEN 1 ELSE 0 END) AS sent_cnt,
                    SUM(CASE WHEN status = 'simulated' THEN 1 ELSE 0 END) AS sim_cnt,
                    SUM(CASE WHEN status = 'sending' THEN 1 ELSE 0 END) AS in_flight_cnt,
                    SUM(CASE WHEN status NOT IN ('sent', 'simulated', 'sending') THEN 1 ELSE 0 END) AS fail_cnt,
                    MIN(dispatched_at) AS first_at,
                    MAX(dispatched_at) AS last_at
                FROM dispatch_log
            ")->fetch(PDO::FETCH_ASSOC);
            if (!$row) {
                return $empty;
            }
            return [
                'total'     => (int)($row['total'] ?? 0),
                'sent'      => (int)($row['sent_cnt'] ?? 0),
                'simulated' => (int)($row['sim_cnt'] ?? 0),
                'in_flight' => (int)($row['in_flight_cnt'] ?? 0),
                'failed'    => (int)($row['fail_cnt'] ?? 0),
                'first_at'  => (string)($row['first_at'] ?? ''),
                'last_at'   => (string)($row['last_at'] ?? ''),
            ];
        } catch (\Throwable $e) {
            return $empty;
        }
    }

    /**
     * Return aggregate ballot receipt integrity statistics (date-only buckets, zero voter identity linkage).
     * Includes all-abstention ballots persisted in the ballots header table.
     *
     * @return array{distinct_ballots: int, total_vote_rows: int, distinct_cast_dates: array<int, string>}
     */
    public function getBallotIntegrityStats(): array {
        try {
            $ballotCount = (int)$this->db->query('SELECT COUNT(*) FROM ballots')->fetchColumn();
            $row = $this->db->query('SELECT COUNT(DISTINCT ballot_id) AS b_cnt, COUNT(*) AS r_cnt FROM votes')->fetch(PDO::FETCH_ASSOC);
            $distinctBallots = max($ballotCount, (int)($row['b_cnt'] ?? 0));
            $dates = $this->db->query('SELECT DISTINCT cast_date FROM ballots UNION SELECT DISTINCT cast_date FROM votes ORDER BY 1 ASC')->fetchAll(PDO::FETCH_COLUMN) ?: [];
            return [
                'distinct_ballots'    => $distinctBallots,
                'total_vote_rows'     => (int)($row['r_cnt'] ?? 0),
                'distinct_cast_dates' => array_values(array_map('strval', $dates)),
            ];
        } catch (\Throwable $e) {
            return ['distinct_ballots' => 0, 'total_vote_rows' => 0, 'distinct_cast_dates' => []];
        }
    }

    public function getVerifiedMeetingQuorum(int $requiredCount = 0): ?array {
        $q = $this->tenant->verifiedMeetingQuorum;
        if (!is_array($q)) {
            return null;
        }
        $totalCount = (int)($q['total_count'] ?? 0);
        $configuredRequired = (int)($q['quorum_required'] ?? 0);
        $effectiveRequired = max($requiredCount, $configuredRequired);
        if (!empty($q['quorum_met']) && $effectiveRequired > 0 && $totalCount >= $effectiveRequired) {
            return $q;
        }
        return null;
    }

    /**
     * Return the immutable quorum record captured inside the poll-closure transaction, if present.
     *
     * @return array<string, mixed>|null
     */
    public function getCertifiedQuorumSnapshot(): ?array {
        try {
            $raw = $this->db->query("SELECT setting_value FROM election_settings WHERE setting_key = 'certified_quorum_snapshot'")->fetchColumn();
            if (!is_string($raw) || trim($raw) === '') {
                return null;
            }
            $decoded = json_decode($raw, true);
            return is_array($decoded) ? $decoded : null;
        } catch (\Throwable $e) {
            return null;
        }
    }

    public function setPollsClosed(bool $closed, bool $enforceGuards = true, bool $bypassGuards = false): bool {
        $isProdStrict = (!$this->tenant->isDemo && EE_APP_ENV === 'production' && !defined('EE_TESTING'));
        if (!$closed && $isProdStrict) {
            throw new ElectionRuleException('Production poll closure is final and cannot be reopened.');
        }

        $doUpdate = function () use ($closed, $enforceGuards, $bypassGuards): bool {
            // Reload fresh TenantConfig inside the tenant lock so guards never evaluate superseded quorum/tally rules
            $effectiveTenant = (!$this->tenant->isDemo)
                ? (TenantManager::loadTenant($this->tenant->tenantId) ?? $this->tenant)
                : $this->tenant;

            $sqliteManual = $this->beginExclusiveLock();
            try {
                // Idempotency guard: if polls are already in the requested state, do not overwrite
                // certified_quorum_snapshot, closure timestamps, or emit duplicate audit rows (#169 R7-B3).
                $currentClosedVal = $this->db->query("SELECT setting_value FROM election_settings WHERE setting_key = 'polls_closed'")->fetchColumn();
                $targetVal = $closed ? '1' : '0';
                if ($currentClosedVal === $targetVal) {
                    $this->commitExclusiveLock($sqliteManual);
                    return true;
                }

                $verifiedQuorum = null;
                if ($closed && $enforceGuards && !$bypassGuards && !$effectiveTenant->isDemo) {
                    if ($effectiveTenant->tallyRevealDelaySeconds > 0 && time() < $effectiveTenant->tallyRevealTimestamp) {
                        throw new ElectionRuleException(
                            'Polls cannot be closed before ' . $effectiveTenant->tallyRevealLabel() . '.'
                        );
                    }
                    if ($effectiveTenant->quorumEnabled) {
                        $totalVoters = (int)$this->db->query('SELECT COUNT(*) FROM voters WHERE voting_eligible = 1')->fetchColumn();
                        $requiredCount = $effectiveTenant->quorumRequired($totalVoters);
                        $ballotsCast = (int)$this->db->query('SELECT COUNT(*) FROM voters WHERE voting_eligible = 1 AND consumed = 1')->fetchColumn();
                        if ($effectiveTenant->isStandaloneMode()) {
                            $quorumSatisfied = ($requiredCount > 0) && ($ballotsCast >= $requiredCount);
                            if (!$quorumSatisfied) {
                                throw new ElectionRuleException(sprintf(
                                    'Polls cannot be closed until turnout quorum is met (%d of %d ballots cast).',
                                    $ballotsCast,
                                    $requiredCount
                                ));
                            }
                        } else {
                            $deliberativeCount = (int)$this->db->query("SELECT COUNT(*) FROM voters WHERE voting_eligible = 1 AND attendance_status IN ('Present', 'Proxy')")->fetchColumn();
                            $q = $effectiveTenant->verifiedMeetingQuorum;
                            if (is_array($q) && !empty($q['quorum_met'])) {
                                $effReq = max($requiredCount, (int)($q['quorum_required'] ?? 0));
                                if ($effReq > 0 && (int)($q['total_count'] ?? 0) >= $effReq) {
                                    $verifiedQuorum = $q;
                                }
                            }
                            $quorumSatisfied = ($requiredCount > 0) && (
                                $ballotsCast >= $requiredCount ||
                                $deliberativeCount >= $requiredCount ||
                                $verifiedQuorum !== null
                            );
                            if (!$quorumSatisfied) {
                                throw new ElectionRuleException(sprintf(
                                    'Polls cannot be closed until quorum is met (%d of %d ballots cast; %d of %d deliberative attendance).',
                                    $ballotsCast,
                                    $requiredCount,
                                    $deliberativeCount,
                                    $requiredCount
                                ));
                            }
                        }
                    }
                }

                $val = $closed ? '1' : '0';
                $now = date('Y-m-d H:i:s');

                // Mechanical Accounting Invariant Judge (#210): refuse poll closure if any ledger invariant fails
                $invariantReport = null;
                if ($closed) {
                    $invariantReport = $this->verifyElectionInvariants($effectiveTenant, true);
                    if (empty($invariantReport['ok'])) {
                        $failures = is_array($invariantReport['failures'] ?? null) ? $invariantReport['failures'] : ['Unknown invariant violation'];
                        $this->rollbackExclusiveLock($sqliteManual);
                        try {
                            $failAudit = $this->db->prepare('INSERT INTO audit_log (action, details, created_at) VALUES (:action, :details, :at)');
                            $failAudit->execute([
                                ':action'  => 'INVARIANTS_FAILED',
                                ':details' => json_encode(['failures' => $failures]),
                                ':at'      => $now,
                            ]);
                        } catch (\Throwable $ignored) {
                        }
                        throw new ElectionRuleException('Poll closure blocked: election accounting invariants failed (' . implode('; ', $failures) . ').');
                    }
                }

                // Persist an immutable certified quorum snapshot inside the closure transaction so post-closure
                // HTML/PDF reports never drift even if roster metadata is later inspected or touched.
                $certifiedQuorumJson = null;
                if ($closed) {
                    $cTotalVoters = (int)$this->db->query('SELECT COUNT(*) FROM voters WHERE voting_eligible = 1')->fetchColumn();
                    $cReqCount = $effectiveTenant->quorumRequired($cTotalVoters);
                    $cBallotsCast = (int)$this->db->query('SELECT COUNT(*) FROM voters WHERE voting_eligible = 1 AND consumed = 1')->fetchColumn();
                    $cDelibCount = $effectiveTenant->isAgmMode()
                        ? (int)$this->db->query("SELECT COUNT(*) FROM voters WHERE voting_eligible = 1 AND attendance_status IN ('Present', 'Proxy')")->fetchColumn()
                        : 0;
                    $cVerified = null;
                    if ($effectiveTenant->isAgmMode()) {
                        $cq = $effectiveTenant->verifiedMeetingQuorum;
                        if (is_array($cq) && !empty($cq['quorum_met'])) {
                            $cEffReq = max($cReqCount, (int)($cq['quorum_required'] ?? 0));
                            if ($cEffReq > 0 && (int)($cq['total_count'] ?? 0) >= $cEffReq) {
                                $cVerified = $cq;
                            }
                        }
                    }
                    $cQuorumCount = $effectiveTenant->isAgmMode() ? max($cDelibCount, $cBallotsCast) : $cBallotsCast;
                    $cQuorumBasis = $effectiveTenant->isAgmMode() ? 'Deliberative attendance / ballots cast' : 'Ballots cast';
                    if ($cVerified !== null) {
                        $cQuorumCount = max($cQuorumCount, (int)($cVerified['total_count'] ?? 0));
                        $cQuorumBasis = 'Verified meeting quorum';
                    }
                    $cQuorumMet = !$effectiveTenant->quorumEnabled || ($cTotalVoters > 0 && $cReqCount > 0 && (
                        $effectiveTenant->isAgmMode()
                            ? ($cDelibCount >= $cReqCount || $cBallotsCast >= $cReqCount || $cVerified !== null)
                            : ($cBallotsCast >= $cReqCount)
                    ));
                    $certifiedQuorumJson = json_encode([
                        'total_voters'       => $cTotalVoters,
                        'quorum_enabled'     => $effectiveTenant->quorumEnabled,
                        'threshold_pct'      => $effectiveTenant->quorumThresholdPercent,
                        'required_count'     => $cReqCount,
                        'quorum_count'       => $cQuorumCount,
                        'quorum_basis'       => $cQuorumBasis,
                        'deliberative_count' => $cDelibCount,
                        'ballots_cast'       => $cBallotsCast,
                        'is_quorum_met'      => $cQuorumMet,
                        'verified_quorum'    => $cVerified,
                        'closed_at'          => $now,
                    ]);
                }

                $exists = $this->db->query("SELECT setting_key FROM election_settings WHERE setting_key = 'polls_closed'")->fetchColumn();
                if ($exists) {
                    $stmt = $this->db->prepare("UPDATE election_settings SET setting_value = :val, updated_at = :at WHERE setting_key = 'polls_closed'");
                } else {
                    $stmt = $this->db->prepare("INSERT INTO election_settings (setting_key, setting_value, updated_at) VALUES ('polls_closed', :val, :at)");
                }
                $stmt->execute([':val' => $val, ':at' => $now]);

                $sealSummary = null;
                if ($closed && is_string($certifiedQuorumJson)) {
                    $qExists = $this->db->query("SELECT setting_key FROM election_settings WHERE setting_key = 'certified_quorum_snapshot'")->fetchColumn();
                    if ($qExists) {
                        $qStmt = $this->db->prepare("UPDATE election_settings SET setting_value = :val, updated_at = :at WHERE setting_key = 'certified_quorum_snapshot'");
                    } else {
                        $qStmt = $this->db->prepare("INSERT INTO election_settings (setting_key, setting_value, updated_at) VALUES ('certified_quorum_snapshot', :val, :at)");
                    }
                    $qStmt->execute([':val' => $certifiedQuorumJson, ':at' => $now]);

                    // Build & sign cryptographic tally certificate (#206) inside the closure transaction
                    $sealBundle = $this->buildSignedClosureSeal($effectiveTenant, $now, $invariantReport);
                    $sealJson = json_encode($sealBundle, JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES);
                    if (is_string($sealJson)) {
                        $sExists = $this->db->query("SELECT setting_key FROM election_settings WHERE setting_key = 'certified_crypto_seal'")->fetchColumn();
                        if ($sExists) {
                            $sStmt = $this->db->prepare("UPDATE election_settings SET setting_value = :val, updated_at = :at WHERE setting_key = 'certified_crypto_seal'");
                        } else {
                            $sStmt = $this->db->prepare("INSERT INTO election_settings (setting_key, setting_value, updated_at) VALUES ('certified_crypto_seal', :val, :at)");
                        }
                        $sStmt->execute([':val' => $sealJson, ':at' => $now]);
                        $sealSummary = [
                            'merkle_root'     => $sealBundle['payload']['merkle_root'] ?? '',
                            'chain_tip'       => $sealBundle['payload']['chain_tip'] ?? '',
                            'algorithm'       => $sealBundle['algorithm'] ?? '',
                            'key_fingerprint' => $sealBundle['key_fingerprint'] ?? '',
                        ];
                    }
                }
                if (!$closed) {
                    $unpub = $this->db->prepare("UPDATE election_settings SET setting_value = '0', updated_at = :at WHERE setting_key = 'results_published'");
                    $unpub->execute([':at' => $now]);
                    $this->db->exec("DELETE FROM election_settings WHERE setting_key = 'certified_quorum_snapshot'");
                    $this->db->exec("DELETE FROM election_settings WHERE setting_key = 'certified_crypto_seal'");
                }

                $auditStmt = $this->db->prepare('INSERT INTO audit_log (action, details, created_at) VALUES (:action, :details, :at)');
                if ($closed && is_array($invariantReport)) {
                    $auditStmt->execute([
                        ':action'  => 'INVARIANTS_VERIFIED',
                        ':details' => json_encode([
                            'checks_passed' => count($invariantReport['checks'] ?? []),
                            'merkle_root'   => $sealSummary['merkle_root'] ?? '',
                        ]),
                        ':at'      => $now,
                    ]);
                }
                $auditStmt->execute([
                    ':action'  => $closed ? 'POLLS_CLOSED' : 'POLLS_REOPENED',
                    ':details' => json_encode([
                        'polls_closed'    => $closed,
                        'verified_quorum' => $verifiedQuorum,
                        'crypto_seal'     => $sealSummary,
                    ]),
                    ':at'      => $now,
                ]);
                $this->commitExclusiveLock($sqliteManual);
                return true;
            } catch (\Throwable $e) {
                $this->rollbackExclusiveLock($sqliteManual);
                if ($e instanceof ElectionRuleException) {
                    throw $e;
                }
                error_log('setPollsClosed error: ' . $e->getMessage());
                return false;
            }
        };

        // Serialize formal poll closure against locked nomination window / profile mutations
        if (!$this->tenant->isDemo) {
            return (bool)TenantManager::withTenantLock($this->tenant->tenantId, $doUpdate);
        }
        return $doUpdate();
    }

    // ---- Per-Position Cutoff Tie-Break Run-Off Engine ----

    private function hydrateRunoffRow(?array $row): ?array {
        if (!$row) {
            return null;
        }
        $candidates = json_decode((string)($row['candidates_json'] ?? '[]'), true);
        if (!is_array($candidates)) {
            $candidates = [];
        }
        $posId = (string)($row['position_id'] ?? 'default');
        $pos = $this->tenant->getPosition($posId);
        return [
            'id'             => (int)$row['id'],
            'round_number'   => (int)$row['round_number'],
            'position_id'    => $posId,
            'position_title' => $pos ? $pos['title'] : $posId,
            'status'         => (string)$row['status'],
            'seats_to_fill'  => (int)$row['seats_to_fill'],
            'candidates'     => array_values(array_filter(array_map('strval', $candidates))),
            'opened_at'      => (string)$row['opened_at'],
            'closed_at'      => $row['closed_at'] !== null ? (string)$row['closed_at'] : null,
        ];
    }

    public function getAllRunoffRounds(): array {
        $rows = $this->db->query('SELECT * FROM runoff_rounds ORDER BY round_number ASC')->fetchAll(PDO::FETCH_ASSOC);
        return array_values(array_filter(array_map([$this, 'hydrateRunoffRow'], $rows)));
    }

    public function getActiveRunoffRound(): ?array {
        $row = $this->db->query("SELECT * FROM runoff_rounds WHERE status = 'open' ORDER BY round_number DESC LIMIT 1")->fetch(PDO::FETCH_ASSOC);
        return $this->hydrateRunoffRow($row ?: null);
    }

    public function getRunoffRoundByNumber(int $roundNumber): ?array {
        if ($roundNumber <= 0) {
            return null;
        }
        $stmt = $this->db->prepare('SELECT * FROM runoff_rounds WHERE round_number = :num LIMIT 1');
        $stmt->execute([':num' => $roundNumber]);
        return $this->hydrateRunoffRow($stmt->fetch(PDO::FETCH_ASSOC) ?: null);
    }

    public function hasVoterConsumedRunoff(int $roundId, int $voterId): bool {
        if ($roundId <= 0 || $voterId <= 0) {
            return false;
        }
        $stmt = $this->db->prepare('SELECT 1 FROM runoff_ballot_consumption WHERE round_id = :rid AND voter_id = :vid LIMIT 1');
        $stmt->execute([':rid' => $roundId, ':vid' => $voterId]);
        return $stmt->fetchColumn() !== false;
    }

    /**
     * Detect unresolved cutoff ties across all positions (supports chained run-offs per position).
     * @return array<string, array<string, mixed>>
     */
    public function getPendingCutoffTies(): array {
        if (!$this->tenant->enableRunoffs || !$this->isPollsFormallyClosed()) {
            return [];
        }
        if ($this->getActiveRunoffRound() !== null) {
            return [];
        }

        $primary = $this->getResults();
        $maxRound = (int)$this->db->query('SELECT COALESCE(MAX(round_number), 0) FROM runoff_rounds')->fetchColumn();
        $pending = [];

        foreach ($this->tenant->positions as $pos) {
            $posId = $pos['id'];
            // Skip void rounds AND any legacy/all-abstention closed rounds with zero decisive candidate votes
            // so unresolved ties remain re-launchable (#185 D-04, #169 R7-B6).
            $stmt = $this->db->prepare("SELECT * FROM runoff_rounds WHERE position_id = :pid AND status != 'void' ORDER BY round_number DESC");
            $stmt->execute([':pid' => $posId]);
            $candidateRounds = $stmt->fetchAll(PDO::FETCH_ASSOC);
            $latestPosRunoff = null;
            $latestRes = null;
            foreach ($candidateRounds as $rRow) {
                $hydrated = $this->hydrateRunoffRow($rRow);
                if ($hydrated === null) {
                    continue;
                }
                $voteChk = $this->db->prepare('SELECT COUNT(*) FROM runoff_votes WHERE round_id = :rid');
                $voteChk->execute([':rid' => $hydrated['id']]);
                if ((int)$voteChk->fetchColumn() <= 0) {
                    continue;
                }
                $latestPosRunoff = $hydrated;
                $latestRes = $this->getRunoffResults($hydrated['id']);
                break;
            }

            if ($latestPosRunoff !== null && $latestRes !== null) {
                $classified = self::classifyCutoffSeats($latestRes['tallies'], $latestPosRunoff['seats_to_fill']);
                $seatsPool = $latestPosRunoff['seats_to_fill'];
                $source = 'runoff';
            } else {
                $classified = $primary['positions'][$posId]['classified'] ?? ['has_cutoff_tie' => false, 'rows' => [], 'cutoff_tally' => 0];
                $seatsPool = (int)$pos['seats'];
                $source = 'primary';
            }

            if (empty($classified['has_cutoff_tie'])) {
                continue;
            }

            $electedCount = 0;
            $tiedNames = [];
            foreach ($classified['rows'] as $row) {
                if ($row['seat_status'] === 'elected') {
                    $electedCount++;
                } elseif ($row['seat_status'] === 'tied_cutoff') {
                    $tiedNames[] = $row['name'];
                }
            }
            $seatsRemaining = $seatsPool - $electedCount;
            if ($seatsRemaining <= 0 || count($tiedNames) <= $seatsRemaining) {
                continue;
            }

            $pending[$posId] = [
                'position_id'       => $posId,
                'position_title'    => $pos['title'],
                'source'            => $source,
                'next_round_number' => $maxRound + 1,
                'seats_to_fill'     => $seatsRemaining,
                'cutoff_tally'      => $classified['cutoff_tally'],
                'tied_candidates'   => $tiedNames,
            ];
        }

        return $pending;
    }

    public function launchRunoffFromTie(?string $positionId = null): array {
        $sqliteManual = $this->beginExclusiveLock();
        try {
            $closedVal = $this->db->query("SELECT setting_value FROM election_settings WHERE setting_key = 'polls_closed'")->fetchColumn();
            if ($closedVal !== '1') {
                throw new ElectionRuleException('Primary polls must be formally closed before launching a tie-break run-off.');
            }
            $openCount = (int)$this->db->query("SELECT COUNT(*) FROM runoff_rounds WHERE status = 'open'")->fetchColumn();
            if ($openCount > 0) {
                throw new ElectionRuleException('A tie-break run-off round is already open. Close the active round first.');
            }

            $pendingTies = $this->getPendingCutoffTies();
            if (empty($pendingTies)) {
                throw new ElectionRuleException('No unresolved cutoff tie exists to launch a tie-break run-off.');
            }

            if ($positionId === null || $positionId === '') {
                $targetTie = reset($pendingTies);
            } elseif (isset($pendingTies[$positionId])) {
                $targetTie = $pendingTies[$positionId];
            } else {
                throw new ElectionRuleException('Selected position does not have an unresolved cutoff tie.');
            }

            $now = date('Y-m-d H:i:s');
            $stmt = $this->db->prepare("
                INSERT INTO runoff_rounds (round_number, position_id, status, seats_to_fill, candidates_json, opened_at)
                VALUES (:num, :pid, 'open', :seats, :cands, :opened_at)
            ");
            $stmt->execute([
                ':num'       => $targetTie['next_round_number'],
                ':pid'       => $targetTie['position_id'],
                ':seats'     => $targetTie['seats_to_fill'],
                ':cands'     => json_encode($targetTie['tied_candidates']),
                ':opened_at' => $now,
            ]);
            $newId = (int)$this->db->lastInsertId();

            $auditStmt = $this->db->prepare('INSERT INTO audit_log (action, details, created_at) VALUES (:action, :details, :at)');
            $auditStmt->execute([
                ':action'  => 'RUNOFF_OPENED',
                ':details' => json_encode($targetTie),
                ':at'      => $now,
            ]);

            $this->commitExclusiveLock($sqliteManual);
            return [
                'id'             => $newId,
                'round_number'   => $targetTie['next_round_number'],
                'position_id'    => $targetTie['position_id'],
                'position_title' => $targetTie['position_title'],
                'status'         => 'open',
                'seats_to_fill'  => $targetTie['seats_to_fill'],
                'candidates'     => $targetTie['tied_candidates'],
                'opened_at'      => $now,
                'closed_at'      => null,
            ];
        } catch (\Throwable $e) {
            $this->rollbackExclusiveLock($sqliteManual);
            if ($e instanceof ElectionRuleException) {
                throw $e;
            }
            throw new ElectionRuleException('Unable to launch tie-break run-off poll right now.');
        }
    }

    public function castRunoffBallot(string $token, array $selectedCandidates, ?int $expectedRoundId = null, bool $abstain = false): array {
        $clean = self::cleanToken($token);
        if ($clean === '') {
            throw new ElectionRuleException('Voter access token is required.');
        }

        $normalized = [];
        foreach ($selectedCandidates as $rawCand) {
            if (!is_string($rawCand)) {
                throw new ElectionRuleException('Invalid candidate selection format.');
            }
            $trimmed = trim($rawCand);
            if ($trimmed !== '') {
                $normalized[] = $trimmed;
            }
        }
        $count = count($normalized);
        $unique = array_values(array_unique($normalized));
        if ($abstain) {
            if ($count > 0) {
                throw new ElectionRuleException('You cannot select both Abstain and a candidate in the tie-break run-off. Please choose either candidate(s) or Abstain.');
            }
        } elseif ($count < 1) {
            throw new ElectionRuleException('Please select at least 1 candidate (or check Abstain) for the tie-break run-off ballot.');
        }
        if (count($unique) !== $count) {
            throw new ElectionRuleException('Duplicate candidate selections are not allowed.');
        }

        if ($this->isDryRunToken($token)) {
            $active = $this->getActiveRunoffRound();
            if ($active === null) {
                throw new ElectionRuleException('No tie-break run-off poll is currently open.');
            }
            if ($expectedRoundId !== null && (int)$active['id'] !== $expectedRoundId) {
                throw new ElectionRuleException('This run-off ballot form is for a different or closed round. Please refresh the portal and try again.');
            }
            if ($count > $active['seats_to_fill']) {
                throw new ElectionRuleException(sprintf('You may select at most %d candidate(s) in this run-off.', $active['seats_to_fill']));
            }
            foreach ($unique as $name) {
                if (!in_array($name, $active['candidates'], true)) {
                    throw new ElectionRuleException("Candidate '{$name}' is not in the current tie-break run-off.");
                }
            }
            return [
                'success'            => true,
                'ballot_id'          => $this->tenant->shortCode . '-TEST-' . strtoupper(bin2hex(random_bytes(6))),
                'timestamp'          => date('Y-m-d H:i:s'),
                'selections_count'   => $count,
                'selections_summary' => [[
                    'position_id'    => (string)($active['position_id'] ?? 'default'),
                    'position_title' => 'Tie-Break Run-Off Round ' . (int)$active['round_number'] . ' — ' . (string)($active['position_title'] ?? 'Run-Off'),
                    'candidates'     => $unique,
                ]],
                'is_test'            => true,
                'is_runoff'          => true,
                'runoff_round'       => $active['round_number'],
            ];
        }

        $tokenHash = $this->hashToken($clean);
        return $this->commitRunoffBallotByHash($tokenHash, $unique, $expectedRoundId);
    }

    public function castRunoffBallotForHash(string $tokenHash, array $selectedCandidates, ?int $expectedRoundId = null, bool $abstain = false): array {
        if (!preg_match('/^[0-9a-f]{64}$/', $tokenHash)) {
            throw new ElectionRuleException('Invalid voter session state. Please re-verify your access code.');
        }
        $cleaned = [];
        foreach ($selectedCandidates as $item) {
            if (!is_string($item)) {
                throw new ElectionRuleException('Invalid candidate selection format.');
            }
            $t = trim($item);
            if ($t !== '') {
                $cleaned[] = $t;
            }
        }
        $count = count($cleaned);
        if ($abstain) {
            if ($count > 0) {
                throw new ElectionRuleException('You cannot select both Abstain and a candidate in the tie-break run-off. Please choose either candidate(s) or Abstain.');
            }
        } elseif ($count < 1) {
            throw new ElectionRuleException('Please select at least one candidate (or check Abstain) in the tie-break run-off.');
        }
        $unique = array_values(array_unique($cleaned));
        if (count($unique) !== $count) {
            throw new ElectionRuleException('Duplicate candidate selections are not allowed.');
        }
        return $this->commitRunoffBallotByHash($tokenHash, $unique, $expectedRoundId);
    }

    private function commitRunoffBallotByHash(string $tokenHash, array $unique, ?int $expectedRoundId = null): array {
        if ($this->tenant->isSandbox()) {
            throw new ElectionRuleException('This organization is in Unpaid Sandbox / Demo mode. Official voting is locked until payment is verified.');
        }
        $count = count($unique);
        $commitFn = function () use ($tokenHash, $unique, $expectedRoundId, $count): array {
            $effectiveTenant = $this->tenant;
            if (!$this->tenant->isDemo && is_file($this->tenant->tenantDir . '/config.json')) {
                $reloaded = TenantManager::loadTenant($this->tenant->tenantId, $this->tenant->baseUrlPath);
                if ($reloaded === null) {
                    throw new ElectionRuleException('This election portal is no longer active.');
                }
                if ($reloaded->isSandbox()) {
                    throw new ElectionRuleException('This organization is in Unpaid Sandbox / Demo mode. Official voting is locked until payment is verified.');
                }
                $effectiveTenant = $reloaded;
            }

            $sqliteManual = $this->beginExclusiveLock();
            try {
                $nowTs = time();
                $consumedBucket = date('Y-m-d H:00:00', $nowTs);
                $castDate = date('Y-m-d', $nowTs);

                if (!$effectiveTenant->isDemo && !$effectiveTenant->isSandbox() && $effectiveTenant->isDesignEditable($nowTs)) {
                    throw new ElectionRuleException('Official run-off voting is locked while this portal is in editable Review Mode.');
                }

                $roundRow = $this->db->query("SELECT * FROM runoff_rounds WHERE status = 'open' ORDER BY round_number DESC LIMIT 1")->fetch(PDO::FETCH_ASSOC);
                $activeRound = $this->hydrateRunoffRow($roundRow ?: null);
                if ($activeRound === null) {
                    throw new ElectionRuleException('No tie-break run-off poll is currently open.');
                }
                if ($expectedRoundId !== null && (int)$activeRound['id'] !== $expectedRoundId) {
                    throw new ElectionRuleException('This run-off ballot form is for a different or closed round. Please refresh the portal and try again.');
                }
                if ($count > $activeRound['seats_to_fill']) {
                    throw new ElectionRuleException(sprintf(
                        'You must select between 1 and %d candidate%s in Run-Off Round %d. You selected %d.',
                        $activeRound['seats_to_fill'],
                        $activeRound['seats_to_fill'] === 1 ? '' : 's',
                        $activeRound['round_number'],
                        $count
                    ));
                }
                foreach ($unique as $name) {
                    if (!in_array($name, $activeRound['candidates'], true)) {
                        throw new ElectionRuleException("Candidate '{$name}' is not on the Run-Off Round {$activeRound['round_number']} ballot.");
                    }
                }

                $vStmt = $this->db->prepare('SELECT id FROM voters WHERE token_hash = :hash AND voting_eligible = 1');
                $vStmt->execute([':hash' => $tokenHash]);
                $voterId = $vStmt->fetchColumn();
                if ($voterId === false) {
                    throw new ElectionRuleException('Invalid or unrecognized voter access code.');
                }
                $voterId = (int)$voterId;

                $dupStmt = $this->db->prepare('SELECT 1 FROM runoff_ballot_consumption WHERE round_id = :rid AND voter_id = :vid LIMIT 1');
                $dupStmt->execute([':rid' => $activeRound['id'], ':vid' => $voterId]);
                if ($dupStmt->fetchColumn() !== false) {
                    throw new ElectionRuleException("Your ballot for Tie-Break Run-Off Round {$activeRound['round_number']} has already been recorded.");
                }

                $insCons = $this->db->prepare('INSERT INTO runoff_ballot_consumption (round_id, voter_id, consumed_at) VALUES (:rid, :vid, :bucket)');
                $insCons->execute([':rid' => $activeRound['id'], ':vid' => $voterId, ':bucket' => $consumedBucket]);

                $ballotId = $effectiveTenant->shortCode . '-R' . $activeRound['round_number'] . '-' . strtoupper(bin2hex(random_bytes(8)));
                // Persist anonymous hash-chained run-off ballot header so abstention ballots also have a verifiable ballot record (#185 D-10, #206)
                $prevRunoffStmt = $this->db->prepare('SELECT chain_seq, ballot_hash FROM runoff_ballots WHERE round_id = :rid ORDER BY chain_seq DESC, ballot_id DESC LIMIT 1');
                $prevRunoffStmt->execute([':rid' => $activeRound['id']]);
                $prevRunoff = $prevRunoffStmt->fetch(PDO::FETCH_ASSOC);
                $rPrevHash = (is_array($prevRunoff) && !empty($prevRunoff['ballot_hash'])) ? (string)$prevRunoff['ballot_hash'] : self::GENESIS_HASH;
                $rChainSeq = is_array($prevRunoff) ? ((int)$prevRunoff['chain_seq'] + 1) : 1;
                $rBallotHash = self::computeRunoffBallotHash($rPrevHash, $rChainSeq, (int)$activeRound['id'], $ballotId, array_values($unique), $castDate);

                $hdrStmt = $this->db->prepare('
                    INSERT INTO runoff_ballots (round_id, ballot_id, cast_date, chain_seq, prev_hash, ballot_hash)
                    VALUES (:rid, :bid, :cdate, :cseq, :phash, :bhash)
                ');
                $hdrStmt->execute([
                    ':rid'   => $activeRound['id'],
                    ':bid'   => $ballotId,
                    ':cdate' => $castDate,
                    ':cseq'  => $rChainSeq,
                    ':phash' => $rPrevHash,
                    ':bhash' => $rBallotHash,
                ]);

                $voteStmt = $this->db->prepare('INSERT INTO runoff_votes (round_id, ballot_id, candidate_name, cast_date) VALUES (:rid, :bid, :cand, :cdate)');
                foreach ($unique as $candName) {
                    $voteStmt->execute([':rid' => $activeRound['id'], ':bid' => $ballotId, ':cand' => $candName, ':cdate' => $castDate]);
                }

                $auditStmt = $this->db->prepare('INSERT INTO audit_log (action, details, created_at) VALUES (:action, :details, :at)');
                $auditStmt->execute([
                    ':action'  => 'RUNOFF_BALLOT_CAST',
                    ':details' => json_encode(['round_number' => $activeRound['round_number'], 'status' => 'recorded']),
                    ':at'      => $castDate . ' 00:00:00',
                ]);

                $this->commitExclusiveLock($sqliteManual);
                return [
                    'success'            => true,
                    'ballot_id'          => $ballotId,
                    'ballot_hash'        => $rBallotHash,
                    'chain_seq'          => $rChainSeq,
                    'timestamp'          => date('Y-m-d H:i:s', $nowTs),
                    'selections_count'   => $count,
                    'selections_summary' => [[
                        'position_id'    => (string)($activeRound['position_id'] ?? 'default'),
                        'position_title' => 'Tie-Break Run-Off Round ' . (int)$activeRound['round_number'] . ' — ' . (string)($activeRound['position_title'] ?? 'Run-Off'),
                        'candidates'     => array_values($unique),
                    ]],
                    'is_runoff'          => true,
                    'runoff_round'       => $activeRound['round_number'],
                ];
            } catch (\Throwable $e) {
                $this->rollbackExclusiveLock($sqliteManual);
                if ($e instanceof ElectionRuleException) {
                    throw $e;
                }
                throw new ElectionRuleException('Unable to record your run-off ballot right now.');
            }
        };

        if (!$this->tenant->isDemo) {
            return TenantManager::withTenantSharedLock($this->tenant->tenantId, $commitFn);
        }
        return $commitFn();
    }

    public function getRunoffResults(int $roundId): array {
        $stmt = $this->db->prepare('SELECT * FROM runoff_rounds WHERE id = :id LIMIT 1');
        $stmt->execute([':id' => $roundId]);
        $round = $this->hydrateRunoffRow($stmt->fetch(PDO::FETCH_ASSOC) ?: null);
        if ($round === null) {
            return ['round' => null, 'total_voters' => 0, 'ballots_cast' => 0, 'turnout_pct' => 0.0, 'tallies' => []];
        }

        $totalVoters = (int)$this->db->query('SELECT COUNT(*) FROM voters WHERE voting_eligible = 1')->fetchColumn();
        $castStmt = $this->db->prepare('SELECT COUNT(*) FROM runoff_ballot_consumption WHERE round_id = :rid');
        $castStmt->execute([':rid' => $roundId]);
        $ballotsCast = (int)$castStmt->fetchColumn();
        $turnoutPct = $totalVoters > 0 ? round(($ballotsCast / $totalVoters) * 100, 1) : 0.0;

        $tallyStmt = $this->db->prepare('SELECT candidate_name, COUNT(*) AS tally FROM runoff_votes WHERE round_id = :rid GROUP BY candidate_name');
        $tallyStmt->execute([':rid' => $roundId]);
        $rawTallies = $tallyStmt->fetchAll(PDO::FETCH_KEY_PAIR);

        $tallies = [];
        foreach ($round['candidates'] as $name) {
            $count = (int)($rawTallies[$name] ?? 0);
            $tallies[] = [
                'name'    => $name,
                'tally'   => $count,
                'percent' => $ballotsCast > 0 ? round(($count / $ballotsCast) * 100, 1) : 0.0,
            ];
        }
        usort($tallies, fn($a, $b) => $b['tally'] <=> $a['tally'] ?: strcmp($a['name'], $b['name']));

        return [
            'round'        => $round,
            'total_voters' => $totalVoters,
            'ballots_cast' => $ballotsCast,
            'turnout_pct'  => $turnoutPct,
            'tallies'      => $tallies,
            'classified'   => self::classifyCutoffSeats($tallies, (int)$round['seats_to_fill']),
        ];
    }

    public function closeRunoffRound(int $roundId): bool {
        $sqliteManual = $this->beginExclusiveLock();
        try {
            $now = date('Y-m-d H:i:s');
            $chkBallots = $this->db->prepare('SELECT COUNT(*) FROM runoff_ballot_consumption WHERE round_id = :id');
            $chkBallots->execute([':id' => $roundId]);
            $ballotsCast = (int)$chkBallots->fetchColumn();
            $chkVotes = $this->db->prepare('SELECT COUNT(*) FROM runoff_votes WHERE round_id = :id');
            $chkVotes->execute([':id' => $roundId]);
            $candidateVotes = (int)$chkVotes->fetchColumn();
            // A run-off closed with zero decisive candidate votes (empty OR all-abstention) is recorded as 'void'
            // so the preceding unresolved tie stays re-launchable while preserving turnout/abstention audit metrics (#185 D-04).
            $targetStatus = $candidateVotes > 0 ? 'closed' : 'void';
            $stmt = $this->db->prepare("UPDATE runoff_rounds SET status = :st, closed_at = :at WHERE id = :id AND status = 'open'");
            $stmt->execute([':st' => $targetStatus, ':at' => $now, ':id' => $roundId]);
            if ($stmt->rowCount() !== 1) {
                $this->rollbackExclusiveLock($sqliteManual);
                throw new ElectionRuleException('Run-off round is not open or does not exist.');
            }
            $auditAction = $targetStatus === 'void'
                ? ($ballotsCast > 0 ? 'RUNOFF_VOIDED_ALL_ABSTAIN' : 'RUNOFF_VOIDED_EMPTY')
                : 'RUNOFF_CLOSED';
            $auditStmt = $this->db->prepare('INSERT INTO audit_log (action, details, created_at) VALUES (:action, :details, :at)');
            $auditStmt->execute([
                ':action'  => $auditAction,
                ':details' => json_encode([
                    'round_id'        => $roundId,
                    'status'          => $targetStatus,
                    'ballots_cast'    => $ballotsCast,
                    'candidate_votes' => $candidateVotes,
                ]),
                ':at'      => $now,
            ]);
            $this->commitExclusiveLock($sqliteManual);
            return true;
        } catch (\Throwable $e) {
            $this->rollbackExclusiveLock($sqliteManual);
            if ($e instanceof ElectionRuleException) {
                throw $e;
            }
            return false;
        }
    }

    /**
     * Reset votes, consumption, run-offs, and attendance — strictly allowed ONLY for demo, preview, or tests.
     */
    public function resetElectionState(bool $allowForDemo = false, bool $forFinalization = false): bool {
        $allowed = (($this->tenant->isDemo || $this->tenant->isSandbox()) && $allowForDemo)
            || ($forFinalization && $this->tenant->isInReviewMode())
            || EE_APP_ENV === 'preview'
            || EE_APP_ENV === 'development'
            || defined('EE_TESTING');
        if (!$allowed) {
            throw new ElectionRuleException('Election reset is strictly prohibited on live production organizations.');
        }

        $sqliteManual = $this->beginExclusiveLock();
        try {
            // Strictly refuse wiping official ballots on a live active tenant (rehearsal must stay in sandbox/practice)
            if (!$this->tenant->isDemo && !$this->tenant->isSandbox() && $this->hasOfficialBallots()) {
                $this->rollbackExclusiveLock($sqliteManual);
                throw new ElectionRuleException('Cannot reset election state because official ballots have already been recorded.');
            }
            $this->db->exec('DELETE FROM ballots');
            $this->db->exec('DELETE FROM votes');
            $this->db->exec('DELETE FROM runoff_votes');
            $this->db->exec('DELETE FROM runoff_ballots');
            $this->db->exec('DELETE FROM runoff_ballot_consumption');
            $this->db->exec('DELETE FROM runoff_rounds');
            $this->db->exec('DELETE FROM audit_log');
            try {
                $this->db->exec('DELETE FROM dispatch_log');
            } catch (\Throwable $ignored) {
            }
            try {
                $this->db->exec('DELETE FROM voter_invites');
            } catch (\Throwable $ignored) {
            }
            $this->db->exec("UPDATE voters SET consumed = 0, consumed_at = NULL, attendance_status = 'Pending', proxy_holder = NULL, checked_in = 0, checked_in_at = NULL, last_seen_at = NULL, early_vote_allowed = 0");
            $now = date('Y-m-d H:i:s');
            $stmt = $this->db->prepare("UPDATE election_settings SET setting_value = '0', updated_at = :at WHERE setting_key = 'polls_closed'");
            $stmt->execute([':at' => $now]);
            $unpubStmt = $this->db->prepare("UPDATE election_settings SET setting_value = '0', updated_at = :at WHERE setting_key = 'results_published'");
            $unpubStmt->execute([':at' => $now]);
            $this->db->exec("DELETE FROM election_settings WHERE setting_key = 'certified_quorum_snapshot'");
            $this->db->exec("DELETE FROM election_settings WHERE setting_key = 'certified_crypto_seal'");
            $this->commitExclusiveLock($sqliteManual);
            return true;
        } catch (\Throwable $e) {
            $this->rollbackExclusiveLock($sqliteManual);
            throw $e;
        }
    }

    private function ensureDispatchLogTable(): void {
        if ($this->tenant->dbType === 'sqlite') {
            $this->db->exec("
                CREATE TABLE IF NOT EXISTS dispatch_log (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    voter_id INTEGER NOT NULL,
                    recipient_email TEXT NOT NULL,
                    channel TEXT NOT NULL DEFAULT 'email',
                    status TEXT NOT NULL DEFAULT 'simulated',
                    transport TEXT NOT NULL DEFAULT 'demo_simulator',
                    dispatched_at TEXT NOT NULL,
                    note TEXT DEFAULT ''
                );
                CREATE INDEX IF NOT EXISTS idx_dispatch_log_voter ON dispatch_log(voter_id, id);
            ");
        }
    }

    public function recordDispatchEvent(int $voterId, string $recipientEmail, string $status, string $transport, string $note = ''): void {
        $this->ensureDispatchLogTable();
        $stmt = $this->db->prepare('
            INSERT INTO dispatch_log (voter_id, recipient_email, channel, status, transport, dispatched_at, note)
            VALUES (:vid, :email, :ch, :st, :tr, :at, :note)
        ');
        $stmt->execute([
            ':vid'   => $voterId,
            ':email' => mb_substr(trim($recipientEmail), 0, 160),
            ':ch'    => 'email',
            ':st'    => mb_substr(trim($status), 0, 32),
            ':tr'    => mb_substr(trim($transport), 0, 40),
            ':at'    => date('Y-m-d H:i:s'),
            ':note'  => mb_substr(trim($note), 0, 240),
        ]);
    }

    /**
     * Atomically claim an email dispatch slot for a voter under exclusive DB lock so concurrent
     * RO sessions cannot send duplicate invitations. Returns claimed dispatch_log.id, or null if skipped.
     */
    public function claimDispatchSlot(int $voterId, string $recipientEmail, string $transport, bool $onlyIfUnsent = true, ?string &$skipReason = null): ?int {
        $skipReason = null;
        $this->ensureDispatchLogTable();
        $sqliteManual = $this->beginExclusiveLock();
        try {
            $latestStmt = $this->db->prepare('SELECT status, dispatched_at FROM dispatch_log WHERE voter_id = :vid ORDER BY id DESC LIMIT 1');
            $latestStmt->execute([':vid' => $voterId]);
            $latest = $latestStmt->fetch(PDO::FETCH_ASSOC);
            if (is_array($latest)) {
                $st = (string)($latest['status'] ?? '');
                if ($st === 'sending') {
                    // Never auto-reclaim an unfinalized in-flight send during bulk retry (prevents post-relay crash duplicates);
                    // single-voter explicit manual resend ($onlyIfUnsent === false) still permits deliberate retry after 600s.
                    $sentTs = strtotime((string)($latest['dispatched_at'] ?? ''));
                    if ($onlyIfUnsent || ($sentTs !== false && (time() - $sentTs) < 600)) {
                        $skipReason = 'sending';
                        $this->commitExclusiveLock($sqliteManual);
                        return null;
                    }
                }
                if ($onlyIfUnsent && $st === 'unknown_delivery') {
                    $skipReason = 'unknown_delivery';
                    $this->commitExclusiveLock($sqliteManual);
                    return null;
                }
                if ($onlyIfUnsent && in_array($st, ['sent', 'simulated'], true)) {
                    $skipReason = 'already_sent';
                    $this->commitExclusiveLock($sqliteManual);
                    return null;
                }
            }
            $ins = $this->db->prepare('
                INSERT INTO dispatch_log (voter_id, recipient_email, channel, status, transport, dispatched_at, note)
                VALUES (:vid, :email, :ch, :st, :tr, :at, :note)
            ');
            $ins->execute([
                ':vid'   => $voterId,
                ':email' => mb_substr(trim($recipientEmail), 0, 160),
                ':ch'    => 'email',
                ':st'    => 'sending',
                ':tr'    => mb_substr(trim($transport), 0, 40),
                ':at'    => date('Y-m-d H:i:s'),
                ':note'  => 'In-flight dispatch claimed',
            ]);
            $slotId = (int)$this->db->lastInsertId();
            $this->commitExclusiveLock($sqliteManual);
            return $slotId;
        } catch (\Throwable $e) {
            $this->rollbackExclusiveLock($sqliteManual);
            throw $e;
        }
    }

    /**
     * Finalize a previously claimed dispatch_log slot after mail transport returns.
     */
    public function finalizeDispatchSlot(int $slotId, string $status, string $transport, string $note = ''): void {
        $this->ensureDispatchLogTable();
        $stmt = $this->db->prepare('
            UPDATE dispatch_log
            SET status = :st, transport = :tr, dispatched_at = :at, note = :note
            WHERE id = :id
        ');
        $stmt->execute([
            ':st'   => mb_substr(trim($status), 0, 32),
            ':tr'   => mb_substr(trim($transport), 0, 40),
            ':at'   => date('Y-m-d H:i:s'),
            ':note' => mb_substr(trim($note), 0, 240),
            ':id'   => $slotId,
        ]);
    }

    /**
     * Return anonymized dispatch events for inclusion in the chronological Operational Audit PDF ledger.
     * Excludes all voter IDs, recipient email addresses, and personal access codes.
     *
     * @return array<int, array{id: int, channel: string, status: string, transport: string, dispatched_at: string}>
     */
    public function getAnonymizedDispatchEvents(): array {
        try {
            $this->ensureDispatchLogTable();
            return $this->db->query('
                SELECT id, channel, status, transport, dispatched_at
                FROM dispatch_log
                ORDER BY id ASC
            ')->fetchAll(PDO::FETCH_ASSOC) ?: [];
        } catch (\Throwable $e) {
            return [];
        }
    }

    /**
     * Return latest dispatch log entry indexed by voter_id.
     * @return array<int, array<string, mixed>>
     */
    public function getLatestDispatchesByVoter(): array {
        $this->ensureDispatchLogTable();
        $rows = $this->db->query('SELECT * FROM dispatch_log ORDER BY id ASC')->fetchAll(PDO::FETCH_ASSOC);
        $byVoter = [];
        foreach ($rows as $r) {
            $byVoter[(int)$r['voter_id']] = $r;
        }
        return $byVoter;
    }

    // ---- Cryptographic Verifiability, Invariants, Pre-Flight & Retention (#202, #206, #209, #210) ----

    /**
     * Deterministic SHA-256 hash chaining a primary ballot to its predecessor.
     *
     * @param array<string, array<int, string>> $selectionsByPos
     */
    public static function computeBallotHash(string $prevHash, int $chainSeq, string $ballotId, array $selectionsByPos, string $castDate): string {
        $canonical = [];
        foreach ($selectionsByPos as $posId => $cands) {
            $list = array_values(array_map('strval', is_array($cands) ? $cands : []));
            sort($list, SORT_STRING);
            if (!empty($list)) {
                $canonical[(string)$posId] = $list;
            }
        }
        ksort($canonical, SORT_STRING);
        $payload = 'v1|primary|' . $chainSeq . '|' . $prevHash . '|' . $ballotId . '|' . $castDate . '|' . json_encode($canonical, JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES);
        return hash('sha256', $payload);
    }

    /**
     * Deterministic SHA-256 hash chaining a run-off ballot to its predecessor in the same round.
     *
     * @param array<int, string> $candidates
     */
    public static function computeRunoffBallotHash(string $prevHash, int $chainSeq, int $roundId, string $ballotId, array $candidates, string $castDate): string {
        $sorted = array_values(array_map('strval', $candidates));
        sort($sorted, SORT_STRING);
        $payload = 'v1|runoff|' . $roundId . '|' . $chainSeq . '|' . $prevHash . '|' . $ballotId . '|' . $castDate . '|' . json_encode($sorted, JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES);
        return hash('sha256', $payload);
    }

    /**
     * Compute a binary SHA-256 Merkle root over an ordered list of leaf hex digests.
     *
     * @param array<int, string> $hashes
     */
    public static function computeMerkleRoot(array $hashes): string {
        $level = [];
        foreach ($hashes as $h) {
            $s = strtolower(trim((string)$h));
            if ($s !== '') {
                $level[] = $s;
            }
        }
        if (empty($level)) {
            return self::GENESIS_HASH;
        }
        while (count($level) > 1) {
            $next = [];
            $n = count($level);
            for ($i = 0; $i < $n; $i += 2) {
                $left = $level[$i];
                $right = ($i + 1 < $n) ? $level[$i + 1] : $left;
                $next[] = hash('sha256', $left . '|' . $right);
            }
            $level = $next;
        }
        return $level[0];
    }

    /**
     * Mechanical Accounting Invariant Judge (#210): verify 6 mathematical & cryptographic invariants
     * across voters, ballots, votes, run-offs, hash chains, and certified snapshots.
     *
     * @return array{ok: bool, checks: array<int, array{id: string, label: string, passed: bool, detail: string}>, failures: array<int, string>, warnings: array<int, string>}
     */
    public function verifyElectionInvariants(?TenantConfig $tenantOverride = null, bool $ignoreClosedSnapshot = false): array {
        $tenant = $tenantOverride ?? $this->tenant;
        $checks = [];
        $failures = [];
        $warnings = [];

        $record = static function (string $id, string $label, bool $passed, string $detail) use (&$checks, &$failures): void {
            $checks[] = ['id' => $id, 'label' => $label, 'passed' => $passed, 'detail' => $detail];
            if (!$passed) {
                $failures[] = $label . ': ' . $detail;
            }
        };

        // 1. Ballot conservation: consumed eligible voters == primary ballot headers
        $consumedVoters = (int)$this->db->query('SELECT COUNT(*) FROM voters WHERE voting_eligible = 1 AND consumed = 1')->fetchColumn();
        $ballotsCount = (int)$this->db->query('SELECT COUNT(*) FROM ballots')->fetchColumn();
        $record(
            'ballot_conservation',
            'Ballot conservation (consumed voters = ballots)',
            $consumedVoters === $ballotsCount,
            sprintf('consumed=%d, ballots=%d', $consumedVoters, $ballotsCount)
        );

        // 2. Zero orphan primary votes
        $orphanVotes = (int)$this->db->query('
            SELECT COUNT(*) FROM votes v
            LEFT JOIN ballots b ON b.ballot_id = v.ballot_id
            WHERE b.ballot_id IS NULL
        ')->fetchColumn();
        $record(
            'no_orphan_votes',
            'Zero orphan primary votes',
            $orphanVotes === 0,
            sprintf('orphans=%d', $orphanVotes)
        );

        // 3. Zero orphan run-off votes & run-off consumption parity
        $orphanRunoffVotes = (int)$this->db->query('
            SELECT COUNT(*) FROM runoff_votes rv
            LEFT JOIN runoff_ballots rb ON rb.round_id = rv.round_id AND rb.ballot_id = rv.ballot_id
            WHERE rb.ballot_id IS NULL
        ')->fetchColumn();
        $runoffConsumed = (int)$this->db->query('SELECT COUNT(*) FROM runoff_ballot_consumption')->fetchColumn();
        $runoffBallotsCount = (int)$this->db->query('SELECT COUNT(*) FROM runoff_ballots')->fetchColumn();
        $record(
            'runoff_integrity',
            'Run-off ballot conservation & zero orphan run-off votes',
            $orphanRunoffVotes === 0 && $runoffConsumed === $runoffBallotsCount,
            sprintf('orphans=%d, consumed=%d, runoff_ballots=%d', $orphanRunoffVotes, $runoffConsumed, $runoffBallotsCount)
        );

        // 4. Per-position vote ceiling: SUM(votes) <= ballots_count * maxSelections and per-ballot <= maxSelections
        $posCeilingOk = true;
        $posCeilingDetail = 'All positions within configured selection ceilings';
        $posLimits = [];
        foreach ($tenant->positions as $pos) {
            $posLimits[(string)$pos['id']] = (int)($pos['maxSelections'] ?? 1);
        }
        $posRows = $this->db->query('SELECT position_id, COUNT(*) AS cnt FROM votes GROUP BY position_id')->fetchAll(PDO::FETCH_ASSOC) ?: [];
        foreach ($posRows as $pr) {
            $pid = (string)$pr['position_id'];
            $cnt = (int)$pr['cnt'];
            if (!array_key_exists($pid, $posLimits)) {
                $posCeilingOk = false;
                $posCeilingDetail = "Unrecognized position_id '{$pid}' found in votes ({$cnt} rows)";
                break;
            }
            $maxAllowed = $ballotsCount * max(1, $posLimits[$pid]);
            if ($cnt > $maxAllowed) {
                $posCeilingOk = false;
                $posCeilingDetail = sprintf("Position '%s' has %d votes exceeding ceiling %d", $pid, $cnt, $maxAllowed);
                break;
            }
        }
        if ($posCeilingOk) {
            $overPerBallot = $this->db->query('SELECT ballot_id, position_id, COUNT(*) AS cnt FROM votes GROUP BY ballot_id, position_id')->fetchAll(PDO::FETCH_ASSOC) ?: [];
            foreach ($overPerBallot as $ob) {
                $pid = (string)$ob['position_id'];
                $lim = $posLimits[$pid] ?? 0;
                if ((int)$ob['cnt'] > $lim) {
                    $posCeilingOk = false;
                    $posCeilingDetail = sprintf("Ballot %s exceeds maxSelections (%d > %d) for '%s'", (string)$ob['ballot_id'], (int)$ob['cnt'], $lim, $pid);
                    break;
                }
            }
        }
        $record('position_ceilings', 'Per-position & per-ballot selection ceilings', $posCeilingOk, $posCeilingDetail);

        // 5. Primary & run-off SHA-256 hash-chain continuity & recomputation
        $chainOk = true;
        $chainDetail = 'Verified 0 primary ballots';
        $ballotRows = $this->db->query('SELECT ballot_id, cast_date, chain_seq, prev_hash, ballot_hash FROM ballots ORDER BY chain_seq ASC, ballot_id ASC')->fetchAll(PDO::FETCH_ASSOC) ?: [];
        $votesByBallot = [];
        $allVotes = $this->db->query('SELECT ballot_id, position_id, candidate_name FROM votes')->fetchAll(PDO::FETCH_ASSOC) ?: [];
        foreach ($allVotes as $v) {
            $votesByBallot[(string)$v['ballot_id']][(string)$v['position_id']][] = (string)$v['candidate_name'];
        }
        $expectedPrev = self::GENESIS_HASH;
        $expectedSeq = 0;
        $legacySkipped = 0;
        $hashedSeen = 0;
        foreach ($ballotRows as $br) {
            $seq = (int)($br['chain_seq'] ?? 0);
            $storedHash = (string)($br['ballot_hash'] ?? '');
            $storedPrev = (string)($br['prev_hash'] ?? '');
            $bid = (string)$br['ballot_id'];
            $cdate = (string)$br['cast_date'];
            if ($storedHash === '' && $seq === 0 && $hashedSeen === 0) {
                $legacySkipped++;
                continue;
            }
            $expectedSeq++;
            if ($seq !== $expectedSeq) {
                $chainOk = false;
                $chainDetail = sprintf('Primary chain sequence gap at ballot %s (expected %d, got %d)', $bid, $expectedSeq, $seq);
                break;
            }
            if (!hash_equals($expectedPrev, $storedPrev)) {
                $chainOk = false;
                $chainDetail = sprintf('Primary prev_hash mismatch at seq %d (%s)', $seq, $bid);
                break;
            }
            $recomputed = self::computeBallotHash($storedPrev, $seq, $bid, $votesByBallot[$bid] ?? [], $cdate);
            if (!hash_equals($recomputed, $storedHash)) {
                $chainOk = false;
                $chainDetail = sprintf('Primary ballot_hash tamper detected at seq %d (%s)', $seq, $bid);
                break;
            }
            $expectedPrev = $storedHash;
            $hashedSeen++;
        }
        if ($legacySkipped > 0) {
            $warnings[] = sprintf('%d pre-v0.11.0 legacy ballots predated hash-chaining.', $legacySkipped);
        }
        if ($chainOk) {
            // Verify run-off chains per round
            $runoffRows = $this->db->query('SELECT round_id, ballot_id, cast_date, chain_seq, prev_hash, ballot_hash FROM runoff_ballots ORDER BY round_id ASC, chain_seq ASC, ballot_id ASC')->fetchAll(PDO::FETCH_ASSOC) ?: [];
            $rvByKey = [];
            foreach ($this->db->query('SELECT round_id, ballot_id, candidate_name FROM runoff_votes')->fetchAll(PDO::FETCH_ASSOC) ?: [] as $rv) {
                $rvByKey[(int)$rv['round_id'] . ':' . (string)$rv['ballot_id']][] = (string)$rv['candidate_name'];
            }
            $roundState = [];
            $runoffHashed = 0;
            foreach ($runoffRows as $rr) {
                $rid = (int)$rr['round_id'];
                $seq = (int)($rr['chain_seq'] ?? 0);
                $storedHash = (string)($rr['ballot_hash'] ?? '');
                $storedPrev = (string)($rr['prev_hash'] ?? '');
                $bid = (string)$rr['ballot_id'];
                $cdate = (string)$rr['cast_date'];
                if (!isset($roundState[$rid])) {
                    $roundState[$rid] = ['prev' => self::GENESIS_HASH, 'seq' => 0, 'hashed' => 0];
                }
                if ($storedHash === '' && $seq === 0 && $roundState[$rid]['hashed'] === 0) {
                    continue;
                }
                $roundState[$rid]['seq']++;
                if ($seq !== $roundState[$rid]['seq'] || !hash_equals($roundState[$rid]['prev'], $storedPrev)) {
                    $chainOk = false;
                    $chainDetail = sprintf('Run-off round %d chain linkage broken at ballot %s', $rid, $bid);
                    break;
                }
                $recomputed = self::computeRunoffBallotHash($storedPrev, $seq, $rid, $bid, $rvByKey[$rid . ':' . $bid] ?? [], $cdate);
                if (!hash_equals($recomputed, $storedHash)) {
                    $chainOk = false;
                    $chainDetail = sprintf('Run-off round %d ballot_hash tamper detected at ballot %s', $rid, $bid);
                    break;
                }
                $roundState[$rid]['prev'] = $storedHash;
                $roundState[$rid]['hashed']++;
                $runoffHashed++;
            }
            if ($chainOk) {
                $chainDetail = sprintf('Verified %d hashed primary ballots and %d hashed run-off ballots', $hashedSeen, $runoffHashed);
            }
        }
        $record('hash_chain_integrity', 'SHA-256 hash-chain continuity & tamper check', $chainOk, $chainDetail);

        // 6. Certified quorum snapshot parity when polls are formally closed
        if (!$ignoreClosedSnapshot && $this->isPollsFormallyClosed()) {
            $snap = $this->getCertifiedQuorumSnapshot();
            $snapOk = is_array($snap) && (int)($snap['ballots_cast'] ?? -1) === $ballotsCount;
            $snapDetail = is_array($snap)
                ? sprintf('snapshot_ballots=%d, live_ballots=%d', (int)($snap['ballots_cast'] ?? -1), $ballotsCount)
                : 'Missing certified_quorum_snapshot on closed election';
            $record('certified_snapshot_parity', 'Certified closure snapshot parity', $snapOk, $snapDetail);
        } else {
            $record('certified_snapshot_parity', 'Certified closure snapshot parity', true, 'Polls not yet sealed (pre-closure evaluation)');
        }

        return [
            'ok'       => empty($failures),
            'checks'   => $checks,
            'failures' => $failures,
            'warnings' => $warnings,
        ];
    }

    /**
     * Build the public anonymized hash-chain bulletin board (zero ballot choices, zero voter PII).
     *
     * @return array<string, mixed>
     */
    public function getPublicBulletinBoard(?TenantConfig $tenantOverride = null): array {
        $tenant = $tenantOverride ?? $this->tenant;
        $rows = $this->db->query('SELECT ballot_id, cast_date, chain_seq, prev_hash, ballot_hash FROM ballots ORDER BY chain_seq ASC, ballot_id ASC')->fetchAll(PDO::FETCH_ASSOC) ?: [];
        $hashes = [];
        $chainTip = self::GENESIS_HASH;
        $entries = [];
        foreach ($rows as $r) {
            $h = (string)($r['ballot_hash'] ?? '');
            if ($h !== '') {
                $hashes[] = $h;
                $chainTip = $h;
            }
            $entries[] = [
                'ballot_id'   => (string)$r['ballot_id'],
                'cast_date'   => (string)$r['cast_date'],
                'chain_seq'   => (int)($r['chain_seq'] ?? 0),
                'ballot_hash' => $h,
            ];
        }
        $runoffRows = $this->db->query('SELECT round_id, ballot_id, cast_date, chain_seq, ballot_hash FROM runoff_ballots ORDER BY round_id ASC, chain_seq ASC, ballot_id ASC')->fetchAll(PDO::FETCH_ASSOC) ?: [];
        $runoffHashes = [];
        $runoffEntries = [];
        foreach ($runoffRows as $rr) {
            $rh = (string)($rr['ballot_hash'] ?? '');
            if ($rh !== '') {
                $runoffHashes[] = $rh;
            }
            $runoffEntries[] = [
                'round_id'    => (int)$rr['round_id'],
                'ballot_id'   => (string)$rr['ballot_id'],
                'cast_date'   => (string)$rr['cast_date'],
                'chain_seq'   => (int)($rr['chain_seq'] ?? 0),
                'ballot_hash' => $rh,
            ];
        }
        return [
            'tenant_id'          => $tenant->tenantId,
            'instance_id'        => $tenant->instanceId,
            'algorithm'          => $tenant->signingAlgorithm,
            'public_key'         => $tenant->signingPublicKey,
            'key_fingerprint'    => $tenant->signingPublicKeyFingerprint(),
            'ballots_count'      => count($entries),
            'merkle_root'        => self::computeMerkleRoot($hashes),
            'chain_tip'          => $chainTip,
            'runoff_count'       => count($runoffEntries),
            'runoff_merkle_root' => self::computeMerkleRoot($runoffHashes),
            'ballots'            => $entries,
            'runoff_ballots'     => $runoffEntries,
        ];
    }

    /**
     * Look up whether a specific receipt ballot_id is included in the immutable ledger.
     *
     * @return array<string, mixed>|null
     */
    public function findBallotReceiptOnBoard(string $ballotId): ?array {
        $bid = strtoupper(trim($ballotId));
        if ($bid === '' || !$this->tenant->isValidBallotId($bid)) {
            return null;
        }
        $stmt = $this->db->prepare('SELECT ballot_id, cast_date, chain_seq, prev_hash, ballot_hash FROM ballots WHERE ballot_id = :bid LIMIT 1');
        $stmt->execute([':bid' => $bid]);
        $row = $stmt->fetch(PDO::FETCH_ASSOC);
        if (is_array($row)) {
            return [
                'ledger'      => 'primary',
                'ballot_id'   => (string)$row['ballot_id'],
                'cast_date'   => (string)$row['cast_date'],
                'chain_seq'   => (int)($row['chain_seq'] ?? 0),
                'prev_hash'   => (string)($row['prev_hash'] ?? ''),
                'ballot_hash' => (string)($row['ballot_hash'] ?? ''),
            ];
        }
        $rStmt = $this->db->prepare('SELECT round_id, ballot_id, cast_date, chain_seq, prev_hash, ballot_hash FROM runoff_ballots WHERE ballot_id = :bid LIMIT 1');
        $rStmt->execute([':bid' => $bid]);
        $rRow = $rStmt->fetch(PDO::FETCH_ASSOC);
        if (is_array($rRow)) {
            return [
                'ledger'      => 'runoff',
                'round_id'    => (int)$rRow['round_id'],
                'ballot_id'   => (string)$rRow['ballot_id'],
                'cast_date'   => (string)$rRow['cast_date'],
                'chain_seq'   => (int)($rRow['chain_seq'] ?? 0),
                'prev_hash'   => (string)($rRow['prev_hash'] ?? ''),
                'ballot_hash' => (string)($rRow['ballot_hash'] ?? ''),
            ];
        }
        return null;
    }

    /**
     * Build the signed cryptographic closure certificate for persistence at poll closure.
     *
     * @return array<string, mixed>
     */
    private function buildSignedClosureSeal(TenantConfig $tenant, string $closedAt, array $invariantReport): array {
        $board = $this->getPublicBulletinBoard($tenant);
        $results = $this->getResults();
        $canonicalTallies = [];
        foreach ($results['positions'] as $pos) {
            $pid = (string)$pos['id'];
            $t = [];
            foreach ($pos['tallies'] as $name => $votes) {
                $t[(string)$name] = (int)$votes;
            }
            ksort($t, SORT_STRING);
            $canonicalTallies[$pid] = $t;
        }
        ksort($canonicalTallies, SORT_STRING);

        $payload = [
            'schema'             => 'ee-tally-seal-v1',
            'tenant_id'          => $tenant->tenantId,
            'instance_id'        => $tenant->instanceId,
            'closed_at'          => $closedAt,
            'ballots_count'      => (int)$board['ballots_count'],
            'merkle_root'        => (string)$board['merkle_root'],
            'chain_tip'          => (string)$board['chain_tip'],
            'runoff_count'       => (int)$board['runoff_count'],
            'runoff_merkle_root' => (string)$board['runoff_merkle_root'],
            'tallies_sha256'     => hash('sha256', (string)json_encode($canonicalTallies, JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES)),
            'invariants_ok'      => !empty($invariantReport['ok']),
            'invariants_checked' => count($invariantReport['checks'] ?? []),
        ];
        $canonicalMessage = (string)json_encode($payload, JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES);
        $signature = $tenant->signDigest($canonicalMessage);

        return [
            'payload'           => $payload,
            'canonical_message' => $canonicalMessage,
            'signature'         => $signature,
            'algorithm'         => $tenant->signingAlgorithm,
            'public_key'        => $tenant->signingPublicKey,
            'key_fingerprint'   => $tenant->signingPublicKeyFingerprint(),
            'signed_at'         => $closedAt,
        ];
    }

    /**
     * Retrieve the stored certified cryptographic closure seal, if polls have been formally closed.
     *
     * @return array<string, mixed>|null
     */
    public function getCertifiedCryptoSeal(): ?array {
        try {
            $raw = $this->db->query("SELECT setting_value FROM election_settings WHERE setting_key = 'certified_crypto_seal'")->fetchColumn();
            if (!is_string($raw) || $raw === '') {
                return null;
            }
            $decoded = json_decode($raw, true);
            return is_array($decoded) ? $decoded : null;
        } catch (\Throwable $e) {
            return null;
        }
    }

    /**
     * Return a self-contained verifiable election bundle for independent third-party verification.
     *
     * @return array<string, mixed>
     */
    public function getVerificationBundle(bool $includeTallies = true): array {
        $board = $this->getPublicBulletinBoard();
        $invariants = $this->verifyElectionInvariants();
        $seal = $this->getCertifiedCryptoSeal();
        $signatureVerified = false;
        if (is_array($seal) && !empty($seal['canonical_message']) && !empty($seal['signature'])) {
            $signatureVerified = $this->tenant->verifyDigestSignature(
                (string)$seal['canonical_message'],
                (string)$seal['signature'],
                (string)($seal['public_key'] ?? $this->tenant->signingPublicKey),
                (string)($seal['algorithm'] ?? $this->tenant->signingAlgorithm)
            );
        }

        $bundle = [
            'schema'             => 'ee-verification-bundle-v1',
            'generated_at'       => gmdate('c'),
            'tenant_id'          => $this->tenant->tenantId,
            'organization'       => $this->tenant->orgName,
            'election_title'     => $this->tenant->electionTitle,
            'polls_closed'       => $this->isPollsFormallyClosed(),
            'polls_closed_at'    => $this->getPollsClosedAt(),
            'algorithm'          => $this->tenant->signingAlgorithm,
            'public_key'         => $this->tenant->signingPublicKey,
            'key_fingerprint'    => $this->tenant->signingPublicKeyFingerprint(),
            'merkle_root'        => $board['merkle_root'],
            'chain_tip'          => $board['chain_tip'],
            'runoff_merkle_root' => $board['runoff_merkle_root'],
            'ballots_count'      => $board['ballots_count'],
            'runoff_count'       => $board['runoff_count'],
            'invariants'         => $invariants,
            'seal'               => $seal,
            'signature_verified' => $signatureVerified,
            'bulletin_board'     => [
                'ballots'        => $board['ballots'],
                'runoff_ballots' => $board['runoff_ballots'],
            ],
        ];

        if ($includeTallies) {
            $res = $this->getResults();
            $tallies = [];
            foreach ($res['positions'] as $pos) {
                $tallies[(string)$pos['id']] = [
                    'title'   => (string)$pos['title'],
                    'seats'   => (int)$pos['seats'],
                    'tallies' => $pos['tallies'],
                ];
            }
            $bundle['tallies'] = $tallies;
        }
        return $bundle;
    }

    /**
     * Pre-Flight Election Day Readiness Simulator (#209): verify electorate, slate, media, schedule,
     * cryptography, and communications readiness before finalizing a portal.
     *
     * @return array{ready: bool, errors: int, warnings: int, checks: array<int, array{id: string, label: string, status: string, detail: string}>}
     */
    public function runPreFlightDiagnostics(): array {
        $checks = [];
        $errors = 0;
        $warnings = 0;
        $add = static function (string $id, string $label, string $status, string $detail) use (&$checks, &$errors, &$warnings): void {
            $checks[] = ['id' => $id, 'label' => $label, 'status' => $status, 'detail' => $detail];
            if ($status === 'error') {
                $errors++;
            } elseif ($status === 'warn') {
                $warnings++;
            }
        };

        // 1. Electorate & Quorum Reachability
        $eligible = (int)$this->db->query('SELECT COUNT(*) FROM voters WHERE voting_eligible = 1')->fetchColumn();
        $reqQuorum = $this->tenant->quorumRequired($eligible);
        if ($eligible <= 0) {
            $add('electorate', 'Electorate & Quorum Reachability', 'error', 'No voting-eligible members are loaded on the electoral roll.');
        } elseif ($this->tenant->quorumEnabled && $reqQuorum > $eligible) {
            $add('electorate', 'Electorate & Quorum Reachability', 'error', "Quorum requires {$reqQuorum} members but only {$eligible} are eligible.");
        } elseif (!$this->tenant->isDemo && $eligible < 3) {
            $add('electorate', 'Electorate & Quorum Reachability', 'warn', "Only {$eligible} eligible voter(s) loaded. Confirm full membership roll is uploaded before launch.");
        } else {
            $qText = $this->tenant->quorumEnabled ? " (quorum requires {$reqQuorum} of {$eligible})" : ' (quorum disabled)';
            $add('electorate', 'Electorate & Quorum Reachability', 'pass', "{$eligible} eligible voters loaded{$qText}.");
        }

        // 2. Positions & Candidate Slate Completeness
        $pendingPos = $this->tenant->positionsPendingCandidates();
        if (!empty($pendingPos)) {
            $add('slate', 'Ballot Positions & Candidates', 'error', 'Missing vetted candidates for: ' . implode(', ', $pendingPos) . '.');
        } elseif (!empty($this->tenant->ambiguousPositions)) {
            $add('slate', 'Ballot Positions & Candidates', 'error', 'Duplicate candidate display names detected in: ' . implode(', ', array_keys($this->tenant->ambiguousPositions)) . '.');
        } else {
            $totalCands = count($this->tenant->getAllCandidates());
            $add('slate', 'Ballot Positions & Candidates', 'pass', sprintf('%d position(s) configured with %d vetted candidate(s).', count($this->tenant->positions), $totalCands));
        }

        // 3. Candidate Portrait Media Verification
        $missingPhotos = [];
        foreach ($this->tenant->getAllCandidates() as $cand) {
            $photo = trim((string)($cand['photo'] ?? ''));
            if ($photo === '') {
                continue;
            }
            if (str_starts_with($photo, '/media/' . $this->tenant->tenantId . '/')) {
                $rel = substr($photo, strlen('/media/' . $this->tenant->tenantId . '/'));
                $diskPath = $this->tenant->tenantDir . '/uploads/' . ltrim($rel, '/');
                if (!is_file($diskPath)) {
                    $missingPhotos[] = (string)$cand['name'];
                }
            } elseif (str_starts_with($photo, '/assets/')) {
                $diskPath = EE_ROOT . $photo;
                if (!is_file($diskPath)) {
                    $missingPhotos[] = (string)$cand['name'];
                }
            }
        }
        if (!empty($missingPhotos)) {
            $add('portraits', 'Candidate Portraits on Disk', 'warn', 'Portrait file missing for: ' . implode(', ', array_slice($missingPhotos, 0, 5)) . '.');
        } else {
            $add('portraits', 'Candidate Portraits on Disk', 'pass', 'All referenced candidate portraits are accessible.');
        }

        // 4. Schedule & Deadlines Sanity
        $now = time();
        if ($this->tenant->hasScheduledClose() && $this->tenant->pollsCloseTimestamp <= $this->tenant->pollsOpenTimestamp) {
            $add('schedule', 'Election Schedule & Deadlines', 'error', 'Scheduled polls close time is not after polls open time.');
        } elseif ($this->tenant->editDeadlineTimestamp !== null && $this->tenant->editDeadlineTimestamp > $this->tenant->pollsOpenTimestamp) {
            $add('schedule', 'Election Schedule & Deadlines', 'warn', 'Constitutional edit deadline is set after polls opening time.');
        } elseif (!$this->tenant->isDemo && $this->tenant->isInReviewMode() && $this->tenant->pollsOpenTimestamp < $now) {
            $add('schedule', 'Election Schedule & Deadlines', 'warn', 'Scheduled polls opening time is already in the past while portal is still in Review Mode.');
        } else {
            $add('schedule', 'Election Schedule & Deadlines', 'pass', 'Opens ' . $this->tenant->pollsOpenLabel() . ($this->tenant->hasScheduledClose() ? ('; closes ' . $this->tenant->pollsCloseLabel()) : '') . '.');
        }

        // 5. Cryptographic Signing Key & Ledger Health
        $inv = $this->verifyElectionInvariants();
        if (empty($inv['ok'])) {
            $add('crypto', 'Cryptographic Seal & Ledger Invariants', 'error', 'Ledger invariant check failed: ' . implode('; ', $inv['failures']));
        } elseif ($this->tenant->signingAlgorithm === 'Ed25519' && $this->tenant->signingPublicKey !== '') {
            $add('crypto', 'Cryptographic Seal & Ledger Invariants', 'pass', 'Ed25519 keypair ready (fingerprint ' . $this->tenant->signingPublicKeyFingerprint() . '); all invariants pass.');
        } else {
            $add('crypto', 'Cryptographic Seal & Ledger Invariants', 'warn', 'Using HMAC-SHA256 seal fallback (ext-sodium not active); all ledger invariants pass.');
        }

        // 6. Voter Communications & Email Readiness
        $withEmail = (int)$this->db->query("SELECT COUNT(*) FROM voters WHERE voting_eligible = 1 AND email IS NOT NULL AND TRIM(email) != ''")->fetchColumn();
        $transportMode = class_exists(Mailer::class) ? Mailer::transportMode($this->tenant) : 'unconfigured';
        $mailerLive = in_array($transportMode, ['smtp', 'resend', 'php_mail'], true);
        if ($eligible > 0 && $withEmail === 0) {
            $add('comms', 'Voter Dispatch & Contact Coverage', 'warn', 'None of the eligible voters have an email address recorded (codes must be distributed offline).');
        } elseif (!$mailerLive) {
            $modeNote = $transportMode === 'simulated' ? 'simulation mode' : ($transportMode === 'locked_sandbox' ? 'sandbox mode (locked until activation)' : 'CSV-only mode (no SMTP/Resend relay configured)');
            $add('comms', 'Voter Dispatch & Contact Coverage', 'warn', "{$withEmail} of {$eligible} eligible voters have emails; mail transport is in {$modeNote}.");
        } else {
            $add('comms', 'Voter Dispatch & Contact Coverage', 'pass', "{$withEmail} of {$eligible} eligible voters have emails; live {$transportMode} mail transport is configured.");
        }

        return [
            'ready'    => $errors === 0,
            'errors'   => $errors,
            'warnings' => $warnings,
            'checks'   => $checks,
        ];
    }

    /**
     * Check whether a table exists on the current tenant DB connection without swallowing real SQL errors (#221 H-04).
     */
    private function tableExists(string $tableName): bool {
        $driver = (string)$this->db->getAttribute(PDO::ATTR_DRIVER_NAME);
        if ($driver === 'sqlite') {
            $stmt = $this->db->prepare("SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = :name LIMIT 1");
            $stmt->execute([':name' => $tableName]);
            return $stmt->fetchColumn() !== false;
        }
        $stmt = $this->db->prepare('SHOW TABLES LIKE :name');
        $stmt->execute([':name' => $tableName]);
        return $stmt->fetchColumn() !== false;
    }

    /**
     * Read-only evaluation of post-election PII retention eligibility and pending stores (#221 H-04).
     * Triggers on either formal poll closure (`polls_closed_at`) OR elapsed scheduled poll end (`pollsCloseTimestamp`).
     *
     * @return array{eligible: bool, overdue: bool, reason: string, trigger: string, effective_end_at: string, effective_end_ts: int, retention_days: int, pending_voter_rows: int, pending_dispatch_rows: int, seed_file_present: bool}
     */
    public function getPiiRetentionStatus(?int $retentionDays = null, ?int $nowTs = null): array {
        $days = $retentionDays !== null ? max(0, $retentionDays) : $this->tenant->piiRetentionDays;
        $now = $nowTs ?? time();

        $trigger = '';
        $effectiveEndTs = 0;
        $effectiveEndAt = '';

        // Choose the EARLIER of formal poll closure and elapsed scheduled poll close (whichever occurred first — #225 M-03)
        if ($this->isPollsFormallyClosed()) {
            $closedAt = $this->getPollsClosedAt();
            $closedTs = $closedAt !== '' ? strtotime($closedAt) : false;
            if ($closedTs !== false && $closedTs > 0) {
                $trigger = 'formal_closure';
                $effectiveEndTs = $closedTs;
                $effectiveEndAt = $closedAt;
            }
        }
        if ($this->tenant->pollsCloseTimestamp !== null && $now >= $this->tenant->pollsCloseTimestamp) {
            if ($trigger === '' || $this->tenant->pollsCloseTimestamp < $effectiveEndTs) {
                $trigger = 'scheduled_close';
                $effectiveEndTs = $this->tenant->pollsCloseTimestamp;
                $effectiveEndAt = date('Y-m-d H:i:s', $effectiveEndTs);
            }
        }

        if ($trigger === '') {
            return [
                'eligible'              => false,
                'overdue'               => false,
                'reason'                => 'polls_open',
                'trigger'               => '',
                'effective_end_at'      => '',
                'effective_end_ts'      => 0,
                'retention_days'        => $days,
                'pending_voter_rows'    => 0,
                'pending_dispatch_rows' => 0,
                'seed_file_present'     => false,
            ];
        }

        $windowElapsed = (($now - $effectiveEndTs) >= ($days * 86400));
        if (!$windowElapsed) {
            return [
                'eligible'              => false,
                'overdue'               => false,
                'reason'                => 'retention_window_active',
                'trigger'               => $trigger,
                'effective_end_at'      => $effectiveEndAt,
                'effective_end_ts'      => $effectiveEndTs,
                'retention_days'        => $days,
                'pending_voter_rows'    => 0,
                'pending_dispatch_rows' => 0,
                'seed_file_present'     => false,
            ];
        }

        $pendingVoters = (int)$this->db->query("
            SELECT COUNT(*) FROM voters
            WHERE (email IS NOT NULL AND email != '') OR (telephone IS NOT NULL AND telephone != '')
        ")->fetchColumn();

        $pendingDispatch = 0;
        if ($this->tableExists('dispatch_log')) {
            $pendingDispatch += (int)$this->db->query("
                SELECT COUNT(*) FROM dispatch_log
                WHERE (recipient_email IS NOT NULL AND recipient_email != '' AND recipient_email != '[redacted]')
                   OR (note IS NOT NULL AND note LIKE '%@%')
            ")->fetchColumn();
        }
        if ($this->tableExists('nominee_dispatch_log')) {
            $pendingDispatch += (int)$this->db->query("
                SELECT COUNT(*) FROM nominee_dispatch_log
                WHERE (recipient_email IS NOT NULL AND recipient_email != '' AND recipient_email != '[redacted]')
                   OR (note IS NOT NULL AND note LIKE '%@%')
            ")->fetchColumn();
        }

        $seedPath = $this->tenant->tenantDir . '/seed_voters.json';
        clearstatcache(true, $seedPath);
        $seedPresent = is_file($seedPath);

        // Include any unresolved incomplete retention run (e.g. failed WAL checkpoint or partial failure) in overdue status (#221 H-04)
        $incompleteRunStatus = '';
        if ($this->tableExists('election_settings')) {
            $lastMetaRaw = (string)$this->db->query("SELECT setting_value FROM election_settings WHERE setting_key = 'pii_retention_last_run' LIMIT 1")->fetchColumn();
            if ($lastMetaRaw !== '') {
                $lastMeta = json_decode($lastMetaRaw, true);
                if (is_array($lastMeta)) {
                    $stVal = (string)($lastMeta['status'] ?? '');
                    if ($stVal === 'incomplete_checkpoint' || $stVal === 'partial_failure' || $stVal === 'pending_checkpoint') {
                        $incompleteRunStatus = $stVal;
                    }
                }
            }
        }

        $hasPendingPii = ($pendingVoters > 0 || $pendingDispatch > 0 || $seedPresent);
        $needsAttention = ($hasPendingPii || $incompleteRunStatus !== '');
        $reason = $incompleteRunStatus !== ''
            ? $incompleteRunStatus
            : ($hasPendingPii ? 'overdue' : 'already_clean');

        return [
            'eligible'              => true,
            'overdue'               => $needsAttention,
            'reason'                => $reason,
            'incomplete_run_status' => $incompleteRunStatus,
            'trigger'               => $trigger,
            'effective_end_at'      => $effectiveEndAt,
            'effective_end_ts'      => $effectiveEndTs,
            'retention_days'        => $days,
            'pending_voter_rows'    => $pendingVoters,
            'pending_dispatch_rows' => $pendingDispatch,
            'seed_file_present'     => $seedPresent,
        ];
    }

    /**
     * Read any recorded certified closure seal signing algorithm strictly read-only (never creates/modifies DB).
     * Shared accessor used by privacy disclosures so the setting key stays synchronized with poll closure (#225 L-03).
     */
    public static function readCertifiedSealAlgorithmReadOnly(TenantConfig $tenant): string {
        try {
            $roPdo = Database::openTenantReadOnly($tenant);
            if ($roPdo === null) {
                return '';
            }
            $sealRaw = (string)$roPdo->query("SELECT setting_value FROM election_settings WHERE setting_key = 'certified_crypto_seal' LIMIT 1")->fetchColumn();
            if ($sealRaw === '') {
                return '';
            }
            $sealData = json_decode($sealRaw, true);
            return (is_array($sealData) && !empty($sealData['algorithm']))
                ? trim((string)$sealData['algorithm'])
                : '';
        } catch (\Throwable $ignored) {
            return '';
        }
    }

    /**
     * Strictly read-only retention inspection that NEVER creates, migrates, or seeds a tenant database (#221 H-04).
     * Explicitly distinguishes `unavailable` / `error` stores from clean tenants.
     *
     * @return array<string, mixed>
     */
    public static function inspectPiiRetentionReadOnly(TenantConfig $tenant, ?int $retentionDays = null, ?int $nowTs = null): array {
        $days = $retentionDays !== null ? max(0, $retentionDays) : $tenant->piiRetentionDays;
        try {
            $roPdo = Database::openTenantReadOnly($tenant);
            if ($roPdo === null) {
                return [
                    'status'                => 'unavailable',
                    'error'                 => 'Tenant database file is missing or unreadable.',
                    'eligible'              => false,
                    'overdue'               => false,
                    'reason'                => 'store_unavailable',
                    'trigger'               => '',
                    'effective_end_at'      => '',
                    'effective_end_ts'      => 0,
                    'retention_days'        => $days,
                    'pending_voter_rows'    => 0,
                    'pending_dispatch_rows' => 0,
                    'seed_file_present'     => is_file($tenant->tenantDir . '/seed_voters.json'),
                ];
            }
            $roEngine = new self($tenant, $roPdo);
            $res = $roEngine->getPiiRetentionStatus($days, $nowTs);
            $res['status'] = 'ok';
            $res['error'] = '';
            return $res;
        } catch (\Throwable $e) {
            return [
                'status'                => 'unavailable',
                'error'                 => $e->getMessage(),
                'eligible'              => false,
                'overdue'               => false,
                'reason'                => 'inspection_error',
                'trigger'               => '',
                'effective_end_at'      => '',
                'effective_end_ts'      => 0,
                'retention_days'        => $days,
                'pending_voter_rows'    => 0,
                'pending_dispatch_rows' => 0,
                'seed_file_present'     => is_file($tenant->tenantDir . '/seed_voters.json'),
            ];
        }
    }

    /**
     * Automated Post-Election PII Retention Anonymizer (#202, #221 H-04 — Kenya DPA 2019 s.39).
     * Scrubs voter contact details (email, telephone, dispatch_log recipient emails, seed_voters.json)
     * after polls have ended (either formally closed OR scheduled close elapsed) for at least $retentionDays days,
     * committing SQLite changes BEFORE unlinking seed_voters.json, propagating all store errors explicitly,
     * executing a SQLite WAL truncate checkpoint BEFORE recording final completion status, and reporting
     * incomplete checkpoints explicitly so monitoring/CLI never mask partial cleanup.
     *
     * @param callable|null $unlinkFn Optional deterministic unlink callback for testing (`fn(string $path): bool`)
     * @return array{completed: bool, scrubbed: bool, reason: string, trigger: string, rows_scrubbed: int, dispatch_scrubbed: int, seed_removed: bool, seed_status: string, wal_checkpointed: bool, closed_at: string, retention_days: int}
     */
    public function anonymizePostElectionPii(
        ?int $retentionDays = null,
        bool $force = false,
        ?int $nowTs = null,
        ?callable $unlinkFn = null,
        ?callable $checkpointFn = null
    ): array {
        $days = $retentionDays !== null ? max(0, $retentionDays) : $this->tenant->piiRetentionDays;
        $now = $nowTs ?? time();
        $status = $this->getPiiRetentionStatus($days, $now);

        if ($status['trigger'] === '' && !$force) {
            return [
                'completed'         => true,
                'scrubbed'          => false,
                'reason'            => 'polls_open',
                'trigger'           => '',
                'rows_scrubbed'     => 0,
                'dispatch_scrubbed' => 0,
                'seed_removed'      => false,
                'seed_status'       => $status['seed_file_present'] ? 'retained' : 'absent',
                'wal_checkpointed'  => false,
                'closed_at'         => '',
                'retention_days'    => $days,
            ];
        }
        if (!$force && !$status['eligible']) {
            return [
                'completed'         => true,
                'scrubbed'          => false,
                'reason'            => 'retention_window_active',
                'trigger'           => $status['trigger'],
                'rows_scrubbed'     => 0,
                'dispatch_scrubbed' => 0,
                'seed_removed'      => false,
                'seed_status'       => $status['seed_file_present'] ? 'retained' : 'absent',
                'wal_checkpointed'  => false,
                'closed_at'         => $status['effective_end_at'],
                'retention_days'    => $days,
            ];
        }

        $triggerLabel = $status['trigger'] !== '' ? $status['trigger'] : 'forced';
        $closedAt = $status['effective_end_at'];
        $nowStr = date('Y-m-d H:i:s', $now);

        // Phase A: Scrub database stores atomically inside exclusive transaction (zero swallowed errors)
        $rowsScrubbed = 0;
        $dispatchScrubbed = 0;
        $sqliteManual = $this->beginExclusiveLock();
        try {
            $vStmt = $this->db->prepare("
                UPDATE voters
                SET email = NULL, telephone = NULL
                WHERE (email IS NOT NULL AND email != '') OR (telephone IS NOT NULL AND telephone != '')
            ");
            $vStmt->execute();
            $rowsScrubbed = $vStmt->rowCount();

            if ($this->tableExists('dispatch_log')) {
                $dStmt = $this->db->prepare("
                    UPDATE dispatch_log
                    SET recipient_email = '[redacted]',
                        note = CASE WHEN note IS NOT NULL AND note LIKE '%@%' THEN '[redacted]' ELSE note END
                    WHERE (recipient_email IS NOT NULL AND recipient_email != '' AND recipient_email != '[redacted]')
                       OR (note IS NOT NULL AND note LIKE '%@%')
                ");
                $dStmt->execute();
                $dispatchScrubbed += $dStmt->rowCount();
            }
            if ($this->tableExists('nominee_dispatch_log')) {
                $ndStmt = $this->db->prepare("
                    UPDATE nominee_dispatch_log
                    SET recipient_email = '[redacted]',
                        note = CASE WHEN note IS NOT NULL AND note LIKE '%@%' THEN '[redacted]' ELSE note END
                    WHERE (recipient_email IS NOT NULL AND recipient_email != '' AND recipient_email != '[redacted]')
                       OR (note IS NOT NULL AND note LIKE '%@%')
                ");
                $ndStmt->execute();
                $dispatchScrubbed += $ndStmt->rowCount();
            }

            if ($rowsScrubbed > 0 || $dispatchScrubbed > 0) {
                $audit = $this->db->prepare('INSERT INTO audit_log (action, details, created_at) VALUES (:action, :details, :at)');
                $audit->execute([
                    ':action'  => 'POST_ELECTION_PII_SCRUBBED',
                    ':details' => json_encode([
                        'trigger'           => $triggerLabel,
                        'retention_days'    => $days,
                        'rows_scrubbed'     => $rowsScrubbed,
                        'dispatch_scrubbed' => $dispatchScrubbed,
                        'phase'             => 'db_committed',
                    ]),
                    ':at'      => $nowStr,
                ]);
            }

            // Persist durable intermediate `pending_checkpoint` state inside the same DB transaction (#221 H-04)
            // so a crash before Phase C completion remains visible to overdue monitoring until a clean retry finishes.
            $this->recordRetentionRunMetadata($nowStr, [
                'status'            => 'pending_checkpoint',
                'trigger'           => $triggerLabel,
                'retention_days'    => $days,
                'rows_scrubbed'     => $rowsScrubbed,
                'dispatch_scrubbed' => $dispatchScrubbed,
                'seed_status'       => 'pending',
                'wal_checkpointed'  => false,
            ]);

            $this->commitExclusiveLock($sqliteManual);
        } catch (\Throwable $e) {
            $this->rollbackExclusiveLock($sqliteManual);
            throw $e;
        }

        // Phase B: Remove seed_voters.json ONLY AFTER DB commit succeeds; never swallow unlink failures
        $seedFile = $this->tenant->tenantDir . '/seed_voters.json';
        clearstatcache(true, $seedFile);
        $seedRemoved = false;
        $seedStatus = 'absent';
        if (is_file($seedFile)) {
            $unlinked = $unlinkFn !== null ? (bool)$unlinkFn($seedFile) : @unlink($seedFile);
            clearstatcache(true, $seedFile);
            if (!$unlinked || is_file($seedFile)) {
                $seedStatus = 'failed';
                $this->recordRetentionRunMetadata($nowStr, [
                    'status'            => 'partial_failure',
                    'trigger'           => $triggerLabel,
                    'retention_days'    => $days,
                    'rows_scrubbed'     => $rowsScrubbed,
                    'dispatch_scrubbed' => $dispatchScrubbed,
                    'seed_status'       => 'failed',
                    'wal_checkpointed'  => false,
                ]);
                throw new \RuntimeException("Failed to remove seed_voters.json for tenant '{$this->tenant->tenantId}'.");
            }
            $seedRemoved = true;
            $seedStatus = 'removed';
            if ($rowsScrubbed === 0 && $dispatchScrubbed === 0) {
                $auditSeed = $this->db->prepare('INSERT INTO audit_log (action, details, created_at) VALUES (:action, :details, :at)');
                $auditSeed->execute([
                    ':action'  => 'POST_ELECTION_PII_SCRUBBED',
                    ':details' => json_encode([
                        'trigger'        => $triggerLabel,
                        'retention_days' => $days,
                        'seed_removed'   => true,
                    ]),
                    ':at'      => $nowStr,
                ]);
            }
        }

        // Phase C: Single authoritative SQLite WAL truncate checkpoint flushing all redacted PII pages out of -wal,
        // followed by persisting the matching non-PII status so persisted metadata, returned result, and monitoring always agree (#221 H-04).
        $scrubbed = ($rowsScrubbed > 0 || $dispatchScrubbed > 0 || $seedRemoved);
        $isSqlite = ((string)$this->db->getAttribute(PDO::ATTR_DRIVER_NAME) === 'sqlite');
        $walCheckpointed = !$isSqlite;
        if ($isSqlite) {
            if ($checkpointFn !== null) {
                $walCheckpointed = (bool)$checkpointFn($this->db);
            } else {
                $cpRows = $this->db->query('PRAGMA wal_checkpoint(TRUNCATE)')->fetchAll(PDO::FETCH_NUM);
                $walCheckpointed = (is_array($cpRows) && isset($cpRows[0][0]) && (int)$cpRows[0][0] === 0);
            }
        }

        $completed = $walCheckpointed;
        $runStatus = $completed ? 'completed' : 'incomplete_checkpoint';

        $this->recordRetentionRunMetadata($nowStr, [
            'status'            => $runStatus,
            'trigger'           => $triggerLabel,
            'retention_days'    => $days,
            'rows_scrubbed'     => $rowsScrubbed,
            'dispatch_scrubbed' => $dispatchScrubbed,
            'seed_status'       => $seedStatus,
            'wal_checkpointed'  => $walCheckpointed,
        ]);

        return [
            'completed'         => $completed,
            'scrubbed'          => $scrubbed,
            'reason'            => !$completed ? 'incomplete_checkpoint' : ($scrubbed ? 'scrubbed' : 'already_clean'),
            'trigger'           => $triggerLabel,
            'rows_scrubbed'     => $rowsScrubbed,
            'dispatch_scrubbed' => $dispatchScrubbed,
            'seed_removed'      => $seedRemoved,
            'seed_status'       => $seedStatus,
            'wal_checkpointed'  => $walCheckpointed,
            'closed_at'         => $closedAt,
            'retention_days'    => $days,
        ];
    }

    /**
     * Persist last retention run summary into election_settings for operational monitoring (#221 H-04).
     *
     * @param array<string, mixed> $meta
     */
    private function recordRetentionRunMetadata(string $nowStr, array $meta): void {
        $json = json_encode($meta, JSON_UNESCAPED_SLASHES) ?: '{}';
        $driver = (string)$this->db->getAttribute(PDO::ATTR_DRIVER_NAME);
        if ($driver === 'sqlite') {
            $stmt = $this->db->prepare("
                INSERT INTO election_settings (setting_key, setting_value, updated_at)
                VALUES ('pii_retention_last_run', :val, :at)
                ON CONFLICT(setting_key) DO UPDATE SET setting_value = excluded.setting_value, updated_at = excluded.updated_at
            ");
            $stmt->execute([':val' => $json, ':at' => $nowStr]);
        } else {
            $stmt = $this->db->prepare("
                INSERT INTO election_settings (setting_key, setting_value, updated_at)
                VALUES ('pii_retention_last_run', :val, :at)
                ON DUPLICATE KEY UPDATE setting_value = VALUES(setting_value), updated_at = VALUES(updated_at)
            ");
            $stmt->execute([':val' => $json, ':at' => $nowStr]);
        }
    }
}
