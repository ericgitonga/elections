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

    /**
     * Neutralize spreadsheet formula triggers across CSV exports.
     */
    public static function sanitizeCsvCell($value): string {
        $str = str_replace(["\r\n", "\r", "\n"], ' ', (string)$value);
        if ($str !== '' && preg_match('/^[\x00-\x20]*[=+\-@\t]/', $str)) {
            return "'" . $str;
        }
        return $str;
    }

    /**
     * Resolve client IP strictly from server-authenticated REMOTE_ADDR.
     */
    public static function getTrustedClientIp(): string {
        $remote = $_SERVER['REMOTE_ADDR'] ?? '';
        if (is_string($remote) && filter_var($remote, FILTER_VALIDATE_IP)) {
            return $remote;
        }
        return '127.0.0.1';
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

        if (!$isAssoc && count($positions) === 1) {
            $posId = $positions[0]['id'];
            $normalized[$posId] = $rawSelections;
        } else {
            foreach ($positions as $pos) {
                $posId = $pos['id'];
                $val = $rawSelections[$posId] ?? [];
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
     * Cast a secret ballot (single- or multi-position) with serialized admission gates and cryptographic decoupling.
     */
    public function castBallot(string $token, array $selectionsInput, bool $isPractice = false, ?bool $generalPollsOpen = null): array {
        $clean = self::cleanToken($token);
        if ($clean === '') {
            throw new ElectionRuleException('Voter access token is required.');
        }

        $positions = $isPractice ? $this->tenant->getPracticePositions() : $this->tenant->positions;
        if (!$isPractice && !$this->tenant->hasPopulatedCandidates()) {
            $pendingPos = implode(', ', $this->tenant->positionsPendingCandidates());
            throw new ElectionRuleException(
                'Official voting cannot begin until candidates have been populated through the Nominations Process (pending: ' . $pendingPos . ').'
            );
        }
        $byPos = $this->normalizeSelectionsPayload($selectionsInput, $positions);

        $validatedByPos = [];
        $totalSelections = 0;

        foreach ($positions as $pos) {
            $posId = $pos['id'];
            $posTitle = $pos['title'];
            $minSel = (int)$pos['minSelections'];
            $maxSel = (int)$pos['maxSelections'];
            $rawList = $byPos[$posId] ?? [];

            $cleanedList = [];
            foreach ($rawList as $rawCand) {
                if (!is_string($rawCand)) {
                    throw new ElectionRuleException('Invalid candidate selection format.');
                }
                $trimmed = trim($rawCand);
                if ($trimmed !== '') {
                    $cleanedList[] = $trimmed;
                }
            }

            $count = count($cleanedList);
            if ($count < $minSel || $count > $maxSel) {
                if ($minSel === $maxSel) {
                    throw new ElectionRuleException(sprintf(
                        'For %s, please select exactly %d candidate%s. You selected %d.',
                        $posTitle,
                        $minSel,
                        $minSel === 1 ? '' : 's',
                        $count
                    ));
                }
                throw new ElectionRuleException(sprintf(
                    'For %s, you must select between %d and %d candidates. You selected %d.',
                    $posTitle,
                    $minSel,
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

        // Handle dry-run / practice sandbox without recording in official votes table
        if ($isPractice || $this->isDryRunToken($token)) {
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
                'success'          => true,
                'ballot_id'        => $ballotId,
                'timestamp'        => date('Y-m-d H:i:s'),
                'selections_count' => $totalSelections,
                'is_test'          => true,
            ];
        }

        if ($this->tenant->isSandbox()) {
            throw new ElectionRuleException('This organization is in Unpaid Sandbox / Demo mode. Official voting is locked until payment is verified.');
        }

        if ($generalPollsOpen === null && $this->tenant->isVotingWindowExpired()) {
            throw new ElectionRuleException('The scheduled voting window for this election closed on ' . $this->tenant->pollsCloseLabel() . '.');
        }

        $tokenHash = $this->hashToken($clean);
        $consumedBucket = date('Y-m-d H:00:00');
        $castDate = date('Y-m-d');
        $ballotId = $this->tenant->shortCode . '-' . strtoupper(bin2hex(random_bytes(8)));
        $pollsOpen = $generalPollsOpen ?? $this->tenant->isPollsOpenBySchedule(false);

        $sqliteManual = $this->beginExclusiveLock();
        try {
            // 1. Re-verify closure state under lock
            $closedVal = $this->db->query("SELECT setting_value FROM election_settings WHERE setting_key = 'polls_closed'")->fetchColumn();
            if ($closedVal !== '0') {
                $this->rollbackExclusiveLock($sqliteManual);
                throw new ElectionRuleException('Voting for this election has formally closed.');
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
            if (!$pollsOpen && empty($voterRow['early_vote_allowed'])) {
                $this->rollbackExclusiveLock($sqliteManual);
                throw new ElectionRuleException('Elections are not currently open. Voting opens on ' . $this->tenant->electionDateLabel());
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

            // 4. Record secret ballot selections decoupled from voter identity (date-only)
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
                'success'          => true,
                'ballot_id'        => $ballotId,
                'timestamp'        => date('Y-m-d H:i:s'),
                'selections_count' => $totalSelections,
            ];
        } catch (\Throwable $e) {
            $this->rollbackExclusiveLock($sqliteManual);
            throw $e;
        }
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
            foreach ($pos['candidates'] as $cand) {
                $name = $cand['name'];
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
                'id'            => $posId,
                'title'         => $pos['title'],
                'seats'         => (int)$pos['seats'],
                'minSelections' => (int)$pos['minSelections'],
                'maxSelections' => (int)$pos['maxSelections'],
                'tallies'       => $tallies,
                'classified'    => $classified,
            ];
        }

        $ballotsStmt = $this->db->query('
            SELECT ballot_id, cast_date, COUNT(*) AS selections_count
            FROM votes
            GROUP BY ballot_id, cast_date
            ORDER BY ballot_id DESC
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

            $count = (int)$this->db->query('SELECT COUNT(*) FROM page_visits')->fetchColumn();
            if ($count > self::MAX_PAGE_VISITS) {
                $cutoffStmt = $this->db->prepare('SELECT id FROM page_visits ORDER BY id DESC LIMIT 1 OFFSET :lim');
                $cutoffStmt->bindValue(':lim', self::MAX_PAGE_VISITS, PDO::PARAM_INT);
                $cutoffStmt->execute();
                $cutoffId = $cutoffStmt->fetchColumn();
                if ($cutoffId !== false) {
                    $del = $this->db->prepare('DELETE FROM page_visits WHERE id <= :id');
                    $del->execute([':id' => (int)$cutoffId]);
                }
            }
            return true;
        } catch (\Throwable $e) {
            error_log('recordVisit error: ' . $e->getMessage());
            return false;
        }
    }

    public function getTrafficStats(): array {
        try {
            $totalVisits = (int)$this->db->query('SELECT COUNT(*) FROM page_visits')->fetchColumn();
            $uniqueIps = (int)$this->db->query('SELECT COUNT(DISTINCT ip_address) FROM page_visits')->fetchColumn();
            $testHits = (int)$this->db->query("SELECT COUNT(*) FROM page_visits WHERE route LIKE '%practice%' OR token_label = 'Practice Sandbox'")->fetchColumn();
            $deviceStats = $this->db->query('SELECT device_type, COUNT(*) as hits FROM page_visits GROUP BY device_type ORDER BY hits DESC')->fetchAll(PDO::FETCH_ASSOC);
            $recentVisits = $this->db->query('SELECT id, visited_at, route, token_label, ip_address, country, country_code, device_type FROM page_visits ORDER BY id DESC LIMIT 50')->fetchAll(PDO::FETCH_ASSOC);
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
            return $this->db->query('SELECT id, visited_at, route, token_label, ip_address, country, country_code, device_type, user_agent FROM page_visits ORDER BY id DESC')->fetchAll(PDO::FETCH_ASSOC);
        } catch (\Throwable $e) {
            return [];
        }
    }

    public function recordCheckIn(int $voterId): bool {
        if ($voterId <= 0 || $this->tenant->isStandaloneMode()) {
            return false;
        }
        try {
            $now = date('Y-m-d H:i:s');
            $stmt = $this->db->prepare("
                UPDATE voters
                SET checked_in = 1,
                    checked_in_at = CASE WHEN checked_in_at IS NULL THEN :now1 ELSE checked_in_at END,
                    last_seen_at = :now2,
                    attendance_status = CASE WHEN attendance_status IS NULL OR attendance_status = 'Pending' THEN 'Present' ELSE attendance_status END
                WHERE id = :id
            ");
            return $stmt->execute([':now1' => $now, ':now2' => $now, ':id' => $voterId]);
        } catch (\Throwable $e) {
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
        try {
            $now = date('Y-m-d H:i:s');
            $proxyHolder = ($status === 'Proxy') ? trim((string)$proxyHolder) : null;
            $checkedIn = ($status === 'Present') ? 1 : 0;
            $stmt = $this->db->prepare("
                UPDATE voters
                SET attendance_status = :status,
                    proxy_holder = :proxy,
                    checked_in = CASE WHEN :checked_in = 1 THEN 1 ELSE checked_in END,
                    checked_in_at = CASE WHEN :checked_in2 = 1 AND checked_in_at IS NULL THEN :now ELSE checked_in_at END
                WHERE id = :id
            ");
            return $stmt->execute([
                ':status'      => $status,
                ':proxy'       => $proxyHolder,
                ':checked_in'  => $checkedIn,
                ':checked_in2' => $checkedIn,
                ':now'         => $now,
                ':id'          => $voterId,
            ]);
        } catch (\Throwable $e) {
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
        $quorumCount = $isAgm ? $deliberativeCount : $ballotsCast;
        $isQuorumMet = !$this->tenant->quorumEnabled || ($totalVoters > 0 && (
            $isAgm ? ($deliberativeCount >= $requiredCount || $ballotsCast >= $requiredCount) : ($ballotsCast >= $requiredCount)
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
            'present_live_count' => $presentCount,
            'proxy_count'        => $proxyCount,
            'deliberative_count' => $deliberativeCount,
            'deliberative_pct'   => $deliberativePct,
            'is_quorum_met'      => $isQuorumMet,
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
            if ($allowForceDeleteInReview && $this->tenant->isDesignEditable()) {
                $delStmt = $this->db->prepare("DELETE FROM voters WHERE token_hash NOT IN ({$placeholders})");
            } else {
                $delStmt = $this->db->prepare("DELETE FROM voters WHERE consumed = 0 AND token_hash NOT IN ({$placeholders})");
            }
            $delStmt->execute($validHashes);
            $removed = $delStmt->rowCount();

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
        if ($voterId <= 0 || !$this->tenant->allowEarlyVoting) {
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
                if ($this->tenant->isAgmMode()) {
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

    public function setResultsPublished(bool $published, ?string $publicMode = null): bool {
        if ($published && !$this->isPollsFormallyClosed()) {
            throw new ElectionRuleException('Results cannot be published to members until polls are formally closed.');
        }
        $now = date('Y-m-d H:i:s');
        $val = $published ? '1' : '0';
        $exists = $this->db->query("SELECT setting_key FROM election_settings WHERE setting_key = 'results_published'")->fetchColumn();
        if ($exists) {
            $stmt = $this->db->prepare("UPDATE election_settings SET setting_value = :val, updated_at = :at WHERE setting_key = 'results_published'");
        } else {
            $stmt = $this->db->prepare("INSERT INTO election_settings (setting_key, setting_value, updated_at) VALUES ('results_published', :val, :at)");
        }
        $stmt->execute([':val' => $val, ':at' => $now]);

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

        $auditStmt = $this->db->prepare('INSERT INTO audit_log (action, details, created_at) VALUES (:action, :details, :at)');
        $auditStmt->execute([
            ':action'  => $published ? 'RESULTS_PUBLISHED' : 'RESULTS_UNPUBLISHED',
            ':details' => json_encode(['results_published' => $published, 'public_report_mode' => $effectiveMode]),
            ':at'      => $now,
        ]);
        return true;
    }

    /**
     * Return chronological operational audit log entries (strictly anonymized; zero voter-to-ballot linkage).
     *
     * @return array<int, array{id: int, action: string, details: string, created_at: string}>
     */
    public function getAuditLogEntries(int $limit = 400): array {
        $limit = max(1, min(1000, $limit));
        try {
            $stmt = $this->db->prepare('SELECT id, action, details, created_at FROM audit_log ORDER BY id ASC LIMIT :lim');
            $stmt->bindValue(':lim', $limit, PDO::PARAM_INT);
            $stmt->execute();
            return $stmt->fetchAll(PDO::FETCH_ASSOC) ?: [];
        } catch (\Throwable $e) {
            return [];
        }
    }

    /**
     * Return aggregate email dispatch statistics (zero PII / zero recipient addresses or access codes).
     *
     * @return array{total: int, sent: int, simulated: int, failed: int, first_at: string, last_at: string}
     */
    public function getDispatchSummaryStats(): array {
        $empty = ['total' => 0, 'sent' => 0, 'simulated' => 0, 'failed' => 0, 'first_at' => '', 'last_at' => ''];
        try {
            $row = $this->db->query("
                SELECT
                    COUNT(*) AS total,
                    SUM(CASE WHEN status = 'sent' THEN 1 ELSE 0 END) AS sent_cnt,
                    SUM(CASE WHEN status = 'simulated' THEN 1 ELSE 0 END) AS sim_cnt,
                    SUM(CASE WHEN status NOT IN ('sent', 'simulated') THEN 1 ELSE 0 END) AS fail_cnt,
                    MIN(created_at) AS first_at,
                    MAX(created_at) AS last_at
                FROM dispatch_log
            ")->fetch(PDO::FETCH_ASSOC);
            if (!$row) {
                return $empty;
            }
            return [
                'total'     => (int)($row['total'] ?? 0),
                'sent'      => (int)($row['sent_cnt'] ?? 0),
                'simulated' => (int)($row['sim_cnt'] ?? 0),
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
     *
     * @return array{distinct_ballots: int, total_vote_rows: int, distinct_cast_dates: array<int, string>}
     */
    public function getBallotIntegrityStats(): array {
        try {
            $row = $this->db->query('SELECT COUNT(DISTINCT ballot_id) AS b_cnt, COUNT(*) AS r_cnt FROM votes')->fetch(PDO::FETCH_ASSOC);
            $dates = $this->db->query('SELECT DISTINCT cast_date FROM votes ORDER BY cast_date ASC')->fetchAll(PDO::FETCH_COLUMN) ?: [];
            return [
                'distinct_ballots'    => (int)($row['b_cnt'] ?? 0),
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

    public function setPollsClosed(bool $closed, bool $enforceGuards = true, bool $bypassGuards = false): bool {
        $isProdStrict = (!$this->tenant->isDemo && EE_APP_ENV === 'production' && !defined('EE_TESTING'));
        if (!$closed && $isProdStrict) {
            throw new ElectionRuleException('Production poll closure is final and cannot be reopened.');
        }

        $sqliteManual = $this->beginExclusiveLock();
        try {
            $verifiedQuorum = null;
            if ($closed && $enforceGuards && !$bypassGuards && !$this->tenant->isDemo) {
                if ($this->tenant->tallyRevealDelaySeconds > 0 && time() < $this->tenant->tallyRevealTimestamp) {
                    throw new ElectionRuleException(
                        'Polls cannot be closed before ' . $this->tenant->tallyRevealLabel() . '.'
                    );
                }
                if ($this->tenant->quorumEnabled) {
                    $totalVoters = (int)$this->db->query('SELECT COUNT(*) FROM voters WHERE voting_eligible = 1')->fetchColumn();
                    $requiredCount = $this->tenant->quorumRequired($totalVoters);
                    $ballotsCast = (int)$this->db->query('SELECT COUNT(*) FROM voters WHERE voting_eligible = 1 AND consumed = 1')->fetchColumn();
                    if ($this->tenant->isStandaloneMode()) {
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
                        $verifiedQuorum = $this->getVerifiedMeetingQuorum($requiredCount);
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
            $exists = $this->db->query("SELECT setting_key FROM election_settings WHERE setting_key = 'polls_closed'")->fetchColumn();
            if ($exists) {
                $stmt = $this->db->prepare("UPDATE election_settings SET setting_value = :val, updated_at = :at WHERE setting_key = 'polls_closed'");
            } else {
                $stmt = $this->db->prepare("INSERT INTO election_settings (setting_key, setting_value, updated_at) VALUES ('polls_closed', :val, :at)");
            }
            $stmt->execute([':val' => $val, ':at' => $now]);
            if (!$closed) {
                $unpub = $this->db->prepare("UPDATE election_settings SET setting_value = '0', updated_at = :at WHERE setting_key = 'results_published'");
                $unpub->execute([':at' => $now]);
            }

            $auditStmt = $this->db->prepare('INSERT INTO audit_log (action, details, created_at) VALUES (:action, :details, :at)');
            $auditStmt->execute([
                ':action'  => $closed ? 'POLLS_CLOSED' : 'POLLS_REOPENED',
                ':details' => json_encode(['polls_closed' => $closed, 'verified_quorum' => $verifiedQuorum]),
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
            $stmt = $this->db->prepare('SELECT * FROM runoff_rounds WHERE position_id = :pid ORDER BY round_number DESC LIMIT 1');
            $stmt->execute([':pid' => $posId]);
            $latestPosRunoff = $this->hydrateRunoffRow($stmt->fetch(PDO::FETCH_ASSOC) ?: null);

            if ($latestPosRunoff !== null) {
                $res = $this->getRunoffResults($latestPosRunoff['id']);
                $classified = self::classifyCutoffSeats($res['tallies'], $latestPosRunoff['seats_to_fill']);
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

    public function castRunoffBallot(string $token, array $selectedCandidates): array {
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
        if ($count < 1) {
            throw new ElectionRuleException('Please select at least 1 candidate for the tie-break run-off ballot.');
        }
        if (count($unique) !== $count) {
            throw new ElectionRuleException('Duplicate candidate selections are not allowed.');
        }

        if ($this->isDryRunToken($token)) {
            $active = $this->getActiveRunoffRound();
            if ($active === null) {
                throw new ElectionRuleException('No tie-break run-off poll is currently open.');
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
                'success'          => true,
                'ballot_id'        => $this->tenant->shortCode . '-TEST-' . strtoupper(bin2hex(random_bytes(6))),
                'timestamp'        => date('Y-m-d H:i:s'),
                'selections_count' => $count,
                'is_test'          => true,
                'is_runoff'        => true,
                'runoff_round'     => $active['round_number'],
            ];
        }

        $tokenHash = $this->hashToken($clean);
        $consumedBucket = date('Y-m-d H:00:00');
        $castDate = date('Y-m-d');

        $sqliteManual = $this->beginExclusiveLock();
        try {
            $roundRow = $this->db->query("SELECT * FROM runoff_rounds WHERE status = 'open' ORDER BY round_number DESC LIMIT 1")->fetch(PDO::FETCH_ASSOC);
            $activeRound = $this->hydrateRunoffRow($roundRow ?: null);
            if ($activeRound === null) {
                throw new ElectionRuleException('No tie-break run-off poll is currently open.');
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

            $ballotId = $this->tenant->shortCode . '-R' . $activeRound['round_number'] . '-' . strtoupper(bin2hex(random_bytes(6)));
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
                'success'          => true,
                'ballot_id'        => $ballotId,
                'timestamp'        => date('Y-m-d H:i:s'),
                'selections_count' => $count,
                'is_runoff'        => true,
                'runoff_round'     => $activeRound['round_number'],
            ];
        } catch (\Throwable $e) {
            $this->rollbackExclusiveLock($sqliteManual);
            if ($e instanceof ElectionRuleException) {
                throw $e;
            }
            throw new ElectionRuleException('Unable to record your run-off ballot right now.');
        }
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
            $stmt = $this->db->prepare("UPDATE runoff_rounds SET status = 'closed', closed_at = :at WHERE id = :id AND status = 'open'");
            $stmt->execute([':at' => $now, ':id' => $roundId]);
            if ($stmt->rowCount() !== 1) {
                $this->rollbackExclusiveLock($sqliteManual);
                throw new ElectionRuleException('Run-off round is not open or does not exist.');
            }
            $auditStmt = $this->db->prepare('INSERT INTO audit_log (action, details, created_at) VALUES (:action, :details, :at)');
            $auditStmt->execute([
                ':action'  => 'RUNOFF_CLOSED',
                ':details' => json_encode(['round_id' => $roundId]),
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
        $allowed = (($this->tenant->isDemo || $this->tenant->isSandbox() || $this->tenant->isDesignEditable()) && $allowForDemo)
            || ($forFinalization && $this->tenant->isInReviewMode())
            || EE_APP_ENV === 'preview'
            || EE_APP_ENV === 'development'
            || defined('EE_TESTING');
        if (!$allowed) {
            throw new ElectionRuleException('Election reset is strictly prohibited on live production organizations.');
        }

        $sqliteManual = $this->beginExclusiveLock();
        try {
            $this->db->exec('DELETE FROM votes');
            $this->db->exec('DELETE FROM runoff_votes');
            $this->db->exec('DELETE FROM runoff_ballot_consumption');
            $this->db->exec('DELETE FROM runoff_rounds');
            $this->db->exec('DELETE FROM audit_log');
            try {
                $this->db->exec('DELETE FROM dispatch_log');
            } catch (\Throwable $ignored) {
            }
            $this->db->exec("UPDATE voters SET consumed = 0, consumed_at = NULL, attendance_status = 'Pending', proxy_holder = NULL, checked_in = 0, checked_in_at = NULL, last_seen_at = NULL, early_vote_allowed = 0");
            $now = date('Y-m-d H:i:s');
            $stmt = $this->db->prepare("UPDATE election_settings SET setting_value = '0', updated_at = :at WHERE setting_key = 'polls_closed'");
            $stmt->execute([':at' => $now]);
            $unpubStmt = $this->db->prepare("UPDATE election_settings SET setting_value = '0', updated_at = :at WHERE setting_key = 'results_published'");
            $unpubStmt->execute([':at' => $now]);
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
}
