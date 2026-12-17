<?php
namespace ElectionEngine;

use PDO;
use InvalidArgumentException;
use RuntimeException;
use ZipArchive;
use DOMDocument;

/**
 * Integrated Nominations Engine:
 *  - Member-facing nomination submissions across all positions (Chair down to Exec Comm)
 *    strictly constrained to members in good standing (voting_eligible = 1).
 *  - Electoral Committee-only Nominations Register with Accept / Decline workflow.
 *  - Folder & ZIP ingestion matching accepted nominees' passport photos & goals write-ups.
 *  - Final Submit processing to auto-populate the official /nominees list and ballot.
 */
class NominationEngine {
    private TenantConfig $tenant;
    private PDO $db;
    private VoteEngine $voteEngine;

    public function __construct(TenantConfig $tenant, ?PDO $db = null) {
        $this->tenant = $tenant;
        $this->db = $db ?? Database::forTenant($tenant);
        $this->voteEngine = new VoteEngine($tenant, $this->db);
        $this->ensureSchema();
    }

    private function ensureSchema(): void {
        if ($this->tenant->dbType === 'sqlite') {
            $this->db->exec("
                CREATE TABLE IF NOT EXISTS nominations (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    position_id TEXT NOT NULL,
                    nominee_voter_id INTEGER NOT NULL,
                    nominator_voter_id INTEGER NOT NULL DEFAULT 0,
                    source TEXT NOT NULL DEFAULT 'online',
                    submitted_at DATETIME NOT NULL,
                    UNIQUE(position_id, nominee_voter_id, nominator_voter_id)
                );
                CREATE INDEX IF NOT EXISTS idx_nominations_position ON nominations(position_id);
                CREATE INDEX IF NOT EXISTS idx_nominations_nominee ON nominations(nominee_voter_id);

                CREATE TABLE IF NOT EXISTS nomination_decisions (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    position_id TEXT NOT NULL,
                    nominee_voter_id INTEGER NOT NULL,
                    status TEXT NOT NULL DEFAULT 'pending',
                    photo_url TEXT DEFAULT '',
                    writeup_text TEXT DEFAULT '',
                    notified_at DATETIME NULL,
                    request_sent_at DATETIME NULL,
                    consent_confirmed_at DATETIME NULL,
                    consent_basis TEXT NOT NULL DEFAULT '',
                    updated_at DATETIME NOT NULL,
                    UNIQUE(position_id, nominee_voter_id)
                );
                CREATE INDEX IF NOT EXISTS idx_nom_decisions_pos_status ON nomination_decisions(position_id, status);

                CREATE TABLE IF NOT EXISTS nominee_dispatch_log (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    position_id TEXT NOT NULL,
                    nominee_voter_id INTEGER NOT NULL,
                    email_type TEXT NOT NULL,
                    recipient_email TEXT NOT NULL,
                    status TEXT NOT NULL DEFAULT 'sending',
                    transport TEXT NOT NULL DEFAULT '',
                    dispatched_at DATETIME NOT NULL,
                    note TEXT DEFAULT ''
                );
                CREATE INDEX IF NOT EXISTS idx_nom_dispatch_lookup ON nominee_dispatch_log(position_id, nominee_voter_id, email_type, id);
            ");
            $ndCols = array_column($this->db->query('PRAGMA table_info(nomination_decisions)')->fetchAll(PDO::FETCH_ASSOC), 'name');
            foreach ([
                'notified_at'          => 'ALTER TABLE nomination_decisions ADD COLUMN notified_at DATETIME NULL',
                'consent_confirmed_at' => 'ALTER TABLE nomination_decisions ADD COLUMN consent_confirmed_at DATETIME NULL',
                'consent_basis'        => "ALTER TABLE nomination_decisions ADD COLUMN consent_basis TEXT NOT NULL DEFAULT ''",
            ] as $colName => $alterSql) {
                if (!in_array($colName, $ndCols, true)) {
                    try {
                        $this->db->exec($alterSql);
                    } catch (\Throwable $e) {
                        if (stripos($e->getMessage(), 'duplicate column') === false) {
                            throw $e;
                        }
                    }
                }
            }
            $stmt = $this->db->prepare("INSERT OR IGNORE INTO election_settings (setting_key, setting_value, updated_at) VALUES ('nominations_open', '1', :at)");
            $stmt->execute([':at' => date('Y-m-d H:i:s')]);
        } else {
            $this->db->exec("
                CREATE TABLE IF NOT EXISTS nominations (
                    id INT AUTO_INCREMENT PRIMARY KEY,
                    position_id VARCHAR(64) NOT NULL,
                    nominee_voter_id INT NOT NULL,
                    nominator_voter_id INT NOT NULL DEFAULT 0,
                    source VARCHAR(20) NOT NULL DEFAULT 'online',
                    submitted_at DATETIME NOT NULL,
                    UNIQUE KEY uq_nominations_entry (position_id, nominee_voter_id, nominator_voter_id),
                    INDEX idx_nominations_position (position_id),
                    INDEX idx_nominations_nominee (nominee_voter_id)
                ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

                CREATE TABLE IF NOT EXISTS nomination_decisions (
                    id INT AUTO_INCREMENT PRIMARY KEY,
                    position_id VARCHAR(64) NOT NULL,
                    nominee_voter_id INT NOT NULL,
                    status VARCHAR(20) NOT NULL DEFAULT 'pending',
                    photo_url VARCHAR(255) DEFAULT '',
                    writeup_text TEXT NULL,
                    notified_at DATETIME NULL,
                    request_sent_at DATETIME NULL,
                    consent_confirmed_at DATETIME NULL,
                    consent_basis VARCHAR(64) NOT NULL DEFAULT '',
                    updated_at DATETIME NOT NULL,
                    UNIQUE KEY uq_nom_decisions_pos_nom (position_id, nominee_voter_id),
                    INDEX idx_nom_decisions_pos_status (position_id, status)
                ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

                CREATE TABLE IF NOT EXISTS nominee_dispatch_log (
                    id INT AUTO_INCREMENT PRIMARY KEY,
                    position_id VARCHAR(64) NOT NULL,
                    nominee_voter_id INT NOT NULL,
                    email_type VARCHAR(32) NOT NULL,
                    recipient_email VARCHAR(160) NOT NULL,
                    status VARCHAR(32) NOT NULL DEFAULT 'sending',
                    transport VARCHAR(40) NOT NULL DEFAULT '',
                    dispatched_at DATETIME NOT NULL,
                    note VARCHAR(240) DEFAULT '',
                    INDEX idx_nom_dispatch_lookup (position_id, nominee_voter_id, email_type, id)
                ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;
            ");
            $mysqlNdCols = array_column($this->db->query('SHOW COLUMNS FROM nomination_decisions')->fetchAll(PDO::FETCH_ASSOC), 'Field');
            foreach ([
                'notified_at'          => 'ALTER TABLE nomination_decisions ADD COLUMN notified_at DATETIME NULL AFTER writeup_text',
                'consent_confirmed_at' => 'ALTER TABLE nomination_decisions ADD COLUMN consent_confirmed_at DATETIME NULL AFTER request_sent_at',
                'consent_basis'        => "ALTER TABLE nomination_decisions ADD COLUMN consent_basis VARCHAR(64) NOT NULL DEFAULT '' AFTER consent_confirmed_at",
            ] as $colName => $alterSql) {
                if (!in_array($colName, $mysqlNdCols, true)) {
                    try {
                        $this->db->exec($alterSql);
                    } catch (\Throwable $e) {
                        if (stripos($e->getMessage(), 'Duplicate column') === false) {
                            throw $e;
                        }
                    }
                }
            }
            $stmt = $this->db->prepare("INSERT IGNORE INTO election_settings (setting_key, setting_value, updated_at) VALUES ('nominations_open', '1', :at)");
            $stmt->execute([':at' => date('Y-m-d H:i:s')]);
        }
    }

    public function getSetting(string $key, string $default = ''): string {
        $stmt = $this->db->prepare('SELECT setting_value FROM election_settings WHERE setting_key = :k LIMIT 1');
        $stmt->execute([':k' => $key]);
        $val = $stmt->fetchColumn();
        return $val === false ? $default : (string)$val;
    }

    public function setSetting(string $key, string $value): void {
        $now = date('Y-m-d H:i:s');
        $exists = $this->db->prepare('SELECT setting_key FROM election_settings WHERE setting_key = :k LIMIT 1');
        $exists->execute([':k' => $key]);
        if ($exists->fetchColumn() !== false) {
            $upd = $this->db->prepare('UPDATE election_settings SET setting_value = :v, updated_at = :at WHERE setting_key = :k');
            $upd->execute([':v' => $value, ':at' => $now, ':k' => $key]);
        } else {
            $ins = $this->db->prepare('INSERT INTO election_settings (setting_key, setting_value, updated_at) VALUES (:k, :v, :at)');
            $ins->execute([':k' => $key, ':v' => $value, ':at' => $now]);
        }
    }

    /**
     * Execute a mutation under the per-tenant exclusive lock (for non-demo tenants),
     * refreshing tenant config before running the callback so concurrent finalization/freeze cannot race.
     */
    private function runUnderTenantLock(callable $callback): mixed {
        if ($this->tenant->isDemo) {
            return $callback();
        }
        return TenantManager::withTenantLock($this->tenant->tenantId, function () use ($callback): mixed {
            if (is_file($this->tenant->tenantDir . '/config.json')) {
                $reloaded = TenantManager::loadTenant($this->tenant->tenantId, $this->tenant->baseUrlPath);
                if ($reloaded === null) {
                    throw new ElectionRuleException('Target election portal no longer exists.');
                }
                $this->tenant = $reloaded;
                $this->voteEngine = new VoteEngine($reloaded, $this->db);
            }
            return $callback();
        });
    }

    /**
     * Centralized mutability guard: blocks nomination mutations when polls are formally closed,
     * official voting has begun, or portal design is locked/finalized.
     */
    public function assertNominationsMutable(string $actionLabel = 'Nominations'): void {
        if ($this->tenant->isDemo) {
            return;
        }
        if ($this->voteEngine->isPollsFormallyClosed()) {
            throw new ElectionRuleException("{$actionLabel} cannot be modified after polls have formally closed.");
        }
        if (!$this->tenant->isSandbox() && $this->voteEngine->hasOfficialBallots()) {
            throw new ElectionRuleException("{$actionLabel} cannot be modified after official voting has begun.");
        }
        if (!$this->tenant->isDesignEditable()) {
            $reason = $this->tenant->designLockReason();
            throw new ElectionRuleException(
                $reason !== ''
                    ? ("{$actionLabel} cannot be modified because the portal design is locked. " . $reason)
                    : "{$actionLabel} cannot be modified because the portal design is locked or finalized."
            );
        }
    }

    public function isNominationsOpen(): bool {
        if (!$this->tenant->isDemo) {
            if ($this->voteEngine->isPollsFormallyClosed()) {
                return false;
            }
            if (!$this->tenant->isSandbox() && $this->voteEngine->hasOfficialBallots()) {
                return false;
            }
            if (!$this->tenant->isDesignEditable()) {
                return false;
            }
        }
        return $this->getSetting('nominations_open', '1') === '1';
    }

    public function setNominationsOpen(bool $open): void {
        $this->runUnderTenantLock(function () use ($open): void {
            $this->assertNominationsMutable('Nominations window');
            $this->setSetting('nominations_open', $open ? '1' : '0');
            $this->recordAudit($open ? 'NOMINATIONS_OPENED' : 'NOMINATIONS_CLOSED', ['open' => $open]);
        });
    }

    public function getLastProcessedAt(): string {
        return $this->getSetting('nominations_processed_at', '');
    }

    /**
     * All members in good standing (voting_eligible = 1), sorted alphabetically.
     * Public callers receive zero PII (only id, member_name, member_group).
     *
     * @return array<int, array<string, mixed>>
     */
    public function getGoodStandingMembers(bool $includeContact = false): array {
        $cols = $includeContact
            ? 'id, member_name, member_group, email, telephone'
            : 'id, member_name, member_group';
        $sql = "SELECT {$cols} FROM voters WHERE voting_eligible = 1 ORDER BY member_name COLLATE NOCASE ASC";
        return $this->db->query($sql)->fetchAll(PDO::FETCH_ASSOC);
    }

    /**
     * Verify a member in good standing strictly by their Personal Access Code.
     * Unauthenticated email-only lookup is explicitly refused to prevent member impersonation.
     *
     * @return array<string, mixed>|null
     */
    public function verifyNominator(string $credential): ?array {
        $credential = trim($credential);
        if ($credential === '') {
            return null;
        }

        // Explicitly reject raw email-only impersonation attempts
        if (str_contains($credential, '@')) {
            return null;
        }

        // Personal Access Code match via VoteEngine HMAC verification
        $verified = $this->voteEngine->verifyToken($credential, false);
        if (is_array($verified) && !empty($verified['id']) && !empty($verified['voting_eligible'])) {
            return [
                'id'              => (int)$verified['id'],
                'member_name'     => (string)$verified['member_name'],
                'member_group'    => (string)($verified['member_group'] ?? 'Member'),
                'voting_eligible' => 1,
                'is_test'         => false,
            ];
        }

        // Demo/Sandbox dry-run token helper maps to first eligible member (tagged as rehearsal)
        if (is_array($verified) && !empty($verified['is_test']) && ($this->tenant->isDemo || $this->tenant->isSandbox())) {
            $first = $this->db->query('SELECT id, member_name, member_group, voting_eligible FROM voters WHERE voting_eligible = 1 ORDER BY id ASC LIMIT 1')->fetch(PDO::FETCH_ASSOC);
            if ($first) {
                $first['is_test'] = true;
                return $first;
            }
        }

        return null;
    }

    /**
     * Return a nominator's existing online nominations keyed by position_id => int[] nominee_voter_ids.
     *
     * @return array<string, array<int, int>>
     */
    public function getNominatorSelections(int $nominatorVoterId): array {
        if ($nominatorVoterId <= 0) {
            return [];
        }
        $stmt = $this->db->prepare('
            SELECT position_id, nominee_voter_id
            FROM nominations
            WHERE nominator_voter_id = :nid
            ORDER BY id ASC
        ');
        $stmt->execute([':nid' => $nominatorVoterId]);
        $out = [];
        foreach ($stmt->fetchAll(PDO::FETCH_ASSOC) as $r) {
            $out[(string)$r['position_id']][] = (int)$r['nominee_voter_id'];
        }
        return $out;
    }

    /**
     * Submit a member (or committee) nomination form across positions (Chair -> ... -> Exec Comm).
     *
     * @param array<string, mixed> $selectionsByPosition position_id => int|int[]
     * @return array{submitted_count: int, positions_filled: int, entries: array<int, array<string, mixed>>}
     */
    public function submitNominationForm(int $nominatorVoterId, array $selectionsByPosition, string $source = 'online'): array {
        return $this->runUnderTenantLock(function () use ($nominatorVoterId, $selectionsByPosition, $source): array {
            $this->assertNominationsMutable('Nominations');

        $positionsById = [];
        foreach ($this->tenant->positions as $pos) {
            $positionsById[(string)$pos['id']] = $pos;
        }

        // Pre-validate scalar positive integer nominee IDs before locking
        $parsedSelections = [];
        foreach ($positionsById as $posId => $pos) {
            if (!array_key_exists($posId, $selectionsByPosition)) {
                continue;
            }
            $rawSel = $selectionsByPosition[$posId];
            $ids = is_array($rawSel) ? $rawSel : [$rawSel];
            $maxSlots = max(1, min(TenantConfig::MAX_SEATS_PER_POSITION, (int)($pos['configuredSeats'] ?? $pos['seats'] ?? 1)));
            $pickedForPos = [];
            foreach ($ids as $rawId) {
                if (is_string($rawId)) {
                    $trimmed = trim($rawId);
                    if ($trimmed === '' || $trimmed === '0') {
                        continue;
                    }
                    if (!ctype_digit($trimmed)) {
                        throw new InvalidArgumentException("Invalid nominee identifier supplied for {$pos['title']}.");
                    }
                    $vid = (int)$trimmed;
                } elseif (is_int($rawId)) {
                    if ($rawId === 0) {
                        continue;
                    }
                    if ($rawId < 0) {
                        throw new InvalidArgumentException("Invalid nominee identifier supplied for {$pos['title']}.");
                    }
                    $vid = $rawId;
                } else {
                    throw new InvalidArgumentException("Invalid nominee identifier format supplied for {$pos['title']}.");
                }
                if ($vid <= 0) {
                    continue;
                }
                if (in_array($vid, $pickedForPos, true)) {
                    continue;
                }
                if (count($pickedForPos) >= $maxSlots) {
                    break;
                }
                $pickedForPos[] = $vid;
            }
            if (!empty($pickedForPos)) {
                $parsedSelections[$posId] = $pickedForPos;
            }
        }

        if (empty($parsedSelections) && $source !== 'online') {
            throw new InvalidArgumentException('Please select at least one member in good standing to nominate.');
        }

        $now = date('Y-m-d H:i:s');
        $isSqlite = ($this->tenant->dbType === 'sqlite');
        $startedTx = false;
        if ($isSqlite) {
            $this->db->exec('BEGIN IMMEDIATE');
            $startedTx = true;
        } elseif (!$this->db->inTransaction()) {
            $this->db->beginTransaction();
            $startedTx = true;
        }

        try {
            // Re-verify closure, official-voting freeze, and nominations-open window UNDER exclusive write lock
            $this->assertNominationsMutable('Nominations');
            if ($source === 'online' && $this->getSetting('nominations_open', '1') !== '1') {
                throw new ElectionRuleException('The nominations period is currently closed.');
            }

            if ($source === 'online') {
                $chk = $this->db->prepare('SELECT id FROM voters WHERE id = :id AND voting_eligible = 1 LIMIT 1');
                $chk->execute([':id' => $nominatorVoterId]);
                if (!$chk->fetchColumn()) {
                    throw new ElectionRuleException('Only members in good standing may submit nominations.');
                }
                if (empty($parsedSelections)) {
                    $hasExistingStmt = $this->db->prepare("SELECT COUNT(*) FROM nominations WHERE nominator_voter_id = :nid AND source = 'online'");
                    $hasExistingStmt->execute([':nid' => $nominatorVoterId]);
                    if ((int)$hasExistingStmt->fetchColumn() === 0) {
                        throw new InvalidArgumentException('Please select at least one member in good standing to nominate.');
                    }
                }
            } else {
                $nominatorVoterId = max(0, $nominatorVoterId);
            }

            $goodStanding = [];
            foreach ($this->getGoodStandingMembers(false) as $m) {
                $goodStanding[(int)$m['id']] = $m;
            }

            $cleanEntries = [];
            $positionsTouched = [];
            foreach ($parsedSelections as $posId => $pickedForPos) {
                $pos = $positionsById[$posId];
                foreach ($pickedForPos as $vid) {
                    if (!isset($goodStanding[$vid])) {
                        throw new InvalidArgumentException("Selected nominee ID {$vid} is not a member in good standing.");
                    }
                    if ($source === 'online' && !$this->tenant->allowSelfNomination && $vid === $nominatorVoterId) {
                        throw new ElectionRuleException('Self-nomination is not permitted under this organization\'s election rules. Please select another member in good standing.');
                    }
                    $cleanEntries[] = [
                        'position_id'    => $posId,
                        'position_title' => (string)$pos['title'],
                        'nominee_id'     => $vid,
                        'nominee_name'   => (string)$goodStanding[$vid]['member_name'],
                    ];
                }
                $positionsTouched[$posId] = true;
            }

            if ($source === 'online') {
                // Allow a member to cleanly revise their own online nomination form while nominations remain open
                $delOwn = $this->db->prepare("DELETE FROM nominations WHERE nominator_voter_id = :nid AND source = 'online'");
                $delOwn->execute([':nid' => $nominatorVoterId]);
            }

            $insertIgnore = ($this->tenant->dbType === 'sqlite') ? 'INSERT OR IGNORE INTO' : 'INSERT IGNORE INTO';
            $insNom = $this->db->prepare("
                {$insertIgnore} nominations (position_id, nominee_voter_id, nominator_voter_id, source, submitted_at)
                VALUES (:pos, :nom, :by, :src, :at)
            ");
            $insDec = $this->db->prepare("
                {$insertIgnore} nomination_decisions (position_id, nominee_voter_id, status, photo_url, writeup_text, updated_at)
                VALUES (:pos, :nom, 'pending', '', '', :at)
            ");

            $insertedEntries = [];
            $insertedPositions = [];
            foreach ($cleanEntries as $e) {
                $insNom->execute([
                    ':pos' => $e['position_id'],
                    ':nom' => $e['nominee_id'],
                    ':by'  => $nominatorVoterId,
                    ':src' => $source,
                    ':at'  => $now,
                ]);
                $wasInserted = $insNom->rowCount() > 0;
                if ($wasInserted) {
                    $insertedEntries[] = $e;
                    $insertedPositions[$e['position_id']] = true;
                    $insDec->execute([
                        ':pos' => $e['position_id'],
                        ':nom' => $e['nominee_id'],
                        ':at'  => $now,
                    ]);
                }
            }

            if ($source !== 'online' && empty($insertedEntries)) {
                throw new ElectionRuleException('That member is already nominated by the committee for the selected position(s).');
            }

            // Capture any previously accepted decisions losing their last backing nomination so we also prune published config.json
            $orphanedAccepted = [];
            if (!$this->tenant->isDemo) {
                $orphanedAccepted = $this->db->query("
                    SELECT d.position_id, d.nominee_voter_id, COALESCE(v.token_hash, '') AS token_hash
                    FROM nomination_decisions d
                    LEFT JOIN voters v ON v.id = d.nominee_voter_id
                    WHERE d.status = 'accepted'
                      AND NOT EXISTS (
                          SELECT 1 FROM nominations n
                          WHERE n.position_id = d.position_id
                            AND n.nominee_voter_id = d.nominee_voter_id
                      )
                ")->fetchAll(PDO::FETCH_ASSOC);
            }

            $cfgFile = $this->tenant->tenantDir . '/config.json';
            $origCfgBytes = null;
            $configMutated = false;
            if (!empty($orphanedAccepted)) {
                $rawBackup = is_file($cfgFile) ? file_get_contents($cfgFile) : false;
                if (!is_string($rawBackup) || $rawBackup === '') {
                    throw new RuntimeException('Unable to read tenant configuration backup before pruning withdrawn nominee.');
                }
                $origCfgBytes = $rawBackup;
            }

            // Reconcile decision rows: invalidate ANY decision (including previously accepted) that no longer has any backing nomination
            $this->db->exec("
                DELETE FROM nomination_decisions
                WHERE NOT EXISTS (
                    SELECT 1 FROM nominations n
                    WHERE n.position_id = nomination_decisions.position_id
                      AND n.nominee_voter_id = nomination_decisions.nominee_voter_id
                )
            ");

            // Prune any previously accepted & published nominee whose last supporting nomination was just withdrawn
            foreach ($orphanedAccepted as $orph) {
                $pruned = TenantManager::removeNomineeCandidateFromTenant(
                    $this->tenant->tenantId,
                    (string)$orph['position_id'],
                    (int)$orph['nominee_voter_id'],
                    (string)$orph['token_hash'],
                    true
                );
                if ($pruned) {
                    $configMutated = true;
                }
            }

            if ($startedTx) {
                if ($isSqlite) {
                    $this->db->exec('COMMIT');
                } else {
                    $this->db->commit();
                }
            }
            if ($configMutated) {
                $reloaded = TenantManager::loadTenant($this->tenant->tenantId, $this->tenant->baseUrlPath);
                if ($reloaded !== null) {
                    $this->tenant = $reloaded;
                }
            }
        } catch (\Throwable $ex) {
            if ($startedTx) {
                if ($isSqlite) {
                    @$this->db->exec('ROLLBACK');
                } elseif ($this->db->inTransaction()) {
                    $this->db->rollBack();
                }
            }
            if (!empty($configMutated) && is_string($origCfgBytes) && $origCfgBytes !== '') {
                $decodedOrig = json_decode($origCfgBytes, true);
                if (is_array($decodedOrig)) {
                    TenantManager::writeJsonAtomic($cfgFile, $decodedOrig);
                }
            }
            throw $ex;
        }

        $this->recordAudit('NOMINATION_SUBMITTED', [
            'source'           => $source,
            'nominator_id'     => $nominatorVoterId,
            'submitted_count'  => count($insertedEntries),
            'positions_filled' => count($insertedPositions),
        ]);

            return [
                'submitted_count'  => count($insertedEntries),
                'positions_filled' => count($insertedPositions),
                'entries'          => $insertedEntries,
            ];
        });
    }

    /**
     * Committee-only view of all nominations grouped in exact ballot position order (Chair -> ... -> Exec Comm).
     *
     * @return array{positions: array<int, array<string, mixed>>, summary: array<string, int>}
     */
    public function getCommitteeNominationsByPosition(): array {
        $rows = $this->db->query("
            SELECT
                d.position_id,
                d.nominee_voter_id,
                d.status,
                d.photo_url,
                d.writeup_text,
                d.notified_at,
                d.request_sent_at,
                d.consent_confirmed_at,
                d.consent_basis,
                d.updated_at,
                v.member_name,
                v.member_group,
                v.email,
                v.telephone,
                (
                    SELECT COUNT(*) FROM nominations n
                    WHERE n.position_id = d.position_id
                      AND n.nominee_voter_id = d.nominee_voter_id
                      AND (
                          n.nominator_voter_id = 0
                          OR EXISTS (
                              SELECT 1 FROM voters nv
                              WHERE nv.id = n.nominator_voter_id AND nv.voting_eligible = 1
                          )
                      )
                ) AS nomination_count
            FROM nomination_decisions d
            INNER JOIN voters v ON v.id = d.nominee_voter_id AND v.voting_eligible = 1
            ORDER BY nomination_count DESC, v.member_name COLLATE NOCASE ASC
        ")->fetchAll(PDO::FETCH_ASSOC);

        $byPos = [];
        $summary = [
            'total_entries'        => 0,
            'total_submissions'    => 0,
            'accepted_count'       => 0,
            'declined_count'       => 0,
            'pending_count'        => 0,
            'notified_count'       => 0,
            'photos_ready_count'   => 0,
            'writeups_ready_count' => 0,
        ];

        foreach ($rows as $r) {
            $posId = (string)$r['position_id'];
            $st = (string)$r['status'];
            $count = (int)$r['nomination_count'];
            $summary['total_entries']++;
            $summary['total_submissions'] += $count;
            if (trim((string)($r['notified_at'] ?? '')) !== '') {
                $summary['notified_count']++;
            }
            if ($st === 'accepted') {
                $summary['accepted_count']++;
                if (trim((string)$r['photo_url']) !== '') {
                    $summary['photos_ready_count']++;
                }
                if (trim((string)$r['writeup_text']) !== '') {
                    $summary['writeups_ready_count']++;
                }
            } elseif ($st === 'declined') {
                $summary['declined_count']++;
            } else {
                $summary['pending_count']++;
            }
            $nomEmail = trim((string)($r['email'] ?? ''));
            if ($nomEmail === '' && $this->tenant->isDemo) {
                $slugEmail = strtolower(trim((string)preg_replace('/[^a-zA-Z0-9]+/', '.', (string)$r['member_name']), '.'));
                $nomEmail = ($slugEmail !== '' ? $slugEmail : ('voter' . (int)$r['nominee_voter_id'])) . '@demo.example';
            }
            $byPos[$posId][] = [
                'position_id'      => $posId,
                'nominee_voter_id' => (int)$r['nominee_voter_id'],
                'member_name'      => (string)$r['member_name'],
                'member_group'     => (string)($r['member_group'] ?? 'Member'),
                'email'            => $nomEmail,
                'telephone'        => trim((string)($r['telephone'] ?? '')),
                'nomination_count' => $count,
                'status'           => $st,
                'photo_url'        => trim((string)($r['photo_url'] ?? '')),
                'writeup_text'     => trim((string)($r['writeup_text'] ?? '')),
                'notified_at'          => (string)($r['notified_at'] ?? ''),
                'request_sent_at'      => (string)($r['request_sent_at'] ?? ''),
                'consent_confirmed_at' => (string)($r['consent_confirmed_at'] ?? ''),
                'consent_basis'        => (string)($r['consent_basis'] ?? ''),
                'updated_at'           => (string)($r['updated_at'] ?? ''),
            ];
        }

        $ordered = [];
        foreach ($this->tenant->positions as $pos) {
            $pid = (string)$pos['id'];
            $ordered[] = [
                'position_id'    => $pid,
                'position_title' => (string)$pos['title'],
                'description'    => (string)($pos['description'] ?? ''),
                'seats'          => (int)($pos['configuredSeats'] ?? $pos['seats']),
                'nominees'       => $byPos[$pid] ?? [],
            ];
        }

        return [
            'positions' => $ordered,
            'summary'   => $summary,
        ];
    }

    /**
     * Set Accept / Decline / Pending status for a nominated member on a specific position,
     * recording a verifiable candidate acceptance/publication basis when accepted (#224 M-02).
     *
     * @return array<string, mixed>
     */
    public function setNomineeDecision(string $positionId, int $nomineeVoterId, string $status, string $consentBasis = ''): array {
        $status = strtolower(trim($status));
        if (!in_array($status, ['pending', 'accepted', 'declined'], true)) {
            throw new InvalidArgumentException("Invalid decision status '{$status}'.");
        }
        $allowedBases = ['committee_verified_acceptance', 'written_acceptance_on_file', 'nominee_self_submitted_confirmed'];
        $cleanBasis = trim($consentBasis);
        if ($cleanBasis !== '' && !in_array($cleanBasis, $allowedBases, true)) {
            throw new InvalidArgumentException("Invalid candidate acceptance basis '{$cleanBasis}'.");
        }
        return $this->runUnderTenantLock(function () use ($positionId, $nomineeVoterId, $status, $cleanBasis): array {
            $this->assertNominationsMutable('Nomination decisions');
            $cfgFile = $this->tenant->tenantDir . '/config.json';
            $origCfgBytes = false;
            if (!$this->tenant->isDemo && $status !== 'accepted') {
                $origCfgBytes = is_file($cfgFile) ? file_get_contents($cfgFile) : false;
                if (!is_string($origCfgBytes) || $origCfgBytes === '') {
                    throw new RuntimeException('Unable to read tenant configuration backup before updating nomination decision.');
                }
            }

            $isSqlite = ($this->tenant->dbType === 'sqlite');
            $txStarted = false;
            $configMutated = false;
            $now = date('Y-m-d H:i:s');
            $resolvedBasis = '';
            $consentAt = null;
            try {
                if ($isSqlite) {
                    $this->db->exec('BEGIN IMMEDIATE');
                    $txStarted = true;
                } elseif (!$this->db->inTransaction()) {
                    $this->db->beginTransaction();
                    $txStarted = true;
                }

                if ($status === 'accepted') {
                    // Never infer publication consent solely from an earlier nomination submission;
                    // committee acceptance records explicit committee-verified attestation (or written/confirmed basis).
                    $resolvedBasis = $cleanBasis !== '' ? $cleanBasis : 'committee_verified_acceptance';
                    $consentAt = $now;
                }

                $stmt = $this->db->prepare('
                    UPDATE nomination_decisions
                    SET status = :st,
                        consent_confirmed_at = :cat,
                        consent_basis = :cbasis,
                        updated_at = :at
                    WHERE position_id = :pos AND nominee_voter_id = :vid
                ');
                $stmt->execute([
                    ':st'     => $status,
                    ':cat'    => $consentAt,
                    ':cbasis' => $resolvedBasis,
                    ':at'     => $now,
                    ':pos'    => $positionId,
                    ':vid'    => $nomineeVoterId,
                ]);
                if ($stmt->rowCount() < 1) {
                    throw new InvalidArgumentException('Nomination entry not found for that position and member.');
                }

                // Immediately prune a declined or un-accepted nominee out of published config.json so they can never stay on the ballot
                if (!$this->tenant->isDemo && $status !== 'accepted') {
                    $hStmt = $this->db->prepare('SELECT token_hash FROM voters WHERE id = :vid LIMIT 1');
                    $hStmt->execute([':vid' => $nomineeVoterId]);
                    $nomHash = (string)($hStmt->fetchColumn() ?: '');
                    $configMutated = TenantManager::removeNomineeCandidateFromTenant(
                        $this->tenant->tenantId,
                        $positionId,
                        $nomineeVoterId,
                        $nomHash,
                        true
                    );
                }

                if ($isSqlite) {
                    $this->db->exec('COMMIT');
                } elseif ($txStarted) {
                    $this->db->commit();
                }
            } catch (\Throwable $e) {
                if ($txStarted) {
                    try {
                        if ($isSqlite) {
                            $this->db->exec('ROLLBACK');
                        } elseif ($this->db->inTransaction()) {
                            $this->db->rollBack();
                        }
                    } catch (\Throwable $ignored) {
                    }
                }
                if ($configMutated && is_string($origCfgBytes) && $origCfgBytes !== '') {
                    $decodedOrig = json_decode($origCfgBytes, true);
                    if (is_array($decodedOrig)) {
                        TenantManager::writeJsonAtomic($cfgFile, $decodedOrig);
                    }
                }
                throw $e;
            }

            if ($configMutated) {
                $reloaded = TenantManager::loadTenant($this->tenant->tenantId);
                if ($reloaded !== null) {
                    $this->tenant = $reloaded;
                }
            }

            $this->recordAudit('NOMINATION_DECISION', [
                'position_id'          => $positionId,
                'nominee_voter_id'     => $nomineeVoterId,
                'status'               => $status,
                'consent_basis'        => $resolvedBasis,
                'consent_confirmed_at' => $consentAt,
                'pruned_ballot'        => $configMutated,
            ]);

            return $this->getCommitteeNominationsByPosition()['summary'];
        });
    }

    public function markProfileRequestSent(string $positionId, int $nomineeVoterId): void {
        $this->runUnderTenantLock(function () use ($positionId, $nomineeVoterId): void {
            $this->assertNominationsMutable('Nominee profile requests');
            $stmt = $this->db->prepare('
                UPDATE nomination_decisions
                SET request_sent_at = :at, updated_at = :at
                WHERE position_id = :pos AND nominee_voter_id = :vid
            ');
            $stmt->execute([
                ':at'  => date('Y-m-d H:i:s'),
                ':pos' => $positionId,
                ':vid' => $nomineeVoterId,
            ]);
        });
    }

    /**
     * Record profile-request delivery timestamp after outbound mail has already succeeded.
     * Deliberately decoupled from assertNominationsMutable() so mail already sent is always accounted for
     * even if the nomination window froze or closed concurrently during SMTP/Resend delivery (#189).
     */
    public function recordProfileRequestSentAfterDispatch(string $positionId, int $nomineeVoterId): bool {
        $stmt = $this->db->prepare('
            UPDATE nomination_decisions
            SET request_sent_at = :at, updated_at = :at
            WHERE position_id = :pos AND nominee_voter_id = :vid
        ');
        $stmt->execute([
            ':at'  => date('Y-m-d H:i:s'),
            ':pos' => $positionId,
            ':vid' => $nomineeVoterId,
        ]);
        return $stmt->rowCount() > 0;
    }

    /**
     * Record nomination congratulation/acceptance notice timestamp after outbound mail succeeds.
     * Decoupled from assertNominationsMutable() so mail already transmitted is always accounted for
     * even if the nomination window froze or closed concurrently during SMTP/Resend delivery.
     */
    public function recordNomineeNotifiedAfterDispatch(string $positionId, int $nomineeVoterId): bool {
        $now = date('Y-m-d H:i:s');
        $stmt = $this->db->prepare('
            UPDATE nomination_decisions
            SET notified_at = :at, updated_at = :at
            WHERE position_id = :pos AND nominee_voter_id = :vid
        ');
        $stmt->execute([
            ':at'  => $now,
            ':pos' => $positionId,
            ':vid' => $nomineeVoterId,
        ]);
        if ($stmt->rowCount() > 0) {
            $this->recordAudit('NOMINEE_NOTIFIED', [
                'position_id'      => $positionId,
                'nominee_voter_id' => $nomineeVoterId,
                'notified_at'      => $now,
            ]);
            return true;
        }
        return false;
    }

    /**
     * Atomically claim an outbound nominee email dispatch slot BEFORE invoking SMTP/Resend
     * so concurrent RO requests cannot double-send nomination notices or profile requests (#226 M-04).
     *
     * Returns claimed nominee_dispatch_log.id, or null if skipped (with $skipReason set to 'sending' or 'already_sent').
     */
    public function claimNomineeDispatchSlot(
        string $positionId,
        int $nomineeVoterId,
        string $emailType,
        string $recipientEmail,
        string $transport = '',
        bool $onlyIfUnsent = true,
        ?string &$skipReason = null
    ): ?int {
        $skipReason = null;
        $emailType = strtolower(trim($emailType));
        if (!in_array($emailType, ['notice', 'profile_request'], true)) {
            throw new InvalidArgumentException("Invalid nominee email type '{$emailType}'.");
        }
        $isSqlite = ($this->tenant->dbType === 'sqlite');
        $txStarted = false;
        try {
            if ($isSqlite) {
                $this->db->exec('BEGIN IMMEDIATE');
                $txStarted = true;
            } elseif (!$this->db->inTransaction()) {
                $this->db->beginTransaction();
                $txStarted = true;
            }

            // For bulk unsent dispatches, also respect legacy timestamp columns on nomination_decisions
            if ($onlyIfUnsent) {
                $col = $emailType === 'notice' ? 'notified_at' : 'request_sent_at';
                $ndStmt = $this->db->prepare("SELECT {$col} FROM nomination_decisions WHERE position_id = :pos AND nominee_voter_id = :vid LIMIT 1");
                $ndStmt->execute([':pos' => $positionId, ':vid' => $nomineeVoterId]);
                $prevTs = trim((string)($ndStmt->fetchColumn() ?: ''));
                if ($prevTs !== '') {
                    $skipReason = 'already_sent';
                    if ($isSqlite) {
                        $this->db->exec('COMMIT');
                    } elseif ($txStarted) {
                        $this->db->commit();
                    }
                    return null;
                }
            }

            $latestStmt = $this->db->prepare('
                SELECT status, dispatched_at
                FROM nominee_dispatch_log
                WHERE position_id = :pos AND nominee_voter_id = :vid AND email_type = :etype
                ORDER BY id DESC
                LIMIT 1
            ');
            $latestStmt->execute([':pos' => $positionId, ':vid' => $nomineeVoterId, ':etype' => $emailType]);
            $latest = $latestStmt->fetch(PDO::FETCH_ASSOC);
            if (is_array($latest)) {
                $st = (string)($latest['status'] ?? '');
                if ($st === 'sending') {
                    // Never auto-reclaim an unfinalized in-flight send during bulk dispatch;
                    // explicit single-recipient resend permits deliberate retry only after 600s.
                    $sentTs = strtotime((string)($latest['dispatched_at'] ?? ''));
                    if ($onlyIfUnsent || ($sentTs !== false && (time() - $sentTs) < 600)) {
                        $skipReason = 'sending';
                        if ($isSqlite) {
                            $this->db->exec('COMMIT');
                        } elseif ($txStarted) {
                            $this->db->commit();
                        }
                        return null;
                    }
                }
                if ($onlyIfUnsent && $st === 'unknown_delivery') {
                    // Never auto-retry ambiguous transport exceptions in bulk; require operator reconciliation + single resend
                    $skipReason = 'unknown_delivery';
                    if ($isSqlite) {
                        $this->db->exec('COMMIT');
                    } elseif ($txStarted) {
                        $this->db->commit();
                    }
                    return null;
                }
                if ($onlyIfUnsent && in_array($st, ['sent', 'simulated'], true)) {
                    $skipReason = 'already_sent';
                    if ($isSqlite) {
                        $this->db->exec('COMMIT');
                    } elseif ($txStarted) {
                        $this->db->commit();
                    }
                    return null;
                }
            }

            $ins = $this->db->prepare('
                INSERT INTO nominee_dispatch_log (position_id, nominee_voter_id, email_type, recipient_email, status, transport, dispatched_at, note)
                VALUES (:pos, :vid, :etype, :email, :st, :tr, :at, :note)
            ');
            $ins->execute([
                ':pos'   => $positionId,
                ':vid'   => $nomineeVoterId,
                ':etype' => $emailType,
                ':email' => mb_substr(trim($recipientEmail), 0, 160),
                ':st'    => 'sending',
                ':tr'    => mb_substr(trim($transport), 0, 40),
                ':at'    => date('Y-m-d H:i:s'),
                ':note'  => 'In-flight nominee dispatch claimed',
            ]);
            $slotId = (int)$this->db->lastInsertId();
            if ($isSqlite) {
                $this->db->exec('COMMIT');
            } elseif ($txStarted) {
                $this->db->commit();
            }
            return $slotId;
        } catch (\Throwable $e) {
            if ($txStarted) {
                try {
                    if ($isSqlite) {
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
     * Finalize a claimed nominee_dispatch_log slot after outbound mail transport returns (#226 M-04).
     */
    public function finalizeNomineeDispatchSlot(int $slotId, string $status, string $transport = '', string $note = ''): void {
        $stmt = $this->db->prepare('
            UPDATE nominee_dispatch_log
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
     * Manual fallback update for a single accepted nominee's passport photo and/or goals write-up.
     */
    public function updateNomineeProfileManual(
        string $positionId,
        int $nomineeVoterId,
        ?string $writeupText = null,
        ?string $photoTmpPath = null
    ): void {
        $this->runUnderTenantLock(function () use ($positionId, $nomineeVoterId, $writeupText, $photoTmpPath): void {
            $this->assertNominationsMutable('Nominee profiles');
            $stmt = $this->db->prepare('
                SELECT d.id, v.member_name
                FROM nomination_decisions d
                INNER JOIN voters v ON v.id = d.nominee_voter_id
                WHERE d.position_id = :pos AND d.nominee_voter_id = :vid
                LIMIT 1
            ');
            $stmt->execute([':pos' => $positionId, ':vid' => $nomineeVoterId]);
            $row = $stmt->fetch(PDO::FETCH_ASSOC);
            if (!$row) {
                throw new InvalidArgumentException('Nomination entry not found.');
            }

            $now = date('Y-m-d H:i:s');
            if ($photoTmpPath !== null && $photoTmpPath !== '' && is_file($photoTmpPath)) {
                $safeBase = 'nom_' . preg_replace('/[^a-zA-Z0-9_-]/', '_', (string)$row['member_name']);
                $photoUrl = TenantManager::storeSanitizedImage($photoTmpPath, $this->tenant->tenantId, $safeBase);
                $updP = $this->db->prepare('UPDATE nomination_decisions SET photo_url = :p, updated_at = :at WHERE id = :id');
                $updP->execute([':p' => $photoUrl, ':at' => $now, ':id' => (int)$row['id']]);
            }

            if ($writeupText !== null) {
                $cleanText = self::sanitizePlainWriteup($writeupText);
                $updW = $this->db->prepare('UPDATE nomination_decisions SET writeup_text = :w, updated_at = :at WHERE id = :id');
                $updW->execute([':w' => $cleanText, ':at' => $now, ':id' => (int)$row['id']]);
            }
        });
    }

    /**
     * Ingest a folder of accepted nominees' passport photos & goals write-ups
     * (either via browser webkitdirectory multi-file upload OR a .zip archive of the folder).
     *
     * Supports both flat folders (`Jane_Wanjiku.jpg`, `Jane_Wanjiku.txt`/`.docx`)
     * and nested per-nominee folders (`Jane Wanjiku/passport.jpg`, `Jane Wanjiku/goals.docx`).
     *
     * @param array<int, array{tmp_name: string, rel_path: string, error: int}> $fileItems
     * @return array{matched_photos: int, matched_writeups: int, unmatched_files: array<int, string>, errors: array<int, string>}
     */
    public function ingestNomineeFolderUploads(array $fileItems, ?string $zipTmpPath = null): array {
        return $this->runUnderTenantLock(function () use ($fileItems, $zipTmpPath): array {
            $this->assertNominationsMutable('Nominee profile uploads');

            $acceptedRows = $this->db->query("
                SELECT d.id, d.position_id, d.nominee_voter_id, v.member_name, v.email
                FROM nomination_decisions d
                INNER JOIN voters v ON v.id = d.nominee_voter_id
                WHERE d.status = 'accepted'
            ")->fetchAll(PDO::FETCH_ASSOC);

            if (empty($acceptedRows)) {
                throw new ElectionRuleException('Mark at least one nominee as Accepted before uploading the nominees photos & write-ups folder.');
            }

            $posTitles = [];
            foreach ($this->tenant->positions as $p) {
                $posTitles[(string)$p['id']] = (string)$p['title'];
            }

        $tempExtractDir = null;
        $workItems = [];

        try {
            // 1. Collect browser folder / multi-file uploads
            foreach ($fileItems as $fi) {
                if (($fi['error'] ?? UPLOAD_ERR_NO_FILE) !== UPLOAD_ERR_OK) {
                    continue;
                }
                $tmp = (string)($fi['tmp_name'] ?? '');
                $rel = str_replace('\\', '/', (string)($fi['rel_path'] ?? ''));
                if ($tmp === '' || !is_file($tmp) || self::isIgnoredOsFile($rel)) {
                    continue;
                }
                $workItems[] = ['path' => $tmp, 'rel' => $rel];
            }

            // 2. Collect files from uploaded ZIP archive (strict zip-slip & size guards)
            if ($zipTmpPath !== null && $zipTmpPath !== '' && is_file($zipTmpPath)) {
                $zip = new ZipArchive();
                if ($zip->open($zipTmpPath) !== true) {
                    throw new InvalidArgumentException('Uploaded ZIP archive could not be opened.');
                }
                if ($zip->numFiles > 250) {
                    $zip->close();
                    throw new InvalidArgumentException('ZIP archive exceeds the 250-file safety limit.');
                }

                $tempExtractDir = sys_get_temp_dir() . '/ee_nom_zip_' . bin2hex(random_bytes(6));
                mkdir($tempExtractDir, 0700, true);
                $totalUncompressed = 0;
                $maxTotalBytes = 60 * 1024 * 1024;

                $maxSingleEntryBytes = 10 * 1024 * 1024;
                for ($i = 0; $i < $zip->numFiles; $i++) {
                    $stat = $zip->statIndex($i);
                    if (!is_array($stat)) {
                        continue;
                    }
                    $rawArchiveName = (string)($stat['name'] ?? '');
                    $entryName = str_replace('\\', '/', $rawArchiveName);
                    if ($entryName === '' || str_ends_with($entryName, '/')) {
                        continue;
                    }
                    if (str_contains($entryName, '..') || str_starts_with($entryName, '/')) {
                        continue; // Zip-slip defense
                    }
                    if (self::isIgnoredOsFile($entryName)) {
                        continue;
                    }
                    $size = (int)($stat['size'] ?? 0);
                    if ($size > $maxSingleEntryBytes) {
                        $zip->close();
                        throw new InvalidArgumentException("ZIP entry '{$entryName}' exceeds the 10 MB per-file safety limit.");
                    }
                    $totalUncompressed += $size;
                    if ($totalUncompressed > $maxTotalBytes) {
                        $zip->close();
                        throw new InvalidArgumentException('ZIP archive exceeds the 60 MB uncompressed safety limit.');
                    }
                    // Open strictly by archive index or original raw entry name so Windows backslash entries work reliably
                    $stream = method_exists($zip, 'getStreamIndex')
                        ? $zip->getStreamIndex($i)
                        : $zip->getStream($rawArchiveName);
                    if (!$stream) {
                        continue;
                    }
                    $destFile = $tempExtractDir . '/item_' . $i . '_' . preg_replace('/[^a-zA-Z0-9._-]/', '_', basename($entryName));
                    $out = fopen($destFile, 'wb');
                    if (!$out) {
                        fclose($stream);
                        continue;
                    }
                    $copied = 0;
                    $truncated = false;
                    while (!feof($stream)) {
                        $chunk = fread($stream, 65536);
                        if ($chunk === false) {
                            break;
                        }
                        $copied += strlen($chunk);
                        if ($copied > $maxSingleEntryBytes) {
                            $truncated = true;
                            break;
                        }
                        fwrite($out, $chunk);
                    }
                    fclose($out);
                    fclose($stream);
                    if ($truncated) {
                        @unlink($destFile);
                        $zip->close();
                        throw new InvalidArgumentException("ZIP entry '{$entryName}' exceeded the 10 MB decompressed size limit.");
                    }
                    $workItems[] = ['path' => $destFile, 'rel' => $entryName];
                }
                $zip->close();
            }

            if (empty($workItems)) {
                throw new InvalidArgumentException('No supported passport photos (.jpg/.png/.webp) or write-ups (.txt/.md/.docx) were found in the uploaded folder.');
            }

            $matchedPhotos = 0;
            $matchedWriteups = 0;
            $unmatchedFiles = [];
            $errors = [];
            $now = date('Y-m-d H:i:s');

            $updPhotoStmt = $this->db->prepare('UPDATE nomination_decisions SET photo_url = :p, updated_at = :at WHERE id = :id');
            $updWriteStmt = $this->db->prepare('UPDATE nomination_decisions SET writeup_text = :w, updated_at = :at WHERE id = :id');

            foreach ($workItems as $item) {
                $filePath = $item['path'];
                $relPath = $item['rel'];
                $ext = strtolower(pathinfo($relPath, PATHINFO_EXTENSION));
                $isImage = in_array($ext, ['jpg', 'jpeg', 'png', 'webp'], true);
                $isWriteup = in_array($ext, ['txt', 'md', 'docx'], true);
                if (!$isImage && !$isWriteup) {
                    $unmatchedFiles[] = $relPath . ' (unsupported file type)';
                    continue;
                }

                $matchResult = self::matchAcceptedNomineesForFile($relPath, $acceptedRows, $posTitles);
                if (!empty($matchResult['ambiguous'])) {
                    $errors[] = "{$relPath}: ambiguous match across multiple distinct nominees — please assign manually.";
                    continue;
                }
                $targets = $matchResult['targets'];
                if (empty($targets)) {
                    $unmatchedFiles[] = $relPath;
                    continue;
                }

                try {
                    if ($isImage) {
                        $primaryName = (string)$targets[0]['member_name'];
                        $safeBase = 'nom_' . preg_replace('/[^a-zA-Z0-9_-]/', '_', $primaryName);
                        $photoUrl = TenantManager::storeSanitizedImage($filePath, $this->tenant->tenantId, $safeBase);
                        foreach ($targets as $t) {
                            $updPhotoStmt->execute([':p' => $photoUrl, ':at' => $now, ':id' => (int)$t['id']]);
                            $matchedPhotos++;
                        }
                    } else {
                        $writeup = $ext === 'docx'
                            ? self::extractDocxWriteup($filePath)
                            : self::sanitizePlainWriteup((string)file_get_contents($filePath));
                        if ($writeup === '') {
                            $errors[] = "{$relPath}: file was empty or contained invalid HTML.";
                            continue;
                        }
                        foreach ($targets as $t) {
                            $updWriteStmt->execute([':w' => $writeup, ':at' => $now, ':id' => (int)$t['id']]);
                            $matchedWriteups++;
                        }
                    }
                } catch (\Throwable $ex) {
                    $errors[] = "{$relPath}: " . $ex->getMessage();
                }
            }

            $this->recordAudit('NOMINEE_FOLDER_UPLOADED', [
                'files_inspected'  => count($workItems),
                'matched_photos'   => $matchedPhotos,
                'matched_writeups' => $matchedWriteups,
                'unmatched_count'  => count($unmatchedFiles),
            ]);

            return [
                'matched_photos'   => $matchedPhotos,
                'matched_writeups' => $matchedWriteups,
                'unmatched_files'  => $unmatchedFiles,
                'errors'           => $errors,
            ];
        } finally {
                if ($tempExtractDir !== null && is_dir($tempExtractDir)) {
                    foreach (scandir($tempExtractDir) ?: [] as $f) {
                        if ($f !== '.' && $f !== '..') {
                            @unlink($tempExtractDir . '/' . $f);
                        }
                    }
                    @rmdir($tempExtractDir);
                }
            }
        });
    }

    /**
     * Normalize PHP's multi-file $_FILES['nominee_folder_files'] structure into a flat list of file entries.
     *
     * @return array<int, array{tmp_name: string, rel_path: string, error: int}>
     */
    public static function normalizeUploadedFilesArray(?array $filesSpec): array {
        if (!is_array($filesSpec) || !isset($filesSpec['name'])) {
            return [];
        }
        $out = [];
        if (is_array($filesSpec['name'])) {
            $count = count($filesSpec['name']);
            for ($i = 0; $i < $count; $i++) {
                $fullPath = (isset($filesSpec['full_path'][$i]) && is_string($filesSpec['full_path'][$i]) && $filesSpec['full_path'][$i] !== '')
                    ? $filesSpec['full_path'][$i]
                    : (string)($filesSpec['name'][$i] ?? '');
                $out[] = [
                    'tmp_name' => (string)($filesSpec['tmp_name'][$i] ?? ''),
                    'rel_path' => $fullPath,
                    'error'    => (int)($filesSpec['error'][$i] ?? UPLOAD_ERR_NO_FILE),
                ];
            }
        } else {
            $fullPath = (isset($filesSpec['full_path']) && is_string($filesSpec['full_path']) && $filesSpec['full_path'] !== '')
                ? $filesSpec['full_path']
                : (string)$filesSpec['name'];
            $out[] = [
                'tmp_name' => (string)($filesSpec['tmp_name'] ?? ''),
                'rel_path' => $fullPath,
                'error'    => (int)($filesSpec['error'] ?? UPLOAD_ERR_NO_FILE),
            ];
        }
        return $out;
    }

    /**
     * Final Submit: combine accepted online nominations + matched passport photos & goals write-ups
     * and auto-populate the organization's official candidates & /nominees list.
     *
     * @return array{populated_positions: int, populated_candidates: int, photos_attached: int, writeups_attached: int, unchanged_positions: array<int, string>}
     */
    public function processAndPopulateNomineesList(string $actorLabel = 'Electoral Committee'): array {
        return $this->runUnderTenantLock(function () use ($actorLabel): array {
            $this->assertNominationsMutable('Ballot candidate publication');

            $reg = $this->getCommitteeNominationsByPosition();
            $acceptedByPos = [];
            $photosAttached = 0;
            $writeupsAttached = 0;

            foreach ($reg['positions'] as $posBlock) {
                $posId = (string)$posBlock['position_id'];
                $cands = [];
                $validConsentBases = ['committee_verified_acceptance', 'written_acceptance_on_file', 'nominee_self_submitted_confirmed'];
                $unattestedNames = [];
                foreach ($posBlock['nominees'] as $nom) {
                    // Require accepted decision, valid supporting nomination, AND recorded acceptance/publication basis (#224 M-02)
                    if (($nom['status'] ?? '') !== 'accepted' || (int)($nom['nomination_count'] ?? 0) < 1) {
                        continue;
                    }
                    $cAt = trim((string)($nom['consent_confirmed_at'] ?? ''));
                    $cBasis = trim((string)($nom['consent_basis'] ?? ''));
                    if ($cAt === '' || !in_array($cBasis, $validConsentBases, true)) {
                        $unattestedNames[] = (string)$nom['member_name'];
                        continue;
                    }
                    $photoUrl = trim((string)($nom['photo_url'] ?? ''));
                    $writeup = trim((string)($nom['writeup_text'] ?? ''));
                    $paragraphs = $writeup !== ''
                        ? array_values(array_filter(array_map('trim', preg_split('/\R{2,}/', $writeup) ?: [])))
                        : [];
                    if ($photoUrl !== '') {
                        $photosAttached++;
                    }
                    if (!empty($paragraphs)) {
                        $writeupsAttached++;
                    }
                    $cands[] = [
                        'id'         => $posId . '_nom_' . (int)$nom['nominee_voter_id'],
                        'voter_id'   => (int)$nom['nominee_voter_id'],
                        'name'       => (string)$nom['member_name'],
                        'subtitle'   => ((string)$nom['member_group'] !== '' && (string)$nom['member_group'] !== 'Member')
                            ? (string)$nom['member_group']
                            : 'Accredited Nominee',
                        'photoUrl'   => $photoUrl,
                        'statements' => $paragraphs,
                    ];
                }
                if (!empty($unattestedNames)) {
                    throw new ElectionRuleException(
                        'Cannot publish accepted nominees lacking verified publication acceptance evidence (' . implode(', ', array_slice($unattestedNames, 0, 5)) . '). Please re-confirm each nominee\'s acceptance in the Electoral Committee register first.'
                    );
                }
                if (!empty($cands)) {
                    $acceptedByPos[$posId] = $cands;
                }
            }

            if (empty($acceptedByPos)) {
                // If previously published nominees were all declined/withdrawn, still reconcile stale nomination-sourced candidates out of config.json
                if (!$this->tenant->isDemo) {
                    TenantManager::applyNominatedCandidatesToTenant($this->tenant->tenantId, [], true, true);
                    $pruneEmptyRes = TenantManager::pruneUnreferencedNomineeMedia($this->tenant->tenantId);
                    if (!empty($pruneEmptyRes['failed'])) {
                        $this->recordAudit('MEDIA_PRUNE_INCOMPLETE', [
                            'actor'        => $actorLabel,
                            'failed_count' => count($pruneEmptyRes['failed']),
                        ]);
                    }
                }
                throw new ElectionRuleException('No accepted nominations with valid support were found (any previously published nominees without active acceptance have been cleared). Mark at least one nominated member as Accepted before pressing Submit.');
            }

            // Require a verified config.json backup on non-demo tenants before mutating DB/config
            $cfgFile = $this->tenant->tenantDir . '/config.json';
            $origCfgBytes = false;
            if (!$this->tenant->isDemo) {
                $origCfgBytes = is_file($cfgFile) ? file_get_contents($cfgFile) : false;
                if (!is_string($origCfgBytes) || $origCfgBytes === '' || !is_array(json_decode($origCfgBytes, true))) {
                    throw new RuntimeException('Unable to read tenant configuration backup before publishing nominees.');
                }
            }

            $now = date('Y-m-d H:i:s');
            $isSqlite = ($this->tenant->dbType === 'sqlite');
            $txStarted = false;
            $configPublished = false;
            $applied = null;
            try {
                if ($isSqlite) {
                    $this->db->exec('BEGIN IMMEDIATE');
                    $txStarted = true;
                } elseif (!$this->db->inTransaction()) {
                    $this->db->beginTransaction();
                    $txStarted = true;
                }
                $this->setSetting('nominations_open', '0');
                $this->setSetting('nominations_processed_at', $now);

                $applied = TenantManager::applyNominatedCandidatesToTenant($this->tenant->tenantId, $acceptedByPos, true, false, true);
                $configPublished = true;

                if ($isSqlite) {
                    $this->db->exec('COMMIT');
                } elseif ($txStarted) {
                    $this->db->commit();
                }
            } catch (\Throwable $e) {
                if ($txStarted) {
                    try {
                        if ($isSqlite) {
                            $this->db->exec('ROLLBACK');
                        } elseif ($this->db->inTransaction()) {
                            $this->db->rollBack();
                        }
                    } catch (\Throwable $ignored) {
                    }
                }
                // Restore prior config.json atomically if config was published before DB commit failed
                if ($configPublished && is_string($origCfgBytes) && $origCfgBytes !== '') {
                    $decodedOrig = json_decode($origCfgBytes, true);
                    if (is_array($decodedOrig)) {
                        TenantManager::writeJsonAtomic($cfgFile, $decodedOrig);
                        Database::resetConnections();
                    }
                }
                throw $e;
            }

            if (is_array($applied) && isset($applied['tenant']) && $applied['tenant'] instanceof TenantConfig) {
                $this->tenant = $applied['tenant'];
            }

            // Prune any withdrawn/unlisted/replaced nominee photos left in uploads/ (#219 H-02)
            $mediaPruneFailedCount = 0;
            if (!$this->tenant->isDemo) {
                $pruneRes = TenantManager::pruneUnreferencedNomineeMedia($this->tenant->tenantId);
                if (!empty($pruneRes['failed'])) {
                    $mediaPruneFailedCount = count($pruneRes['failed']);
                    $this->recordAudit('MEDIA_PRUNE_INCOMPLETE', [
                        'actor'        => $actorLabel,
                        'failed_count' => $mediaPruneFailedCount,
                    ]);
                }
            }

            $this->recordAudit('NOMINATIONS_PROCESSED', [
                'actor'                   => $actorLabel,
                'populated_positions'     => $applied['populated_positions'],
                'populated_candidates'    => $applied['populated_candidates'],
                'photos_attached'         => $photosAttached,
                'writeups_attached'       => $writeupsAttached,
                'cleared_positions'       => $applied['cleared_positions'] ?? [],
                'unchanged_positions'     => $applied['unchanged_positions'],
                'media_prune_failed_count'=> $mediaPruneFailedCount,
            ]);

            return [
                'populated_positions'      => $applied['populated_positions'],
                'populated_candidates'     => $applied['populated_candidates'],
                'photos_attached'          => $photosAttached,
                'writeups_attached'        => $writeupsAttached,
                'cleared_positions'        => $applied['cleared_positions'] ?? [],
                'unchanged_positions'      => $applied['unchanged_positions'],
                'media_prune_failed_count' => $mediaPruneFailedCount,
            ];
        });
    }

    /**
     * Whether full nominations reset (clearing nominees, photos, bios, and populated ballot candidates)
     * is permitted. Strictly allowed ONLY during the testing/review period (Demo, Unpaid Sandbox,
     * or Review Mode before constitutional modification deadline, official ballots, and poll closure).
     */
    public function canResetNominations(): bool {
        if ($this->tenant->isDemo) {
            return true;
        }
        if ($this->tenant->isDesignFinalized() || $this->voteEngine->isPollsFormallyClosed()) {
            return false;
        }
        if (!$this->tenant->isSandbox() && $this->voteEngine->hasOfficialBallots()) {
            return false;
        }
        return $this->tenant->isSandbox() || $this->tenant->isDesignEditable();
    }

    /**
     * Testing-period full nominations reset (atomic DB transaction first, then config update,
     * deferring photo file deletion until authoritative DB and config mutations succeed).
     *
     * @return array{cleared_nominations: int, cleared_decisions: int, cleared_bios: int, cleared_candidates: int, deleted_photos: int}
     */
    public function resetNominationsState(string $actorLabel = 'Electoral Committee'): array {
        $slug = $this->tenant->tenantId;
        $runReset = function () use ($actorLabel): array {
            if (!$this->canResetNominations()) {
                if ($this->tenant->isDesignFinalized()) {
                    throw new ElectionRuleException('Nominations cannot be reset after the portal design has been finalized and baked in stone.');
                }
                if ($this->voteEngine->isPollsFormallyClosed()) {
                    throw new ElectionRuleException('Nominations cannot be reset after polls have formally closed.');
                }
                if (!$this->tenant->isSandbox() && $this->voteEngine->hasOfficialBallots()) {
                    throw new ElectionRuleException('Nominations cannot be reset after official voting has begun.');
                }
                $reason = $this->tenant->designLockReason();
                throw new ElectionRuleException(
                    $reason !== ''
                        ? ('Nominations reset is only available during the testing period. ' . $reason)
                        : 'Nominations reset is strictly prohibited on locked live production elections.'
                );
            }

            // Snapshot counts & referenced media URLs before clearing
            $clearedNominations = (int)$this->db->query('SELECT COUNT(*) FROM nominations')->fetchColumn();
            $clearedDecisions = (int)$this->db->query('SELECT COUNT(*) FROM nomination_decisions')->fetchColumn();
            $clearedBios = (int)$this->db->query("SELECT COUNT(*) FROM nomination_decisions WHERE writeup_text IS NOT NULL AND TRIM(writeup_text) != ''")->fetchColumn();
            $decisionPhotoUrls = [];
            $photoRows = $this->db->query("SELECT DISTINCT photo_url FROM nomination_decisions WHERE photo_url IS NOT NULL AND TRIM(photo_url) != ''")->fetchAll(PDO::FETCH_COLUMN);
            if (is_array($photoRows)) {
                foreach ($photoRows as $u) {
                    $uStr = trim((string)$u);
                    if ($uStr !== '') {
                        $decisionPhotoUrls[] = $uStr;
                    }
                }
            }

            // Require verified config.json backup before mutating DB/config so reset is all-or-nothing
            $cfgFile = $this->tenant->tenantDir . '/config.json';
            $origCfgBytes = false;
            if (!$this->tenant->isDemo) {
                $origCfgBytes = is_file($cfgFile) ? file_get_contents($cfgFile) : false;
                if (!is_string($origCfgBytes) || $origCfgBytes === '' || !is_array(json_decode($origCfgBytes, true))) {
                    throw new RuntimeException('Unable to read tenant configuration backup before resetting nominations.');
                }
            }

            // 1. Hold open DB transaction while clearing nominations/decisions AND config.json together
            $isSqlite = ($this->tenant->dbType === 'sqlite');
            $startedTx = false;
            $configCleared = false;
            $clearedCandidates = 0;
            $configPhotoUrls = [];
            $reloadedTenant = $this->tenant;
            try {
                if ($isSqlite) {
                    $this->db->exec('BEGIN IMMEDIATE');
                    $startedTx = true;
                } elseif (!$this->db->inTransaction()) {
                    $this->db->beginTransaction();
                    $startedTx = true;
                }
                $this->db->exec('DELETE FROM nominations');
                $this->db->exec('DELETE FROM nomination_decisions');
                $this->db->exec('DELETE FROM nominee_dispatch_log');
                $this->setSetting('nominations_open', '1');
                $this->setSetting('nominations_processed_at', '');

                if (!$this->tenant->isDemo) {
                    $clearRes = TenantManager::clearTenantCandidates($this->tenant->tenantId, false, true, true);
                    $reloadedTenant = $clearRes['tenant'];
                    $clearedCandidates = (int)$clearRes['cleared_candidates'];
                    $configPhotoUrls = is_array($clearRes['photo_urls'] ?? null) ? $clearRes['photo_urls'] : [];
                    $configCleared = true;
                }

                if ($startedTx) {
                    if ($isSqlite) {
                        $this->db->exec('COMMIT');
                    } else {
                        $this->db->commit();
                    }
                }
            } catch (\Throwable $e) {
                if ($startedTx) {
                    try {
                        if ($isSqlite) {
                            $this->db->exec('ROLLBACK');
                        } elseif ($this->db->inTransaction()) {
                            $this->db->rollBack();
                        }
                    } catch (\Throwable $ignored) {
                    }
                }
                if ($configCleared && is_string($origCfgBytes) && $origCfgBytes !== '') {
                    $decodedOrig = json_decode($origCfgBytes, true);
                    if (is_array($decodedOrig)) {
                        TenantManager::writeJsonAtomic($cfgFile, $decodedOrig);
                        Database::resetConnections();
                    }
                }
                throw $e;
            }

            if (!$this->tenant->isDemo) {
                $this->tenant = $reloadedTenant;
                Database::resetConnections();
                $this->db = Database::forTenant($this->tenant);
                $this->voteEngine = new VoteEngine($this->tenant, $this->db);
                $this->ensureSchema();
            }

            // 3. Delete uploaded nominee photos ONLY after both DB and config commits have succeeded
            $allPhotoUrls = array_values(array_unique(array_merge($decisionPhotoUrls, $configPhotoUrls)));
            $deletedPhotos = TenantManager::deleteUploadedNomineePhotos($this->tenant->tenantId, $allPhotoUrls);

            $this->recordAudit('NOMINATIONS_RESET', [
                'actor'               => $actorLabel,
                'cleared_nominations' => $clearedNominations,
                'cleared_decisions'   => $clearedDecisions,
                'cleared_bios'        => $clearedBios,
                'cleared_candidates'  => $clearedCandidates,
                'deleted_photos'      => $deletedPhotos,
            ]);

            return [
                'cleared_nominations' => $clearedNominations,
                'cleared_decisions'   => $clearedDecisions,
                'cleared_bios'        => $clearedBios,
                'cleared_candidates'  => $clearedCandidates,
                'deleted_photos'      => $deletedPhotos,
            ];
        };

        return $this->tenant->isDemo
            ? $runReset()
            : TenantManager::withTenantLock($slug, $runReset);
    }

    private function recordAudit(string $action, array $details): void {
        try {
            $stmt = $this->db->prepare('INSERT INTO audit_log (action, details, created_at) VALUES (:a, :d, :at)');
            $stmt->execute([
                ':a'  => $action,
                ':d'  => json_encode($details, JSON_UNESCAPED_SLASHES),
                ':at' => date('Y-m-d H:i:s'),
            ]);
        } catch (\Throwable $ignored) {
        }
    }

    private static function isIgnoredOsFile(string $relPath): bool {
        $base = basename($relPath);
        if ($base === '' || str_starts_with($base, '.') || str_starts_with($base, '._')) {
            return true;
        }
        if (str_contains($relPath, '__MACOSX/') || strcasecmp($base, 'Thumbs.db') === 0 || strcasecmp($base, 'desktop.ini') === 0) {
            return true;
        }
        return false;
    }

    private static function normalizeKey(string $s): string {
        $s = strtolower(trim($s));
        $s = preg_replace('/[^a-z0-9]+/', ' ', $s);
        return trim((string)$s);
    }

    private static function compactKey(string $s): string {
        return (string)preg_replace('/[^a-z0-9]+/', '', strtolower($s));
    }

    /**
     * Match an uploaded file path to one or more accepted nominee rows.
     *
     * @param array<int, array<string, mixed>> $acceptedRows
     * @param array<string, string> $posTitles
     * @return array<int, array<string, mixed>>
     */
    private static function matchAcceptedNomineesForFile(string $relPath, array $acceptedRows, array $posTitles): array {
        $parts = array_values(array_filter(explode('/', str_replace('\\', '/', $relPath)), static fn($p) => $p !== '' && $p !== '.'));
        if (empty($parts)) {
            return [];
        }
        $filename = array_pop($parts);
        $stem = pathinfo($filename, PATHINFO_FILENAME);
        $stemNorm = self::normalizeKey($stem);
        $stemCompact = self::compactKey($stem);
        // Strip common suffixes like "_photo", "_passport", "_bio", "_goals", "_writeup"
        $stemClean = trim((string)preg_replace('/\b(photo|passport|portrait|headshot|pic|picture|image|bio|goals|writeup|write|manifesto|statement|profile)\b/', '', $stemNorm));
        $stemClean = trim((string)preg_replace('/\s+/', ' ', $stemClean));
        $stemCleanCompact = self::compactKey($stemClean);

        $parentDir = !empty($parts) ? end($parts) : '';
        $parentNorm = self::normalizeKey($parentDir);
        $parentCompact = self::compactKey($parentDir);

        $allFolderNorms = array_map([self::class, 'normalizeKey'], $parts);

        $exactMatches = [];
        $tokenMatches = [];

        foreach ($acceptedRows as $row) {
            $name = (string)$row['member_name'];
            $nameNorm = self::normalizeKey($name);
            $nameCompact = self::compactKey($name);
            $email = strtolower(trim((string)($row['email'] ?? '')));
            $emailLocal = $email !== '' && str_contains($email, '@') ? self::compactKey(explode('@', $email)[0]) : '';

            $matchedExact = (
                ($nameCompact !== '' && ($stemCompact === $nameCompact || $stemCleanCompact === $nameCompact || $parentCompact === $nameCompact))
                || ($nameNorm !== '' && ($stemNorm === $nameNorm || $stemClean === $nameNorm || $parentNorm === $nameNorm))
                || ($emailLocal !== '' && ($stemCompact === $emailLocal || $stemCleanCompact === $emailLocal || $parentCompact === $emailLocal))
            );

            if ($matchedExact) {
                $exactMatches[] = $row;
                continue;
            }

            // Secondary unambiguous token match (e.g., surname "Wanjiku" in "wanjiku_passport.jpg")
            $nameTokens = array_values(array_filter(explode(' ', $nameNorm), static fn($t) => strlen($t) >= 3));
            foreach ($nameTokens as $tok) {
                if (
                    ($stemClean !== '' && (str_contains(' ' . $stemClean . ' ', ' ' . $tok . ' ') || $stemClean === $tok))
                    || ($parentNorm !== '' && str_contains(' ' . $parentNorm . ' ', ' ' . $tok . ' '))
                ) {
                    $tokenMatches[] = $row;
                    break;
                }
            }
        }

        $candidates = [];
        $ambiguous = false;
        if (!empty($exactMatches)) {
            $uniqueExactVoters = array_unique(array_map(static fn($r) => (int)$r['nominee_voter_id'], $exactMatches));
            if (count($uniqueExactVoters) === 1) {
                $candidates = $exactMatches;
            } else {
                $ambiguous = true;
            }
        } elseif (!empty($tokenMatches)) {
            $uniqueVoterIds = array_unique(array_map(static fn($r) => (int)$r['nominee_voter_id'], $tokenMatches));
            if (count($uniqueVoterIds) === 1) {
                $candidates = $tokenMatches;
            } else {
                $ambiguous = true;
            }
        }

        // If the same person is accepted for multiple positions and a folder path names one of those positions, narrow to it
        if (count($candidates) > 1 && !empty($allFolderNorms)) {
            $posFiltered = [];
            foreach ($candidates as $c) {
                $pid = (string)$c['position_id'];
                $pTitleNorm = self::normalizeKey($posTitles[$pid] ?? $pid);
                if ($pTitleNorm !== '' && in_array($pTitleNorm, $allFolderNorms, true)) {
                    $posFiltered[] = $c;
                }
            }
            if (!empty($posFiltered)) {
                return ['targets' => $posFiltered, 'ambiguous' => false];
            }
        }

        return ['targets' => $candidates, 'ambiguous' => $ambiguous];
    }

    private static function sanitizePlainWriteup(string $raw): string {
        $raw = str_replace("\0", '', $raw);
        if (!mb_check_encoding($raw, 'UTF-8')) {
            $raw = mb_convert_encoding($raw, 'UTF-8', 'ISO-8859-1');
        }
        if (preg_match('/<(script|html|iframe|object|embed|svg)\b/i', $raw)) {
            return '';
        }
        $raw = trim(preg_replace("/\r\n?/", "\n", $raw));
        if ($raw === '') {
            return '';
        }
        return mb_substr($raw, 0, 8000);
    }

    private static function extractDocxWriteup(string $filePath): string {
        $zip = new ZipArchive();
        if ($zip->open($filePath) !== true) {
            throw new InvalidArgumentException('Invalid DOCX write-up file.');
        }
        if ($zip->numFiles > 250) {
            $zip->close();
            throw new InvalidArgumentException('DOCX archive exceeds the maximum allowed entry count.');
        }
        $docIdx = $zip->locateName('word/document.xml');
        if ($docIdx === false) {
            $zip->close();
            throw new InvalidArgumentException('DOCX write-up is missing word/document.xml.');
        }
        $stat = $zip->statIndex($docIdx);
        $maxXmlBytes = 2 * 1024 * 1024;
        if (is_array($stat) && (int)($stat['size'] ?? 0) > $maxXmlBytes) {
            $zip->close();
            throw new InvalidArgumentException('DOCX document XML exceeds the 2 MB decompressed safety limit.');
        }
        $stream = method_exists($zip, 'getStreamIndex')
            ? $zip->getStreamIndex($docIdx)
            : $zip->getStream('word/document.xml');
        if (!$stream) {
            $zip->close();
            throw new InvalidArgumentException('Unable to stream word/document.xml from DOCX.');
        }
        $xmlContent = '';
        $totalRead = 0;
        while (!feof($stream)) {
            $chunk = fread($stream, 65536);
            if ($chunk === false) {
                break;
            }
            $totalRead += strlen($chunk);
            if ($totalRead > $maxXmlBytes) {
                fclose($stream);
                $zip->close();
                throw new InvalidArgumentException('DOCX document XML exceeded the 2 MB decompressed safety limit.');
            }
            $xmlContent .= $chunk;
        }
        fclose($stream);
        $zip->close();

        if (trim($xmlContent) === '') {
            throw new InvalidArgumentException('DOCX write-up XML is empty.');
        }

        $dom = new DOMDocument();
        $prevUseErrors = libxml_use_internal_errors(true);
        $loaded = $dom->loadXML($xmlContent, LIBXML_NONET | LIBXML_NOERROR | LIBXML_NOWARNING);
        libxml_clear_errors();
        libxml_use_internal_errors($prevUseErrors);
        if (!$loaded) {
            throw new InvalidArgumentException('Malformed XML inside DOCX write-up.');
        }

        $paragraphs = [];
        $pNodes = $dom->getElementsByTagNameNS('*', 'p');
        if ($pNodes->length === 0) {
            $pNodes = $dom->getElementsByTagName('p');
        }
        foreach ($pNodes as $pNode) {
            $text = trim(preg_replace('/\s+/', ' ', (string)$pNode->textContent));
            if ($text !== '') {
                $paragraphs[] = $text;
            }
        }
        return self::sanitizePlainWriteup(implode("\n\n", $paragraphs));
    }
}
