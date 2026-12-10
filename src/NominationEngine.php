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
                    request_sent_at DATETIME NULL,
                    updated_at DATETIME NOT NULL,
                    UNIQUE(position_id, nominee_voter_id)
                );
                CREATE INDEX IF NOT EXISTS idx_nom_decisions_pos_status ON nomination_decisions(position_id, status);
            ");
            $stmt = $this->db->prepare("INSERT OR IGNORE INTO election_settings (setting_key, setting_value, updated_at) VALUES ('nominations_open', '1', :at)");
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

    public function isNominationsOpen(): bool {
        if (!$this->tenant->isDemo && !$this->tenant->isDesignEditable()) {
            return false;
        }
        return $this->getSetting('nominations_open', '1') === '1';
    }

    public function setNominationsOpen(bool $open): void {
        if (!$this->tenant->isDemo && $open && !$this->tenant->isDesignEditable()) {
            throw new ElectionRuleException('Cannot reopen nominations after the portal design is locked or finalized.');
        }
        $this->setSetting('nominations_open', $open ? '1' : '0');
        $this->recordAudit($open ? 'NOMINATIONS_OPENED' : 'NOMINATIONS_CLOSED', ['open' => $open]);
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
     * Verify a member in good standing by Personal Access Code OR Registered Email address.
     *
     * @return array<string, mixed>|null
     */
    public function verifyNominator(string $credential): ?array {
        $credential = trim($credential);
        if ($credential === '') {
            return null;
        }

        // 1. Registered Email match (case-insensitive against voting_eligible = 1)
        if (str_contains($credential, '@') && filter_var($credential, FILTER_VALIDATE_EMAIL)) {
            $stmt = $this->db->prepare('
                SELECT id, member_name, member_group, voting_eligible
                FROM voters
                WHERE voting_eligible = 1 AND LOWER(TRIM(email)) = :email
                LIMIT 1
            ');
            $stmt->execute([':email' => strtolower($credential)]);
            $row = $stmt->fetch(PDO::FETCH_ASSOC);
            return $row ?: null;
        }

        // 2. Personal Access Code match via VoteEngine HMAC verification
        $verified = $this->voteEngine->verifyToken($credential, false);
        if (is_array($verified) && !empty($verified['id']) && !empty($verified['voting_eligible'])) {
            return [
                'id'              => (int)$verified['id'],
                'member_name'     => (string)$verified['member_name'],
                'member_group'    => (string)($verified['member_group'] ?? 'Member'),
                'voting_eligible' => 1,
            ];
        }

        // Demo/Sandbox dry-run token helper maps to first eligible member
        if (is_array($verified) && !empty($verified['is_test']) && ($this->tenant->isDemo || $this->tenant->isSandbox())) {
            $first = $this->db->query('SELECT id, member_name, member_group, voting_eligible FROM voters WHERE voting_eligible = 1 ORDER BY id ASC LIMIT 1')->fetch(PDO::FETCH_ASSOC);
            if ($first) {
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
        if ($source === 'online' && !$this->isNominationsOpen()) {
            throw new ElectionRuleException('The nominations period is currently closed.');
        }
        if (!$this->tenant->isDemo && !$this->tenant->isDesignEditable()) {
            throw new ElectionRuleException('Nominations cannot be modified because the portal design is locked.');
        }

        if ($source === 'online') {
            $chk = $this->db->prepare('SELECT id FROM voters WHERE id = :id AND voting_eligible = 1 LIMIT 1');
            $chk->execute([':id' => $nominatorVoterId]);
            if (!$chk->fetchColumn()) {
                throw new ElectionRuleException('Only members in good standing may submit nominations.');
            }
        } else {
            $nominatorVoterId = max(0, $nominatorVoterId);
        }

        // Index all valid good-standing members
        $goodStanding = [];
        foreach ($this->getGoodStandingMembers(false) as $m) {
            $goodStanding[(int)$m['id']] = $m;
        }

        $positionsById = [];
        foreach ($this->tenant->positions as $pos) {
            $positionsById[(string)$pos['id']] = $pos;
        }

        $cleanEntries = [];
        $positionsTouched = [];

        foreach ($positionsById as $posId => $pos) {
            if (!array_key_exists($posId, $selectionsByPosition)) {
                continue;
            }
            $rawSel = $selectionsByPosition[$posId];
            $ids = is_array($rawSel) ? $rawSel : [$rawSel];
            $maxSlots = max(1, (int)($pos['seats'] ?? 1));
            $pickedForPos = [];
            foreach ($ids as $rawId) {
                $vid = (int)$rawId;
                if ($vid <= 0) {
                    continue;
                }
                if (!isset($goodStanding[$vid])) {
                    throw new InvalidArgumentException("Selected nominee ID {$vid} is not a member in good standing.");
                }
                if ($source === 'online' && !$this->tenant->allowSelfNomination && $vid === $nominatorVoterId) {
                    throw new ElectionRuleException('Self-nomination is not permitted under this organization\'s election rules. Please select another member in good standing.');
                }
                if (in_array($vid, $pickedForPos, true)) {
                    continue;
                }
                if (count($pickedForPos) >= $maxSlots) {
                    break;
                }
                $pickedForPos[] = $vid;
                $cleanEntries[] = [
                    'position_id'    => $posId,
                    'position_title' => (string)$pos['title'],
                    'nominee_id'     => $vid,
                    'nominee_name'   => (string)$goodStanding[$vid]['member_name'],
                ];
            }
            if (!empty($pickedForPos)) {
                $positionsTouched[$posId] = true;
            }
        }

        if (empty($cleanEntries)) {
            throw new InvalidArgumentException('Please select at least one member in good standing to nominate.');
        }

        $now = date('Y-m-d H:i:s');
        $this->db->beginTransaction();
        try {
            if ($source === 'online') {
                // Allow a member to cleanly revise their own online nomination form while nominations remain open
                $delOwn = $this->db->prepare("DELETE FROM nominations WHERE nominator_voter_id = :nid AND source = 'online'");
                $delOwn->execute([':nid' => $nominatorVoterId]);
            }

            $insNom = $this->db->prepare('
                INSERT OR IGNORE INTO nominations (position_id, nominee_voter_id, nominator_voter_id, source, submitted_at)
                VALUES (:pos, :nom, :by, :src, :at)
            ');
            $insDec = $this->db->prepare("
                INSERT OR IGNORE INTO nomination_decisions (position_id, nominee_voter_id, status, photo_url, writeup_text, updated_at)
                VALUES (:pos, :nom, 'pending', '', '', :at)
            ");

            foreach ($cleanEntries as $e) {
                $insNom->execute([
                    ':pos' => $e['position_id'],
                    ':nom' => $e['nominee_id'],
                    ':by'  => $nominatorVoterId,
                    ':src' => $source,
                    ':at'  => $now,
                ]);
                $insDec->execute([
                    ':pos' => $e['position_id'],
                    ':nom' => $e['nominee_id'],
                    ':at'  => $now,
                ]);
            }

            // Clean up any pending decision rows that no longer have any backing nominations (if a member revised their form)
            $this->db->exec("
                DELETE FROM nomination_decisions
                WHERE status = 'pending'
                  AND photo_url = ''
                  AND writeup_text = ''
                  AND NOT EXISTS (
                      SELECT 1 FROM nominations n
                      WHERE n.position_id = nomination_decisions.position_id
                        AND n.nominee_voter_id = nomination_decisions.nominee_voter_id
                  )
            ");

            $this->db->commit();
        } catch (\Throwable $ex) {
            if ($this->db->inTransaction()) {
                $this->db->rollBack();
            }
            throw $ex;
        }

        $this->recordAudit('NOMINATION_SUBMITTED', [
            'source'           => $source,
            'nominator_id'     => $nominatorVoterId,
            'submitted_count'  => count($cleanEntries),
            'positions_filled' => count($positionsTouched),
        ]);

        return [
            'submitted_count'  => count($cleanEntries),
            'positions_filled' => count($positionsTouched),
            'entries'          => $cleanEntries,
        ];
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
                d.request_sent_at,
                d.updated_at,
                v.member_name,
                v.member_group,
                v.email,
                v.telephone,
                (
                    SELECT COUNT(*) FROM nominations n
                    WHERE n.position_id = d.position_id AND n.nominee_voter_id = d.nominee_voter_id
                ) AS nomination_count
            FROM nomination_decisions d
            INNER JOIN voters v ON v.id = d.nominee_voter_id
            ORDER BY nomination_count DESC, v.member_name COLLATE NOCASE ASC
        ")->fetchAll(PDO::FETCH_ASSOC);

        $byPos = [];
        $summary = [
            'total_entries'        => 0,
            'total_submissions'    => 0,
            'accepted_count'       => 0,
            'declined_count'       => 0,
            'pending_count'        => 0,
            'photos_ready_count'   => 0,
            'writeups_ready_count' => 0,
        ];

        foreach ($rows as $r) {
            $posId = (string)$r['position_id'];
            $st = (string)$r['status'];
            $count = (int)$r['nomination_count'];
            $summary['total_entries']++;
            $summary['total_submissions'] += $count;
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
            $byPos[$posId][] = [
                'position_id'      => $posId,
                'nominee_voter_id' => (int)$r['nominee_voter_id'],
                'member_name'      => (string)$r['member_name'],
                'member_group'     => (string)($r['member_group'] ?? 'Member'),
                'email'            => trim((string)($r['email'] ?? '')),
                'telephone'        => trim((string)($r['telephone'] ?? '')),
                'nomination_count' => $count,
                'status'           => $st,
                'photo_url'        => trim((string)($r['photo_url'] ?? '')),
                'writeup_text'     => trim((string)($r['writeup_text'] ?? '')),
                'request_sent_at'  => (string)($r['request_sent_at'] ?? ''),
                'updated_at'       => (string)($r['updated_at'] ?? ''),
            ];
        }

        $ordered = [];
        foreach ($this->tenant->positions as $pos) {
            $pid = (string)$pos['id'];
            $ordered[] = [
                'position_id'    => $pid,
                'position_title' => (string)$pos['title'],
                'description'    => (string)($pos['description'] ?? ''),
                'seats'          => (int)$pos['seats'],
                'nominees'       => $byPos[$pid] ?? [],
            ];
        }

        return [
            'positions' => $ordered,
            'summary'   => $summary,
        ];
    }

    /**
     * Set Accept / Decline / Pending status for a nominated member on a specific position.
     *
     * @return array<string, mixed>
     */
    public function setNomineeDecision(string $positionId, int $nomineeVoterId, string $status): array {
        if (!$this->tenant->isDemo && !$this->tenant->isDesignEditable()) {
            throw new ElectionRuleException('Nomination decisions are locked because the portal design has been finalized or passed its modification deadline.');
        }
        $status = strtolower(trim($status));
        if (!in_array($status, ['pending', 'accepted', 'declined'], true)) {
            throw new InvalidArgumentException("Invalid decision status '{$status}'.");
        }
        $stmt = $this->db->prepare('
            UPDATE nomination_decisions
            SET status = :st, updated_at = :at
            WHERE position_id = :pos AND nominee_voter_id = :vid
        ');
        $stmt->execute([
            ':st'  => $status,
            ':at'  => date('Y-m-d H:i:s'),
            ':pos' => $positionId,
            ':vid' => $nomineeVoterId,
        ]);
        if ($stmt->rowCount() < 1) {
            throw new InvalidArgumentException('Nomination entry not found for that position and member.');
        }

        $this->recordAudit('NOMINATION_DECISION', [
            'position_id'      => $positionId,
            'nominee_voter_id' => $nomineeVoterId,
            'status'           => $status,
        ]);

        return $this->getCommitteeNominationsByPosition()['summary'];
    }

    public function markProfileRequestSent(string $positionId, int $nomineeVoterId): void {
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
        if (!$this->tenant->isDemo && !$this->tenant->isDesignEditable()) {
            throw new ElectionRuleException('Nominee profiles cannot be edited after the portal design is locked.');
        }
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
        if (!$this->tenant->isDemo && !$this->tenant->isDesignEditable()) {
            throw new ElectionRuleException('Cannot upload nominee folder because the portal design is locked.');
        }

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

                for ($i = 0; $i < $zip->numFiles; $i++) {
                    $stat = $zip->statIndex($i);
                    if (!is_array($stat)) {
                        continue;
                    }
                    $entryName = str_replace('\\', '/', (string)($stat['name'] ?? ''));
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
                    $totalUncompressed += $size;
                    if ($totalUncompressed > $maxTotalBytes) {
                        $zip->close();
                        throw new InvalidArgumentException('ZIP archive exceeds the 60 MB uncompressed safety limit.');
                    }
                    $stream = $zip->getStream($entryName);
                    if (!$stream) {
                        continue;
                    }
                    $destFile = $tempExtractDir . '/item_' . $i . '_' . preg_replace('/[^a-zA-Z0-9._-]/', '_', basename($entryName));
                    $out = fopen($destFile, 'wb');
                    if ($out) {
                        stream_copy_to_stream($stream, $out, 10 * 1024 * 1024);
                        fclose($out);
                        $workItems[] = ['path' => $destFile, 'rel' => $entryName];
                    }
                    fclose($stream);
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

                $targets = self::matchAcceptedNomineesForFile($relPath, $acceptedRows, $posTitles);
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
        $reg = $this->getCommitteeNominationsByPosition();
        $acceptedByPos = [];
        $photosAttached = 0;
        $writeupsAttached = 0;

        foreach ($reg['positions'] as $posBlock) {
            $posId = (string)$posBlock['position_id'];
            $cands = [];
            foreach ($posBlock['nominees'] as $idx => $nom) {
                if (($nom['status'] ?? '') !== 'accepted') {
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
                    'name'       => (string)$nom['member_name'],
                    'subtitle'   => ((string)$nom['member_group'] !== '' && (string)$nom['member_group'] !== 'Member')
                        ? (string)$nom['member_group']
                        : 'Accredited Nominee',
                    'photoUrl'   => $photoUrl,
                    'statements' => $paragraphs,
                ];
            }
            if (!empty($cands)) {
                $acceptedByPos[$posId] = $cands;
            }
        }

        if (empty($acceptedByPos)) {
            throw new ElectionRuleException('No accepted nominations found. Mark at least one nominee as Accepted before pressing Submit.');
        }

        $applied = TenantManager::applyNominatedCandidatesToTenant($this->tenant->tenantId, $acceptedByPos);
        $now = date('Y-m-d H:i:s');
        $this->setSetting('nominations_processed_at', $now);
        $this->setSetting('nominations_open', '0');

        $this->recordAudit('NOMINATIONS_PROCESSED', [
            'actor'                => $actorLabel,
            'populated_positions'  => $applied['populated_positions'],
            'populated_candidates' => $applied['populated_candidates'],
            'photos_attached'      => $photosAttached,
            'writeups_attached'    => $writeupsAttached,
            'unchanged_positions'  => $applied['unchanged_positions'],
        ]);

        return [
            'populated_positions'  => $applied['populated_positions'],
            'populated_candidates' => $applied['populated_candidates'],
            'photos_attached'      => $photosAttached,
            'writeups_attached'    => $writeupsAttached,
            'unchanged_positions'  => $applied['unchanged_positions'],
        ];
    }

    /**
     * Whether full nominations reset (clearing nominees, photos, bios, and populated ballot candidates)
     * is permitted. Strictly allowed ONLY during the testing/review period (Demo, Unpaid Sandbox,
     * or Review Mode before constitutional modification deadline and poll closure).
     */
    public function canResetNominations(): bool {
        if ($this->tenant->isDemo) {
            return true;
        }
        if ($this->tenant->isDesignFinalized() || $this->voteEngine->isPollsFormallyClosed()) {
            return false;
        }
        return $this->tenant->isSandbox() || $this->tenant->isDesignEditable();
    }

    /**
     * Testing-period full nominations reset:
     *  - Removes all member & committee nomination entries (nominations)
     *  - Removes all Accept/Decline decisions, photo links, and goals write-up bios (nomination_decisions)
     *  - Deletes uploaded nominee/candidate passport photos from tenants/<slug>/uploads/ (preserving org logo & constitution)
     *  - For non-demo tenants: clears populated candidates from config.json positions (returning /nominees & ballot to awaiting nominations)
     *  - Reopens the nominations period and clears the last-processed timestamp for fresh testing.
     *
     * @return array{cleared_nominations: int, cleared_decisions: int, cleared_bios: int, cleared_candidates: int, deleted_photos: int}
     */
    public function resetNominationsState(string $actorLabel = 'Electoral Committee'): array {
        if (!$this->canResetNominations()) {
            if ($this->tenant->isDesignFinalized()) {
                throw new ElectionRuleException('Nominations cannot be reset after the portal design has been finalized and baked in stone.');
            }
            if ($this->voteEngine->isPollsFormallyClosed()) {
                throw new ElectionRuleException('Nominations cannot be reset after polls have formally closed.');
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

        // Clear populated candidates from config.json first for non-demo tenants (before mutating SQLite)
        $clearedCandidates = 0;
        $deletedPhotos = 0;
        if (!$this->tenant->isDemo) {
            $clearRes = TenantManager::clearTenantCandidates($this->tenant->tenantId, true);
            $this->tenant = $clearRes['tenant'];
            $clearedCandidates = (int)$clearRes['cleared_candidates'];
            $deletedPhotos += (int)$clearRes['deleted_photos'];
            $this->db = Database::forTenant($this->tenant);
            $this->voteEngine = new VoteEngine($this->tenant, $this->db);
            $this->ensureSchema();
        }

        // Transactionally clear nominations & decisions tables and reopen nominations
        $startedTx = false;
        if (!$this->db->inTransaction()) {
            $this->db->beginTransaction();
            $startedTx = true;
        }
        try {
            $this->db->exec('DELETE FROM nominations');
            $this->db->exec('DELETE FROM nomination_decisions');
            $this->setSetting('nominations_open', '1');
            $this->setSetting('nominations_processed_at', '');
            if ($startedTx) {
                $this->db->commit();
            }
        } catch (\Throwable $e) {
            if ($startedTx && $this->db->inTransaction()) {
                $this->db->rollBack();
            }
            throw $e;
        }

        // Delete any remaining uploaded nominee photos referenced by nomination_decisions (and demo uploads)
        $deletedPhotos += TenantManager::deleteUploadedNomineePhotos($this->tenant->tenantId, $decisionPhotoUrls);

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

        $candidates = !empty($exactMatches) ? $exactMatches : [];
        if (empty($candidates) && !empty($tokenMatches)) {
            // Only accept token match if all matched rows refer to the SAME person
            $uniqueVoterIds = array_unique(array_map(static fn($r) => (int)$r['nominee_voter_id'], $tokenMatches));
            if (count($uniqueVoterIds) === 1) {
                $candidates = $tokenMatches;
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
                return $posFiltered;
            }
        }

        return $candidates;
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
        $xmlContent = $zip->getFromName('word/document.xml');
        $zip->close();
        if (!is_string($xmlContent) || trim($xmlContent) === '') {
            throw new InvalidArgumentException('DOCX write-up is missing word/document.xml.');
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
