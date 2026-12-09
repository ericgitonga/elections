<?php
namespace ElectionEngine;

use InvalidArgumentException;
use RuntimeException;
use ZipArchive;

/**
 * Resolves, creates, updates, exports, and purges per-organization election tenants.
 */
class TenantManager {
    public static function demoFixturePath(): string {
        return EE_FIXTURES_DIR . '/demo-config.json';
    }

    public static function tenantDir(string $slug): string {
        return EE_TENANTS_DIR . '/' . $slug;
    }

    public static function tenantExists(string $slug): bool {
        if (!TenantConfig::isValidSlug($slug, false)) {
            return false;
        }
        return is_file(self::tenantDir($slug) . '/config.json');
    }

    public static function loadDemo(string $baseUrlPath = ''): TenantConfig {
        $fixtureFile = self::demoFixturePath();
        if (!is_file($fixtureFile) || !is_readable($fixtureFile)) {
            throw new RuntimeException('Bundled demo configuration fixture is missing.');
        }
        $data = json_decode((string)file_get_contents($fixtureFile), true);
        if (!is_array($data)) {
            throw new RuntimeException('Bundled demo configuration fixture is invalid JSON.');
        }

        $demoDir = self::tenantDir('demo');
        if (!is_dir($demoDir)) {
            @mkdir($demoDir, 0755, true);
        }

        $secrets = [
            'APP_SECRET'    => 'ee_societies_elections_demo_secret_v1',
            'REGISTRAR_PIN' => '246810',
            'DB_TYPE'       => 'sqlite',
            'SQLITE_PATH'   => $demoDir . '/election.sqlite',
        ];
        $tenant = TenantConfig::fromArray($data, $secrets, $demoDir, $baseUrlPath);
        $tenant->applyTimezone();
        return $tenant;
    }

    public static function loadTenant(string $slug, ?string $baseUrlPath = null): ?TenantConfig {
        $slug = strtolower(trim($slug));
        if ($slug === 'demo') {
            return self::loadDemo($baseUrlPath ?? '/demo');
        }
        if (!self::tenantExists($slug)) {
            return null;
        }

        $dir = self::tenantDir($slug);
        $configJson = json_decode((string)file_get_contents($dir . '/config.json'), true);
        if (!is_array($configJson)) {
            return null;
        }

        $secrets = [];
        $secretsFile = $dir . '/secrets.php';
        if (is_file($secretsFile) && is_readable($secretsFile)) {
            $loaded = include $secretsFile;
            if (is_array($loaded)) {
                $secrets = $loaded;
            }
        }

        $resolvedBase = $baseUrlPath !== null ? $baseUrlPath : ('/' . $slug);
        $tenant = TenantConfig::fromArray($configJson, $secrets, $dir, $resolvedBase);
        $tenant->applyTimezone();
        return $tenant;
    }

    /**
     * List all instantiated live/sandbox tenants (excluding demo), optionally filtered to one client owner.
     * @return array<int, array<string, mixed>>
     */
    public static function listTenants(?int $ownerUserId = null): array {
        if (!is_dir(EE_TENANTS_DIR)) {
            return [];
        }
        $out = [];
        $entries = scandir(EE_TENANTS_DIR) ?: [];
        foreach ($entries as $entry) {
            if ($entry === '.' || $entry === '..' || $entry === 'demo') {
                continue;
            }
            if (!TenantConfig::isValidSlug($entry, false)) {
                continue;
            }
            $cfgFile = EE_TENANTS_DIR . '/' . $entry . '/config.json';
            if (!is_file($cfgFile)) {
                continue;
            }
            try {
                $tenant = self::loadTenant($entry);
                if ($tenant === null) {
                    continue;
                }
                if ($ownerUserId !== null && $tenant->ownerUserId !== $ownerUserId) {
                    continue;
                }
                $pdo = Database::forTenant($tenant);
                $engine = new VoteEngine($tenant, $pdo);
                $turnout = $engine->getAggregateTurnout();
                $totalVoters = (int)$turnout['total_voters'];
                $ballotsCast = (int)$turnout['ballots_cast'];
                $turnoutPercent = $totalVoters > 0 ? round(($ballotsCast / $totalVoters) * 100, 1) : 0.0;
                $pollsClosed = $engine->isPollsFormallyClosed();
                $pollsStatus = $pollsClosed ? 'closed' : ($tenant->isPollsOpenBySchedule(false) ? 'open' : 'scheduled');
                $trafficHits = 0;
                try {
                    $trafficHits = (int)$pdo->query('SELECT COUNT(*) FROM page_visits')->fetchColumn();
                } catch (\Throwable $ignored) {
                }
                $createdTs = $tenant->createdAt !== '' ? (int)(strtotime($tenant->createdAt) ?: 0) : 0;
                $createdLabel = $createdTs > 0 ? $tenant->formatTimestamp($createdTs, 'j M Y, H:i') : 'Legacy';

                $out[] = [
                    'slug'                  => $tenant->tenantId,
                    'orgName'               => $tenant->orgName,
                    'shortCode'             => $tenant->shortCode,
                    'electionTitle'         => $tenant->electionTitle,
                    'primaryColor'          => $tenant->primaryColor,
                    'createdAt'             => $tenant->createdAt,
                    'createdTimestamp'      => $createdTs,
                    'createdLabel'          => $createdLabel,
                    'pollsOpenAt'           => $tenant->pollsOpenAt,
                    'pollsOpenTimestamp'    => $tenant->pollsOpenTimestamp,
                    'pollsOpenLabel'        => $tenant->electionDateLabel(),
                    'pollsStatus'           => $pollsStatus,
                    'positionsCount'        => count($tenant->positions),
                    'candidatesCount'       => count($tenant->getAllCandidates()),
                    'votersCount'           => $totalVoters,
                    'ballotsCast'           => $ballotsCast,
                    'turnoutPercent'        => $turnoutPercent,
                    'trafficHits'           => $trafficHits,
                    'pollsClosed'           => $pollsClosed,
                    'billingStatus'         => $tenant->billingStatus,
                    'isSandbox'             => $tenant->isSandbox(),
                    'electionMode'          => $tenant->electionMode,
                    'ownerUserId'           => $tenant->ownerUserId,
                    'ownerEmail'            => $tenant->ownerEmail,
                    'paymentReference'      => $tenant->paymentReference,
                    'paymentVerifiedAt'     => $tenant->paymentVerifiedAt,
                    'governingRule'         => $tenant->governingRule,
                    'governingDocumentUrl'  => $tenant->governingDocumentUrl,
                    'governingDocumentName' => $tenant->governingDocumentName,
                    'url'                   => $tenant->url(),
                    'resultsUrl'            => $tenant->url('results'),
                    'telemetryUrl'          => $tenant->url('telemetry'),
                    'practiceUrl'           => $tenant->url('practice'),
                ];
            } catch (\Throwable $e) {
                error_log("Skipping corrupt tenant '{$entry}': " . $e->getMessage());
            }
        }
        usort($out, static function (array $a, array $b): int {
            $tsCmp = ((int)($b['createdTimestamp'] ?? 0)) <=> ((int)($a['createdTimestamp'] ?? 0));
            if ($tsCmp !== 0) {
                return $tsCmp;
            }
            return strcasecmp((string)($a['orgName'] ?? ''), (string)($b['orgName'] ?? ''));
        });
        return $out;
    }

    /**
     * Validate and re-encode an uploaded image (PNG/JPEG/WebP) into tenants/<slug>/uploads/
     * to strip EXIF metadata and neutralize polyglot file uploads.
     */
    public static function storeSanitizedImage(string $tmpPath, string $slug, string $baseName): string {
        if (!is_file($tmpPath) || !is_readable($tmpPath)) {
            throw new InvalidArgumentException('Uploaded image file is unreadable.');
        }
        $maxBytes = 5 * 1024 * 1024;
        if (filesize($tmpPath) > $maxBytes) {
            throw new InvalidArgumentException('Image exceeds the 5 MB upload limit.');
        }

        $finfo = new \finfo(FILEINFO_MIME_TYPE);
        $mime = (string)$finfo->file($tmpPath);
        $allowed = ['image/png', 'image/jpeg', 'image/webp'];
        if (!in_array($mime, $allowed, true)) {
            throw new InvalidArgumentException('Unsupported image type. Please upload PNG, JPEG, or WebP.');
        }

        $uploadsDir = self::tenantDir($slug) . '/uploads';
        if (!is_dir($uploadsDir)) {
            mkdir($uploadsDir, 0755, true);
        }

        $safeBase = preg_replace('/[^a-zA-Z0-9_-]/', '_', $baseName) ?: 'img';
        $safeBase = substr($safeBase, 0, 48) . '_' . bin2hex(random_bytes(4));

        // Re-encode via GD if available to strip EXIF and any trailing payloads
        if (function_exists('imagecreatefromstring') && function_exists('imagepng')) {
            $raw = file_get_contents($tmpPath);
            $img = $raw !== false ? @imagecreatefromstring($raw) : false;
            if ($img === false) {
                throw new InvalidArgumentException('Uploaded file is not a valid image.');
            }
            $w = imagesx($img);
            $h = imagesy($img);
            $maxDim = 800;
            if ($w > $maxDim || $h > $maxDim) {
                $ratio = min($maxDim / max(1, $w), $maxDim / max(1, $h));
                $nw = max(1, (int)round($w * $ratio));
                $nh = max(1, (int)round($h * $ratio));
                $resized = imagecreatetruecolor($nw, $nh);
                imagealphablending($resized, false);
                imagesavealpha($resized, true);
                imagecopyresampled($resized, $img, 0, 0, 0, 0, $nw, $nh, $w, $h);
                imagedestroy($img);
                $img = $resized;
            } else {
                imagealphablending($img, false);
                imagesavealpha($img, true);
            }
            $fileName = $safeBase . '.png';
            $dest = $uploadsDir . '/' . $fileName;
            if (!imagepng($img, $dest, 6)) {
                imagedestroy($img);
                throw new RuntimeException('Failed to save sanitized image.');
            }
            imagedestroy($img);
            return '/' . $slug . '/media/' . $fileName;
        }

        // Fallback if GD extension is absent: strict getimagesize check + extension map
        $info = @getimagesize($tmpPath);
        if ($info === false) {
            throw new InvalidArgumentException('Uploaded file is not a valid image.');
        }
        $extMap = ['image/png' => 'png', 'image/jpeg' => 'jpg', 'image/webp' => 'webp'];
        $fileName = $safeBase . '.' . $extMap[$mime];
        $dest = $uploadsDir . '/' . $fileName;
        if (!copy($tmpPath, $dest)) {
            throw new RuntimeException('Failed to store uploaded image.');
        }
        return '/' . $slug . '/media/' . $fileName;
    }

    /**
     * Validate and store a Constitution / Election Rules document (PDF, DOCX, or UTF-8 TXT)
     * inside tenants/<slug>/uploads/ with magic-byte and structure verification.
     *
     * @return array{url: string, name: string}
     */
    public static function storeGoverningDocument(string $tmpPath, string $slug, string $originalName = ''): array {
        $slug = strtolower(trim($slug));
        if (!TenantConfig::isValidSlug($slug, false)) {
            throw new InvalidArgumentException('Invalid organization slug for document upload.');
        }
        if (!is_file($tmpPath) || !is_readable($tmpPath)) {
            throw new InvalidArgumentException('Uploaded constitution / rules file could not be read.');
        }
        $size = (int)filesize($tmpPath);
        if ($size <= 0) {
            throw new InvalidArgumentException('Uploaded constitution / rules file is empty.');
        }
        $maxBytes = 10 * 1024 * 1024;
        if ($size > $maxBytes) {
            throw new InvalidArgumentException('Constitution / rules file exceeds the 10 MB upload limit.');
        }

        $finfo = new \finfo(FILEINFO_MIME_TYPE);
        $mime = strtolower(trim((string)$finfo->file($tmpPath)));
        $origExt = strtolower(pathinfo($originalName, PATHINFO_EXTENSION));
        $head = (string)file_get_contents($tmpPath, false, null, 0, 8);
        $targetExt = '';

        if ($mime === 'application/pdf' || ($origExt === 'pdf' && str_starts_with($head, '%PDF-'))) {
            if (!str_starts_with($head, '%PDF-')) {
                throw new InvalidArgumentException('Invalid PDF file: missing %PDF header.');
            }
            $targetExt = 'pdf';
        } elseif (
            $mime === 'application/vnd.openxmlformats-officedocument.wordprocessingml.document'
            || ($origExt === 'docx' && str_starts_with($head, "PK\x03\x04"))
        ) {
            if (!str_starts_with($head, "PK\x03\x04")) {
                throw new InvalidArgumentException('Invalid Word (.docx) document.');
            }
            if (!class_exists(ZipArchive::class)) {
                throw new RuntimeException('Server ZIP support is required to validate DOCX uploads.');
            }
            $zip = new ZipArchive();
            if ($zip->open($tmpPath) !== true) {
                throw new InvalidArgumentException('Uploaded .docx archive could not be opened.');
            }
            $hasWordXml = $zip->locateName('word/document.xml') !== false;
            $zip->close();
            if (!$hasWordXml) {
                throw new InvalidArgumentException('Uploaded .docx file is missing required Word document structure.');
            }
            $targetExt = 'docx';
        } elseif (
            str_starts_with($mime, 'text/plain')
            || ($origExt === 'txt' && (str_starts_with($mime, 'text/') || str_starts_with($mime, 'message/') || $mime === 'application/octet-stream'))
        ) {
            $content = (string)file_get_contents($tmpPath);
            if (str_contains($content, "\0") || !mb_check_encoding($content, 'UTF-8')) {
                throw new InvalidArgumentException('Plain-text rules file must be valid UTF-8 text.');
            }
            if (preg_match('/<\?php|<\s*script\b|<!doctype\s+html|<\s*html\b/i', $content)) {
                throw new InvalidArgumentException('Executable or HTML markup is not allowed in a text rules file.');
            }
            $targetExt = 'txt';
        } else {
            throw new InvalidArgumentException('Unsupported constitution / rules file format. Please upload a PDF, Word (.docx), or plain-text (.txt) file.');
        }

        $uploadsDir = self::tenantDir($slug) . '/uploads';
        if (!is_dir($uploadsDir)) {
            mkdir($uploadsDir, 0755, true);
        }

        $fileName = 'governing_rules_' . date('YmdHis') . '_' . bin2hex(random_bytes(4)) . '.' . $targetExt;
        $dest = $uploadsDir . '/' . $fileName;
        if (!copy($tmpPath, $dest)) {
            throw new RuntimeException('Failed to store constitution / rules document.');
        }

        $cleanName = preg_replace('/[\x00-\x1F\x7F]+/', '', basename(trim($originalName)));
        if ($cleanName === '' || $cleanName === '.' || $cleanName === '..') {
            $cleanName = 'Election_Rules.' . $targetExt;
        }
        $cleanName = mb_substr($cleanName, 0, 120);

        return [
            'url'  => '/' . $slug . '/media/' . $fileName,
            'name' => $cleanName,
        ];
    }

    /**
     * Persist updated Constitution / Election Rules document metadata on an existing organization.
     */
    public static function updateGoverningDocument(
        string $slug,
        string $documentUrl,
        string $documentName,
        ?string $governingRule = null
    ): TenantConfig {
        $slug = strtolower(trim($slug));
        if (!self::tenantExists($slug)) {
            throw new InvalidArgumentException("Organization '{$slug}' does not exist.");
        }
        $cfgFile = self::tenantDir($slug) . '/config.json';
        $raw = json_decode((string)file_get_contents($cfgFile), true);
        if (!is_array($raw)) {
            throw new RuntimeException('Unable to read tenant configuration.');
        }
        if (!isset($raw['organization']) || !is_array($raw['organization'])) {
            $raw['organization'] = [];
        }
        $raw['organization']['governingDocumentUrl'] = trim($documentUrl);
        $raw['organization']['governingDocumentName'] = mb_substr(trim($documentName), 0, 120);
        if ($governingRule !== null && trim($governingRule) !== '') {
            $raw['organization']['governingRule'] = trim($governingRule);
        }

        file_put_contents($cfgFile, json_encode($raw, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES) . "\n", LOCK_EX);
        $reloaded = self::loadTenant($slug);
        if ($reloaded === null) {
            throw new RuntimeException('Failed to reload organization configuration after updating governing document.');
        }
        return $reloaded;
    }

    /**
     * Parse a voter roster CSV (Name, Email, Phone, Group, Voting Eligible) and mint deterministic HMAC tokens.
     * Returns ['seed_rows' => [...], 'dispatch_rows' => [...], 'public_register' => [...]].
     */
    public static function parseVoterCsvAndGenerateTokens(
        string $csvContent,
        string $shortCode,
        string $appSecret,
        string $portalBaseUrl
    ): array {
        $lines = preg_split('/\R/', trim($csvContent)) ?: [];
        if (empty($lines)) {
            return ['seed_rows' => [], 'dispatch_rows' => [], 'public_register' => []];
        }

        $stream = fopen('php://temp', 'r+');
        fwrite($stream, $csvContent);
        rewind($stream);

        $header = fgetcsv($stream);
        if (!is_array($header) || empty($header)) {
            fclose($stream);
            return ['seed_rows' => [], 'dispatch_rows' => [], 'public_register' => []];
        }

        // Detect whether first row is a header or data
        $lowerHeader = array_map(static fn($h) => strtolower(trim((string)$h)), $header);
        $hasHeader = false;
        foreach ($lowerHeader as $col) {
            if (in_array($col, ['name', 'full name', 'member_name', 'member name', 'email', 'phone', 'telephone', 'group', 'member_group', 'eligible', 'voting_eligible'], true)) {
                $hasHeader = true;
                break;
            }
        }

        $idxName = 0;
        $idxEmail = 1;
        $idxPhone = 2;
        $idxGroup = 3;
        $idxEligible = 4;

        if ($hasHeader) {
            $idxName = self::findColIndex($lowerHeader, ['member_name', 'member name', 'full name', 'name'], 0);
            $idxEmail = self::findColIndex($lowerHeader, ['email', 'email address', 'e-mail'], -1);
            $idxPhone = self::findColIndex($lowerHeader, ['telephone', 'phone', 'mobile', 'whatsapp'], -1);
            $idxGroup = self::findColIndex($lowerHeader, ['member_group', 'group', 'category', 'class', 'voice_part', 'chapter'], -1);
            $idxEligible = self::findColIndex($lowerHeader, ['voting_eligible', 'eligible', 'voter', 'alumni', 'can_vote'], -1);
        } else {
            rewind($stream);
        }

        $seedRows = [];
        $dispatchRows = [];
        $publicRegister = [];
        $seenKeys = [];
        $rowNum = 0;
        $portalBaseUrl = rtrim($portalBaseUrl, '/');

        while (($row = fgetcsv($stream)) !== false) {
            if (!is_array($row)) {
                continue;
            }
            $name = trim((string)($row[$idxName] ?? ''));
            if ($name === '') {
                continue;
            }
            $rowNum++;
            $email = ($idxEmail >= 0 && isset($row[$idxEmail])) ? trim((string)$row[$idxEmail]) : '';
            $phone = ($idxPhone >= 0 && isset($row[$idxPhone])) ? trim((string)$row[$idxPhone]) : '';
            $group = ($idxGroup >= 0 && isset($row[$idxGroup])) ? trim((string)$row[$idxGroup]) : 'Member';
            if ($group === '') {
                $group = 'Member';
            }

            $eligRaw = ($idxEligible >= 0 && isset($row[$idxEligible])) ? strtolower(trim((string)$row[$idxEligible])) : 'y';
            $isEligible = !in_array($eligRaw, ['n', 'no', '0', 'false', 'observer', 'non-voting'], true);

            $publicRegister[] = [
                'name'            => $name,
                'member_group'    => $group,
                'voting_eligible' => $isEligible,
            ];

            if (!$isEligible) {
                $dispatchRows[] = [
                    'member_name'     => $name,
                    'email'           => $email,
                    'telephone'       => $phone,
                    'member_group'    => $group,
                    'voting_eligible' => 'No (Observer)',
                    'access_code'     => '',
                    'voting_link'     => '',
                ];
                continue;
            }

            $identityKey = strtolower($name . '|' . $email . '|' . $phone);
            if (isset($seenKeys[$identityKey])) {
                continue;
            }
            $seenKeys[$identityKey] = true;

            $seedInput = sprintf('%d:%s:%s:%s', $rowNum, $name, $email !== '' ? $email : $phone, $appSecret);
            $digest = strtoupper(hash('sha256', $seedInput));
            $token = sprintf('%s-%s-%s', $shortCode, substr($digest, 0, 4), substr($digest, 4, 4));
            $tokenHash = VoteEngine::hashTokenWithSecret($token, $appSecret);

            $seedRows[] = [
                'row_num'         => $rowNum,
                'token_hash'      => $tokenHash,
                'member_name'     => $name,
                'member_group'    => $group,
                'voting_eligible' => 1,
                'email'           => $email !== '' ? $email : null,
                'telephone'       => $phone !== '' ? $phone : null,
            ];

            $dispatchRows[] = [
                'member_name'     => $name,
                'email'           => $email,
                'telephone'       => $phone,
                'member_group'    => $group,
                'voting_eligible' => 'Yes',
                'access_code'     => $token,
                'voting_link'     => $portalBaseUrl . '/?token=' . rawurlencode($token),
            ];
        }
        fclose($stream);

        return [
            'seed_rows'       => $seedRows,
            'dispatch_rows'   => $dispatchRows,
            'public_register' => $publicRegister,
        ];
    }

    private static function findColIndex(array $lowerHeader, array $candidates, int $fallback): int {
        foreach ($candidates as $name) {
            $pos = array_search($name, $lowerHeader, true);
            if ($pos !== false) {
                return (int)$pos;
            }
        }
        return $fallback;
    }

    /**
     * Deterministically recompute Voter Dispatch rows on demand for an ACTIVE (paid) tenant.
     * Never stores plaintext voter tokens on disk and strictly refuses unpaid sandbox tenants.
     */
    public static function rebuildDispatchRows(TenantConfig $tenant, string $portalOrigin): array {
        if ($tenant->isDemo || $tenant->isSandbox()) {
            throw new InvalidArgumentException('Voter Dispatch CSV is locked until payment is verified and the organization is activated.');
        }
        $seedFile = $tenant->tenantDir . '/seed_voters.json';
        if (!is_file($seedFile) || !is_readable($seedFile)) {
            return [];
        }
        $seedRows = json_decode((string)file_get_contents($seedFile), true);
        if (!is_array($seedRows)) {
            return [];
        }

        $portalBaseUrl = rtrim($portalOrigin, '/') . '/' . $tenant->tenantId;
        $dispatchRows = [];
        foreach ($seedRows as $idx => $v) {
            if (!is_array($v) || empty($v['member_name'])) {
                continue;
            }
            $rowNum = isset($v['row_num']) ? (int)$v['row_num'] : ($idx + 1);
            $name = (string)$v['member_name'];
            $email = (string)($v['email'] ?? '');
            $phone = (string)($v['telephone'] ?? '');
            $group = (string)($v['member_group'] ?? 'Member');
            $seedInput = sprintf('%d:%s:%s:%s', $rowNum, $name, $email !== '' ? $email : $phone, $tenant->appSecret);
            $digest = strtoupper(hash('sha256', $seedInput));
            $token = sprintf('%s-%s-%s', $tenant->shortCode, substr($digest, 0, 4), substr($digest, 4, 4));
            $dispatchRows[] = [
                'member_name'     => $name,
                'email'           => $email,
                'telephone'       => $phone,
                'member_group'    => $group,
                'voting_eligible' => 'Yes',
                'access_code'     => $token,
                'voting_link'     => $portalBaseUrl . '/?token=' . rawurlencode($token),
            ];
        }
        return $dispatchRows;
    }

    /**
     * Build Voter Dispatch rows for either a Live Active tenant OR the Presentation Demo.
     * Unpaid sandbox tenants remain strictly blocked.
     *
     * @return array<int, array<string, string>>
     */
    public static function buildDispatchRowsForInstance(TenantConfig $tenant, string $portalOrigin): array {
        if ($tenant->isDemo) {
            $portalBaseUrl = rtrim($portalOrigin, '/') . ($tenant->baseUrlPath !== '' ? $tenant->baseUrlPath : '');
            $rows = [];
            foreach ($tenant->demoVotersSeed as $idx => $dv) {
                if (!is_array($dv) || empty($dv['member_name']) || empty($dv['token'])) {
                    continue;
                }
                $name = (string)$dv['member_name'];
                $token = (string)$dv['token'];
                $email = trim((string)($dv['email'] ?? ''));
                if ($email === '') {
                    $slugEmail = strtolower(trim(preg_replace('/[^a-z0-9]+/i', '.', preg_replace('/\s*\(Demo\)\s*/i', '', $name)), '.'));
                    $email = ($slugEmail !== '' ? $slugEmail : ('voter' . ($idx + 1))) . '@demo.example';
                }
                $rows[] = [
                    'member_name'     => $name,
                    'email'           => $email,
                    'telephone'       => (string)($dv['telephone'] ?? ''),
                    'member_group'    => (string)($dv['member_group'] ?? 'Full Member'),
                    'voting_eligible' => !empty($dv['voting_eligible']) ? 'Yes' : 'No',
                    'access_code'     => $token,
                    'voting_link'     => $portalBaseUrl . '/?token=' . rawurlencode($token),
                ];
            }
            return $rows;
        }
        return self::rebuildDispatchRows($tenant, $portalOrigin);
    }

    public static function updateBillingStatus(string $slug, string $status, string $paymentRef = ''): TenantConfig {
        $slug = strtolower(trim($slug));
        if (!self::tenantExists($slug)) {
            throw new InvalidArgumentException("Tenant '{$slug}' does not exist.");
        }
        if (!in_array($status, ['sandbox', 'pending_verification', 'active'], true)) {
            throw new InvalidArgumentException('Invalid billing status.');
        }
        $cfgFile = self::tenantDir($slug) . '/config.json';
        $data = json_decode((string)file_get_contents($cfgFile), true);
        if (!is_array($data)) {
            throw new RuntimeException('Corrupt tenant config.json.');
        }
        $billing = is_array($data['billing'] ?? null) ? $data['billing'] : [];
        $billing['status'] = $status;
        if ($paymentRef !== '') {
            $billing['paymentReference'] = $paymentRef;
        }
        if ($status === 'active') {
            $billing['verifiedAt'] = date('c');
        }
        $data['billing'] = $billing;
        file_put_contents($cfgFile, json_encode($data, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES) . "\n", LOCK_EX);
        Database::resetConnections();
        $loaded = self::loadTenant($slug);
        if ($loaded === null) {
            throw new RuntimeException('Failed to reload tenant after billing update.');
        }
        return $loaded;
    }

    /**
     * Activate a sandbox organization into Live Production after Super-Admin confirms payment.
     * Resets any rehearsal/sandbox state cleanly before marking billing.status = 'active'.
     */
    public static function activateTenantAfterPayment(string $slug, string $paymentRef): TenantConfig {
        $existing = self::loadTenant($slug);
        if ($existing === null) {
            throw new InvalidArgumentException("Tenant '{$slug}' does not exist.");
        }
        if ($existing->isSandbox()) {
            $engine = new VoteEngine($existing);
            $engine->resetElectionState(true);
        }
        return self::updateBillingStatus($slug, 'active', $paymentRef);
    }

    /**
     * Instantiate a new tenant on disk with isolated secrets, config.json, seeded SQLite DB, and dispatch rows.
     */
    public static function instantiateTenant(
        array $configPayload,
        string $registrarPin,
        string $voterCsv,
        string $portalOrigin,
        bool $overwrite = false,
        string $initialBillingStatus = 'active',
        ?int $ownerUserId = null,
        string $ownerEmail = ''
    ): array {
        $slug = strtolower(trim((string)($configPayload['tenantId'] ?? '')));
        if (!TenantConfig::isValidSlug($slug, false)) {
            throw new InvalidArgumentException("Invalid organization slug '{$slug}'. Use 3–50 lowercase letters, digits, or hyphens (reserved names disallowed).");
        }
        if (strlen(trim($registrarPin)) < 6) {
            throw new InvalidArgumentException('Returning Officer PIN / Password must be at least 6 characters.');
        }

        $dir = self::tenantDir($slug);
        if (!$overwrite && is_file($dir . '/config.json')) {
            throw new InvalidArgumentException("An election instance with slug '{$slug}' already exists.");
        }
        if (!is_dir($dir)) {
            mkdir($dir, 0755, true);
        }

        // Preserve existing APP_SECRET if updating an existing tenant; otherwise generate cryptographically random key
        $appSecret = '';
        if ($overwrite && is_file($dir . '/secrets.php')) {
            $existingSecrets = include $dir . '/secrets.php';
            if (is_array($existingSecrets) && !empty($existingSecrets['APP_SECRET'])) {
                $appSecret = (string)$existingSecrets['APP_SECRET'];
            }
        }
        if ($appSecret === '') {
            $appSecret = bin2hex(random_bytes(32));
        }

        $pinHash = password_hash($registrarPin, PASSWORD_DEFAULT);
        $configPayload['tenantId'] = $slug;
        $configPayload['isDemo'] = false;
        if (empty($configPayload['createdAt'])) {
            $existingCreatedAt = '';
            if ($overwrite && is_file($dir . '/config.json')) {
                $existingCfg = json_decode((string)@file_get_contents($dir . '/config.json'), true);
                if (is_array($existingCfg) && !empty($existingCfg['createdAt']) && is_string($existingCfg['createdAt'])) {
                    $existingCreatedAt = $existingCfg['createdAt'];
                }
            }
            $configPayload['createdAt'] = $existingCreatedAt !== '' ? $existingCreatedAt : date('c');
        }
        $safeBillingStatus = in_array($initialBillingStatus, ['sandbox', 'pending_verification', 'active'], true) ? $initialBillingStatus : 'sandbox';
        $configPayload['billing'] = [
            'status'           => $safeBillingStatus,
            'ownerUserId'      => $ownerUserId,
            'ownerEmail'       => trim($ownerEmail),
            'paymentReference' => '',
            'verifiedAt'       => $safeBillingStatus === 'active' ? date('c') : '',
        ];

        $shortCode = TenantConfig::sanitizeShortCode((string)($configPayload['organization']['shortCode'] ?? $slug), 'VOTE');
        $configPayload['organization']['shortCode'] = $shortCode;

        $portalBaseUrl = rtrim($portalOrigin, '/') . '/' . $slug;
        $parsedVoters = self::parseVoterCsvAndGenerateTokens($voterCsv, $shortCode, $appSecret, $portalBaseUrl);

        if (!empty($parsedVoters['public_register'])) {
            $configPayload['publicRegister'] = [
                'updatedLabel' => date('j F Y'),
                'members'      => $parsedVoters['public_register'],
            ];
        }

        $secrets = [
            'APP_SECRET'         => $appSecret,
            'REGISTRAR_PIN_HASH' => $pinHash,
            'DB_TYPE'            => 'sqlite',
            'SQLITE_PATH'        => $dir . '/election.sqlite',
        ];

        // Validate full schema via TenantConfig before persisting anything
        $validated = TenantConfig::fromArray($configPayload, $secrets, $dir, '/' . $slug);

        $secretsPhp = "<?php\nreturn " . var_export($secrets, true) . ";\n";
        file_put_contents($dir . '/secrets.php', $secretsPhp, LOCK_EX);
        @chmod($dir . '/secrets.php', 0600);

        file_put_contents(
            $dir . '/config.json',
            json_encode($configPayload, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES) . "\n",
            LOCK_EX
        );

        if (!empty($parsedVoters['seed_rows'])) {
            file_put_contents(
                $dir . '/seed_voters.json',
                json_encode($parsedVoters['seed_rows'], JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES) . "\n",
                LOCK_EX
            );
        }

        // Initialize database (autoSeedTenant populates seed_voters.json on fresh DB);
        // only run syncVoterRoll when updating an existing tenant ($overwrite === true).
        Database::resetConnections();
        $pdo = Database::forTenant($validated);
        if ($overwrite && !empty($parsedVoters['seed_rows'])) {
            $engine = new VoteEngine($validated, $pdo);
            $engine->syncVoterRoll($parsedVoters['seed_rows']);
        }

        return [
            'tenant'        => $validated,
            'voters_seeded' => count($parsedVoters['seed_rows']),
            'dispatch_rows' => $parsedVoters['dispatch_rows'],
        ];
    }

    /**
     * Reset the bundled Societies Elections Demo database back to a fresh state.
     */
    public static function resetDemo(): bool {
        $demo = self::loadDemo('/');
        $pdo = Database::forTenant($demo);
        $engine = new VoteEngine($demo, $pdo);
        return $engine->resetElectionState(true);
    }

    /**
     * Purge a tenant directory completely (for post-election 30-day Kenya DPA data minimization).
     */
    public static function purgeTenant(string $slug): bool {
        if (!self::tenantExists($slug)) {
            return false;
        }
        Database::resetConnections();
        $dir = self::tenantDir($slug);
        self::recursiveDelete($dir);
        return !is_dir($dir);
    }

    private static function recursiveDelete(string $path): void {
        if (!file_exists($path)) {
            return;
        }
        if (!is_dir($path)) {
            @unlink($path);
            return;
        }
        $items = scandir($path) ?: [];
        foreach ($items as $item) {
            if ($item === '.' || $item === '..') {
                continue;
            }
            self::recursiveDelete($path . '/' . $item);
        }
        @rmdir($path);
    }

    /**
     * Build a downloadable standalone deployment pack (.zip) for dedicated client-domain hosting.
     * Strictly blocked for unpaid sandbox tenants unless explicitly overridden by Super-Admin.
     */
    public static function buildStandaloneExportZip(string $slug, bool $allowSandbox = false): string {
        $tenant = self::loadTenant($slug);
        if ($tenant === null || $tenant->isDemo) {
            throw new InvalidArgumentException('Export is available only for instantiated organization tenants.');
        }
        if ($tenant->isSandbox() && !$allowSandbox) {
            throw new InvalidArgumentException('Standalone deployment export is locked until payment is verified and the organization is activated.');
        }
        if (!class_exists(ZipArchive::class)) {
            throw new RuntimeException('PHP ZipArchive extension is required for standalone ZIP exports.');
        }

        $tmpZip = tempnam(sys_get_temp_dir(), 'ee_export_') . '.zip';
        $zip = new ZipArchive();
        if ($zip->open($tmpZip, ZipArchive::CREATE | ZipArchive::OVERWRITE) !== true) {
            throw new RuntimeException('Unable to create standalone export archive.');
        }

        $dir = $tenant->tenantDir;
        $zip->addFile($dir . '/config.json', "tenants/{$slug}/config.json");
        if (is_file($dir . '/seed_voters.json')) {
            $zip->addFile($dir . '/seed_voters.json', "tenants/{$slug}/seed_voters.json");
        }

        $secretsTemplate = "<?php\n// Place this file at tenants/{$slug}/secrets.php (never commit to git)\nreturn " . var_export([
            'APP_SECRET'         => $tenant->appSecret,
            'REGISTRAR_PIN_HASH' => $tenant->registrarPinHash,
            'DB_TYPE'            => 'sqlite',
            'SQLITE_PATH'        => "__DIR__ . '/election.sqlite'",
        ], true) . ";\n";
        $secretsTemplate = str_replace("'__DIR__ . \\'/election.sqlite\\''", "__DIR__ . '/election.sqlite'", $secretsTemplate);
        $zip->addFromString("tenants/{$slug}/secrets.php", $secretsTemplate);

        $envSnippet = "# Single-tenant dedicated domain deployment (.env / ../elections_secrets.php)\n"
            . "APP_ENV=production\n"
            . "SINGLE_TENANT_SLUG={$slug}\n";
        $zip->addFromString('elections_secrets.example.php', "<?php\nreturn [\n    'APP_ENV' => 'production',\n    'SINGLE_TENANT_SLUG' => '{$slug}',\n    'PLATFORM_ADMIN_HASH' => '', // Generate with password_hash()\n];\n");
        $zip->addFromString('README-DEPLOY.txt', "Standalone Deployment Pack for {$tenant->orgName} ({$slug})\n\n1. Deploy the Societies Elections codebase to your PHP 8.2+ web root.\n2. Copy the tenants/{$slug}/ folder from this archive into the server's tenants/ directory.\n3. Configure ../elections_secrets.php with SINGLE_TENANT_SLUG='{$slug}' to serve directly at your domain root.\n4. Verify /api/health returns HTTP 200.\n" . $envSnippet);

        $uploadsDir = $dir . '/uploads';
        if (is_dir($uploadsDir)) {
            $files = scandir($uploadsDir) ?: [];
            foreach ($files as $f) {
                if ($f === '.' || $f === '..') {
                    continue;
                }
                $full = $uploadsDir . '/' . $f;
                if (is_file($full)) {
                    $zip->addFile($full, "tenants/{$slug}/uploads/{$f}");
                }
            }
        }

        $zip->close();
        return $tmpZip;
    }
}
