<?php
namespace ElectionEngine;

use InvalidArgumentException;
use RuntimeException;
use ZipArchive;

/**
 * Resolves, creates, updates, exports, and purges per-organization election tenants.
 */
class TenantManager {
    /** @var array<string, array{fp: resource, depth: int}> */
    private static array $tenantLocks = [];

    private const BASE32_ALPHABET = '23456789ABCDEFGHJKMNPQRSTUVWXYZ';

    public static function demoFixturePath(): string {
        return EE_FIXTURES_DIR . '/demo-config.json';
    }

    public static function tenantDir(string $slug): string {
        return EE_TENANTS_DIR . '/' . $slug;
    }

    /**
     * Execute a callable under an exclusive per-tenant advisory file lock (re-entrant within the same process).
     *
     * @template T
     * @param callable(): T $callback
     * @return T
     */
    public static function withTenantLock(string $slug, callable $callback) {
        $safeSlug = preg_replace('/[^a-z0-9_-]/', '_', strtolower(trim($slug))) ?: 'tenant';
        if (isset(self::$tenantLocks[$safeSlug])) {
            if ((self::$tenantLocks[$safeSlug]['mode'] ?? LOCK_EX) !== LOCK_EX) {
                if (!flock(self::$tenantLocks[$safeSlug]['fp'], LOCK_EX)) {
                    throw new RuntimeException("Unable to upgrade lock to exclusive for tenant '{$safeSlug}'.");
                }
                self::$tenantLocks[$safeSlug]['mode'] = LOCK_EX;
            }
            self::$tenantLocks[$safeSlug]['depth']++;
            try {
                return $callback();
            } finally {
                self::$tenantLocks[$safeSlug]['depth']--;
            }
        }
        $lockDir = EE_DATA_DIR . '/locks';
        if (!is_dir($lockDir) && !@mkdir($lockDir, 0750, true) && !is_dir($lockDir)) {
            throw new RuntimeException('Unable to initialize tenant lock directory.');
        }
        $lockFile = $lockDir . '/' . $safeSlug . '.lock';
        $fp = @fopen($lockFile, 'c+');
        if ($fp === false) {
            throw new RuntimeException("Unable to open lock file for tenant '{$safeSlug}'.");
        }
        if (!flock($fp, LOCK_EX)) {
            fclose($fp);
            throw new RuntimeException("Unable to acquire exclusive lock for tenant '{$safeSlug}'.");
        }
        self::$tenantLocks[$safeSlug] = ['fp' => $fp, 'depth' => 1, 'mode' => LOCK_EX];
        try {
            return $callback();
        } finally {
            self::$tenantLocks[$safeSlug]['depth']--;
            if (self::$tenantLocks[$safeSlug]['depth'] <= 0) {
                $handle = self::$tenantLocks[$safeSlug]['fp'];
                unset(self::$tenantLocks[$safeSlug]);
                @flock($handle, LOCK_UN);
                @fclose($handle);
            }
        }
    }

    /**
     * Acquire a shared (reader) per-tenant lock (LOCK_SH) for operations like ballot commits
     * that must not overlap with exclusive lifecycle mutations (billing downgrade, activation,
     * finalization, purge) while still allowing concurrent shared-lock readers.
     */
    public static function withTenantSharedLock(string $slug, callable $callback): mixed {
        $safeSlug = strtolower(trim($slug));
        if ($safeSlug === '' || !preg_match('/^[a-z0-9_-]+$/', $safeSlug)) {
            $safeSlug = '_invalid';
        }
        if (isset(self::$tenantLocks[$safeSlug])) {
            // Already holding LOCK_SH or LOCK_EX in this process — both satisfy a shared lock.
            // Never upgrade LOCK_SH -> LOCK_EX here (concurrent upgrades deadlock flock).
            self::$tenantLocks[$safeSlug]['depth']++;
            try {
                return $callback();
            } finally {
                self::$tenantLocks[$safeSlug]['depth']--;
            }
        }
        $lockDir = EE_DATA_DIR . '/locks';
        if (!is_dir($lockDir) && !@mkdir($lockDir, 0750, true) && !is_dir($lockDir)) {
            throw new RuntimeException('Unable to initialize tenant lock directory.');
        }
        $lockFile = $lockDir . '/' . $safeSlug . '.lock';
        $fp = @fopen($lockFile, 'c+');
        if ($fp === false) {
            throw new RuntimeException("Unable to open lock file for tenant '{$safeSlug}'.");
        }
        if (!flock($fp, LOCK_SH)) {
            fclose($fp);
            throw new RuntimeException("Unable to acquire shared lock for tenant '{$safeSlug}'.");
        }
        self::$tenantLocks[$safeSlug] = ['fp' => $fp, 'depth' => 1, 'mode' => LOCK_SH];
        try {
            return $callback();
        } finally {
            self::$tenantLocks[$safeSlug]['depth']--;
            if (self::$tenantLocks[$safeSlug]['depth'] <= 0) {
                $handle = self::$tenantLocks[$safeSlug]['fp'];
                unset(self::$tenantLocks[$safeSlug]);
                @flock($handle, LOCK_UN);
                @fclose($handle);
            }
        }
    }

    /**
     * Compute canonical external portal base URL for a tenant slug, honoring SINGLE_TENANT_SLUG root deployments.
     */
    public static function canonicalPortalBaseUrl(string $slug): string {
        $trustedOrigin = rtrim(ee_canonical_base_url(), '/');
        $singleSlug = strtolower(trim((string)ee_cfg('SINGLE_TENANT_SLUG', '')));
        $normSlug = strtolower(trim($slug));
        if ($singleSlug !== '' && $singleSlug === $normSlug) {
            return $trustedOrigin;
        }
        return $trustedOrigin . '/' . $normSlug;
    }

    /**
     * Atomically encode and persist a JSON file with JSON_THROW_ON_ERROR and temp-file rename.
     */
    public static function writeJsonAtomic(string $path, mixed $data): void {
        $json = json_encode($data, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES | JSON_THROW_ON_ERROR) . "\n";
        $dir = dirname($path);
        if (!is_dir($dir) && !@mkdir($dir, 0755, true) && !is_dir($dir)) {
            throw new RuntimeException("Unable to create directory for '{$path}'.");
        }
        $tmp = @tempnam($dir, '.ee_json_');
        if ($tmp === false) {
            throw new RuntimeException("Unable to allocate temporary file in '{$dir}'.");
        }
        $written = @file_put_contents($tmp, $json, LOCK_EX);
        if ($written !== strlen($json)) {
            @unlink($tmp);
            throw new RuntimeException("Failed to write JSON payload to '{$path}'.");
        }
        if (!@rename($tmp, $path)) {
            @unlink($tmp);
            throw new RuntimeException("Failed to atomically publish '{$path}'.");
        }
    }

    /**
     * Atomically reserve a brand-new tenant slug before any tenant-scoped file upload or write.
     * Prevents writing into an existing tenant's storage or racing concurrent first-time creations.
     */
    public static function reserveNewTenantSlug(string $slug): string {
        $slug = strtolower(trim($slug));
        if (!TenantConfig::isValidSlug($slug, false)) {
            throw new InvalidArgumentException("Invalid organization slug '{$slug}'. Use 3–50 lowercase letters, digits, or hyphens (reserved names disallowed).");
        }
        return self::withTenantLock($slug, static function () use ($slug): string {
            $dir = self::tenantDir($slug);
            if (is_file($dir . '/config.json') || is_dir($dir)) {
                throw new InvalidArgumentException("An election instance with slug '{$slug}' already exists and is not available. Please choose another slug.");
            }
            if (!is_dir(EE_TENANTS_DIR)) {
                @mkdir(EE_TENANTS_DIR, 0755, true);
            }
            if (!@mkdir($dir, 0755, false)) {
                throw new InvalidArgumentException("An election instance with slug '{$slug}' already exists or could not be reserved.");
            }
            @file_put_contents($dir . '/.creating', date('c') . "\n", LOCK_EX);
            return $dir;
        });
    }

    /**
     * Clean up a failed new-tenant reservation (strictly refuses to remove an already-published tenant).
     */
    public static function releaseFailedTenantReservation(string $slug): void {
        $slug = strtolower(trim($slug));
        if (!TenantConfig::isValidSlug($slug, false)) {
            return;
        }
        self::withTenantLock($slug, static function () use ($slug): void {
            $dir = self::tenantDir($slug);
            if (is_dir($dir) && is_file($dir . '/.creating') && !is_file($dir . '/config.json')) {
                self::recursiveDelete($dir);
            }
        });
    }

    /**
     * Derive a high-entropy (~60-bit, 12-char unambiguous Crockford Base32) deterministic voter access code.
     */
    public static function deriveVoterCodeV2(string $shortCode, int $rowNum, string $name, string $contact, string $appSecret, int $attempt = 0): string {
        $seedInput = sprintf('v2:%d:%d:%s:%s', $rowNum, $attempt, $name, $contact);
        $rawBytes = hash_hmac('sha256', $seedInput, $appSecret, true);
        $alpha = self::BASE32_ALPHABET;
        $alphaLen = strlen($alpha);
        $chars = '';
        for ($i = 0; $i < 12; $i++) {
            $b = ord($rawBytes[$i]);
            $chars .= $alpha[$b % $alphaLen];
        }
        return sprintf('%s-%s-%s', $shortCode, substr($chars, 0, 6), substr($chars, 6, 6));
    }

    public static function tenantExists(string $slug): bool {
        if (!TenantConfig::isValidSlug($slug, false)) {
            return false;
        }
        return is_file(self::tenantDir($slug) . '/config.json');
    }

    /**
     * Evaluate whether a candidate organization URL slug is valid and available for creation.
     *
     * @return array{slug: string, available: bool, reason: string, message: string}
     */
    public static function checkSlugAvailability(string $rawSlug): array {
        $slug = strtolower(trim($rawSlug));
        if ($slug === '') {
            return [
                'slug'      => '',
                'available' => false,
                'reason'    => 'empty',
                'message'   => 'Enter a URL slug (3–50 lowercase letters, numbers, or hyphens).',
            ];
        }
        if (in_array($slug, TenantConfig::RESERVED_SLUGS, true)) {
            return [
                'slug'      => $slug,
                'available' => false,
                'reason'    => 'reserved',
                'message'   => "'{$slug}' is a reserved system path and is not available. Please choose another.",
            ];
        }
        if (!TenantConfig::isValidSlug($slug, false)) {
            return [
                'slug'      => $slug,
                'available' => false,
                'reason'    => 'invalid_format',
                'message'   => 'Use 3–50 lowercase letters, numbers, or hyphens (e.g. agaa-2027).',
            ];
        }
        $dir = self::tenantDir($slug);
        if (is_file($dir . '/config.json') || is_dir($dir)) {
            return [
                'slug'      => $slug,
                'available' => false,
                'reason'    => 'taken',
                'message'   => "'{$slug}' already exists and is not available. Please choose another.",
            ];
        }
        return [
            'slug'      => $slug,
            'available' => true,
            'reason'    => 'available',
            'message'   => "'{$slug}' is available.",
        ];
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
        $tenant = TenantConfig::fromArray($data, $secrets, $demoDir, $baseUrlPath, true);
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
        $tenant = TenantConfig::fromArray($configJson, $secrets, $dir, $resolvedBase, true);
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
                $totalVoters = 0;
                $ballotsCast = 0;
                $turnoutPercent = 0.0;
                $pollsClosed = false;
                $pollsStatus = $tenant->isPollsOpenBySchedule(false) ? 'open' : 'scheduled';
                $trafficHits = 0;
                $dbUnavailable = false;
                $dbError = '';
                try {
                    $pdo = Database::forTenant($tenant);
                    $engine = new VoteEngine($tenant, $pdo);
                    $turnout = $engine->getAggregateTurnout();
                    $totalVoters = (int)$turnout['total_voters'];
                    $ballotsCast = (int)$turnout['ballots_cast'];
                    $turnoutPercent = $totalVoters > 0 ? round(($ballotsCast / $totalVoters) * 100, 1) : 0.0;
                    $pollsClosed = $engine->isPollsFormallyClosed();
                    $pollsStatus = $pollsClosed ? 'closed' : ($tenant->isPollsOpenBySchedule(false) ? 'open' : 'scheduled');
                    try {
                        $trafficHits = (int)$pdo->query('SELECT COUNT(*) FROM page_visits')->fetchColumn();
                    } catch (\Throwable $ignored) {
                    }
                } catch (\Throwable $dbErr) {
                    $dbUnavailable = true;
                    $dbError = $dbErr->getMessage();
                    $pollsStatus = 'unavailable';
                    error_log("Tenant '{$entry}' database unavailable during listTenants: " . $dbError);
                }
                $createdTs = $tenant->createdAt !== '' ? (int)(strtotime($tenant->createdAt) ?: 0) : 0;
                $createdLabel = $createdTs > 0 ? $tenant->formatTimestamp($createdTs, 'j M Y, H:i') : 'Legacy';

                $out[] = [
                    'slug'                  => $tenant->tenantId,
                    'instanceId'            => $tenant->instanceId,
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
                    'dbUnavailable'         => $dbUnavailable,
                    'dbError'               => $dbError,
                    'positionsCount'        => count($tenant->positions),
                    'candidatesCount'       => count($tenant->getAllCandidates()),
                    'votersCount'           => $totalVoters,
                    'ballotsCast'           => $ballotsCast,
                    'turnoutPercent'        => $turnoutPercent,
                    'trafficHits'           => $trafficHits,
                    'pollsClosed'           => $pollsClosed,
                    'billingStatus'         => $tenant->billingStatus,
                    'isSandbox'             => $tenant->isSandbox(),
                    'designStatus'          => $tenant->designStatus,
                    'designFinalizedAt'     => $tenant->designFinalizedAt,
                    'designFinalizedBy'     => $tenant->designFinalizedBy,
                    'editDeadlineAt'        => $tenant->editDeadlineAt,
                    'editDeadlineLabel'     => $tenant->editDeadlineLabel(),
                    'editDeadlineNote'      => $tenant->editDeadlineNote,
                    'isDesignEditable'      => !$dbUnavailable && !$pollsClosed && $tenant->isDesignEditable(),
                    'isEditDeadlinePassed'  => $tenant->isEditDeadlinePassed(),
                    'designLockReason'      => $tenant->designLockReason(),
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

        // Validate dimensions & decoded pixel budget BEFORE allocating in GD
        PlatformAuth::validateImageDimensions($tmpPath, 6000, 24000000);

        if (!function_exists('imagecreatefromstring') || !function_exists('imagepng')) {
            throw new RuntimeException('Image sanitization library (GD) is unavailable; image upload cannot be processed safely.');
        }

        $uploadsDir = self::tenantDir($slug) . '/uploads';
        if (!is_dir($uploadsDir)) {
            mkdir($uploadsDir, 0755, true);
        }

        $safeBase = preg_replace('/[^a-zA-Z0-9_-]/', '_', $baseName) ?: 'img';
        $safeBase = substr($safeBase, 0, 48);

        // Always re-encode via GD to strip EXIF and any trailing polyglot payloads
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

        // Render into a temporary file first and reserve a non-colliding final filename via exclusive create ('xb')
        // so failed encodes never leave partial files and randomized names never overwrite an existing photo.
        $tmpDest = @tempnam($uploadsDir, '.ee_img_');
        if ($tmpDest === false) {
            imagedestroy($img);
            throw new RuntimeException('Unable to allocate temporary image file.');
        }
        $savedOk = @imagepng($img, $tmpDest, 6);
        imagedestroy($img);
        if (!$savedOk) {
            @unlink($tmpDest);
            throw new RuntimeException('Failed to save sanitized image.');
        }

        $fileName = '';
        $dest = '';
        for ($attempt = 0; $attempt < 8; $attempt++) {
            $candName = $safeBase . '_' . bin2hex(random_bytes(8)) . '.png';
            $candPath = $uploadsDir . '/' . $candName;
            $fh = @fopen($candPath, 'xb');
            if ($fh !== false) {
                fclose($fh);
                $fileName = $candName;
                $dest = $candPath;
                break;
            }
        }
        if ($dest === '') {
            @unlink($tmpDest);
            throw new RuntimeException('Unable to allocate unique destination filename for sanitized image.');
        }
        if (!@rename($tmpDest, $dest)) {
            @unlink($tmpDest);
            @unlink($dest);
            throw new RuntimeException('Failed to publish sanitized image.');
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
            PlatformAuth::validateSafePdfFile($tmpPath, $maxBytes);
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
            $numFiles = $zip->numFiles;
            $hasWordXml = $zip->locateName('word/document.xml') !== false;
            $hasContentTypes = $zip->locateName('[Content_Types].xml') !== false;
            $docStat = $hasWordXml ? $zip->statName('word/document.xml') : false;
            $docUncompressed = is_array($docStat) ? (int)($docStat['size'] ?? 0) : 0;
            $zip->close();
            if ($numFiles < 2 || $numFiles > 250 || !$hasWordXml || !$hasContentTypes || $docUncompressed > 10 * 1024 * 1024) {
                throw new InvalidArgumentException('Uploaded .docx file failed structural or size validation.');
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
     * Verify inside an active tenant lock that the loaded tenant still matches the authorized
     * instanceId and organizer ownerUserId (prevents purge-and-reuse TOCTOU mutations).
     */
    private static function assertTenantOwnershipMatch(
        TenantConfig $tenant,
        ?string $expectedInstanceId,
        ?int $expectedOwnerUserId
    ): void {
        if ($expectedInstanceId !== null && $expectedInstanceId !== '' && !hash_equals($expectedInstanceId, $tenant->instanceId)) {
            throw new InvalidArgumentException('Target organization instance changed before the update could be applied. Please refresh and try again.');
        }
        if ($expectedOwnerUserId !== null && ($tenant->ownerUserId === null || $tenant->ownerUserId !== $expectedOwnerUserId)) {
            throw new RuntimeException('You do not have permission to modify that organization.');
        }
    }

    /**
     * Atomically verify ownership/instance under lock, store a governing document, and attach it to config.json.
     *
     * @return array{tenant: TenantConfig, stored: array{url: string, name: string}}
     */
    public static function uploadAndAttachGoverningDocument(
        string $slug,
        string $tmpPath,
        string $originalName = '',
        ?string $governingRule = null,
        ?string $expectedInstanceId = null,
        ?int $expectedOwnerUserId = null
    ): array {
        $slug = strtolower(trim($slug));
        return self::withTenantLock($slug, static function () use ($slug, $tmpPath, $originalName, $governingRule, $expectedInstanceId, $expectedOwnerUserId): array {
            $bundle = self::loadMutableTenantBundle($slug);
            $tenant = $bundle['tenant'];
            $raw = $bundle['raw'];
            $dir = $bundle['dir'];

            self::assertTenantOwnershipMatch($tenant, $expectedInstanceId, $expectedOwnerUserId);
            $pdo = Database::forTenant($tenant);
            $engine = new VoteEngine($tenant, $pdo);
            self::assertDesignEditable($tenant, $engine);

            $stored = self::storeGoverningDocument($tmpPath, $slug, $originalName);
            if (!isset($raw['organization']) || !is_array($raw['organization'])) {
                $raw['organization'] = [];
            }
            $raw['organization']['governingDocumentUrl'] = trim($stored['url']);
            $raw['organization']['governingDocumentName'] = mb_substr(trim($stored['name']), 0, 120);
            if ($governingRule !== null && trim($governingRule) !== '') {
                $raw['organization']['governingRule'] = trim($governingRule);
            }

            self::writeJsonAtomic($dir . '/config.json', $raw);
            Database::resetConnections();
            $reloaded = self::loadTenant($slug);
            if ($reloaded === null) {
                throw new RuntimeException('Failed to reload organization configuration after updating governing document.');
            }
            return ['tenant' => $reloaded, 'stored' => $stored];
        });
    }

    /**
     * Persist updated Constitution / Election Rules document metadata on an existing organization.
     */
    public static function updateGoverningDocument(
        string $slug,
        string $documentUrl,
        string $documentName,
        ?string $governingRule = null,
        ?string $expectedInstanceId = null,
        ?int $expectedOwnerUserId = null
    ): TenantConfig {
        $slug = strtolower(trim($slug));
        return self::withTenantLock($slug, static function () use ($slug, $documentUrl, $documentName, $governingRule, $expectedInstanceId, $expectedOwnerUserId): TenantConfig {
            $bundle = self::loadMutableTenantBundle($slug);
            $tenant = $bundle['tenant'];
            $raw = $bundle['raw'];
            $dir = $bundle['dir'];

            self::assertTenantOwnershipMatch($tenant, $expectedInstanceId, $expectedOwnerUserId);
            $pdo = Database::forTenant($tenant);
            $engine = new VoteEngine($tenant, $pdo);
            self::assertDesignEditable($tenant, $engine);

            if (!isset($raw['organization']) || !is_array($raw['organization'])) {
                $raw['organization'] = [];
            }
            $raw['organization']['governingDocumentUrl'] = trim($documentUrl);
            $raw['organization']['governingDocumentName'] = mb_substr(trim($documentName), 0, 120);
            if ($governingRule !== null && trim($governingRule) !== '') {
                $raw['organization']['governingRule'] = trim($governingRule);
            }

            self::writeJsonAtomic($dir . '/config.json', $raw);
            Database::resetConnections();
            $reloaded = self::loadTenant($slug);
            if ($reloaded === null) {
                throw new RuntimeException('Failed to reload organization configuration after updating governing document.');
            }
            return $reloaded;
        });
    }

    /**
     * Parse a voter roster CSV (Name, Email, Phone, Group, Voting Eligible) and mint deterministic HMAC tokens.
     * Returns ['seed_rows' => [...], 'dispatch_rows' => [...], 'public_register' => [...]].
     */
    public static function parseVoterCsvAndGenerateTokens(
        string $csvContent,
        string $shortCode,
        string $appSecret,
        string $portalBaseUrl,
        int $startRowNum = 0,
        array $reservedTokenHashes = []
    ): array {
        $maxCsvBytes = 5 * 1024 * 1024;
        $maxCsvRows = 25000;
        $maxFieldsPerRow = 100;

        if (strlen($csvContent) > $maxCsvBytes) {
            throw new InvalidArgumentException('Voter roster CSV exceeds the 5 MB size limit.');
        }
        // Strip optional UTF-8 BOM
        if (str_starts_with($csvContent, "\xEF\xBB\xBF")) {
            $csvContent = substr($csvContent, 3);
        }
        if (trim($csvContent) === '') {
            return ['seed_rows' => [], 'dispatch_rows' => [], 'public_register' => []];
        }
        if (!mb_check_encoding($csvContent, 'UTF-8') || preg_match('/[\x00-\x08\x0B\x0C\x0E-\x1F\x7F]/', $csvContent)) {
            throw new InvalidArgumentException('Voter roster CSV must be valid UTF-8 text without binary or control characters.');
        }

        $stream = fopen('php://temp', 'r+');
        if ($stream === false) {
            throw new RuntimeException('Unable to allocate temporary CSV buffer.');
        }
        fwrite($stream, $csvContent);
        rewind($stream);

        $header = fgetcsv($stream, 0, ',', '"', '');
        if (!is_array($header) || empty($header)) {
            fclose($stream);
            return ['seed_rows' => [], 'dispatch_rows' => [], 'public_register' => []];
        }
        if (count($header) > $maxFieldsPerRow) {
            fclose($stream);
            throw new InvalidArgumentException('Voter roster CSV exceeds the maximum allowed column count.');
        }
        foreach ($header as $hCell) {
            if (preg_match('/[\r\n]/', (string)$hCell)) {
                fclose($stream);
                throw new InvalidArgumentException('Malformed CSV: header row contains an embedded newline (check for unclosed quotes).');
            }
        }

        // Detect whether first row is a header or data
        $lowerHeader = array_map(static fn($h) => strtolower(trim((string)$h)), $header);
        $hasHeader = false;
        foreach ($lowerHeader as $col) {
            if (in_array($col, ['name', 'full name', 'member_name', 'member name', 'email', 'phone', 'telephone', 'group', 'member_group', 'eligible', 'voting_eligible', 'voting eligible'], true)) {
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
            $idxEligible = self::findColIndex($lowerHeader, ['voting_eligible', 'voting eligible', 'eligible', 'voter', 'alumni', 'can_vote'], -1);
        } else {
            rewind($stream);
        }

        $seedRows = [];
        $dispatchRows = [];
        $publicRegister = [];
        $seenKeys = [];
        $seenEmails = [];
        $seenTokenHashes = $reservedTokenHashes;
        $rowNum = max(0, $startRowNum);
        $parsedRowCount = 0;
        $portalBaseUrl = rtrim($portalBaseUrl, '/');
        $hasExplicitEligibleCol = ($hasHeader && $idxEligible >= 0);
        $positiveElig = ['y', 'yes', '1', 'true', 'eligible', 'voting', 'full', 'full member', 'active', 'good standing'];
        if (!$hasExplicitEligibleCol) {
            $positiveElig[] = '';
        }
        $negativeElig = ['n', 'no', '0', 'false', 'observer', 'non-voting', 'ineligible', 'inactive', 'suspended'];
        $eligTokens = array_merge($positiveElig, $negativeElig);

        // Field-start-aware RFC 4180 quote validation: only quotes at the start of a field open a quoted field;
        // literal quotes inside unquoted fields do not cancel out an unterminated quoted field.
        $atFieldStart = true;
        $inQuote = false;
        $csvLen = strlen($csvContent);
        for ($qi = 0; $qi < $csvLen; $qi++) {
            $ch = $csvContent[$qi];
            if ($inQuote) {
                if ($ch === '"') {
                    if (($qi + 1) < $csvLen && $csvContent[$qi + 1] === '"') {
                        $qi++; // Escaped quote ""
                    } else {
                        $inQuote = false;
                        // Next character after closing quote must be comma, CR, LF, or EOF
                        $nextCh = ($qi + 1) < $csvLen ? $csvContent[$qi + 1] : '';
                        if ($nextCh !== '' && $nextCh !== ',' && $nextCh !== "\r" && $nextCh !== "\n") {
                            fclose($stream);
                            throw new InvalidArgumentException('Malformed CSV: unexpected character after closing quotation mark.');
                        }
                    }
                }
            } else {
                if ($atFieldStart && ($ch === ' ' || $ch === "\t")) {
                    // PHP fgetcsv() skips leading spaces/tabs before an opening quote
                    continue;
                } elseif ($atFieldStart && $ch === '"') {
                    $inQuote = true;
                    $atFieldStart = false;
                } elseif ($ch === ',' || $ch === "\r" || $ch === "\n") {
                    $atFieldStart = true;
                } else {
                    $atFieldStart = false;
                }
            }
        }
        if ($inQuote) {
            fclose($stream);
            throw new InvalidArgumentException('Malformed CSV: an unterminated quoted field was detected. Please check for stray quotation marks.');
        }

        $seenObserverKeys = [];
        while (($row = fgetcsv($stream, 0, ',', '"', '')) !== false) {
            if (!is_array($row)) {
                continue;
            }
            if (count($row) > $maxFieldsPerRow) {
                fclose($stream);
                throw new InvalidArgumentException('A voter roster CSV row exceeds the maximum allowed column count.');
            }
            foreach ($row as $cellVal) {
                if (preg_match('/[\r\n]/', (string)$cellVal)) {
                    fclose($stream);
                    throw new InvalidArgumentException('Malformed CSV: a cell contains an embedded newline (check for unclosed quotes).');
                }
            }
            $rawNameField = (string)($row[$idxName] ?? '');
            $rawEmailField = ($idxEmail >= 0 && isset($row[$idxEmail])) ? (string)$row[$idxEmail] : '';
            $name = mb_substr(trim($rawNameField), 0, 120);
            if ($name === '') {
                continue;
            }
            $parsedRowCount++;
            if ($parsedRowCount > $maxCsvRows) {
                fclose($stream);
                throw new InvalidArgumentException("Voter roster CSV exceeds the maximum limit of {$maxCsvRows} rows.");
            }
            $rowNum++;
            $trimUnicode = static fn(string $s): string => (string)preg_replace('/^[\s\x{00A0}\x{FEFF}]+|[\s\x{00A0}\x{FEFF}]+$/u', '', $s);
            $email = mb_substr($trimUnicode($rawEmailField), 0, 160);
            $phone = ($idxPhone >= 0 && isset($row[$idxPhone])) ? mb_substr($trimUnicode((string)$row[$idxPhone]), 0, 40) : '';
            $group = ($idxGroup >= 0 && isset($row[$idxGroup])) ? mb_substr(trim((string)$row[$idxGroup]), 0, 60) : 'Member';
            if ($hasExplicitEligibleCol) {
                if (!array_key_exists($idxEligible, $row)) {
                    fclose($stream);
                    throw new InvalidArgumentException(sprintf(
                        "Missing voting eligibility column for member '%s' (row %d). When an Eligible header is declared, every row must specify Y/Yes/1 or N/No/0/Observer.",
                        $name,
                        $parsedRowCount
                    ));
                }
                $eligRaw = strtolower(trim((string)$row[$idxEligible]));
                if ($eligRaw === '') {
                    fclose($stream);
                    throw new InvalidArgumentException(sprintf(
                        "Blank voting eligibility value for member '%s' (row %d). When an Eligible header is declared, every row must specify Y/Yes/1 or N/No/0/Observer.",
                        $name,
                        $parsedRowCount
                    ));
                }
            } else {
                $eligRaw = ($idxEligible >= 0 && isset($row[$idxEligible])) ? strtolower(trim((string)$row[$idxEligible])) : 'y';
            }

            // Smart 3-column / 4-column headerless CSV support (e.g. "E.G,egmgem@gmail.com,Y")
            if (!$hasHeader) {
                $colCount = count($row);
                if ($colCount === 3 && in_array(strtolower($phone), $eligTokens, true) && strtolower($phone) !== '') {
                    $eligRaw = strtolower($phone);
                    $phone = '';
                    $group = 'Member';
                } elseif ($colCount === 4 && in_array(strtolower($group), $eligTokens, true) && strtolower($group) !== '') {
                    $eligRaw = strtolower($group);
                    $group = 'Member';
                }
            }

            if ($group === '') {
                $group = 'Member';
            }

            if (in_array($eligRaw, $positiveElig, true)) {
                $isEligible = true;
            } elseif (in_array($eligRaw, $negativeElig, true)) {
                $isEligible = false;
            } else {
                fclose($stream);
                throw new InvalidArgumentException(sprintf(
                    "Unrecognized voting eligibility value '%s' for member '%s' (row %d). Use Y/Yes/1 or N/No/0/Observer.",
                    $eligRaw,
                    $name,
                    $parsedRowCount
                ));
            }

            if (!$isEligible) {
                $obsKey = strtolower($name . '|' . $email . '|' . $phone . '|' . $group);
                if (isset($seenObserverKeys[$obsKey])) {
                    continue;
                }
                $seenObserverKeys[$obsKey] = true;
                $publicRegister[] = [
                    'name'            => $name,
                    'member_group'    => $group,
                    'voting_eligible' => false,
                ];
                $dispatchRows[] = [
                    'member_name'     => $name,
                    'email'           => $email,
                    'telephone'       => $phone,
                    'member_group'    => $group,
                    'voting_eligible' => 'No (Observer)',
                    'access_code'     => '',
                    'voting_link'     => '',
                    'token_hash'      => '',
                ];
                continue;
            }

            if ($email === '' && $phone === '') {
                fclose($stream);
                throw new InvalidArgumentException(sprintf(
                    "Voting-eligible member '%s' (row %d) is missing required contact info (Email or Phone).",
                    $name,
                    $parsedRowCount
                ));
            }

            $emailNorm = strtolower($email);
            $identityKey = strtolower($name . '|' . $email . '|' . $phone);
            if (isset($seenKeys[$identityKey])) {
                continue;
            }
            $publicRegister[] = [
                'name'            => $name,
                'member_group'    => $group,
                'voting_eligible' => true,
            ];
            if ($emailNorm !== '') {
                if (isset($seenEmails[$emailNorm])) {
                    fclose($stream);
                    throw new InvalidArgumentException(sprintf(
                        "Duplicate email address '%s' found with conflicting member details ('%s' vs '%s'). Each accredited voter must have a unique email.",
                        $email,
                        $seenEmails[$emailNorm],
                        $name
                    ));
                }
                $seenEmails[$emailNorm] = $name;
            }
            $seenKeys[$identityKey] = true;

            $contactVal = $email !== '' ? $email : $phone;
            $attempt = 0;
            $token = '';
            $tokenHash = '';
            while ($attempt < 16) {
                $token = self::deriveVoterCodeV2($shortCode, $rowNum, $name, $contactVal, $appSecret, $attempt);
                $tokenHash = VoteEngine::hashTokenWithSecret($token, $appSecret);
                if (!isset($seenTokenHashes[$tokenHash])) {
                    break;
                }
                $attempt++;
            }
            if ($tokenHash === '' || isset($seenTokenHashes[$tokenHash])) {
                fclose($stream);
                throw new RuntimeException('Unable to generate a unique voter access code without collision.');
            }
            $seenTokenHashes[$tokenHash] = true;

            $seedRows[] = [
                'row_num'         => $rowNum,
                'token_version'   => 2,
                'code_attempt'    => $attempt,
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
                'voting_link'     => $portalBaseUrl . '/',
                'token_hash'      => $tokenHash,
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
     * Re-validates instance identity, optional owner authorization, and active billing status under a shared tenant lock.
     */
    public static function rebuildDispatchRows(
        TenantConfig $tenant,
        string $portalOrigin = '',
        ?int $expectedOwnerUserId = null,
        bool $mintInvites = true
    ): array {
        if ($tenant->isDemo || $tenant->isSandbox()) {
            throw new InvalidArgumentException('Voter Dispatch CSV is locked until payment is verified and the organization is activated.');
        }

        return self::withTenantSharedLock($tenant->tenantId, static function () use ($tenant, $expectedOwnerUserId, $mintInvites): array {
            $fresh = self::loadTenant($tenant->tenantId, $tenant->baseUrlPath);
            if ($fresh === null) {
                throw new InvalidArgumentException('Target organization no longer exists.');
            }
            if ($tenant->instanceId !== '' && !hash_equals($tenant->instanceId, $fresh->instanceId)) {
                throw new InvalidArgumentException('Target organization instance changed. Please refresh and try again.');
            }
            if ($expectedOwnerUserId !== null && ($fresh->ownerUserId === null || $fresh->ownerUserId !== $expectedOwnerUserId)) {
                throw new RuntimeException('Access denied for that organization.');
            }
            if ($fresh->isDemo || $fresh->isSandbox()) {
                throw new InvalidArgumentException('Voter Dispatch CSV is locked until payment is verified and the organization is activated.');
            }

            $seedFile = $fresh->tenantDir . '/seed_voters.json';
            if (!is_file($seedFile) || !is_readable($seedFile)) {
                return [];
            }
            $seedRows = json_decode((string)file_get_contents($seedFile), true);
            if (!is_array($seedRows)) {
                return [];
            }

            // Always prefer trusted canonical origin and honor SINGLE_TENANT_SLUG root routing
            $portalBaseUrl = self::canonicalPortalBaseUrl($fresh->tenantId);

            $pdo = Database::forTenant($fresh);
            $engine = new VoteEngine($fresh, $pdo);
            $voterIdsByHash = [];
            try {
                $dbRows = $pdo->query('SELECT id, token_hash FROM voters WHERE voting_eligible = 1')->fetchAll(\PDO::FETCH_ASSOC);
                foreach ($dbRows as $r) {
                    $voterIdsByHash[strtolower((string)$r['token_hash'])] = (int)$r['id'];
                }
            } catch (\Throwable $ignored) {
            }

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
                $contactVal = $email !== '' ? $email : $phone;
                $tokenVersion = isset($v['token_version']) ? (int)$v['token_version'] : 1;
                $attempt = isset($v['code_attempt']) ? (int)$v['code_attempt'] : 0;

                if ($tokenVersion >= 2) {
                    $token = self::deriveVoterCodeV2($fresh->shortCode, $rowNum, $name, $contactVal, $fresh->appSecret, $attempt);
                } else {
                    $seedInput = sprintf('%d:%s:%s:%s', $rowNum, $name, $contactVal, $fresh->appSecret);
                    $digest = strtoupper(hash('sha256', $seedInput));
                    $token = sprintf('%s-%s-%s', $fresh->shortCode, substr($digest, 0, 4), substr($digest, 4, 4));
                }
                $computedHash = VoteEngine::hashTokenWithSecret($token, $fresh->appSecret);
                $voterId = $voterIdsByHash[strtolower($computedHash)] ?? 0;
                if ($voterId <= 0) {
                    // Only emit dispatch entries for voters actually persisted in the tenant database
                    continue;
                }
                $votingLink = $portalBaseUrl . '/';
                if ($mintInvites) {
                    $inviteToken = $engine->mintSignedInviteToken($voterId, $computedHash);
                    $votingLink = $portalBaseUrl . '/?invite=' . rawurlencode($inviteToken);
                }
                $dispatchRows[] = [
                    'voter_id'        => $voterId,
                    'token_hash'      => $computedHash,
                    'member_name'     => $name,
                    'email'           => $email,
                    'telephone'       => $phone,
                    'member_group'    => $group,
                    'voting_eligible' => 'Yes',
                    'access_code'     => $token,
                    'voting_link'     => $votingLink,
                ];
            }
            return $dispatchRows;
        });
    }

    /**
     * Build Voter Dispatch rows for either a Live Active tenant OR the Presentation Demo.
     * Unpaid sandbox tenants remain strictly blocked.
     *
     * @return array<int, array<string, mixed>>
     */
    public static function buildDispatchRowsForInstance(TenantConfig $tenant, string $portalOrigin = '', bool $mintInvites = true): array {
        if ($tenant->isDemo) {
            $trustedOrigin = ee_canonical_base_url();
            $portalBaseUrl = rtrim($trustedOrigin, '/') . ($tenant->baseUrlPath !== '' ? $tenant->baseUrlPath : '');
            $pdo = Database::forTenant($tenant);
            $engine = new VoteEngine($tenant, $pdo);
            $voterIdsByHash = [];
            try {
                foreach ($pdo->query('SELECT id, token_hash FROM voters')->fetchAll(\PDO::FETCH_ASSOC) as $r) {
                    $voterIdsByHash[strtolower((string)$r['token_hash'])] = (int)$r['id'];
                }
            } catch (\Throwable $ignored) {
            }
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
                $tHash = VoteEngine::hashTokenWithSecret($token, $tenant->appSecret);
                $voterId = $voterIdsByHash[strtolower($tHash)] ?? 0;
                $inviteLink = ($mintInvites && $voterId > 0)
                    ? ($portalBaseUrl . '/?invite=' . rawurlencode($engine->mintSignedInviteToken($voterId, $tHash)))
                    : ($portalBaseUrl . '/');
                $rows[] = [
                    'voter_id'        => $voterId,
                    'token_hash'      => $tHash,
                    'member_name'     => $name,
                    'email'           => $email,
                    'telephone'       => (string)($dv['telephone'] ?? ''),
                    'member_group'    => (string)($dv['member_group'] ?? 'Full Member'),
                    'voting_eligible' => !empty($dv['voting_eligible']) ? 'Yes' : 'No',
                    'access_code'     => $token,
                    'voting_link'     => $inviteLink,
                ];
            }
            return $rows;
        }
        return self::rebuildDispatchRows($tenant, $portalOrigin, null, $mintInvites);
    }

    public static function updateBillingStatus(string $slug, string $status, string $paymentRef = ''): TenantConfig {
        $slug = strtolower(trim($slug));
        if (!in_array($status, ['sandbox', 'pending_verification', 'active'], true)) {
            throw new InvalidArgumentException('Invalid billing status.');
        }
        return self::withTenantLock($slug, static function () use ($slug, $status, $paymentRef): TenantConfig {
            if (!self::tenantExists($slug)) {
                throw new InvalidArgumentException("Tenant '{$slug}' does not exist.");
            }
            $existing = self::loadTenant($slug);
            if ($existing === null) {
                throw new RuntimeException("Unable to load tenant '{$slug}'.");
            }
            // Protect live active elections from being downgraded back to sandbox once finalized, closed, or voted
            if ($existing->isLiveProduction() && $status !== 'active') {
                $engine = new VoteEngine($existing);
                if ($existing->isDesignFinalized() || $engine->isPollsFormallyClosed() || $engine->hasOfficialBallots()) {
                    throw new ElectionRuleException('Cannot downgrade a live election back to sandbox once finalized, voted, or closed.');
                }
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
            self::writeJsonAtomic($cfgFile, $data);
            Database::resetConnections();
            $loaded = self::loadTenant($slug);
            if ($loaded === null) {
                throw new RuntimeException('Failed to reload tenant after billing update.');
            }
            return $loaded;
        });
    }

    /**
     * Retryable cleanup of unreferenced nominee photos (`nom_*`) under tenants/<slug>/uploads/ (#219 H-02).
     * Never deletes any file currently referenced by live config.json OR active non-declined nomination_decisions.
     *
     * @return array{pruned: int, failed: array<int, string>}
     */
    public static function pruneUnreferencedNomineeMedia(string $slug, ?callable $unlinkFn = null, ?callable $scandirFn = null): array {
        $slug = strtolower(trim($slug));
        return self::withTenantLock($slug, static function () use ($slug, $unlinkFn, $scandirFn): array {
            $tenant = self::loadTenant($slug);
            if ($tenant === null) {
                return ['pruned' => 0, 'failed' => []];
            }
            $uploadsDir = $tenant->tenantDir . '/uploads';
            if (!is_dir($uploadsDir)) {
                return ['pruned' => 0, 'failed' => []];
            }
            $keep = $tenant->getPublishedMediaFilenames();
            try {
                $pdo = Database::openTenantReadOnly($tenant);
                if ($pdo !== null) {
                    $rows = $pdo->query("SELECT photo_url FROM nomination_decisions WHERE status != 'declined' AND photo_url IS NOT NULL AND photo_url != ''")->fetchAll(\PDO::FETCH_COLUMN);
                    if (is_array($rows)) {
                        foreach ($rows as $pu) {
                            $fn = TenantConfig::extractMediaFilename((string)$pu);
                            if ($fn !== null) {
                                $keep[$fn] = true;
                            }
                        }
                    }
                }
            } catch (\Throwable $e) {
                // Fail-closed on DB read error: do not prune when active draft references cannot be verified
                return ['pruned' => 0, 'failed' => ['db_unavailable']];
            }

            $pruned = 0;
            $failed = [];
            $entries = $scandirFn !== null ? $scandirFn($uploadsDir) : @scandir($uploadsDir);
            if (!is_array($entries)) {
                // Distinguish unreadable existing uploads/ directory from an absent directory (#219 H-02)
                return ['pruned' => 0, 'failed' => ['uploads_dir_unreadable']];
            }
            foreach ($entries as $entry) {
                if (!preg_match('/^nom_[a-zA-Z0-9_-]+\.(?:png|jpg|jpeg|webp)$/i', $entry)) {
                    continue;
                }
                if (isset($keep[strtolower($entry)])) {
                    continue;
                }
                $target = $uploadsDir . '/' . $entry;
                if (is_file($target)) {
                    $removed = $unlinkFn !== null ? (bool)$unlinkFn($target) : @unlink($target);
                    clearstatcache(true, $target);
                    if ($removed && !is_file($target)) {
                        $pruned++;
                    } else {
                        $failed[] = $entry;
                    }
                }
            }
            return ['pruned' => $pruned, 'failed' => $failed];
        });
    }

    /**
     * Phase 1 of Authoritative 3-Phase Payment Activation (#220 H-03):
     * Clears sandbox rehearsal ballots, nominations, and rehearsal candidate photos, rotates instanceId,
     * and keeps billing.status = 'pending_verification' (NEVER 'active' before platform payment commits).
     * Idempotent if already prepared for this exact $paymentSubmissionId.
     */
    public static function prepareTenantForLiveActivation(string $slug, string $paymentRef, int $paymentSubmissionId): TenantConfig {
        $slug = strtolower(trim($slug));
        return self::withTenantLock($slug, static function () use ($slug, $paymentRef, $paymentSubmissionId): TenantConfig {
            $existing = self::loadTenant($slug);
            if ($existing === null) {
                throw new InvalidArgumentException("Tenant '{$slug}' does not exist.");
            }
            if ($existing->isLiveProduction()) {
                if ($paymentSubmissionId > 0 && $existing->approvedPaymentId === $paymentSubmissionId) {
                    return $existing;
                }
                throw new InvalidArgumentException('This organization is already active for live voting.');
            }
            $cfgFile = self::tenantDir($slug) . '/config.json';
            $raw = json_decode((string)file_get_contents($cfgFile), true);
            if (!is_array($raw)) {
                throw new RuntimeException('Corrupt tenant config.json.');
            }
            $existingBilling = is_array($raw['billing'] ?? null) ? $raw['billing'] : [];
            if (
                $paymentSubmissionId > 0
                && (int)($existingBilling['approvedPaymentId'] ?? 0) === $paymentSubmissionId
                && !empty($existingBilling['preparedAt'])
            ) {
                // Already prepared for this exact submission — idempotent retry preserves rotated instanceId
                return $existing;
            }

            $rehearsalPhotoUrls = [];
            if ($existing->isSandbox()) {
                $pdo = Database::forTenant($existing);
                $engine = new VoteEngine($existing, $pdo);
                $engine->resetElectionState(true);

                $pdo->exec('BEGIN IMMEDIATE');
                try {
                    try {
                        $photoRows = $pdo->query("SELECT photo_url FROM nomination_decisions WHERE photo_url IS NOT NULL AND photo_url != ''")->fetchAll(\PDO::FETCH_COLUMN);
                        if (is_array($photoRows)) {
                            foreach ($photoRows as $pu) {
                                $rehearsalPhotoUrls[] = (string)$pu;
                            }
                        }
                    } catch (\Throwable $ignored) {
                    }
                    $pdo->exec('DELETE FROM nominations');
                    $pdo->exec('DELETE FROM nomination_decisions');
                    $hasNomDispatch = $pdo->query("SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'nominee_dispatch_log' LIMIT 1")->fetchColumn();
                    if ($hasNomDispatch !== false) {
                        $pdo->exec('DELETE FROM nominee_dispatch_log');
                    }
                    $pdo->exec("UPDATE election_settings SET setting_value = '1', updated_at = " . $pdo->quote(date('Y-m-d H:i:s')) . " WHERE setting_key = 'nominations_open'");
                    $pdo->exec("DELETE FROM election_settings WHERE setting_key = 'nominations_processed_at'");
                    $pdo->exec('COMMIT');
                } catch (\Throwable $e) {
                    @$pdo->exec('ROLLBACK');
                    throw $e;
                }

                if (is_array($raw['positions'] ?? null)) {
                    $nomEnabled = !empty($raw['modules']['nominations']);
                    foreach ($raw['positions'] as &$pRow) {
                        if (!is_array($pRow) || !is_array($pRow['candidates'] ?? null)) {
                            continue;
                        }
                        $kept = [];
                        foreach ($pRow['candidates'] as $cand) {
                            if (!is_array($cand)) {
                                continue;
                            }
                            $cPhoto = trim((string)($cand['photo'] ?? ''));
                            $isNomSourced = $nomEnabled
                                || (!empty($cand['voter_id']) && is_numeric($cand['voter_id']) && (int)$cand['voter_id'] > 0)
                                || str_contains($cPhoto, '/media/nom_');
                            if ($isNomSourced) {
                                if ($cPhoto !== '') {
                                    $rehearsalPhotoUrls[] = $cPhoto;
                                }
                                continue;
                            }
                            $kept[] = $cand;
                        }
                        $pRow['candidates'] = $kept;
                    }
                    unset($pRow);
                }

                $raw['instanceId'] = bin2hex(random_bytes(16));
                $designRaw = is_array($raw['design'] ?? null) ? $raw['design'] : [];
                $designRaw['status'] = 'review';
                $designRaw['finalizedAt'] = '';
                $designRaw['finalizedBy'] = '';
                $raw['design'] = $designRaw;
            }

            // Keep billing.status = 'pending_verification' until platform.sqlite authoritatively commits payment approval
            $billing = is_array($raw['billing'] ?? null) ? $raw['billing'] : [];
            $billing['status'] = 'pending_verification';
            if ($paymentRef !== '') {
                $billing['paymentReference'] = $paymentRef;
            }
            if ($paymentSubmissionId > 0) {
                $billing['approvedPaymentId'] = $paymentSubmissionId;
            }
            $billing['preparedAt'] = date('c');
            $raw['billing'] = $billing;

            self::writeJsonAtomic($cfgFile, $raw);
            if ($existing->isSandbox() && (!empty($rehearsalPhotoUrls) || !empty($raw['modules']['nominations']))) {
                self::deleteUploadedNomineePhotos($slug, $rehearsalPhotoUrls);
            }
            Database::resetConnections();
            $loaded = self::loadTenant($slug);
            if ($loaded === null) {
                throw new RuntimeException('Failed to reload tenant after live-activation preparation.');
            }
            return $loaded;
        });
    }

    /**
     * Phase 3 of Authoritative 3-Phase Payment Activation (#220 H-03):
     * Publishes billing.status = 'active' strictly AFTER platform.sqlite has committed payment approval.
     * Idempotent when re-invoked for the same $paymentSubmissionId.
     */
    public static function finalizeTenantLiveActivation(string $slug, string $paymentRef, int $paymentSubmissionId): TenantConfig {
        $slug = strtolower(trim($slug));
        return self::withTenantLock($slug, static function () use ($slug, $paymentRef, $paymentSubmissionId): TenantConfig {
            $existing = self::loadTenant($slug);
            if ($existing === null) {
                throw new InvalidArgumentException("Tenant '{$slug}' does not exist.");
            }
            if ($existing->isLiveProduction()) {
                if ($paymentSubmissionId > 0 && $existing->approvedPaymentId === $paymentSubmissionId) {
                    return $existing;
                }
                if ($paymentSubmissionId === 0 && $paymentRef !== '' && hash_equals($existing->paymentReference, $paymentRef)) {
                    return $existing;
                }
                throw new InvalidArgumentException('This organization is already active for live voting.');
            }
            $cfgFile = self::tenantDir($slug) . '/config.json';
            $raw = json_decode((string)file_get_contents($cfgFile), true);
            if (!is_array($raw)) {
                throw new RuntimeException('Corrupt tenant config.json.');
            }
            $billing = is_array($raw['billing'] ?? null) ? $raw['billing'] : [];
            $billing['status'] = 'active';
            if ($paymentRef !== '') {
                $billing['paymentReference'] = $paymentRef;
            }
            if ($paymentSubmissionId > 0) {
                $billing['approvedPaymentId'] = $paymentSubmissionId;
            }
            $billing['verifiedAt'] = date('c');
            $raw['billing'] = $billing;

            self::writeJsonAtomic($cfgFile, $raw);
            Database::resetConnections();
            $loaded = self::loadTenant($slug);
            if ($loaded === null) {
                throw new RuntimeException('Failed to reload tenant after live-activation finalization.');
            }
            return $loaded;
        });
    }

    /**
     * Activate a sandbox organization into Live Production (for direct Super-Admin manual activation or combined helper).
     */
    public static function activateTenantAfterPayment(string $slug, string $paymentRef, int $paymentSubmissionId = 0): TenantConfig {
        self::prepareTenantForLiveActivation($slug, $paymentRef, $paymentSubmissionId);
        return self::finalizeTenantLiveActivation($slug, $paymentRef, $paymentSubmissionId);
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

        return self::withTenantLock($slug, static function () use ($slug, $configPayload, $registrarPin, $voterCsv, $portalOrigin, $overwrite, $initialBillingStatus, $ownerUserId, $ownerEmail): array {
            $dir = self::tenantDir($slug);
            if (!$overwrite && is_file($dir . '/config.json')) {
                throw new InvalidArgumentException("An election instance with slug '{$slug}' already exists.");
            }
            if (!is_dir($dir)) {
                mkdir($dir, 0755, true);
            }

            // Preserve existing APP_SECRET & instanceId if updating an existing tenant; otherwise generate fresh random values
            $appSecret = '';
            $existingInstanceId = '';
            if ($overwrite && is_file($dir . '/secrets.php')) {
                $existingSecrets = include $dir . '/secrets.php';
                if (is_array($existingSecrets) && !empty($existingSecrets['APP_SECRET'])) {
                    $appSecret = (string)$existingSecrets['APP_SECRET'];
                }
            }
            if ($overwrite && is_file($dir . '/config.json')) {
                $existingCfgPre = json_decode((string)@file_get_contents($dir . '/config.json'), true);
                if (is_array($existingCfgPre) && !empty($existingCfgPre['instanceId']) && is_string($existingCfgPre['instanceId'])) {
                    $existingInstanceId = $existingCfgPre['instanceId'];
                }
            }
            if ($appSecret === '') {
                $appSecret = bin2hex(random_bytes(32));
            }
            $instanceId = $existingInstanceId !== '' ? $existingInstanceId : bin2hex(random_bytes(16));

            $pinHash = password_hash($registrarPin, PASSWORD_DEFAULT);
            $configPayload['tenantId'] = $slug;
            $configPayload['instanceId'] = $instanceId;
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

            $tzName = trim((string)($configPayload['organization']['timezone'] ?? 'Africa/Nairobi'));
            try {
                $tzObj = new \DateTimeZone($tzName);
            } catch (\Throwable $e) {
                $tzName = 'Africa/Nairobi';
                $tzObj = new \DateTimeZone($tzName);
            }
            $configPayload['organization']['timezone'] = $tzName;

            $incomingDesign = is_array($configPayload['design'] ?? null) ? $configPayload['design'] : [];
            $rawDesignDeadline = trim((string)($incomingDesign['editDeadlineAt'] ?? ''));
            $rawDesignNote = mb_substr(trim((string)($incomingDesign['editDeadlineNote'] ?? '')), 0, 220);
            if ($rawDesignDeadline !== '') {
                $deadlineTs = TenantConfig::parseScheduleTimestamp($rawDesignDeadline, $tzObj);
                $openTs = TenantConfig::parseScheduleTimestamp((string)($configPayload['schedule']['pollsOpenAt'] ?? ''), $tzObj);
                if ($deadlineTs === null) {
                    throw new InvalidArgumentException('Invalid constitutional modification deadline format.');
                }
                if ($openTs !== null && $deadlineTs > $openTs && (($configPayload['schedule']['statusOverride'] ?? '') !== 'open')) {
                    $dFmt = (new \DateTimeImmutable('@' . $deadlineTs))->setTimezone($tzObj)->format('j M Y, H:i T');
                    $oFmt = (new \DateTimeImmutable('@' . $openTs))->setTimezone($tzObj)->format('j M Y, H:i T');
                    throw new InvalidArgumentException("Constitutional modification deadline ({$dFmt}) cannot be later than the scheduled polls opening time ({$oFmt}). Move the freeze deadline earlier, push Polls Opening later, or leave the freeze deadline blank.");
                }
                $rawDesignDeadline = (new \DateTimeImmutable('@' . $deadlineTs))->setTimezone($tzObj)->format('c');
            }
            $configPayload['design'] = [
                'status'           => 'review',
                'finalizedAt'      => '',
                'finalizedBy'      => '',
                'editDeadlineAt'   => $rawDesignDeadline,
                'editDeadlineNote' => $rawDesignNote,
            ];

            // Enforce server-side maxima on positions and seats per position
            if (isset($configPayload['positions']) && is_array($configPayload['positions'])) {
                if (count($configPayload['positions']) > TenantConfig::MAX_POSITIONS) {
                    throw new InvalidArgumentException('Too many election positions configured (maximum ' . TenantConfig::MAX_POSITIONS . ').');
                }
                $totalSlots = 0;
                foreach ($configPayload['positions'] as &$pItem) {
                    if (!is_array($pItem)) {
                        continue;
                    }
                    $sVal = max(1, (int)($pItem['seats'] ?? 1));
                    if ($sVal > TenantConfig::MAX_SEATS_PER_POSITION) {
                        throw new InvalidArgumentException('Seats per position cannot exceed ' . TenantConfig::MAX_SEATS_PER_POSITION . '.');
                    }
                    $totalSlots += $sVal;
                }
                unset($pItem);
                if ($totalSlots > 150) {
                    throw new InvalidArgumentException('Total nomination seats across all positions cannot exceed 150.');
                }
            }

            $shortCode = TenantConfig::sanitizeShortCode((string)($configPayload['organization']['shortCode'] ?? $slug), 'VOTE');
            $configPayload['organization']['shortCode'] = $shortCode;

            $portalBaseUrl = self::canonicalPortalBaseUrl($slug);
            $parsedVoters = self::parseVoterCsvAndGenerateTokens($voterCsv, $shortCode, $appSecret, $portalBaseUrl);
            if (empty($parsedVoters['seed_rows'])) {
                throw new InvalidArgumentException('Voter roster must include at least one eligible voting member (Y/Yes/1). Observer-only rosters cannot run an election.');
            }
            if (isset($configPayload['positions']) && is_array($configPayload['positions'])) {
                foreach ($configPayload['positions'] as $pCheck) {
                    if (is_array($pCheck) && !empty($pCheck['candidates']) && is_array($pCheck['candidates'])) {
                        TenantConfig::assertUniqueCandidateNames($pCheck['candidates'], (string)($pCheck['title'] ?? 'Position'));
                    }
                }
            }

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
            $rawScrutineerPin = trim((string)($configPayload['_scrutineerPin'] ?? ''));
            unset($configPayload['_scrutineerPin']);
            if ($rawScrutineerPin !== '') {
                if (strlen($rawScrutineerPin) < 6) {
                    throw new InvalidArgumentException('Scrutineer PIN must be at least 6 characters long.');
                }
                $secrets['SCRUTINEER_PIN_HASH'] = password_hash($rawScrutineerPin, PASSWORD_DEFAULT);
            }
            if (function_exists('sodium_crypto_sign_keypair')) {
                $kp = sodium_crypto_sign_keypair();
                $pubB64 = base64_encode(sodium_crypto_sign_publickey($kp));
                $privB64 = base64_encode(sodium_crypto_sign_secretkey($kp));
                $secrets['SIGNING_PUBLIC_KEY'] = $pubB64;
                $secrets['SIGNING_SECRET_KEY'] = $privB64;
                $configPayload['security'] = [
                    'signingAlgorithm' => 'Ed25519',
                    'signingPublicKey' => $pubB64,
                ];
            }

            // Validate full schema via TenantConfig before persisting anything
            $validated = TenantConfig::fromArray($configPayload, $secrets, $dir, '/' . $slug);

            // Persist canonicalized position IDs and normalized ISO timestamps
            $configPayload['schedule']['pollsOpenAt'] = $validated->pollsOpenAt;
            $configPayload['schedule']['pollsCloseAt'] = $validated->pollsCloseAt;
            $configPayload['schedule']['votingWindowHours'] = $validated->votingWindowHours;

            $isFreshCreation = (!$overwrite && !is_file($dir . '/config.json'));
            try {
                $secretsPhp = "<?php\nreturn " . var_export($secrets, true) . ";\n";
                $tmpSec = @tempnam($dir, '.ee_sec_');
                if ($tmpSec === false || @file_put_contents($tmpSec, $secretsPhp, LOCK_EX) !== strlen($secretsPhp)) {
                    if ($tmpSec !== false) {
                        @unlink($tmpSec);
                    }
                    throw new RuntimeException('Failed to write tenant secrets file.');
                }
                @chmod($tmpSec, 0600);
                if (!@rename($tmpSec, $dir . '/secrets.php')) {
                    @unlink($tmpSec);
                    throw new RuntimeException('Failed to publish tenant secrets file.');
                }
                @chmod($dir . '/secrets.php', 0600);

                // Write seed_voters.json and initialize SQLite BEFORE publishing config.json so no half-initialized tenant is ever discoverable
                if (!empty($parsedVoters['seed_rows'])) {
                    self::writeJsonAtomic($dir . '/seed_voters.json', $parsedVoters['seed_rows']);
                }

                Database::resetConnections();
                $pdo = Database::forTenant($validated, true);
                if ($overwrite && !empty($parsedVoters['seed_rows'])) {
                    $engine = new VoteEngine($validated, $pdo);
                    $engine->syncVoterRoll($parsedVoters['seed_rows']);
                }

                // Link eligible dispatch rows strictly to persisted voter IDs & signed invite links (preserving observer notice rows)
                $engineForDispatch = new VoteEngine($validated, $pdo);
                $persistedByHash = [];
                foreach ($pdo->query('SELECT id, token_hash FROM voters WHERE voting_eligible = 1')->fetchAll(\PDO::FETCH_ASSOC) as $r) {
                    $persistedByHash[strtolower((string)$r['token_hash'])] = (int)$r['id'];
                }
                $finalDispatch = [];
                foreach ($parsedVoters['dispatch_rows'] as $dr) {
                    if (($dr['voting_eligible'] ?? '') !== 'Yes') {
                        $finalDispatch[] = $dr;
                        continue;
                    }
                    $th = strtolower((string)($dr['token_hash'] ?? ''));
                    if ($th === '' || !isset($persistedByHash[$th])) {
                        throw new RuntimeException('Voter initialization verification failed: expected eligible voter missing from database.');
                    }
                    $vid = $persistedByHash[$th];
                    $dr['voter_id'] = $vid;
                    $canMintInitialInvite = ($validated->isDemo || $validated->pollsCloseTimestamp === null || time() < ($validated->pollsCloseTimestamp + 3600));
                    $dr['voting_link'] = $canMintInitialInvite
                        ? ($portalBaseUrl . '/?invite=' . rawurlencode($engineForDispatch->mintSignedInviteToken($vid, $th)))
                        : ($portalBaseUrl . '/');
                    $finalDispatch[] = $dr;
                }

                // Publish config.json LAST once all dependencies (secrets, seed, SQLite DB) are verified intact
                self::writeJsonAtomic($dir . '/config.json', $configPayload);
                if (is_file($dir . '/.creating')) {
                    @unlink($dir . '/.creating');
                }
            } catch (\Throwable $e) {
                Database::resetConnections();
                if ($isFreshCreation && is_dir($dir)) {
                    self::recursiveDelete($dir);
                }
                throw $e;
            }

            return [
                'tenant'        => $validated,
                'voters_seeded' => count($parsedVoters['seed_rows']),
                'dispatch_rows' => $finalDispatch,
            ];
        });
    }

    /**
     * Assert that a tenant is still in Review Mode, before its constitutional modification deadline,
     * not formally closed, and has no official ballots cast.
     */
    public static function assertDesignEditable(TenantConfig $tenant, ?VoteEngine $engine = null): void {
        if ($tenant->isDemo) {
            throw new ElectionRuleException('The bundled Presentation Demo cannot be permanently modified.');
        }
        if ($engine !== null && $engine->isPollsFormallyClosed()) {
            throw new ElectionRuleException('Election design cannot be modified after polls have formally closed.');
        }
        if ($engine !== null && !$tenant->isSandbox() && $engine->hasOfficialBallots()) {
            throw new ElectionRuleException('Election design is frozen because official voting has already started.');
        }
        if (!$tenant->isDesignEditable()) {
            $reason = $tenant->designLockReason();
            throw new ElectionRuleException(
                $reason !== '' ? ('Election design is locked. ' . $reason) : 'Election design is locked and cannot be modified.'
            );
        }
    }

    /**
     * Load raw config.json and secrets.php for an existing tenant.
     * @return array{tenant: TenantConfig, raw: array, secrets: array, dir: string}
     */
    private static function loadMutableTenantBundle(string $slug): array {
        $slug = strtolower(trim($slug));
        if (!self::tenantExists($slug)) {
            throw new InvalidArgumentException("Tenant '{$slug}' does not exist.");
        }
        $tenant = self::loadTenant($slug);
        if ($tenant === null) {
            throw new RuntimeException("Unable to load tenant '{$slug}'.");
        }
        $dir = self::tenantDir($slug);
        $raw = json_decode((string)file_get_contents($dir . '/config.json'), true);
        if (!is_array($raw)) {
            throw new RuntimeException('Corrupt tenant config.json.');
        }
        $secrets = is_file($dir . '/secrets.php') ? include $dir . '/secrets.php' : [];
        if (!is_array($secrets)) {
            $secrets = [];
        }
        return ['tenant' => $tenant, 'raw' => $raw, 'secrets' => $secrets, 'dir' => $dir];
    }

    /**
     * Append one or more voters (CSV rows) to a tenant in Review Mode without mutating existing voters' access codes.
     *
     * @return array{added: int, skipped: int, voters_total: int, added_dispatch_rows: array<int, array<string, string>>}
     */
    public static function addVotersToTenant(
        string $slug,
        string $csvInput,
        string $portalOrigin,
        ?string $expectedInstanceId = null,
        ?int $expectedOwnerUserId = null
    ): array {
        $slug = strtolower(trim($slug));
        return self::withTenantLock($slug, static function () use ($slug, $csvInput, $portalOrigin, $expectedInstanceId, $expectedOwnerUserId): array {
            $bundle = self::loadMutableTenantBundle($slug);
            $tenant = $bundle['tenant'];
            $raw = $bundle['raw'];
            $dir = $bundle['dir'];

            self::assertTenantOwnershipMatch($tenant, $expectedInstanceId, $expectedOwnerUserId);
            $pdo = Database::forTenant($tenant);
            $engine = new VoteEngine($tenant, $pdo);
            self::assertDesignEditable($tenant, $engine);

            $csvInput = trim($csvInput);
            if ($csvInput === '') {
                throw new InvalidArgumentException('Please provide at least one voter entry to add.');
            }

            $seedFile = $dir . '/seed_voters.json';
            $dbLiveHashes = [];
            foreach ($pdo->query('SELECT token_hash FROM voters')->fetchAll(\PDO::FETCH_COLUMN) ?: [] as $lh) {
                $dbLiveHashes[strtolower((string)$lh)] = true;
            }
            $existingSeeds = [];
            if (is_file($seedFile) && is_readable($seedFile)) {
                $decoded = json_decode((string)file_get_contents($seedFile), true);
                if (is_array($decoded)) {
                    // Intersect seed snapshot with authoritative DB voters so a stale seed can never resurrect a removed voter
                    foreach ($decoded as $rowSeed) {
                        if (!is_array($rowSeed)) {
                            continue;
                        }
                        $sh = strtolower((string)($rowSeed['token_hash'] ?? ''));
                        if ($sh !== '' && isset($dbLiveHashes[$sh])) {
                            $existingSeeds[] = $rowSeed;
                        }
                    }
                }
            }
            if (empty($existingSeeds)) {
                $dbRows = $pdo->query('SELECT token_hash, member_name, member_group, voting_eligible, email, telephone FROM voters ORDER BY id ASC')->fetchAll(\PDO::FETCH_ASSOC);
                foreach ($dbRows as $idx => $r) {
                    $existingSeeds[] = [
                        'row_num'         => $idx + 1,
                        'token_hash'      => (string)$r['token_hash'],
                        'member_name'     => (string)$r['member_name'],
                        'member_group'    => (string)($r['member_group'] ?? 'Member'),
                        'voting_eligible' => (int)($r['voting_eligible'] ?? 1),
                        'email'           => $r['email'] ?? null,
                        'telephone'       => $r['telephone'] ?? null,
                    ];
                }
            }

            $maxRowNum = 0;
            $existingKeys = [];
            $existingHashes = [];
            foreach ($existingSeeds as $idx => $s) {
                $rn = isset($s['row_num']) ? (int)$s['row_num'] : ($idx + 1);
                if ($rn > $maxRowNum) {
                    $maxRowNum = $rn;
                }
                $sName = strtolower(trim((string)($s['member_name'] ?? '')));
                $sEmail = strtolower(trim((string)($s['email'] ?? '')));
                $sPhone = strtolower(trim((string)($s['telephone'] ?? '')));
                $existingKeys[$sName . '|' . $sEmail . '|' . $sPhone] = true;
                if ($sEmail !== '') {
                    $existingKeys['email:' . $sEmail] = true;
                }
                if (!empty($s['token_hash'])) {
                    $existingHashes[strtolower((string)$s['token_hash'])] = true;
                }
            }

            $portalBaseUrl = self::canonicalPortalBaseUrl($tenant->tenantId);
            $parsed = self::parseVoterCsvAndGenerateTokens(
                $csvInput,
                $tenant->shortCode,
                $tenant->appSecret,
                $portalBaseUrl,
                $maxRowNum,
                $existingHashes
            );

            if (empty($parsed['seed_rows']) && empty($parsed['public_register'])) {
                throw new InvalidArgumentException('No valid voter rows were detected in the input.');
            }

            $mergedSeeds = $existingSeeds;
            $addedCount = 0;
            $skippedCount = 0;
            $addedDispatch = [];
            $dispatchByIndex = [];
            foreach ($parsed['dispatch_rows'] as $dr) {
                if (($dr['voting_eligible'] ?? '') === 'Yes') {
                    $dispatchByIndex[] = $dr;
                }
            }

            $existingRegMembers = is_array($raw['publicRegister']['members'] ?? null) ? $raw['publicRegister']['members'] : [];

            foreach ($parsed['seed_rows'] as $i => $newSeed) {
                $nName = strtolower(trim((string)($newSeed['member_name'] ?? '')));
                $nEmail = strtolower(trim((string)($newSeed['email'] ?? '')));
                $nPhone = strtolower(trim((string)($newSeed['telephone'] ?? '')));
                $idKey = $nName . '|' . $nEmail . '|' . $nPhone;
                $hashKey = strtolower((string)($newSeed['token_hash'] ?? ''));

                if (
                    isset($existingKeys[$idKey])
                    || ($nEmail !== '' && isset($existingKeys['email:' . $nEmail]))
                    || isset($existingHashes[$hashKey])
                ) {
                    $skippedCount++;
                    continue;
                }

                $existingKeys[$idKey] = true;
                if ($nEmail !== '') {
                    $existingKeys['email:' . $nEmail] = true;
                }
                $existingHashes[$hashKey] = true;
                $mergedSeeds[] = $newSeed;
                $addedCount++;
                if (isset($dispatchByIndex[$i])) {
                    $addedDispatch[] = $dispatchByIndex[$i];
                }
                // Maintain 1:1 public register parity per accredited voter so same-name members with distinct contact/group details stay distinct
                $existingRegMembers[] = [
                    'name'            => (string)$newSeed['member_name'],
                    'member_group'    => (string)($newSeed['member_group'] ?? 'Member'),
                    'voting_eligible' => true,
                ];
            }

            if ($addedCount === 0) {
                throw new ElectionRuleException(
                    $skippedCount > 0
                        ? 'All supplied voter entries are already present on the accredited voter roll.'
                        : 'No eligible voters were added (entries marked ineligible/observer are not issued voting keys).'
                );
            }

            // Sync authoritative DB first inside transaction, then atomically publish JSON snapshots
            $engine->syncVoterRoll($mergedSeeds, false);

            self::writeJsonAtomic($seedFile, $mergedSeeds);
            $raw['publicRegister'] = [
                'updatedLabel' => date('j F Y'),
                'members'      => $existingRegMembers,
            ];
            self::writeJsonAtomic($dir . '/config.json', $raw);

            // Attach persisted voter_id and signed invite links to added dispatch rows
            $dbIds = [];
            foreach ($pdo->query('SELECT id, token_hash FROM voters')->fetchAll(\PDO::FETCH_ASSOC) as $r) {
                $dbIds[strtolower((string)$r['token_hash'])] = (int)$r['id'];
            }
            foreach ($addedDispatch as &$dr) {
                $h = strtolower((string)($dr['token_hash'] ?? ''));
                if ($h !== '' && isset($dbIds[$h])) {
                    $dr['voter_id'] = $dbIds[$h];
                    $dr['voting_link'] = $portalBaseUrl . '/?invite=' . rawurlencode($engine->mintSignedInviteToken($dbIds[$h], $h));
                }
            }
            unset($dr);

            return [
                'added'               => $addedCount,
                'skipped'             => $skippedCount,
                'voters_total'        => count($mergedSeeds),
                'added_dispatch_rows' => $addedDispatch,
            ];
        });
    }

    /**
     * Remove a single voter from a tenant while in Review Mode (preserving all remaining voters' row_num & access codes).
     *
     * @return array{removed_name: string, voters_total: int}
     */
    public static function removeVoterFromTenant(string $slug, int $voterId, ?string $expectedInstanceId = null): array {
        $slug = strtolower(trim($slug));
        return self::withTenantLock($slug, static function () use ($slug, $voterId, $expectedInstanceId): array {
            $bundle = self::loadMutableTenantBundle($slug);
            $tenant = $bundle['tenant'];
            $raw = $bundle['raw'];
            $dir = $bundle['dir'];

            self::assertTenantOwnershipMatch($tenant, $expectedInstanceId, null);
            $pdo = Database::forTenant($tenant);
            $engine = new VoteEngine($tenant, $pdo);
            self::assertDesignEditable($tenant, $engine);

            $stmt = $pdo->prepare('SELECT id, token_hash, member_name, member_group, email, consumed FROM voters WHERE id = :id');
            $stmt->execute([':id' => $voterId]);
            $target = $stmt->fetch(\PDO::FETCH_ASSOC);
            if (!$target) {
                throw new InvalidArgumentException('Voter record not found.');
            }
            if (!empty($target['consumed'])) {
                throw new ElectionRuleException('Cannot remove a voter who has already cast a ballot.');
            }

            $targetHash = strtolower((string)$target['token_hash']);
            $targetName = (string)$target['member_name'];
            $targetGroup = trim((string)($target['member_group'] ?? ''));

            $seedFile = $dir . '/seed_voters.json';
            $existingSeeds = [];
            if (is_file($seedFile) && is_readable($seedFile)) {
                $decoded = json_decode((string)file_get_contents($seedFile), true);
                if (is_array($decoded)) {
                    $existingSeeds = array_values($decoded);
                }
            }
            $remainingSeeds = [];
            foreach ($existingSeeds as $s) {
                if (strtolower((string)($s['token_hash'] ?? '')) === $targetHash) {
                    continue;
                }
                $remainingSeeds[] = $s;
            }
            if (empty($remainingSeeds)) {
                throw new ElectionRuleException('Cannot remove the last remaining accredited voter from the organization.');
            }

            // Sync DB first (also reconciles nominations & decisions atomically), then publish snapshots & reconcile published candidates
            $engine->syncVoterRoll($remainingSeeds, false);
            $delLog = $pdo->prepare('DELETE FROM dispatch_log WHERE voter_id = :vid');
            $delLog->execute([':vid' => $voterId]);

            self::writeJsonAtomic($seedFile, $remainingSeeds);

            $configChanged = false;
            if (is_array($raw['publicRegister']['members'] ?? null)) {
                // Strictly prefer voting-eligible matches first (name + group + eligible, then name + eligible)
                // so removing an accredited voter never deletes an observer sharing the same name & group.
                $removeIdx = null;
                $matchPass = static function (bool $requireEligible, bool $requireGroup) use ($raw, $targetName, $targetGroup): ?int {
                    foreach ($raw['publicRegister']['members'] as $rmIdx => $rm) {
                        if ($requireEligible && empty($rm['voting_eligible'])) {
                            continue;
                        }
                        if (strcasecmp(trim((string)($rm['name'] ?? '')), trim($targetName)) !== 0) {
                            continue;
                        }
                        if ($requireGroup && $targetGroup !== '' && strcasecmp(trim((string)($rm['member_group'] ?? '')), $targetGroup) !== 0) {
                            continue;
                        }
                        return $rmIdx;
                    }
                    return null;
                };
                $removeIdx = $matchPass(true, true)
                    ?? $matchPass(true, false)
                    ?? $matchPass(false, true)
                    ?? $matchPass(false, false);
                $newReg = [];
                foreach ($raw['publicRegister']['members'] as $rmIdx => $rm) {
                    if ($removeIdx !== null && $rmIdx === $removeIdx) {
                        continue;
                    }
                    $newReg[] = $rm;
                }
                $raw['publicRegister'] = [
                    'updatedLabel' => date('j F Y'),
                    'members'      => $newReg,
                ];
                $configChanged = true;
            }

            // Reconcile already-published candidates in config.json: match by voter_token_hash OR voter_id
            // (so standalone reseeded IDs still reconcile accurately) and prune invalidated accepted nominees
            if (is_array($raw['positions'] ?? null)) {
                $acceptedNomPairs = [];
                $acceptedNomHashes = [];
                $hasNomTables = (bool)$pdo->query("SELECT 1 FROM sqlite_master WHERE type='table' AND name='nomination_decisions'")->fetchColumn();
                if ($hasNomTables) {
                    $accRows = $pdo->query("
                        SELECT d.position_id, d.nominee_voter_id, v.token_hash
                        FROM nomination_decisions d
                        INNER JOIN voters v ON v.id = d.nominee_voter_id
                        WHERE d.status = 'accepted'
                    ")->fetchAll(\PDO::FETCH_ASSOC);
                    foreach ($accRows as $ar) {
                        $acceptedNomPairs[((string)$ar['position_id']) . ':' . ((int)$ar['nominee_voter_id'])] = true;
                        $acceptedNomHashes[((string)$ar['position_id']) . ':' . strtolower((string)$ar['token_hash'])] = true;
                    }
                }
                $nomModEnabled = !empty($raw['modules']['nominations']);
                $seenPosIds = [];
                foreach ($raw['positions'] as $pIdx => &$pRow) {
                    if (!is_array($pRow) || !is_array($pRow['candidates'] ?? null)) {
                        continue;
                    }
                    $pTitle = trim((string)($pRow['title'] ?? ''));
                    $pId = TenantConfig::canonicalizePositionId((string)($pRow['id'] ?? $pTitle), (int)$pIdx, $seenPosIds, true);
                    $keptCands = [];
                    foreach ($pRow['candidates'] as $cand) {
                        if (!is_array($cand)) {
                            continue;
                        }
                        $cVid = isset($cand['voter_id']) && is_numeric($cand['voter_id']) ? (int)$cand['voter_id'] : 0;
                        $cHash = strtolower(trim((string)($cand['voter_token_hash'] ?? '')));
                        if (($cHash !== '' && hash_equals($targetHash, $cHash)) || ($cHash === '' && $cVid === $voterId)) {
                            $configChanged = true;
                            continue;
                        }
                        if ($nomModEnabled && $hasNomTables) {
                            if ($cHash !== '' && !isset($acceptedNomHashes[$pId . ':' . $cHash])) {
                                $configChanged = true;
                                continue;
                            }
                            if ($cHash === '' && $cVid > 0 && !isset($acceptedNomPairs[$pId . ':' . $cVid])) {
                                $configChanged = true;
                                continue;
                            }
                        }
                        $keptCands[] = $cand;
                    }
                    $pRow['candidates'] = $keptCands;
                }
                unset($pRow);
            }

            if ($configChanged) {
                self::writeJsonAtomic($dir . '/config.json', $raw);
                Database::resetConnections();
            }

            return [
                'removed_name' => $targetName,
                'voters_total' => count($remainingSeeds),
            ];
        });
    }

    /**
     * Update timings, constitutional modification deadline, and organization/governance settings while in Review Mode.
     */
    public static function updateTenantTimingsAndRules(string $slug, array $updates, ?string $expectedInstanceId = null): TenantConfig {
        $slug = strtolower(trim($slug));
        return self::withTenantLock($slug, static function () use ($slug, $updates, $expectedInstanceId): TenantConfig {
            $bundle = self::loadMutableTenantBundle($slug);
            $tenant = $bundle['tenant'];
            $raw = $bundle['raw'];
            $secrets = $bundle['secrets'];
            $dir = $bundle['dir'];

            self::assertTenantOwnershipMatch($tenant, $expectedInstanceId, null);
        $pdo = Database::forTenant($tenant);
        $engine = new VoteEngine($tenant, $pdo);
        self::assertDesignEditable($tenant, $engine);

        $tzName = trim((string)($updates['timezone'] ?? ($raw['organization']['timezone'] ?? $tenant->timezone)));
        try {
            $tzObj = new \DateTimeZone($tzName);
        } catch (\Throwable $e) {
            $tzName = $tenant->timezone;
            $tzObj = new \DateTimeZone($tzName);
        }

        $parseLocalDt = static function (string $val) use ($tzObj): string {
            $val = trim($val);
            if ($val === '') {
                return '';
            }
            $ts = TenantConfig::parseScheduleTimestamp($val, $tzObj);
            if ($ts === null) {
                throw new InvalidArgumentException("Invalid calendar date/time value: '{$val}'. Use a valid YYYY-MM-DD HH:MM date.");
            }
            return (new \DateTimeImmutable('@' . $ts))->setTimezone($tzObj)->format('c');
        };

        if (isset($updates['org_name']) && trim((string)$updates['org_name']) !== '') {
            $raw['organization']['name'] = trim((string)$updates['org_name']);
        }
        if (isset($updates['election_title']) && trim((string)$updates['election_title']) !== '') {
            $raw['organization']['electionTitle'] = trim((string)$updates['election_title']);
        }
        if (isset($updates['tagline']) && trim((string)$updates['tagline']) !== '') {
            $raw['organization']['tagline'] = trim((string)$updates['tagline']);
        }
        if (isset($updates['governing_rule']) && trim((string)$updates['governing_rule']) !== '') {
            $raw['organization']['governingRule'] = trim((string)$updates['governing_rule']);
        }
        $raw['organization']['timezone'] = $tzName;

        $sched = is_array($raw['schedule'] ?? null) ? $raw['schedule'] : [];
        if (isset($updates['polls_open_at']) && trim((string)$updates['polls_open_at']) !== '') {
            $sched['pollsOpenAt'] = $parseLocalDt((string)$updates['polls_open_at']);
        }
        if (array_key_exists('voting_window_hours', $updates) || array_key_exists('polls_close_at', $updates)) {
            $winHrs = isset($updates['voting_window_hours']) && $updates['voting_window_hours'] !== ''
                ? max(0, min(720, (int)$updates['voting_window_hours']))
                : 0;
            $rawCloseIn = trim((string)($updates['polls_close_at'] ?? ''));
            $openTsCur = strtotime((string)($sched['pollsOpenAt'] ?? $tenant->pollsOpenAt));
            if ($rawCloseIn !== '') {
                $closeIso = $parseLocalDt($rawCloseIn);
                $closeTs = strtotime($closeIso);
                if ($openTsCur !== false && $closeTs !== false && $closeTs <= $openTsCur) {
                    throw new InvalidArgumentException('Scheduled polls closing time must be later than polls opening time.');
                }
                $sched['pollsCloseAt'] = $closeIso;
                $sched['votingWindowHours'] = ($openTsCur !== false && $closeTs !== false)
                    ? max(1, (int)round(($closeTs - $openTsCur) / 3600))
                    : $winHrs;
            } elseif ($winHrs > 0 && $openTsCur !== false) {
                $sched['votingWindowHours'] = $winHrs;
                $sched['pollsCloseAt'] = (new \DateTimeImmutable('@' . ($openTsCur + $winHrs * 3600)))->setTimezone($tzObj)->format('c');
            } else {
                $sched['pollsCloseAt'] = '';
                $sched['votingWindowHours'] = 0;
            }
        }
        if (isset($updates['tally_reveal_delay_min']) && $updates['tally_reveal_delay_min'] !== '') {
            $delayMin = max(0, min(1440, (int)$updates['tally_reveal_delay_min']));
            $sched['tallyRevealDelaySeconds'] = $delayMin * 60;
        }
        if (array_key_exists('polls_status_override', $updates)) {
            $ov = trim((string)$updates['polls_status_override']);
            $sched['statusOverride'] = in_array($ov, ['', 'open', 'coming_soon'], true) ? $ov : '';
        }
        $raw['schedule'] = $sched;

        if (array_key_exists('quorum_preset', $updates) && trim((string)$updates['quorum_preset']) !== '') {
            $qp = trim((string)$updates['quorum_preset']);
            $qEnabled = ($qp !== 'none');
            $qNum = 2;
            $qDen = 3;
            if (preg_match('/^(\d+)\/(\d+)$/', $qp, $qm)) {
                $qNum = max(1, (int)$qm[1]);
                $qDen = max($qNum, (int)$qm[2]);
            }
            $mode = (string)($raw['governance']['electionMode'] ?? $tenant->electionMode);
            $raw['governance']['quorumEnabled'] = $qEnabled;
            $raw['governance']['quorumNumerator'] = $qNum;
            $raw['governance']['quorumDenominator'] = $qDen;
            $raw['governance']['quorumRuleLabel'] = $qEnabled
                ? ($mode === 'standalone' ? "{$qNum}/{$qDen} minimum voter turnout" : "{$qNum}/{$qDen} of accredited voting members")
                : 'No quorum threshold';
        }
        if (array_key_exists('allow_early_voting', $updates)) {
            $raw['governance']['allowEarlyVoting'] = !empty($updates['allow_early_voting']);
        }
        if (array_key_exists('enable_runoffs', $updates)) {
            $raw['governance']['enableRunoffs'] = !empty($updates['enable_runoffs']);
        }
        if (array_key_exists('allow_self_nomination', $updates)) {
            $raw['governance']['allowSelfNomination'] = !empty($updates['allow_self_nomination']);
        }
        if (array_key_exists('public_report_mode', $updates)) {
            $pm = strtolower(trim((string)$updates['public_report_mode']));
            if (in_array($pm, TenantConfig::PUBLIC_REPORT_MODES, true)) {
                $raw['governance']['publicReportMode'] = $pm;
            }
        }
        if (array_key_exists('guide_nominations_window', $updates) || array_key_exists('guide_custom_notices', $updates) || array_key_exists('guide_support_contact', $updates)) {
            $vg = is_array($raw['voterGuide'] ?? null) ? $raw['voterGuide'] : [];
            if (array_key_exists('guide_nominations_window', $updates)) {
                $vg['nominationsWindowLabel'] = mb_substr(trim((string)$updates['guide_nominations_window']), 0, 180);
            }
            if (array_key_exists('guide_custom_notices', $updates)) {
                $vg['customNotices'] = mb_substr(trim((string)$updates['guide_custom_notices']), 0, 4000);
            }
            if (array_key_exists('guide_support_contact', $updates)) {
                $vg['supportContactNote'] = mb_substr(trim((string)$updates['guide_support_contact']), 0, 300);
            }
            $raw['voterGuide'] = $vg;
        }

        $design = is_array($raw['design'] ?? null) ? $raw['design'] : [
            'status'           => 'review',
            'finalizedAt'      => '',
            'finalizedBy'      => '',
            'editDeadlineAt'   => '',
            'editDeadlineNote' => '',
        ];
        if (array_key_exists('edit_deadline_at', $updates)) {
            $newDeadlineRaw = trim((string)$updates['edit_deadline_at']);
            $newDeadlineIso = $newDeadlineRaw !== '' ? $parseLocalDt($newDeadlineRaw) : '';
            if ($newDeadlineIso !== '') {
                $dTs = strtotime($newDeadlineIso);
                $oTs = strtotime((string)($raw['schedule']['pollsOpenAt'] ?? ''));
                if ($dTs !== false && $oTs !== false && $dTs > $oTs && (($raw['schedule']['statusOverride'] ?? '') !== 'open')) {
                    throw new InvalidArgumentException('Constitutional modification deadline cannot be later than the scheduled polls opening time.');
                }
            }
            $design['editDeadlineAt'] = $newDeadlineIso;
        }
        if (array_key_exists('edit_deadline_note', $updates)) {
            $design['editDeadlineNote'] = mb_substr(trim((string)$updates['edit_deadline_note']), 0, 220);
        }
        $raw['design'] = $design;

            // Validate full schema before persisting
            $validated = TenantConfig::fromArray($raw, $secrets, $dir, '/' . $slug, true);
            self::writeJsonAtomic($dir . '/config.json', $raw);
            Database::resetConnections();
            return $validated;
        });
    }

    /**
     * Super-Admin recovery: adjust or clear the constitutional freeze deadline (and optionally
     * Polls Opening) on an unfinalized portal before any ballots have been cast so an organizer
     * who set an early rehearsal freeze time can resume edits without purging the instance.
     */
    public static function adminAdjustEditDeadline(
        string $slug,
        string $newDeadlineRaw,
        ?string $newPollsOpenRaw = null,
        ?string $newNote = null
    ): TenantConfig {
        $slug = strtolower(trim($slug));
        return self::withTenantLock($slug, static function () use ($slug, $newDeadlineRaw, $newPollsOpenRaw, $newNote): TenantConfig {
            $bundle = self::loadMutableTenantBundle($slug);
            $tenant = $bundle['tenant'];
            $raw = $bundle['raw'];
            $secrets = $bundle['secrets'];
            $dir = $bundle['dir'];

        if ($tenant->isDesignFinalized()) {
            throw new \RuntimeException('This portal design has already been confirmed and baked in stone; its freeze deadline can no longer be changed.');
        }

        $pdo = Database::forTenant($tenant);
        $engine = new VoteEngine($tenant, $pdo);
        if ($engine->isPollsFormallyClosed()) {
            throw new \RuntimeException('Polls have already been formally closed; freeze deadline cannot be changed.');
        }

        $turnout = $engine->getAggregateTurnout();
        $ballotsCast = (int)($turnout['ballots_cast'] ?? 0);
        if ($ballotsCast > 0) {
            throw new \RuntimeException("Cannot adjust freeze deadline because {$ballotsCast} ballot(s) have already been cast.");
        }

        $tzName = (string)($raw['organization']['timezone'] ?? $tenant->timezone);
        try {
            $tzObj = new \DateTimeZone($tzName);
        } catch (\Throwable $e) {
            $tzName = $tenant->timezone;
            $tzObj = new \DateTimeZone($tzName);
        }

        $parseLocalDt = static function (string $val) use ($tzObj): string {
            $val = trim($val);
            if ($val === '') {
                return '';
            }
            $ts = TenantConfig::parseScheduleTimestamp($val, $tzObj);
            if ($ts === null) {
                throw new InvalidArgumentException("Invalid calendar date/time value: '{$val}'. Use a valid YYYY-MM-DD HH:MM date.");
            }
            return (new \DateTimeImmutable('@' . $ts))->setTimezone($tzObj)->format('c');
        };

        $sched = is_array($raw['schedule'] ?? null) ? $raw['schedule'] : [];
        $oldOpen = (string)($sched['pollsOpenAt'] ?? '');
        if ($newPollsOpenRaw !== null && trim($newPollsOpenRaw) !== '') {
            $sched['pollsOpenAt'] = $parseLocalDt($newPollsOpenRaw);
        }
        $raw['schedule'] = $sched;

        $design = is_array($raw['design'] ?? null) ? $raw['design'] : [
            'status'           => 'review',
            'finalizedAt'      => '',
            'finalizedBy'      => '',
            'editDeadlineAt'   => '',
            'editDeadlineNote' => '',
        ];
        $oldDeadline = (string)($design['editDeadlineAt'] ?? '');
        $newDeadlineIso = trim($newDeadlineRaw) !== '' ? $parseLocalDt($newDeadlineRaw) : '';
        if ($newDeadlineIso !== '') {
            $dTs = strtotime($newDeadlineIso);
            $oTs = strtotime((string)($raw['schedule']['pollsOpenAt'] ?? ''));
            if ($dTs !== false && $oTs !== false && $dTs > $oTs && (($raw['schedule']['statusOverride'] ?? '') !== 'open')) {
                $dFmt = (new \DateTimeImmutable('@' . $dTs))->setTimezone($tzObj)->format('j M Y, H:i T');
                $oFmt = (new \DateTimeImmutable('@' . $oTs))->setTimezone($tzObj)->format('j M Y, H:i T');
                throw new InvalidArgumentException("New freeze deadline ({$dFmt}) cannot be later than Polls Opening ({$oFmt}). Also enter a later Polls Opening time in the second field.");
            }
        }
        $design['editDeadlineAt'] = $newDeadlineIso;
        if ($newNote !== null) {
            $design['editDeadlineNote'] = mb_substr(trim($newNote), 0, 220);
        }
        $raw['design'] = $design;

        $validated = TenantConfig::fromArray($raw, $secrets, $dir, '/' . $slug, true);
        if ($validated->isEditDeadlinePassed()) {
            throw new InvalidArgumentException('The effective freeze deadline is still in the past. Enter a future Freeze Deadline (and if Polls Opening has already passed, enter a future Polls Opening time as well).');
        }

        self::writeJsonAtomic($dir . '/config.json', $raw);

        try {
            $stmt = $pdo->prepare('INSERT INTO audit_log (action, details, created_at) VALUES (:action, :details, :at)');
            $stmt->execute([
                ':action'  => 'ADMIN_DEADLINE_ADJUSTED',
                ':details' => json_encode([
                    'old_deadline' => $oldDeadline,
                    'new_deadline' => $newDeadlineIso,
                    'old_open'     => $oldOpen,
                    'new_open'     => (string)($raw['schedule']['pollsOpenAt'] ?? ''),
                ]),
                ':at'      => date('Y-m-d H:i:s'),
            ]);
        } catch (\Throwable $ignored) {
        }

            Database::resetConnections();
            return $validated;
        });
    }

    /**
     * Update ballot positions and candidates (including optional replacement photos) while in Review Mode.
     */
    public static function updateTenantPositionsAndCandidates(string $slug, array $rawPositions, array $uploadedFiles = [], ?string $expectedInstanceId = null): TenantConfig {
        $slug = strtolower(trim($slug));
        return self::withTenantLock($slug, static function () use ($slug, $rawPositions, $uploadedFiles, $expectedInstanceId): TenantConfig {
            $bundle = self::loadMutableTenantBundle($slug);
            $tenant = $bundle['tenant'];
            $raw = $bundle['raw'];
            $secrets = $bundle['secrets'];
            $dir = $bundle['dir'];

            self::assertTenantOwnershipMatch($tenant, $expectedInstanceId, null);
        $pdo = Database::forTenant($tenant);
        $engine = new VoteEngine($tenant, $pdo);
        self::assertDesignEditable($tenant, $engine);

        if (empty($rawPositions)) {
            throw new InvalidArgumentException('Please define at least one election position.');
        }

            $positions = [];
            $pendingPhotoUploads = [];
            foreach ($rawPositions as $pIdx => $pData) {
                if (!is_array($pData)) {
                    continue;
                }
                $pTitle = trim((string)($pData['title'] ?? ''));
                if ($pTitle === '') {
                    continue;
                }
                $pId = trim((string)($pData['id'] ?? ''));
                if ($pId === '') {
                    $pId = strtolower(preg_replace('/[^a-z0-9]+/i', '_', $pTitle));
                    $pId = trim($pId, '_') ?: ('pos_' . ($pIdx + 1));
                }
                $pDesc = trim((string)($pData['description'] ?? ''));
                $pSeats = max(1, (int)($pData['seats'] ?? 1));
                $pMin = max(0, (int)($pData['min'] ?? 1));
                $pMax = max(1, (int)($pData['max'] ?? $pSeats));

                $cands = [];
                $seenExplicitIds = [];
                $rawCands = is_array($pData['candidates'] ?? null) ? $pData['candidates'] : [];
                $posOutIdx = count($positions);
                foreach ($rawCands as $cIdx => $cData) {
                    if (!is_array($cData)) {
                        continue;
                    }
                    $cName = trim((string)($cData['name'] ?? ''));
                    if ($cName === '') {
                        continue;
                    }
                    $baseCid = trim((string)($cData['id'] ?? '')) ?: ($pId . '_cand_' . (count($cands) + 1));
                    $cId = $baseCid;
                    $idSuffix = 2;
                    while (isset($seenExplicitIds[strtolower($cId)])) {
                        $cId = $baseCid . '_' . $idSuffix;
                        $idSuffix++;
                    }
                    $seenExplicitIds[strtolower($cId)] = true;
                    $cSubtitle = trim((string)($cData['subtitle'] ?? ''));
                    $cManifesto = trim((string)($cData['manifesto'] ?? ''));
                    $photoUrl = trim((string)($cData['existing_photo'] ?? ''));
                    // Restrict preserved photoUrl to safe tenant media or bundled asset paths
                    if ($photoUrl !== '' && !preg_match('#^/(?:' . preg_quote($slug, '#') . '/media/|assets/photos/)[a-zA-Z0-9_./-]+$#', $photoUrl)) {
                        $photoUrl = '';
                    }

                    if (
                        isset($uploadedFiles['tmp_name'][$pIdx]['candidates'][$cIdx]['photo'])
                        && ($uploadedFiles['error'][$pIdx]['candidates'][$cIdx]['photo'] ?? UPLOAD_ERR_NO_FILE) === UPLOAD_ERR_OK
                    ) {
                        $pendingPhotoUploads[] = [
                            'posOutIdx'  => $posOutIdx,
                            'candOutIdx' => count($cands),
                            'pIdx'       => $pIdx,
                            'cIdx'       => $cIdx,
                            'tmpPath'    => (string)$uploadedFiles['tmp_name'][$pIdx]['candidates'][$cIdx]['photo'],
                        ];
                    }

                    $cands[] = [
                        'id'         => $cId,
                        'name'       => $cName,
                        'subtitle'   => $cSubtitle,
                        'photoUrl'   => $photoUrl,
                        'statements' => $cManifesto !== '' ? array_values(array_filter(array_map('trim', preg_split('/\R{2,}/', $cManifesto) ?: []))) : [],
                    ];
                }

                if (empty($cands)) {
                    throw new InvalidArgumentException("Position '{$pTitle}' must have at least one candidate.");
                }
                TenantConfig::assertUniqueCandidateNames($cands, $pTitle);
                $positions[] = [
                    'id'            => $pId,
                    'title'         => $pTitle,
                    'description'   => $pDesc,
                    'seats'         => min($pSeats, count($cands)),
                    'minSelections' => min($pMin, min($pMax, count($cands))),
                    'maxSelections' => min($pMax, count($cands)),
                    'candidates'    => $cands,
                ];
            }

            if (empty($positions)) {
                throw new InvalidArgumentException('Please define at least one valid position with at least one candidate.');
            }

            // Validate full schema BEFORE writing any new candidate photos to disk so rejected edits never touch existing media
            $raw['positions'] = $positions;
            $preValidated = TenantConfig::fromArray($raw, $secrets, $dir, '/' . $slug);
            if (count($preValidated->positions) !== count($positions)) {
                throw new InvalidArgumentException('One or more positions could not be validated.');
            }
            foreach ($positions as $pi => $posSpec) {
                if (count($preValidated->positions[$pi]['candidates'] ?? []) !== count($posSpec['candidates'])) {
                    throw new InvalidArgumentException("Duplicate candidate identifier detected in position '{$posSpec['title']}'.");
                }
            }

            $writtenNewFiles = [];
            try {
                foreach ($pendingPhotoUploads as $up) {
                    $uniqueBase = sprintf('cand_%s_%s_%s', (string)$up['pIdx'], (string)$up['cIdx'], bin2hex(random_bytes(4)));
                    $newUrl = self::storeSanitizedImage($up['tmpPath'], $slug, $uniqueBase);
                    $writtenNewFiles[] = $dir . '/uploads/' . basename($newUrl);
                    $positions[$up['posOutIdx']]['candidates'][$up['candOutIdx']]['photoUrl'] = $newUrl;
                }
                $raw['positions'] = $positions;
                $validated = TenantConfig::fromArray($raw, $secrets, $dir, '/' . $slug);
                self::writeJsonAtomic($dir . '/config.json', $raw);
                Database::resetConnections();
                return $validated;
            } catch (\Throwable $e) {
                foreach ($writtenNewFiles as $nf) {
                    if (is_file($nf)) {
                        @unlink($nf);
                    }
                }
                throw $e;
            }
        });
    }

    /**
     * Auto-populate a tenant's official candidates per position from processed & accepted nominations
     * combined with uploaded passport photos and goals write-ups.
     * Reconciles canonical position IDs and clears previously populated positions whose accepted slate is now empty.
     *
     * @param array<string, array<int, array{id: string, name: string, subtitle: string, photoUrl: string, statements: array<int, string>, voter_id?: int}>> $acceptedByPosition
     * @return array{tenant: TenantConfig, populated_positions: int, populated_candidates: int, unchanged_positions: array<int, string>}
     */
    public static function applyNominatedCandidatesToTenant(
        string $slug,
        array $acceptedByPosition,
        bool $reconcileEmpty = true,
        bool $allowEmptySlate = false,
        bool $skipResetConnections = false
    ): array {
        $slug = strtolower(trim($slug));
        return self::withTenantLock($slug, static function () use ($slug, $acceptedByPosition, $reconcileEmpty, $allowEmptySlate, $skipResetConnections): array {
            $bundle = self::loadMutableTenantBundle($slug);
            $tenant = $bundle['tenant'];
            $raw = $bundle['raw'];
            $secrets = $bundle['secrets'];
            $dir = $bundle['dir'];

            $pdo = Database::forTenant($tenant);
            $engine = new VoteEngine($tenant, $pdo);
            self::assertDesignEditable($tenant, $engine);

            $rawPositions = is_array($raw['positions'] ?? null) ? $raw['positions'] : [];
            if (empty($rawPositions)) {
                throw new InvalidArgumentException('Organization has no configured positions to populate.');
            }

            // Map voter_id -> token_hash so published candidates carry a portable, DB-independent identifier
            $hashByVoterId = [];
            try {
                foreach ($pdo->query('SELECT id, token_hash FROM voters')->fetchAll(\PDO::FETCH_ASSOC) as $vr) {
                    $hashByVoterId[(int)$vr['id']] = strtolower((string)$vr['token_hash']);
                }
            } catch (\Throwable $ignored) {
            }

            $populatedPositions = 0;
            $populatedCandidates = 0;
            $clearedPositions = [];
            $unchangedPositions = [];
            $updatedPositions = [];
            $seenPosIds = [];

            foreach ($rawPositions as $idx => $pos) {
                if (!is_array($pos)) {
                    continue;
                }
                $posTitle = trim((string)($pos['title'] ?? ''));
                $posId = TenantConfig::canonicalizePositionId((string)($pos['id'] ?? $posTitle), (int)$idx, $seenPosIds, true);
                $pos['id'] = $posId;

                if (!empty($acceptedByPosition[$posId])) {
                    $newCands = [];
                    foreach (array_values($acceptedByPosition[$posId]) as $cItem) {
                        if (is_array($cItem)) {
                            $vid = isset($cItem['voter_id']) && is_numeric($cItem['voter_id']) ? (int)$cItem['voter_id'] : 0;
                            if ($vid > 0 && isset($hashByVoterId[$vid])) {
                                $cItem['voter_token_hash'] = $hashByVoterId[$vid];
                            }
                            $newCands[] = $cItem;
                        }
                    }
                    // Disambiguate duplicate nominee display names at write time so ballot tallies never merge
                    $newCands = TenantConfig::disambiguateCandidateNames($newCands);
                    $candCount = count($newCands);
                    // Preserve configured seats & maxSelections intact so publishing a partial slate never permanently shrinks seat capacity
                    $configuredSeats = max(1, min(TenantConfig::MAX_SEATS_PER_POSITION, (int)($pos['seats'] ?? 1)));
                    $configuredMaxSel = max(1, min(TenantConfig::MAX_SEATS_PER_POSITION, (int)($pos['maxSelections'] ?? $configuredSeats)));
                    $configuredMinSel = isset($pos['minSelections']) ? max(0, min($configuredMaxSel, (int)$pos['minSelections'])) : 1;

                    $pos['seats'] = $configuredSeats;
                    $pos['minSelections'] = $configuredMinSel;
                    $pos['maxSelections'] = $configuredMaxSel;
                    $pos['candidates'] = $newCands;
                    $populatedPositions++;
                    $populatedCandidates += $candCount;
                } else {
                    $removedStaleCount = 0;
                    if ($reconcileEmpty && is_array($pos['candidates'] ?? null)) {
                        // Clear stale nomination-populated candidates while preserving purely manual non-nomination candidates
                        $keptManual = [];
                        foreach ($pos['candidates'] as $existingCand) {
                            if (!is_array($existingCand)) {
                                continue;
                            }
                            $cVid = isset($existingCand['voter_id']) && is_numeric($existingCand['voter_id']) ? (int)$existingCand['voter_id'] : 0;
                            $cHash = trim((string)($existingCand['voter_token_hash'] ?? ''));
                            $cPhoto = trim((string)($existingCand['photo'] ?? ($existingCand['photoUrl'] ?? '')));
                            if ($cVid > 0 || $cHash !== '' || str_contains($cPhoto, '/media/nom_')) {
                                $removedStaleCount++;
                                continue;
                            }
                            $keptManual[] = $existingCand;
                        }
                        $pos['candidates'] = $keptManual;
                    }
                    $label = $posTitle !== '' ? $posTitle : $posId;
                    if ($removedStaleCount > 0) {
                        $clearedPositions[] = $label;
                    } else {
                        $unchangedPositions[] = $label;
                    }
                }
                $updatedPositions[] = $pos;
            }

            if ($populatedCandidates === 0 && !$allowEmptySlate) {
                throw new ElectionRuleException('No accepted nominations matched any election position. Accept at least one nominee before submitting.');
            }

            $raw['positions'] = $updatedPositions;
            $validated = TenantConfig::fromArray($raw, $secrets, $dir, '/' . $slug, true);
            self::writeJsonAtomic($dir . '/config.json', $raw);
            if (!$skipResetConnections) {
                Database::resetConnections();
            }

            return [
                'tenant'               => $validated,
                'populated_positions'  => $populatedPositions,
                'populated_candidates' => $populatedCandidates,
                'cleared_positions'    => $clearedPositions,
                'unchanged_positions'  => $unchangedPositions,
            ];
        });
    }

    /**
     * Remove a specific declined/un-accepted nominee from a position in config.json (under tenant lock)
     * so a declined nominee can never remain on the official ballot after publication.
     */
    public static function removeNomineeCandidateFromTenant(
        string $slug,
        string $positionId,
        int $nomineeVoterId,
        string $nomineeTokenHash = '',
        bool $skipResetConnections = false
    ): bool {
        $slug = strtolower(trim($slug));
        $normHash = strtolower(trim($nomineeTokenHash));
        return (bool)self::withTenantLock($slug, static function () use ($slug, $positionId, $nomineeVoterId, $normHash, $skipResetConnections): bool {
            $bundle = self::loadMutableTenantBundle($slug);
            $tenant = $bundle['tenant'];
            $raw = $bundle['raw'];
            $secrets = $bundle['secrets'];
            $dir = $bundle['dir'];

            if ($tenant->isDemo || $tenant->isDesignFinalized()) {
                return false;
            }
            $rawPositions = is_array($raw['positions'] ?? null) ? $raw['positions'] : [];
            $changed = false;
            $seenPosIds = [];
            foreach ($rawPositions as $idx => &$pos) {
                if (!is_array($pos)) {
                    continue;
                }
                $posTitle = trim((string)($pos['title'] ?? ''));
                $pid = TenantConfig::canonicalizePositionId((string)($pos['id'] ?? $posTitle), (int)$idx, $seenPosIds, true);
                if ($pid !== $positionId || !is_array($pos['candidates'] ?? null)) {
                    continue;
                }
                $kept = [];
                foreach ($pos['candidates'] as $cand) {
                    if (!is_array($cand)) {
                        continue;
                    }
                    $cVid = isset($cand['voter_id']) && is_numeric($cand['voter_id']) ? (int)$cand['voter_id'] : 0;
                    $cHash = strtolower(trim((string)($cand['voter_token_hash'] ?? '')));
                    $matchesVid = ($nomineeVoterId > 0 && $cVid === $nomineeVoterId);
                    $matchesHash = ($normHash !== '' && $cHash !== '' && hash_equals($normHash, $cHash));
                    if ($matchesVid || $matchesHash) {
                        $changed = true;
                        continue;
                    }
                    $kept[] = $cand;
                }
                if ($changed) {
                    $pos['candidates'] = $kept;
                }
            }
            unset($pos);
            if (!$changed) {
                return false;
            }
            $raw['positions'] = $rawPositions;
            TenantConfig::fromArray($raw, $secrets, $dir, '/' . $slug, true);
            self::writeJsonAtomic($dir . '/config.json', $raw);
            if (!$skipResetConnections) {
                Database::resetConnections();
            }
            return true;
        });
    }

    /**
     * Delete uploaded nominee/candidate photos inside tenants/<slug>/uploads/
     * while strictly preserving organization logos and governing documents.
     *
     * @param array<int, string> $extraMediaUrls
     */
    public static function deleteUploadedNomineePhotos(string $slug, array $extraMediaUrls = []): int {
        $slug = strtolower(trim($slug));
        if ($slug === '' || !preg_match('/^[a-z0-9-]+$/', $slug)) {
            return 0;
        }
        $uploadsDir = self::tenantDir($slug) . '/uploads';
        if (!is_dir($uploadsDir)) {
            return 0;
        }
        $realUploads = realpath($uploadsDir);
        if ($realUploads === false) {
            return 0;
        }

        $targets = [];
        foreach (scandir($uploadsDir) ?: [] as $entry) {
            if ($entry === '.' || $entry === '..') {
                continue;
            }
            if (preg_match('/^(?:nom|cand)_[a-zA-Z0-9_-]+\.(?:png|jpe?g|webp)$/i', $entry)) {
                $targets[$entry] = true;
            }
        }

        $mediaPrefix = '/' . $slug . '/media/';
        foreach ($extraMediaUrls as $url) {
            $u = trim((string)$url);
            if ($u === '' || !str_starts_with($u, $mediaPrefix)) {
                continue;
            }
            $fname = basename(substr($u, strlen($mediaPrefix)));
            if ($fname === '' || !preg_match('/^[a-zA-Z0-9._-]+$/', $fname)) {
                continue;
            }
            if (preg_match('/^(?:org_logo|governing_rules)_/i', $fname)) {
                continue;
            }
            $targets[$fname] = true;
        }

        $deleted = 0;
        foreach (array_keys($targets) as $fname) {
            $candidate = $uploadsDir . '/' . $fname;
            $realTarget = realpath($candidate);
            if ($realTarget === false || !is_file($realTarget)) {
                continue;
            }
            if (!str_starts_with($realTarget, $realUploads . DIRECTORY_SEPARATOR)) {
                continue;
            }
            if (@unlink($realTarget)) {
                $deleted++;
            }
        }
        return $deleted;
    }

    /**
     * Testing-period reset: clear all populated candidates (nominees, photos, bios) from config.json
     * across every position (returning positions to awaiting nominations) and remove uploaded
     * nominee/candidate photo files. Strictly prohibited once finalized or polls are formally closed.
     *
     * @return array{tenant: TenantConfig, cleared_positions: int, cleared_candidates: int, deleted_photos: int}
     */
    public static function clearTenantCandidates(
        string $slug,
        bool $deleteUploadedCandidatePhotos = true,
        bool $skipDeadlineRecheck = false,
        bool $skipResetConnections = false
    ): array {
        $slug = strtolower(trim($slug));
        return self::withTenantLock($slug, static function () use ($slug, $deleteUploadedCandidatePhotos, $skipDeadlineRecheck, $skipResetConnections): array {
            $bundle = self::loadMutableTenantBundle($slug);
            $tenant = $bundle['tenant'];
            $raw = $bundle['raw'];
            $secrets = $bundle['secrets'];
            $dir = $bundle['dir'];

            if ($tenant->isDemo) {
                throw new ElectionRuleException('The bundled Presentation Demo configuration cannot be cleared.');
            }
            if ($tenant->isDesignFinalized()) {
                throw new ElectionRuleException('Nominations and candidates cannot be reset after the portal design has been finalized.');
            }

            $pdo = Database::forTenant($tenant);
            $engine = new VoteEngine($tenant, $pdo);
            if ($engine->isPollsFormallyClosed()) {
                throw new ElectionRuleException('Nominations and candidates cannot be reset after polls have formally closed.');
            }
            if (!$tenant->isSandbox() && $engine->hasOfficialBallots()) {
                throw new ElectionRuleException('Nominations and candidates cannot be reset after official voting has begun.');
            }
            if (!$skipDeadlineRecheck && !$tenant->isSandbox() && !$tenant->isDesignEditable()) {
                $reason = $tenant->designLockReason();
                throw new ElectionRuleException(
                    $reason !== ''
                        ? ('Nominations reset is only available during the testing period. ' . $reason)
                        : 'Nominations reset is strictly prohibited after the testing period has ended.'
                );
            }

            $rawPositions = is_array($raw['positions'] ?? null) ? $raw['positions'] : [];
            $clearedPositions = 0;
            $clearedCandidates = 0;
            $photoUrls = [];
            $updatedPositions = [];

            foreach ($rawPositions as $pos) {
                if (!is_array($pos)) {
                    continue;
                }
                $existingCands = is_array($pos['candidates'] ?? null) ? $pos['candidates'] : [];
                if (!empty($existingCands)) {
                    $clearedPositions++;
                    $clearedCandidates += count($existingCands);
                    foreach ($existingCands as $c) {
                        if (!is_array($c)) {
                            continue;
                        }
                        $pUrl = trim((string)($c['photoUrl'] ?? ($c['photo'] ?? '')));
                        if ($pUrl !== '') {
                            $photoUrls[] = $pUrl;
                        }
                    }
                }
                $pos['candidates'] = [];
                $updatedPositions[] = $pos;
            }

            $raw['positions'] = $updatedPositions;
            $validated = TenantConfig::fromArray($raw, $secrets, $dir, '/' . $slug, true);
            self::writeJsonAtomic($dir . '/config.json', $raw);

            $deletedPhotos = $deleteUploadedCandidatePhotos
                ? self::deleteUploadedNomineePhotos($slug, $photoUrls)
                : 0;

            if (!$skipResetConnections) {
                Database::resetConnections();
            }

            return [
                'tenant'             => $validated,
                'cleared_positions'  => $clearedPositions,
                'cleared_candidates' => $clearedCandidates,
                'deleted_photos'     => $deletedPhotos,
                'photo_urls'         => $photoUrls,
            ];
        });
    }

    /**
     * Permanently confirm and bake the portal design in stone (review -> finalized).
     * Refuses destructive test-data reset if any official ballots have already been cast on a live tenant.
     */
    public static function finalizeTenantDesign(
        string $slug,
        string $actorLabel = 'Administrator',
        bool $resetTestData = true,
        ?string $expectedInstanceId = null,
        ?int $expectedOwnerUserId = null
    ): TenantConfig {
        $slug = strtolower(trim($slug));
        return self::withTenantLock($slug, static function () use ($slug, $actorLabel, $resetTestData, $expectedInstanceId, $expectedOwnerUserId): TenantConfig {
            $bundle = self::loadMutableTenantBundle($slug);
            $tenant = $bundle['tenant'];
            $raw = $bundle['raw'];
            $secrets = $bundle['secrets'];
            $dir = $bundle['dir'];

            self::assertTenantOwnershipMatch($tenant, $expectedInstanceId, $expectedOwnerUserId);

            if ($tenant->isDemo) {
                throw new ElectionRuleException('The bundled Presentation Demo cannot be permanently finalized.');
            }
            if ($tenant->isDesignFinalized()) {
                throw new ElectionRuleException('Portal design is already finalized and baked in stone.');
            }
            if ($tenant->hasAmbiguousCandidateNames()) {
                throw new ElectionRuleException(
                    'Cannot confirm design while a position contains duplicate candidate display names. Please reconcile candidate names before finalizing.'
                );
            }
            if (!$tenant->hasPopulatedCandidates()) {
                throw new ElectionRuleException(
                    'Cannot confirm design and bake the portal in stone while positions have no candidates yet ('
                    . implode(', ', $tenant->positionsPendingCandidates())
                    . '). Complete the Nominations Process at /' . $tenant->tenantId . '/nominations first.'
                );
            }

            $pdo = Database::forTenant($tenant);
            // Re-verify all nomination-backed candidates still have an accepted decision with valid backing nomination(s)
            if (!empty($tenant->modules['nominations'])) {
                $staleNominees = [];
                $decStmt = $pdo->prepare("
                    SELECT d.status,
                           (SELECT COUNT(*) FROM nominations n
                            WHERE n.position_id = d.position_id
                              AND n.nominee_voter_id = d.nominee_voter_id
                              AND (n.nominator_voter_id = 0 OR EXISTS (SELECT 1 FROM voters nv WHERE nv.id = n.nominator_voter_id AND nv.voting_eligible = 1))
                           ) AS valid_noms
                    FROM nomination_decisions d
                    INNER JOIN voters v ON v.id = d.nominee_voter_id AND v.voting_eligible = 1
                    WHERE d.position_id = :pos AND d.nominee_voter_id = :vid
                    LIMIT 1
                ");
                $hashStmt = $pdo->prepare('SELECT id FROM voters WHERE LOWER(token_hash) = :h AND voting_eligible = 1 LIMIT 1');
                foreach ($tenant->positions as $pos) {
                    $posId = (string)$pos['id'];
                    foreach ($pos['candidates'] as $cand) {
                        $cVid = isset($cand['voter_id']) && is_numeric($cand['voter_id']) ? (int)$cand['voter_id'] : 0;
                        $cHash = strtolower(trim((string)($cand['voter_token_hash'] ?? '')));
                        if ($cVid <= 0 && $cHash !== '') {
                            $hashStmt->execute([':h' => $cHash]);
                            $cVid = (int)($hashStmt->fetchColumn() ?: 0);
                        }
                        if ($cVid <= 0 && $cHash === '') {
                            continue; // Purely manual non-nomination candidate
                        }
                        if ($cVid <= 0) {
                            $staleNominees[] = (string)$cand['name'] . ' (' . (string)$pos['title'] . ')';
                            continue;
                        }
                        $decStmt->execute([':pos' => $posId, ':vid' => $cVid]);
                        $decRow = $decStmt->fetch(\PDO::FETCH_ASSOC);
                        if (!$decRow || (string)$decRow['status'] !== 'accepted' || (int)$decRow['valid_noms'] < 1) {
                            $staleNominees[] = (string)$cand['name'] . ' (' . (string)$pos['title'] . ')';
                        }
                    }
                }
                if (!empty($staleNominees)) {
                    throw new ElectionRuleException(
                        'Cannot confirm design because published candidate(s) no longer have an active accepted nomination: '
                        . implode(', ', $staleNominees)
                        . '. Re-publish the nominations list before finalizing.'
                    );
                }
            }

            $engine = new VoteEngine($tenant, $pdo);
            if ($engine->isPollsFormallyClosed()) {
                throw new ElectionRuleException('Cannot finalize design after polls have formally closed.');
            }
            if ($resetTestData) {
                if (!$tenant->isSandbox() && $engine->hasOfficialBallots()) {
                    throw new ElectionRuleException('Cannot clear ballot data during finalization because official ballots have already been cast.');
                }
                $engine->resetElectionState(true, true);
            }

            $design = is_array($raw['design'] ?? null) ? $raw['design'] : [];
            $design['status'] = 'finalized';
            $design['finalizedAt'] = date('c');
            $design['finalizedBy'] = mb_substr(trim($actorLabel) ?: 'Administrator', 0, 120);
            $raw['design'] = $design;

            $validated = TenantConfig::fromArray($raw, $secrets, $dir, '/' . $slug, true);
            self::writeJsonAtomic($dir . '/config.json', $raw);

            try {
                $stmt = $pdo->prepare('INSERT INTO audit_log (action, details, created_at) VALUES (:action, :details, :at)');
                $stmt->execute([
                    ':action'  => 'DESIGN_FINALIZED',
                    ':details' => json_encode([
                        'finalized_by'    => $design['finalizedBy'],
                        'finalized_at'    => $design['finalizedAt'],
                        'reset_test_data' => $resetTestData,
                    ]),
                    ':at'      => date('Y-m-d H:i:s'),
                ]);
            } catch (\Throwable $ignored) {
            }

            Database::resetConnections();
            return $validated;
        });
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
     * Purge a tenant directory completely (for post-election 30-day Kenya DPA data minimization),
     * retire pending payment submissions, remove unapproved receipt files on disk, and return
     * a structured copy-custody completion inventory (#227 M-05).
     *
     * @param callable|null $unlinkFn Optional deterministic unlink callback for testing (`fn(string $path): bool`)
     * @return array{purged: bool, slug: string, retired_pending_count: int, receipts_removed: int, receipts_failed: array<int, string>, approved_retained_count: int, approved_receipts_retained: int, offline_custody_note: string}
     */
    public static function purgeTenantWithSummary(
        string $slug,
        ?string $expectedInstanceId = null,
        ?callable $unlinkFn = null
    ): array {
        $slug = strtolower(trim($slug));
        $offlineNote = 'Any previously downloaded CSV dispatch packs, PDF reports, or standalone ZIP exports remain under the organization controller\'s offline custody.';
        return self::withTenantLock($slug, static function () use ($slug, $expectedInstanceId, $unlinkFn, $offlineNote): array {
            if (!self::tenantExists($slug)) {
                return [
                    'purged'                     => false,
                    'slug'                       => $slug,
                    'retired_pending_count'      => 0,
                    'receipts_removed'           => 0,
                    'receipts_failed'            => [],
                    'approved_retained_count'    => 0,
                    'approved_receipts_retained' => 0,
                    'offline_custody_note'       => $offlineNote,
                ];
            }
            if ($expectedInstanceId !== null && $expectedInstanceId !== '') {
                $live = self::loadTenant($slug);
                if ($live === null || $live->instanceId === '' || !hash_equals($expectedInstanceId, $live->instanceId)) {
                    return [
                        'purged'                     => false,
                        'slug'                       => $slug,
                        'retired_pending_count'      => 0,
                        'receipts_removed'           => 0,
                        'receipts_failed'            => [],
                        'approved_retained_count'    => 0,
                        'approved_receipts_retained' => 0,
                        'offline_custody_note'       => $offlineNote,
                    ];
                }
            }
            // Canonical lock hierarchy: tenant flock held; retire pending payments & prune unapproved receipts before deleting tenant files
            $paySummary = PlatformAuth::retireAndPrunePaymentsForTenant($slug, 'Organization purged', $unlinkFn);
            Database::resetConnections();
            $dir = self::tenantDir($slug);
            self::recursiveDelete($dir);
            clearstatcache(true, $dir);
            return [
                'purged'                     => !is_dir($dir),
                'slug'                       => $slug,
                'retired_pending_count'      => (int)$paySummary['retired_pending_count'],
                'unapproved_minimized_count' => (int)($paySummary['unapproved_minimized_count'] ?? 0),
                'receipts_removed'           => (int)$paySummary['receipts_removed'],
                'receipts_failed'            => is_array($paySummary['receipts_failed']) ? $paySummary['receipts_failed'] : [],
                'approved_retained_count'    => (int)$paySummary['approved_retained_count'],
                'approved_receipts_retained' => (int)$paySummary['approved_receipts_retained'],
                'offline_custody_note'       => $offlineNote,
            ];
        });
    }

    /**
     * Purge a tenant directory completely (for post-election 30-day Kenya DPA data minimization)
     * and retire any pending payment submissions tied to that slug so they can never affect a replacement tenant.
     */
    public static function purgeTenant(string $slug, ?string $expectedInstanceId = null): bool {
        $summary = self::purgeTenantWithSummary($slug, $expectedInstanceId);
        return !empty($summary['purged']);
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
    public static function buildStandaloneExportZip(
        string $slug,
        bool $allowSandbox = false,
        ?string $expectedInstanceId = null,
        ?int $expectedOwnerUserId = null
    ): string {
        $slug = strtolower(trim($slug));
        return self::withTenantLock($slug, static function () use ($slug, $allowSandbox, $expectedInstanceId, $expectedOwnerUserId): string {
            $tenant = self::loadTenant($slug);
            if ($tenant === null || $tenant->isDemo) {
                throw new InvalidArgumentException('Export is available only for instantiated organization tenants.');
            }
            if ($expectedInstanceId !== null && $expectedInstanceId !== '' && !hash_equals($expectedInstanceId, $tenant->instanceId)) {
                throw new InvalidArgumentException('Organization instance changed before export completed. Please refresh and try again.');
            }
            if ($expectedOwnerUserId !== null && ($tenant->ownerUserId === null || $tenant->ownerUserId !== $expectedOwnerUserId)) {
                throw new \RuntimeException('Access denied for exporting that organization.');
            }
            if ($tenant->isSandbox() && !$allowSandbox) {
                throw new InvalidArgumentException('Standalone deployment export is locked until payment is verified and the organization is activated.');
            }
            if (!class_exists(ZipArchive::class)) {
                throw new RuntimeException('PHP ZipArchive extension is required for standalone ZIP exports.');
            }

            $tmpZip = tempnam(sys_get_temp_dir(), 'ee_export_');
            if ($tmpZip === false) {
                throw new RuntimeException('Unable to allocate temporary file for standalone export.');
            }
            $zip = new ZipArchive();
            if ($zip->open($tmpZip, ZipArchive::CREATE | ZipArchive::OVERWRITE) !== true) {
                @unlink($tmpZip);
                throw new RuntimeException('Unable to create standalone export archive.');
            }

            try {
                $dir = $tenant->tenantDir;
                // Export a portable config.json: strip volatile auto-increment voter_id (keeping portable voter_token_hash)
                // so reseeding a fresh standalone database can never shift voter_id references onto the wrong candidate.
                $rawCfg = json_decode((string)file_get_contents($dir . '/config.json'), true);
                if (!is_array($rawCfg)) {
                    throw new RuntimeException('Failed to parse config.json for export archive.');
                }
                if (is_array($rawCfg['positions'] ?? null)) {
                    $needsVoterHashLookup = false;
                    foreach ($rawCfg['positions'] as $pScan) {
                        if (!is_array($pScan) || !is_array($pScan['candidates'] ?? null)) {
                            continue;
                        }
                        foreach ($pScan['candidates'] as $cScan) {
                            if (is_array($cScan) && !empty($cScan['voter_id']) && empty($cScan['voter_token_hash'])) {
                                $needsVoterHashLookup = true;
                                break 2;
                            }
                        }
                    }
                    $hashByVoterId = [];
                    if ($needsVoterHashLookup) {
                        try {
                            $pdoExp = Database::forTenant($tenant);
                            foreach ($pdoExp->query('SELECT id, token_hash FROM voters')->fetchAll(\PDO::FETCH_ASSOC) as $vr) {
                                $hashByVoterId[(int)$vr['id']] = strtolower((string)$vr['token_hash']);
                            }
                        } catch (\Throwable $dbErr) {
                            throw new RuntimeException(
                                'Failed to resolve candidate voter associations from tenant database for portable export: ' . $dbErr->getMessage(),
                                0,
                                $dbErr
                            );
                        }
                    }
                    foreach ($rawCfg['positions'] as &$pExp) {
                        if (!is_array($pExp) || !is_array($pExp['candidates'] ?? null)) {
                            continue;
                        }
                        foreach ($pExp['candidates'] as &$cExp) {
                            if (!is_array($cExp)) {
                                continue;
                            }
                            $cVid = isset($cExp['voter_id']) && is_numeric($cExp['voter_id']) ? (int)$cExp['voter_id'] : 0;
                            if ($cVid > 0 && empty($cExp['voter_token_hash'])) {
                                if (!isset($hashByVoterId[$cVid])) {
                                    throw new RuntimeException(
                                        "Cannot export portable config: candidate '{$cExp['name']}' references voter_id {$cVid} which could not be resolved to a portable token hash."
                                    );
                                }
                                $cExp['voter_token_hash'] = $hashByVoterId[$cVid];
                            }
                            unset($cExp['voter_id']);
                        }
                        unset($cExp);
                    }
                    unset($pExp);
                }
                $portableCfgJson = json_encode($rawCfg, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES | JSON_THROW_ON_ERROR) . "\n";
                if (!$zip->addFromString("tenants/{$slug}/config.json", $portableCfgJson)) {
                    throw new RuntimeException('Failed to add config.json to export archive.');
                }
                if (is_file($dir . '/seed_voters.json') && !$zip->addFile($dir . '/seed_voters.json', "tenants/{$slug}/seed_voters.json")) {
                    throw new RuntimeException('Failed to add seed_voters.json to export archive.');
                }

                $secretsTemplate = "<?php\n// Place this file at tenants/{$slug}/secrets.php (never commit to git)\nreturn " . var_export([
                    'APP_SECRET'         => $tenant->appSecret,
                    'REGISTRAR_PIN_HASH' => $tenant->registrarPinHash,
                    'DB_TYPE'            => 'sqlite',
                    'SQLITE_PATH'        => "__DIR__ . '/election.sqlite'",
                ], true) . ";\n";
                $secretsTemplate = str_replace("'__DIR__ . \\'/election.sqlite\\''", "__DIR__ . '/election.sqlite'", $secretsTemplate);
                if (!$zip->addFromString("tenants/{$slug}/secrets.php", $secretsTemplate)) {
                    throw new RuntimeException('Failed to write secrets template to export archive.');
                }

                $envSnippet = "# Single-tenant dedicated domain deployment (.env / ../elections_secrets.php)\n"
                    . "APP_ENV=production\n"
                    . "SINGLE_TENANT_SLUG={$slug}\n"
                    . "APP_CANONICAL_ORIGIN=https://vote.your-organization.org\n";
                if (!$zip->addFromString('elections_secrets.example.php', "<?php\nreturn [\n    'APP_ENV' => 'production',\n    'SINGLE_TENANT_SLUG' => '{$slug}',\n    'APP_CANONICAL_ORIGIN' => 'https://vote.your-organization.org', // REQUIRED: set to your dedicated HTTPS domain\n    'PLATFORM_ADMIN_HASH' => '', // Generate with password_hash()\n];\n")) {
                    throw new RuntimeException('Failed to write example secrets file to export archive.');
                }
                if (!$zip->addFromString('README-DEPLOY.txt', "Standalone Deployment Pack for {$tenant->orgName} ({$slug})\n\n1. Deploy the Societies Elections codebase to your PHP 8.2+ web root (e.g. html/).\n2. Copy tenants/{$slug}/ from this archive into your outside-webroot tenants directory (by default ../tenants/{$slug}/ when the app lives under html/, or the path set in EE_TENANTS_DIR).\n3. Configure ../elections_secrets.php with SINGLE_TENANT_SLUG='{$slug}' AND APP_CANONICAL_ORIGIN='https://your-dedicated-domain' (APP_CANONICAL_ORIGIN takes top precedence over APP_URL) so all voting links point to your own domain.\n4. Run `php scripts/init_tenant_db.php {$slug}` once on the target host to initialize election.sqlite and seed voters (normal web requests fail closed if election.sqlite is missing).\n5. Verify /api/health returns HTTP 200 with storage_isolated=true.\n" . $envSnippet)) {
                    throw new RuntimeException('Failed to write README to export archive.');
                }

                $uploadsDir = $dir . '/uploads';
                if (is_dir($uploadsDir)) {
                    $files = scandir($uploadsDir) ?: [];
                    foreach ($files as $f) {
                        if ($f === '.' || $f === '..') {
                            continue;
                        }
                        $full = $uploadsDir . '/' . $f;
                        if (is_file($full) && !$zip->addFile($full, "tenants/{$slug}/uploads/{$f}")) {
                            throw new RuntimeException("Failed to add upload '{$f}' to export archive.");
                        }
                    }
                }

                if (!$zip->close()) {
                    throw new RuntimeException('Failed to finalize standalone export ZIP archive.');
                }
                return $tmpZip;
            } catch (\Throwable $e) {
                @$zip->close();
                @unlink($tmpZip);
                throw $e;
            }
        });
    }
}
