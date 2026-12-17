<?php
namespace ElectionEngine;

use InvalidArgumentException;
use RuntimeException;
use PDO;

/**
 * Manages Client Organizer accounts, admin approval workflow, anti-spam self-registration,
 * and Proof-of-Payment submissions for unlocking organizations from Sandbox to Live.
 */
class PlatformAuth {
    public const CURRENT_PRIVACY_POLICY_VERSION = '2026-12-16-dpa-v1';
    public const CURRENT_DPA_TERMS_VERSION = '2026-12-17-dpa-terms-v1';

    private static function pdo(): PDO {
        return Database::forPlatform();
    }

    public static function normalizeEmail(string $email): string {
        return strtolower(trim($email));
    }

    public static function createUser(
        string $email,
        string $fullName,
        string $orgHint,
        string $password,
        string $createdBy = 'admin',
        bool $autoApprove = true,
        string $policyVersion = '',
        ?string $consentAcceptedAt = null,
        string $dpaTermsVersion = '',
        ?string $dpaTermsAcceptedAt = null
    ): array {
        $email = self::normalizeEmail($email);
        $fullName = trim($fullName);
        $orgHint = trim($orgHint);

        if (!filter_var($email, FILTER_VALIDATE_EMAIL)) {
            throw new InvalidArgumentException('Please enter a valid email address.');
        }
        if (mb_strlen($fullName) < 2 || mb_strlen($fullName) > 120) {
            throw new InvalidArgumentException('Full name must be between 2 and 120 characters.');
        }
        if (strlen($password) < 8) {
            throw new InvalidArgumentException('Password must be at least 8 characters long.');
        }

        $pdo = self::pdo();
        $exists = $pdo->prepare('SELECT id FROM platform_users WHERE email = :email LIMIT 1');
        $exists->execute([':email' => $email]);
        if ($exists->fetchColumn()) {
            throw new InvalidArgumentException('An account with that email address already exists.');
        }

        $now = date('Y-m-d H:i:s');
        $status = $autoApprove ? 'approved' : 'pending';
        $hash = password_hash($password, PASSWORD_DEFAULT);
        $effPolicyVersion = trim($policyVersion);
        $effConsentAt = $consentAcceptedAt;
        if ($effPolicyVersion !== '' && $effConsentAt === null) {
            $effConsentAt = $now;
        }
        $effTermsVersion = trim($dpaTermsVersion);
        $effTermsAt = $dpaTermsAcceptedAt;
        if ($effTermsVersion !== '' && $effTermsAt === null) {
            $effTermsAt = $now;
        }

        $stmt = $pdo->prepare('
            INSERT INTO platform_users (email, full_name, organization_hint, password_hash, role, status, created_by, created_at, approved_at, policy_version, consent_accepted_at, dpa_terms_version, dpa_terms_accepted_at)
            VALUES (:email, :name, :org, :hash, :role, :status, :created_by, :created_at, :approved_at, :policy_ver, :consent_at, :terms_ver, :terms_at)
        ');
        $stmt->execute([
            ':email'       => $email,
            ':name'        => $fullName,
            ':org'         => mb_substr($orgHint, 0, 120),
            ':hash'        => $hash,
            ':role'        => 'client',
            ':status'      => $status,
            ':created_by'  => $createdBy === 'admin' ? 'admin' : 'self',
            ':created_at'  => $now,
            ':approved_at' => $autoApprove ? $now : null,
            ':policy_ver'  => mb_substr($effPolicyVersion, 0, 64),
            ':consent_at'  => $effConsentAt,
            ':terms_ver'   => mb_substr($effTermsVersion, 0, 64),
            ':terms_at'    => $effTermsAt,
        ]);

        return self::getUserById((int)$pdo->lastInsertId()) ?? [];
    }

    public static function getUserById(int $id): ?array {
        $stmt = self::pdo()->prepare('SELECT id, email, full_name, organization_hint, role, status, created_by, created_at, approved_at, session_version, policy_version, consent_accepted_at, dpa_terms_version, dpa_terms_accepted_at FROM platform_users WHERE id = :id LIMIT 1');
        $stmt->execute([':id' => $id]);
        $row = $stmt->fetch(PDO::FETCH_ASSOC);
        return $row ?: null;
    }

    public static function listUsers(): array {
        return self::pdo()->query('
            SELECT id, email, full_name, organization_hint, role, status, created_by, created_at, approved_at, session_version, policy_version, consent_accepted_at, dpa_terms_version, dpa_terms_accepted_at
            FROM platform_users
            ORDER BY CASE status WHEN \'pending\' THEN 0 WHEN \'approved\' THEN 1 ELSE 2 END, id DESC
        ')->fetchAll(PDO::FETCH_ASSOC);
    }

    public static function authenticateClient(string $email, string $password): array {
        $email = self::normalizeEmail($email);
        if ($email === '' || $password === '') {
            return ['ok' => false, 'reason' => 'invalid'];
        }
        $stmt = self::pdo()->prepare('SELECT * FROM platform_users WHERE email = :email LIMIT 1');
        $stmt->execute([':email' => $email]);
        $row = $stmt->fetch(PDO::FETCH_ASSOC);
        if (!$row || !password_verify($password, (string)$row['password_hash'])) {
            return ['ok' => false, 'reason' => 'invalid'];
        }
        $status = (string)$row['status'];
        if ($status === 'pending') {
            return ['ok' => false, 'reason' => 'pending'];
        }
        if ($status !== 'approved') {
            return ['ok' => false, 'reason' => 'suspended'];
        }
        unset($row['password_hash']);
        return ['ok' => true, 'user' => $row];
    }

    public static function setUserStatus(int $userId, string $status): bool {
        if (!in_array($status, ['approved', 'pending', 'suspended'], true)) {
            throw new InvalidArgumentException('Invalid user status.');
        }
        $now = date('Y-m-d H:i:s');
        $stmt = self::pdo()->prepare('
            UPDATE platform_users
            SET status = :status,
                approved_at = CASE WHEN :status2 = \'approved\' THEN :now ELSE approved_at END,
                session_version = CASE WHEN :status3 = \'suspended\' THEN session_version + 1 ELSE session_version END
            WHERE id = :id
        ');
        $stmt->execute([':status' => $status, ':status2' => $status, ':status3' => $status, ':now' => $now, ':id' => $userId]);
        return $stmt->rowCount() === 1;
    }

    public static function resetUserPassword(int $userId, string $newPassword): bool {
        if (strlen($newPassword) < 8) {
            throw new InvalidArgumentException('New password must be at least 8 characters long.');
        }
        $hash = password_hash($newPassword, PASSWORD_DEFAULT);
        $stmt = self::pdo()->prepare('UPDATE platform_users SET password_hash = :hash, session_version = session_version + 1 WHERE id = :id');
        $stmt->execute([':hash' => $hash, ':id' => $userId]);
        return $stmt->rowCount() === 1;
    }

    // ---- 7-Layer Anti-Spam Gate for Public Self-Registration ----

    public static function mintRegistrationTrap(): array {
        $ts = time();
        $nonce = bin2hex(random_bytes(12));
        $payload = $ts . '.' . $nonce;
        $sig = hash_hmac('sha256', 'reg_trap:' . $payload, EE_PLATFORM_SECRET);
        return [
            'trap'  => $payload . '.' . $sig,
            'human' => hash_hmac('sha256', 'reg_human:' . $nonce, EE_PLATFORM_SECRET),
        ];
    }

    /**
     * Validate public self-registration against honeypot, signed >=4s time-trap, replay lock,
     * JS interaction proof, and content heuristics. Returns null if clean, or error reason string.
     */
    public static function verifyRegistrationAntiSpam(array $post, string $clientIp, bool $enforceMinDelay = true): ?string {
        // 1. Disguised text honeypot
        $honeypot = trim((string)($post['website'] ?? ''));
        if ($honeypot !== '') {
            return 'spam_honeypot';
        }

        // 2. Signed timestamp time-trap + single-use replay lock
        $trap = trim((string)($post['reg_trap'] ?? ''));
        $parts = explode('.', $trap);
        if (count($parts) !== 3) {
            return 'Please refresh the page and submit the registration form again.';
        }
        [$tsRaw, $nonce, $sig] = $parts;
        $ts = (int)$tsRaw;
        $expectedSig = hash_hmac('sha256', 'reg_trap:' . $tsRaw . '.' . $nonce, EE_PLATFORM_SECRET);
        if (!preg_match('/^[0-9a-f]{24}$/', $nonce) || !hash_equals($expectedSig, $sig)) {
            return 'Registration form token expired. Please refresh and try again.';
        }
        $age = time() - $ts;
        if (($enforceMinDelay && $age < 4) || $age > 7200) {
            return 'Please take a moment to review your details before submitting.';
        }

        // 3. Client-side JS human interaction token
        $humanToken = trim((string)($post['reg_human'] ?? ''));
        $expectedHuman = hash_hmac('sha256', 'reg_human:' . $nonce, EE_PLATFORM_SECRET);
        if ($humanToken === '' || !hash_equals($expectedHuman, $humanToken)) {
            return 'Browser verification failed. Please enable JavaScript and try again.';
        }

        // 4. Heuristic content filter (no URLs, no ALL-CAPS shouting, no single-word CamelCase bots)
        $name = trim((string)($post['reg_name'] ?? ''));
        $org = trim((string)($post['reg_org'] ?? ''));
        if (preg_match('#https?://|www\.|telegra\.ph|t\.me|bit\.ly|\.(ru|xyz|top|click)\b#i', $name . ' ' . $org)) {
            return 'URLs or links are not permitted in name or organization fields.';
        }
        $letters = preg_replace('/[^A-Za-z]/', '', $name);
        if (strlen($letters) >= 15) {
            $upper = strlen(preg_replace('/[^A-Z]/', '', $letters));
            if (($upper / strlen($letters)) > 0.6) {
                return 'Please enter your name using normal capitalization.';
            }
        }
        if (preg_match('/^[A-Z][a-z]+[A-Z][a-z]+$/', $name)) {
            return 'Please enter your full name separated by a space.';
        }

        // 5 & 6. Atomic single-transaction nonce replay lock + multi-tier registration rate-limit reservation (#223 M-01)
        // Checking form_nonces FIRST ensures replayed tokens never consume IP or global rate-limit quota,
        // and rolling back on rate-limit denial ensures unused nonces are never burned.
        $slotErr = self::reserveRegistrationNonceAndRateLimits($nonce, $clientIp);
        if ($slotErr !== null) {
            return $slotErr;
        }

        return null;
    }

    /**
     * Atomically enforce single-use nonce replay lock AND per-IP 15m (<=2), per-IP 24h (<=5),
     * and global 1h (<=15) registration limits inside a single BEGIN IMMEDIATE transaction (#223 M-01).
     * Returns null on success or a user-facing rejection message on denial.
     */
    private static function reserveRegistrationNonceAndRateLimits(string $nonce, string $clientIp): ?string {
        $pdo = self::pdo();
        $now = time();
        $nonceHash = hash('sha256', $nonce);
        $clientKey = hash_hmac('sha256', 'self_register:' . $clientIp, EE_PLATFORM_SECRET);
        $pdo->exec('BEGIN IMMEDIATE');
        try {
            $pdo->prepare('DELETE FROM form_nonces WHERE used_at < :old')
                ->execute([':old' => $now - 86400]);

            $nonceStmt = $pdo->prepare('SELECT 1 FROM form_nonces WHERE nonce_hash = :h LIMIT 1');
            $nonceStmt->execute([':h' => $nonceHash]);
            if ($nonceStmt->fetchColumn() !== false) {
                $pdo->exec('ROLLBACK');
                return 'This registration form has already been submitted. Please refresh to submit another.';
            }

            $pdo->prepare("DELETE FROM auth_attempts WHERE scope = 'self_register' AND attempted_at < :cutoff")
                ->execute([':cutoff' => $now - 86400]);

            $stmt15 = $pdo->prepare("SELECT COUNT(*) FROM auth_attempts WHERE scope = 'self_register' AND client_key = :ck AND attempted_at >= :since");
            $stmt15->execute([':ck' => $clientKey, ':since' => $now - 900]);
            if ((int)$stmt15->fetchColumn() >= 2) {
                $pdo->exec('ROLLBACK');
                return 'Too many registration requests right now. Please wait before trying again.';
            }

            $stmt24 = $pdo->prepare("SELECT COUNT(*) FROM auth_attempts WHERE scope = 'self_register' AND client_key = :ck AND attempted_at >= :since");
            $stmt24->execute([':ck' => $clientKey, ':since' => $now - 86400]);
            if ((int)$stmt24->fetchColumn() >= 5) {
                $pdo->exec('ROLLBACK');
                return 'Too many registration requests right now. Please wait before trying again.';
            }

            $stmtGlobal = $pdo->prepare("SELECT COUNT(*) FROM auth_attempts WHERE scope = 'self_register' AND attempted_at >= :since");
            $stmtGlobal->execute([':since' => $now - 3600]);
            if ((int)$stmtGlobal->fetchColumn() >= 15) {
                $pdo->exec('ROLLBACK');
                return 'Too many registration requests right now. Please wait before trying again.';
            }

            $pdo->prepare('INSERT INTO form_nonces (nonce_hash, used_at) VALUES (:h, :at)')
                ->execute([':h' => $nonceHash, ':at' => $now]);

            $pdo->prepare("INSERT INTO auth_attempts (scope, client_key, attempted_at) VALUES ('self_register', :ck, :at)")
                ->execute([':ck' => $clientKey, ':at' => $now]);

            $pdo->exec('COMMIT');
            return null;
        } catch (\Throwable $e) {
            @$pdo->exec('ROLLBACK');
            return 'Unable to verify registration request right now. Please refresh and try again.';
        }
    }

    /**
     * Validate pixel dimensions and decoded memory budget before handing an image to GD.
     *
     * @return array{width: int, height: int, type: int}
     */
    public static function validateImageDimensions(string $tmpPath, int $maxDimension = 6000, int $maxPixels = 24000000): array {
        $info = @getimagesize($tmpPath);
        if (!is_array($info) || empty($info[0]) || empty($info[1])) {
            throw new InvalidArgumentException('Uploaded image header is invalid or corrupted.');
        }
        $w = (int)$info[0];
        $h = (int)$info[1];
        $type = (int)($info[2] ?? 0);
        if (!in_array($type, [IMAGETYPE_PNG, IMAGETYPE_JPEG, IMAGETYPE_WEBP], true)) {
            throw new InvalidArgumentException('Unsupported image format. Only PNG, JPEG, and WebP are allowed.');
        }
        if ($w < 1 || $h < 1 || $w > $maxDimension || $h > $maxDimension || ($w * $h) > $maxPixels) {
            throw new InvalidArgumentException(sprintf(
                'Image dimensions (%dx%d) exceed the maximum allowed limit (%dx%d / %d MP).',
                $w,
                $h,
                $maxDimension,
                $maxDimension,
                (int)round($maxPixels / 1000000)
            ));
        }
        return ['width' => $w, 'height' => $h, 'type' => $type];
    }

    /**
     * Decode PDF #XX hex-escaped name tokens (e.g. /J#61vaScript -> /JavaScript) for directive inspection.
     */
    private static function decodePdfHexNames(string $chunk): string {
        return (string)preg_replace_callback('/#([0-9A-Fa-f]{2})/', static function (array $m): string {
            $byte = hexdec($m[1]);
            return ($byte >= 0x20 && $byte <= 0x7E) ? chr($byte) : $m[0];
        }, $chunk);
    }

    /**
     * Structural and deep active-content validation for uploaded PDF documents.
     * Inspects both raw bytes (including #XX hex-escaped names) and boundedly decompressed
     * /FlateDecode object streams to block scriptable or auto-executing PDF directives.
     */
    public static function validateSafePdfFile(string $tmpPath, int $maxBytes = 10485760): void {
        if (!is_file($tmpPath) || !is_readable($tmpPath)) {
            throw new InvalidArgumentException('Uploaded PDF file could not be read.');
        }
        $size = (int)filesize($tmpPath);
        if ($size < 32 || $size > $maxBytes) {
            throw new InvalidArgumentException('Uploaded PDF size is outside allowed bounds.');
        }
        $bytes = file_get_contents($tmpPath);
        if (!is_string($bytes) || !preg_match('/^%PDF-[12]\.\d/s', $bytes)) {
            throw new InvalidArgumentException('Invalid PDF header.');
        }
        $tail = substr($bytes, -2048);
        if (!str_contains($tail, '%%EOF') || (!str_contains($bytes, '/Root') && !str_contains($bytes, 'xref'))) {
            throw new InvalidArgumentException('PDF structure appears incomplete or malformed.');
        }
        $forbiddenRe = '/\/(?:JavaScript|JS|OpenAction|Launch|AA|RichMedia|EmbeddedFile|XFA|SubmitForm|ImportData|GoToR|GoToE)\b/i';
        $decodedRaw = self::decodePdfHexNames($bytes);
        if (preg_match($forbiddenRe, $bytes) || preg_match($forbiddenRe, $decodedRaw)) {
            throw new InvalidArgumentException('PDF contains active scripts or embedded actions which are not permitted.');
        }

        // Boundedly inspect PDF streams using token-aware scanning (ignoring `%` comments and literal/hex strings),
        // indirect-object dictionary lexing & strict /Length resolution; fail closed on non-object streams,
        // unresolved indirect /Length, zero-byte Flate, or unreadable compressed streams.
        $maxInflatedTotal = 20 * 1024 * 1024;
        $inflatedTotal = 0;
        $offset = 0;
        $len = strlen($bytes);
        $allowedImageFilters = ['DCTDecode', 'JPXDecode', 'CCITTFaxDecode', 'JBIG2Decode'];
        while ($offset < $len && ($foundStream = self::findNextPdfStreamKeyword($bytes, $offset)) !== null) {
            [$streamKeywordPos, $streamStart] = $foundStream;

            // Locate the enclosing indirect object header `N M obj` preceding `stream` (stripping `%` comments)
            $winStart = max(0, $streamKeywordPos - 65536);
            $window = substr($bytes, $winStart, $streamKeywordPos - $winStart);
            $windowNoComments = self::stripPdfCommentsPreservingOffsets($window);
            if (!preg_match_all('/(?<![0-9A-Za-z_])\d+\s+\d+\s+obj(?![0-9A-Za-z_])/s', $windowNoComments, $objMatches, PREG_OFFSET_CAPTURE) || empty($objMatches[0])) {
                throw new InvalidArgumentException('PDF contains a stream outside a valid indirect object.');
            }
            $lastObj = end($objMatches[0]);
            $cursor = $lastObj[1] + strlen($lastObj[0]);
            $wLen = strlen($window);

            // Skip whitespace & PDF `%` comments between `obj` and `<<`
            while ($cursor < $wLen) {
                $ch = $window[$cursor];
                if ($ch === '%') {
                    $nl = strcspn($window, "\r\n", $cursor);
                    $cursor += $nl;
                } elseif (str_contains(" \t\r\n\x0C\x00", $ch)) {
                    $cursor++;
                } else {
                    break;
                }
            }
            if ($cursor + 1 >= $wLen || $window[$cursor] !== '<' || $window[$cursor + 1] !== '<') {
                throw new InvalidArgumentException('PDF stream indirect object is missing an enclosing dictionary.');
            }

            // Lex forward across the dictionary, ignoring literal strings `(...)`, hex strings `<...>`, and `%` comments,
            // capturing only depth-1 top-level dictionary tokens so nested sub-dictionaries cannot spoof /Length or /Filter.
            $depth = 0;
            $topDictRaw = '';
            $dictClosed = false;
            while ($cursor < $wLen) {
                $ch = $window[$cursor];
                if ($ch === '%') {
                    $cursor += strcspn($window, "\r\n", $cursor);
                    continue;
                }
                if ($ch === '(') {
                    // PDF literal string with balanced parentheses & backslash escapes
                    $pDepth = 1;
                    $cursor++;
                    while ($cursor < $wLen && $pDepth > 0) {
                        $sc = $window[$cursor];
                        if ($sc === '\\') {
                            $cursor += 2;
                            continue;
                        }
                        if ($sc === '(') {
                            $pDepth++;
                        } elseif ($sc === ')') {
                            $pDepth--;
                        }
                        $cursor++;
                    }
                    if ($pDepth !== 0) {
                        throw new InvalidArgumentException('PDF stream dictionary contains an unterminated literal string.');
                    }
                    if ($depth === 1) {
                        $topDictRaw .= ' ';
                    }
                    continue;
                }
                if ($ch === '<' && ($cursor + 1) < $wLen && $window[$cursor + 1] === '<') {
                    $depth++;
                    $cursor += 2;
                    if ($depth === 2) {
                        $topDictRaw .= ' ';
                    }
                    continue;
                }
                if ($ch === '>' && ($cursor + 1) < $wLen && $window[$cursor + 1] === '>') {
                    $depth--;
                    $cursor += 2;
                    if ($depth === 0) {
                        $dictClosed = true;
                        break;
                    }
                    if ($depth < 0) {
                        throw new InvalidArgumentException('PDF stream dictionary has unbalanced delimiters.');
                    }
                    continue;
                }
                if ($ch === '<') {
                    // Hex string `<...>`
                    $closeHex = strpos($window, '>', $cursor + 1);
                    if ($closeHex === false) {
                        throw new InvalidArgumentException('PDF stream dictionary contains an unterminated hex string.');
                    }
                    $cursor = $closeHex + 1;
                    if ($depth === 1) {
                        $topDictRaw .= ' ';
                    }
                    continue;
                }
                if ($depth === 1) {
                    $topDictRaw .= $ch;
                }
                $cursor++;
            }
            if (!$dictClosed) {
                throw new InvalidArgumentException('PDF stream dictionary is unbalanced or unterminated.');
            }
            // Only whitespace and comments may appear between closing `>>` and `stream`
            while ($cursor < $wLen) {
                $ch = $window[$cursor];
                if ($ch === '%') {
                    $cursor += strcspn($window, "\r\n", $cursor);
                } elseif (str_contains(" \t\r\n\x0C\x00", $ch)) {
                    $cursor++;
                } else {
                    throw new InvalidArgumentException('PDF contains unexpected tokens between stream dictionary and stream keyword.');
                }
            }

            $topDict = self::decodePdfHexNames($topDictRaw);

            // Strictly resolve stream /Length (fail closed on missing or unresolved indirect /Length)
            $declaredLen = null;
            if (preg_match('/\/Length\s+(\d+)\s+(\d+)\s+R\b/', $topDict, $mRef)) {
                $objPattern = '/(?<![0-9A-Za-z_])' . preg_quote($mRef[1], '/') . '\s+' . preg_quote($mRef[2], '/') . '\s+obj\s+(\d+)\s+endobj(?![0-9A-Za-z_])/s';
                if (preg_match($objPattern, $bytes, $mObjLen)) {
                    $declaredLen = (int)$mObjLen[1];
                } else {
                    throw new InvalidArgumentException('PDF stream uses an unresolved indirect /Length reference that cannot be verified.');
                }
            } elseif (preg_match('/\/Length\s+(\d+)\b/', $topDict, $mLen)) {
                $declaredLen = (int)$mLen[1];
            } else {
                throw new InvalidArgumentException('PDF stream is missing a valid /Length entry.');
            }

            if ($declaredLen < 0 || $declaredLen > $maxBytes || ($streamStart + $declaredLen) > $len) {
                throw new InvalidArgumentException('PDF stream /Length is out of bounds.');
            }
            $afterSlice = substr($bytes, $streamStart + $declaredLen, 24);
            if (!preg_match('/^(?:\r\n|\n|\r)?endstream(?![A-Za-z0-9_])/', $afterSlice, $mEnd)) {
                throw new InvalidArgumentException('PDF stream /Length does not align with endstream boundary.');
            }
            $rawStream = substr($bytes, $streamStart, $declaredLen);
            $offset = $streamStart + $declaredLen + strlen($mEnd[0]);

            // Strictly resolve /Filter — reject indirect, unknown, or multi-stage filter chains
            $filters = [];
            if (preg_match('/\/Filter\b/i', $topDict)) {
                if (preg_match('/\/Filter\s+\d+\s+\d+\s+R\b/i', $topDict)) {
                    throw new InvalidArgumentException('PDF uses an indirect stream filter that cannot be verified.');
                }
                if (preg_match('/\/Filter\s*\[([^\]]*)\]/i', $topDict, $mArr)) {
                    if (preg_match_all('/\/([A-Za-z0-9_-]+)/', $mArr[1], $mNames)) {
                        $filters = $mNames[1];
                    }
                } elseif (preg_match('/\/Filter\s*\/([A-Za-z0-9_-]+)/i', $topDict, $mSingle)) {
                    $filters = [$mSingle[1]];
                }
                if (empty($filters)) {
                    throw new InvalidArgumentException('PDF declares an unreadable stream /Filter that cannot be verified.');
                }
            }

            $isImageObject = (bool)preg_match('/\/Subtype\s*\/Image\b/i', $topDict);
            $isImageOnlyFilter = false;
            $isFlate = false;
            if (!empty($filters)) {
                if (count($filters) === 1 && strcasecmp($filters[0], 'FlateDecode') === 0) {
                    $isFlate = true;
                } elseif ($isImageObject && count($filters) === 1) {
                    foreach ($allowedImageFilters as $allowedImgF) {
                        if (strcasecmp($filters[0], $allowedImgF) === 0) {
                            $isImageOnlyFilter = true;
                            break;
                        }
                    }
                }
                if (!$isFlate && !$isImageOnlyFilter) {
                    throw new InvalidArgumentException('PDF uses an unsupported encoded stream filter that cannot be verified.');
                }
            }

            if ($isImageOnlyFilter || !$isFlate) {
                continue;
            }

            // A valid FlateDecode stream is never zero bytes; fail closed if empty or unreadable
            if ($rawStream === '') {
                throw new InvalidArgumentException('PDF contains an empty /FlateDecode compressed stream that failed safety verification.');
            }
            if (strlen($rawStream) > $maxBytes) {
                throw new InvalidArgumentException('PDF stream exceeds allowed size.');
            }
            $remaining = $maxInflatedTotal - $inflatedTotal;
            if ($remaining <= 0) {
                throw new InvalidArgumentException('PDF decompressed stream size exceeds safe inspection limits.');
            }
            $inflated = @gzuncompress($rawStream, $remaining + 1);
            if ($inflated === false) {
                $inflated = @gzinflate($rawStream, $remaining + 1);
            }
            if ($inflated === false) {
                $trimmedPayload = rtrim($rawStream, "\r\n");
                if ($trimmedPayload !== '' && $trimmedPayload !== $rawStream) {
                    $inflated = @gzuncompress($trimmedPayload, $remaining + 1);
                    if ($inflated === false) {
                        $inflated = @gzinflate($trimmedPayload, $remaining + 1);
                    }
                }
            }
            if (!is_string($inflated)) {
                throw new InvalidArgumentException('PDF contains an unreadable or oversized compressed stream that failed safety verification.');
            }
            if ($inflated !== '') {
                $infLen = strlen($inflated);
                $inflatedTotal += $infLen;
                if ($inflatedTotal > $maxInflatedTotal) {
                    throw new InvalidArgumentException('PDF decompressed stream size exceeds safe inspection limits.');
                }
                if (preg_match($forbiddenRe, $inflated) || preg_match($forbiddenRe, self::decodePdfHexNames($inflated))) {
                    throw new InvalidArgumentException('PDF contains compressed active scripts or embedded actions which are not permitted.');
                }
            }
        }
    }

    /**
     * Locate the next PDF `stream` keyword in real token context (skipping `%` comments,
     * balanced `(...)` literal strings, and `<...>` hex strings so harmless comments or text
     * ending in `stream` never trigger false positives).
     *
     * @return array{0: int, 1: int}|null [keywordPos, streamDataStart]
     */
    private static function findNextPdfStreamKeyword(string $bytes, int $offset): ?array {
        $len = strlen($bytes);
        $i = $offset;
        while ($i < $len) {
            $skip = strcspn($bytes, '%(<s', $i);
            $i += $skip;
            if ($i >= $len) {
                return null;
            }
            $ch = $bytes[$i];
            if ($ch === '%') {
                $i += strcspn($bytes, "\r\n", $i);
                continue;
            }
            if ($ch === '(') {
                $pDepth = 1;
                $i++;
                while ($i < $len && $pDepth > 0) {
                    $sc = $bytes[$i];
                    if ($sc === '\\') {
                        $i += 2;
                        continue;
                    }
                    if ($sc === '(') {
                        $pDepth++;
                    } elseif ($sc === ')') {
                        $pDepth--;
                    }
                    $i++;
                }
                continue;
            }
            if ($ch === '<') {
                if (($i + 1) < $len && $bytes[$i + 1] === '<') {
                    $i += 2;
                } else {
                    $close = strpos($bytes, '>', $i + 1);
                    if ($close === false) {
                        $i++;
                    } else {
                        $i = $close + 1;
                    }
                }
                continue;
            }
            // $ch === 's'
            if (($i + 7) <= $len && substr($bytes, $i, 6) === 'stream') {
                $prevOk = ($i === 0);
                if (!$prevOk) {
                    $pb = $bytes[$i - 1];
                    $prevOk = !ctype_alnum($pb) && $pb !== '_' && $pb !== '/';
                }
                if ($prevOk) {
                    $after = $bytes[$i + 6];
                    if ($after === "\n") {
                        return [$i, $i + 7];
                    }
                    if ($after === "\r" && ($i + 7) < $len && $bytes[$i + 7] === "\n") {
                        return [$i, $i + 8];
                    }
                }
            }
            $i++;
        }
        return null;
    }

    /**
     * Replace PDF `%...` comments (outside literal/hex strings) with spaces of identical byte length
     * so regex offsets remain exact while commented `N M obj` tokens cannot spoof indirect object headers.
     */
    private static function stripPdfCommentsPreservingOffsets(string $chunk): string {
        $len = strlen($chunk);
        $out = $chunk;
        $i = 0;
        while ($i < $len) {
            $ch = $chunk[$i];
            if ($ch === '%') {
                $nl = strcspn($chunk, "\r\n", $i);
                for ($k = 0; $k < $nl; $k++) {
                    $out[$i + $k] = ' ';
                }
                $i += $nl;
                continue;
            }
            if ($ch === '(') {
                $depth = 1;
                $i++;
                while ($i < $len && $depth > 0) {
                    $c = $chunk[$i];
                    if ($c === '\\') {
                        $i += 2;
                        continue;
                    }
                    if ($c === '(') {
                        $depth++;
                    } elseif ($c === ')') {
                        $depth--;
                    }
                    $i++;
                }
                continue;
            }
            if ($ch === '<') {
                if (($i + 1) < $len && $chunk[$i + 1] === '<') {
                    $i += 2;
                } else {
                    $close = strpos($chunk, '>', $i + 1);
                    $i = ($close === false) ? ($i + 1) : ($close + 1);
                }
                continue;
            }
            $i++;
        }
        return $out;
    }

    // ---- Proof-of-Payment Submission & Verification ----

    public static function paymentProofsDir(): string {
        $dir = EE_DATA_DIR . '/payment_proofs';
        if (!is_dir($dir)) {
            mkdir($dir, 0750, true);
        }
        return $dir;
    }

    public static function storePaymentProofFile(string $tmpPath, string $slug): string {
        if (!is_file($tmpPath) || !is_readable($tmpPath)) {
            throw new InvalidArgumentException('Uploaded payment receipt could not be read.');
        }
        if (filesize($tmpPath) > 5 * 1024 * 1024) {
            throw new InvalidArgumentException('Payment receipt exceeds the 5 MB limit.');
        }

        $finfo = new \finfo(FILEINFO_MIME_TYPE);
        $mime = (string)$finfo->file($tmpPath);
        $safeSlug = preg_replace('/[^a-z0-9-]/', '', strtolower($slug)) ?: 'org';
        $base = $safeSlug . '_pop_' . date('YmdHis') . '_' . bin2hex(random_bytes(4));
        $destDir = self::paymentProofsDir();

        if ($mime === 'application/pdf') {
            self::validateSafePdfFile($tmpPath, 5 * 1024 * 1024);
            $fileName = $base . '.pdf';
            if (!copy($tmpPath, $destDir . '/' . $fileName)) {
                throw new RuntimeException('Failed to store PDF receipt.');
            }
            return $fileName;
        }

        $allowedImgs = ['image/png', 'image/jpeg', 'image/webp'];
        if (!in_array($mime, $allowedImgs, true)) {
            throw new InvalidArgumentException('Payment receipt must be a PNG, JPEG, WebP image, or PDF.');
        }

        $dims = self::validateImageDimensions($tmpPath, 6000, 24000000);

        if (!function_exists('imagecreatefromstring') || !function_exists('imagepng')) {
            throw new RuntimeException('Image sanitization library (GD) is unavailable; upload cannot be processed safely.');
        }

        $raw = file_get_contents($tmpPath);
        $img = $raw !== false ? @imagecreatefromstring($raw) : false;
        if ($img === false) {
            throw new InvalidArgumentException('Uploaded receipt image is corrupted or invalid.');
        }
        $fileName = $base . '.png';
        if (!imagepng($img, $destDir . '/' . $fileName, 6)) {
            imagedestroy($img);
            throw new RuntimeException('Failed to save sanitized receipt image.');
        }
        imagedestroy($img);
        return $fileName;
    }

    public static function submitPaymentProof(
        string $tenantSlug,
        ?int $userId,
        string $submittedByEmail,
        string $paymentMethod,
        string $transactionRef,
        string $amountKes,
        string $payerName,
        string $notes = '',
        ?string $receiptFilename = null,
        ?string $expectedInstanceId = null,
        ?int $requireOwnerUserId = null
    ): array {
        $tenantSlug = strtolower(trim($tenantSlug));
        $transactionRef = strtoupper(trim($transactionRef));
        $amountKes = trim($amountKes);
        $payerName = trim($payerName);
        $paymentMethod = trim($paymentMethod);
        $allowedMethods = ['M-Pesa', 'Bank Transfer / EFT', 'Pesalink', 'Cheque / Cash', 'Other'];
        if (!in_array($paymentMethod, $allowedMethods, true)) {
            $paymentMethod = 'M-Pesa';
        }
        if (strlen($transactionRef) < 4 || strlen($transactionRef) > 80) {
            throw new InvalidArgumentException('Please enter a valid transaction / M-Pesa reference code.');
        }
        if ($amountKes === '' || $payerName === '') {
            throw new InvalidArgumentException('Amount paid and payer name are required.');
        }

        // Canonical lock hierarchy: tenant flock FIRST, platform SQLite write transaction SECOND
        return TenantManager::withTenantLock($tenantSlug, static function () use (
            $tenantSlug,
            $userId,
            $submittedByEmail,
            $paymentMethod,
            $transactionRef,
            $amountKes,
            $payerName,
            $notes,
            $receiptFilename,
            $expectedInstanceId,
            $requireOwnerUserId
        ): array {
            $tenantObj = TenantManager::loadTenant($tenantSlug);
            if ($tenantObj === null) {
                throw new InvalidArgumentException('Target organization does not exist.');
            }
            if ($expectedInstanceId !== null && $expectedInstanceId !== '' && !hash_equals($expectedInstanceId, $tenantObj->instanceId)) {
                throw new InvalidArgumentException('Target organization instance changed while submitting payment. Please refresh and try again.');
            }
            if ($requireOwnerUserId !== null && ($tenantObj->ownerUserId === null || $tenantObj->ownerUserId !== $requireOwnerUserId)) {
                throw new \RuntimeException('You do not have permission to submit payment for that organization.');
            }
            if ($tenantObj->isLiveProduction()) {
                throw new InvalidArgumentException('This organization is already active for live voting.');
            }

            $now = date('Y-m-d H:i:s');
            $pdo = self::pdo();
            $pdo->exec('BEGIN IMMEDIATE');
            try {
                // Block cross-tenant replay of any already approved or active pending transaction reference (#200 L1-MED-02)
                $dupRefStmt = $pdo->prepare("
                    SELECT id, tenant_slug, status
                    FROM payment_submissions
                    WHERE UPPER(TRIM(transaction_ref)) = :ref
                      AND status IN ('approved', 'pending')
                    LIMIT 1
                ");
                $dupRefStmt->execute([':ref' => $transactionRef]);
                $dupRef = $dupRefStmt->fetch(PDO::FETCH_ASSOC);
                if ($dupRef) {
                    throw new InvalidArgumentException(sprintf(
                        "Payment reference '%s' has already been submitted (%s) and cannot be reused across organizations.",
                        $transactionRef,
                        (string)$dupRef['status']
                    ));
                }

                $stmt = $pdo->prepare('
                    INSERT INTO payment_submissions
                        (tenant_slug, tenant_instance_id, submitted_by_user_id, submitted_by_email, payment_method, transaction_ref, amount_kes, payer_name, notes, receipt_filename, status, submitted_at)
                    VALUES
                        (:slug, :inst, :uid, :email, :method, :ref, :amt, :payer, :notes, :file, \'pending\', :at)
                ');
                $stmt->execute([
                    ':slug'   => $tenantSlug,
                    ':inst'   => $tenantObj->instanceId,
                    ':uid'    => $userId,
                    ':email'  => $submittedByEmail,
                    ':method' => $paymentMethod,
                    ':ref'    => $transactionRef,
                    ':amt'    => mb_substr($amountKes, 0, 40),
                    ':payer'  => mb_substr($payerName, 0, 120),
                    ':notes'  => mb_substr(trim($notes), 0, 400),
                    ':file'   => $receiptFilename,
                    ':at'     => $now,
                ]);
                $newId = (int)$pdo->lastInsertId();
                TenantManager::updateBillingStatus($tenantSlug, 'pending_verification', $transactionRef);
                $pdo->exec('COMMIT');
                return self::getPaymentSubmission($newId) ?? [];
            } catch (\Throwable $e) {
                @$pdo->exec('ROLLBACK');
                throw $e;
            }
        });
    }

    /**
     * Retire pending payment submissions for a purged tenant, remove unapproved receipt files on disk
     * (while preserving approved receipts under 7-year statutory tax record rules), and return a
     * structured completion inventory (#227 M-05).
     *
     * @param callable|null $unlinkFn Optional deterministic unlink callback for testing (`fn(string $path): bool`)
     * @return array{retired_pending_count: int, receipts_removed: int, receipts_failed: array<int, string>, approved_retained_count: int, approved_receipts_retained: int}
     */
    public static function retireAndPrunePaymentsForTenant(
        string $tenantSlug,
        string $reason = 'Organization purged',
        ?callable $unlinkFn = null
    ): array {
        $slug = strtolower(trim($tenantSlug));
        $now = date('Y-m-d H:i:s');
        $pdo = self::pdo();

        $retiredPending = 0;
        $approvedRetainedCount = 0;
        $approvedReceiptsRetained = 0;
        $candidateFiles = [];

        $pdo->exec('BEGIN IMMEDIATE');
        try {
            $stmt = $pdo->prepare("
                UPDATE payment_submissions
                SET status = 'superseded', review_note = :note, reviewed_at = :at
                WHERE tenant_slug = :slug AND status = 'pending'
            ");
            $stmt->execute([
                ':note' => mb_substr($reason, 0, 300),
                ':at'   => $now,
                ':slug' => $slug,
            ]);
            $retiredPending = $stmt->rowCount();

            // Minimize non-statutory personal metadata on all unapproved payment submissions for the purged tenant (#227 M-05)
            $minStmt = $pdo->prepare("
                UPDATE payment_submissions
                SET submitted_by_email = '[redacted]',
                    payer_name = '[redacted]',
                    transaction_ref = '[redacted]',
                    notes = ''
                WHERE tenant_slug = :slug AND status != 'approved'
            ");
            $minStmt->execute([':slug' => $slug]);
            $unapprovedMinimized = $minStmt->rowCount();

            $appStmt = $pdo->prepare("
                SELECT COUNT(*) AS total,
                       SUM(CASE WHEN receipt_filename IS NOT NULL AND receipt_filename != '' THEN 1 ELSE 0 END) AS with_receipt
                FROM payment_submissions
                WHERE tenant_slug = :slug AND status = 'approved'
            ");
            $appStmt->execute([':slug' => $slug]);
            $appRow = $appStmt->fetch(PDO::FETCH_ASSOC);
            $approvedRetainedCount = (int)($appRow['total'] ?? 0);
            $approvedReceiptsRetained = (int)($appRow['with_receipt'] ?? 0);

            $nonAppStmt = $pdo->prepare("
                SELECT id, receipt_filename
                FROM payment_submissions
                WHERE tenant_slug = :slug
                  AND status != 'approved'
                  AND receipt_filename IS NOT NULL
                  AND receipt_filename != ''
            ");
            $nonAppStmt->execute([':slug' => $slug]);
            foreach ($nonAppStmt->fetchAll(PDO::FETCH_ASSOC) as $row) {
                $fname = trim((string)($row['receipt_filename'] ?? ''));
                if ($fname === '') {
                    continue;
                }
                if (!isset($candidateFiles[$fname])) {
                    $candidateFiles[$fname] = [];
                }
                $candidateFiles[$fname][] = (int)$row['id'];
            }

            // Never delete a receipt filename that is still referenced by any approved statutory tax record
            if (!empty($candidateFiles)) {
                $refStmt = $pdo->prepare("SELECT 1 FROM payment_submissions WHERE receipt_filename = :fn AND status = 'approved' LIMIT 1");
                foreach (array_keys($candidateFiles) as $fname) {
                    $refStmt->execute([':fn' => $fname]);
                    if ($refStmt->fetchColumn() !== false) {
                        unset($candidateFiles[$fname]);
                    }
                }
            }
            $pdo->exec('COMMIT');
        } catch (\Throwable $e) {
            @$pdo->exec('ROLLBACK');
            throw $e;
        }

        $receiptsRemoved = 0;
        $receiptsFailed = [];
        $clearedRowIds = [];

        if (!empty($candidateFiles)) {
            $proofsDir = realpath(self::paymentProofsDir());
            $doUnlink = $unlinkFn ?? static fn(string $p): bool => @unlink($p);

            foreach ($candidateFiles as $fname => $rowIds) {
                if (!preg_match('/^[a-zA-Z0-9_-]+\.(png|jpg|jpeg|webp|pdf)$/i', $fname)) {
                    $receiptsFailed[] = $fname;
                    continue;
                }
                if ($proofsDir === false) {
                    $receiptsFailed[] = $fname;
                    continue;
                }
                $fullPath = $proofsDir . DIRECTORY_SEPARATOR . $fname;
                clearstatcache(true, $fullPath);
                if (!is_file($fullPath)) {
                    // File already absent on disk — clear stale reference cleanly
                    foreach ($rowIds as $rid) {
                        $clearedRowIds[] = $rid;
                    }
                    continue;
                }
                $realFull = realpath($fullPath);
                if ($realFull === false || !str_starts_with($realFull, $proofsDir . DIRECTORY_SEPARATOR)) {
                    $receiptsFailed[] = $fname;
                    continue;
                }
                $removed = (bool)$doUnlink($realFull);
                clearstatcache(true, $realFull);
                if ($removed && !is_file($realFull)) {
                    $receiptsRemoved++;
                    foreach ($rowIds as $rid) {
                        $clearedRowIds[] = $rid;
                    }
                } else {
                    $receiptsFailed[] = $fname;
                }
            }

            if (!empty($clearedRowIds)) {
                $pdo->exec('BEGIN IMMEDIATE');
                try {
                    $clrStmt = $pdo->prepare('UPDATE payment_submissions SET receipt_filename = NULL WHERE id = :id AND status != \'approved\'');
                    foreach (array_unique($clearedRowIds) as $rid) {
                        $clrStmt->execute([':id' => $rid]);
                    }
                    $pdo->exec('COMMIT');
                } catch (\Throwable $clrErr) {
                    @$pdo->exec('ROLLBACK');
                    throw $clrErr;
                }
            }
        }

        return [
            'retired_pending_count'      => $retiredPending,
            'unapproved_minimized_count' => $unapprovedMinimized,
            'receipts_removed'           => $receiptsRemoved,
            'receipts_failed'            => $receiptsFailed,
            'approved_retained_count'    => $approvedRetainedCount,
            'approved_receipts_retained' => $approvedReceiptsRetained,
        ];
    }

    /**
     * List unapproved payment submissions that still reference a receipt file pending cleanup
     * (durable retry queue independent of tenant directory existence — #227 M-05).
     *
     * @return array<int, array{id: int, tenant_slug: string, status: string, receipt_filename: string}>
     */
    public static function listOrphanedUnapprovedReceipts(): array {
        $rows = self::pdo()->query("
            SELECT id, tenant_slug, status, receipt_filename
            FROM payment_submissions
            WHERE status IN ('superseded', 'rejected')
              AND receipt_filename IS NOT NULL
              AND receipt_filename != ''
            ORDER BY id DESC
        ")->fetchAll(PDO::FETCH_ASSOC);
        $out = [];
        foreach ($rows as $r) {
            $slug = strtolower(trim((string)($r['tenant_slug'] ?? '')));
            // Include superseded rows (purged/replaced) or rejected rows whose tenant directory no longer exists
            if ((string)$r['status'] === 'superseded' || ($slug !== '' && !TenantManager::tenantExists($slug))) {
                $out[] = [
                    'id'               => (int)$r['id'],
                    'tenant_slug'      => $slug,
                    'status'           => (string)$r['status'],
                    'receipt_filename' => (string)$r['receipt_filename'],
                ];
            }
        }
        return $out;
    }

    /**
     * Retry deletion of any orphaned unapproved payment receipt files independent of tenant directory existence (#227 M-05).
     *
     * @param callable|null $unlinkFn Optional deterministic unlink callback for testing (`fn(string $path): bool`)
     * @return array{receipts_removed: int, receipts_failed: array<int, string>, cleared_rows: int}
     */
    public static function retryOrphanedReceiptCleanup(?callable $unlinkFn = null): array {
        $orphans = self::listOrphanedUnapprovedReceipts();
        if (empty($orphans)) {
            return ['receipts_removed' => 0, 'receipts_failed' => [], 'cleared_rows' => 0];
        }
        $pdo = self::pdo();
        $byFile = [];
        foreach ($orphans as $o) {
            $fn = trim($o['receipt_filename']);
            if ($fn === '') {
                continue;
            }
            $byFile[$fn][] = (int)$o['id'];
        }

        // Guard against any filename also referenced by an approved statutory tax record
        $refStmt = $pdo->prepare("SELECT 1 FROM payment_submissions WHERE receipt_filename = :fn AND status = 'approved' LIMIT 1");
        foreach (array_keys($byFile) as $fn) {
            $refStmt->execute([':fn' => $fn]);
            if ($refStmt->fetchColumn() !== false) {
                unset($byFile[$fn]);
            }
        }

        $proofsDir = realpath(self::paymentProofsDir());
        $doUnlink = $unlinkFn ?? static fn(string $p): bool => @unlink($p);
        $removedCount = 0;
        $failedFiles = [];
        $clearedRowIds = [];

        foreach ($byFile as $fname => $rowIds) {
            if (!preg_match('/^[a-zA-Z0-9_-]+\.(png|jpg|jpeg|webp|pdf)$/i', $fname) || $proofsDir === false) {
                $failedFiles[] = $fname;
                continue;
            }
            $fullPath = $proofsDir . DIRECTORY_SEPARATOR . $fname;
            clearstatcache(true, $fullPath);
            if (!is_file($fullPath)) {
                foreach ($rowIds as $rid) {
                    $clearedRowIds[] = $rid;
                }
                continue;
            }
            $realFull = realpath($fullPath);
            if ($realFull === false || !str_starts_with($realFull, $proofsDir . DIRECTORY_SEPARATOR)) {
                $failedFiles[] = $fname;
                continue;
            }
            $removed = (bool)$doUnlink($realFull);
            clearstatcache(true, $realFull);
            if ($removed && !is_file($realFull)) {
                $removedCount++;
                foreach ($rowIds as $rid) {
                    $clearedRowIds[] = $rid;
                }
            } else {
                $failedFiles[] = $fname;
            }
        }

        $clearedRows = 0;
        if (!empty($clearedRowIds)) {
            $pdo->exec('BEGIN IMMEDIATE');
            try {
                $clrStmt = $pdo->prepare("UPDATE payment_submissions SET receipt_filename = NULL WHERE id = :id AND status != 'approved'");
                foreach (array_unique($clearedRowIds) as $rid) {
                    $clrStmt->execute([':id' => $rid]);
                    $clearedRows += $clrStmt->rowCount();
                }
                $pdo->exec('COMMIT');
            } catch (\Throwable $e) {
                @$pdo->exec('ROLLBACK');
                throw $e;
            }
        }

        return [
            'receipts_removed' => $removedCount,
            'receipts_failed'  => $failedFiles,
            'cleared_rows'     => $clearedRows,
        ];
    }

    public static function retirePendingPaymentsForTenant(string $tenantSlug, string $reason = 'Organization purged'): int {
        $summary = self::retireAndPrunePaymentsForTenant($tenantSlug, $reason);
        return (int)$summary['retired_pending_count'];
    }

    public static function getPaymentSubmission(int $id): ?array {
        $stmt = self::pdo()->prepare('SELECT * FROM payment_submissions WHERE id = :id LIMIT 1');
        $stmt->execute([':id' => $id]);
        $row = $stmt->fetch(PDO::FETCH_ASSOC);
        return $row ?: null;
    }

    public static function listPaymentSubmissions(?string $tenantSlug = null): array {
        if ($tenantSlug !== null && $tenantSlug !== '') {
            $stmt = self::pdo()->prepare('SELECT * FROM payment_submissions WHERE tenant_slug = :slug ORDER BY id DESC');
            $stmt->execute([':slug' => strtolower(trim($tenantSlug))]);
            return $stmt->fetchAll(PDO::FETCH_ASSOC);
        }
        return self::pdo()->query('SELECT * FROM payment_submissions ORDER BY CASE status WHEN \'pending\' THEN 0 ELSE 1 END, id DESC')->fetchAll(PDO::FETCH_ASSOC);
    }

    public static function reviewPaymentSubmission(int $id, string $decision, string $reviewNote = ''): array {
        if (!in_array($decision, ['approved', 'rejected'], true)) {
            throw new InvalidArgumentException('Invalid review decision.');
        }
        $initial = self::getPaymentSubmission($id);
        if ($initial === null) {
            throw new InvalidArgumentException('Payment submission not found.');
        }
        $slug = strtolower(trim((string)$initial['tenant_slug']));
        if ($slug === '') {
            throw new InvalidArgumentException('Payment submission is missing target organization slug.');
        }

        // Canonical lock hierarchy: tenant flock FIRST, platform SQLite write transaction SECOND
        return TenantManager::withTenantLock($slug, static function () use ($id, $slug, $decision, $reviewNote): array {
            $pdo = self::pdo();
            $now = date('Y-m-d H:i:s');
            $note = mb_substr(trim($reviewNote), 0, 300);

            if ($decision === 'rejected') {
                $shouldRevertSandbox = false;
                $pdo->exec('BEGIN IMMEDIATE');
                try {
                    $subStmt = $pdo->prepare('SELECT * FROM payment_submissions WHERE id = :id LIMIT 1');
                    $subStmt->execute([':id' => $id]);
                    $sub = $subStmt->fetch(PDO::FETCH_ASSOC);
                    if (!$sub) {
                        throw new InvalidArgumentException('Payment submission not found.');
                    }
                    if ((string)$sub['status'] !== 'pending') {
                        throw new InvalidArgumentException('This payment submission has already been reviewed and cannot be modified.');
                    }
                    if (strtolower(trim((string)$sub['tenant_slug'])) !== $slug) {
                        throw new InvalidArgumentException('Payment submission target mismatch.');
                    }

                    $tenant = TenantManager::loadTenant($slug);
                    if ($tenant === null) {
                        throw new InvalidArgumentException('Target organization no longer exists.');
                    }
                    $recordedInst = trim((string)($sub['tenant_instance_id'] ?? ''));
                    if (!$tenant->isLiveProduction() && $recordedInst !== '' && !hash_equals($tenant->instanceId, $recordedInst)) {
                        throw new InvalidArgumentException('This payment submission belongs to an archived/purged instance of this organization and cannot be applied.');
                    }
                    if ($tenant->isLiveProduction() && $tenant->approvedPaymentId === $id) {
                        throw new InvalidArgumentException('Cannot reject this payment: live election activation already completed for this submission. Approve to reconcile.');
                    }

                    $finalNote = ($tenant->isLiveProduction() && $note === '')
                        ? 'Superseded (organization already active)'
                        : $note;

                    $upd = $pdo->prepare("UPDATE payment_submissions SET status = 'rejected', activation_phase = '', review_note = :note, reviewed_at = :at WHERE id = :id AND status = 'pending'");
                    $upd->execute([':note' => $finalNote, ':at' => $now, ':id' => $id]);
                    if ($upd->rowCount() !== 1) {
                        throw new InvalidArgumentException('Payment submission was already reviewed by another session.');
                    }

                    if (!$tenant->isLiveProduction()) {
                        $otherPending = $pdo->prepare("SELECT COUNT(*) FROM payment_submissions WHERE tenant_slug = :slug AND status = 'pending'");
                        $otherPending->execute([':slug' => $slug]);
                        $shouldRevertSandbox = ((int)$otherPending->fetchColumn() === 0);
                    }

                    $pdo->exec('COMMIT');
                } catch (\Throwable $e) {
                    @$pdo->exec('ROLLBACK');
                    throw $e;
                }

                if ($shouldRevertSandbox) {
                    TenantManager::updateBillingStatus($slug, 'sandbox', '');
                }
                return self::getPaymentSubmission($id) ?? [];
            }

            // Approval flow — Authoritative 3-Phase Restartable Activation (#220 H-03):
            // Live status (`billing.status = 'active'`) is NEVER published until AFTER platform.sqlite
            // authoritatively commits `status = 'approved'`:
            //   Phase 1: Commit `activation_phase = 'tenant_preparing'` in platform.sqlite, then run idempotent
            //            `TenantManager::prepareTenantForLiveActivation()` (clears rehearsal data, rotates instanceId,
            //            keeps `billing.status = 'pending_verification'`).
            //   Phase 2: Commit authoritative `status = 'approved'`, `activation_phase = 'payment_approved'`
            //            in platform.sqlite and supersede competing pending payments.
            //   Phase 3: Run idempotent `TenantManager::finalizeTenantLiveActivation()` (flips `billing.status = 'active'`)
            //            and mark `activation_phase = 'completed'` in platform.sqlite.
            // Re-invoking `reviewPaymentSubmission($id, 'approved')` after an interruption in Phase 1, 2, or 3
            // cleanly resumes and completes the remaining phases without losing or re-wiping live election state.
            $txRef = '';
            $needsPhase1 = true;
            $needsPhase2 = true;

            $pdo->exec('BEGIN IMMEDIATE');
            try {
                $subStmt = $pdo->prepare('SELECT * FROM payment_submissions WHERE id = :id LIMIT 1');
                $subStmt->execute([':id' => $id]);
                $sub = $subStmt->fetch(PDO::FETCH_ASSOC);
                if (!$sub) {
                    throw new InvalidArgumentException('Payment submission not found.');
                }
                if (strtolower(trim((string)$sub['tenant_slug'])) !== $slug) {
                    throw new InvalidArgumentException('Payment submission target mismatch.');
                }

                $curStatus = (string)($sub['status'] ?? '');
                $prevPhase = trim((string)($sub['activation_phase'] ?? ''));
                $txRef = (string)($sub['transaction_ref'] ?? '');
                $subRef = strtoupper(trim($txRef));

                $tenant = TenantManager::loadTenant($slug);
                if ($tenant === null) {
                    throw new InvalidArgumentException('Target organization no longer exists.');
                }

                // Resume interrupted Phase 3: payment was already authoritatively approved in Phase 2
                if ($curStatus === 'approved' && $prevPhase === 'payment_approved') {
                    $needsPhase1 = false;
                    $needsPhase2 = false;
                    $pdo->exec('COMMIT');
                } elseif ($curStatus !== 'pending') {
                    throw new InvalidArgumentException('This payment submission has already been reviewed and cannot be modified.');
                } else {
                    $alreadyPreparedForSelf = ($tenant->approvedPaymentId === $id && $prevPhase === 'tenant_preparing');
                    if ($tenant->isLiveProduction()) {
                        if ($tenant->approvedPaymentId === $id) {
                            $needsPhase1 = false;
                        } else {
                            throw new InvalidArgumentException('This organization is already active for live voting.');
                        }
                    } elseif (!$alreadyPreparedForSelf) {
                        $recordedInst = trim((string)($sub['tenant_instance_id'] ?? ''));
                        if ($recordedInst !== '' && !hash_equals($tenant->instanceId, $recordedInst)) {
                            throw new InvalidArgumentException('This payment submission belongs to an archived/purged instance of this organization and cannot be applied.');
                        }
                    }

                    // Enforce cross-tenant transaction_ref uniqueness against any other approved or in-flight submission (#200, #220)
                    if ($subRef !== '') {
                        $dupStmt = $pdo->prepare("
                            SELECT id, tenant_slug
                            FROM payment_submissions
                            WHERE UPPER(TRIM(transaction_ref)) = :ref
                              AND (status = 'approved' OR activation_phase IN ('tenant_preparing', 'payment_approved'))
                              AND id != :id
                            LIMIT 1
                        ");
                        $dupStmt->execute([':ref' => $subRef, ':id' => $id]);
                        $dupApp = $dupStmt->fetch(PDO::FETCH_ASSOC);
                        if ($dupApp) {
                            throw new InvalidArgumentException(sprintf(
                                "Cannot approve payment #%d: transaction reference '%s' was already approved for organization '%s' (#%d).",
                                $id,
                                $subRef,
                                (string)$dupApp['tenant_slug'],
                                (int)$dupApp['id']
                            ));
                        }
                    }

                    $phase1Mark = $pdo->prepare("
                        UPDATE payment_submissions
                        SET activation_phase = 'tenant_preparing',
                            activation_started_at = COALESCE(activation_started_at, :at),
                            review_note = :note
                        WHERE id = :id AND status = 'pending'
                    ");
                    $phase1Mark->execute([':at' => $now, ':note' => $note, ':id' => $id]);
                    if ($phase1Mark->rowCount() !== 1) {
                        throw new InvalidArgumentException('Payment submission was already reviewed by another session.');
                    }
                    $pdo->exec('COMMIT');
                }
            } catch (\Throwable $e) {
                @$pdo->exec('ROLLBACK');
                throw $e;
            }

            // Phase 1 execution: prepare tenant (stays pending_verification — NOT live yet)
            if ($needsPhase1) {
                TenantManager::prepareTenantForLiveActivation($slug, $txRef, $id);
            }

            // Phase 2 execution: commit authoritative payment approval in platform.sqlite BEFORE exposing live status
            if ($needsPhase2) {
                $pdo->exec('BEGIN IMMEDIATE');
                try {
                    $phase2 = $pdo->prepare("
                        UPDATE payment_submissions
                        SET status = 'approved',
                            activation_phase = 'payment_approved',
                            review_note = :note,
                            reviewed_at = :at
                        WHERE id = :id AND status = 'pending'
                    ");
                    $phase2->execute([':note' => $note, ':at' => $now, ':id' => $id]);
                    if ($phase2->rowCount() !== 1) {
                        throw new InvalidArgumentException('Payment submission was already reviewed by another session.');
                    }
                    $sup = $pdo->prepare("
                        UPDATE payment_submissions
                        SET status = 'superseded',
                            activation_phase = '',
                            review_note = 'Superseded by approved payment',
                            reviewed_at = :at
                        WHERE tenant_slug = :slug AND id != :id AND status = 'pending'
                    ");
                    $sup->execute([':at' => $now, ':slug' => $slug, ':id' => $id]);
                    $pdo->exec('COMMIT');
                } catch (\Throwable $e) {
                    @$pdo->exec('ROLLBACK');
                    throw $e;
                }
            }

            // Phase 3 execution: publish live billing.status = 'active' strictly after payment approval committed
            TenantManager::finalizeTenantLiveActivation($slug, $txRef, $id);

            $pdo->exec('BEGIN IMMEDIATE');
            try {
                $phase3 = $pdo->prepare("
                    UPDATE payment_submissions
                    SET activation_phase = 'completed'
                    WHERE id = :id AND status = 'approved'
                ");
                $phase3->execute([':id' => $id]);
                $pdo->exec('COMMIT');
            } catch (\Throwable $e) {
                @$pdo->exec('ROLLBACK');
                throw $e;
            }

            return self::getPaymentSubmission($id) ?? [];
        });
    }
}
