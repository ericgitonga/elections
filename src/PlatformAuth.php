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
        bool $autoApprove = true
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

        $stmt = $pdo->prepare('
            INSERT INTO platform_users (email, full_name, organization_hint, password_hash, role, status, created_by, created_at, approved_at)
            VALUES (:email, :name, :org, :hash, :role, :status, :created_by, :created_at, :approved_at)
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
        ]);

        return self::getUserById((int)$pdo->lastInsertId()) ?? [];
    }

    public static function getUserById(int $id): ?array {
        $stmt = self::pdo()->prepare('SELECT id, email, full_name, organization_hint, role, status, created_by, created_at, approved_at FROM platform_users WHERE id = :id LIMIT 1');
        $stmt->execute([':id' => $id]);
        $row = $stmt->fetch(PDO::FETCH_ASSOC);
        return $row ?: null;
    }

    public static function listUsers(): array {
        return self::pdo()->query('
            SELECT id, email, full_name, organization_hint, role, status, created_by, created_at, approved_at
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
                approved_at = CASE WHEN :status2 = \'approved\' THEN :now ELSE approved_at END
            WHERE id = :id
        ');
        $stmt->execute([':status' => $status, ':status2' => $status, ':now' => $now, ':id' => $userId]);
        return $stmt->rowCount() === 1;
    }

    public static function resetUserPassword(int $userId, string $newPassword): bool {
        if (strlen($newPassword) < 8) {
            throw new InvalidArgumentException('New password must be at least 8 characters long.');
        }
        $hash = password_hash($newPassword, PASSWORD_DEFAULT);
        $stmt = self::pdo()->prepare('UPDATE platform_users SET password_hash = :hash WHERE id = :id');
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

        // 5. DB-backed per-IP registration rate limit (max 3 per 15 min)
        $rl = VoteEngine::reservePlatformAuthAttempt('self_register', $clientIp, 900, 3);
        if (!$rl['allowed']) {
            return 'Too many registration requests from this network. Please wait a few minutes and try again.';
        }

        // 6. Single-use nonce replay lock
        $pdo = self::pdo();
        $nonceHash = hash('sha256', $nonce);
        try {
            $ins = $pdo->prepare('INSERT INTO form_nonces (nonce_hash, used_at) VALUES (:h, :at)');
            $ins->execute([':h' => $nonceHash, ':at' => time()]);
            $pdo->prepare('DELETE FROM form_nonces WHERE used_at < :old')->execute([':old' => time() - 86400]);
        } catch (\Throwable $e) {
            return 'This registration form has already been submitted. Please refresh to submit another.';
        }

        return null;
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
            $head = (string)file_get_contents($tmpPath, false, null, 0, 5);
            if ($head !== '%PDF-') {
                throw new InvalidArgumentException('Invalid PDF receipt file.');
            }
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

        if (function_exists('imagecreatefromstring') && function_exists('imagepng')) {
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

        $extMap = ['image/png' => 'png', 'image/jpeg' => 'jpg', 'image/webp' => 'webp'];
        $fileName = $base . '.' . $extMap[$mime];
        if (!copy($tmpPath, $destDir . '/' . $fileName)) {
            throw new RuntimeException('Failed to save payment receipt.');
        }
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
        ?string $receiptFilename = null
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
        if (!TenantManager::tenantExists($tenantSlug)) {
            throw new InvalidArgumentException('Target organization does not exist.');
        }
        if (strlen($transactionRef) < 4 || strlen($transactionRef) > 80) {
            throw new InvalidArgumentException('Please enter a valid transaction / M-Pesa reference code.');
        }
        if ($amountKes === '' || $payerName === '') {
            throw new InvalidArgumentException('Amount paid and payer name are required.');
        }

        $now = date('Y-m-d H:i:s');
        $pdo = self::pdo();
        $stmt = $pdo->prepare('
            INSERT INTO payment_submissions
                (tenant_slug, submitted_by_user_id, submitted_by_email, payment_method, transaction_ref, amount_kes, payer_name, notes, receipt_filename, status, submitted_at)
            VALUES
                (:slug, :uid, :email, :method, :ref, :amt, :payer, :notes, :file, \'pending\', :at)
        ');
        $stmt->execute([
            ':slug'   => $tenantSlug,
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

        TenantManager::updateBillingStatus($tenantSlug, 'pending_verification', $transactionRef);
        return self::getPaymentSubmission((int)$pdo->lastInsertId()) ?? [];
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
        $sub = self::getPaymentSubmission($id);
        if (!$sub) {
            throw new InvalidArgumentException('Payment submission not found.');
        }

        $now = date('Y-m-d H:i:s');
        $stmt = self::pdo()->prepare('UPDATE payment_submissions SET status = :st, review_note = :note, reviewed_at = :at WHERE id = :id');
        $stmt->execute([
            ':st'   => $decision,
            ':note' => mb_substr(trim($reviewNote), 0, 300),
            ':at'   => $now,
            ':id'   => $id,
        ]);

        $slug = (string)$sub['tenant_slug'];
        if ($decision === 'approved') {
            TenantManager::activateTenantAfterPayment($slug, (string)$sub['transaction_ref']);
        } else {
            TenantManager::updateBillingStatus($slug, 'sandbox', '');
        }

        return self::getPaymentSubmission($id) ?? [];
    }
}
