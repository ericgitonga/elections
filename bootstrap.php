<?php
/**
 * Societies Elections Platform — Core Bootstrap & Security Primitives
 * Multi-organization, config-driven electronic voting & AGM governance engine.
 */

if (defined('EE_BOOTSTRAPPED')) {
    return;
}
define('EE_BOOTSTRAPPED', true);

ini_set('display_errors', '0');
ini_set('log_errors', '1');
error_reporting(E_ALL);

// Default platform timezone (overridden per-tenant once TenantConfig is resolved)
date_default_timezone_set('Africa/Nairobi');

define('EE_ROOT', __DIR__);
define('EE_FIXTURES_DIR', __DIR__ . '/fixtures');
define('EE_APP_VERSION', trim((string)@file_get_contents(__DIR__ . '/VERSION') ?: '0.1.0'));

// Load optional server-side platform secrets file outside webroot (never tracked in git)
$eePlatformSecrets = [];
foreach ([
    dirname(__DIR__) . '/elections_secrets.php',
    dirname(__DIR__, 2) . '/elections_secrets.php',
    __DIR__ . '/data/platform_secrets.php',
] as $eeSecretsPath) {
    if (is_file($eeSecretsPath) && is_readable($eeSecretsPath)) {
        $loaded = include $eeSecretsPath;
        if (is_array($loaded)) {
            $eePlatformSecrets = $loaded;
            break;
        }
    }
}

/**
 * Resolve a platform-level configuration value from env, outside-webroot secrets file, or default.
 */
function ee_cfg(string $key, ?string $default = null): ?string {
    global $eePlatformSecrets;
    $envVal = getenv($key);
    if ($envVal !== false && $envVal !== '') {
        return $envVal;
    }
    if (isset($eePlatformSecrets[$key]) && is_string($eePlatformSecrets[$key]) && $eePlatformSecrets[$key] !== '') {
        return $eePlatformSecrets[$key];
    }
    return $default;
}

// Configurable storage directories (overridable in tests for complete isolation).
// On shared nginx+Apache hosts where the web root is .../html, store runtime tenants/ and data/
// ONE LEVEL ABOVE html/ so static-file frontends can NEVER serve SQLite DBs, secrets, or raw uploads over HTTP.
$eeDefaultStorageBase = __DIR__;
if (basename(__DIR__) === 'html') {
    $parentDir = dirname(__DIR__);
    if (is_dir($parentDir) && is_writable($parentDir)) {
        $eeDefaultStorageBase = $parentDir;
    }
}
define('EE_TENANTS_DIR', rtrim((string)ee_cfg('EE_TENANTS_DIR', $eeDefaultStorageBase . '/tenants'), '/'));
define('EE_DATA_DIR', rtrim((string)ee_cfg('EE_DATA_DIR', $eeDefaultStorageBase . '/data'), '/'));

// One-time cleanup if an earlier boot created a demo SQLite file inside webroot html/tenants/demo/
if (EE_TENANTS_DIR !== __DIR__ . '/tenants') {
    foreach (['election.sqlite', 'election.sqlite-wal', 'election.sqlite-shm'] as $staleDemoFile) {
        $stalePath = __DIR__ . '/tenants/demo/' . $staleDemoFile;
        if (is_file($stalePath)) {
            @unlink($stalePath);
        }
    }
    if (is_dir(__DIR__ . '/tenants/demo')) {
        @rmdir(__DIR__ . '/tenants/demo');
    }
}

// Trusted environment resolution (never trust request HTTP_HOST header)
$configuredEnv = ee_cfg('APP_ENV');
if ($configuredEnv === 'preview' || $configuredEnv === 'production' || $configuredEnv === 'development') {
    $resolvedEnv = $configuredEnv;
} else {
    $resolvedRoot = str_replace('\\', '/', realpath(__DIR__) ?: __DIR__);
    $resolvedEnv = preg_match('#/preview(?:/|$)#', $resolvedRoot) ? 'preview' : 'production';
}
define('EE_APP_ENV', $resolvedEnv);

// Platform-level HMAC secret (for /setup rate limiting & CSRF helpers)
$platformSecret = ee_cfg('PLATFORM_SECRET');
if ($platformSecret === null || $platformSecret === '') {
    $secretFile = EE_DATA_DIR . '/.platform_key';
    if (!is_dir(EE_DATA_DIR) && !@mkdir(EE_DATA_DIR, 0755, true) && !is_dir(EE_DATA_DIR)) {
        throw new \RuntimeException('Unable to initialize durable platform data directory.');
    }
    // Publish signing key atomically via complete temp file + hardlink (never exposes an empty/partial file)
    $existingKey = (is_file($secretFile) && is_readable($secretFile)) ? trim((string)@file_get_contents($secretFile)) : '';
    if (strlen($existingKey) < 32) {
        $candidate = bin2hex(random_bytes(32));
        $tmpFile = $secretFile . '.tmp.' . bin2hex(random_bytes(8));
        $fp = @fopen($tmpFile, 'wb');
        if ($fp === false) {
            throw new \RuntimeException('Failed to create temporary platform signing key file.');
        }
        try {
            $written = fwrite($fp, $candidate);
            fflush($fp);
        } finally {
            fclose($fp);
        }
        @chmod($tmpFile, 0600);
        if ($written !== strlen($candidate)) {
            @unlink($tmpFile);
            throw new \RuntimeException('Failed to persist platform signing key.');
        }
        // Atomic non-clobbering link; if another process already published a valid key, remove temp and converge
        $linked = @link($tmpFile, $secretFile);
        if (!$linked) {
            // Fallback: if destination is corrupt/empty or link() unsupported, serialize with a dedicated lockfile
            $lockHandle = @fopen($secretFile . '.lock', 'cb');
            if ($lockHandle !== false && @flock($lockHandle, LOCK_EX)) {
                try {
                    $cur = (is_file($secretFile) && is_readable($secretFile)) ? trim((string)@file_get_contents($secretFile)) : '';
                    if (strlen($cur) < 32) {
                        @rename($tmpFile, $secretFile);
                    }
                } finally {
                    @flock($lockHandle, LOCK_UN);
                    fclose($lockHandle);
                }
            }
        }
        if (is_file($tmpFile)) {
            @unlink($tmpFile);
        }
    }
    // Always read back the winning persisted key so concurrent boots converge identically
    $readBack = (is_file($secretFile) && is_readable($secretFile)) ? trim((string)@file_get_contents($secretFile)) : '';
    if ($readBack === '' || strlen($readBack) < 32) {
        throw new \RuntimeException('Durable platform signing key is unavailable or unreadable.');
    }
    $platformSecret = $readBack;
}
define('EE_PLATFORM_SECRET', $platformSecret);

/**
 * Verify Platform Super-Admin credential for /setup.
 * Fails CLOSED when unconfigured in production (never allows blank or hardcoded default credentials).
 */
function ee_is_platform_admin_configured(): bool {
    $hash = (string)ee_cfg('PLATFORM_ADMIN_HASH', '');
    $plain = (string)ee_cfg('PLATFORM_ADMIN_PASSWORD', '');
    return $hash !== '' || $plain !== '';
}

function ee_verify_platform_admin(string $submitted): bool {
    if ($submitted === '') {
        return false;
    }
    $hash = (string)ee_cfg('PLATFORM_ADMIN_HASH', '');
    if ($hash !== '') {
        return password_verify($submitted, $hash);
    }
    $plain = (string)ee_cfg('PLATFORM_ADMIN_PASSWORD', '');
    if ($plain !== '') {
        return hash_equals($plain, $submitted);
    }
    return false;
}

/**
 * Clear all Platform Admin / Setup Organizer session keys, cached dispatch data, and wizard drafts.
 */
function ee_clear_platform_session(): void {
    ee_session_unset(
        '__platform__',
        'setup_authenticated',
        'setup_role',
        'setup_user_id',
        'setup_user_email',
        'setup_user_name',
        'setup_session_version',
        'setup_user_session_version',
        'setup_auth_at',
        'setup_last_activity',
        'setup_csrf',
        'last_created_tenant',
        'last_dispatch_rows',
        'last_dispatch_slug',
        'setup_flash_ok',
        'setup_flash_err',
        'setup_wizard_draft',
        'admin_flash_ok',
        'admin_flash_err'
    );
}

/**
 * Check whether the current session belongs to an active, non-expired Platform Super-Admin.
 */
function ee_is_super_admin_session(int $idleTimeout = 1800, int $absTimeout = 14400): bool {
    if (!ee_session_get('__platform__', 'setup_authenticated', false)) {
        return false;
    }
    if ((string)ee_session_get('__platform__', 'setup_role', '') !== 'super_admin') {
        return false;
    }
    $now = time();
    $authAt = (int)ee_session_get('__platform__', 'setup_auth_at', 0);
    $lastAct = (int)ee_session_get('__platform__', 'setup_last_activity', 0);
    if ($authAt <= 0 || ($now - $authAt) > $absTimeout || ($lastAct > 0 && ($now - $lastAct) > $idleTimeout)) {
        ee_clear_platform_session();
        return false;
    }
    ee_session_set('__platform__', 'setup_last_activity', $now);
    return true;
}

/**
 * Check whether the current session belongs to an active, non-expired Returning Officer for a tenant.
 * Enforces both idle (30 min) and absolute (4 hour) timeouts and cleans up expired sessions.
 */
function ee_is_ro_session(string $tenantSessionKey, int $idleTimeout = 1800, int $absTimeout = 14400): bool {
    if (!(bool)ee_session_get($tenantSessionKey, 'registrar_authenticated', false)) {
        return false;
    }
    $now = time();
    $authAt = (int)ee_session_get($tenantSessionKey, 'ro_auth_at', 0);
    $lastAct = (int)ee_session_get($tenantSessionKey, 'ro_last_activity', 0);
    if ($authAt <= 0 || ($now - $authAt) > $absTimeout || ($lastAct > 0 && ($now - $lastAct) > $idleTimeout)) {
        ee_session_unset($tenantSessionKey, 'registrar_authenticated', 'ro_auth_at', 'ro_last_activity', 'ro_csrf_token');
        return false;
    }
    ee_session_set($tenantSessionKey, 'ro_last_activity', $now);
    return true;
}

/**
 * Check whether the current session belongs to an active, non-expired read-only Election Scrutineer (#207).
 * Strictly isolated from Returning Officer and Super-Admin privileges.
 */
function ee_is_scrutineer_session(string $tenantSessionKey, int $idleTimeout = 1800, int $absTimeout = 14400): bool {
    if (!(bool)ee_session_get($tenantSessionKey, 'scrutineer_authenticated', false)) {
        return false;
    }
    $now = time();
    $authAt = (int)ee_session_get($tenantSessionKey, 'scrutineer_auth_at', 0);
    $lastAct = (int)ee_session_get($tenantSessionKey, 'scrutineer_last_activity', 0);
    if ($authAt <= 0 || ($now - $authAt) > $absTimeout || ($lastAct > 0 && ($now - $lastAct) > $idleTimeout)) {
        ee_session_unset($tenantSessionKey, 'scrutineer_authenticated', 'scrutineer_auth_at', 'scrutineer_last_activity');
        return false;
    }
    ee_session_set($tenantSessionKey, 'scrutineer_last_activity', $now);
    return true;
}

/**
 * Check whether the current session belongs to an active, non-expired Nominations Committee member for a tenant.
 */
function ee_is_committee_session(string $tenantSessionKey, int $idleTimeout = 1800, int $absTimeout = 14400): bool {
    if (ee_is_super_admin_session() || ee_is_ro_session($tenantSessionKey, $idleTimeout, $absTimeout)) {
        return true;
    }
    if (!(bool)ee_session_get($tenantSessionKey, 'committee_authenticated', false)) {
        return false;
    }
    $now = time();
    $authAt = (int)ee_session_get($tenantSessionKey, 'committee_auth_at', 0);
    $lastAct = (int)ee_session_get($tenantSessionKey, 'committee_last_activity', 0);
    if ($authAt <= 0 || ($now - $authAt) > $absTimeout || ($lastAct > 0 && ($now - $lastAct) > $idleTimeout)) {
        ee_session_unset($tenantSessionKey, 'committee_authenticated', 'committee_auth_at', 'committee_last_activity', 'committee_csrf');
        return false;
    }
    ee_session_set($tenantSessionKey, 'committee_last_activity', $now);
    return true;
}

/**
 * Check whether the current session is an authorized operator for a tenant
 * (Platform Super-Admin, tenant Returning Officer, or the approved client organizer who owns the tenant).
 */
function ee_is_tenant_operator_session(\ElectionEngine\TenantConfig $tenant): bool {
    if (ee_is_super_admin_session()) {
        return true;
    }
    if (ee_is_ro_session($tenant->sessionKey())) {
        return true;
    }
    if (
        (bool)ee_session_get('__platform__', 'setup_authenticated', false)
        && (string)ee_session_get('__platform__', 'setup_role', '') === 'client'
    ) {
        $uid = (int)ee_session_get('__platform__', 'setup_user_id', 0);
        $sessVer = (int)ee_session_get('__platform__', 'setup_session_version', 0);
        $now = time();
        $authAt = (int)ee_session_get('__platform__', 'setup_auth_at', 0);
        $lastAct = (int)ee_session_get('__platform__', 'setup_last_activity', 0);
        if ($uid > 0 && $authAt > 0 && ($now - $authAt) <= 14400 && ($lastAct <= 0 || ($now - $lastAct) <= 1800)) {
            $user = \ElectionEngine\PlatformAuth::getUserById($uid);
            if (
                $user !== null
                && (string)($user['status'] ?? '') === 'approved'
                && (int)($user['session_version'] ?? 1) === $sessVer
                && $tenant->ownerUserId !== null
                && $tenant->ownerUserId === $uid
            ) {
                ee_session_set('__platform__', 'setup_last_activity', $now);
                return true;
            }
        }
    }
    return false;
}

/**
 * Resolve trusted canonical HTTPS origin for credential-bearing links (never blindly trusts HTTP_HOST).
 */
function ee_canonical_base_url(): string {
    $configured = trim((string)ee_cfg('APP_CANONICAL_ORIGIN', ''));
    if ($configured === '') {
        $configured = trim((string)ee_cfg('CANONICAL_ORIGIN', ''));
    }
    if ($configured === '') {
        $configured = trim((string)ee_cfg('APP_URL', ''));
    }
    if ($configured !== '') {
        $parsed = parse_url($configured);
        if (is_array($parsed) && !empty($parsed['scheme']) && !empty($parsed['host'])) {
            $scheme = strtolower((string)$parsed['scheme']);
            $host = strtolower((string)$parsed['host']);
            $port = !empty($parsed['port']) ? (':' . (int)$parsed['port']) : '';
            $isLocal = in_array($host, ['localhost', '127.0.0.1'], true);
            if ($scheme === 'https' || ($scheme === 'http' && $isLocal)) {
                return $scheme . '://' . $host . $port;
            }
        }
    }

    if (EE_APP_ENV === 'development' || defined('EE_TESTING') || php_sapi_name() === 'cli-server') {
        $rawHost = (isset($_SERVER['HTTP_HOST']) && is_string($_SERVER['HTTP_HOST'])) ? trim($_SERVER['HTTP_HOST']) : '';
        if (preg_match('/^(localhost|127\.0\.0\.1)(:\d{1,5})?$/i', $rawHost)) {
            return 'http://' . strtolower($rawHost);
        }
    }

    if (EE_APP_ENV === 'preview') {
        return 'https://preview.elections.ericgitonga.com';
    }

    return 'https://elections.ericgitonga.com';
}

/**
 * Dispatch security and privacy headers across all HTML/JSON responses.
 */
function ee_send_security_headers(bool $strictScriptCsp = false): void {
    if (php_sapi_name() === 'cli' || headers_sent()) {
        return;
    }
    header('X-Content-Type-Options: nosniff');
    header('X-Frame-Options: DENY');
    header('Referrer-Policy: no-referrer');
    header('Cache-Control: no-store, no-cache, must-revalidate, max-age=0');
    header('Pragma: no-cache');
    $scriptSrc = $strictScriptCsp ? "script-src 'self'" : "script-src 'self' 'unsafe-inline'";
    header("Content-Security-Policy: default-src 'self'; style-src 'self' 'unsafe-inline'; font-src 'self'; {$scriptSrc}; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; base-uri 'self'; form-action 'self';");
}

/**
 * Tenant-scoped session helpers to enforce strict cross-tenant isolation.
 */
function ee_session_get(string $tenantId, string $key, $default = null) {
    if (!isset($_SESSION['tenants']) || !is_array($_SESSION['tenants'])) {
        return $default;
    }
    if (!isset($_SESSION['tenants'][$tenantId]) || !is_array($_SESSION['tenants'][$tenantId])) {
        return $default;
    }
    return array_key_exists($key, $_SESSION['tenants'][$tenantId])
        ? $_SESSION['tenants'][$tenantId][$key]
        : $default;
}

function ee_session_set(string $tenantId, string $key, $value): void {
    if (!isset($_SESSION['tenants']) || !is_array($_SESSION['tenants'])) {
        $_SESSION['tenants'] = [];
    }
    if (!isset($_SESSION['tenants'][$tenantId]) || !is_array($_SESSION['tenants'][$tenantId])) {
        $_SESSION['tenants'][$tenantId] = [];
    }
    $_SESSION['tenants'][$tenantId][$key] = $value;
}

function ee_session_unset(string $tenantId, string ...$keys): void {
    if (!isset($_SESSION['tenants'][$tenantId]) || !is_array($_SESSION['tenants'][$tenantId])) {
        return;
    }
    foreach ($keys as $k) {
        unset($_SESSION['tenants'][$tenantId][$k]);
    }
}

function ee_csrf_token(string $tenantId, string $bucket = 'csrf_token'): string {
    $tok = ee_session_get($tenantId, $bucket, '');
    if (!is_string($tok) || $tok === '') {
        $tok = bin2hex(random_bytes(24));
        ee_session_set($tenantId, $bucket, $tok);
    }
    return $tok;
}

/**
 * Detect Opera Mini / proxy-transcoding mobile Opera UAs that drop cookies on 303 redirects.
 */
function ee_is_opera_mini_ua(?string $ua = null): bool {
    $agent = $ua ?? ((isset($_SERVER['HTTP_USER_AGENT']) && is_string($_SERVER['HTTP_USER_AGENT'])) ? $_SERVER['HTTP_USER_AGENT'] : '');
    if ($agent === '') {
        return false;
    }
    return (bool)preg_match('/(?:Opera\s+Mini|Opera\s+Mobi|OPR\/\d+\.\d+\.2254\.|OPiOS\/)/i', $agent);
}

function ee_base64url_encode(string $data): string {
    return rtrim(strtr(base64_encode($data), '+/', '-_'), '=');
}

function ee_base64url_decode(string $data): ?string {
    if ($data === '' || !preg_match('/^[A-Za-z0-9\-_]+$/', $data)) {
        return null;
    }
    $padLen = (4 - (strlen($data) % 4)) % 4;
    $decoded = base64_decode(strtr($data . str_repeat('=', $padLen), '-_', '+/'), true);
    return $decoded === false ? null : $decoded;
}

/**
 * Mint a short-lived HMAC-SHA256 stateless proof bound to a tenant's secret, tenantId, and purpose tag.
 */
function ee_sign_stateless_proof(string $secret, string $tenantId, string $purpose, array $payload = [], int $ttlSeconds = 1800): string {
    if ($secret === '') {
        return '';
    }
    $now = time();
    $envelope = [
        'tid' => $tenantId,
        'p'   => $purpose,
        'iat' => $now,
        'exp' => $now + max(60, $ttlSeconds),
        'n'   => bin2hex(random_bytes(10)),
        'd'   => $payload,
    ];
    $json = json_encode($envelope, JSON_UNESCAPED_SLASHES);
    if (!is_string($json)) {
        return '';
    }
    $encoded = ee_base64url_encode($json);
    $sig = hash_hmac('sha256', $encoded, $secret);
    return $encoded . '.' . $sig;
}

/**
 * Verify a stateless HMAC-SHA256 proof against tenant secret, tenantId, purpose, and TTL window.
 */
function ee_verify_stateless_proof(string $secret, string $expectedTenantId, string $proof, string $expectedPurpose): ?array {
    $proof = trim($proof);
    if ($secret === '' || $proof === '' || substr_count($proof, '.') !== 1) {
        return null;
    }
    [$encoded, $sig] = explode('.', $proof, 2);
    if ($encoded === '' || $sig === '' || !preg_match('/^[0-9a-f]{64}$/', $sig)) {
        return null;
    }
    $expectedSig = hash_hmac('sha256', $encoded, $secret);
    if (!hash_equals($expectedSig, $sig)) {
        return null;
    }
    $rawJson = ee_base64url_decode($encoded);
    if ($rawJson === null) {
        return null;
    }
    $envelope = json_decode($rawJson, true);
    if (!is_array($envelope)) {
        return null;
    }
    if (($envelope['tid'] ?? '') !== $expectedTenantId || ($envelope['p'] ?? '') !== $expectedPurpose) {
        return null;
    }
    $now = time();
    $iat = isset($envelope['iat']) ? (int)$envelope['iat'] : 0;
    $exp = isset($envelope['exp']) ? (int)$envelope['exp'] : 0;
    if ($iat <= 0 || $exp <= 0 || $now > $exp || $iat > ($now + 60)) {
        return null;
    }
    return (isset($envelope['d']) && is_array($envelope['d'])) ? $envelope['d'] : [];
}

/**
 * Defense-in-depth same-origin verification for stateless fallback POSTs.
 */
function ee_is_same_origin_post(): bool {
    $fetchSite = (isset($_SERVER['HTTP_SEC_FETCH_SITE']) && is_string($_SERVER['HTTP_SEC_FETCH_SITE']))
        ? strtolower(trim($_SERVER['HTTP_SEC_FETCH_SITE']))
        : '';
    if ($fetchSite === 'cross-site') {
        return false;
    }
    $origin = (isset($_SERVER['HTTP_ORIGIN']) && is_string($_SERVER['HTTP_ORIGIN']))
        ? trim($_SERVER['HTTP_ORIGIN'])
        : '';
    $host = (isset($_SERVER['HTTP_HOST']) && is_string($_SERVER['HTTP_HOST']))
        ? strtolower(trim($_SERVER['HTTP_HOST']))
        : '';
    if ($origin !== '' && $origin !== 'null' && $host !== '') {
        $parsed = parse_url($origin);
        if (!is_array($parsed) || empty($parsed['host'])) {
            return false;
        }
        $originHost = strtolower($parsed['host']);
        if (!empty($parsed['port'])) {
            $originHost .= ':' . (int)$parsed['port'];
        }
        $hostNoPort = preg_replace('/:\d+$/', '', $host);
        $originNoPort = preg_replace('/:\d+$/', '', $originHost);
        if ($originHost !== $host && $originNoPort !== $hostNoPort) {
            return false;
        }
    }
    return true;
}

/**
 * Start secure PHP session (when running under HTTP SAPI).
 */
function ee_start_session(bool $strictScriptCsp = false): void {
    if (php_sapi_name() !== 'cli' && session_status() === PHP_SESSION_NONE) {
        ini_set('session.use_strict_mode', '1');
        ini_set('session.cookie_httponly', '1');
        ini_set('session.use_only_cookies', '1');
        ini_set('session.cookie_samesite', 'Lax');
        $isHttps = (!empty($_SERVER['HTTPS']) && $_SERVER['HTTPS'] !== 'off')
            || (($_SERVER['SERVER_PORT'] ?? '') == '443')
            || (
                strtolower(trim((string)($_SERVER['HTTP_X_FORWARDED_PROTO'] ?? ''))) === 'https'
                && \ElectionEngine\VoteEngine::isTrustedCloudflareProxy((string)($_SERVER['REMOTE_ADDR'] ?? ''))
            );
        if ($isHttps) {
            ini_set('session.cookie_secure', '1');
        }
        session_start();
    }
    ee_send_security_headers($strictScriptCsp);
}

/**
 * Render GitHub-style persistent 2-step Purge Instance Confirmation Modal (#214):
 * Step 1: Explicit intent check ("No, Keep Instance" vs "Yes, I am sure — Proceed").
 * Step 2: Type exact Organization Name to unlock the final Purge submit button.
 * Strict CSP-compliant (zero inline JS; wired by /assets/js/purge-confirm-modal.js).
 */
function ee_render_purge_confirm_modal(
    string $csrfToken,
    string $actionUrl = '/admin',
    string $actionFieldName = 'admin_action',
    string $actionFieldValue = 'purge_tenant'
): string {
    $escCsrf = htmlspecialchars($csrfToken, ENT_QUOTES, 'UTF-8');
    $escActionUrl = htmlspecialchars($actionUrl, ENT_QUOTES, 'UTF-8');
    $escActionField = htmlspecialchars($actionFieldName, ENT_QUOTES, 'UTF-8');
    $escActionVal = htmlspecialchars($actionFieldValue, ENT_QUOTES, 'UTF-8');

    return <<<HTML
<div id="ee-purge-confirm-modal" class="purge-modal-overlay" hidden>
  <div class="purge-modal-dialog" role="dialog" aria-modal="true" aria-labelledby="purge-modal-title">
    <div class="purge-modal-header">
      <h3 id="purge-modal-title" class="purge-modal-title">&#9888;&#65039; Purge Election Instance</h3>
      <button type="button" id="btn-purge-modal-close" class="purge-modal-close" aria-label="Close">&times;</button>
    </div>

    <div class="purge-modal-body">
      <div class="purge-modal-warning">
        <strong>Unexpected bad things will happen if you don't read this!</strong><br>
        This will permanently purge <strong id="purge-modal-org-label"></strong> (<code id="purge-modal-slug-label"></code>), all of its election records, ballots, voter codes, and uploaded media. This action cannot be undone.
      </div>

      <!-- STEP 1: Explicit intent confirmation -->
      <div id="purge-modal-step-1">
        <p class="purge-modal-step1-question">
          Are you sure you know what you are doing and want to permanently purge this election instance?
        </p>
        <div class="purge-modal-actions purge-modal-actions-end">
          <button type="button" id="btn-purge-step1-cancel" class="btn btn-secondary">No, Keep Instance</button>
          <button type="button" id="btn-purge-step1-yes" class="btn btn-danger-solid">Yes, I am sure &mdash; Proceed</button>
        </div>
      </div>

      <!-- STEP 2: Type exact organization name to unlock final purge button -->
      <form id="purge-modal-step-2" method="POST" action="{$escActionUrl}" class="purge-modal-step2-form" hidden>
        <input type="hidden" name="csrf_token" value="{$escCsrf}">
        <input type="hidden" name="{$escActionField}" id="purge-modal-action-field" value="{$escActionVal}">
        <input type="hidden" name="slug" id="purge-modal-slug-input" value="">
        <input type="hidden" name="expected_instance_id" id="purge-modal-instance-id-input" value="">

        <label for="purge-confirm-name-input" class="purge-modal-input-label">
          To confirm purge, type <strong id="purge-modal-expected-name" class="purge-modal-expected-name"></strong> in the box below:
        </label>
        <input type="text" id="purge-confirm-name-input" name="confirm_org_name" class="purge-modal-input"
          autocomplete="off" spellcheck="false" placeholder="Type the exact organization name..." required>

        <div class="purge-modal-actions">
          <button type="button" id="btn-purge-step2-cancel" class="btn btn-secondary">Cancel</button>
          <button type="submit" id="btn-purge-final-submit" class="btn btn-danger-solid purge-modal-submit-btn" disabled>
            &#128465;&#65039; I understand, purge this instance
          </button>
        </div>
      </form>
    </div>
  </div>
</div>
HTML;
}
