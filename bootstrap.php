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
    if (is_file($secretFile) && is_readable($secretFile)) {
        $platformSecret = trim((string)file_get_contents($secretFile));
    }
    if ($platformSecret === null || $platformSecret === '') {
        if (!is_dir(EE_DATA_DIR)) {
            @mkdir(EE_DATA_DIR, 0755, true);
        }
        $platformSecret = bin2hex(random_bytes(32));
        @file_put_contents($secretFile, $platformSecret, LOCK_EX);
        @chmod($secretFile, 0600);
    }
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
        ee_session_unset('__platform__', 'setup_authenticated', 'setup_role', 'setup_user_id', 'setup_user_email', 'setup_user_name', 'setup_auth_at', 'setup_last_activity', 'setup_csrf');
        return false;
    }
    ee_session_set('__platform__', 'setup_last_activity', $now);
    return true;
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
        if ((!empty($_SERVER['HTTPS']) && $_SERVER['HTTPS'] !== 'off') || (($_SERVER['SERVER_PORT'] ?? '') == '443')) {
            ini_set('session.cookie_secure', '1');
        }
        session_start();
    }
    ee_send_security_headers($strictScriptCsp);
}
