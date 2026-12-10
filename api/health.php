<?php
require_once __DIR__ . '/../bootstrap.php';
require_once __DIR__ . '/../src/TenantConfig.php';
require_once __DIR__ . '/../src/Database.php';
require_once __DIR__ . '/../src/VoteEngine.php';
require_once __DIR__ . '/../src/TenantManager.php';

use ElectionEngine\Database;
use ElectionEngine\TenantManager;

header('Content-Type: application/json; charset=utf-8');
header('X-Content-Type-Options: nosniff');
header('Cache-Control: no-store, no-cache, must-revalidate, max-age=0');

$status = 'ok';
$dbConnected = false;
$schemaReady = false;
$error = null;
$activeTenantLabel = 'demo';

$httpCode = 200;
try {
    $singleSlug = trim((string)ee_cfg('SINGLE_TENANT_SLUG', ''));
    if ($singleSlug !== '') {
        $activeTenantLabel = $singleSlug;
        if (!TenantManager::tenantExists($singleSlug)) {
            $status = 'error';
            $error = 'Configured standalone tenant not found';
            $httpCode = 503;
            $tenant = null;
        } else {
            $tenant = TenantManager::loadTenant($singleSlug, '');
            if ($tenant === null) {
                $status = 'error';
                $error = 'Configured standalone tenant could not be loaded';
                $httpCode = 503;
            }
        }
    } else {
        $tenant = TenantManager::loadDemo('');
    }
    if ($tenant !== null) {
        $activeTenantLabel = $tenant->tenantId;
        $pdo = Database::forTenant($tenant);
        $dbConnected = true;

        $closedVal = $pdo->query("SELECT setting_value FROM election_settings WHERE setting_key = 'polls_closed'")->fetchColumn();
        $hasVoters = ((int)$pdo->query('SELECT COUNT(*) FROM voters')->fetchColumn()) > 0;
        $schemaReady = ($closedVal === '0' || $closedVal === '1') && $hasVoters;
        if (!$schemaReady) {
            $status = 'error';
            $error = $hasVoters ? 'Election settings state invalid' : 'Electorate not initialized';
            $httpCode = 500;
        }
    }
} catch (\Throwable $e) {
    $status = 'error';
    error_log('Health check error: ' . $e->getMessage());
    $error = 'Database check failed';
    $httpCode = 500;
}

// Operational readiness strictly scoped (zero electorate/ballot/tenant counts exposed publicly)
$realRoot = realpath(EE_ROOT) ?: EE_ROOT;
$realTenants = realpath(EE_TENANTS_DIR) ?: EE_TENANTS_DIR;
$storageIsolated = !str_starts_with(str_replace('\\', '/', $realTenants) . '/', str_replace('\\', '/', $realRoot) . '/');
$releaseSha = is_file(EE_ROOT . '/.release_sha') ? trim((string)@file_get_contents(EE_ROOT . '/.release_sha')) : '';

$response = [
    'status'             => $status,
    'app'                => 'societies-elections',
    'version'            => EE_APP_VERSION,
    'release_sha'        => $releaseSha !== '' ? $releaseSha : null,
    'env'                => EE_APP_ENV,
    'default_tenant'     => $activeTenantLabel,
    'database_connected' => $dbConnected,
    'schema_ready'       => $schemaReady,
    'storage_isolated'   => $storageIsolated,
    'timestamp'          => date('c'),
];

if ($error !== null) {
    $response['error'] = $error;
    http_response_code($httpCode >= 400 ? $httpCode : 500);
} else {
    http_response_code(200);
}

echo json_encode($response, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES);
