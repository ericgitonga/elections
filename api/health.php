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

try {
    $singleSlug = trim((string)ee_cfg('SINGLE_TENANT_SLUG', ''));
    $tenant = ($singleSlug !== '' && TenantManager::tenantExists($singleSlug))
        ? TenantManager::loadTenant($singleSlug, '')
        : TenantManager::loadDemo('');
    $activeTenantLabel = $tenant->tenantId;
    $pdo = Database::forTenant($tenant);
    $dbConnected = true;

    $closedVal = $pdo->query("SELECT setting_value FROM election_settings WHERE setting_key = 'polls_closed'")->fetchColumn();
    $hasVoters = ((int)$pdo->query('SELECT COUNT(*) FROM voters')->fetchColumn()) > 0;
    $schemaReady = ($closedVal === '0' || $closedVal === '1') && $hasVoters;
    if (!$schemaReady) {
        $status = 'error';
        $error = $hasVoters ? 'Election settings state invalid' : 'Electorate not initialized';
    }
} catch (\Throwable $e) {
    $status = 'error';
    error_log('Health check error: ' . $e->getMessage());
    $error = 'Database check failed';
}

// Operational readiness strictly scoped (zero electorate/ballot/tenant counts exposed publicly)
$realRoot = realpath(EE_ROOT) ?: EE_ROOT;
$realTenants = realpath(EE_TENANTS_DIR) ?: EE_TENANTS_DIR;
$storageIsolated = !str_starts_with(str_replace('\\', '/', $realTenants) . '/', str_replace('\\', '/', $realRoot) . '/');

$response = [
    'status'             => $status,
    'app'                => 'societies-elections',
    'version'            => EE_APP_VERSION,
    'env'                => EE_APP_ENV,
    'default_tenant'     => $activeTenantLabel,
    'database_connected' => $dbConnected,
    'schema_ready'       => $schemaReady,
    'storage_isolated'   => $storageIsolated,
    'timestamp'          => date('c'),
];

if ($error !== null) {
    $response['error'] = $error;
    http_response_code(500);
} else {
    http_response_code(200);
}

echo json_encode($response, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES);
