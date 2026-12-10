<?php
// Enforce FTPS deployment maintenance gate before loading router or any application files
$eeMaintFile = __DIR__ . '/.maintenance_deploy.json';
if (is_file($eeMaintFile)) {
    $eeMaintRaw = @file_get_contents($eeMaintFile);
    $eeMaint = is_string($eeMaintRaw) ? json_decode($eeMaintRaw, true) : null;
    $eeRollbackFailed = is_array($eeMaint) && !empty($eeMaint['rollback_failed']);
    $eeStartedAt = is_array($eeMaint) ? (int)($eeMaint['started_at_ts'] ?? 0) : 0;
    $eeIsActive = !is_array($eeMaint) || !empty($eeMaint['active']);
    // Fail closed indefinitely while active, rollback_failed, or unreadable — never auto-reopen a half-promoted release
    if ($eeRollbackFailed || !is_array($eeMaint) || $eeIsActive) {
        http_response_code(503);
        header('Retry-After: 30');
        header('Cache-Control: no-store, no-cache, must-revalidate');
        header('Content-Type: text/html; charset=utf-8');
        echo '<!DOCTYPE html><html lang="en"><head><meta charset="UTF-8"><meta name="viewport" content="width=device-width,initial-scale=1.0"><title>System Update In Progress</title></head><body style="font-family:system-ui,-apple-system,sans-serif;max-width:540px;margin:4rem auto;padding:1.5rem;text-align:center;"><h1>System Update In Progress</h1><p>The election portal is briefly paused while a release update completes. Please wait a moment and refresh your browser.</p></body></html>';
        exit;
    }
}
require __DIR__ . '/router.php';
