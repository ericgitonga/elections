<?php
/**
 * Safe media streamer for tenant-uploaded logos, candidate portraits, and PDFs.
 * Enforces strict filename allowlist, publication authorization (#219 H-02), and serves
 * strictly from tenants/<slug>/uploads/.
 *
 * Authorization policy:
 *  - Publicly published assets referenced in live config.json (logoUrl, governingDocumentUrl,
 *    or published candidate portraits) are served publicly with short revalidating cache headers.
 *  - Unpublished draft nominee portraits referenced only in active (non-declined) nomination_decisions
 *    require an authenticated tenant Returning Officer or Platform Super-Admin session and are
 *    served strictly with `Cache-Control: private, no-store, max-age=0`.
 *  - Unlisted, declined, replaced, or orphaned files on disk always return 404 Not Found.
 */

use ElectionEngine\Database;
use ElectionEngine\TenantConfig;

/** @var \ElectionEngine\TenantConfig $tenant */
/** @var string $mediaFile */

if (!preg_match('/^[a-zA-Z0-9_-]+\.(png|jpg|jpeg|webp|pdf|docx|txt)$/i', $mediaFile)) {
    http_response_code(400);
    header('Cache-Control: private, no-store, max-age=0');
    exit('Invalid media filename.');
}

$uploadsDir = realpath($tenant->tenantDir . '/uploads');
$fullPath = $uploadsDir !== false ? realpath($uploadsDir . '/' . $mediaFile) : false;

if ($uploadsDir === false || $fullPath === false || !str_starts_with($fullPath, $uploadsDir . DIRECTORY_SEPARATOR) || !is_file($fullPath)) {
    http_response_code(404);
    header('Cache-Control: private, no-store, max-age=0');
    exit('Media file not found.');
}

$normalizedFile = strtolower($mediaFile);
$publishedMap = $tenant->getPublishedMediaFilenames();
$isPublishedPublic = isset($publishedMap[$normalizedFile]);

if (!$isPublishedPublic) {
    // Unpublished draft or unlisted asset: require authenticated tenant RO or Super-Admin session
    ee_start_session(true);
    $isAuthorizedOperator = ee_is_ro_session($tenant->sessionKey()) || ee_is_super_admin_session();
    if (!$isAuthorizedOperator) {
        http_response_code(404);
        header('Cache-Control: private, no-store, max-age=0');
        exit('Media file not found.');
    }

    // Even for authorized operators, only allow active (non-declined) draft nominee photos — never orphaned/unlisted files
    $isActiveDraftPhoto = false;
    try {
        $pdo = Database::forTenant($tenant);
        $stmt = $pdo->query("SELECT photo_url FROM nomination_decisions WHERE status != 'declined' AND photo_url IS NOT NULL AND photo_url != ''");
        $rows = $stmt ? $stmt->fetchAll(\PDO::FETCH_COLUMN) : [];
        if (is_array($rows)) {
            foreach ($rows as $pu) {
                $draftName = TenantConfig::extractMediaFilename((string)$pu);
                if ($draftName !== null && $draftName === $normalizedFile) {
                    $isActiveDraftPhoto = true;
                    break;
                }
            }
        }
    } catch (\Throwable $e) {
        $isActiveDraftPhoto = false;
    }

    if (!$isActiveDraftPhoto) {
        http_response_code(404);
        header('Cache-Control: private, no-store, max-age=0');
        exit('Media file not found.');
    }
}

$ext = strtolower(pathinfo($fullPath, PATHINFO_EXTENSION));
$mimeMap = [
    'png'  => 'image/png',
    'jpg'  => 'image/jpeg',
    'jpeg' => 'image/jpeg',
    'webp' => 'image/webp',
    'pdf'  => 'application/pdf',
    'docx' => 'application/vnd.openxmlformats-officedocument.wordprocessingml.document',
    'txt'  => 'text/plain; charset=utf-8',
];
$mime = $mimeMap[$ext] ?? 'application/octet-stream';

header('Content-Type: ' . $mime);
header('X-Content-Type-Options: nosniff');
if ($isPublishedPublic) {
    // Immediate withdrawal propagation (#219 H-02): force origin revalidation on every request with strong ETag
    $etag = '"' . sha1($tenant->instanceId . '|' . $normalizedFile . '|' . (string)filemtime($fullPath) . '|' . (string)filesize($fullPath)) . '"';
    header('Cache-Control: public, no-cache, must-revalidate');
    header('ETag: ' . $etag);
    $ifNoneMatch = trim((string)($_SERVER['HTTP_IF_NONE_MATCH'] ?? ''));
    if ($ifNoneMatch !== '' && ($ifNoneMatch === $etag || $ifNoneMatch === 'W/' . $etag)) {
        http_response_code(304);
        exit;
    }
} else {
    header('Cache-Control: private, no-store, max-age=0');
    header('Pragma: no-cache');
    header('Vary: Cookie');
}
header('Content-Length: ' . (string)filesize($fullPath));
if (in_array($ext, ['pdf', 'docx', 'txt'], true)) {
    // Always serve uploaded documents as downloads with strict sandbox CSP to isolate active content from election origin
    header('Content-Security-Policy: sandbox');
    $safeDownloadName = preg_replace('/[^a-zA-Z0-9._-]/', '_', basename($fullPath));
    header('Content-Disposition: attachment; filename="' . $safeDownloadName . '"');
}
readfile($fullPath);
exit;
