<?php
/**
 * Safe media streamer for tenant-uploaded logos, candidate portraits, and PDFs.
 * Enforces strict filename allowlist and serves strictly from tenants/<slug>/uploads/.
 */

/** @var \ElectionEngine\TenantConfig $tenant */
/** @var string $mediaFile */

if (!preg_match('/^[a-zA-Z0-9_-]+\.(png|jpg|jpeg|webp|pdf|docx|txt)$/i', $mediaFile)) {
    http_response_code(400);
    exit('Invalid media filename.');
}

$uploadsDir = realpath($tenant->tenantDir . '/uploads');
$fullPath = $uploadsDir !== false ? realpath($uploadsDir . '/' . $mediaFile) : false;

if ($uploadsDir === false || $fullPath === false || !str_starts_with($fullPath, $uploadsDir . DIRECTORY_SEPARATOR) || !is_file($fullPath)) {
    http_response_code(404);
    exit('Media file not found.');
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
header('Content-Length: ' . (string)filesize($fullPath));
header('X-Content-Type-Options: nosniff');
header('Cache-Control: public, max-age=86400');
if (in_array($ext, ['pdf', 'docx', 'txt'], true)) {
    // Always serve uploaded documents as downloads with strict sandbox CSP to isolate active content from election origin
    header('Content-Security-Policy: sandbox');
    $safeDownloadName = preg_replace('/[^a-zA-Z0-9._-]/', '_', basename($fullPath));
    header('Content-Disposition: attachment; filename="' . $safeDownloadName . '"');
}
readfile($fullPath);
exit;
