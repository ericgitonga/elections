<?php
/**
 * Public Cryptographic Verification & Bulletin Board (/<slug>/verify — #206).
 *
 * Allows any voter, candidate, or independent auditor to:
 *  1. Inspect the tenant's pre-published Ed25519 (or HMAC-SHA256) public verification key.
 *  2. Inspect the live or sealed SHA-256 Merkle root, hash-chain tip, and accounting invariant status.
 *  3. Verify that their personal Ballot Receipt ID is included in the immutable ballot ledger
 *     (post-closure / publication, confirming inclusion without ever revealing selections).
 *  4. Download the self-contained JSON verification bundle (?download=verify_bundle) once sealed & published.
 *
 * Expected variable from router.php:
 *   \ElectionEngine\TenantConfig $tenant
 */

use ElectionEngine\VoteEngine;

ee_start_session(true);
ee_send_security_headers(true);

$engine = new VoteEngine($tenant);
try {
    $engine->recordVisit($_SERVER['REQUEST_URI'] ?? $tenant->url('verify'), (string)ee_session_get($tenant->sessionKey(), 'verified_voter_token', ''));
} catch (\Throwable $ignored) {
}

$sessKey = $tenant->sessionKey();
$pollsClosed = $engine->isPollsFormallyClosed();
$resultsPublished = $engine->isResultsPublished();
$isPrivileged = ee_is_ro_session($sessKey) || ee_is_super_admin_session() || ee_is_scrutineer_session($sessKey);
$canInspectBoard = $pollsClosed && ($resultsPublished || $isPrivileged || $tenant->isDemo);

$board = $engine->getPublicBulletinBoard();
$invariants = $engine->verifyElectionInvariants();
$seal = $engine->getCertifiedCryptoSeal();
$sealVerified = false;
if (is_array($seal) && !empty($seal['canonical_message']) && !empty($seal['signature'])) {
    $sealVerified = $tenant->verifyDigestSignature(
        (string)$seal['canonical_message'],
        (string)$seal['signature'],
        (string)($seal['public_key'] ?? $tenant->signingPublicKey),
        (string)($seal['algorithm'] ?? $tenant->signingAlgorithm)
    );
}

// Receipt inclusion lookup (strictly gated until polls are closed & published, or authorized auditor/demo)
$lookupId = strtoupper(trim((string)($_GET['ballot_id'] ?? '')));
$lookupResult = null;
$lookupError = '';
if ($lookupId !== '') {
    if (!$canInspectBoard) {
        $lookupError = 'Receipt inclusion lookup opens automatically once polls are formally closed and results are published.';
    } elseif (!$tenant->isValidBallotId($lookupId)) {
        $lookupError = 'The ballot receipt code format is not valid for this election (' . $tenant->shortCode . '-...).';
    } else {
        $lookupResult = $engine->findBallotReceiptOnBoard($lookupId);
        if ($lookupResult === null) {
            $lookupError = 'No cast ballot matching that receipt reference was found on the ledger.';
        }
    }
}

$pageTitle = 'Cryptographic Verification & Bulletin Board';
$pageSubtitle = 'Independent Ballot Inclusion & Tally Seal Audit';
require EE_ROOT . '/src/Views/layout_top.php';
?>

<nav class="breadcrumb-nav" aria-label="Breadcrumb">
    <ol class="breadcrumb-list">
        <li><a href="<?= htmlspecialchars($tenant->url()) ?>">Home</a></li>
        <li aria-current="page">Cryptographic Verification</li>
    </ol>
</nav>

<article class="card card-gold">
    <div style="display:flex;flex-wrap:wrap;justify-content:space-between;align-items:center;gap:0.75rem;margin-bottom:1rem;">
        <span class="status-pill status-pill-gold">
            <?= $pollsClosed ? 'Polls Sealed &bull; Signed Tally Certificate Active' : 'Pre-Closure Public Key &amp; Ledger Status' ?>
        </span>
        <div style="display:flex;gap:0.5rem;flex-wrap:wrap;">
            <?php if ($canInspectBoard): ?>
                <a href="<?= htmlspecialchars($tenant->url('report?download=verify_bundle')) ?>" class="btn btn-primary" style="padding:0.4rem 0.85rem;font-size:0.84rem;">&#128274; Download Verification Bundle (JSON)</a>
            <?php endif; ?>
            <a href="<?= htmlspecialchars($tenant->url()) ?>" class="btn btn-secondary" style="padding:0.4rem 0.85rem;font-size:0.84rem;">&larr; Ballot Portal</a>
        </div>
    </div>

    <h2 class="ballot-title" style="margin-bottom:0.45rem;">Independent Election Verification &mdash; <?= htmlspecialchars($tenant->orgName) ?></h2>
    <p style="color:var(--text-secondary);line-height:1.6;margin-bottom:1.25rem;">
        Every cast ballot in <strong><?= htmlspecialchars($tenant->electionTitle) ?></strong> is chained into an append-only SHA-256 cryptographic ledger and sealed at poll closure with this organization&rsquo;s dedicated signing key. Neither candidate choices nor voter identities appear on the bulletin board.
    </p>

    <div style="display:grid;grid-template-columns:repeat(auto-fit,minmax(220px,1fr));gap:0.85rem;margin-bottom:1.35rem;">
        <div style="background:#f8fafc;border:1px solid #e2e8f0;border-radius:8px;padding:0.9rem;">
            <div style="font-size:0.74rem;text-transform:uppercase;letter-spacing:0.05em;color:#64748b;font-weight:700;">Signing Algorithm &amp; Key Fingerprint</div>
            <div style="font-size:1.02rem;font-weight:700;color:var(--brand-primary-dark);margin-top:0.25rem;">
                <?= htmlspecialchars((string)$board['algorithm']) ?> &bull; <code><?= htmlspecialchars((string)$board['key_fingerprint']) ?></code>
            </div>
        </div>
        <div style="background:#f8fafc;border:1px solid #e2e8f0;border-radius:8px;padding:0.9rem;">
            <div style="font-size:0.74rem;text-transform:uppercase;letter-spacing:0.05em;color:#64748b;font-weight:700;">Ledger Ballots Recorded</div>
            <div style="font-size:1.02rem;font-weight:700;color:var(--brand-primary-dark);margin-top:0.25rem;">
                <?= (int)$board['ballots_count'] ?> Primary<?= ((int)$board['runoff_count'] > 0) ? (' &bull; ' . (int)$board['runoff_count'] . ' Run-Off') : '' ?>
            </div>
        </div>
        <div style="background:#f8fafc;border:1px solid #e2e8f0;border-radius:8px;padding:0.9rem;">
            <div style="font-size:0.74rem;text-transform:uppercase;letter-spacing:0.05em;color:#64748b;font-weight:700;">Accounting Invariants</div>
            <div style="font-size:1.02rem;font-weight:700;color:<?= !empty($invariants['ok']) ? '#166534' : '#b91c1c' ?>;margin-top:0.25rem;">
                <?= !empty($invariants['ok']) ? ('&#10003; All ' . count($invariants['checks']) . ' Checks Passed') : '&#9888; Violation Detected' ?>
            </div>
        </div>
        <div style="background:#f8fafc;border:1px solid #e2e8f0;border-radius:8px;padding:0.9rem;">
            <div style="font-size:0.74rem;text-transform:uppercase;letter-spacing:0.05em;color:#64748b;font-weight:700;">Closure Signature Seal</div>
            <div style="font-size:1.02rem;font-weight:700;color:<?= $sealVerified ? '#166534' : '#475569' ?>;margin-top:0.25rem;">
                <?= $sealVerified ? '&#10003; Verified Authentic' : ($pollsClosed ? '&#9888; Unverified' : 'Pending Poll Closure') ?>
            </div>
        </div>
    </div>

    <section style="background:#0f172a;color:#e2e8f0;border-radius:10px;padding:1rem 1.15rem;margin-bottom:1.4rem;font-family:ui-monospace,SFMono-Regular,Menlo,monospace;font-size:0.78rem;line-height:1.65;overflow-x:auto;">
        <div><strong style="color:#f6c95e;">PUBLIC KEY (<?= htmlspecialchars((string)$board['algorithm']) ?>):</strong> <?= htmlspecialchars((string)($board['public_key'] !== '' ? $board['public_key'] : 'HMAC-SHA256 Server-Verified Seal')) ?></div>
        <div><strong style="color:#f6c95e;">MERKLE ROOT (SHA-256):</strong> <?= htmlspecialchars((string)$board['merkle_root']) ?></div>
        <div><strong style="color:#f6c95e;">CHAIN TIP (SHA-256):</strong> <?= htmlspecialchars((string)$board['chain_tip']) ?></div>
        <?php if (is_array($seal) && !empty($seal['signature'])): ?>
            <div><strong style="color:#86efac;">CLOSURE SIGNATURE:</strong> <?= htmlspecialchars((string)$seal['signature']) ?></div>
            <div><strong style="color:#86efac;">SIGNED AT:</strong> <?= htmlspecialchars((string)($seal['signed_at'] ?? '')) ?></div>
        <?php endif; ?>
    </section>

    <section style="margin-bottom:1.5rem;">
        <h3 style="font-family:var(--font-heading);font-size:1.06rem;color:var(--brand-primary-dark);margin-bottom:0.5rem;">Verify Your Ballot Receipt Inclusion</h3>
        <p style="font-size:0.88rem;color:var(--text-secondary);margin-bottom:0.75rem;">
            Enter the anonymous Ballot Reference ID from your voting receipt to confirm that your ballot is recorded in the sealed ledger. Your candidate selections are never displayed.
        </p>
        <form method="GET" action="<?= htmlspecialchars($tenant->url('verify')) ?>" style="display:flex;gap:0.6rem;flex-wrap:wrap;align-items:center;">
            <label for="verify_ballot_id" class="sr-only">Ballot Receipt Reference ID</label>
            <input id="verify_ballot_id" type="text" name="ballot_id" value="<?= htmlspecialchars($lookupId) ?>" placeholder="e.g. <?= htmlspecialchars($tenant->shortCode) ?>-A1B2C3D4E5F6" style="flex:1 1 260px;padding:0.55rem 0.75rem;border:1px solid #cbd5e1;border-radius:6px;font-family:monospace;font-size:0.9rem;">
            <button type="submit" class="btn btn-primary" style="padding:0.55rem 1.1rem;font-size:0.88rem;">Check Receipt</button>
        </form>

        <?php if ($lookupError !== ''): ?>
            <div style="margin-top:0.85rem;padding:0.75rem 1rem;border-radius:8px;background:#fef2f2;border:1px solid #fecaca;color:#991b1b;font-size:0.88rem;">
                <?= htmlspecialchars($lookupError) ?>
            </div>
        <?php elseif (is_array($lookupResult)): ?>
            <div style="margin-top:0.85rem;padding:0.85rem 1rem;border-radius:8px;background:#f0fdf4;border:1px solid #86efac;color:#166534;font-size:0.88rem;line-height:1.6;">
                <strong>&#10003; Receipt Verified on Immutable Ledger</strong><br>
                Ballot Reference: <code><?= htmlspecialchars((string)$lookupResult['ballot_id']) ?></code>
                &bull; Ledger: <strong><?= htmlspecialchars((string)$lookupResult['ledger']) ?></strong>
                &bull; Chain Sequence: <strong>#<?= (int)$lookupResult['chain_seq'] ?></strong>
                &bull; Date: <strong><?= htmlspecialchars((string)$lookupResult['cast_date']) ?></strong><br>
                SHA-256 Digest: <code style="word-break:break-all;"><?= htmlspecialchars((string)$lookupResult['ballot_hash']) ?></code>
            </div>
        <?php endif; ?>
    </section>

    <section style="margin-bottom:1.5rem;">
        <h3 style="font-family:var(--font-heading);font-size:1.06rem;color:var(--brand-primary-dark);margin-bottom:0.5rem;">Mechanical Accounting Invariant Report</h3>
        <div style="overflow-x:auto;">
            <table class="results-table" style="width:100%;border-collapse:collapse;font-size:0.86rem;">
                <thead>
                    <tr>
                        <th style="text-align:left;padding:0.5rem;border-bottom:2px solid var(--border-color);">Invariant</th>
                        <th style="text-align:left;padding:0.5rem;border-bottom:2px solid var(--border-color);">Status</th>
                        <th style="text-align:left;padding:0.5rem;border-bottom:2px solid var(--border-color);">Verification Detail</th>
                    </tr>
                </thead>
                <tbody>
                    <?php foreach ($invariants['checks'] as $chk): ?>
                    <tr>
                        <td style="padding:0.5rem;border-bottom:1px solid var(--border-color);"><strong><?= htmlspecialchars((string)$chk['label']) ?></strong></td>
                        <td style="padding:0.5rem;border-bottom:1px solid var(--border-color);color:<?= !empty($chk['passed']) ? '#166534' : '#b91c1c' ?>;font-weight:700;">
                            <?= !empty($chk['passed']) ? '&#10003; PASS' : '&#10007; FAIL' ?>
                        </td>
                        <td style="padding:0.5rem;border-bottom:1px solid var(--border-color);color:var(--text-secondary);"><?= htmlspecialchars((string)$chk['detail']) ?></td>
                    </tr>
                    <?php endforeach; ?>
                </tbody>
            </table>
        </div>
    </section>

    <section>
        <h3 style="font-family:var(--font-heading);font-size:1.06rem;color:var(--brand-primary-dark);margin-bottom:0.5rem;">Public Anonymized Bulletin Board</h3>
        <?php if (!$canInspectBoard): ?>
            <p style="font-size:0.88rem;color:var(--text-secondary);background:#f8fafc;border:1px solid #e2e8f0;border-radius:8px;padding:0.85rem 1rem;">
                The anonymized list of cast ballot hashes and the downloadable JSON verification bundle become publicly available as soon as the Returning Officer formally closes the polls and publishes the election report.
            </p>
        <?php elseif (empty($board['ballots'])): ?>
            <p style="font-size:0.88rem;color:var(--text-secondary);">No official ballots have been recorded yet.</p>
        <?php else: ?>
            <div style="overflow-x:auto;max-height:360px;overflow-y:auto;border:1px solid var(--border-color);border-radius:8px;">
                <table class="results-table" style="width:100%;border-collapse:collapse;font-size:0.8rem;">
                    <thead>
                        <tr>
                            <th style="text-align:left;padding:0.45rem 0.6rem;border-bottom:2px solid var(--border-color);">Seq</th>
                            <th style="text-align:left;padding:0.45rem 0.6rem;border-bottom:2px solid var(--border-color);">Ballot Reference</th>
                            <th style="text-align:left;padding:0.45rem 0.6rem;border-bottom:2px solid var(--border-color);">Cast Date</th>
                            <th style="text-align:left;padding:0.45rem 0.6rem;border-bottom:2px solid var(--border-color);">SHA-256 Chain Digest</th>
                        </tr>
                    </thead>
                    <tbody>
                        <?php foreach ($board['ballots'] as $bRow): ?>
                        <tr>
                            <td style="padding:0.42rem 0.6rem;border-bottom:1px solid var(--border-color);">#<?= (int)$bRow['chain_seq'] ?></td>
                            <td style="padding:0.42rem 0.6rem;border-bottom:1px solid var(--border-color);"><code><?= htmlspecialchars((string)$bRow['ballot_id']) ?></code></td>
                            <td style="padding:0.42rem 0.6rem;border-bottom:1px solid var(--border-color);"><?= htmlspecialchars((string)$bRow['cast_date']) ?></td>
                            <td style="padding:0.42rem 0.6rem;border-bottom:1px solid var(--border-color);font-family:monospace;font-size:0.74rem;word-break:break-all;"><?= htmlspecialchars((string)$bRow['ballot_hash']) ?></td>
                        </tr>
                        <?php endforeach; ?>
                    </tbody>
                </table>
            </div>
        <?php endif; ?>
    </section>
</article>

<?php require EE_ROOT . '/src/Views/layout_bottom.php'; ?>
