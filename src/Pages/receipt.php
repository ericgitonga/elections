<?php
/**
 * Verifiable Secret Ballot Receipt Page (Session + Stateless HMAC Proof).
 * Expected variables from router.php:
 *   \ElectionEngine\TenantConfig $tenant
 *   bool $isPractice
 */

ee_start_session(false);

$sessKey = $tenant->sessionKey();
$rawBallotId = (isset($_GET['id']) && is_string($_GET['id'])) ? trim($_GET['id']) : '';
$ballotId = $tenant->isValidBallotId($rawBallotId) ? $rawBallotId : '';
$receiptKey = $isPractice ? 'practice_last_receipt' : 'last_receipt';
$authReceiptKey = $isPractice ? 'practice_authorized_receipt_id' : 'authorized_receipt_id';
$receipt = ee_session_get($sessKey, $receiptKey, null);
$authorizedId = ee_session_get($sessKey, $authReceiptKey, '');
$authorizedId = is_string($authorizedId) ? $authorizedId : '';

$isValidReceipt = $ballotId !== '' && $authorizedId !== '' && hash_equals($authorizedId, $ballotId) && is_array($receipt);
$hasReceiptProof = false;
$selectionsSummary = [];

if ($isValidReceipt && !$hasReceiptProof) {
    $selExpires = (int)($receipt['selections_expires_at'] ?? 0);
    $rawSummary = (isset($receipt['selections_summary']) && is_array($receipt['selections_summary']))
        ? $receipt['selections_summary']
        : [];
    if (!empty($rawSummary) && ($selExpires === 0 || time() <= $selExpires)) {
        $selectionsSummary = $rawSummary;
    }
    // Consume selections_summary from session immediately after its first authorized render
    // so shared-device back-navigation or subsequent users can never inspect choices (#182 D-01).
    if (array_key_exists('selections_summary', $receipt) || array_key_exists('selections_expires_at', $receipt)) {
        $sanitizedReceipt = $receipt;
        unset($sanitizedReceipt['selections_summary'], $sanitizedReceipt['selections_expires_at']);
        ee_session_set($sessKey, $receiptKey, $sanitizedReceipt);
    }
}

if (!$isValidReceipt && $ballotId !== '' && isset($_GET['rp']) && is_string($_GET['rp'])) {
    $rpData = ee_verify_stateless_proof($tenant->appSecret, $sessKey, $_GET['rp'], 'receipt_view');
    $expectedTp = $isPractice ? 1 : 0;
    if (
        is_array($rpData)
        && isset($rpData['id'])
        && is_string($rpData['id'])
        && hash_equals($rpData['id'], $ballotId)
        && (!isset($rpData['tp']) || (int)$rpData['tp'] === $expectedTp)
    ) {
        $receipt = [
            'ballot_id'    => $ballotId,
            'timestamp'    => isset($rpData['ts']) && is_string($rpData['ts']) ? $rpData['ts'] : date('Y-m-d H:i:s'),
            'is_test'      => !empty($rpData['test']),
            'is_runoff'    => !empty($rpData['ro']),
            'runoff_round' => (int)($rpData['rr'] ?? 0),
        ];
        $isValidReceipt = true;
        $hasReceiptProof = true;
    }
}

$pageTitle = 'Official Secret Ballot Receipt';
$scrubUrlToken = $hasReceiptProof;
$scrubUrlTarget = ($isPractice ? $tenant->url('practice/receipt') : $tenant->url('receipt')) . '?id=' . rawurlencode($ballotId);
$extraHeadHtml = '<style>@media print { .site-header, .site-footer, .no-print, .demo-banner, .receipt-selections-summary { display: none !important; } body { background: #ffffff; } .card { box-shadow: none; border: 1px solid #000000; } }</style>';
require EE_ROOT . '/src/Views/layout_top.php';
?>

<nav class="breadcrumb-nav no-print" aria-label="Breadcrumb">
    <ol class="breadcrumb-list">
        <li><a href="<?= htmlspecialchars($tenant->url()) ?>">Home</a></li>
        <?php if ($isPractice): ?>
            <li><a href="<?= htmlspecialchars($tenant->url('practice')) ?>">Practice Sandbox</a></li>
        <?php endif; ?>
        <li aria-current="page">Ballot Receipt</li>
    </ol>
</nav>

<?php if ($isValidReceipt): ?>
    <div class="card card-gold" data-testid="receipt-card" style="text-align: center;">
        <div style="font-size: 3.5rem; color: var(--success); margin-bottom: 0.5rem;">&#10003;</div>
        <h2 class="ballot-title" style="color: var(--success); margin-bottom: 0.5rem;">Official Secret Ballot Receipt</h2>
        <p style="color: var(--text-secondary); margin-bottom: 1.5rem;">
            Thank you for participating in <?= htmlspecialchars($tenant->orgName) ?>&rsquo;s elections. Your ballot has been cryptographically confirmed and sealed.
        </p>

        <?php if (!empty($receipt['is_test'])): ?>
            <div class="alert" style="background: #eef2ff; border: 1px solid #c7d2fe; color: #3730a3; margin-bottom: 1.25rem; text-align: left;">
                <strong>&#129514; Simulation Ballot Notice:</strong> This was a practice/dry-run ballot. No official tally was modified, and the practice access code can be reused repeatedly.
            </div>
        <?php endif; ?>

        <div data-testid="receipt-metadata" style="background: var(--brand-accent-subtle); border: 1px solid var(--brand-accent-border); border-radius: var(--radius-md); padding: 1.5rem; max-width: 480px; margin: 0 auto 1.75rem; text-align: left;">
            <div style="margin-bottom: 0.75rem;">
                <span style="font-size: 0.8rem; color: var(--text-muted); display: block; text-transform: uppercase;">Ballot Reference Code</span>
                <strong data-testid="receipt-ballot-id" style="font-size: 1.25rem; font-family: monospace; color: var(--brand-primary-dark); letter-spacing: 0.05em;">
                    <?= htmlspecialchars($ballotId) ?>
                </strong>
            </div>
            <div style="margin-bottom: 0.75rem;">
                <span style="font-size: 0.8rem; color: var(--text-muted); display: block; text-transform: uppercase;">Recorded At</span>
                <span style="font-weight: 600; color: var(--text-primary);">
                    <?= htmlspecialchars((string)($receipt['timestamp'] ?? date('Y-m-d H:i:s'))) ?> <?= htmlspecialchars($tenant->timezoneAbbr) ?>
                </span>
            </div>
            <div>
                <span style="font-size: 0.8rem; color: var(--text-muted); display: block; text-transform: uppercase;">Election Slate</span>
                <span style="font-weight: 600; color: var(--text-primary);">
                    <?= !empty($receipt['is_runoff'])
                        ? htmlspecialchars('Tie-Break Run-Off Round ' . (int)($receipt['runoff_round'] ?? 1) . ' — ' . $tenant->electionTitle)
                        : htmlspecialchars($tenant->electionTitle) ?>
                </span>
            </div>
        </div>

        <?php if (!empty($selectionsSummary)): ?>
            <div class="no-print receipt-selections-summary" data-testid="receipt-selections-summary" style="background: #ffffff; border: 1px solid var(--border-color); border-radius: var(--radius-md); padding: 1.25rem 1.5rem; max-width: 480px; margin: 0 auto 1.5rem; text-align: left;">
                <div style="display: flex; align-items: center; justify-content: space-between; gap: 0.5rem; flex-wrap: wrap; margin-bottom: 0.75rem; padding-bottom: 0.65rem; border-bottom: 1px solid var(--border-color);">
                    <span style="font-size: 0.8rem; font-weight: 700; color: var(--brand-primary-dark); text-transform: uppercase; letter-spacing: 0.04em;">
                        &#128274; Your Recorded Selections
                    </span>
                    <span style="font-size: 0.72rem; font-weight: 600; color: var(--brand-primary); background: var(--brand-accent-subtle); border: 1px solid var(--brand-accent-border); border-radius: 999px; padding: 0.15rem 0.55rem;">
                        Visible Only to You (Not Printed)
                    </span>
                </div>
                <div style="display: grid; gap: 0.85rem;">
                    <?php foreach ($selectionsSummary as $sec): ?>
                        <?php
                            $secPosId = trim((string)($sec['position_id'] ?? ''));
                            $secTitle = trim((string)($sec['position_title'] ?? ''));
                            $secCands = (isset($sec['candidates']) && is_array($sec['candidates'])) ? $sec['candidates'] : [];
                        ?>
                        <div data-testid="receipt-selection-position" data-position-id="<?= htmlspecialchars($secPosId) ?>">
                            <div style="font-size: 0.82rem; font-weight: 700; color: var(--text-primary); margin-bottom: 0.3rem;">
                                <?= htmlspecialchars($secTitle !== '' ? $secTitle : 'Ballot Selection') ?>
                            </div>
                            <?php if (!empty($secCands)): ?>
                                <ul style="list-style: none; margin: 0; padding: 0; display: grid; gap: 0.25rem;">
                                    <?php foreach ($secCands as $candName): ?>
                                        <li style="font-size: 0.9rem; color: var(--brand-primary-dark); font-weight: 600; display: flex; align-items: center; gap: 0.45rem;">
                                            <span style="color: var(--success); font-weight: 700;" aria-hidden="true">&#10003;</span>
                                            <span><?= htmlspecialchars((string)$candName) ?></span>
                                        </li>
                                    <?php endforeach; ?>
                                </ul>
                            <?php else: ?>
                                <div style="font-size: 0.84rem; color: var(--text-muted); font-style: italic;">
                                    Abstained (no selection recorded)
                                </div>
                            <?php endif; ?>
                        </div>
                    <?php endforeach; ?>
                </div>
                <p style="font-size: 0.76rem; color: var(--text-muted); margin: 0.9rem 0 0; padding-top: 0.65rem; border-top: 1px dashed var(--border-color); line-height: 1.5;">
                    Shown once on-screen for your immediate verification only, and automatically excluded from printed or saved PDF receipts to prevent vote coercion. Please do not screenshot or share this screen. Neither the Returning Officer nor any administrator can view or link these selections to your identity.
                </p>
            </div>
        <?php elseif ($hasReceiptProof): ?>
            <div style="background: #f8fafc; border: 1px solid var(--border-color); border-radius: var(--radius-md); padding: 0.95rem 1.25rem; max-width: 480px; margin: 0 auto 1.5rem; text-align: left; font-size: 0.82rem; color: var(--text-secondary); line-height: 1.5;">
                <strong>&#128274; Private Proxy Browser Mode:</strong> To protect your ballot secrecy, candidate selections are never placed in page URLs or proxy logs.
            </div>
        <?php endif; ?>

        <div style="font-size: 0.85rem; color: var(--text-muted); max-width: 520px; margin: 0 auto 1.75rem; line-height: 1.6; border-top: 1px solid var(--border-color); padding-top: 1.1rem;">
            <p><strong>Ballot Secrecy Guarantee:</strong> Under <?= htmlspecialchars($tenant->governingRule) ?>, cast ballots are physically isolated from the voter roll. Neither the Returning Officer nor any administrator can link your choices back to your identity.</p>
        </div>

        <div class="no-print" style="display: flex; gap: 0.75rem; justify-content: center; flex-wrap: wrap;">
            <?php if (!empty($receipt['is_test'])): ?>
                <a href="<?= htmlspecialchars(($isPractice ? $tenant->url('practice') : $tenant->url()) . '?token=' . urlencode($tenant->testVoterToken)) ?>" class="btn btn-secondary">
                    &#8635; Cast Another Practice Ballot
                </a>
            <?php endif; ?>
            <button type="button" class="btn btn-secondary" onclick="window.print()">&#128438; Print / Save Receipt</button>
            <a href="<?= htmlspecialchars($tenant->url()) ?>" class="btn btn-primary">Return to Ballot Portal</a>
        </div>
    </div>
<?php else: ?>
    <div class="card" style="text-align: center; max-width: 520px; margin: 0 auto;">
        <div style="font-size: 2.5rem; color: var(--error); margin-bottom: 0.75rem;">&#9888;</div>
        <h2 class="ballot-title" style="margin-bottom: 0.5rem;">Receipt Verification Required</h2>
        <p style="color: var(--text-secondary); margin-bottom: 1.5rem;">
            No active ballot submission was recorded in your current session. If you have already cast your vote, refer to the receipt displayed immediately upon submission.
        </p>
        <a href="<?= htmlspecialchars($isPractice ? $tenant->url('practice') : $tenant->url()) ?>" class="btn btn-primary">Return to Ballot Portal &rarr;</a>
    </div>
<?php endif; ?>

<?php require EE_ROOT . '/src/Views/layout_bottom.php'; ?>
