<?php
/**
 * Independent Read-Only Scrutineer Live Audit Console (/<slug>/scrutineer — #207).
 *
 * Strictly isolated from Returning Officer and Super-Admin privileges:
 *  - Authenticates via per-tenant Scrutineer PIN (CSRF + rate-limited) into an isolated session flag.
 *  - Displays live turnout, quorum progress, hash-chain tip, Merkle root, invariant status,
 *    and anonymized chronological audit_log events.
 *  - Displays ZERO interim candidate tallies while polls are open, ZERO voter emails/phones,
 *    and exposes ZERO mutating actions.
 *
 * Expected variable from router.php:
 *   \ElectionEngine\TenantConfig $tenant
 */

use ElectionEngine\VoteEngine;

ee_start_session(true);
ee_send_security_headers(true);
header('Cache-Control: no-store, no-cache, must-revalidate, private');
header('Pragma: no-cache');

$engine = new VoteEngine($tenant);
$sessKey = $tenant->sessionKey();
$csrfToken = ee_csrf_token($sessKey, 'scrutineer_csrf');
$authError = '';
$clientIp = VoteEngine::getTrustedClientIp();

if (($_SERVER['REQUEST_METHOD'] ?? '') === 'POST') {
    $postedCsrf = (isset($_POST['scrutineer_csrf']) && is_string($_POST['scrutineer_csrf'])) ? $_POST['scrutineer_csrf'] : '';
    if ($postedCsrf === '' || !hash_equals($csrfToken, $postedCsrf)) {
        $authError = 'Security token expired. Please refresh and try again.';
    } else {
        $action = (string)($_POST['action'] ?? '');
        if ($action === 'scrutineer_logout') {
            ee_session_unset($sessKey, 'scrutineer_authenticated', 'scrutineer_auth_at', 'scrutineer_last_activity');
            header('Location: ' . $tenant->url('scrutineer'), true, 303);
            exit;
        } elseif ($action === 'scrutineer_login') {
            if (!$tenant->hasScrutineerAccess()) {
                $authError = 'Scrutineer console access has not been enabled for this organization.';
            } else {
                $rl = $engine->reserveAuthAttempt('scrutineer_pin', $clientIp, 900, 8);
                if (!$rl['allowed']) {
                    $authError = 'Too many failed scrutineer sign-in attempts. Please wait before trying again.';
                } else {
                    $submittedPin = trim((string)($_POST['scrutineer_pin'] ?? ''));
                    if ($tenant->verifyScrutineerPin($submittedPin)) {
                        $engine->clearAuthFailures('scrutineer_pin', $clientIp);
                        session_regenerate_id(true);
                        $now = time();
                        ee_session_set($sessKey, 'scrutineer_authenticated', true);
                        ee_session_set($sessKey, 'scrutineer_auth_at', $now);
                        ee_session_set($sessKey, 'scrutineer_last_activity', $now);
                        header('Location: ' . $tenant->url('scrutineer'), true, 303);
                        exit;
                    }
                    $authError = 'Invalid Scrutineer PIN. Please verify with the Elections Committee.';
                }
            }
        }
    }
}

$isAuthed = ee_is_scrutineer_session($sessKey) || ee_is_ro_session($sessKey) || ee_is_super_admin_session();

$pageTitle = 'Independent Scrutineer Live Audit Console';
$pageSubtitle = 'Read-Only Election Integrity Monitor';
require EE_ROOT . '/src/Views/layout_top.php';
?>

<nav class="breadcrumb-nav" aria-label="Breadcrumb">
    <ol class="breadcrumb-list">
        <li><a href="<?= htmlspecialchars($tenant->url()) ?>">Home</a></li>
        <li aria-current="page">Scrutineer Audit Console</li>
    </ol>
</nav>

<?php if (!$isAuthed): ?>
<section class="card card-gold" style="max-width:520px;margin:1.25rem auto;">
    <span class="status-pill status-pill-gold" style="margin-bottom:0.75rem;display:inline-block;">Read-Only Observer Access</span>
    <h2 class="ballot-title" style="margin-bottom:0.45rem;">Scrutineer Sign-In</h2>
    <p style="color:var(--text-secondary);font-size:0.9rem;line-height:1.6;margin-bottom:1rem;">
        Accredited election observers and candidate agents can monitor live turnout, quorum progress, hash-chain integrity, and the anonymized audit log without viewing interim tallies or member contact details.
    </p>
    <?php if (!$tenant->hasScrutineerAccess()): ?>
        <div style="padding:0.85rem 1rem;border-radius:8px;background:#f8fafc;border:1px solid #cbd5e1;color:#475569;font-size:0.88rem;">
            No Scrutineer PIN has been configured for <strong><?= htmlspecialchars($tenant->orgName) ?></strong>. Ask the Returning Officer or organization administrator to configure one if independent observer monitoring is required.
        </div>
    <?php else: ?>
        <?php if ($tenant->isDemo): ?>
            <div style="padding:0.7rem 0.9rem;border-radius:8px;background:#eff6ff;border:1px solid #bfdbfe;color:#1e40af;font-size:0.84rem;margin-bottom:0.9rem;">
                <strong>Demo Scrutineer PIN:</strong> <code><?= htmlspecialchars($tenant->scrutineerPinPlain) ?></code>
            </div>
        <?php endif; ?>
        <?php if ($authError !== ''): ?>
            <div style="padding:0.75rem 0.95rem;border-radius:8px;background:#fef2f2;border:1px solid #fecaca;color:#991b1b;font-size:0.86rem;margin-bottom:0.9rem;">
                <?= htmlspecialchars($authError) ?>
            </div>
        <?php endif; ?>
        <form method="POST" action="<?= htmlspecialchars($tenant->url('scrutineer')) ?>">
            <input type="hidden" name="scrutineer_csrf" value="<?= htmlspecialchars($csrfToken) ?>">
            <input type="hidden" name="action" value="scrutineer_login">
            <label for="scrutineer_pin" style="display:block;font-weight:600;margin-bottom:0.35rem;font-size:0.88rem;">Scrutineer Access PIN</label>
            <input id="scrutineer_pin" type="password" name="scrutineer_pin" required autocomplete="off" style="width:100%;padding:0.6rem 0.75rem;border:1px solid #cbd5e1;border-radius:6px;margin-bottom:0.9rem;font-size:0.95rem;">
            <button type="submit" class="btn btn-primary" style="width:100%;">Open Read-Only Audit Console</button>
        </form>
    <?php endif; ?>
</section>
<?php else:
    $turnout = $engine->getAggregateTurnout();
    $quorum = $engine->getQuorumStats();
    $board = $engine->getPublicBulletinBoard();
    $invariants = $engine->verifyElectionInvariants();
    $pollsClosed = $engine->isPollsFormallyClosed();
    $auditEntries = $engine->getAuditLogEntries(100);
?>
<article class="card card-gold">
    <div style="display:flex;flex-wrap:wrap;justify-content:space-between;align-items:center;gap:0.75rem;margin-bottom:1rem;">
        <div>
            <span class="status-pill status-pill-gold">Read-Only Scrutineer Monitor &bull; <?= $pollsClosed ? 'Polls Formally Closed' : 'Live Sealed Ballot Box' ?></span>
        </div>
        <div style="display:flex;gap:0.5rem;flex-wrap:wrap;align-items:center;">
            <a href="<?= htmlspecialchars($tenant->url('verify')) ?>" class="btn btn-secondary" style="padding:0.4rem 0.85rem;font-size:0.84rem;">Public Verification Board</a>
            <?php if (ee_is_scrutineer_session($sessKey)): ?>
            <form method="POST" action="<?= htmlspecialchars($tenant->url('scrutineer')) ?>" style="display:inline;">
                <input type="hidden" name="scrutineer_csrf" value="<?= htmlspecialchars($csrfToken) ?>">
                <input type="hidden" name="action" value="scrutineer_logout">
                <button type="submit" class="btn btn-secondary" style="padding:0.4rem 0.85rem;font-size:0.84rem;">Sign Out</button>
            </form>
            <?php endif; ?>
        </div>
    </div>

    <h2 class="ballot-title" style="margin-bottom:0.35rem;"><?= htmlspecialchars($tenant->orgName) ?> &mdash; Independent Audit Feed</h2>
    <p style="color:var(--text-secondary);font-size:0.88rem;margin-bottom:1.25rem;">
        Strictly read-only view. Candidate vote counts remain sealed until formal poll closure and publication, and member contact details are never displayed here.
    </p>

    <div style="display:grid;grid-template-columns:repeat(auto-fit,minmax(200px,1fr));gap:0.85rem;margin-bottom:1.35rem;">
        <div style="background:#f8fafc;border:1px solid #e2e8f0;border-radius:8px;padding:0.9rem;">
            <div style="font-size:0.74rem;text-transform:uppercase;color:#64748b;font-weight:700;">Accredited Electorate</div>
            <div style="font-size:1.35rem;font-weight:700;color:var(--brand-primary-dark);margin-top:0.2rem;"><?= (int)$turnout['total_voters'] ?></div>
        </div>
        <div style="background:#f8fafc;border:1px solid #e2e8f0;border-radius:8px;padding:0.9rem;">
            <div style="font-size:0.74rem;text-transform:uppercase;color:#64748b;font-weight:700;">Ballots Cast (Turnout)</div>
            <div style="font-size:1.35rem;font-weight:700;color:var(--brand-primary-dark);margin-top:0.2rem;">
                <?= (int)$turnout['ballots_cast'] ?> <span style="font-size:0.85rem;color:#64748b;">(<?= number_format((float)$turnout['turnout_pct'], 1) ?>%)</span>
            </div>
        </div>
        <div style="background:#f8fafc;border:1px solid #e2e8f0;border-radius:8px;padding:0.9rem;">
            <div style="font-size:0.74rem;text-transform:uppercase;color:#64748b;font-weight:700;">Quorum Status</div>
            <div style="font-size:1.02rem;font-weight:700;color:<?= !empty($quorum['is_quorum_met']) ? '#166534' : '#b45309' ?>;margin-top:0.35rem;">
                <?php if (!$tenant->quorumEnabled): ?>
                    Not Required
                <?php else: ?>
                    <?= !empty($quorum['is_quorum_met']) ? '&#10003; Quorum Met' : 'In Progress' ?>
                    (<?= (int)$quorum['quorum_count'] ?> / <?= (int)$quorum['required_count'] ?>)
                <?php endif; ?>
            </div>
        </div>
        <div style="background:#f8fafc;border:1px solid #e2e8f0;border-radius:8px;padding:0.9rem;">
            <div style="font-size:0.74rem;text-transform:uppercase;color:#64748b;font-weight:700;">Ledger Invariants</div>
            <div style="font-size:1.02rem;font-weight:700;color:<?= !empty($invariants['ok']) ? '#166534' : '#b91c1c' ?>;margin-top:0.35rem;">
                <?= !empty($invariants['ok']) ? ('&#10003; ' . count($invariants['checks']) . '/' . count($invariants['checks']) . ' Verified') : '&#9888; Failure Detected' ?>
            </div>
        </div>
    </div>

    <section style="background:#0f172a;color:#e2e8f0;border-radius:10px;padding:0.95rem 1.1rem;margin-bottom:1.35rem;font-family:ui-monospace,SFMono-Regular,Menlo,monospace;font-size:0.76rem;line-height:1.65;overflow-x:auto;">
        <div><strong style="color:#f6c95e;">SIGNING KEY FINGERPRINT:</strong> <?= htmlspecialchars((string)$board['key_fingerprint']) ?> (<?= htmlspecialchars((string)$board['algorithm']) ?>)</div>
        <div><strong style="color:#f6c95e;">LIVE MERKLE ROOT:</strong> <?= htmlspecialchars((string)$board['merkle_root']) ?></div>
        <div><strong style="color:#f6c95e;">LIVE CHAIN TIP:</strong> <?= htmlspecialchars((string)$board['chain_tip']) ?></div>
    </section>

    <section>
        <h3 style="font-family:var(--font-heading);font-size:1.05rem;color:var(--brand-primary-dark);margin-bottom:0.5rem;">Anonymized Chronological Audit Log (Latest 100 Events)</h3>
        <?php if (empty($auditEntries)): ?>
            <p style="color:var(--text-secondary);font-size:0.88rem;">No audit events recorded yet.</p>
        <?php else: ?>
            <div style="overflow-x:auto;max-height:380px;overflow-y:auto;border:1px solid var(--border-color);border-radius:8px;">
                <table class="results-table" style="width:100%;border-collapse:collapse;font-size:0.82rem;">
                    <thead>
                        <tr>
                            <th style="text-align:left;padding:0.45rem 0.6rem;border-bottom:2px solid var(--border-color);">Timestamp</th>
                            <th style="text-align:left;padding:0.45rem 0.6rem;border-bottom:2px solid var(--border-color);">Event</th>
                            <th style="text-align:left;padding:0.45rem 0.6rem;border-bottom:2px solid var(--border-color);">Summary</th>
                        </tr>
                    </thead>
                    <tbody>
                        <?php foreach ($auditEntries as $ev): ?>
                        <tr>
                            <td style="padding:0.42rem 0.6rem;border-bottom:1px solid var(--border-color);white-space:nowrap;"><?= htmlspecialchars((string)($ev['created_at'] ?? '')) ?></td>
                            <td style="padding:0.42rem 0.6rem;border-bottom:1px solid var(--border-color);"><code><?= htmlspecialchars((string)($ev['action'] ?? '')) ?></code></td>
                            <td style="padding:0.42rem 0.6rem;border-bottom:1px solid var(--border-color);color:var(--text-secondary);font-family:monospace;font-size:0.76rem;word-break:break-word;"><?= htmlspecialchars((string)($ev['details'] ?? '')) ?></td>
                        </tr>
                        <?php endforeach; ?>
                    </tbody>
                </table>
            </div>
        <?php endif; ?>
    </section>
</article>
<?php endif; ?>

<?php require EE_ROOT . '/src/Views/layout_bottom.php'; ?>
