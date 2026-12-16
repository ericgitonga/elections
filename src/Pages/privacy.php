<?php
/**
 * Standalone Data Protection & Privacy Notice (#201 — Kenya Data Protection Act 2019 s.29, s.42, ss.48–49).
 *
 * Serves both:
 *  - Platform-level route: /privacy ($isPlatformPrivacy === true)
 *  - Organization-contextualized route: /<slug>/privacy ($tenant is loaded by router.php)
 */

use ElectionEngine\PlatformAuth;
use ElectionEngine\VoteEngine;

ee_start_session(true);
ee_send_security_headers(true);

$isPlatformScope = !empty($isPlatformPrivacy) || !isset($tenant) || $tenant === null;
$policyVersion = PlatformAuth::CURRENT_PRIVACY_POLICY_VERSION;
$platformContactEmail = (string)ee_cfg('PLATFORM_DPO_EMAIL', (string)ee_cfg('SMTP_FROM_EMAIL', 'privacy@elections.ericgitonga.com'));
$platformOperator = (string)ee_cfg('PLATFORM_OPERATOR_NAME', 'Eric Gitonga / Societies Elections Platform');
$platformAddress = (string)ee_cfg('PLATFORM_PHYSICAL_ADDRESS', 'Nairobi, Republic of Kenya');

if (!$isPlatformScope) {
    try {
        $engine = new VoteEngine($tenant);
        $engine->recordVisit($_SERVER['REQUEST_URI'] ?? $tenant->url('privacy'), (string)ee_session_get($tenant->sessionKey(), 'verified_voter_token', ''));
    } catch (\Throwable $ignored) {
    }
    $pageTitle = 'Privacy & Data Protection Notice';
    $pageSubtitle = 'Kenya Data Protection Act, 2019 (Section 29 Notice)';
    require EE_ROOT . '/src/Views/layout_top.php';
} else {
    ?><!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Privacy &amp; Data Protection Notice &mdash; Societies Elections Platform</title>
    <link rel="stylesheet" href="/assets/css/fonts.css">
    <link rel="stylesheet" href="/assets/css/style.css">
</head>
<body>
<header class="site-header" style="background: linear-gradient(135deg, #1b365d, #0f2340); color: #fff; padding: 1.5rem 1rem;">
    <div class="header-container" style="max-width: 960px; margin: 0 auto; display: flex; flex-wrap: wrap; justify-content: space-between; align-items: center; gap: 1rem;">
        <div>
            <div style="font-size: 0.78rem; letter-spacing: 0.08em; text-transform: uppercase; color: #f6c95e; font-weight: 700;">Societies Elections Platform</div>
            <h1 style="margin: 0.2rem 0 0; font-size: 1.55rem; color: #fff;">Privacy &amp; Data Protection Notice</h1>
        </div>
        <div style="display:flex;gap:0.6rem;flex-wrap:wrap;">
            <a href="/" class="btn btn-secondary" style="padding:0.42rem 0.9rem;font-size:0.84rem;">Demo Portal</a>
            <a href="/setup" class="btn btn-primary" style="padding:0.42rem 0.9rem;font-size:0.84rem;">Setup Wizard</a>
        </div>
    </div>
</header>
<main class="main-content" style="max-width: 960px; margin: 1.5rem auto; padding: 0 1rem 3rem;">
<?php } ?>

<?php if (!$isPlatformScope): ?>
<nav class="breadcrumb-nav" aria-label="Breadcrumb">
    <ol class="breadcrumb-list">
        <li><a href="<?= htmlspecialchars($tenant->url()) ?>">Home</a></li>
        <li aria-current="page">Privacy &amp; Data Protection Notice</li>
    </ol>
</nav>
<?php endif; ?>

<article class="card card-gold">
    <div style="display:flex;flex-wrap:wrap;justify-content:space-between;align-items:center;gap:0.75rem;margin-bottom:1rem;">
        <span class="status-pill status-pill-gold">Kenya Data Protection Act, 2019 &bull; Policy <?= htmlspecialchars($policyVersion) ?></span>
        <?php if (!$isPlatformScope): ?>
            <a href="<?= htmlspecialchars($tenant->url()) ?>" class="btn btn-secondary" style="padding:0.4rem 0.85rem;font-size:0.84rem;">&larr; Return to Portal</a>
        <?php endif; ?>
    </div>

    <h2 class="ballot-title" style="margin-bottom: 0.5rem;">
        <?= $isPlatformScope
            ? 'Platform Data Protection &amp; Section 29 Privacy Notice'
            : ('Data Protection Notice &mdash; ' . htmlspecialchars($tenant->orgName)) ?>
    </h2>
    <p style="color: var(--text-secondary); line-height: 1.65; margin-bottom: 1.25rem;">
        This notice fulfills the pre-collection duty to inform under <strong>Section 29 of the Kenya Data Protection Act, 2019</strong>
        (and the Data Protection (General) Regulations, 2021) for accredited voters, nominees, returning officers, scrutineers, and election organizers.
    </p>

    <section style="margin-bottom: 1.4rem;">
        <h3 style="font-family:var(--font-heading);font-size:1.08rem;color:var(--brand-primary-dark);margin-bottom:0.5rem;">1. Data Controller &amp; Data Processor Identity (DPA s.29(b) &amp; s.42)</h3>
        <div style="overflow-x:auto;">
            <table class="results-table" style="width:100%;border-collapse:collapse;font-size:0.88rem;">
                <thead>
                    <tr>
                        <th style="text-align:left;padding:0.6rem;border-bottom:2px solid var(--border-color);">Role</th>
                        <th style="text-align:left;padding:0.6rem;border-bottom:2px solid var(--border-color);">Entity</th>
                        <th style="text-align:left;padding:0.6rem;border-bottom:2px solid var(--border-color);">Contact &amp; Jurisdiction</th>
                    </tr>
                </thead>
                <tbody>
                    <tr>
                        <td style="padding:0.6rem;border-bottom:1px solid var(--border-color);"><strong>Data Controller</strong></td>
                        <td style="padding:0.6rem;border-bottom:1px solid var(--border-color);">
                            <?= $isPlatformScope
                                ? 'Each registered Association, SACCO, Society, or Alumni Organization conducting an election'
                                : htmlspecialchars($tenant->orgName . ($tenant->registrationNumber !== '' ? ' (Reg. ' . $tenant->registrationNumber . ')' : '')) ?>
                        </td>
                        <td style="padding:0.6rem;border-bottom:1px solid var(--border-color);">
                            <?= $isPlatformScope
                                ? 'As listed on each organization&rsquo;s election portal'
                                : htmlspecialchars($tenant->contactLabel . ($tenant->contactEmail !== '' ? ' (' . $tenant->contactEmail . ')' : '')) ?>
                        </td>
                    </tr>
                    <tr>
                        <td style="padding:0.6rem;border-bottom:1px solid var(--border-color);"><strong>Data Processor (Platform Operator)</strong></td>
                        <td style="padding:0.6rem;border-bottom:1px solid var(--border-color);"><?= htmlspecialchars($platformOperator) ?></td>
                        <td style="padding:0.6rem;border-bottom:1px solid var(--border-color);">
                            <?= htmlspecialchars($platformAddress) ?> &bull;
                            <a href="mailto:<?= htmlspecialchars($platformContactEmail) ?>"><?= htmlspecialchars($platformContactEmail) ?></a>
                        </td>
                    </tr>
                </tbody>
            </table>
        </div>
        <p style="font-size:0.86rem;color:var(--text-secondary);margin-top:0.55rem;line-height:1.6;">
            For organizer accounts and platform billing records, the Platform Operator acts as Data Controller. For electoral rolls, nominee profiles, and cast ballots within an organization&rsquo;s portal, the organization acts as Data Controller and the Platform Operator acts strictly as Data Processor under written constitutional and processor instructions.
        </p>
    </section>

    <section style="margin-bottom: 1.4rem;">
        <h3 style="font-family:var(--font-heading);font-size:1.08rem;color:var(--brand-primary-dark);margin-bottom:0.5rem;">2. Purpose, Lawful Basis &amp; Per-Category Retention Schedule (DPA s.29(a),(c) &amp; s.39)</h3>
        <div style="overflow-x:auto;">
            <table class="results-table" style="width:100%;border-collapse:collapse;font-size:0.86rem;">
                <thead>
                    <tr>
                        <th style="text-align:left;padding:0.55rem;border-bottom:2px solid var(--border-color);">Data Category</th>
                        <th style="text-align:left;padding:0.55rem;border-bottom:2px solid var(--border-color);">Personal Data Collected</th>
                        <th style="text-align:left;padding:0.55rem;border-bottom:2px solid var(--border-color);">Lawful Basis</th>
                        <th style="text-align:left;padding:0.55rem;border-bottom:2px solid var(--border-color);">Retention &amp; Disposal</th>
                    </tr>
                </thead>
                <tbody>
                    <tr>
                        <td style="padding:0.55rem;border-bottom:1px solid var(--border-color);"><strong>Electoral Roll &amp; Voter Contact Details</strong></td>
                        <td style="padding:0.55rem;border-bottom:1px solid var(--border-color);">Member name, membership/roll number, email address, telephone, eligibility flag, attendance/proxy status, one-way HMAC token hash</td>
                        <td style="padding:0.55rem;border-bottom:1px solid var(--border-color);">Constitutional / statutory governance obligation (DPA s.30(1)(b)(ii)) &amp; legitimate governance interest</td>
                        <td style="padding:0.55rem;border-bottom:1px solid var(--border-color);">Contact PII (email, telephone, dispatch recipient email, seed file) automatically anonymized <strong><?= $isPlatformScope ? 30 : (int)$tenant->piiRetentionDays ?> days</strong> after formal poll closure; ballots &amp; hash chains retained anonymously for statutory audit</td>
                    </tr>
                    <tr>
                        <td style="padding:0.55rem;border-bottom:1px solid var(--border-color);"><strong>Cast Ballots &amp; Hash-Chained Ledger</strong></td>
                        <td style="padding:0.55rem;border-bottom:1px solid var(--border-color);">Random ballot reference ID, calendar date only, candidate selections, SHA-256 chain hash (physically decoupled from voter identity)</td>
                        <td style="padding:0.55rem;border-bottom:1px solid var(--border-color);">Anonymous cryptographic record (non-personal once decoupled)</td>
                        <td style="padding:0.55rem;border-bottom:1px solid var(--border-color);">Retained with signed tally certificate for constitutional &amp; audit verification</td>
                    </tr>
                    <tr>
                        <td style="padding:0.55rem;border-bottom:1px solid var(--border-color);"><strong>Nominee Applications &amp; Portraits</strong></td>
                        <td style="padding:0.55rem;border-bottom:1px solid var(--border-color);">Nominee name, contact email/phone, manifesto, portrait photo, proposer/seconder names</td>
                        <td style="padding:0.55rem;border-bottom:1px solid var(--border-color);">Explicit candidate consent &amp; society election bylaws</td>
                        <td style="padding:0.55rem;border-bottom:1px solid var(--border-color);">Retained for election cycle &amp; official minutes; erasure available on written request to the Controller</td>
                    </tr>
                    <tr>
                        <td style="padding:0.55rem;border-bottom:1px solid var(--border-color);"><strong>Operational Security Telemetry</strong></td>
                        <td style="padding:0.55rem;border-bottom:1px solid var(--border-color);">Requested route, timestamp, masked IP address (last octet/subnet zeroed), user-agent/device class, credential class (never raw tokens or ballot choices)</td>
                        <td style="padding:0.55rem;border-bottom:1px solid var(--border-color);">Legitimate interest in election security &amp; abuse prevention (DPA s.30(1)(b)(vii))</td>
                        <td style="padding:0.55rem;border-bottom:1px solid var(--border-color);">Automatically pruned after <strong>90 days</strong> or <strong>5,000 entries</strong> per tenant (whichever comes first) via scheduled maintenance sweep</td>
                    </tr>
                    <tr>
                        <td style="padding:0.55rem;border-bottom:1px solid var(--border-color);"><strong>Organizer Accounts &amp; Payment Proofs</strong></td>
                        <td style="padding:0.55rem;border-bottom:1px solid var(--border-color);">Organizer name, email, password hash, timestamped consent version, M-Pesa/bank transaction reference</td>
                        <td style="padding:0.55rem;border-bottom:1px solid var(--border-color);">Contract performance (DPA s.30(1)(b)(i)) &amp; Kenya tax/accounting statutory duty</td>
                        <td style="padding:0.55rem;border-bottom:1px solid var(--border-color);">Organizer accounts retained while active + 12 months; payment proofs retained for <strong>7 years</strong> under statutory tax record rules</td>
                    </tr>
                </tbody>
            </table>
        </div>
    </section>

    <section style="margin-bottom: 1.4rem;">
        <h3 style="font-family:var(--font-heading);font-size:1.08rem;color:var(--brand-primary-dark);margin-bottom:0.5rem;">3. Sub-Processors &amp; Cross-Border Data Transfer Safeguards (DPA ss.48&ndash;49)</h3>
        <p style="font-size:0.88rem;color:var(--text-secondary);line-height:1.6;margin-bottom:0.65rem;">
            This platform loads <strong>zero third-party analytics</strong>, <strong>zero advertising trackers</strong>, and <strong>zero external CDN fonts</strong>. Infrastructure sub-processors used to host and deliver election portals are listed below:
        </p>
        <div style="overflow-x:auto;">
            <table class="results-table" style="width:100%;border-collapse:collapse;font-size:0.86rem;">
                <thead>
                    <tr>
                        <th style="text-align:left;padding:0.55rem;border-bottom:2px solid var(--border-color);">Sub-Processor</th>
                        <th style="text-align:left;padding:0.55rem;border-bottom:2px solid var(--border-color);">Processing Role</th>
                        <th style="text-align:left;padding:0.55rem;border-bottom:2px solid var(--border-color);">Jurisdiction</th>
                        <th style="text-align:left;padding:0.55rem;border-bottom:2px solid var(--border-color);">Transfer Safeguard (DPA s.48)</th>
                    </tr>
                </thead>
                <tbody>
                    <tr>
                        <td style="padding:0.55rem;border-bottom:1px solid var(--border-color);"><strong>Angry Hosting</strong></td>
                        <td style="padding:0.55rem;border-bottom:1px solid var(--border-color);">Primary PHP web hosting &amp; isolated SQLite database storage</td>
                        <td style="padding:0.55rem;border-bottom:1px solid var(--border-color);">United States / EU Infrastructure</td>
                        <td style="padding:0.55rem;border-bottom:1px solid var(--border-color);">TLS 1.3 in transit, isolated per-tenant storage, strict file permissions (0600 secrets), contractually bound hosting processor</td>
                    </tr>
                    <tr>
                        <td style="padding:0.55rem;border-bottom:1px solid var(--border-color);"><strong>Cloudflare, Inc.</strong></td>
                        <td style="padding:0.55rem;border-bottom:1px solid var(--border-color);">Reverse proxy, TLS termination, DDoS &amp; bot mitigation</td>
                        <td style="padding:0.55rem;border-bottom:1px solid var(--border-color);">Global Edge (including Nairobi PoP) / US</td>
                        <td style="padding:0.55rem;border-bottom:1px solid var(--border-color);">Standard Contractual Clauses &amp; ISO 27001 / SOC 2 Type II certified edge security; no ballot storage</td>
                    </tr>
                    <tr>
                        <td style="padding:0.55rem;border-bottom:1px solid var(--border-color);"><strong>Configured SMTP / Resend Relay</strong></td>
                        <td style="padding:0.55rem;border-bottom:1px solid var(--border-color);">Transactional delivery of single-use voting invitation emails (only when enabled by organizer)</td>
                        <td style="padding:0.55rem;border-bottom:1px solid var(--border-color);">United States / EU</td>
                        <td style="padding:0.55rem;border-bottom:1px solid var(--border-color);">TLS-encrypted relay, data minimization (name &amp; access code only), zero marketing use; offline CSV dispatch always available</td>
                    </tr>
                </tbody>
            </table>
        </div>
    </section>

    <section style="margin-bottom: 1.4rem;">
        <h3 style="font-family:var(--font-heading);font-size:1.08rem;color:var(--brand-primary-dark);margin-bottom:0.5rem;">4. Technical &amp; Organizational Security Measures (DPA s.41)</h3>
        <ul style="padding-left:1.3rem;color:var(--text-secondary);line-height:1.7;font-size:0.9rem;">
            <li><strong>Ballot Secrecy by Architecture:</strong> Voter eligibility records and cast ballot tables share zero foreign keys; access tokens are stored strictly as one-way HMAC-SHA256 digests and consumption timestamps are bucketed to the hour.</li>
            <li><strong>Cryptographic Integrity:</strong> Cast ballots are linked in an append-only SHA-256 hash chain sealed at poll closure with a tenant-specific Ed25519 digital signature verifiable on the public bulletin board.</li>
            <li><strong>Role Separation &amp; Access Controls:</strong> Strict separation between Voter, Independent Scrutineer (read-only), Returning Officer, Organizer, and Platform Administrator sessions, backed by CSRF tokens, HTTP-only SameSite cookies, and IP rate-limiting.</li>
            <li><strong>Personal Data Breach Notification (DPA s.43):</strong> Any confirmed personal data breach affecting a tenant portal will be notified to the Data Controller immediately and to the Office of the Data Protection Commissioner (ODPC) within 72 hours where required by law.</li>
        </ul>
    </section>

    <section>
        <h3 style="font-family:var(--font-heading);font-size:1.08rem;color:var(--brand-primary-dark);margin-bottom:0.5rem;">5. Your Rights as a Data Subject (DPA s.26 &amp; General Regulations 18, 22)</h3>
        <p style="color:var(--text-secondary);line-height:1.65;font-size:0.9rem;margin-bottom:0.65rem;">
            Under the Kenya Data Protection Act, 2019, you have the right to:
        </p>
        <ul style="padding-left:1.3rem;color:var(--text-secondary);line-height:1.7;font-size:0.9rem;margin-bottom:0.85rem;">
            <li><strong>Be informed</strong> of the use to which your personal data is put (this notice).</li>
            <li><strong>Access</strong> personal data held about you on the electoral roll or platform (responded to within <strong>7 days</strong>).</li>
            <li><strong>Object</strong> to processing of all or part of your personal data (addressed within <strong>7 days</strong>, subject to constitutional election eligibility requirements).</li>
            <li><strong>Rectification</strong> of false or misleading member details (addressed within <strong>14 days</strong>).</li>
            <li><strong>Erasure</strong> of false, misleading, or no-longer-necessary personal data (addressed within <strong>14 days</strong>; cast anonymous ballots cannot be traced back to an individual voter).</li>
            <li><strong>Lodge a complaint</strong> with the <strong>Office of the Data Protection Commissioner (ODPC)</strong>, Republic of Kenya (<a href="https://www.odpc.go.ke" target="_blank" rel="noopener noreferrer">www.odpc.go.ke</a>), if you believe your data protection rights have been infringed.</li>
        </ul>
        <div style="background:var(--brand-accent-subtle, #f8fafc);border:1px solid var(--brand-accent-border, #cbd5e1);border-radius:var(--radius-md, 8px);padding:0.95rem 1.1rem;font-size:0.88rem;line-height:1.6;">
            <strong>How to Exercise Your Rights:</strong><br>
            <?php if (!$isPlatformScope): ?>
                For electoral roll, nomination, or member data requests regarding <strong><?= htmlspecialchars($tenant->orgName) ?></strong>, contact the Data Controller: <strong><?= htmlspecialchars($tenant->contactLabel) ?></strong><?= $tenant->contactEmail !== '' ? (' (<a href="mailto:' . htmlspecialchars($tenant->contactEmail) . '">' . htmlspecialchars($tenant->contactEmail) . '</a>)') : '' ?>.<br>
            <?php endif; ?>
            For platform-level privacy inquiries or processor escalation, email <a href="mailto:<?= htmlspecialchars($platformContactEmail) ?>"><?= htmlspecialchars($platformContactEmail) ?></a>.
        </div>
    </section>
</article>

<?php
if (!$isPlatformScope) {
    require EE_ROOT . '/src/Views/layout_bottom.php';
} else {
    echo '</main><footer class="site-footer" style="text-align:center;padding:1.5rem 1rem;font-size:0.8rem;color:#64748b;">Societies Elections Engine v' . htmlspecialchars(EE_APP_VERSION) . ' &bull; Policy ' . htmlspecialchars($policyVersion) . '</footer></body></html>';
}
