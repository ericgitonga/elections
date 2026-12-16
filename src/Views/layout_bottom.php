<?php
/**
 * Shared bottom layout partial: closing </main> and organization-driven footer.
 * Expected variables:
 *   \ElectionEngine\TenantConfig $tenant
 */
?>
</main>

<footer class="site-footer no-print">
    <div class="header-container">
        <p>&copy; <?= date('Y') ?> <?= htmlspecialchars($tenant->orgName) ?>. All rights reserved.</p>
        <p style="margin-top: 0.25rem;">
            <?php if ($tenant->governingDocumentUrl !== ''): ?>
                <span class="footer-rule-badge">
                    <a href="<?= htmlspecialchars($tenant->governingDocumentUrl) ?>" target="_blank" rel="noopener" class="footer-rule-link">&#128196; <?= htmlspecialchars($tenant->governingRule) ?></a>
                </span>
            <?php else: ?>
                <span class="footer-rule-badge"><?= htmlspecialchars($tenant->governingRule) ?></span>
            <?php endif; ?>
            <?php if ($tenant->registrationNumber !== ''): ?>
                &bull; <span>Reg. <?= htmlspecialchars($tenant->registrationNumber) ?></span>
            <?php endif; ?>
        </p>

        <?php if (!empty($tenant->footerLinks)): ?>
        <div class="footer-links-row" style="margin-top: 0.65rem; display: flex; gap: 1rem; justify-content: center; flex-wrap: wrap;">
            <?php foreach ($tenant->footerLinks as $lnk): ?>
                <?php
                    $label = trim((string)($lnk['label'] ?? ''));
                    $href = trim((string)($lnk['url'] ?? ''));
                    if ($label === '' || !preg_match('#^(https?://|/)#i', $href)) continue;
                ?>
                <a href="<?= htmlspecialchars($href) ?>" <?= str_starts_with($href, 'http') ? 'target="_blank" rel="noopener noreferrer"' : '' ?> style="color: var(--brand-accent-light); text-decoration: none; font-size: 0.85rem;">
                    <?= htmlspecialchars($label) ?>
                </a>
            <?php endforeach; ?>
        </div>
        <?php endif; ?>

        <?php if ($tenant->privacyLawName !== ''): ?>
        <div class="dpa-footer-notice" style="margin-top: 1rem; padding-top: 0.85rem; border-top: 1px solid rgba(255,255,255,0.12); font-size: 0.78rem; color: #cbd5e1; max-width: 720px; margin-left: auto; margin-right: auto; line-height: 1.55;">
            <strong>Privacy, Telemetry &amp; Ballot Secrecy Notice (<?= htmlspecialchars($tenant->privacyLawName) ?>):</strong>
            Voter eligibility records are physically decoupled from cast ballot selections so no Returning Officer or operator can trace any ballot to a voter.
            For portal security and diagnostics, page requests record the requested route, visit timestamp, masked IP address, browser user agent/device category, and credential category (e.g. Member Token or Practice Sandbox)&mdash;never raw access codes or ballot selections.
            Operational logs are accessible only to authorized election/platform administrators, pruned after 90 days (or 5,000 records, whichever comes first), and never shared with third-party trackers.
            To exercise data access, correction, or erasure rights, contact <?= htmlspecialchars($tenant->contactLabel) ?>.
        </div>
        <?php endif; ?>

        <div class="footer-links-row" style="margin-top: 0.7rem; display: flex; gap: 1rem; justify-content: center; flex-wrap: wrap;">
            <a href="<?= htmlspecialchars($tenant->url('privacy')) ?>" style="color: #e2e8f0; text-decoration: underline; font-size: 0.82rem;">Privacy &amp; Data Protection Notice</a>
            <a href="<?= htmlspecialchars($tenant->url('verify')) ?>" style="color: #e2e8f0; text-decoration: underline; font-size: 0.82rem;">Cryptographic Verification Board</a>
            <?php if ($tenant->hasScrutineerAccess()): ?>
                <a href="<?= htmlspecialchars($tenant->url('scrutineer')) ?>" style="color: #e2e8f0; text-decoration: underline; font-size: 0.82rem;">Scrutineer Console</a>
            <?php endif; ?>
        </div>

        <p style="margin-top: 0.75rem; font-size: 0.74rem; opacity: 0.7;">
            Powered by Societies Elections Engine v<?= htmlspecialchars(EE_APP_VERSION) ?>
            <?php if ($tenant->isDemo): ?>
                &bull; <a href="/setup" style="color: #e2e8f0;">Launch Setup Wizard</a>
            <?php endif; ?>
        </p>
    </div>
</footer>

</body>
</html>
