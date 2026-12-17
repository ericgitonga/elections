/**
 * Persistent 2-step Super-Admin Purge Instance Confirmation Modal (#214).
 * Mirrors the Busherian Biasharas GitHub-style business deletion flow:
 *   Step 1: Explicit intent confirmation ("Yes, I am sure — Proceed").
 *   Step 2: Type exact organization name to unlock final purge submit button.
 * Strict CSP-compliant external script (zero inline handlers).
 */
document.addEventListener('DOMContentLoaded', function () {
    var modal = document.getElementById('ee-purge-confirm-modal');
    var step1 = document.getElementById('purge-modal-step-1');
    var step2Form = document.getElementById('purge-modal-step-2');
    var orgLabel = document.getElementById('purge-modal-org-label');
    var slugLabel = document.getElementById('purge-modal-slug-label');
    var expectedLabel = document.getElementById('purge-modal-expected-name');
    var slugInput = document.getElementById('purge-modal-slug-input');
    var instanceIdInput = document.getElementById('purge-modal-instance-id-input');
    var nameInput = document.getElementById('purge-confirm-name-input');
    var finalSubmitBtn = document.getElementById('btn-purge-final-submit');
    var yesBtn = document.getElementById('btn-purge-step1-yes');
    var cancelStep1Btn = document.getElementById('btn-purge-step1-cancel');
    var closeBtns = [
        document.getElementById('btn-purge-modal-close'),
        cancelStep1Btn,
        document.getElementById('btn-purge-step2-cancel')
    ];

    if (!modal || !step1 || !step2Form || !nameInput || !finalSubmitBtn || !yesBtn) {
        return;
    }

    var expectedOrgName = '';
    var lastTrigger = null;

    function syncSubmitState() {
        var typed = nameInput.value.trim();
        var matches = expectedOrgName !== '' && typed === expectedOrgName;
        finalSubmitBtn.disabled = !matches;
    }

    function openPurgeModal(orgName, slug, instanceId, actionUrl, triggerEl) {
        expectedOrgName = (orgName || '').trim();
        lastTrigger = triggerEl || null;

        if (orgLabel) orgLabel.textContent = expectedOrgName;
        if (slugLabel) slugLabel.textContent = '/' + (slug || '').trim() + '/';
        if (expectedLabel) expectedLabel.textContent = expectedOrgName;
        if (slugInput) slugInput.value = (slug || '').trim();
        if (instanceIdInput) instanceIdInput.value = (instanceId || '').trim();
        if (actionUrl) step2Form.setAttribute('action', actionUrl);

        nameInput.value = '';
        syncSubmitState();
        step1.hidden = false;
        step2Form.hidden = true;
        modal.hidden = false;
        modal.classList.add('is-open');

        if (cancelStep1Btn) {
            cancelStep1Btn.focus();
        }
    }

    function closePurgeModal() {
        modal.hidden = true;
        modal.classList.remove('is-open');
        step1.hidden = false;
        step2Form.hidden = true;
        nameInput.value = '';
        expectedOrgName = '';
        syncSubmitState();

        if (lastTrigger && typeof lastTrigger.focus === 'function') {
            lastTrigger.focus();
        }
        lastTrigger = null;
    }

    yesBtn.addEventListener('click', function () {
        step1.hidden = true;
        step2Form.hidden = false;
        nameInput.focus();
    });

    nameInput.addEventListener('input', syncSubmitState);

    step2Form.addEventListener('submit', function (e) {
        if (expectedOrgName === '' || nameInput.value.trim() !== expectedOrgName) {
            e.preventDefault();
            syncSubmitState();
        }
    });

    closeBtns.forEach(function (btn) {
        if (btn) {
            btn.addEventListener('click', closePurgeModal);
        }
    });

    modal.addEventListener('click', function (e) {
        if (e.target === modal) {
            closePurgeModal();
        }
    });

    document.addEventListener('keydown', function (e) {
        if (e.key === 'Escape' && !modal.hidden) {
            e.preventDefault();
            closePurgeModal();
        }
    });

    document.querySelectorAll('[data-open-purge-modal="1"]').forEach(function (trigger) {
        trigger.addEventListener('click', function () {
            var orgName = trigger.getAttribute('data-purge-org-name') || '';
            var slug = trigger.getAttribute('data-purge-slug') || '';
            var instanceId = trigger.getAttribute('data-purge-instance-id') || '';
            var actionUrl = trigger.getAttribute('data-purge-action-url') || step2Form.getAttribute('action') || '';
            openPurgeModal(orgName, slug, instanceId, actionUrl, trigger);
        });
    });
});
