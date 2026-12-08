document.addEventListener('DOMContentLoaded', function () {
    var toastEl = document.getElementById('ro-toast');
    var toastTimer = null;

    function showToast(message, isError) {
        if (!toastEl || !message) return;
        toastEl.textContent = message;
        toastEl.classList.toggle('ro-toast-error', Boolean(isError));
        toastEl.hidden = false;
        toastEl.classList.add('visible');
        if (toastTimer) {
            window.clearTimeout(toastTimer);
        }
        toastTimer = window.setTimeout(function () {
            toastEl.classList.remove('visible');
            window.setTimeout(function () {
                if (!toastEl.classList.contains('visible')) {
                    toastEl.hidden = true;
                }
            }, 220);
        }, isError ? 4200 : 2400);
    }

    function flashRow(rowEl) {
        if (!rowEl) return;
        rowEl.classList.remove('roster-row-saved');
        void rowEl.offsetWidth;
        rowEl.classList.add('roster-row-saved');
    }

    function updateQuorumUi(quorum) {
        if (!quorum) return;
        var card = document.getElementById('ro-quorum-card');
        var valEl = document.getElementById('ro-quorum-value');
        var lblEl = document.getElementById('ro-quorum-label');
        if (card && valEl && lblEl && quorum.quorum_enabled) {
            var satisfied = Boolean(quorum.quorum_satisfied);
            var colorVar = satisfied ? 'var(--success)' : 'var(--error)';
            card.style.borderLeftColor = colorVar;
            valEl.style.color = colorVar;
            valEl.textContent = String(quorum.quorum_count) + ' / ' + String(quorum.required_count);
            var prefix = quorum.is_agm_mode
                ? (satisfied ? 'Quorum Met' : 'Quorum Pending')
                : (satisfied ? 'Turnout Quorum Met' : 'Turnout Quorum Pending');
            lblEl.textContent = prefix + ' (' + String(quorum.quorum_rule_label || '') + ')';
        }

        var closeBtn = document.getElementById('open-close-polls-modal-btn');
        if (closeBtn && typeof quorum.can_close_polls === 'boolean') {
            closeBtn.disabled = !quorum.can_close_polls;
            if (quorum.can_close_polls) {
                closeBtn.removeAttribute('title');
            } else {
                closeBtn.setAttribute('title', 'Requires quorum and tally seal window');
            }
        }
    }

    function applyVoterUpdate(rowEl, voter) {
        if (!rowEl || !voter) return;

        var selectEl = rowEl.querySelector('.attendance-status-select');
        if (selectEl && typeof voter.attendance_status === 'string') {
            selectEl.value = voter.attendance_status;
            selectEl.setAttribute('data-current-status', voter.attendance_status);
            var proxyInput = selectEl.form ? selectEl.form.querySelector('input[name="proxy_holder"]') : null;
            if (proxyInput) {
                proxyInput.value = voter.proxy_holder || '';
            }
        }

        var proxyNote = rowEl.querySelector('.roster-proxy-note');
        if (proxyNote) {
            if (voter.proxy_holder) {
                proxyNote.textContent = '(Proxy: ' + voter.proxy_holder + ')';
                proxyNote.hidden = false;
            } else {
                proxyNote.textContent = '';
                proxyNote.hidden = true;
            }
        }

        var earlyForm = rowEl.querySelector('.roster-early-form');
        if (earlyForm && typeof voter.early_vote_allowed === 'boolean') {
            var allowInput = earlyForm.querySelector('input[name="allow"]');
            var earlyBtn = earlyForm.querySelector('.roster-early-btn');
            if (allowInput) {
                allowInput.value = voter.early_vote_allowed ? '0' : '1';
            }
            if (earlyBtn) {
                earlyBtn.textContent = voter.early_vote_allowed ? 'Revoke Early' : 'Allow Early';
                earlyBtn.classList.toggle('is-early-allowed', voter.early_vote_allowed);
            }
        }
    }

    function submitRosterFormAjax(form, controlEl, onFailure) {
        var rowEl = form.closest('tr.roster-row');
        var body = new FormData(form);
        if (controlEl) controlEl.disabled = true;
        if (rowEl) rowEl.classList.add('roster-row-saving');
        var actionUrl = form.getAttribute('action') || window.location.pathname;
        return window.fetch(actionUrl, {
            method: 'POST',
            body: body,
            credentials: 'same-origin',
            headers: {
                'X-Requested-With': 'XMLHttpRequest',
                'Accept': 'application/json'
            }
        }).then(function (resp) {
            return resp.json().catch(function () {
                return { ok: false, error: 'Unexpected server response.' };
            }).then(function (data) {
                return { status: resp.status, data: data };
            });
        }).then(function (result) {
            if (!result.data || !result.data.ok) {
                if (typeof onFailure === 'function') onFailure();
                showToast((result.data && result.data.error) || 'Update failed. Please try again.', true);
                return;
            }
            applyVoterUpdate(rowEl, result.data.voter);
            updateQuorumUi(result.data.quorum);
            flashRow(rowEl);
            showToast(result.data.message || 'Updated.', false);
        }).catch(function () {
            if (typeof onFailure === 'function') onFailure();
            showToast('Network error while saving. Please try again.', true);
        }).finally(function () {
            if (controlEl) controlEl.disabled = false;
            if (rowEl) rowEl.classList.remove('roster-row-saving');
        });
    }

    document.querySelectorAll('.attendance-status-select').forEach(function (selectEl) {
        selectEl.addEventListener('change', function () {
            var form = selectEl.form;
            if (!form) return;

            var memberName = selectEl.getAttribute('data-member-name') || 'this member';
            var previousStatus = selectEl.getAttribute('data-current-status') || 'Pending';
            var proxyInput = form.querySelector('input[name="proxy_holder"]');
            var previousProxy = proxyInput ? proxyInput.value : '';

            if (selectEl.value === 'Proxy') {
                var proxyName = window.prompt('Enter Proxy Holder Name for ' + memberName + ':', previousProxy);
                if (proxyName && proxyName.trim() !== '') {
                    if (proxyInput) {
                        proxyInput.value = proxyName.trim();
                    }
                } else {
                    selectEl.value = previousStatus;
                    return;
                }
            } else if (proxyInput) {
                proxyInput.value = '';
            }

            if (typeof window.fetch === 'function') {
                submitRosterFormAjax(form, selectEl, function () {
                    selectEl.value = previousStatus;
                    if (proxyInput) proxyInput.value = previousProxy;
                });
            } else {
                form.submit();
            }
        });
    });

    document.querySelectorAll('.roster-early-form').forEach(function (formEl) {
        formEl.addEventListener('submit', function (e) {
            if (typeof window.fetch !== 'function') return;
            e.preventDefault();
            var btn = formEl.querySelector('.roster-early-btn');
            submitRosterFormAjax(formEl, btn);
        });
    });

    document.querySelectorAll('form[data-confirm]').forEach(function (formEl) {
        formEl.addEventListener('submit', function (e) {
            var message = formEl.getAttribute('data-confirm');
            if (message && !window.confirm(message)) {
                e.preventDefault();
            }
        });
    });

    var refreshBtn = document.getElementById('ro-refresh-btn');
    if (refreshBtn) {
        refreshBtn.addEventListener('click', function () {
            window.location.reload();
        });
    }

    var bindModal = function (openId, modalId, cancelId, closeXId) {
        var openBtn = document.getElementById(openId);
        var modal = document.getElementById(modalId);
        var cancelBtn = document.getElementById(cancelId);
        var closeX = document.getElementById(closeXId);
        if (!openBtn || !modal) return;
        var openModal = function () { modal.classList.add('active'); };
        var closeModal = function () { modal.classList.remove('active'); };
        openBtn.addEventListener('click', openModal);
        if (cancelBtn) cancelBtn.addEventListener('click', closeModal);
        if (closeX) closeX.addEventListener('click', closeModal);
        modal.addEventListener('click', function (e) {
            if (e.target === modal) closeModal();
        });
        document.addEventListener('keydown', function (e) {
            if (e.key === 'Escape' && modal.classList.contains('active')) {
                closeModal();
            }
        });
    };

    bindModal('open-close-polls-modal-btn', 'close-polls-modal', 'close-polls-modal-cancel', 'close-polls-modal-x');
    bindModal('open-launch-runoff-modal-btn', 'launch-runoff-modal', 'launch-runoff-modal-cancel', 'launch-runoff-modal-x');
    bindModal('open-close-runoff-modal-btn', 'close-runoff-modal', 'close-runoff-modal-cancel', 'close-runoff-modal-x');
});
