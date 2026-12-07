document.addEventListener('DOMContentLoaded', function () {
    document.querySelectorAll('.attendance-status-select').forEach(function (selectEl) {
        selectEl.addEventListener('change', function () {
            var form = selectEl.form;
            if (!form) return;

            var memberName = selectEl.getAttribute('data-member-name') || 'this member';
            var currentStatus = selectEl.getAttribute('data-current-status') || 'Pending';

            if (selectEl.value === 'Proxy') {
                var proxyName = window.prompt('Enter Proxy Holder Name for ' + memberName + ':');
                if (proxyName && proxyName.trim() !== '') {
                    var proxyInput = form.querySelector('input[name="proxy_holder"]');
                    if (proxyInput) {
                        proxyInput.value = proxyName.trim();
                    }
                    form.submit();
                } else {
                    selectEl.value = currentStatus;
                }
            } else {
                form.submit();
            }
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
