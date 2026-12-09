/**
 * Super-Admin Dashboard (/admin) — live filtering, collapsible drawers, and confirmation dialogs.
 * Strict CSP-compliant external script (zero inline handlers).
 */
document.addEventListener('DOMContentLoaded', function () {
    // 1. Confirmation dialogs for destructive actions (e.g. Purge)
    document.querySelectorAll('form[data-confirm]').forEach(function (formEl) {
        formEl.addEventListener('submit', function (e) {
            var msg = formEl.getAttribute('data-confirm');
            if (msg && !window.confirm(msg)) {
                e.preventDefault();
            }
        });
    });

    // 2. Organizations live search & multi-facet filter
    var orgSearch = document.getElementById('org-search-input');
    var orgMode = document.getElementById('org-mode-filter');
    var orgChips = Array.from(document.querySelectorAll('[data-org-status]'));
    var orgRows = Array.from(document.querySelectorAll('#orgs-directory-table tbody tr.admin-org-row'));
    var orgCountEl = document.getElementById('org-visible-count');
    var orgEmptyMsg = document.getElementById('orgs-empty-filter-msg');
    var activeOrgStatus = 'all';

    orgChips.forEach(function (chip) {
        if (chip.classList.contains('active')) {
            activeOrgStatus = chip.getAttribute('data-org-status') || 'all';
        }
    });

    function applyOrgFilters() {
        if (!orgRows.length) return;
        var q = orgSearch ? orgSearch.value.trim().toLowerCase() : '';
        var mode = orgMode ? orgMode.value : 'all';
        var visible = 0;

        orgRows.forEach(function (row) {
            var blob = (row.getAttribute('data-search') || '').toLowerCase();
            var billing = row.getAttribute('data-billing') || '';
            var poll = row.getAttribute('data-poll') || '';
            var rowMode = row.getAttribute('data-mode') || '';

            var matchQ = q === '' || blob.indexOf(q) !== -1;
            var matchMode = mode === 'all' || rowMode === mode;
            var matchStatus = true;

            if (activeOrgStatus === 'polls_open') {
                matchStatus = poll === 'open';
            } else if (activeOrgStatus === 'polls_closed') {
                matchStatus = poll === 'closed';
            } else if (activeOrgStatus !== 'all') {
                matchStatus = billing === activeOrgStatus;
            }

            var show = matchQ && matchMode && matchStatus;
            row.hidden = !show;
            if (show) visible++;
        });

        if (orgCountEl) {
            orgCountEl.textContent = 'Showing ' + visible + ' of ' + orgRows.length;
        }
        if (orgEmptyMsg) {
            orgEmptyMsg.style.display = visible === 0 ? 'block' : 'none';
        }
    }

    if (orgSearch) {
        orgSearch.addEventListener('input', applyOrgFilters);
    }
    if (orgMode) {
        orgMode.addEventListener('change', applyOrgFilters);
    }
    orgChips.forEach(function (chip) {
        chip.addEventListener('click', function () {
            orgChips.forEach(function (c) { c.classList.remove('active'); });
            chip.classList.add('active');
            activeOrgStatus = chip.getAttribute('data-org-status') || 'all';
            applyOrgFilters();
        });
    });

    // Prevent full page reload when pressing Enter inside live search bar
    var orgFilterForm = document.getElementById('org-filter-form');
    if (orgFilterForm) {
        orgFilterForm.addEventListener('submit', function (e) {
            e.preventDefault();
            applyOrgFilters();
        });
    }

    // 3. Per-organization Constitution / Election Rules upload drawer toggle
    document.querySelectorAll('.toggle-doc-upload-btn').forEach(function (btn) {
        btn.addEventListener('click', function () {
            var targetId = btn.getAttribute('data-doc-target');
            var drawer = targetId ? document.getElementById(targetId) : null;
            if (!drawer) return;
            drawer.hidden = !drawer.hidden;
        });
    });

    // 4. Create Organizer collapsible drawer
    var createOrgBtn = document.getElementById('toggle-create-organizer-btn');
    var createOrgDrawer = document.getElementById('create-organizer-drawer');
    if (createOrgBtn && createOrgDrawer) {
        createOrgBtn.addEventListener('click', function () {
            createOrgDrawer.hidden = !createOrgDrawer.hidden;
        });
    }

    // 5. Organizers live search & status filter
    var userSearch = document.getElementById('organizer-search-input');
    var userChips = Array.from(document.querySelectorAll('[data-user-status]'));
    var userRows = Array.from(document.querySelectorAll('#organizers-table tbody tr.admin-user-row'));
    var activeUserStatus = 'all';

    function applyUserFilters() {
        if (!userRows.length) return;
        var q = userSearch ? userSearch.value.trim().toLowerCase() : '';
        userRows.forEach(function (row) {
            var blob = (row.getAttribute('data-search') || '').toLowerCase();
            var st = row.getAttribute('data-status') || '';
            var matchQ = q === '' || blob.indexOf(q) !== -1;
            var matchSt = activeUserStatus === 'all' || st === activeUserStatus;
            row.hidden = !(matchQ && matchSt);
        });
    }

    if (userSearch) {
        userSearch.addEventListener('input', applyUserFilters);
    }
    userChips.forEach(function (chip) {
        chip.addEventListener('click', function () {
            userChips.forEach(function (c) { c.classList.remove('active'); });
            chip.classList.add('active');
            activeUserStatus = chip.getAttribute('data-user-status') || 'all';
            applyUserFilters();
        });
    });

    applyOrgFilters();
});
