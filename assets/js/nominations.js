/**
 * Strict-CSP Progressive Enhancement for:
 *  1. Searchable Member-in-Good-Standing Combobox on /<slug>/nominate
 *  2. Committee Accept / Decline checkboxes (AJAX in-place + fallback) & Folder Upload preview on /<slug>/nominations
 */
document.addEventListener('DOMContentLoaded', function () {
    // ---- 1. Searchable Member Dropdown Comboboxes ----
    document.querySelectorAll('.nom-member-picker').forEach(function (wrapper) {
        var selectEl = wrapper.querySelector('select.nom-native-select');
        if (!selectEl) return;

        var optionsData = [];
        Array.prototype.forEach.call(selectEl.options, function (opt) {
            if (!opt.value) return;
            optionsData.push({
                value: opt.value,
                label: opt.textContent.trim(),
                lower: opt.textContent.trim().toLowerCase()
            });
        });

        // Hide native select visually while keeping it in form submission
        selectEl.classList.add('nom-select-enhanced');
        selectEl.setAttribute('tabindex', '-1');
        selectEl.setAttribute('aria-hidden', 'true');

        var combo = document.createElement('div');
        combo.className = 'nom-combobox';

        var inputRow = document.createElement('div');
        inputRow.className = 'nom-combobox-input-row';

        var searchInput = document.createElement('input');
        searchInput.type = 'text';
        searchInput.className = 'nom-combobox-input';
        searchInput.autocomplete = 'off';
        searchInput.placeholder = 'Search or select a member in good standing...';
        searchInput.setAttribute('role', 'combobox');
        searchInput.setAttribute('aria-autocomplete', 'list');
        searchInput.setAttribute('aria-expanded', 'false');

        var clearBtn = document.createElement('button');
        clearBtn.type = 'button';
        clearBtn.className = 'nom-combobox-clear';
        clearBtn.setAttribute('aria-label', 'Clear selection');
        clearBtn.textContent = '\u00d7';
        clearBtn.hidden = true;

        var toggleBtn = document.createElement('button');
        toggleBtn.type = 'button';
        toggleBtn.className = 'nom-combobox-toggle';
        toggleBtn.setAttribute('aria-label', 'Toggle member list');
        toggleBtn.textContent = '\u25be';

        inputRow.appendChild(searchInput);
        inputRow.appendChild(clearBtn);
        inputRow.appendChild(toggleBtn);
        combo.appendChild(inputRow);

        var dropdown = document.createElement('div');
        dropdown.className = 'nom-combobox-dropdown';
        dropdown.setAttribute('role', 'listbox');
        dropdown.hidden = true;

        var statusLine = document.createElement('div');
        statusLine.className = 'nom-combobox-status';
        dropdown.appendChild(statusLine);

        var listEl = document.createElement('div');
        listEl.className = 'nom-combobox-list';
        dropdown.appendChild(listEl);

        combo.appendChild(dropdown);
        wrapper.appendChild(combo);

        var selectedLabel = '';
        var activeIndex = -1;
        var filteredItems = optionsData.slice();

        function syncFromSelect() {
            var val = selectEl.value;
            var match = null;
            for (var i = 0; i < optionsData.length; i++) {
                if (optionsData[i].value === val) {
                    match = optionsData[i];
                    break;
                }
            }
            if (match) {
                selectedLabel = match.label;
                searchInput.value = match.label;
                clearBtn.hidden = false;
                combo.classList.add('has-selection');
            } else {
                selectedLabel = '';
                searchInput.value = '';
                clearBtn.hidden = true;
                combo.classList.remove('has-selection');
            }
        }

        function renderList(query) {
            var q = (query || '').trim().toLowerCase();
            filteredItems = q === ''
                ? optionsData.slice()
                : optionsData.filter(function (item) {
                    return item.lower.indexOf(q) !== -1;
                });

            listEl.innerHTML = '';
            activeIndex = -1;

            if (filteredItems.length === 0) {
                statusLine.textContent = 'No matching member in good standing found.';
                return;
            }

            statusLine.textContent = q === ''
                ? ('Showing all ' + filteredItems.length + ' member' + (filteredItems.length === 1 ? '' : 's') + ' in good standing')
                : ('Showing ' + filteredItems.length + ' of ' + optionsData.length + ' members');

            filteredItems.forEach(function (item, idx) {
                var optBtn = document.createElement('button');
                optBtn.type = 'button';
                optBtn.className = 'nom-combobox-option';
                if (item.value === selectEl.value) {
                    optBtn.classList.add('is-selected');
                }
                optBtn.setAttribute('role', 'option');
                optBtn.setAttribute('data-value', item.value);
                optBtn.setAttribute('data-idx', String(idx));
                optBtn.textContent = item.label;
                optBtn.addEventListener('mousedown', function (e) {
                    e.preventDefault();
                    chooseItem(item);
                });
                listEl.appendChild(optBtn);
            });
        }

        function openDropdown(showAll) {
            renderList(showAll ? '' : searchInput.value);
            dropdown.hidden = false;
            searchInput.setAttribute('aria-expanded', 'true');
        }

        function closeDropdown(restoreSelected) {
            dropdown.hidden = true;
            searchInput.setAttribute('aria-expanded', 'false');
            if (restoreSelected) {
                searchInput.value = selectedLabel;
            }
        }

        function chooseItem(item) {
            selectEl.value = item.value;
            selectedLabel = item.label;
            searchInput.value = item.label;
            clearBtn.hidden = false;
            combo.classList.add('has-selection');
            closeDropdown(false);
        }

        function highlightActive() {
            var btns = listEl.querySelectorAll('.nom-combobox-option');
            btns.forEach(function (b, idx) {
                b.classList.toggle('is-active', idx === activeIndex);
                if (idx === activeIndex) {
                    b.scrollIntoView({ block: 'nearest' });
                }
            });
        }

        searchInput.addEventListener('focus', function () {
            openDropdown(searchInput.value === selectedLabel);
            if (selectedLabel !== '') {
                searchInput.select();
            }
        });

        searchInput.addEventListener('input', function () {
            if (searchInput.value.trim() === '') {
                selectEl.value = '';
                selectedLabel = '';
                clearBtn.hidden = true;
                combo.classList.remove('has-selection');
            }
            openDropdown(false);
        });

        searchInput.addEventListener('keydown', function (e) {
            if (e.key === 'ArrowDown') {
                e.preventDefault();
                if (dropdown.hidden) {
                    openDropdown(false);
                }
                if (filteredItems.length > 0) {
                    activeIndex = (activeIndex + 1) % filteredItems.length;
                    highlightActive();
                }
            } else if (e.key === 'ArrowUp') {
                e.preventDefault();
                if (!dropdown.hidden && filteredItems.length > 0) {
                    activeIndex = (activeIndex - 1 + filteredItems.length) % filteredItems.length;
                    highlightActive();
                }
            } else if (e.key === 'Enter' && !dropdown.hidden) {
                e.preventDefault();
                var pickIdx = activeIndex >= 0 ? activeIndex : (filteredItems.length === 1 ? 0 : -1);
                if (pickIdx >= 0 && filteredItems[pickIdx]) {
                    chooseItem(filteredItems[pickIdx]);
                }
            } else if (e.key === 'Escape') {
                closeDropdown(true);
            }
        });

        searchInput.addEventListener('blur', function () {
            window.setTimeout(function () {
                closeDropdown(true);
            }, 140);
        });

        toggleBtn.addEventListener('mousedown', function (e) {
            e.preventDefault();
            if (dropdown.hidden) {
                searchInput.focus();
                openDropdown(true);
            } else {
                closeDropdown(true);
            }
        });

        clearBtn.addEventListener('click', function () {
            selectEl.value = '';
            selectedLabel = '';
            searchInput.value = '';
            clearBtn.hidden = true;
            combo.classList.remove('has-selection');
            searchInput.focus();
            openDropdown(true);
        });

        syncFromSelect();
    });

    // ---- 1b. One-click "Nominate Myself" button per position ----
    document.querySelectorAll('.nom-self-btn').forEach(function (selfBtn) {
        selfBtn.addEventListener('click', function () {
            var selfId = selfBtn.getAttribute('data-self-id') || '';
            if (!selfId) return;
            var card = selfBtn.closest('.nom-position-card');
            if (!card) return;
            var selects = Array.prototype.slice.call(card.querySelectorAll('select.nom-native-select'));
            if (!selects.length) return;
            for (var i = 0; i < selects.length; i++) {
                if (selects[i].value === selfId) {
                    return;
                }
            }
            var target = selects[0];
            for (var j = 0; j < selects.length; j++) {
                if (!selects[j].value) {
                    target = selects[j];
                    break;
                }
            }
            target.value = selfId;
            target.dispatchEvent(new Event('change', { bubbles: true }));
            var picker = target.closest('.nom-member-picker');
            if (picker) {
                var opt = target.options[target.selectedIndex];
                var inp = picker.querySelector('.nom-combobox-input');
                var clr = picker.querySelector('.nom-combobox-clear');
                var cmb = picker.querySelector('.nom-combobox');
                if (inp && opt) inp.value = opt.textContent.trim();
                if (clr) clr.hidden = false;
                if (cmb) cmb.classList.add('has-selection');
            }
        });
    });

    // ---- 2. Committee Console: Accept / Decline Mutually Exclusive Checkboxes ----
    var toastEl = document.getElementById('nom-committee-toast');
    var toastTimer = null;
    function showToast(msg, isErr) {
        if (!toastEl || !msg) return;
        toastEl.textContent = msg;
        toastEl.classList.toggle('ro-toast-error', Boolean(isErr));
        toastEl.hidden = false;
        toastEl.classList.add('visible');
        if (toastTimer) window.clearTimeout(toastTimer);
        toastTimer = window.setTimeout(function () {
            toastEl.classList.remove('visible');
            window.setTimeout(function () {
                if (!toastEl.classList.contains('visible')) toastEl.hidden = true;
            }, 220);
        }, isErr ? 4000 : 2500);
    }

    function updateSummaryCounters(summary) {
        if (!summary) return;
        var map = {
            'nom-kpi-accepted': summary.accepted_count,
            'nom-kpi-declined': summary.declined_count,
            'nom-kpi-pending': summary.pending_count,
            'nom-kpi-photos': summary.photos_ready_count,
            'nom-kpi-writeups': summary.writeups_ready_count
        };
        Object.keys(map).forEach(function (id) {
            var el = document.getElementById(id);
            if (el && typeof map[id] !== 'undefined') {
                el.textContent = String(map[id]);
            }
        });
    }

    document.querySelectorAll('.nom-decision-checkbox').forEach(function (cb) {
        cb.addEventListener('change', function () {
            var row = cb.closest('tr.nom-decision-row');
            var form = cb.closest('form.nom-decision-form');
            if (!row || !form) return;

            var acceptCb = row.querySelector('.nom-decision-checkbox[data-choice="accepted"]');
            var declineCb = row.querySelector('.nom-decision-checkbox[data-choice="declined"]');
            var statusInput = form.querySelector('input[name="decision_status"]');
            if (!statusInput) return;

            var choice = cb.getAttribute('data-choice');
            var newStatus = 'pending';
            if (cb.checked) {
                newStatus = choice;
                if (choice === 'accepted' && declineCb) declineCb.checked = false;
                if (choice === 'declined' && acceptCb) acceptCb.checked = false;
            }
            statusInput.value = newStatus;

            if (typeof window.fetch !== 'function') {
                form.submit();
                return;
            }

            var body = new FormData(form);
            var actionUrl = form.getAttribute('action') || window.location.pathname;
            row.classList.add('roster-row-saving');
            window.fetch(actionUrl, {
                method: 'POST',
                body: body,
                credentials: 'same-origin',
                headers: {
                    'X-Requested-With': 'XMLHttpRequest',
                    'Accept': 'application/json'
                }
            }).then(function (resp) {
                return resp.json().catch(function () { return { ok: false, error: 'Unexpected server response.' }; });
            }).then(function (data) {
                if (!data || !data.ok) {
                    showToast((data && data.error) || 'Failed to save decision.', true);
                    return;
                }
                var badge = row.querySelector('.nom-status-badge');
                if (badge) {
                    badge.className = 'status-pill nom-status-badge nom-status-' + newStatus;
                    badge.textContent = newStatus === 'accepted' ? 'Accepted' : (newStatus === 'declined' ? 'Declined' : 'Pending');
                }
                var noticeBtn = row.querySelector('.nom-notice-btn');
                if (noticeBtn) {
                    noticeBtn.disabled = (newStatus === 'declined');
                    if (newStatus === 'declined') {
                        noticeBtn.setAttribute('title', 'Declined nominees are not emailed');
                    } else {
                        noticeBtn.removeAttribute('title');
                    }
                }
                updateSummaryCounters(data.summary);
                showToast(data.message || 'Decision saved.', false);
            }).catch(function () {
                showToast('Network error saving decision.', true);
            }).finally(function () {
                row.classList.remove('roster-row-saving');
            });
        });
    });

    // Folder input live file count preview
    var folderInput = document.getElementById('nominee-folder-input');
    var folderCountEl = document.getElementById('nominee-folder-count');
    if (folderInput && folderCountEl) {
        folderInput.addEventListener('change', function () {
            var files = folderInput.files ? Array.prototype.slice.call(folderInput.files) : [];
            var imgs = 0;
            var docs = 0;
            files.forEach(function (f) {
                var name = (f.name || '').toLowerCase();
                if (/\.(jpe?g|png|webp)$/.test(name)) imgs++;
                else if (/\.(txt|md|docx)$/.test(name)) docs++;
            });
            folderCountEl.textContent = files.length + ' file(s) selected (' + imgs + ' photo(s), ' + docs + ' write-up(s)).';
        });
    }

    // Confirm forms
    document.querySelectorAll('form[data-confirm]').forEach(function (formEl) {
        formEl.addEventListener('submit', function (e) {
            var msg = formEl.getAttribute('data-confirm');
            if (msg && !window.confirm(msg)) {
                e.preventDefault();
            }
        });
    });

    // Toggle manual nominee edit drawers
    document.querySelectorAll('.nom-manual-toggle-btn').forEach(function (btn) {
        btn.addEventListener('click', function () {
            var tid = btn.getAttribute('data-target');
            var el = tid ? document.getElementById(tid) : null;
            if (el) el.hidden = !el.hidden;
        });
    });

    // Final Submit & Populate Nominees Modal
    var openPopBtn = document.getElementById('open-populate-nominees-modal-btn');
    var popModal = document.getElementById('populate-nominees-modal');
    var cancelPopBtn = document.getElementById('populate-nominees-modal-cancel');
    if (openPopBtn && popModal) {
        openPopBtn.addEventListener('click', function () { popModal.classList.add('active'); });
        if (cancelPopBtn) cancelPopBtn.addEventListener('click', function () { popModal.classList.remove('active'); });
        popModal.addEventListener('click', function (e) {
            if (e.target === popModal) popModal.classList.remove('active');
        });
        document.addEventListener('keydown', function (e) {
            if (e.key === 'Escape' && popModal.classList.contains('active')) popModal.classList.remove('active');
        });
    }

    // Testing-Period Reset All Nominations Modal
    var openResetBtn = document.getElementById('open-reset-nominations-modal-btn');
    var resetModal = document.getElementById('reset-nominations-modal');
    var cancelResetBtn = document.getElementById('reset-nominations-modal-cancel');
    if (openResetBtn && resetModal) {
        openResetBtn.addEventListener('click', function () { resetModal.classList.add('active'); });
        if (cancelResetBtn) cancelResetBtn.addEventListener('click', function () { resetModal.classList.remove('active'); });
        resetModal.addEventListener('click', function (e) {
            if (e.target === resetModal) resetModal.classList.remove('active');
        });
        document.addEventListener('keydown', function (e) {
            if (e.key === 'Escape' && resetModal.classList.contains('active')) resetModal.classList.remove('active');
        });
    }
});
