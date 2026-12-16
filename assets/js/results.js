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
            var earlyVotingEnabled = earlyForm.getAttribute('data-allow-early-voting') !== '0';
            if (!voter.early_vote_allowed && !earlyVotingEnabled) {
                // Early voting is disabled for this org: remove the grant button once revoked (#169 R7-B7)
                var cell = earlyForm.parentNode;
                if (cell) {
                    earlyForm.remove();
                    var naSpan = document.createElement('span');
                    naSpan.className = 'roster-early-na';
                    naSpan.textContent = '\u2014';
                    cell.appendChild(naSpan);
                }
            } else {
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

    var reportPrintBtn = document.getElementById('report-print-btn');
    if (reportPrintBtn) {
        reportPrintBtn.addEventListener('click', function () {
            window.print();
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
    bindModal('open-finalize-design-modal-btn', 'finalize-design-modal', 'finalize-design-modal-cancel', 'finalize-design-modal-x');
    bindModal('open-launch-runoff-modal-btn', 'launch-runoff-modal', 'launch-runoff-modal-cancel', 'launch-runoff-modal-x');
    bindModal('open-close-runoff-modal-btn', 'close-runoff-modal', 'close-runoff-modal-cancel', 'close-runoff-modal-x');

    // Portal Review Mode collapsible panels
    var reviewPanels = Array.prototype.slice.call(document.querySelectorAll('.review-subpanel'));
    document.querySelectorAll('.review-panel-toggle-btn').forEach(function (btn) {
        btn.addEventListener('click', function () {
            var targetId = btn.getAttribute('data-review-target');
            var target = targetId ? document.getElementById(targetId) : null;
            if (!target) return;
            var willOpen = target.hidden;
            reviewPanels.forEach(function (p) {
                p.hidden = true;
            });
            target.hidden = !willOpen;
            if (willOpen) {
                target.scrollIntoView({ behavior: 'smooth', block: 'nearest' });
            }
        });
    });

    // Dynamic Positions & Candidates Editor inside Review Mode
    var posContainer = document.getElementById('ro-positions-editor-list');
    var addPosBtn = document.getElementById('ro-add-position-btn');

    function buildCandidateRow(posIdx, candIdx) {
        var row = document.createElement('div');
        row.className = 'builder-candidate-row ro-cand-row';
        row.setAttribute('data-cand-idx', String(candIdx));

        var hiddenId = document.createElement('input');
        hiddenId.type = 'hidden';
        hiddenId.name = 'positions[' + posIdx + '][candidates][' + candIdx + '][id]';
        hiddenId.value = '';
        row.appendChild(hiddenId);

        var hiddenPhoto = document.createElement('input');
        hiddenPhoto.type = 'hidden';
        hiddenPhoto.name = 'positions[' + posIdx + '][candidates][' + candIdx + '][existing_photo]';
        hiddenPhoto.value = '';
        row.appendChild(hiddenPhoto);

        var topBar = document.createElement('div');
        topBar.style.display = 'flex';
        topBar.style.justifyContent = 'space-between';
        topBar.style.alignItems = 'center';
        topBar.style.marginBottom = '0.4rem';
        var lbl = document.createElement('span');
        lbl.style.fontSize = '0.78rem';
        lbl.style.fontWeight = '600';
        lbl.style.color = 'var(--text-secondary)';
        lbl.textContent = 'New Candidate';
        var remBtn = document.createElement('button');
        remBtn.type = 'button';
        remBtn.className = 'btn btn-secondary ro-remove-cand-btn';
        remBtn.style.padding = '0.15rem 0.45rem';
        remBtn.style.fontSize = '0.72rem';
        remBtn.textContent = 'Remove';
        topBar.appendChild(lbl);
        topBar.appendChild(remBtn);
        row.appendChild(topBar);

        var grid1 = document.createElement('div');
        grid1.className = 'wizard-grid-2';
        grid1.style.gap = '0.55rem';

        var fName = document.createElement('div');
        fName.className = 'form-field';
        fName.style.marginBottom = '0.45rem';
        var lName = document.createElement('label');
        lName.textContent = 'Candidate Name *';
        var iName = document.createElement('input');
        iName.type = 'text';
        iName.required = true;
        iName.name = 'positions[' + posIdx + '][candidates][' + candIdx + '][name]';
        iName.placeholder = 'Full candidate name';
        fName.appendChild(lName);
        fName.appendChild(iName);

        var fSub = document.createElement('div');
        fSub.className = 'form-field';
        fSub.style.marginBottom = '0.45rem';
        var lSub = document.createElement('label');
        lSub.textContent = 'Subtitle / Role (Optional)';
        var iSub = document.createElement('input');
        iSub.type = 'text';
        iSub.name = 'positions[' + posIdx + '][candidates][' + candIdx + '][subtitle]';
        fSub.appendChild(lSub);
        fSub.appendChild(iSub);

        grid1.appendChild(fName);
        grid1.appendChild(fSub);
        row.appendChild(grid1);

        var grid2 = document.createElement('div');
        grid2.className = 'wizard-grid-2';
        grid2.style.gap = '0.55rem';

        var fPhoto = document.createElement('div');
        fPhoto.className = 'form-field';
        fPhoto.style.marginBottom = '0.45rem';
        var lPhoto = document.createElement('label');
        lPhoto.textContent = 'Portrait Photo (Optional)';
        var iPhoto = document.createElement('input');
        iPhoto.type = 'file';
        iPhoto.accept = 'image/png,image/jpeg,image/webp';
        iPhoto.name = 'positions[' + posIdx + '][candidates][' + candIdx + '][photo]';
        fPhoto.appendChild(lPhoto);
        fPhoto.appendChild(iPhoto);

        var fMan = document.createElement('div');
        fMan.className = 'form-field';
        fMan.style.marginBottom = '0.45rem';
        var lMan = document.createElement('label');
        lMan.textContent = 'Manifesto / Statement';
        var tMan = document.createElement('textarea');
        tMan.rows = 2;
        tMan.name = 'positions[' + posIdx + '][candidates][' + candIdx + '][manifesto]';
        fMan.appendChild(lMan);
        fMan.appendChild(tMan);

        grid2.appendChild(fPhoto);
        grid2.appendChild(fMan);
        row.appendChild(grid2);

        return row;
    }

    var roStandardSlate = [
        { title: 'Chairperson', desc: 'Presides over all society and committee meetings', seats: 1 },
        { title: 'Vice Chairperson', desc: 'Deputizes for the Chairperson', seats: 1 },
        { title: 'Secretary', desc: 'Maintains society records, minutes, and correspondence', seats: 1 },
        { title: 'Assistant Secretary', desc: 'Deputizes for the Secretary', seats: 1 },
        { title: 'Treasurer', desc: 'Oversees financial stewardship and audited accounts', seats: 1 },
        { title: 'Assistant Treasurer', desc: 'Deputizes for the Treasurer', seats: 1 },
        { title: 'Executive Committee', desc: 'General Executive Committee members', seats: 3 }
    ];

    function refreshRoPresetSelects() {
        if (!posContainer) return;
        var usedTitles = {};
        posContainer.querySelectorAll('input[name$="[title]"]').forEach(function (inp) {
            var val = String(inp.value || '').trim().toLowerCase();
            if (val) usedTitles[val] = (usedTitles[val] || 0) + 1;
        });
        posContainer.querySelectorAll('.slate-preset-select').forEach(function (sel) {
            var ownCard = sel.closest('.ro-pos-card');
            var ownTitleInp = ownCard ? ownCard.querySelector('input[name$="[title]"]') : null;
            var ownTitle = ownTitleInp ? String(ownTitleInp.value || '').trim().toLowerCase() : '';
            Array.from(sel.options).forEach(function (opt) {
                if (!opt.value) return;
                var idx = parseInt(opt.value, 10);
                var spec = roStandardSlate[idx];
                if (!spec) return;
                var norm = spec.title.toLowerCase();
                var takenElsewhere = !!usedTitles[norm] && (norm !== ownTitle || usedTitles[norm] > 1);
                opt.disabled = takenElsewhere;
                opt.textContent = spec.title + ' — ' + spec.desc + (takenElsewhere ? ' (already added)' : '');
            });
        });
    }

    if (posContainer) {
        posContainer.addEventListener('input', function (e) {
            if (e.target && e.target.name && e.target.name.endsWith('[title]')) {
                refreshRoPresetSelects();
            }
        });
        posContainer.addEventListener('click', function (e) {
            var addCandBtn = e.target.closest('.ro-add-cand-btn');
            if (addCandBtn) {
                var posCard = addCandBtn.closest('.ro-pos-card');
                if (!posCard) return;
                var pIdx = posCard.getAttribute('data-pos-idx') || '0';
                var list = posCard.querySelector('.ro-candidates-list');
                if (!list) return;
                var nextIdx = 0;
                list.querySelectorAll('.ro-cand-row').forEach(function (r) {
                    var idx = parseInt(r.getAttribute('data-cand-idx') || '0', 10);
                    if (idx >= nextIdx) nextIdx = idx + 1;
                });
                list.appendChild(buildCandidateRow(pIdx, nextIdx));
                return;
            }
            var remCandBtn = e.target.closest('.ro-remove-cand-btn');
            if (remCandBtn) {
                var row = remCandBtn.closest('.ro-cand-row');
                var listEl = row ? row.parentElement : null;
                if (row && listEl && listEl.querySelectorAll('.ro-cand-row').length > 1) {
                    row.remove();
                } else {
                    showToast('Each position must retain at least one candidate.', true);
                }
                return;
            }
            var remPosBtn = e.target.closest('.ro-remove-pos-btn');
            if (remPosBtn) {
                var card = remPosBtn.closest('.ro-pos-card');
                if (card && posContainer.querySelectorAll('.ro-pos-card').length > 1) {
                    card.remove();
                    refreshRoPresetSelects();
                } else {
                    showToast('The election must retain at least one position.', true);
                }
            }
        });
    }

    if (addPosBtn && posContainer) {
        addPosBtn.addEventListener('click', function () {
            var nextPosIdx = 0;
            posContainer.querySelectorAll('.ro-pos-card').forEach(function (c) {
                var idx = parseInt(c.getAttribute('data-pos-idx') || '0', 10);
                if (idx >= nextPosIdx) nextPosIdx = idx + 1;
            });

            var card = document.createElement('div');
            card.className = 'builder-position-card ro-pos-card';
            card.setAttribute('data-pos-idx', String(nextPosIdx));

            var hdr = document.createElement('div');
            hdr.style.display = 'flex';
            hdr.style.justifyContent = 'space-between';
            hdr.style.alignItems = 'center';
            hdr.style.marginBottom = '0.65rem';
            var titleStrong = document.createElement('strong');
            titleStrong.style.color = 'var(--brand-primary-dark)';
            titleStrong.textContent = 'New Position';
            var remPos = document.createElement('button');
            remPos.type = 'button';
            remPos.className = 'btn btn-secondary ro-remove-pos-btn';
            remPos.style.padding = '0.18rem 0.5rem';
            remPos.style.fontSize = '0.74rem';
            remPos.textContent = 'Remove Position';
            hdr.appendChild(titleStrong);
            hdr.appendChild(remPos);
            card.appendChild(hdr);

            var presetRow = document.createElement('div');
            presetRow.className = 'form-field slate-preset-row';
            var presetLbl = document.createElement('label');
            presetLbl.textContent = 'Select from Standard Slate (optional)';
            var presetSel = document.createElement('select');
            presetSel.className = 'slate-preset-select';
            var customOpt = document.createElement('option');
            customOpt.value = '';
            customOpt.textContent = '-- Custom position (type title below) --';
            presetSel.appendChild(customOpt);
            roStandardSlate.forEach(function (spec, sIdx) {
                var opt = document.createElement('option');
                opt.value = String(sIdx);
                opt.textContent = spec.title + ' — ' + spec.desc;
                presetSel.appendChild(opt);
            });
            presetRow.appendChild(presetLbl);
            presetRow.appendChild(presetSel);
            card.appendChild(presetRow);

            var gTitle = document.createElement('div');
            gTitle.className = 'wizard-grid-2';
            gTitle.style.gap = '0.65rem';

            var fTitle = document.createElement('div');
            fTitle.className = 'form-field';
            var lTitle = document.createElement('label');
            lTitle.textContent = 'Position Title *';
            var iTitle = document.createElement('input');
            iTitle.type = 'text';
            iTitle.required = true;
            iTitle.name = 'positions[' + nextPosIdx + '][title]';
            iTitle.placeholder = 'e.g. Treasurer';
            fTitle.appendChild(lTitle);
            fTitle.appendChild(iTitle);

            var fDesc = document.createElement('div');
            fDesc.className = 'form-field';
            var lDesc = document.createElement('label');
            lDesc.textContent = 'Description';
            var iDesc = document.createElement('input');
            iDesc.type = 'text';
            iDesc.name = 'positions[' + nextPosIdx + '][description]';
            fDesc.appendChild(lDesc);
            fDesc.appendChild(iDesc);

            gTitle.appendChild(fTitle);
            gTitle.appendChild(fDesc);
            card.appendChild(gTitle);

            var gSeats = document.createElement('div');
            gSeats.style.display = 'grid';
            gSeats.style.gridTemplateColumns = 'repeat(3,1fr)';
            gSeats.style.gap = '0.65rem';
            var seatInputs = {};
            [['Seats', 'seats', '1', '1'], ['Min Selections', 'min', '0', '1'], ['Max Selections', 'max', '1', '1']].forEach(function (spec) {
                var ff = document.createElement('div');
                ff.className = 'form-field';
                var ll = document.createElement('label');
                ll.textContent = spec[0];
                var ii = document.createElement('input');
                ii.type = 'number';
                ii.min = spec[2];
                ii.value = spec[3];
                ii.name = 'positions[' + nextPosIdx + '][' + spec[1] + ']';
                seatInputs[spec[1]] = ii;
                ff.appendChild(ll);
                ff.appendChild(ii);
                gSeats.appendChild(ff);
            });

            presetSel.addEventListener('change', function () {
                var idx = parseInt(presetSel.value, 10);
                if (!isNaN(idx) && roStandardSlate[idx]) {
                    var chosen = roStandardSlate[idx];
                    iTitle.value = chosen.title;
                    iDesc.value = chosen.desc;
                    if (seatInputs.seats) seatInputs.seats.value = String(chosen.seats);
                    if (seatInputs.max) seatInputs.max.value = String(chosen.seats);
                }
                refreshRoPresetSelects();
            });
            iTitle.addEventListener('input', function () {
                var idx = parseInt(presetSel.value, 10);
                if (!isNaN(idx) && roStandardSlate[idx] && iTitle.value.trim().toLowerCase() !== roStandardSlate[idx].title.toLowerCase()) {
                    presetSel.value = '';
                }
                refreshRoPresetSelects();
            });
            window.setTimeout(refreshRoPresetSelects, 0);
            card.appendChild(gSeats);

            var candList = document.createElement('div');
            candList.className = 'ro-candidates-list';
            candList.setAttribute('data-pos-idx', String(nextPosIdx));
            candList.appendChild(buildCandidateRow(nextPosIdx, 0));
            candList.appendChild(buildCandidateRow(nextPosIdx, 1));
            card.appendChild(candList);

            var addCand = document.createElement('button');
            addCand.type = 'button';
            addCand.className = 'btn btn-secondary ro-add-cand-btn';
            addCand.setAttribute('data-pos-idx', String(nextPosIdx));
            addCand.style.marginTop = '0.55rem';
            addCand.style.padding = '0.3rem 0.7rem';
            addCand.style.fontSize = '0.78rem';
            addCand.textContent = '+ Add Candidate';
            card.appendChild(addCand);

            posContainer.appendChild(card);
        });
    }
});
