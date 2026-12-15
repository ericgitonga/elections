document.addEventListener('DOMContentLoaded', function () {
    // 0. Unauthenticated /setup tab switching + JS human-interaction proof for self-registration
    const authTabBtns = Array.from(document.querySelectorAll('.auth-tab-btn'));
    const authPanels = Array.from(document.querySelectorAll('.auth-panel'));
    authTabBtns.forEach(function (btn) {
        btn.addEventListener('click', function () {
            const target = btn.getAttribute('data-auth-tab');
            authTabBtns.forEach(function (b) { b.classList.toggle('active', b === btn); });
            authPanels.forEach(function (p) {
                const match = p.getAttribute('data-auth-panel') === target;
                p.classList.toggle('active', match);
                p.style.display = match ? 'block' : 'none';
            });
        });
    });

    const selfRegForm = document.getElementById('self-register-form');
    const regHumanInput = document.getElementById('reg-human-input');
    if (selfRegForm && regHumanInput) {
        const markHuman = function () {
            if (!regHumanInput.value) {
                regHumanInput.value = selfRegForm.getAttribute('data-human-proof') || '';
            }
        };
        ['focusin', 'keydown', 'pointerdown', 'touchstart'].forEach(function (evt) {
            selfRegForm.addEventListener(evt, markHuman, { once: true });
        });
    }

    const tabs = Array.from(document.querySelectorAll('.wizard-step-tab:not(.auth-tab-btn)'));
    const panels = Array.from(document.querySelectorAll('.wizard-panel'));
    const orgNameInput = document.getElementById('org-name');
    const slugInput = document.getElementById('tenant-slug');
    const slugGroup = document.getElementById('tenant-slug-group');
    const slugStatusEl = document.getElementById('tenant-slug-status');
    const shortCodeInput = document.getElementById('short-code');
    const electionTitleInput = document.getElementById('election-title');
    const taglineInput = document.getElementById('tagline');
    const primaryColorInput = document.getElementById('primary-color');
    const accentColorInput = document.getElementById('accent-color');
    const brandPreview = document.getElementById('brand-preview');
    const previewOrgTitle = document.getElementById('preview-org-title');
    const previewOrgTagline = document.getElementById('preview-org-tagline');
    const electionModeRadios = Array.from(document.querySelectorAll('input[name="election_mode"]'));
    const electionModeCards = Array.from(document.querySelectorAll('.election-mode-option'));
    const step2ModeNote = document.getElementById('election-mode-step2-note');
    const quorumPresetSelect = document.getElementById('quorum-preset');
    const quorumPresetLabel = document.getElementById('quorum-preset-label');
    const allowEarlyVotingCheckbox = document.getElementById('allow-early-voting');
    const allowEarlyVotingLabel = document.getElementById('allow-early-voting-label');
    const csvTextarea = document.getElementById('voter-csv-text');
    const csvPreviewCount = document.getElementById('csv-preview-count');
    const positionsContainer = document.getElementById('positions-builder-container');
    const positionsEmptyHint = document.getElementById('positions-empty-hint');
    const standardSlatePicker = document.getElementById('standard-slate-picker');
    const loadExecSlateBtn = document.getElementById('load-exec-slate-btn');
    const clearExecSlateBtn = document.getElementById('clear-exec-slate-btn');
    const addPosBtn = document.getElementById('add-position-btn');
    const reviewSummary = document.getElementById('wizard-review-summary');

    let nextPosIdx = positionsContainer
        ? positionsContainer.querySelectorAll('.builder-position-card').length
        : 1;
    let slugTouched = false;
    let shortCodeTouched = false;
    let titleTouched = false;
    let quorumTouched = false;
    let earlyVoteTouched = false;

    const SLUG_PATTERN_RE = /^[a-z0-9][a-z0-9-]{1,48}[a-z0-9]$/;
    let slugCheckTimer = null;
    let slugCheckSeq = 0;
    let slugCheckedValue = '';
    let slugCheckState = 'idle';
    let slugCheckMessage = '';
    let slugInFlightPromise = null;
    let slugInFlightValue = '';

    function applySlugUiState(state, message) {
        slugCheckState = state;
        slugCheckMessage = message || '';
        const isUnavailable = (state === 'taken' || state === 'reserved');
        const isAvailable = (state === 'available');
        if (slugGroup) {
            slugGroup.classList.toggle('is-slug-unavailable', isUnavailable);
            slugGroup.classList.toggle('is-slug-available', isAvailable);
        }
        if (slugInput) {
            slugInput.classList.toggle('slug-input-unavailable', isUnavailable);
            if (isUnavailable) {
                slugInput.setAttribute('aria-invalid', 'true');
                slugInput.setCustomValidity(slugCheckMessage || 'This URL slug is not available. Please choose another.');
            } else {
                slugInput.removeAttribute('aria-invalid');
                slugInput.setCustomValidity('');
            }
        }
        if (slugStatusEl) {
            slugStatusEl.classList.remove('is-unavailable', 'is-available', 'is-checking');
            if (isUnavailable && slugCheckMessage) {
                slugStatusEl.textContent = '\u2717 ' + slugCheckMessage;
                slugStatusEl.classList.add('is-unavailable');
                slugStatusEl.hidden = false;
            } else if (isAvailable && slugCheckMessage) {
                slugStatusEl.textContent = '\u2713 ' + slugCheckMessage;
                slugStatusEl.classList.add('is-available');
                slugStatusEl.hidden = false;
            } else if (state === 'checking') {
                slugStatusEl.textContent = 'Checking slug availability\u2026';
                slugStatusEl.classList.add('is-checking');
                slugStatusEl.hidden = false;
            } else {
                slugStatusEl.textContent = '';
                slugStatusEl.hidden = true;
            }
        }
    }

    function needsSlugVerification() {
        if (!slugInput) return false;
        const normalized = slugInput.value.trim().toLowerCase();
        if (!normalized || !SLUG_PATTERN_RE.test(normalized)) return false;
        if (slugCheckedValue === normalized && (slugCheckState === 'available' || slugCheckState === 'taken' || slugCheckState === 'reserved')) {
            return false;
        }
        return true;
    }

    function checkSlugAvailabilityNow() {
        if (!slugInput) return Promise.resolve({ available: true, state: 'idle' });
        if (slugCheckTimer) {
            window.clearTimeout(slugCheckTimer);
            slugCheckTimer = null;
        }
        const raw = slugInput.value.trim();
        const normalized = raw.toLowerCase();
        if (!normalized || !SLUG_PATTERN_RE.test(normalized)) {
            slugCheckedValue = normalized;
            slugInFlightPromise = null;
            slugInFlightValue = '';
            applySlugUiState('idle', '');
            return Promise.resolve({ available: true, state: 'idle' });
        }
        if (slugCheckedValue === normalized && (slugCheckState === 'available' || slugCheckState === 'taken' || slugCheckState === 'reserved')) {
            return Promise.resolve({
                available: slugCheckState === 'available',
                state: slugCheckState,
                message: slugCheckMessage
            });
        }
        if (slugInFlightPromise && slugInFlightValue === normalized) {
            return slugInFlightPromise;
        }
        const seq = ++slugCheckSeq;
        slugInFlightValue = normalized;
        applySlugUiState('checking', '');

        const req = window.fetch('/setup?check_slug=' + encodeURIComponent(normalized), {
            method: 'GET',
            credentials: 'same-origin',
            headers: {
                'X-Requested-With': 'XMLHttpRequest',
                'Accept': 'application/json'
            }
        }).then(function (resp) {
            if (!resp.ok) {
                throw new Error('HTTP ' + resp.status);
            }
            return resp.json();
        }).then(function (data) {
            const currentNorm = slugInput.value.trim().toLowerCase();
            if (seq !== slugCheckSeq || currentNorm !== normalized) {
                return { available: true, state: 'stale' };
            }
            slugInFlightPromise = null;
            slugInFlightValue = '';
            slugCheckedValue = normalized;
            if (data && data.available === true) {
                if (SLUG_PATTERN_RE.test(slugInput.value.trim())) {
                    applySlugUiState('available', data.message || ("'" + normalized + "' is available."));
                } else {
                    applySlugUiState('idle', '');
                }
                return { available: true, state: 'available', message: slugCheckMessage };
            }
            const reason = (data && data.reason) ? String(data.reason) : 'taken';
            const msg = (data && data.message) ? String(data.message) : ("'" + normalized + "' is not available. Please choose another.");
            if (reason === 'taken' || reason === 'reserved') {
                applySlugUiState(reason, msg);
                return { available: false, state: reason, message: msg };
            }
            applySlugUiState('idle', '');
            return { available: true, state: reason, message: msg };
        }).catch(function () {
            if (seq === slugCheckSeq) {
                slugInFlightPromise = null;
                slugInFlightValue = '';
                applySlugUiState('error', '');
            }
            return { available: true, state: 'error' };
        });

        slugInFlightPromise = req;
        return req;
    }

    function scheduleSlugAvailabilityCheck(immediate) {
        if (!slugInput) return;
        if (slugCheckTimer) {
            window.clearTimeout(slugCheckTimer);
            slugCheckTimer = null;
        }
        const raw = slugInput.value.trim();
        const normalized = raw.toLowerCase();
        if (normalized !== slugCheckedValue) {
            if (slugCheckState !== 'idle') {
                applySlugUiState('idle', '');
            }
            slugCheckedValue = '';
        }
        if (!normalized || !SLUG_PATTERN_RE.test(normalized)) {
            return;
        }
        if (immediate) {
            checkSlugAvailabilityNow();
            return;
        }
        slugCheckTimer = window.setTimeout(function () {
            slugCheckTimer = null;
            checkSlugAvailabilityNow();
        }, 200);
    }

    function getSelectedElectionMode() {
        const checked = electionModeRadios.find(function (r) { return r.checked; });
        return checked ? checked.value : 'agm';
    }

    function applyElectionModeDefaults(mode, isInitial) {
        const isStandalone = mode === 'standalone';
        electionModeCards.forEach(function (card) {
            card.classList.toggle('selected', card.getAttribute('data-mode') === mode);
        });
        if (!isInitial) {
            if (electionTitleInput && !titleTouched) {
                electionTitleInput.value = isStandalone ? 'Executive & Committee Elections' : 'Annual General Meeting Elections';
            }
            if (quorumPresetSelect && !quorumTouched) {
                quorumPresetSelect.value = isStandalone ? 'none' : '2/3';
            }
            if (allowEarlyVotingCheckbox && !earlyVoteTouched) {
                allowEarlyVotingCheckbox.checked = !isStandalone;
            }
        }
        if (quorumPresetLabel) {
            quorumPresetLabel.textContent = isStandalone
                ? 'Voter Turnout Quorum Threshold (Optional)'
                : 'Constitutional Quorum Threshold';
        }
        if (allowEarlyVotingLabel) {
            allowEarlyVotingLabel.textContent = isStandalone
                ? 'Allow Early Voting (Before Opening)'
                : 'Early/Absentee Voting';
        }
        if (step2ModeNote) {
            step2ModeNote.innerHTML = isStandalone
                ? '<strong>Standalone Election Mode:</strong> Meeting attendance, proxy tracking, and automatic AGM check-in are omitted. Your Returning Officer dashboard will focus strictly on voter turnout, ballot status, and results.'
                : '<strong>AGM Mode Active:</strong> Live meeting attendance (Present, Proxy, Apology), automatic voter check-in, and deliberative quorum gating will be enabled for this instance.';
        }
    }

    if (electionTitleInput) {
        electionTitleInput.addEventListener('input', function () { titleTouched = true; });
    }
    if (quorumPresetSelect) {
        quorumPresetSelect.addEventListener('change', function () { quorumTouched = true; });
    }
    if (allowEarlyVotingCheckbox) {
        allowEarlyVotingCheckbox.addEventListener('change', function () { earlyVoteTouched = true; });
    }
    electionModeRadios.forEach(function (radio) {
        radio.addEventListener('change', function () {
            applyElectionModeDefaults(getSelectedElectionMode(), false);
        });
    });
    applyElectionModeDefaults(getSelectedElectionMode(), true);

    const pollsOpenInput = document.getElementById('polls-open-at');
    const editDeadlineInput = document.getElementById('edit-deadline-at');
    const pollsOverrideSelect = document.getElementById('polls-status-override');
    const editDeadlineErr = document.getElementById('edit-deadline-error');
    const setupWizardForm = document.getElementById('setup-wizard-form');
    const wizardValAlert = document.getElementById('wizard-validation-alert');
    const registrarPinInput = document.getElementById('registrar-pin');
    const voterCsvFileInput = document.getElementById('voter-csv-file');
    const instantiateSubmitBtn = document.getElementById('instantiate-submit-btn');

    const stepNames = {
        '1': 'Step 1 (Organization Identity)',
        '2': 'Step 2 (Voter Rules & Roster)',
        '3': 'Step 3 (Election Positions)',
        '4': 'Step 4 (Review & Create)'
    };

    function getFieldLabel(el) {
        if (!el) return 'Field';
        if (el.id) {
            const byFor = document.querySelector('label[for="' + el.id + '"]');
            if (byFor) return byFor.textContent.replace(/\s+/g, ' ').replace(/\*/g, '').trim();
        }
        const wrap = el.closest('.form-field');
        if (wrap) {
            const lbl = wrap.querySelector('label');
            if (lbl) return lbl.textContent.replace(/\s+/g, ' ').replace(/\*/g, '').trim();
        }
        return el.name || 'Required field';
    }

    function clearWizardValidationError() {
        if (wizardValAlert) {
            wizardValAlert.textContent = '';
            wizardValAlert.hidden = true;
        }
    }

    function showWizardValidationError(stepNum, message, targetEl) {
        goToStep(stepNum, true);
        if (wizardValAlert) {
            wizardValAlert.textContent = message;
            wizardValAlert.hidden = false;
            wizardValAlert.scrollIntoView({ behavior: 'smooth', block: 'nearest' });
        }
        if (targetEl) {
            try {
                targetEl.focus();
                if (typeof targetEl.reportValidity === 'function') {
                    targetEl.reportValidity();
                }
            } catch (ignored) {}
        }
    }

    function validateStep2Deadline() {
        if (!editDeadlineInput || !pollsOpenInput) return true;
        const overrideMode = pollsOverrideSelect ? pollsOverrideSelect.value : '';
        if (overrideMode !== 'open' && pollsOpenInput.value) {
            editDeadlineInput.max = pollsOpenInput.value;
        } else {
            editDeadlineInput.removeAttribute('max');
        }
        const dVal = editDeadlineInput.value.trim();
        const oVal = pollsOpenInput.value.trim();
        if (dVal !== '' && oVal !== '' && overrideMode !== 'open' && dVal > oVal) {
            if (editDeadlineErr) {
                editDeadlineErr.textContent = 'Freeze deadline cannot be later than Polls Opening (' + oVal.replace('T', ' ') + '). Move Polls Opening later, choose "Open Immediately", or clear the freeze deadline.';
                editDeadlineErr.hidden = false;
            }
            editDeadlineInput.setCustomValidity('Constitutional freeze deadline cannot be later than Polls Opening time.');
            return false;
        }
        if (editDeadlineErr) {
            editDeadlineErr.textContent = '';
            editDeadlineErr.hidden = true;
        }
        editDeadlineInput.setCustomValidity('');
        return true;
    }

    function validatePanel(stepNum) {
        const s = String(stepNum);
        const panel = document.querySelector('.wizard-panel[data-panel="' + s + '"]');
        if (!panel) return { ok: true };

        if (s === '2' && !validateStep2Deadline()) {
            return {
                ok: false,
                step: '2',
                el: editDeadlineInput,
                message: stepNames['2'] + ' — ' + (editDeadlineErr && editDeadlineErr.textContent ? editDeadlineErr.textContent : 'Constitutional freeze deadline cannot be later than Polls Opening time.')
            };
        }

        const controls = Array.from(panel.querySelectorAll('input, select, textarea'));
        for (let i = 0; i < controls.length; i++) {
            const ctrl = controls[i];
            if (ctrl.disabled || ctrl.type === 'hidden') continue;
            if (!ctrl.checkValidity()) {
                let reason = ctrl.validationMessage || 'Please check this field.';
                if (ctrl.id === 'tenant-slug' && ctrl.validity.patternMismatch) {
                    reason = 'Use 3–50 lowercase letters, digits, or hyphens (e.g. agaa or agaa-2027).';
                } else if (ctrl.id === 'registrar-pin' && (ctrl.validity.valueMissing || ctrl.validity.tooShort)) {
                    reason = 'Enter a Returning Officer PIN or password of at least 6 characters.';
                }
                return {
                    ok: false,
                    step: s,
                    el: ctrl,
                    message: (stepNames[s] || ('Step ' + s)) + ' — ' + getFieldLabel(ctrl) + ': ' + reason
                };
            }
        }

        if (s === '2') {
            const hasCsvFile = !!(voterCsvFileInput && voterCsvFileInput.files && voterCsvFileInput.files.length > 0);
            const hasCsvText = !!(csvTextarea && csvTextarea.value.trim() !== '');
            if (!hasCsvFile && !hasCsvText) {
                return {
                    ok: false,
                    step: '2',
                    el: csvTextarea || voterCsvFileInput,
                    message: stepNames['2'] + ' — Voter Roster CSV: Please upload a CSV file or paste at least one accredited voter row.'
                };
            }
        }

        if (s === '3') {
            const posCards = positionsContainer ? positionsContainer.querySelectorAll('.builder-position-card') : [];
            if (posCards.length === 0) {
                return {
                    ok: false,
                    step: '3',
                    el: loadExecSlateBtn || addPosBtn,
                    message: stepNames['3'] + ' — Positions Being Vied For: Select at least one office from the Standard Slate or click "+ Add Position".'
                };
            }
        }

        return { ok: true };
    }

    function validateAllWizardSteps() {
        const stepsToCheck = ['1', '2', '3'];
        for (let i = 0; i < stepsToCheck.length; i++) {
            const res = validatePanel(stepsToCheck[i]);
            if (!res.ok) return res;
        }
        return { ok: true };
    }

    if (editDeadlineInput) editDeadlineInput.addEventListener('change', function () { validateStep2Deadline(); clearWizardValidationError(); });
    if (pollsOpenInput) pollsOpenInput.addEventListener('change', function () { validateStep2Deadline(); clearWizardValidationError(); });
    if (pollsOverrideSelect) pollsOverrideSelect.addEventListener('change', function () { validateStep2Deadline(); clearWizardValidationError(); });
    if (setupWizardForm) {
        setupWizardForm.addEventListener('input', clearWizardValidationError);
        setupWizardForm.addEventListener('submit', function (e) {
            if (needsSlugVerification()) {
                e.preventDefault();
                checkSlugAvailabilityNow().then(function () {
                    const asyncResult = validateAllWizardSteps();
                    if (!asyncResult.ok) {
                        showWizardValidationError(asyncResult.step, asyncResult.message, asyncResult.el);
                        return;
                    }
                    clearWizardValidationError();
                    if (instantiateSubmitBtn) {
                        instantiateSubmitBtn.disabled = true;
                        instantiateSubmitBtn.textContent = 'Creating Election Portal...';
                    }
                    setupWizardForm.submit();
                });
                return;
            }
            const result = validateAllWizardSteps();
            if (!result.ok) {
                e.preventDefault();
                showWizardValidationError(result.step, result.message, result.el);
                return;
            }
            clearWizardValidationError();
            if (instantiateSubmitBtn) {
                instantiateSubmitBtn.disabled = true;
                instantiateSubmitBtn.textContent = 'Creating Election Portal...';
            }
        });
    }
    validateStep2Deadline();

    function goToStep(stepNum, skipValidation) {
        const target = String(stepNum);
        if (!skipValidation && target !== '1' && target !== '2' && !validateStep2Deadline()) {
            showWizardValidationError('2', stepNames['2'] + ' — ' + (editDeadlineErr ? editDeadlineErr.textContent : 'Invalid freeze deadline.'), editDeadlineInput);
            return;
        }
        tabs.forEach(function (t) {
            t.classList.toggle('active', t.getAttribute('data-step') === target);
        });
        panels.forEach(function (p) {
            p.classList.toggle('active', p.getAttribute('data-panel') === target);
        });
        if (target === '4') {
            renderReviewSummary();
        }
    }

    tabs.forEach(function (tab) {
        tab.addEventListener('click', function () {
            goToStep(tab.getAttribute('data-step'), false);
        });
    });

    document.querySelectorAll('.wizard-next-btn').forEach(function (btn) {
        btn.addEventListener('click', function () {
            const currentPanel = btn.closest('.wizard-panel');
            const curStep = currentPanel ? currentPanel.getAttribute('data-panel') : '';
            const nextStep = btn.getAttribute('data-next');
            const proceed = function () {
                if (curStep) {
                    const res = validatePanel(curStep);
                    if (!res.ok) {
                        showWizardValidationError(res.step, res.message, res.el);
                        return;
                    }
                }
                clearWizardValidationError();
                goToStep(nextStep, false);
            };
            if (curStep === '1' && needsSlugVerification()) {
                checkSlugAvailabilityNow().then(proceed);
                return;
            }
            proceed();
        });
    });

    document.querySelectorAll('.wizard-prev-btn').forEach(function (btn) {
        btn.addEventListener('click', function () {
            clearWizardValidationError();
            goToStep(btn.getAttribute('data-prev'), true);
        });
    });

    function updateBrandPreview() {
        if (brandPreview && primaryColorInput && accentColorInput) {
            brandPreview.style.background = primaryColorInput.value || '#1b4332';
            brandPreview.style.borderBottomColor = accentColorInput.value || '#d4a017';
        }
        if (previewOrgTitle && orgNameInput) {
            previewOrgTitle.textContent = orgNameInput.value.trim() || 'Your Organization Name';
        }
        if (previewOrgTagline && taglineInput) {
            previewOrgTagline.textContent = taglineInput.value.trim() || 'Official Electronic Voting Portal';
        }
    }

    if (slugInput) {
        slugInput.addEventListener('input', function () {
            slugTouched = true;
            scheduleSlugAvailabilityCheck(false);
        });
        slugInput.addEventListener('blur', function () {
            scheduleSlugAvailabilityCheck(true);
        });
    }
    if (shortCodeInput) {
        shortCodeInput.addEventListener('input', function () { shortCodeTouched = true; });
    }
    if (orgNameInput) {
        orgNameInput.addEventListener('input', function () {
            const val = orgNameInput.value.trim();
            if (!slugTouched && slugInput) {
                slugInput.value = val.toLowerCase().replace(/[^a-z0-9]+/g, '-').replace(/^-+|-+$/g, '').slice(0, 48);
                scheduleSlugAvailabilityCheck(false);
            }
            if (!shortCodeTouched && shortCodeInput) {
                const words = val.split(/\s+/).filter(Boolean);
                const initials = words.length > 1
                    ? words.map(function (w) { return w[0]; }).join('')
                    : val.slice(0, 4);
                shortCodeInput.value = initials.toUpperCase().replace(/[^A-Z0-9]/g, '').slice(0, 6);
            }
            updateBrandPreview();
        });
    }
    if (taglineInput) taglineInput.addEventListener('input', updateBrandPreview);
    if (primaryColorInput) primaryColorInput.addEventListener('input', updateBrandPreview);
    if (accentColorInput) accentColorInput.addEventListener('input', updateBrandPreview);

    if (csvTextarea && csvPreviewCount) {
        csvTextarea.addEventListener('input', function () {
            const lines = csvTextarea.value.split(/\r?\n/).map(function (l) { return l.trim(); }).filter(Boolean);
            const firstLower = lines.length ? lines[0].toLowerCase() : '';
            const hasHeader = firstLower.indexOf('name') !== -1 || firstLower.indexOf('email') !== -1;
            const dataRows = Math.max(0, lines.length - (hasHeader ? 1 : 0));
            csvPreviewCount.textContent = dataRows + ' voter row(s) detected.';
        });
    }

    const STANDARD_SLATE = [
        { key: 'chairperson', title: 'Chairperson', desc: 'Presides over all society and committee meetings', seats: 1 },
        { key: 'vice_chairperson', title: 'Vice Chairperson', desc: 'Deputizes for the Chairperson', seats: 1 },
        { key: 'secretary', title: 'Secretary', desc: 'Maintains society records, minutes, and correspondence', seats: 1 },
        { key: 'assistant_secretary', title: 'Assistant Secretary', desc: 'Deputizes for the Secretary', seats: 1 },
        { key: 'treasurer', title: 'Treasurer', desc: 'Oversees financial stewardship and audited accounts', seats: 1 },
        { key: 'assistant_treasurer', title: 'Assistant Treasurer', desc: 'Deputizes for the Treasurer', seats: 1 },
        { key: 'executive_committee', title: 'Executive Committee', desc: 'General Executive Committee members', seats: 3 }
    ];
    const STANDARD_SLATE_BY_KEY = {};
    const STANDARD_SLATE_ORDER = {};
    STANDARD_SLATE.forEach(function (spec, idx) {
        STANDARD_SLATE_BY_KEY[spec.key] = spec;
        STANDARD_SLATE_ORDER[spec.key] = idx;
    });

    function getActiveSlateKeys() {
        const active = {};
        if (!positionsContainer) return active;
        positionsContainer.querySelectorAll('.builder-position-card[data-slate-key]').forEach(function (card) {
            const k = card.getAttribute('data-slate-key');
            if (k) active[k] = true;
        });
        return active;
    }

    function refreshPositionsUi() {
        if (!positionsContainer) return;
        const cards = Array.from(positionsContainer.querySelectorAll('.builder-position-card'));
        cards.forEach(function (card, idx) {
            const heading = card.querySelector('.position-card-heading') || card.querySelector('strong');
            if (heading) heading.textContent = 'Position #' + (idx + 1);
        });
        if (positionsEmptyHint) {
            positionsEmptyHint.hidden = cards.length > 0;
        }
        const activeKeys = getActiveSlateKeys();
        if (standardSlatePicker) {
            standardSlatePicker.querySelectorAll('.standard-slate-checkbox').forEach(function (cb) {
                const key = cb.getAttribute('data-slate-key') || '';
                const isSelected = !!activeKeys[key];
                cb.checked = isSelected;
                const pill = cb.closest('.slate-pill-option');
                if (pill) pill.classList.toggle('is-selected', isSelected);
            });
        }
        cards.forEach(function (card) {
            const presetSel = card.querySelector('.slate-preset-select');
            if (!presetSel) return;
            const ownKey = card.getAttribute('data-slate-key') || '';
            Array.from(presetSel.options).forEach(function (opt) {
                const key = opt.value;
                if (!key) return;
                const spec = STANDARD_SLATE_BY_KEY[key];
                if (!spec) return;
                const takenElsewhere = !!activeKeys[key] && key !== ownKey;
                opt.disabled = takenElsewhere;
                opt.textContent = spec.title + ' — ' + spec.desc + (takenElsewhere ? ' (already selected)' : '');
            });
            presetSel.value = ownKey && STANDARD_SLATE_BY_KEY[ownKey] ? ownKey : '';
        });
    }

    function createPositionCard(posIdx, opts) {
        opts = opts || {};
        const spec = opts.spec || null;
        const showPresetPicker = !!opts.showPresetPicker;

        const card = document.createElement('div');
        card.className = 'builder-position-card';
        card.setAttribute('data-pos-idx', String(posIdx));
        if (spec && spec.key) {
            card.setAttribute('data-slate-key', spec.key);
        }

        const header = document.createElement('div');
        header.style.display = 'flex';
        header.style.justifyContent = 'space-between';
        header.style.alignItems = 'center';
        header.style.marginBottom = '0.75rem';

        const heading = document.createElement('strong');
        heading.className = 'position-card-heading';
        heading.style.color = 'var(--brand-primary-dark)';
        heading.textContent = 'Position #' + (posIdx + 1);

        const removeBtn = document.createElement('button');
        removeBtn.type = 'button';
        removeBtn.className = 'btn btn-secondary remove-position-btn';
        removeBtn.style.padding = '0.2rem 0.55rem';
        removeBtn.style.fontSize = '0.76rem';
        removeBtn.textContent = 'Remove';

        header.appendChild(heading);
        header.appendChild(removeBtn);
        card.appendChild(header);

        let titleInput = null;
        let descInput = null;
        let seatsInput = null;
        let maxInput = null;

        if (showPresetPicker) {
            const presetRow = document.createElement('div');
            presetRow.className = 'form-field slate-preset-row';
            const presetLabel = document.createElement('label');
            presetLabel.textContent = 'Select from Standard Slate (optional)';
            const presetSelect = document.createElement('select');
            presetSelect.className = 'slate-preset-select';

            const customOpt = document.createElement('option');
            customOpt.value = '';
            customOpt.textContent = '-- Custom position (type title below) --';
            presetSelect.appendChild(customOpt);

            STANDARD_SLATE.forEach(function (item) {
                const opt = document.createElement('option');
                opt.value = item.key;
                opt.textContent = item.title + ' — ' + item.desc;
                presetSelect.appendChild(opt);
            });

            presetSelect.addEventListener('change', function () {
                const chosenKey = presetSelect.value;
                if (chosenKey && STANDARD_SLATE_BY_KEY[chosenKey]) {
                    const chosenSpec = STANDARD_SLATE_BY_KEY[chosenKey];
                    card.setAttribute('data-slate-key', chosenSpec.key);
                    if (titleInput) titleInput.value = chosenSpec.title;
                    if (descInput) descInput.value = chosenSpec.desc;
                    if (seatsInput) seatsInput.value = String(chosenSpec.seats);
                    if (maxInput) maxInput.value = String(chosenSpec.seats);
                } else {
                    card.removeAttribute('data-slate-key');
                }
                refreshPositionsUi();
                clearWizardValidationError();
            });

            presetRow.appendChild(presetLabel);
            presetRow.appendChild(presetSelect);
            card.appendChild(presetRow);
        }

        const grid2 = document.createElement('div');
        grid2.className = 'wizard-grid-2';

        const titleField = document.createElement('div');
        titleField.className = 'form-field';
        const titleLbl = document.createElement('label');
        titleLbl.textContent = 'Position Title *';
        titleInput = document.createElement('input');
        titleInput.name = 'positions[' + posIdx + '][title]';
        titleInput.type = 'text';
        titleInput.required = true;
        titleInput.placeholder = 'e.g. Secretary or Executive Committee';
        if (spec) titleInput.value = spec.title;
        titleField.appendChild(titleLbl);
        titleField.appendChild(titleInput);

        const descField = document.createElement('div');
        descField.className = 'form-field';
        const descLbl = document.createElement('label');
        descLbl.textContent = 'Description';
        descInput = document.createElement('input');
        descInput.name = 'positions[' + posIdx + '][description]';
        descInput.type = 'text';
        descInput.placeholder = 'Optional role guidance';
        if (spec) descInput.value = spec.desc;
        descField.appendChild(descLbl);
        descField.appendChild(descInput);

        grid2.appendChild(titleField);
        grid2.appendChild(descField);
        card.appendChild(grid2);

        const grid3 = document.createElement('div');
        grid3.style.display = 'grid';
        grid3.style.gridTemplateColumns = 'repeat(3,1fr)';
        grid3.style.gap = '0.75rem';

        const seatsField = document.createElement('div');
        seatsField.className = 'form-field';
        const seatsLbl = document.createElement('label');
        seatsLbl.textContent = 'Seats to Fill';
        seatsInput = document.createElement('input');
        seatsInput.name = 'positions[' + posIdx + '][seats]';
        seatsInput.type = 'number';
        seatsInput.min = '1';
        seatsInput.value = spec ? String(spec.seats) : '1';
        seatsField.appendChild(seatsLbl);
        seatsField.appendChild(seatsInput);

        const minField = document.createElement('div');
        minField.className = 'form-field';
        const minLbl = document.createElement('label');
        minLbl.textContent = 'Min Selections (0 = abstain)';
        const minInput = document.createElement('input');
        minInput.name = 'positions[' + posIdx + '][min]';
        minInput.type = 'number';
        minInput.min = '0';
        minInput.value = '1';
        minField.appendChild(minLbl);
        minField.appendChild(minInput);

        const maxField = document.createElement('div');
        maxField.className = 'form-field';
        const maxLbl = document.createElement('label');
        maxLbl.textContent = 'Max Selections';
        maxInput = document.createElement('input');
        maxInput.name = 'positions[' + posIdx + '][max]';
        maxInput.type = 'number';
        maxInput.min = '1';
        maxInput.value = spec ? String(spec.seats) : '1';
        maxField.appendChild(maxLbl);
        maxField.appendChild(maxInput);

        grid3.appendChild(seatsField);
        grid3.appendChild(minField);
        grid3.appendChild(maxField);
        card.appendChild(grid3);

        return card;
    }

    function insertStandardSlateCard(spec) {
        if (!positionsContainer || !spec) return;
        const existing = positionsContainer.querySelector('.builder-position-card[data-slate-key="' + spec.key + '"]');
        if (existing) return;

        const card = createPositionCard(nextPosIdx, { spec: spec, showPresetPicker: false });
        nextPosIdx++;

        const targetOrder = STANDARD_SLATE_ORDER[spec.key];
        const currentCards = Array.from(positionsContainer.querySelectorAll('.builder-position-card'));
        let insertBeforeEl = null;
        for (let i = 0; i < currentCards.length; i++) {
            const cKey = currentCards[i].getAttribute('data-slate-key');
            if (!cKey || typeof STANDARD_SLATE_ORDER[cKey] !== 'number' || STANDARD_SLATE_ORDER[cKey] > targetOrder) {
                insertBeforeEl = currentCards[i];
                break;
            }
        }
        if (insertBeforeEl) {
            positionsContainer.insertBefore(card, insertBeforeEl);
        } else {
            positionsContainer.appendChild(card);
        }
        refreshPositionsUi();
    }

    if (addPosBtn && positionsContainer) {
        addPosBtn.addEventListener('click', function () {
            const card = createPositionCard(nextPosIdx, { showPresetPicker: true });
            nextPosIdx++;
            positionsContainer.appendChild(card);
            refreshPositionsUi();
            clearWizardValidationError();
            const presetSel = card.querySelector('.slate-preset-select');
            if (presetSel) presetSel.focus();
        });
    }

    if (standardSlatePicker && positionsContainer) {
        standardSlatePicker.addEventListener('change', function (e) {
            const target = e.target;
            if (!target || !target.classList.contains('standard-slate-checkbox')) return;
            const key = target.getAttribute('data-slate-key') || '';
            const spec = STANDARD_SLATE_BY_KEY[key];
            if (!spec) return;
            if (target.checked) {
                insertStandardSlateCard(spec);
            } else {
                positionsContainer.querySelectorAll('.builder-position-card[data-slate-key="' + key + '"]').forEach(function (c) {
                    c.remove();
                });
                refreshPositionsUi();
            }
            clearWizardValidationError();
        });
    }

    if (loadExecSlateBtn && positionsContainer) {
        loadExecSlateBtn.addEventListener('click', function () {
            STANDARD_SLATE.forEach(function (spec) {
                insertStandardSlateCard(spec);
            });
            refreshPositionsUi();
            clearWizardValidationError();
        });
    }

    if (clearExecSlateBtn && positionsContainer) {
        clearExecSlateBtn.addEventListener('click', function () {
            positionsContainer.querySelectorAll('.builder-position-card[data-slate-key]').forEach(function (c) {
                c.remove();
            });
            refreshPositionsUi();
            clearWizardValidationError();
        });
    }

    if (positionsContainer) {
        positionsContainer.addEventListener('click', function (e) {
            const target = e.target;
            if (!target) return;
            if (target.classList.contains('add-candidate-btn')) {
                const posIdx = target.getAttribute('data-pos-idx');
                const card = target.closest('.builder-position-card');
                const list = card ? card.querySelector('.candidates-list') : null;
                if (list) {
                    const count = list.querySelectorAll('.builder-candidate-row').length;
                    list.appendChild(createCandidateRow(posIdx, count));
                }
            } else if (target.classList.contains('remove-position-btn')) {
                const card = target.closest('.builder-position-card');
                if (card) {
                    card.remove();
                    refreshPositionsUi();
                    clearWizardValidationError();
                }
            }
        });
        refreshPositionsUi();
    }

    function renderReviewSummary() {
        if (!reviewSummary) return;
        const org = orgNameInput ? orgNameInput.value.trim() : '';
        const slug = slugInput ? slugInput.value.trim() : '';
        const sc = shortCodeInput ? shortCodeInput.value.trim() : '';
        const mode = getSelectedElectionMode();
        const modeLabel = mode === 'standalone'
            ? 'Standalone Election (No AGM / Attendance Register)'
            : 'Part of an AGM / General Meeting (Attendance, Proxies & Quorum)';
        const govDocInput = document.getElementById('governing-doc');
        const govDocName = (govDocInput && govDocInput.files && govDocInput.files[0]) ? govDocInput.files[0].name : '';
        const editDeadlineVal = editDeadlineInput ? editDeadlineInput.value.trim() : '';
        const editDeadlineNoteInput = document.getElementById('edit-deadline-note');
        const editDeadlineNoteVal = editDeadlineNoteInput ? editDeadlineNoteInput.value.trim() : '';
        const pollsOpenVal = pollsOpenInput ? pollsOpenInput.value.trim() : '';
        const pinLen = registrarPinInput ? registrarPinInput.value.length : 0;
        const hasCsvFile = !!(voterCsvFileInput && voterCsvFileInput.files && voterCsvFileInput.files.length > 0);
        const csvFileName = hasCsvFile ? voterCsvFileInput.files[0].name : '';
        const csvRows = csvTextarea ? csvTextarea.value.split(/\r?\n/).map(function (l) { return l.trim(); }).filter(Boolean) : [];
        const posCards = positionsContainer ? Array.from(positionsContainer.querySelectorAll('.builder-position-card')) : [];

        // Build review summary strictly via DOM nodes & textContent (zero innerHTML interpolation)
        reviewSummary.textContent = '';
        function appendLine(label, valueText, opts) {
            opts = opts || {};
            const row = document.createElement('div');
            if (label) {
                const strong = document.createElement('strong');
                strong.textContent = label + ' ';
                row.appendChild(strong);
            }
            if (opts.warn) {
                const span = document.createElement('span');
                span.style.color = '#b91c1c';
                span.style.fontWeight = '600';
                span.textContent = valueText;
                row.appendChild(span);
            } else {
                row.appendChild(document.createTextNode(valueText));
            }
            if (opts.emText) {
                row.appendChild(document.createTextNode(' '));
                const em = document.createElement('em');
                em.textContent = opts.emText;
                row.appendChild(em);
            }
            reviewSummary.appendChild(row);
        }

        const slugBlocked = (slugCheckState === 'taken' || slugCheckState === 'reserved');
        appendLine('Organization:', org || 'Missing (Step 1)', { warn: !org });
        appendLine('Election Format:', modeLabel);
        appendLine(
            'Portal URL:',
            '/' + (slug || '(not set)') + '/ (Short Code: ' + (sc || 'VOTE') + ')' + (slugBlocked ? ' — Not available, choose another slug in Step 1' : ''),
            { warn: !slug || slugBlocked }
        );
        appendLine('Polls Opening:', pollsOpenVal ? pollsOpenVal.replace('T', ' ') : '(default)');
        appendLine(
            'Returning Officer PIN:',
            pinLen >= 6 ? ('Configured (' + pinLen + ' characters)') : 'Missing or under 6 characters — required in Step 2',
            { warn: pinLen < 6 }
        );
        appendLine(
            'Voter Roster:',
            hasCsvFile ? ('Uploaded file: ' + csvFileName) : (csvRows.length > 0 ? (csvRows.length + ' pasted line(s)') : 'Missing — upload or paste CSV in Step 2'),
            { warn: !hasCsvFile && csvRows.length === 0 }
        );
        appendLine(
            'Initial Lifecycle State:',
            'Review Mode (editable until confirmed in stone' + (editDeadlineVal ? (' or ' + editDeadlineVal) : '') + ')'
        );
        if (editDeadlineNoteVal) {
            appendLine('Freeze Rule Citation:', editDeadlineNoteVal);
        }
        if (govDocName) {
            appendLine('Constitution / Rules File:', govDocName);
        }
        appendLine(
            'Positions Configured:',
            posCards.length > 0 ? String(posCards.length) : '0 — Select at least one position in Step 3',
            posCards.length > 0
                ? { emText: '(Candidates will be auto-populated via the Nominations Process)' }
                : { warn: true }
        );
        posCards.forEach(function (card, idx) {
            const titleEl = card.querySelector('input[name$="[title]"]');
            const seatsEl = card.querySelector('input[name$="[seats]"]');
            const seatsNum = seatsEl ? (parseInt(seatsEl.value, 10) || 1) : 1;
            const row = document.createElement('div');
            row.appendChild(document.createTextNode('\u2022 Position ' + (idx + 1) + ': '));
            const st = document.createElement('strong');
            st.textContent = titleEl ? (titleEl.value.trim() || 'Untitled') : 'Untitled';
            row.appendChild(st);
            row.appendChild(document.createTextNode(' (' + seatsNum + ' seat' + (seatsNum === 1 ? '' : 's') + ')'));
            reviewSummary.appendChild(row);
        });
    }

    document.querySelectorAll('.toggle-doc-upload-btn').forEach(function (btn) {
        btn.addEventListener('click', function () {
            const targetId = btn.getAttribute('data-doc-target');
            const drawer = targetId ? document.getElementById(targetId) : null;
            if (drawer) {
                drawer.hidden = !drawer.hidden;
            }
        });
    });

    document.querySelectorAll('form[data-confirm]').forEach(function (formEl) {
        formEl.addEventListener('submit', function (e) {
            const msg = formEl.getAttribute('data-confirm');
            if (msg && !window.confirm(msg)) {
                e.preventDefault();
            }
        });
    });

    updateBrandPreview();
    if (slugInput && slugInput.value.trim() !== '') {
        scheduleSlugAvailabilityCheck(true);
    }
});
