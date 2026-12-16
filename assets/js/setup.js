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

    const setupWizardForm = document.getElementById('setup-wizard-form');
    const hasSetupDraft = !!(setupWizardForm && setupWizardForm.getAttribute('data-has-draft') === '1');
    let nextPosIdx = positionsContainer
        ? positionsContainer.querySelectorAll('.builder-position-card').length
        : 1;
    let slugTouched = !!(slugInput && slugInput.value.trim() !== '');
    let shortCodeTouched = !!(shortCodeInput && shortCodeInput.value.trim() !== '');
    let titleTouched = hasSetupDraft;
    let quorumTouched = hasSetupDraft;
    let earlyVoteTouched = hasSetupDraft;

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
                applySlugUiState('error', '');
            }
            return { available: true, state: 'error' };
        }).finally(function () {
            if (seq === slugCheckSeq) {
                slugInFlightPromise = null;
                slugInFlightValue = '';
            }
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
        // Invalidate any stale in-flight check whenever input changes (#194 D-18)
        if (slugInFlightValue !== '' && slugInFlightValue !== normalized) {
            slugCheckSeq++;
            slugInFlightPromise = null;
            slugInFlightValue = '';
        }
        if (normalized !== slugCheckedValue) {
            if (slugCheckState !== 'idle') {
                applySlugUiState('idle', '');
            }
            slugCheckedValue = '';
        }
        if (!normalized || !SLUG_PATTERN_RE.test(normalized)) {
            slugCheckSeq++;
            slugInFlightPromise = null;
            slugInFlightValue = '';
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
    const wizardValAlert = document.getElementById('wizard-validation-alert');
    const registrarPinInput = document.getElementById('registrar-pin');
    const orgLogoInput = document.getElementById('org-logo');
    const governingDocInput = document.getElementById('governing-doc');
    const voterCsvFileInput = document.getElementById('voter-csv-file');
    const instantiateSubmitBtn = document.getElementById('instantiate-submit-btn');

    // --- Pre-submit File Upload Validation (Step 1: #org-logo, #governing-doc; Step 2: #voter-csv-file) ---
    const FILE_LIMITS = {
        LOGO_MAX_BYTES: 5 * 1024 * 1024,
        DOC_MAX_BYTES: 10 * 1024 * 1024,
        CSV_MAX_BYTES: 5 * 1024 * 1024
    };

    const fileValidationMap = {
        'org-logo': {
            step: '1',
            input: orgLogoInput,
            statusEl: document.getElementById('org-logo-status'),
            reattachEl: document.getElementById('org-logo-reattach-note'),
            status: 'empty',
            message: '',
            seq: 0,
            pendingPromise: null
        },
        'governing-doc': {
            step: '1',
            input: governingDocInput,
            statusEl: document.getElementById('governing-doc-status'),
            reattachEl: document.getElementById('governing-doc-reattach-note'),
            status: 'empty',
            message: '',
            seq: 0,
            pendingPromise: null
        },
        'voter-csv-file': {
            step: '2',
            input: voterCsvFileInput,
            statusEl: document.getElementById('voter-csv-file-status'),
            reattachEl: document.getElementById('voter-csv-file-reattach-note'),
            status: 'empty',
            message: '',
            rowCount: 0,
            fileName: '',
            seq: 0,
            pendingPromise: null
        }
    };

    function getFileExtension(fileName) {
        const clean = String(fileName || '').trim();
        const dotIdx = clean.lastIndexOf('.');
        if (dotIdx <= 0 || dotIdx === clean.length - 1) return '';
        return clean.slice(dotIdx + 1).toLowerCase();
    }

    function formatFileSize(bytes) {
        if (bytes < 1024) return bytes + ' B';
        if (bytes < 1024 * 1024) return Math.max(1, Math.round(bytes / 1024)) + ' KB';
        return (bytes / (1024 * 1024)).toFixed(1) + ' MB';
    }

    function readFileSliceAsBytes(file, start, end) {
        return new Promise(function (resolve, reject) {
            const reader = new window.FileReader();
            reader.onload = function () {
                resolve(new Uint8Array(reader.result || new ArrayBuffer(0)));
            };
            reader.onerror = function () {
                reject(new Error('Unable to read the selected file.'));
            };
            const slice = typeof end === 'number' ? file.slice(start, end) : file.slice(start);
            reader.readAsArrayBuffer(slice);
        });
    }

    function bytesStartWith(bytes, sig) {
        if (!bytes || bytes.length < sig.length) return false;
        for (let i = 0; i < sig.length; i++) {
            if (bytes[i] !== sig[i]) return false;
        }
        return true;
    }

    function detectImageMagic(bytes) {
        if (bytesStartWith(bytes, [0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A])) return 'PNG';
        if (bytesStartWith(bytes, [0xFF, 0xD8, 0xFF])) return 'JPEG';
        if (
            bytes && bytes.length >= 12
            && bytesStartWith(bytes, [0x52, 0x49, 0x46, 0x46])
            && bytes[8] === 0x57 && bytes[9] === 0x45 && bytes[10] === 0x42 && bytes[11] === 0x50
        ) {
            return 'WebP';
        }
        return '';
    }

    function hasBinaryControlBytes(bytes) {
        for (let i = 0; i < bytes.length; i++) {
            const b = bytes[i];
            if (b === 0x00 || b === 0x7F || (b >= 0x01 && b <= 0x08) || b === 0x0B || b === 0x0C || (b >= 0x0E && b <= 0x1F)) {
                return true;
            }
        }
        return false;
    }

    function decodeStrictUtf8(bytes) {
        try {
            if (typeof window.TextDecoder === 'function') {
                return new window.TextDecoder('utf-8', { fatal: true }).decode(bytes);
            }
        } catch (err) {
            return null;
        }
        let out = '';
        for (let i = 0; i < bytes.length; i++) {
            out += String.fromCharCode(bytes[i]);
        }
        return out;
    }

    function parseAndValidateVoterCsvText(rawText) {
        let text = String(rawText || '');
        if (text.charCodeAt(0) === 0xFEFF) {
            text = text.slice(1);
        }
        if (text.trim() === '') {
            return { ok: false, message: 'Uploaded voter roster CSV is empty. Add at least one voter row with Name and Email or Phone.' };
        }
        if (/[\x00-\x08\x0B\x0C\x0E-\x1F\x7F]/.test(text)) {
            return { ok: false, message: 'Voter roster CSV contains binary or unsupported control characters. Save/export as UTF-8 CSV first.' };
        }

        // RFC 4180 field-aware parser matching TenantManager::parseVoterCsvAndGenerateTokens()
        const rows = [];
        let curRow = [];
        let curField = '';
        let inQuote = false;
        let atFieldStart = true;

        for (let i = 0; i < text.length; i++) {
            const ch = text[i];
            if (inQuote) {
                if (ch === '"') {
                    if (i + 1 < text.length && text[i + 1] === '"') {
                        curField += '"';
                        i++;
                    } else {
                        inQuote = false;
                        const nextCh = (i + 1 < text.length) ? text[i + 1] : '';
                        if (nextCh !== '' && nextCh !== ',' && nextCh !== '\r' && nextCh !== '\n') {
                            return { ok: false, message: 'Malformed CSV: unexpected character after closing quotation mark.' };
                        }
                    }
                } else if (ch === '\r' || ch === '\n') {
                    return { ok: false, message: 'Malformed CSV: embedded newline inside a cell (check for unclosed quotation marks).' };
                } else {
                    curField += ch;
                }
            } else {
                if (atFieldStart && (ch === ' ' || ch === '\t')) {
                    curField += ch;
                } else if (atFieldStart && ch === '"') {
                    curField = '';
                    inQuote = true;
                    atFieldStart = false;
                } else if (ch === ',') {
                    curRow.push(curField);
                    curField = '';
                    atFieldStart = true;
                } else if (ch === '\r' || ch === '\n') {
                    if (ch === '\r' && i + 1 < text.length && text[i + 1] === '\n') {
                        i++;
                    }
                    curRow.push(curField);
                    rows.push(curRow);
                    curRow = [];
                    curField = '';
                    atFieldStart = true;
                } else {
                    curField += ch;
                    atFieldStart = false;
                }
            }
        }
        if (inQuote) {
            return { ok: false, message: 'Malformed CSV: an unterminated quoted field was detected. Check for stray quotation marks.' };
        }
        if (curField !== '' || curRow.length > 0) {
            curRow.push(curField);
            rows.push(curRow);
        }

        const nonEmptyRows = rows.filter(function (r) {
            return r.some(function (cell) { return String(cell || '').trim() !== ''; });
        });
        if (nonEmptyRows.length === 0) {
            return { ok: false, message: 'Uploaded voter roster CSV has no voter rows.' };
        }

        const headerTokens = [
            'name', 'full name', 'member_name', 'member name',
            'email', 'email address', 'e-mail',
            'phone', 'telephone', 'mobile', 'whatsapp',
            'group', 'member_group',
            'eligible', 'voting_eligible', 'voting eligible'
        ];
        const firstLower = nonEmptyRows[0].map(function (c) { return String(c || '').trim().toLowerCase(); });
        const hasHeader = firstLower.some(function (col) { return headerTokens.indexOf(col) !== -1; });

        function findCol(lowerCols, aliases) {
            for (let a = 0; a < aliases.length; a++) {
                const idx = lowerCols.indexOf(aliases[a]);
                if (idx !== -1) return idx;
            }
            return -1;
        }

        let idxName = 0;
        let idxEmail = 1;
        let idxPhone = 2;
        let idxGroup = 3;
        let idxEligible = 4;
        let startRow = 0;
        if (hasHeader) {
            startRow = 1;
            idxName = findCol(firstLower, ['member_name', 'member name', 'full name', 'name']);
            idxEmail = findCol(firstLower, ['email', 'email address', 'e-mail']);
            idxPhone = findCol(firstLower, ['telephone', 'phone', 'mobile', 'whatsapp']);
            idxGroup = findCol(firstLower, ['member_group', 'group', 'category', 'class', 'voice_part', 'chapter']);
            idxEligible = findCol(firstLower, ['voting_eligible', 'voting eligible', 'eligible', 'voter', 'alumni', 'can_vote']);
            if (idxName < 0) {
                return { ok: false, message: 'Voter CSV header is missing a Name column (expected e.g. Name,Email,Phone,Group,Eligible).' };
            }
        }

        const positiveElig = ['y', 'yes', '1', 'true', 'eligible', 'voting', 'full', 'full member', 'active', 'good standing'];
        const negativeElig = ['n', 'no', '0', 'false', 'observer', 'non-voting', 'ineligible', 'inactive', 'suspended'];
        const eligTokens = positiveElig.concat(negativeElig);
        const hasExplicitEligCol = hasHeader && idxEligible >= 0;
        const maxCsvRows = 25000;
        let validCount = 0;
        for (let rIdx = startRow; rIdx < nonEmptyRows.length; rIdx++) {
            const row = nonEmptyRows[rIdx];
            const dataRowNum = (rIdx - startRow) + 1;
            if (dataRowNum > maxCsvRows) {
                return { ok: false, message: 'Voter roster CSV exceeds the maximum limit of ' + maxCsvRows + ' rows.' };
            }
            const name = String(row[idxName] || '').trim();
            const email = (idxEmail >= 0 && row[idxEmail] !== undefined) ? String(row[idxEmail]).trim() : '';
            let phone = (idxPhone >= 0 && row[idxPhone] !== undefined) ? String(row[idxPhone]).trim() : '';
            let group = (idxGroup >= 0 && row[idxGroup] !== undefined) ? String(row[idxGroup]).trim() : '';
            let eligRaw = (idxEligible >= 0 && row[idxEligible] !== undefined) ? String(row[idxEligible]).trim().toLowerCase() : (hasExplicitEligCol ? '' : 'y');
            if (!hasHeader) {
                if (row.length === 3 && phone !== '' && eligTokens.indexOf(phone.toLowerCase()) !== -1) {
                    eligRaw = phone.toLowerCase();
                    phone = '';
                } else if (row.length === 4 && group !== '' && eligTokens.indexOf(group.toLowerCase()) !== -1) {
                    eligRaw = group.toLowerCase();
                }
            }
            if (!name) {
                return { ok: false, message: 'Voter CSV row ' + dataRowNum + ' is missing a member name.' };
            }
            if (hasExplicitEligCol && eligRaw === '') {
                return { ok: false, message: 'Voter CSV row ' + dataRowNum + ' ("' + name + '") has a blank Eligible value (expected Y/Yes/1 or N/No/0/Observer).' };
            }
            if (eligRaw !== '' && eligTokens.indexOf(eligRaw) === -1) {
                return { ok: false, message: 'Voter CSV row ' + dataRowNum + ' ("' + name + '") has an unrecognized Eligible value "' + eligRaw + '".' };
            }
            const isObserver = negativeElig.indexOf(eligRaw) !== -1;
            // Align with server contract (#191 D-16): contactless non-voting observers are permitted;
            // voting-eligible members must provide Email or Phone.
            if (!isObserver && !email && !phone) {
                return { ok: false, message: 'Voter CSV row ' + dataRowNum + ' ("' + name + '") is missing required contact info (Email or Phone).' };
            }
            validCount++;
        }

        if (validCount === 0) {
            return { ok: false, message: 'No voter rows found in the uploaded CSV. Add at least one member row below the header.' };
        }
        return { ok: true, rowCount: validCount };
    }

    function applyFileUiState(entry, state, message) {
        entry.status = state;
        entry.message = message || '';
        const input = entry.input;
        const statusEl = entry.statusEl;
        const isInvalid = (state === 'invalid');
        const isValid = (state === 'valid');

        if (entry.reattachEl && state !== 'empty') {
            entry.reattachEl.hidden = true;
        }
        if (input) {
            input.classList.toggle('file-input-invalid', isInvalid);
            input.classList.toggle('file-input-valid', isValid);
            if (isInvalid) {
                input.setAttribute('aria-invalid', 'true');
                input.setCustomValidity(entry.message || 'Please choose a valid file or clear this field.');
            } else {
                input.removeAttribute('aria-invalid');
                input.setCustomValidity('');
            }
        }
        if (statusEl) {
            statusEl.classList.remove('is-invalid', 'is-valid', 'is-checking');
            if (isInvalid && entry.message) {
                statusEl.textContent = '\u2717 ' + entry.message;
                statusEl.classList.add('is-invalid');
                statusEl.hidden = false;
            } else if (isValid && entry.message) {
                statusEl.textContent = '\u2713 ' + entry.message;
                statusEl.classList.add('is-valid');
                statusEl.hidden = false;
            } else if (state === 'validating') {
                statusEl.textContent = 'Checking file\u2026';
                statusEl.classList.add('is-checking');
                statusEl.hidden = false;
            } else {
                statusEl.textContent = '';
                statusEl.hidden = true;
            }
        }
    }

    function validateOrgLogoFile(file) {
        const ext = getFileExtension(file.name);
        const allowedExts = ['png', 'jpg', 'jpeg', 'webp'];
        const allowedMimes = ['image/png', 'image/jpeg', 'image/jpg', 'image/webp'];
        if (file.size === 0) {
            return Promise.resolve({ ok: false, message: 'Selected logo file is empty. Please choose a valid PNG, JPEG, or WebP image.' });
        }
        if (file.size > FILE_LIMITS.LOGO_MAX_BYTES) {
            return Promise.resolve({ ok: false, message: 'Logo exceeds the 5 MB upload limit (' + formatFileSize(file.size) + '). Please choose a smaller PNG, JPEG, or WebP image.' });
        }
        if (ext !== '' && allowedExts.indexOf(ext) === -1) {
            return Promise.resolve({ ok: false, message: 'Unsupported logo format (.' + ext + '). Please upload a PNG, JPEG, or WebP image.' });
        }
        if (file.type && allowedMimes.indexOf(file.type.toLowerCase()) === -1) {
            return Promise.resolve({ ok: false, message: 'Unsupported logo MIME type (' + file.type + '). Please upload a PNG, JPEG, or WebP image.' });
        }
        return readFileSliceAsBytes(file, 0, 12).then(function (bytes) {
            const fmt = detectImageMagic(bytes);
            if (!fmt) {
                return { ok: false, message: 'File contents do not match a valid PNG, JPEG, or WebP image signature.' };
            }
            return { ok: true, message: 'Valid ' + fmt + ' logo (' + formatFileSize(file.size) + ').' };
        }).catch(function () {
            return { ok: false, message: 'Could not read the selected logo file. Please try choosing it again.' };
        });
    }

    function validateGoverningDocFile(file) {
        const ext = getFileExtension(file.name);
        const allowedExts = ['pdf', 'docx', 'txt'];
        if (file.size === 0) {
            return Promise.resolve({ ok: false, message: 'Selected constitution / election rules file is empty.' });
        }
        if (file.size > FILE_LIMITS.DOC_MAX_BYTES) {
            return Promise.resolve({ ok: false, message: 'Constitution / rules file exceeds the 10 MB upload limit (' + formatFileSize(file.size) + ').' });
        }
        if (allowedExts.indexOf(ext) === -1) {
            return Promise.resolve({ ok: false, message: 'Unsupported rules file format' + (ext ? ' (.' + ext + ')' : '') + '. Please upload a PDF, Word (.docx), or plain-text (.txt) file.' });
        }
        if (ext === 'pdf') {
            return readFileSliceAsBytes(file, 0, 8).then(function (bytes) {
                if (!bytesStartWith(bytes, [0x25, 0x50, 0x44, 0x46, 0x2D])) {
                    return { ok: false, message: 'Invalid PDF file: missing %PDF- header signature.' };
                }
                return { ok: true, message: 'Valid PDF document (' + formatFileSize(file.size) + ').' };
            }).catch(function () {
                return { ok: false, message: 'Could not read the selected PDF file.' };
            });
        }
        if (ext === 'docx') {
            return readFileSliceAsBytes(file, 0, 8).then(function (bytes) {
                if (!bytesStartWith(bytes, [0x50, 0x4B, 0x03, 0x04])) {
                    return { ok: false, message: 'Invalid Word (.docx) file: missing ZIP/OOXML signature.' };
                }
                return { ok: true, message: 'Valid Word (.docx) document (' + formatFileSize(file.size) + ').' };
            }).catch(function () {
                return { ok: false, message: 'Could not read the selected .docx file.' };
            });
        }
        // ext === 'txt' — validate full bounded file so multibyte UTF-8 characters never split across arbitrary chunk boundaries (#194 D-20)
        return readFileSliceAsBytes(file, 0, file.size).then(function (bytes) {
            if (
                bytesStartWith(bytes, [0x25, 0x50, 0x44, 0x46, 0x2D])
                || bytesStartWith(bytes, [0x50, 0x4B, 0x03, 0x04])
                || detectImageMagic(bytes) !== ''
                || hasBinaryControlBytes(bytes)
            ) {
                return { ok: false, message: 'Plain-text (.txt) rules file appears to contain binary data. Upload valid UTF-8 text.' };
            }
            const decoded = decodeStrictUtf8(bytes);
            if (decoded === null) {
                return { ok: false, message: 'Plain-text (.txt) rules file must be valid UTF-8 text.' };
            }
            if (decoded.trim() === '') {
                return { ok: false, message: 'Selected plain-text (.txt) rules file is empty.' };
            }
            if (/<\?php|<\s*script\b|<!doctype\s+html|<\s*html\b/i.test(decoded)) {
                return { ok: false, message: 'Executable or HTML markup is not allowed in a text rules file.' };
            }
            return { ok: true, message: 'Valid UTF-8 text document (' + formatFileSize(file.size) + ').' };
        }).catch(function () {
            return { ok: false, message: 'Could not read the selected .txt file.' };
        });
    }

    function validateVoterCsvFile(file) {
        const ext = getFileExtension(file.name);
        if (ext !== 'csv') {
            return Promise.resolve({
                ok: false,
                message: 'Unsupported voter roster file' + (ext ? ' (.' + ext + ')' : '') + '. Please upload a .csv file (if using Excel/Sheets, export as CSV UTF-8 first).'
            });
        }
        if (file.size === 0) {
            return Promise.resolve({ ok: false, message: 'Selected voter roster CSV file is empty.' });
        }
        if (file.size > FILE_LIMITS.CSV_MAX_BYTES) {
            return Promise.resolve({ ok: false, message: 'Voter roster CSV exceeds the 5 MB upload limit (' + formatFileSize(file.size) + ').' });
        }
        return readFileSliceAsBytes(file, 0, file.size).then(function (bytes) {
            if (
                bytesStartWith(bytes, [0x50, 0x4B, 0x03, 0x04]) // ZIP / XLSX / DOCX
                || bytesStartWith(bytes, [0x25, 0x50, 0x44, 0x46, 0x2D]) // PDF
                || bytesStartWith(bytes, [0xD0, 0xCF, 0x11, 0xE0]) // Legacy .xls/.doc
                || detectImageMagic(bytes) !== ''
                || hasBinaryControlBytes(bytes)
            ) {
                return { ok: false, message: 'Selected file appears to be binary rather than a plain-text CSV. Export your spreadsheet as CSV (UTF-8) and try again.' };
            }
            const decoded = decodeStrictUtf8(bytes);
            if (decoded === null) {
                return { ok: false, message: 'Voter roster CSV must be valid UTF-8 text.' };
            }
            const parsed = parseAndValidateVoterCsvText(decoded);
            if (!parsed.ok) {
                return parsed;
            }
            return {
                ok: true,
                rowCount: parsed.rowCount,
                message: parsed.rowCount + ' voter row(s) detected in ' + file.name + '.'
            };
        }).catch(function () {
            return { ok: false, message: 'Could not read the selected CSV file. Please try choosing it again.' };
        });
    }

    function updateCsvPreviewCount() {
        if (!csvPreviewCount) return;
        const csvEntry = fileValidationMap['voter-csv-file'];
        if (csvEntry && csvEntry.status === 'valid' && csvEntry.rowCount > 0) {
            csvPreviewCount.textContent = csvEntry.rowCount + ' voter row(s) detected (from ' + csvEntry.fileName + ').';
            return;
        }
        if (!csvTextarea) return;
        const lines = csvTextarea.value.split(/\r?\n/).map(function (l) { return l.trim(); }).filter(Boolean);
        const firstLower = lines.length ? lines[0].toLowerCase() : '';
        const hasHeader = firstLower.indexOf('name') !== -1 || firstLower.indexOf('email') !== -1;
        const dataRows = Math.max(0, lines.length - (hasHeader ? 1 : 0));
        csvPreviewCount.textContent = dataRows + ' voter row(s) detected.';
    }

    function runFileValidation(fieldId) {
        const entry = fileValidationMap[fieldId];
        if (!entry || !entry.input) return Promise.resolve({ ok: true, status: 'empty' });
        const seq = ++entry.seq;
        const files = entry.input.files;
        if (!files || files.length === 0) {
            entry.pendingPromise = null;
            if (fieldId === 'voter-csv-file') {
                entry.rowCount = 0;
                entry.fileName = '';
            }
            applyFileUiState(entry, 'empty', '');
            if (fieldId === 'voter-csv-file') updateCsvPreviewCount();
            return Promise.resolve({ ok: true, status: 'empty' });
        }
        const file = files[0];
        applyFileUiState(entry, 'validating', '');
        let checkPromise;
        if (fieldId === 'org-logo') {
            checkPromise = validateOrgLogoFile(file);
        } else if (fieldId === 'governing-doc') {
            checkPromise = validateGoverningDocFile(file);
        } else {
            checkPromise = validateVoterCsvFile(file);
        }
        const tracked = checkPromise.then(function (res) {
            if (seq !== entry.seq) {
                return { ok: true, status: 'stale' };
            }
            entry.pendingPromise = null;
            if (res && res.ok) {
                if (fieldId === 'voter-csv-file') {
                    entry.rowCount = res.rowCount || 0;
                    entry.fileName = file.name;
                }
                applyFileUiState(entry, 'valid', res.message || 'File ready.');
                if (fieldId === 'voter-csv-file') updateCsvPreviewCount();
                clearWizardValidationError();
                return { ok: true, status: 'valid', message: res.message || '' };
            }
            if (fieldId === 'voter-csv-file') {
                entry.rowCount = 0;
                entry.fileName = '';
            }
            const errMsg = (res && res.message) ? res.message : 'Invalid file selected.';
            applyFileUiState(entry, 'invalid', errMsg);
            if (fieldId === 'voter-csv-file') updateCsvPreviewCount();
            return { ok: false, status: 'invalid', message: errMsg };
        });
        entry.pendingPromise = tracked;
        return tracked;
    }

    function waitForPendingFileChecks(stepFilter) {
        const pending = [];
        Object.keys(fileValidationMap).forEach(function (id) {
            const entry = fileValidationMap[id];
            if (!entry) return;
            if (stepFilter && entry.step !== String(stepFilter)) return;
            if (entry.pendingPromise) pending.push(entry.pendingPromise);
        });
        return pending.length ? Promise.all(pending) : Promise.resolve([]);
    }

    function getInvalidFileForStep(stepNum) {
        const s = String(stepNum);
        const ids = s === '1' ? ['org-logo', 'governing-doc'] : (s === '2' ? ['voter-csv-file'] : []);
        for (let i = 0; i < ids.length; i++) {
            const entry = fileValidationMap[ids[i]];
            if (entry && entry.status === 'invalid' && entry.input) {
                return entry;
            }
        }
        return null;
    }

    ['org-logo', 'governing-doc', 'voter-csv-file'].forEach(function (fieldId) {
        const entry = fileValidationMap[fieldId];
        if (entry && entry.input) {
            entry.input.addEventListener('change', function () {
                runFileValidation(fieldId);
            });
        }
    });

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

        const invalidFile = getInvalidFileForStep(s);
        if (invalidFile) {
            return {
                ok: false,
                step: s,
                el: invalidFile.input,
                message: (stepNames[s] || ('Step ' + s)) + ' — ' + getFieldLabel(invalidFile.input) + ': ' + (invalidFile.message || 'Please choose a valid file or clear this field.')
            };
        }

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
            // Also validate pasted CSV text with the same structural/row validator when no CSV file is attached (#191 D-16)
            if (!hasCsvFile && hasCsvText) {
                const pastedCheck = parseAndValidateVoterCsvText(csvTextarea.value);
                const textStatusEl = document.getElementById('voter-csv-text-status');
                if (!pastedCheck.ok) {
                    if (textStatusEl) {
                        textStatusEl.textContent = pastedCheck.message;
                        textStatusEl.classList.remove('is-valid');
                        textStatusEl.classList.add('is-invalid');
                        textStatusEl.hidden = false;
                    }
                    csvTextarea.classList.add('file-input-invalid');
                    return {
                        ok: false,
                        step: '2',
                        el: csvTextarea,
                        message: stepNames['2'] + ' — Voter Roster CSV: ' + pastedCheck.message
                    };
                }
                if (textStatusEl) {
                    textStatusEl.textContent = '';
                    textStatusEl.classList.remove('is-invalid');
                    textStatusEl.hidden = true;
                }
                csvTextarea.classList.remove('file-input-invalid');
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
    let wizardSubmitInFlight = false;
    function hasAnyPendingFileChecks() {
        return Object.keys(fileValidationMap).some(function (id) {
            return !!(fileValidationMap[id] && fileValidationMap[id].pendingPromise);
        });
    }
    function drainAsyncChecksThenSubmit(attemptCount) {
        const attempts = (typeof attemptCount === 'number' ? attemptCount : 0) + 1;
        const ranSlugCheck = needsSlugVerification();
        Promise.all([
            ranSlugCheck ? checkSlugAvailabilityNow() : Promise.resolve(null),
            waitForPendingFileChecks()
        ]).then(function (results) {
            const slugRes = results[0];
            // Treat a failed availability check as a terminal outcome rather than looping indefinitely (#194 / R2-04)
            if (ranSlugCheck && slugRes && slugRes.state === 'error') {
                wizardSubmitInFlight = false;
                if (instantiateSubmitBtn) {
                    instantiateSubmitBtn.disabled = false;
                    instantiateSubmitBtn.textContent = 'Create Organization Portal';
                }
                showWizardValidationError(
                    '1',
                    'Step 1 — Organization URL Slug: Could not verify URL slug availability due to a network error. Please check your connection and try submitting again.',
                    slugInput
                );
                return;
            }
            // Re-check in case a replacement file or slug edit started a new check while awaiting (#194 D-19)
            if ((needsSlugVerification() || hasAnyPendingFileChecks()) && attempts < 5) {
                drainAsyncChecksThenSubmit(attempts);
                return;
            }
            if (needsSlugVerification() || hasAnyPendingFileChecks()) {
                wizardSubmitInFlight = false;
                if (instantiateSubmitBtn) {
                    instantiateSubmitBtn.disabled = false;
                    instantiateSubmitBtn.textContent = 'Create Organization Portal';
                }
                showWizardValidationError('1', 'Validation is still completing. Please try submitting again.', slugInput);
                return;
            }
            const asyncResult = validateAllWizardSteps();
            if (!asyncResult.ok) {
                wizardSubmitInFlight = false;
                if (instantiateSubmitBtn) {
                    instantiateSubmitBtn.disabled = false;
                    instantiateSubmitBtn.textContent = 'Create Organization Portal';
                }
                showWizardValidationError(asyncResult.step, asyncResult.message, asyncResult.el);
                return;
            }
            clearWizardValidationError();
            if (instantiateSubmitBtn) {
                instantiateSubmitBtn.disabled = true;
                instantiateSubmitBtn.textContent = 'Creating Election Portal...';
            }
            setupWizardForm.submit();
        }).catch(function () {
            wizardSubmitInFlight = false;
            if (instantiateSubmitBtn) {
                instantiateSubmitBtn.disabled = false;
                instantiateSubmitBtn.textContent = 'Create Organization Portal';
            }
        });
    }

    if (setupWizardForm) {
        setupWizardForm.addEventListener('input', clearWizardValidationError);
        setupWizardForm.addEventListener('submit', function (e) {
            if (wizardSubmitInFlight) {
                e.preventDefault();
                return;
            }
            if (needsSlugVerification() || hasAnyPendingFileChecks()) {
                e.preventDefault();
                wizardSubmitInFlight = true;
                drainAsyncChecksThenSubmit();
                return;
            }
            const result = validateAllWizardSteps();
            if (!result.ok) {
                e.preventDefault();
                showWizardValidationError(result.step, result.message, result.el);
                return;
            }
            wizardSubmitInFlight = true;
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
        if (!skipValidation) {
            if (target !== '1') {
                const invalidStep1File = getInvalidFileForStep('1');
                if (invalidStep1File) {
                    showWizardValidationError('1', stepNames['1'] + ' — ' + getFieldLabel(invalidStep1File.input) + ': ' + invalidStep1File.message, invalidStep1File.input);
                    return;
                }
            }
            if (target !== '1' && target !== '2') {
                const invalidStep2File = getInvalidFileForStep('2');
                if (invalidStep2File) {
                    showWizardValidationError('2', stepNames['2'] + ' — ' + getFieldLabel(invalidStep2File.input) + ': ' + invalidStep2File.message, invalidStep2File.input);
                    return;
                }
                if (!validateStep2Deadline()) {
                    showWizardValidationError('2', stepNames['2'] + ' — ' + (editDeadlineErr ? editDeadlineErr.textContent : 'Invalid freeze deadline.'), editDeadlineInput);
                    return;
                }
            }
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
            const targetStep = tab.getAttribute('data-step');
            waitForPendingFileChecks().then(function () {
                goToStep(targetStep, false);
            });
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
            const waiters = [waitForPendingFileChecks(curStep)];
            if (curStep === '1' && needsSlugVerification()) {
                waiters.push(checkSlugAvailabilityNow());
            }
            Promise.all(waiters).then(proceed);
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
        csvTextarea.addEventListener('input', updateCsvPreviewCount);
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

        const slateKeyInput = document.createElement('input');
        slateKeyInput.type = 'hidden';
        slateKeyInput.className = 'position-slate-key-input';
        slateKeyInput.name = 'positions[' + posIdx + '][slate_key]';
        slateKeyInput.value = (spec && spec.key) ? spec.key : '';
        card.appendChild(slateKeyInput);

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
                    slateKeyInput.value = chosenSpec.key;
                    if (titleInput) titleInput.value = chosenSpec.title;
                    if (descInput) descInput.value = chosenSpec.desc;
                    if (seatsInput) seatsInput.value = String(chosenSpec.seats);
                    if (maxInput) maxInput.value = String(chosenSpec.seats);
                } else {
                    card.removeAttribute('data-slate-key');
                    slateKeyInput.value = '';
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
        // Editing a preset position card's title away from its canonical title detaches it to a custom position
        // so unchecking the old Standard Slate pill never deletes a customized office (#196 D-22)
        positionsContainer.addEventListener('input', function (e) {
            const target = e.target;
            if (!target || !target.name || !target.name.endsWith('[title]')) return;
            const card = target.closest('.builder-position-card');
            if (!card) return;
            const currentKey = card.getAttribute('data-slate-key') || '';
            if (!currentKey || !STANDARD_SLATE_BY_KEY[currentKey]) return;
            const canonicalTitle = STANDARD_SLATE_BY_KEY[currentKey].title.toLowerCase();
            if (String(target.value || '').trim().toLowerCase() !== canonicalTitle) {
                card.removeAttribute('data-slate-key');
                const hiddenKey = card.querySelector('.position-slate-key-input');
                if (hiddenKey) hiddenKey.value = '';
                refreshPositionsUi();
            }
        });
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
        const logoEntry = fileValidationMap['org-logo'];
        const govDocEntry = fileValidationMap['governing-doc'];
        const csvFileEntry = fileValidationMap['voter-csv-file'];
        const logoFileName = (orgLogoInput && orgLogoInput.files && orgLogoInput.files[0]) ? orgLogoInput.files[0].name : '';
        const govDocName = (governingDocInput && governingDocInput.files && governingDocInput.files[0]) ? governingDocInput.files[0].name : '';
        const editDeadlineVal = editDeadlineInput ? editDeadlineInput.value.trim() : '';
        const editDeadlineNoteInput = document.getElementById('edit-deadline-note');
        const editDeadlineNoteVal = editDeadlineNoteInput ? editDeadlineNoteInput.value.trim() : '';
        const pollsOpenVal = pollsOpenInput ? pollsOpenInput.value.trim() : '';
        const pinLen = registrarPinInput ? registrarPinInput.value.length : 0;
        const hasCsvFile = !!(voterCsvFileInput && voterCsvFileInput.files && voterCsvFileInput.files.length > 0);
        const csvFileName = hasCsvFile ? voterCsvFileInput.files[0].name : '';
        const csvFileInvalid = !!(csvFileEntry && csvFileEntry.status === 'invalid');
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
        if (logoFileName) {
            const logoInvalid = !!(logoEntry && logoEntry.status === 'invalid');
            appendLine(
                'Organization Logo:',
                logoInvalid ? (logoFileName + ' — ' + logoEntry.message) : logoFileName,
                { warn: logoInvalid }
            );
        }
        appendLine('Polls Opening:', pollsOpenVal ? pollsOpenVal.replace('T', ' ') : '(default)');
        appendLine(
            'Returning Officer PIN:',
            pinLen >= 6 ? ('Configured (' + pinLen + ' characters)') : 'Missing or under 6 characters — required in Step 2',
            { warn: pinLen < 6 }
        );
        appendLine(
            'Voter Roster:',
            hasCsvFile
                ? (csvFileInvalid
                    ? ('Invalid file: ' + csvFileName + ' — ' + csvFileEntry.message)
                    : ('Uploaded file: ' + csvFileName + (csvFileEntry && csvFileEntry.rowCount > 0 ? (' (' + csvFileEntry.rowCount + ' voter row(s))') : '')))
                : (csvRows.length > 0 ? (csvRows.length + ' pasted line(s)') : 'Missing — upload or paste CSV in Step 2'),
            { warn: csvFileInvalid || (!hasCsvFile && csvRows.length === 0) }
        );
        appendLine(
            'Initial Lifecycle State:',
            'Review Mode (editable until confirmed in stone' + (editDeadlineVal ? (' or ' + editDeadlineVal) : '') + ')'
        );
        if (editDeadlineNoteVal) {
            appendLine('Freeze Rule Citation:', editDeadlineNoteVal);
        }
        if (govDocName) {
            const govDocInvalid = !!(govDocEntry && govDocEntry.status === 'invalid');
            appendLine(
                'Constitution / Rules File:',
                govDocInvalid ? (govDocName + ' — ' + govDocEntry.message) : govDocName,
                { warn: govDocInvalid }
            );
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
    updateCsvPreviewCount();
    if (slugInput && slugInput.value.trim() !== '') {
        scheduleSlugAvailabilityCheck(true);
    }
});
