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
    const shortCodeInput = document.getElementById('short-code');
    const taglineInput = document.getElementById('tagline');
    const primaryColorInput = document.getElementById('primary-color');
    const accentColorInput = document.getElementById('accent-color');
    const brandPreview = document.getElementById('brand-preview');
    const previewOrgTitle = document.getElementById('preview-org-title');
    const previewOrgTagline = document.getElementById('preview-org-tagline');
    const csvTextarea = document.getElementById('voter-csv-text');
    const csvPreviewCount = document.getElementById('csv-preview-count');
    const positionsContainer = document.getElementById('positions-builder-container');
    const addPosBtn = document.getElementById('add-position-btn');
    const reviewSummary = document.getElementById('wizard-review-summary');

    let nextPosIdx = 1;
    let slugTouched = false;
    let shortCodeTouched = false;

    function goToStep(stepNum) {
        tabs.forEach(function (t) {
            t.classList.toggle('active', t.getAttribute('data-step') === String(stepNum));
        });
        panels.forEach(function (p) {
            p.classList.toggle('active', p.getAttribute('data-panel') === String(stepNum));
        });
        if (String(stepNum) === '4') {
            renderReviewSummary();
        }
    }

    tabs.forEach(function (tab) {
        tab.addEventListener('click', function () {
            goToStep(tab.getAttribute('data-step'));
        });
    });

    document.querySelectorAll('.wizard-next-btn').forEach(function (btn) {
        btn.addEventListener('click', function () {
            goToStep(btn.getAttribute('data-next'));
        });
    });

    document.querySelectorAll('.wizard-prev-btn').forEach(function (btn) {
        btn.addEventListener('click', function () {
            goToStep(btn.getAttribute('data-prev'));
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
        slugInput.addEventListener('input', function () { slugTouched = true; });
    }
    if (shortCodeInput) {
        shortCodeInput.addEventListener('input', function () { shortCodeTouched = true; });
    }
    if (orgNameInput) {
        orgNameInput.addEventListener('input', function () {
            const val = orgNameInput.value.trim();
            if (!slugTouched && slugInput) {
                slugInput.value = val.toLowerCase().replace(/[^a-z0-9]+/g, '-').replace(/^-+|-+$/g, '').slice(0, 48);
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

    function createCandidateRow(posIdx, candIdx) {
        const div = document.createElement('div');
        div.className = 'builder-candidate-row';
        div.setAttribute('data-cand-idx', String(candIdx));
        div.innerHTML =
            '<div class="wizard-grid-2">' +
                '<div class="form-field" style="margin-bottom:0.5rem;">' +
                    '<label>Candidate Name *</label>' +
                    '<input name="positions[' + posIdx + '][candidates][' + candIdx + '][name]" type="text" required placeholder="Full Name">' +
                '</div>' +
                '<div class="form-field" style="margin-bottom:0.5rem;">' +
                    '<label>Portrait Photo (Optional)</label>' +
                    '<input name="positions[' + posIdx + '][candidates][' + candIdx + '][photo]" type="file" accept="image/png,image/jpeg,image/webp">' +
                '</div>' +
            '</div>' +
            '<div class="form-field" style="margin-bottom:0;">' +
                '<label>Short Statement / Manifesto</label>' +
                '<textarea name="positions[' + posIdx + '][candidates][' + candIdx + '][manifesto]" rows="2" placeholder="Optional candidate profile"></textarea>' +
            '</div>';
        return div;
    }

    function createPositionCard(posIdx) {
        const card = document.createElement('div');
        card.className = 'builder-position-card';
        card.setAttribute('data-pos-idx', String(posIdx));
        card.innerHTML =
            '<div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:0.75rem;">' +
                '<strong style="color:var(--brand-primary-dark);">Position #' + (posIdx + 1) + '</strong>' +
                '<button type="button" class="btn btn-secondary remove-position-btn" style="padding:0.2rem 0.55rem;font-size:0.76rem;">Remove</button>' +
            '</div>' +
            '<div class="wizard-grid-2">' +
                '<div class="form-field"><label>Position Title *</label><input name="positions[' + posIdx + '][title]" type="text" required placeholder="e.g. Secretary or General Committee"></div>' +
                '<div class="form-field"><label>Description</label><input name="positions[' + posIdx + '][description]" type="text" placeholder="Optional role guidance"></div>' +
            '</div>' +
            '<div style="display:grid;grid-template-columns:repeat(3,1fr);gap:0.75rem;">' +
                '<div class="form-field"><label>Seats to Fill</label><input name="positions[' + posIdx + '][seats]" type="number" min="1" value="1"></div>' +
                '<div class="form-field"><label>Min Selections</label><input name="positions[' + posIdx + '][min]" type="number" min="0" value="1"></div>' +
                '<div class="form-field"><label>Max Selections</label><input name="positions[' + posIdx + '][max]" type="number" min="1" value="1"></div>' +
            '</div>' +
            '<div class="candidates-list" data-pos-idx="' + posIdx + '"></div>' +
            '<button type="button" class="btn btn-secondary add-candidate-btn" data-pos-idx="' + posIdx + '" style="margin-top:0.75rem;padding:0.35rem 0.75rem;font-size:0.8rem;">+ Add Candidate</button>';

        const list = card.querySelector('.candidates-list');
        list.appendChild(createCandidateRow(posIdx, 0));
        list.appendChild(createCandidateRow(posIdx, 1));
        return card;
    }

    if (addPosBtn && positionsContainer) {
        addPosBtn.addEventListener('click', function () {
            positionsContainer.appendChild(createPositionCard(nextPosIdx));
            nextPosIdx++;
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
                const cards = positionsContainer.querySelectorAll('.builder-position-card');
                if (cards.length > 1) {
                    target.closest('.builder-position-card').remove();
                } else {
                    window.alert('At least one election position is required.');
                }
            }
        });
    }

    function renderReviewSummary() {
        if (!reviewSummary) return;
        const org = orgNameInput ? orgNameInput.value.trim() : '';
        const slug = slugInput ? slugInput.value.trim() : '';
        const sc = shortCodeInput ? shortCodeInput.value.trim() : '';
        const posCards = positionsContainer ? Array.from(positionsContainer.querySelectorAll('.builder-position-card')) : [];
        const lines = [];
        lines.push('<strong>Organization:</strong> ' + (org || '(not set)'));
        lines.push('<strong>Portal URL:</strong> /' + (slug || '(not set)') + '/ (Short Code: ' + (sc || 'VOTE') + ')');
        lines.push('<strong>Positions Configured:</strong> ' + posCards.length);
        posCards.forEach(function (card, idx) {
            const titleEl = card.querySelector('input[name$="[title]"]');
            const candInputs = Array.from(card.querySelectorAll('input[name$="[name]"]')).map(function (i) { return i.value.trim(); }).filter(Boolean);
            lines.push('&bull; Position ' + (idx + 1) + ': <strong>' + (titleEl ? titleEl.value.trim() : 'Untitled') + '</strong> (' + candInputs.length + ' candidate(s): ' + (candInputs.join(', ') || 'none') + ')');
        });
        reviewSummary.innerHTML = lines.join('<br>');
    }

    document.querySelectorAll('form[data-confirm]').forEach(function (formEl) {
        formEl.addEventListener('submit', function (e) {
            const msg = formEl.getAttribute('data-confirm');
            if (msg && !window.confirm(msg)) {
                e.preventDefault();
            }
        });
    });

    updateBrandPreview();
});
