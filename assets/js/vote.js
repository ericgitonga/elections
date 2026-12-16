document.addEventListener('DOMContentLoaded', function () {
    const sections = Array.from(document.querySelectorAll('.position-section'));
    const submitBtn = document.getElementById('cast-vote-btn');
    const warningBox = document.getElementById('ballot-validation-warning');
    const modal = document.getElementById('confirm-modal');
    const modalList = document.getElementById('modal-candidate-list');
    const modalConfirmBtn = document.getElementById('modal-confirm-btn');
    const modalCancelBtn = document.getElementById('modal-cancel-btn');
    const ballotForm = document.getElementById('ballot-form');

    if (!sections.length) return;

    function evaluateSection(section) {
        const title = section.getAttribute('data-title') || 'Ballot';
        const minSel = parseInt(section.getAttribute('data-min') || '1', 10);
        const maxSel = parseInt(section.getAttribute('data-max') || '1', 10);
        const requiredMin = minSel > 0 ? minSel : 1;
        const checkboxes = Array.from(section.querySelectorAll('input.candidate-checkbox'));
        const abstainCb = section.querySelector('input.abstain-checkbox');
        const checked = checkboxes.filter(function (cb) { return cb.checked; });
        const abstained = !!(abstainCb && abstainCb.checked);
        const count = checked.length;
        const valid = abstained
            ? count === 0
            : (count >= requiredMin && count <= maxSel);

        return {
            section: section,
            title: title,
            minSel: minSel,
            maxSel: maxSel,
            requiredMin: requiredMin,
            checkboxes: checkboxes,
            abstainCb: abstainCb,
            checked: checked,
            abstained: abstained,
            count: count,
            valid: valid,
        };
    }

    function describeMissingRequirement(info) {
        if (info.count === 0) {
            if (info.requiredMin === info.maxSel) {
                return 'select ' + info.requiredMin + ' candidate' + (info.requiredMin === 1 ? '' : 's') + ' or check Abstain';
            }
            return 'select ' + info.requiredMin + ' to ' + info.maxSel + ' candidates or check Abstain';
        }
        if (info.count < info.requiredMin) {
            const needed = info.requiredMin - info.count;
            return 'select ' + needed + ' more candidate' + (needed === 1 ? '' : 's') + ' (or uncheck and choose Abstain)';
        }
        return 'select at most ' + info.maxSel + ' candidate' + (info.maxSel === 1 ? '' : 's');
    }

    function renderValidationWarning(incompleteInfos) {
        if (!warningBox) return;
        if (!incompleteInfos.length) {
            warningBox.hidden = true;
            warningBox.textContent = '';
            return;
        }
        warningBox.textContent = '';
        const heading = document.createElement('strong');
        heading.textContent = 'Not all boxes that need to be clicked have been clicked.';
        warningBox.appendChild(heading);

        const intro = document.createElement('div');
        intro.style.marginTop = '0.35rem';
        intro.textContent = 'Please complete every position below (either select your candidate(s) or check Abstain) before casting your ballot:';
        warningBox.appendChild(intro);

        const list = document.createElement('ul');
        list.style.margin = '0.45rem 0 0 1.2rem';
        list.style.padding = '0';
        incompleteInfos.forEach(function (info) {
            const li = document.createElement('li');
            const nameStrong = document.createElement('strong');
            nameStrong.textContent = info.title;
            li.appendChild(nameStrong);
            li.appendChild(document.createTextNode(' — ' + describeMissingRequirement(info) + '.'));
            list.appendChild(li);
        });
        warningBox.appendChild(list);
        warningBox.hidden = false;
    }

    function updateAllSections(showIncompleteHighlights) {
        const incompleteInfos = [];

        sections.forEach(function (section) {
            const info = evaluateSection(section);
            const cards = Array.from(section.querySelectorAll('.candidate-card'));
            const abstainCard = section.querySelector('.abstain-card');
            const badgeEl = section.querySelector('.position-counter-badge');
            const statusTextEl = section.querySelector('.position-status-text');

            if (statusTextEl) {
                statusTextEl.textContent = '';
                if (info.abstained) {
                    statusTextEl.textContent = 'Abstained';
                } else {
                    statusTextEl.appendChild(document.createTextNode('Selected: '));
                    const curSpan = document.createElement('span');
                    curSpan.className = 'position-counter-current';
                    curSpan.textContent = String(info.count);
                    statusTextEl.appendChild(curSpan);
                    statusTextEl.appendChild(document.createTextNode('/' + String(info.maxSel)));
                }
            }

            if (!info.valid) {
                incompleteInfos.push(info);
            }

            if (info.valid) {
                section.classList.remove('position-incomplete');
            } else if (showIncompleteHighlights) {
                section.classList.add('position-incomplete');
            }

            if (badgeEl) {
                badgeEl.classList.toggle('is-valid', info.valid);
                badgeEl.classList.toggle('is-incomplete', !info.valid && section.classList.contains('position-incomplete'));
            }

            // Mutual exclusion & greying out:
            // - If Abstain is checked -> all candidate cards are greyed out & disabled
            // - If any candidate is checked -> Abstain card is greyed out & disabled
            cards.forEach(function (card) {
                const cb = card.querySelector('input.candidate-checkbox');
                if (!cb) return;
                if (info.abstained) {
                    cb.checked = false;
                    cb.disabled = true;
                    card.classList.remove('selected');
                    card.classList.add('disabled');
                } else if (cb.checked) {
                    card.classList.add('selected');
                    card.classList.remove('disabled');
                    cb.disabled = false;
                } else {
                    card.classList.remove('selected');
                    if (info.count >= info.maxSel) {
                        card.classList.add('disabled');
                        cb.disabled = true;
                    } else {
                        card.classList.remove('disabled');
                        cb.disabled = false;
                    }
                }
            });

            if (abstainCard && info.abstainCb) {
                if (info.abstained) {
                    abstainCard.classList.add('selected');
                    abstainCard.classList.remove('disabled');
                    info.abstainCb.disabled = false;
                } else if (info.count > 0) {
                    info.abstainCb.checked = false;
                    info.abstainCb.disabled = true;
                    abstainCard.classList.remove('selected');
                    abstainCard.classList.add('disabled');
                } else {
                    info.abstainCb.disabled = false;
                    abstainCard.classList.remove('selected');
                    abstainCard.classList.remove('disabled');
                }
            }
        });

        // Keep submit button enabled and clickable so voters always receive a clear warning if any required box was missed
        if (submitBtn) {
            submitBtn.disabled = false;
            submitBtn.removeAttribute('aria-disabled');
        }

        if (warningBox && !warningBox.hidden) {
            renderValidationWarning(incompleteInfos);
        }

        return incompleteInfos;
    }

    sections.forEach(function (section) {
        const maxSel = parseInt(section.getAttribute('data-max') || '1', 10);
        const checkboxes = Array.from(section.querySelectorAll('input.candidate-checkbox'));
        const cards = Array.from(section.querySelectorAll('.candidate-card'));
        const abstainCb = section.querySelector('input.abstain-checkbox');

        checkboxes.forEach(function (cb) {
            cb.addEventListener('change', function () {
                if (cb.checked && abstainCb) {
                    abstainCb.checked = false;
                }
                // Single-selection ergonomic toggle: checking a new candidate when max=1 swaps cleanly
                if (maxSel === 1 && cb.checked) {
                    checkboxes.forEach(function (other) {
                        if (other !== cb) {
                            other.checked = false;
                        }
                    });
                }
                updateAllSections(false);
            });
        });

        if (abstainCb) {
            abstainCb.addEventListener('change', function () {
                if (abstainCb.checked) {
                    checkboxes.forEach(function (cb) {
                        cb.checked = false;
                    });
                }
                updateAllSections(false);
            });
        }

        cards.forEach(function (card) {
            card.addEventListener('click', function (e) {
                if (e.target && e.target.tagName && e.target.tagName.toLowerCase() === 'input') return;
                const cb = card.querySelector('input.candidate-checkbox');
                if (!cb) return;
                // When Abstain is checked, candidate cards are greyed out & locked until Abstain is unchecked
                if (abstainCb && abstainCb.checked) {
                    e.preventDefault();
                    return;
                }
                // Single-seat radio-like switching between candidates
                if (maxSel === 1 && !cb.checked) {
                    e.preventDefault();
                    checkboxes.forEach(function (other) {
                        other.checked = false;
                        other.disabled = false;
                    });
                    cb.checked = true;
                    updateAllSections(false);
                }
            });
        });
    });

    let reviewedSnapshot = null;

    function serializeCurrentSelections() {
        return JSON.stringify(sections.map(function (section) {
            const info = evaluateSection(section);
            return {
                title: info.title,
                abstained: info.abstained,
                candidates: info.checked.map(function (cb) { return cb.value; })
            };
        }));
    }

    function populateModalFromCurrentSelections() {
        modalList.textContent = '';
        sections.forEach(function (section, i) {
            const info = evaluateSection(section);

            if (sections.length > 1) {
                const headingLi = document.createElement('li');
                headingLi.style.fontWeight = '700';
                headingLi.style.listStyle = 'none';
                headingLi.style.marginTop = i > 0 ? '0.6rem' : '0';
                headingLi.style.color = 'var(--brand-primary-dark)';
                headingLi.textContent = info.title;
                modalList.appendChild(headingLi);
            }

            if (info.abstained || info.checked.length === 0) {
                const abstLi = document.createElement('li');
                abstLi.style.fontStyle = 'italic';
                abstLi.style.color = '#64748b';
                abstLi.textContent = 'Abstain (no candidate selected)';
                modalList.appendChild(abstLi);
            } else {
                info.checked.forEach(function (cb) {
                    const li = document.createElement('li');
                    li.textContent = cb.value;
                    modalList.appendChild(li);
                });
            }
        });
        reviewedSnapshot = serializeCurrentSelections();
    }

    function openConfirmModal() {
        populateModalFromCurrentSelections();
        modal.hidden = false;
        modal.classList.add('active');
        if (ballotForm) {
            ballotForm.inert = true;
            ballotForm.setAttribute('aria-hidden', 'true');
        }
        if (modalConfirmBtn) {
            modalConfirmBtn.disabled = false;
            modalConfirmBtn.textContent = 'Confirm & Seal Ballot';
            modalConfirmBtn.focus();
        }
    }

    function closeConfirmModal() {
        modal.classList.remove('active');
        modal.hidden = true;
        reviewedSnapshot = null;
        if (ballotForm) {
            ballotForm.inert = false;
            ballotForm.removeAttribute('aria-hidden');
        }
        if (submitBtn) {
            submitBtn.focus();
        }
    }

    if (submitBtn && modal && modalList) {
        submitBtn.addEventListener('click', function (e) {
            e.preventDefault();
            const incompleteInfos = updateAllSections(true);
            if (incompleteInfos.length > 0) {
                renderValidationWarning(incompleteInfos);
                const firstBad = incompleteInfos[0].section;
                if (firstBad && typeof firstBad.scrollIntoView === 'function') {
                    firstBad.scrollIntoView({ behavior: 'smooth', block: 'center' });
                }
                return;
            }

            if (warningBox) {
                warningBox.hidden = true;
                warningBox.textContent = '';
            }

            openConfirmModal();
        });

        modal.addEventListener('keydown', function (e) {
            if (!modal.classList.contains('active')) return;
            if (e.key === 'Escape') {
                e.preventDefault();
                closeConfirmModal();
                return;
            }
            if (e.key === 'Tab') {
                const focusables = [modalCancelBtn, modalConfirmBtn].filter(function (el) {
                    return el && !el.disabled;
                });
                if (!focusables.length) return;
                const first = focusables[0];
                const last = focusables[focusables.length - 1];
                if (e.shiftKey) {
                    if (document.activeElement === first || !modal.contains(document.activeElement)) {
                        e.preventDefault();
                        last.focus();
                    }
                } else {
                    if (document.activeElement === last || !modal.contains(document.activeElement)) {
                        e.preventDefault();
                        first.focus();
                    }
                }
            }
        });
    }

    if (modalCancelBtn && modal) {
        modalCancelBtn.addEventListener('click', function () {
            closeConfirmModal();
        });
    }

    if (modalConfirmBtn && ballotForm) {
        modalConfirmBtn.addEventListener('click', function () {
            // Re-verify live form matches reviewed confirmation snapshot before sealing (#192 D-17)
            const currentSnapshot = serializeCurrentSelections();
            if (reviewedSnapshot !== null && currentSnapshot !== reviewedSnapshot) {
                populateModalFromCurrentSelections();
                return;
            }
            const incompleteInfos = updateAllSections(true);
            if (incompleteInfos.length > 0) {
                closeConfirmModal();
                renderValidationWarning(incompleteInfos);
                return;
            }
            modalConfirmBtn.disabled = true;
            modalConfirmBtn.textContent = 'Submitting Ballot...';
            ballotForm.inert = false;
            ballotForm.removeAttribute('aria-hidden');
            ballotForm.submit();
        });
    }

    updateAllSections(false);
});
