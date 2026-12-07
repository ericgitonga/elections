document.addEventListener('DOMContentLoaded', function () {
    const sections = Array.from(document.querySelectorAll('.position-section'));
    const submitBtn = document.getElementById('cast-vote-btn');
    const modal = document.getElementById('confirm-modal');
    const modalList = document.getElementById('modal-candidate-list');
    const modalConfirmBtn = document.getElementById('modal-confirm-btn');
    const modalCancelBtn = document.getElementById('modal-cancel-btn');
    const ballotForm = document.getElementById('ballot-form');

    if (!sections.length) return;

    function updateAllSections() {
        let allValid = true;

        sections.forEach(function (section) {
            const minSel = parseInt(section.getAttribute('data-min') || '1', 10);
            const maxSel = parseInt(section.getAttribute('data-max') || '1', 10);
            const checkboxes = Array.from(section.querySelectorAll('input.candidate-checkbox'));
            const cards = Array.from(section.querySelectorAll('.candidate-card'));
            const counterEl = section.querySelector('.position-counter-current');
            const badgeEl = section.querySelector('.position-counter-badge');

            const checked = checkboxes.filter(function (cb) { return cb.checked; });
            const count = checked.length;

            if (counterEl) {
                counterEl.textContent = String(count);
            }

            const sectionValid = count >= minSel && count <= maxSel;
            if (!sectionValid) {
                allValid = false;
            }
            if (badgeEl) {
                badgeEl.classList.toggle('is-valid', sectionValid);
            }

            cards.forEach(function (card) {
                const cb = card.querySelector('input.candidate-checkbox');
                if (!cb) return;
                if (cb.checked) {
                    card.classList.add('selected');
                    card.classList.remove('disabled');
                    cb.disabled = false;
                } else {
                    card.classList.remove('selected');
                    if (count >= maxSel) {
                        card.classList.add('disabled');
                        cb.disabled = true;
                    } else {
                        card.classList.remove('disabled');
                        cb.disabled = false;
                    }
                }
            });
        });

        if (submitBtn) {
            submitBtn.disabled = !allValid;
            submitBtn.classList.toggle('disabled', !allValid);
        }
    }

    sections.forEach(function (section) {
        const maxSel = parseInt(section.getAttribute('data-max') || '1', 10);
        const checkboxes = Array.from(section.querySelectorAll('input.candidate-checkbox'));
        const cards = Array.from(section.querySelectorAll('.candidate-card'));

        checkboxes.forEach(function (cb) {
            cb.addEventListener('change', function () {
                // Single-selection ergonomic toggle: checking a new option when max=1 swaps cleanly
                if (maxSel === 1 && cb.checked) {
                    checkboxes.forEach(function (other) {
                        if (other !== cb) {
                            other.checked = false;
                        }
                    });
                }
                updateAllSections();
            });
        });

        cards.forEach(function (card) {
            card.addEventListener('click', function (e) {
                if (e.target && e.target.tagName && e.target.tagName.toLowerCase() === 'input') return;
                const cb = card.querySelector('input.candidate-checkbox');
                if (!cb) return;
                // Only intercept single-seat radio-like switching; native <label> handles normal checkbox toggling
                if (maxSel === 1 && !cb.checked) {
                    e.preventDefault();
                    checkboxes.forEach(function (other) {
                        other.checked = false;
                        other.disabled = false;
                    });
                    cb.checked = true;
                    updateAllSections();
                }
            });
        });
    });

    if (submitBtn && modal && modalList) {
        submitBtn.addEventListener('click', function (e) {
            e.preventDefault();
            modalList.innerHTML = '';

            for (let i = 0; i < sections.length; i++) {
                const section = sections[i];
                const title = section.getAttribute('data-title') || 'Ballot';
                const minSel = parseInt(section.getAttribute('data-min') || '1', 10);
                const maxSel = parseInt(section.getAttribute('data-max') || '1', 10);
                const checked = Array.from(section.querySelectorAll('input.candidate-checkbox')).filter(function (cb) { return cb.checked; });

                if (checked.length < minSel || checked.length > maxSel) {
                    window.alert('For ' + title + ', please select between ' + minSel + ' and ' + maxSel + ' candidate(s).');
                    return;
                }

                if (sections.length > 1) {
                    const headingLi = document.createElement('li');
                    headingLi.style.fontWeight = '700';
                    headingLi.style.listStyle = 'none';
                    headingLi.style.marginTop = i > 0 ? '0.6rem' : '0';
                    headingLi.style.color = 'var(--brand-primary-dark)';
                    headingLi.textContent = title;
                    modalList.appendChild(headingLi);
                }

                if (checked.length === 0) {
                    const abstLi = document.createElement('li');
                    abstLi.style.fontStyle = 'italic';
                    abstLi.style.color = '#64748b';
                    abstLi.textContent = '(Abstain — no candidate selected)';
                    modalList.appendChild(abstLi);
                } else {
                    checked.forEach(function (cb) {
                        const li = document.createElement('li');
                        li.textContent = cb.value;
                        modalList.appendChild(li);
                    });
                }
            }

            modal.classList.add('active');
        });
    }

    if (modalCancelBtn && modal) {
        modalCancelBtn.addEventListener('click', function () {
            modal.classList.remove('active');
        });
    }

    if (modalConfirmBtn && ballotForm) {
        modalConfirmBtn.addEventListener('click', function () {
            modalConfirmBtn.disabled = true;
            modalConfirmBtn.textContent = 'Submitting Ballot...';
            ballotForm.submit();
        });
    }

    updateAllSections();
});
