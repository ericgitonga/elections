(function () {
    function initTokenInputs() {
        var groups = document.querySelectorAll('.token-code-group[data-token-prefix]');
        groups.forEach(function (group) {
            if (group.getAttribute('data-token-bound') === '1') {
                return;
            }
            group.setAttribute('data-token-bound', '1');

            var part1 = group.querySelector('#token-part-1');
            var part2 = group.querySelector('#token-part-2');
            var form = group.closest('form');
            var hiddenInput = form ? form.querySelector('#token-input') : document.getElementById('token-input');

            if (!part1 || !part2) {
                return;
            }

            var prefix = cleanAlnum(group.getAttribute('data-token-prefix'));
            var allowLongSecond = group.getAttribute('data-allow-long-second') === '1';
            var seg1Max = parseInt(group.getAttribute('data-seg1-len') || '6', 10);
            if (seg1Max !== 4 && seg1Max !== 6) {
                seg1Max = 6;
            }

            function cleanAlnum(str) {
                return String(str || '').toUpperCase().replace(/[^A-Z0-9]/g, '');
            }

            function getPart2Max(p1) {
                if (allowLongSecond || p1 === 'TEST') {
                    return 7;
                }
                return 6;
            }

            function syncHidden() {
                if (!hiddenInput) {
                    return;
                }
                var p1 = cleanAlnum(part1.value);
                var p2 = cleanAlnum(part2.value);
                hiddenInput.value = (p1 || p2) ? (prefix + '-' + p1 + '-' + p2) : '';
            }

            function parseCodeString(rawText) {
                var trimmed = String(rawText || '').trim().toUpperCase();
                var rawParts = trimmed.split(/[\s\-_]+/).map(cleanAlnum).filter(Boolean);
                // Preserve 2-block separated codes (e.g. ABCDEF-123456) even when block 1 matches the org prefix
                if (
                    rawParts.length === 2
                    && (
                        rawParts[0] !== prefix
                        || (rawParts[0].length === seg1Max && rawParts[1].length >= 4 && rawParts[1].length <= getPart2Max(rawParts[0]))
                    )
                ) {
                    return {
                        p1: rawParts[0].slice(0, 6),
                        p2: rawParts[1].slice(0, Math.max(6, getPart2Max(rawParts[0])))
                    };
                }
                if (rawParts.length >= 3 && prefix && rawParts[0] === prefix) {
                    return {
                        p1: rawParts[1].slice(0, 6),
                        p2: rawParts[2].slice(0, Math.max(6, getPart2Max(rawParts[1])))
                    };
                }
                if (prefix) {
                    var escaped = prefix.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
                    var sepMatch = trimmed.match(new RegExp('^' + escaped + '[\\s\\-_]+(.+)$'));
                    if (sepMatch) {
                        var restDash = sepMatch[1].split(/[\s\-_]+/).map(cleanAlnum).filter(Boolean);
                        if (restDash.length >= 2) {
                            return { p1: restDash[0].slice(0, 6), p2: restDash[1].slice(0, Math.max(6, getPart2Max(restDash[0]))) };
                        }
                        var rest = cleanAlnum(sepMatch[1]);
                        if (rest.length >= 12) {
                            return { p1: rest.slice(0, 6), p2: rest.slice(6, 12) };
                        }
                        if (rest.length >= 6) {
                            var p1Sep = rest.slice(0, 4);
                            return { p1: p1Sep, p2: rest.slice(4, 4 + getPart2Max(p1Sep)) };
                        }
                    }
                }
                var alnum = cleanAlnum(trimmed);
                var expectedPayloadLen = seg1Max + 6;
                if (prefix && alnum.indexOf(prefix) === 0 && alnum.length > expectedPayloadLen && alnum !== 'TESTPREVIEW') {
                    alnum = alnum.slice(prefix.length);
                } else if (prefix && seg1Max === 4 && alnum.indexOf(prefix) === 0 && alnum.length > 8 && alnum.length < 12 && alnum !== 'TESTPREVIEW') {
                    alnum = alnum.slice(prefix.length);
                }
                if (alnum.length >= 12) {
                    return { p1: alnum.slice(0, 6), p2: alnum.slice(6, 12) };
                }
                if (alnum.length <= seg1Max) {
                    return { p1: alnum, p2: '' };
                }
                var p1 = alnum.slice(0, 4);
                var p2 = alnum.slice(4, 4 + getPart2Max(p1));
                return { p1: p1, p2: p2 };
            }

            function applyParsed(parsed) {
                part1.value = parsed.p1;
                part2.value = parsed.p2;
                syncHidden();
                if (parsed.p1.length < 4 && parsed.p2.length === 0) {
                    part1.focus();
                    part1.setSelectionRange(part1.value.length, part1.value.length);
                } else {
                    part2.focus();
                    part2.setSelectionRange(part2.value.length, part2.value.length);
                }
            }

            part1.addEventListener('input', function () {
                var raw = part1.value;
                var clean = cleanAlnum(raw);

                // User typed short (<4 char) org prefix followed by dash/space: clear prefix and stay in part1
                if (prefix && prefix.length < 4 && clean === prefix && /[\-\s]$/.test(raw)) {
                    part1.value = '';
                    syncHidden();
                    return;
                }

                // Trailing dash or space after 1..seg1Max chars advances cleanly to part2
                if (/[\-\s]$/.test(raw) && clean.length >= 1 && clean.length <= seg1Max) {
                    part1.value = clean;
                    syncHidden();
                    part2.focus();
                    part2.setSelectionRange(0, 0);
                    return;
                }

                // Multi-segment entry, autofill, or overflow beyond seg1Max chars
                if (clean.length > seg1Max || (/[\-\s]/.test(raw) && clean.length > 0)) {
                    var parsed = parseCodeString(raw);
                    part1.value = parsed.p1;
                    if (parsed.p2 !== '' && (part2.value === '' || parsed.p2.length > 1 || /[\-\s]/.test(raw))) {
                        part2.value = parsed.p2;
                    }
                    syncHidden();
                    part2.focus();
                    part2.setSelectionRange(part2.value.length, part2.value.length);
                    return;
                }

                var atEnd = part1.selectionStart === raw.length;
                part1.value = clean;
                syncHidden();
                if (clean.length === seg1Max && atEnd) {
                    part2.focus();
                    if (part2.value === '') {
                        part2.setSelectionRange(0, 0);
                    }
                }
            });

            part2.addEventListener('input', function () {
                var raw = part2.value;
                var p1Clean = cleanAlnum(part1.value);
                var p2Clean = cleanAlnum(raw);

                // Full code filled into part2 while part1 is empty (or containing separators)
                if ((p1Clean === '' && (p2Clean.length >= 6 || /[\-\s]/.test(raw))) || (/[\-\s]/.test(raw) && p2Clean.length >= 6)) {
                    applyParsed(parseCodeString(raw));
                    return;
                }

                // User accidentally typed the org prefix across part1 + part2 (only strip when combined exceeds a full code)
                var combined = p1Clean + p2Clean;
                var fullCodeLen = seg1Max + getPart2Max(p1Clean);
                if (prefix && combined.indexOf(prefix) === 0 && combined.length > fullCodeLen && combined !== 'TESTPREVIEW') {
                    var stripped = combined.slice(prefix.length);
                    var nextP1 = stripped.slice(0, seg1Max);
                    var nextP2 = stripped.slice(seg1Max, seg1Max + getPart2Max(nextP1));
                    applyParsed({ p1: nextP1, p2: nextP2 });
                    return;
                }

                part2.value = p2Clean.slice(0, getPart2Max(p1Clean));
                syncHidden();
            });

            part1.addEventListener('keydown', function (e) {
                if (e.key === '-' || e.key === ' ') {
                    e.preventDefault();
                    var p1Clean = cleanAlnum(part1.value);
                    if (prefix && prefix.length < 4 && p1Clean === prefix) {
                        part1.value = '';
                        syncHidden();
                        return;
                    }
                    if (p1Clean.length > 0) {
                        part2.focus();
                        part2.setSelectionRange(0, 0);
                    }
                    return;
                }
                if (e.key === 'ArrowRight' && part1.selectionStart === part1.value.length && part1.selectionEnd === part1.value.length) {
                    e.preventDefault();
                    part2.focus();
                    part2.setSelectionRange(0, 0);
                }
            });

            part2.addEventListener('keydown', function (e) {
                if (e.key === 'Backspace' && part2.selectionStart === 0 && part2.selectionEnd === 0) {
                    e.preventDefault();
                    if (part2.value === '' && part1.value.length > 0) {
                        part1.value = part1.value.slice(0, -1);
                        syncHidden();
                    }
                    part1.focus();
                    part1.setSelectionRange(part1.value.length, part1.value.length);
                    return;
                }
                if (e.key === 'ArrowLeft' && part2.selectionStart === 0 && part2.selectionEnd === 0) {
                    e.preventDefault();
                    part1.focus();
                    part1.setSelectionRange(part1.value.length, part1.value.length);
                    return;
                }
                if (e.key === '-' || e.key === ' ') {
                    e.preventDefault();
                    // Handle 5-8 char prefix typed across part1 + part2 followed by dash (e.g. SOCIETY-)
                    if (prefix && cleanAlnum(part1.value + part2.value) === prefix) {
                        part1.value = '';
                        part2.value = '';
                        syncHidden();
                        part1.focus();
                    }
                }
            });

            function handlePaste(e) {
                var clip = e.clipboardData || window.clipboardData;
                if (!clip) {
                    return;
                }
                var text = clip.getData('text') || '';
                if (!text) {
                    return;
                }
                var clean = cleanAlnum(text);
                var p1Now = cleanAlnum(part1.value);
                // If pasting a single block into part1 (no separators, <= seg1Max chars), only fill part1 without clobbering part2
                if (e.target === part1 && clean.length > 0 && clean.length <= seg1Max && !/[\-\s]/.test(text.trim())) {
                    e.preventDefault();
                    part1.value = clean;
                    syncHidden();
                    if (clean.length === seg1Max) {
                        part2.focus();
                        part2.setSelectionRange(part2.value.length, part2.value.length);
                    } else {
                        part1.setSelectionRange(part1.value.length, part1.value.length);
                    }
                    return;
                }
                // If pasting just the second block into part2 while part1 is already complete (4 or seg1Max chars), only fill part2
                if (e.target === part2 && (p1Now.length === seg1Max || p1Now.length === 4) && clean.length <= getPart2Max(p1Now) && !/[\-\s]/.test(text.trim())) {
                    e.preventDefault();
                    part2.value = clean;
                    syncHidden();
                    part2.setSelectionRange(part2.value.length, part2.value.length);
                    return;
                }
                e.preventDefault();
                applyParsed(parseCodeString(text));
            }

            part1.addEventListener('paste', handlePaste);
            part2.addEventListener('paste', handlePaste);

            // Clicking anywhere on the pre-filled prefix or dashes focuses the active editable block
            group.addEventListener('click', function (e) {
                if (e.target === part1 || e.target === part2) {
                    return;
                }
                if (cleanAlnum(part1.value).length < seg1Max) {
                    part1.focus();
                } else {
                    part2.focus();
                }
            });

            if (form) {
                form.addEventListener('submit', function () {
                    syncHidden();
                });
            }

            syncHidden();
        });
    }

    if (document.readyState === 'loading') {
        document.addEventListener('DOMContentLoaded', initTokenInputs);
    } else {
        initTokenInputs();
    }
})();
