/**
 * Strict-CSP Diaspora Local-Timezone Helper & Voting Window Countdown.
 * Enhances any .ee-local-tz-hint and #poll-close-countdown elements without inline scripts.
 */
document.addEventListener('DOMContentLoaded', function () {
    // 1. Diaspora local-timezone conversion hints
    var fmtOpts = {
        weekday: 'short',
        day: 'numeric',
        month: 'short',
        year: 'numeric',
        hour: '2-digit',
        minute: '2-digit',
        timeZoneName: 'short'
    };
    document.querySelectorAll('.ee-local-tz-hint').forEach(function (el) {
        var openIso = el.getAttribute('data-open-iso') || '';
        var closeIso = el.getAttribute('data-close-iso') || '';
        try {
            var tzName = Intl.DateTimeFormat().resolvedOptions().timeZone || '';
            var fmt = new Intl.DateTimeFormat(undefined, fmtOpts);
            var parts = [];
            if (openIso) {
                var od = new Date(openIso);
                if (!isNaN(od.getTime())) parts.push('Opens ' + fmt.format(od));
            }
            if (closeIso) {
                var cd = new Date(closeIso);
                if (!isNaN(cd.getTime())) parts.push('Closes ' + fmt.format(cd));
            }
            if (parts.length > 0) {
                el.textContent = 'Your local time' + (tzName ? ' (' + tzName + ')' : '') + ': ' + parts.join(' \u2022 ');
                el.hidden = false;
            }
        } catch (e) {
            // Leave hidden if browser lacks Intl.DateTimeFormat
        }
    });

    // 2. Live closing countdown while voting window is open
    var closeEl = document.getElementById('poll-close-countdown');
    if (closeEl) {
        var closeTs = parseInt(closeEl.getAttribute('data-close-ts') || '0', 10) * 1000;
        if (closeTs > 0) {
            var tickClose = function () {
                var diff = closeTs - Date.now();
                if (diff <= 0) {
                    closeEl.textContent = 'Voting window has closed.';
                    return;
                }
                var d = Math.floor(diff / 86400000);
                var h = Math.floor((diff % 86400000) / 3600000);
                var m = Math.floor((diff % 3600000) / 60000);
                var s = Math.floor((diff % 60000) / 1000);
                var segs = [];
                if (d > 0) segs.push(d + 'd');
                segs.push(String(h).padStart(2, '0') + 'h');
                segs.push(String(m).padStart(2, '0') + 'm');
                segs.push(String(s).padStart(2, '0') + 's');
                closeEl.textContent = 'Closes in ' + segs.join(' : ');
            };
            tickClose();
            window.setInterval(tickClose, 1000);
        }
    }
});
