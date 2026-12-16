<?php
namespace ElectionEngine;

/**
 * Zero-dependency Pure-PHP PDF 1.4 Generator for Official Written Election Results Reports.
 * Renders a branded multi-page A4 document including:
 *  - Branded organization header & KPI summary strip
 *  - Official Winners' Dashboard (Successful Candidates table)
 *  - Executive Written Report narrative
 *  - Complete ranked results for all candidates across every position & tie-break run-offs
 *  - Returning Officer certification & signature block + automatic page numbering
 */
class PdfBuilder {
    private const PAGE_W = 595.28; // A4 width in pt
    private const PAGE_H = 841.89; // A4 height in pt
    private const MARGIN_X = 44.0;
    private const MARGIN_TOP = 44.0;
    private const MARGIN_BOTTOM = 52.0;

    /** Standard Adobe Type 1 AFM advance widths (1/1000 em) for WinAnsi bytes 0x20..0xFF. */
    private const HELVETICA_WIDTHS = [
        278, 278, 355, 556, 556, 889, 667, 191, 333, 333, 389, 584, 278, 333, 278, 278,
        556, 556, 556, 556, 556, 556, 556, 556, 556, 556, 278, 278, 584, 584, 584, 556,
        1015, 667, 667, 722, 722, 667, 611, 778, 722, 278, 500, 667, 556, 833, 722, 778,
        667, 778, 722, 667, 611, 722, 667, 944, 667, 667, 611, 278, 278, 278, 469, 556,
        333, 556, 556, 500, 556, 556, 278, 556, 556, 222, 222, 500, 222, 833, 556, 556,
        556, 556, 333, 500, 278, 556, 500, 722, 500, 500, 500, 334, 260, 334, 584, 350,
        556, 350, 222, 556, 333, 1000, 556, 556, 333, 1000, 667, 333, 1000, 350, 611, 350,
        350, 222, 222, 333, 333, 350, 556, 1000, 333, 1000, 500, 333, 944, 350, 500, 667,
        278, 333, 556, 556, 556, 556, 260, 556, 333, 737, 370, 556, 584, 333, 737, 333,
        400, 584, 333, 333, 333, 556, 537, 278, 333, 333, 365, 556, 834, 834, 834, 611,
        667, 667, 667, 667, 667, 667, 1000, 722, 667, 667, 667, 667, 278, 278, 278, 278,
        722, 722, 778, 778, 778, 778, 778, 584, 778, 722, 722, 722, 722, 667, 667, 611,
        556, 556, 556, 556, 556, 556, 889, 500, 556, 556, 556, 556, 278, 278, 278, 278,
        556, 556, 556, 556, 556, 556, 556, 584, 611, 556, 556, 556, 556, 500, 556, 500,
    ];
    private const HELVETICA_BOLD_WIDTHS = [
        278, 333, 474, 556, 556, 889, 722, 238, 333, 333, 389, 584, 278, 333, 278, 278,
        556, 556, 556, 556, 556, 556, 556, 556, 556, 556, 333, 333, 584, 584, 584, 611,
        975, 722, 722, 722, 722, 667, 611, 778, 722, 278, 556, 722, 611, 833, 722, 778,
        667, 778, 722, 667, 611, 722, 667, 944, 667, 667, 611, 333, 278, 333, 584, 556,
        333, 556, 611, 556, 611, 556, 333, 611, 611, 278, 278, 556, 278, 889, 611, 611,
        611, 611, 389, 556, 333, 611, 556, 778, 556, 556, 500, 389, 280, 389, 584, 350,
        556, 350, 278, 556, 500, 1000, 556, 556, 333, 1000, 667, 333, 1000, 350, 611, 350,
        350, 278, 278, 500, 500, 350, 556, 1000, 333, 1000, 556, 333, 944, 350, 500, 667,
        278, 333, 556, 556, 556, 556, 280, 556, 333, 737, 370, 556, 584, 333, 737, 333,
        400, 584, 333, 333, 333, 611, 556, 278, 333, 333, 365, 556, 834, 834, 834, 611,
        722, 722, 722, 722, 722, 722, 1000, 722, 667, 667, 667, 667, 278, 278, 278, 278,
        722, 722, 778, 778, 778, 778, 778, 584, 778, 722, 722, 722, 722, 667, 667, 611,
        556, 556, 556, 556, 556, 556, 889, 556, 556, 556, 556, 556, 278, 278, 278, 278,
        611, 611, 611, 611, 611, 611, 611, 584, 611, 611, 611, 611, 611, 556, 611, 556,
    ];

    /** @var array<int, string> */
    private array $pages = [];
    private int $currentPage = -1;
    private float $y = 0.0;

    /** @var array{0: float, 1: float, 2: float} */
    private array $primaryRgb = [0.10, 0.17, 0.30];
    /** @var array{0: float, 1: float, 2: float} */
    private array $accentRgb = [0.77, 0.61, 0.15];
    private string $footerTitle = '';

    /**
     * Render the Official Election Results Report as PDF binary.
     * When $winnersOnly is true (Public Winners-Only mode), omits individual candidate vote counts
     * and the full all-candidates breakdown while keeping elected winners and aggregate turnout/quorum.
     *
     * @param array<string, mixed> $report Output from ReportGenerator::buildReportData()
     */
    public static function renderElectionReportPdf(TenantConfig $tenant, array $report, bool $winnersOnly = false): string {
        $pdf = new self();
        $pdf->primaryRgb = self::hexToRgb($tenant->primaryColor, [0.10, 0.17, 0.30]);
        $pdf->accentRgb = self::hexToRgb($tenant->accentColor, [0.77, 0.61, 0.15]);
        $pdf->footerTitle = $tenant->orgName . ($winnersOnly ? ' — Official Winners Certificate' : ' — Official Election Results Report');

        $pdf->addPage();
        $contentW = self::PAGE_W - (2 * self::MARGIN_X);
        $meta = $report['meta'];
        $turnout = $report['turnout'];

        // 1. Branded Header Banner
        $bannerH = 74.0;
        $bannerBottom = self::PAGE_H - self::MARGIN_TOP - $bannerH;
        $pdf->drawFilledRect(self::MARGIN_X, $bannerBottom, $contentW, $bannerH, $pdf->primaryRgb);
        $pdf->drawFilledRect(self::MARGIN_X, $bannerBottom, $contentW, 4.0, $pdf->accentRgb);

        $bannerMaxW = $contentW - 32.0;
        $pdf->drawText(self::MARGIN_X + 16, $bannerBottom + 49, $pdf->truncateToWidth(mb_strtoupper((string)$meta['org_name'], 'UTF-8'), 14.5, $bannerMaxW, 'F2'), 'F2', 14.5, [1.0, 1.0, 1.0]);
        $pdf->drawText(self::MARGIN_X + 16, $bannerBottom + 31, $pdf->truncateToWidth((string)$meta['election_title'] . ($winnersOnly ? ' — Official Election Winners Certificate' : ' — Official Written Election Report'), 10.5, $bannerMaxW, 'F1'), 'F1', 10.5, [0.95, 0.95, 0.98]);
        $subMeta = 'Polls Closed: ' . (string)$meta['polls_closed_label'] . '   |   Generated: ' . (string)$meta['generated_label'];
        $pdf->drawText(self::MARGIN_X + 16, $bannerBottom + 14, $pdf->truncateToWidth($subMeta, 8.2, $bannerMaxW, 'F3'), 'F3', 8.2, [0.85, 0.89, 0.96]);

        $pdf->y = $bannerBottom - 16.0;

        // 2. KPI Summary Row (4 boxes)
        $kpiGap = 8.0;
        $kpiW = ($contentW - (3 * $kpiGap)) / 4.0;
        $kpiH = 44.0;
        $kpiBottom = $pdf->y - $kpiH;
        $quorumVal = !empty($meta['quorum_enabled'])
            ? (((int)$meta['quorum_count']) . ' / ' . ((int)$meta['quorum_required']) . (!empty($meta['quorum_satisfied']) ? ' (Met)' : ' (Pending)'))
            : 'N/A';

        $kpis = [
            ['Accredited Voters', (string)$turnout['total_voters']],
            ['Ballots Cast', (string)$turnout['ballots_cast']],
            ['Voter Turnout', number_format((float)$turnout['turnout_pct'], 1) . '%'],
            ['Quorum Status', $quorumVal],
        ];
        foreach ($kpis as $idx => $k) {
            $kx = self::MARGIN_X + ($idx * ($kpiW + $kpiGap));
            $pdf->drawFilledRect($kx, $kpiBottom, $kpiW, $kpiH, [0.97, 0.98, 0.99]);
            $pdf->drawStrokedRect($kx, $kpiBottom, $kpiW, $kpiH, [0.82, 0.86, 0.91], 0.6);
            $pdf->drawFilledRect($kx, $kpiBottom, 3.0, $kpiH, $pdf->accentRgb);
            $pdf->drawText($kx + 10, $kpiBottom + 24, $k[1], 'F2', 11.5, $pdf->primaryRgb);
            $pdf->drawText($kx + 10, $kpiBottom + 9, strtoupper($k[0]), 'F1', 7.2, [0.38, 0.44, 0.53]);
        }
        $pdf->y = $kpiBottom - 18.0;

        // 3. Official Winners' Dashboard
        $pdf->drawSectionHeading("1. OFFICIAL WINNERS' DASHBOARD — SUCCESSFUL CANDIDATES");
        $winners = is_array($report['winners'] ?? null) ? $report['winners'] : [];
        if (empty($winners)) {
            $pdf->drawWrappedParagraph('No successful candidates could be declared elected yet (either zero ballots were cast or a cutoff tie-break run-off is still pending).', 'F3', 9.5, [0.40, 0.44, 0.50]);
        } elseif ($winnersOnly) {
            $winCols = [
                ['label' => 'Position',             'w' => 175.0,  'align' => 'L'],
                ['label' => 'Successful Candidate', 'w' => 210.0,  'align' => 'L'],
                ['label' => 'Certification Basis',  'w' => 122.28, 'align' => 'L'],
            ];
            $winRows = [];
            foreach ($winners as $w) {
                $winRows[] = [
                    (string)$w['position_title'],
                    (string)$w['candidate_name'],
                    (string)$w['basis'],
                ];
            }
            $pdf->drawTable($winCols, $winRows, [0.08, 0.45, 0.24]);
        } else {
            $winCols = [
                ['label' => 'Position',             'w' => 142.0, 'align' => 'L'],
                ['label' => 'Successful Candidate', 'w' => 165.0, 'align' => 'L'],
                ['label' => 'Votes',                'w' => 48.0,  'align' => 'R'],
                ['label' => 'Share',                'w' => 52.0,  'align' => 'R'],
                ['label' => 'Basis',                'w' => 100.28,'align' => 'L'],
            ];
            $winRows = [];
            foreach ($winners as $w) {
                $winRows[] = [
                    (string)$w['position_title'],
                    (string)$w['candidate_name'],
                    (string)$w['votes'],
                    number_format((float)$w['percent'], 1) . '%',
                    (string)$w['basis'],
                ];
            }
            $pdf->drawTable($winCols, $winRows, [0.08, 0.45, 0.24]);
        }

        if (!empty($report['pending_ties'])) {
            $pdf->drawWrappedParagraph(
                'Pending Cutoff Tie-Break Run-Off: ' . implode(', ', $report['pending_ties']) . '.',
                'F2',
                8.8,
                [0.70, 0.32, 0.04]
            );
        }

        // 4. Executive Written Report Narrative
        $pdf->y -= 6.0;
        $pdf->drawSectionHeading($winnersOnly ? '2. OFFICIAL WINNERS CERTIFICATION SUMMARY' : '2. EXECUTIVE WRITTEN REPORT');
        $narrative = $report['narrative'];
        $pdf->drawWrappedParagraph((string)$narrative['overview'], 'F1', 9.5, [0.12, 0.16, 0.23]);
        $posLines = ($winnersOnly && !empty($narrative['winners_only_positions']))
            ? $narrative['winners_only_positions']
            : $narrative['positions'];
        foreach ($posLines as $pPara) {
            $pdf->drawWrappedParagraph((string)$pPara, 'F1', 9.5, [0.12, 0.16, 0.23]);
        }
        $pdf->drawWrappedParagraph((string)$narrative['integrity'], 'F3', 8.8, [0.30, 0.36, 0.45]);

        // 5. Complete Results Breakdown for All Candidates (RO / Full Tally mode only)
        if (!$winnersOnly) {
            $pdf->y -= 6.0;
            $pdf->drawSectionHeading('3. FULL RESULTS BREAKDOWN — ALL CANDIDATES');
            $allCols = [
                ['label' => 'Rank',              'w' => 42.0,   'align' => 'L'],
                ['label' => 'Candidate Name',    'w' => 235.28, 'align' => 'L'],
                ['label' => 'Votes',             'w' => 60.0,   'align' => 'R'],
                ['label' => 'Share',             'w' => 65.0,   'align' => 'R'],
                ['label' => 'Official Standing', 'w' => 105.0,  'align' => 'L'],
            ];

            foreach ($report['positions'] as $pos) {
                $seatLbl = ((int)$pos['seats']) === 1 ? '1 Seat' : (((int)$pos['seats']) . ' Seats');
                $headingLines = $pdf->wrapText((string)$pos['title'] . ' (' . $seatLbl . ')', 10.5, self::PAGE_W - (2 * self::MARGIN_X));
                $pdf->ensureSpace(64.0 + count($headingLines) * 14.0);
                foreach ($headingLines as $hl) {
                    $pdf->drawText(self::MARGIN_X, $pdf->y - 11.0, $hl, 'F2', 10.5, $pdf->primaryRgb);
                    $pdf->y -= 14.0;
                }
                $pdf->y -= 4.0;

                $posRows = [];
                foreach ($pos['rows'] as $row) {
                    $standing = match ((string)($row['seat_status'] ?? '')) {
                        'elected'     => 'Elected',
                        'tied_cutoff' => 'Tied at Cutoff',
                        default       => 'Runner-Up',
                    };
                    $posRows[] = [
                        '#' . (int)$row['display_rank'],
                        (string)$row['name'],
                        (string)(int)$row['tally'],
                        number_format((float)$row['percent'], 1) . '%',
                        $standing,
                    ];
                }
                $pdf->drawTable($allCols, $posRows, $pdf->primaryRgb);

                // Include closed run-offs for this position
                foreach ($pos['runoffs'] as $ro) {
                    if (($ro['status'] ?? '') !== 'closed') {
                        continue;
                    }
                    $pdf->ensureSpace(64.0);
                    $roHeading = sprintf(
                        'Tie-Break Run-Off Round %d (%d seat%s, %d ballots cast)',
                        (int)$ro['round_number'],
                        (int)$ro['seats_to_fill'],
                        (int)$ro['seats_to_fill'] === 1 ? '' : 's',
                        (int)$ro['ballots_cast']
                    );
                    $pdf->drawText(self::MARGIN_X + 6, $pdf->y - 9.0, $roHeading, 'F2', 9.2, [0.65, 0.35, 0.04]);
                    $pdf->y -= 15.0;

                    $roRows = [];
                    foreach ($ro['classified']['rows'] as $rr) {
                        $st = match ((string)($rr['seat_status'] ?? '')) {
                            'elected'     => 'Elected (Run-Off)',
                            'tied_cutoff' => 'Tied at Cutoff',
                            default       => 'Runner-Up',
                        };
                        $roRows[] = [
                            '#' . (int)$rr['display_rank'],
                            (string)$rr['name'],
                            (string)(int)$rr['tally'],
                            number_format((float)$rr['percent'], 1) . '%',
                            $st,
                        ];
                    }
                    $pdf->drawTable($allCols, $roRows, [0.55, 0.32, 0.06]);
                }
                $pdf->y -= 6.0;
            }
        }

        // 5b. Cryptographic Provenance & Ledger Seal (#206, #211)
        $prov = is_array($report['provenance'] ?? null) ? $report['provenance'] : [];
        if (!empty($prov)) {
            $pdf->ensureSpace(88.0);
            $pdf->drawSectionHeading(($winnersOnly ? '3' : '4') . '. CRYPTOGRAPHIC LEDGER SEAL & PROVENANCE');
            $provLines = [
                'Source Snapshot: ' . (string)($prov['source_snapshot'] ?? 'live_read_snapshot')
                    . '  |  Accounting Invariants: ' . (!empty($prov['invariants_verified']) ? ('PASS (' . (int)($prov['invariants_count'] ?? 0) . ' checks)') : 'CHECK REQUIRED')
                    . '  |  Seal: ' . (!empty($prov['signature_verified']) ? ('Verified ' . (string)($prov['signature_algorithm'] ?? '')) : 'Unsealed'),
                'Key Fingerprint (' . (string)($prov['signature_algorithm'] ?? 'Ed25519') . '): ' . (string)($prov['key_fingerprint'] ?? ''),
                'SHA-256 Merkle Root: ' . (string)($prov['merkle_root'] ?? ''),
                'SHA-256 Chain Tip: ' . (string)($prov['chain_tip'] ?? ''),
            ];
            if (!empty($prov['signature'])) {
                $provLines[] = 'Closure Signature: ' . substr((string)$prov['signature'], 0, 88) . (strlen((string)$prov['signature']) > 88 ? '...' : '');
            }
            foreach ($provLines as $pl) {
                $pdf->drawWrappedParagraph($pl, 'F1', 8.0, [0.18, 0.24, 0.34]);
            }
            $pdf->y -= 4.0;
        }

        // 6. Returning Officer Certification & Sign-Off Block
        $pdf->ensureSpace(92.0);
        $certNum = !empty($prov) ? ($winnersOnly ? '4' : '5') : ($winnersOnly ? '3' : '4');
        $pdf->drawSectionHeading($certNum . '. RETURNING OFFICER CERTIFICATION');
        $certText = sprintf(
            'I hereby certify that the results presented above accurately reflect the sealed electronic ballots cast for %s — %s under %s.',
            (string)$meta['org_name'],
            (string)$meta['election_title'],
            (string)$meta['governing_rule']
        );
        $pdf->drawWrappedParagraph($certText, 'F1', 9.0, [0.18, 0.22, 0.28]);
        $pdf->y -= 18.0;

        $sigY = $pdf->y;
        $pdf->drawLine(self::MARGIN_X, $sigY, self::MARGIN_X + 210, $sigY, [0.35, 0.40, 0.48], 0.7);
        $pdf->drawLine(self::MARGIN_X + 245, $sigY, self::MARGIN_X + 395, $sigY, [0.35, 0.40, 0.48], 0.7);
        $pdf->drawLine(self::MARGIN_X + 415, $sigY, self::PAGE_W - self::MARGIN_X, $sigY, [0.35, 0.40, 0.48], 0.7);
        $pdf->drawText(self::MARGIN_X, $sigY - 12, 'Returning Officer Name & Signature', 'F1', 8.0, [0.38, 0.44, 0.53]);
        $pdf->drawText(self::MARGIN_X + 245, $sigY - 12, 'Scrutineer / Witness', 'F1', 8.0, [0.38, 0.44, 0.53]);
        $pdf->drawText(self::MARGIN_X + 415, $sigY - 12, 'Date', 'F1', 8.0, [0.38, 0.44, 0.53]);

        return $pdf->serialize();
    }

    /**
     * Render a Comprehensive Start-to-Finish System Operations & Audit Log PDF (RO / Super-Admin only).
     * Strictly privacy-safe: zero voter-to-ballot linkage, zero plaintext tokens, zero recipient PII.
     *
     * @param array<string, mixed> $audit Output from ReportGenerator::buildOperationalAuditData()
     */
    public static function renderOperationalAuditPdf(TenantConfig $tenant, array $audit): string {
        $pdf = new self();
        $pdf->primaryRgb = self::hexToRgb($tenant->primaryColor, [0.10, 0.17, 0.30]);
        $pdf->accentRgb = self::hexToRgb($tenant->accentColor, [0.77, 0.61, 0.15]);
        $pdf->footerTitle = $tenant->orgName . ' — System Operations & Audit Log';

        $pdf->addPage();
        $contentW = self::PAGE_W - (2 * self::MARGIN_X);
        $meta = $audit['meta'];
        $turnout = $audit['turnout'];
        $nom = $audit['nominations'];
        $disp = $audit['dispatch'];
        $integ = $audit['integrity'];
        $events = is_array($audit['events'] ?? null) ? $audit['events'] : [];

        // 1. Branded Header Banner
        $bannerH = 74.0;
        $bannerBottom = self::PAGE_H - self::MARGIN_TOP - $bannerH;
        $pdf->drawFilledRect(self::MARGIN_X, $bannerBottom, $contentW, $bannerH, $pdf->primaryRgb);
        $pdf->drawFilledRect(self::MARGIN_X, $bannerBottom, $contentW, 4.0, $pdf->accentRgb);

        $bannerMaxW = $contentW - 32.0;
        $pdf->drawText(self::MARGIN_X + 16, $bannerBottom + 49, $pdf->truncateToWidth(mb_strtoupper((string)$meta['org_name'], 'UTF-8'), 14.0, $bannerMaxW, 'F2'), 'F2', 14.0, [1.0, 1.0, 1.0]);
        $pdf->drawText(self::MARGIN_X + 16, $bannerBottom + 31, $pdf->truncateToWidth((string)$meta['election_title'] . ' — Comprehensive System Operations & Audit Log', 10.2, $bannerMaxW, 'F1'), 'F1', 10.2, [0.95, 0.95, 0.98]);
        $subMeta = 'Platform v' . (string)$meta['app_version'] . '   |   Generated: ' . (string)$meta['generated_label'] . '   |   Zero Voter-to-Ballot Linkage';
        $pdf->drawText(self::MARGIN_X + 16, $bannerBottom + 14, $pdf->truncateToWidth($subMeta, 8.0, $bannerMaxW, 'F3'), 'F3', 8.0, [0.85, 0.89, 0.96]);
        $pdf->y = $bannerBottom - 16.0;

        // 2. Lifecycle & Configuration Summary Table
        $pdf->drawSectionHeading('1. ELECTION LIFECYCLE & CONFIGURATION SUMMARY');
        $metaCols = [
            ['label' => 'Operational Control', 'w' => 175.0,  'align' => 'L'],
            ['label' => 'Recorded State / Value', 'w' => 332.28, 'align' => 'L'],
        ];
        $metaRows = [
            ['Organization / Portal Slug', (string)$meta['org_name'] . ' (/' . (string)$meta['tenant_id'] . '/)'],
            ['Election Conduct Mode', (string)$meta['election_mode_label']],
            ['Governing Rules', (string)$meta['governing_rule']],
            ['Privacy & Data Protection', (string)$meta['privacy_law']],
            ['Design & Freeze Lifecycle', strtoupper((string)$meta['design_status']) . ($meta['finalized_at'] !== '' ? (' — Finalized ' . (string)$meta['finalized_at'] . ' by ' . (string)$meta['finalized_by']) : (' — Edit Freeze: ' . (string)$meta['edit_deadline_label']))],
            ['Scheduled Voting Window', (string)$meta['polls_open_label'] . ' -> ' . (string)$meta['polls_close_label'] . ' (' . (string)$meta['voting_window_label'] . ')'],
            ['Formal Poll Closure', (string)$meta['polls_closed_label']],
            ['Public Results Visibility', !empty($meta['is_published']) ? ('Published (' . ($meta['public_report_mode'] === 'winners_only' ? 'Winners Only' : 'Full Tally') . ')') : 'Sealed / RO Preview Only'],
        ];
        $pdf->drawTable($metaCols, $metaRows, $pdf->primaryRgb);

        // 3. Operational Metrics Summary (Nominations, Dispatch & Ballot Box Integrity)
        $pdf->y -= 4.0;
        $pdf->drawSectionHeading('2. NOMINATIONS, DISPATCH & BALLOT INTEGRITY TOTALS');
        $opsCols = [
            ['label' => 'Subsystem',          'w' => 135.0,  'align' => 'L'],
            ['label' => 'Recorded Operational Totals', 'w' => 372.28, 'align' => 'L'],
        ];
        $nomStr = !empty($nom['enabled'])
            ? sprintf(
                '%d nomination entries | %d accepted, %d declined, %d pending | %d photos, %d bios%s',
                (int)$nom['total_entries'],
                (int)$nom['accepted'],
                (int)$nom['declined'],
                (int)$nom['pending'],
                (int)$nom['photos_ready'],
                (int)$nom['writeups_ready'],
                $nom['last_processed'] !== '' ? (' | Last populated: ' . $nom['last_processed']) : ''
            )
            : 'Nominations module disabled';
        $inFlightCnt = (int)($disp['in_flight'] ?? 0);
        $dispStr = sprintf(
            '%d total dispatches (%d sent, %d simulated%s, %d failed)%s',
            (int)$disp['total'],
            (int)$disp['sent'],
            (int)$disp['simulated'],
            $inFlightCnt > 0 ? sprintf(', %d pending confirmation', $inFlightCnt) : '',
            (int)$disp['failed'],
            $disp['last_at'] !== '' ? (' | Last: ' . (string)$disp['last_at']) : ''
        );
        $ballotStr = sprintf(
            '%d accredited voters | %d ballots cast (%s%% turnout) | %d distinct anonymous ballot IDs (%d vote rows) | %d tie-break run-off rounds',
            (int)$turnout['total_voters'],
            (int)$turnout['ballots_cast'],
            number_format((float)$turnout['turnout_pct'], 1),
            (int)$integ['distinct_ballots'],
            (int)$integ['total_vote_rows'],
            (int)$integ['runoff_rounds_count']
        );
        $datesStr = !empty($integ['distinct_cast_dates'])
            ? ('Date-only cast buckets: ' . implode(', ', $integ['distinct_cast_dates']) . ' (zero voter foreign keys)')
            : 'No official votes recorded yet (zero voter foreign keys in ballot schema)';
        $pdf->drawTable($opsCols, [
            ['Nominations Pipeline', $nomStr],
            ['Ballot Structure', sprintf('%d contested positions | %d vetted candidates', (int)$integ['positions_count'], (int)$integ['candidates_count'])],
            ['Email Link Dispatch', $dispStr],
            ['Turnout & Tally Integrity', $ballotStr],
            ['Two-Separate-Boxes Check', $datesStr],
        ], [0.08, 0.45, 0.24]);

        // 4. Chronological System Operations Audit Ledger
        $pdf->y -= 4.0;
        $pdf->drawSectionHeading('3. CHRONOLOGICAL SYSTEM AUDIT LEDGER (' . count($events) . ' EVENTS)');
        if (empty($events)) {
            $pdf->drawWrappedParagraph('No system operational audit events have been recorded yet for this portal.', 'F3', 9.0, [0.40, 0.44, 0.50]);
        } else {
            $logCols = [
                ['label' => '#',          'w' => 30.0,   'align' => 'R'],
                ['label' => 'Timestamp',  'w' => 112.0,  'align' => 'L'],
                ['label' => 'Event',      'w' => 136.0,  'align' => 'L'],
                ['label' => 'Operational Summary', 'w' => 229.28, 'align' => 'L'],
            ];
            $logRows = [];
            foreach ($events as $ev) {
                $logRows[] = [
                    (string)$ev['id'],
                    (string)$ev['created_at'],
                    (string)$ev['action'],
                    (string)$ev['summary'],
                ];
            }
            $pdf->drawTable($logCols, $logRows, $pdf->primaryRgb);
        }

        // 5. System Integrity Certification Block
        $pdf->ensureSpace(88.0);
        $pdf->y -= 4.0;
        $pdf->drawSectionHeading('4. OPERATIONAL AUDIT CERTIFICATION');
        $pdf->drawWrappedParagraph(
            'This system operations log certifies all recorded administrative, nominations, dispatch, and poll lifecycle events without storing or revealing any mapping between accredited voter identities and cast ballot selections.',
            'F1',
            8.8,
            [0.20, 0.25, 0.32]
        );
        $pdf->y -= 16.0;
        $sigY = $pdf->y;
        $pdf->drawLine(self::MARGIN_X, $sigY, self::MARGIN_X + 210, $sigY, [0.35, 0.40, 0.48], 0.7);
        $pdf->drawLine(self::MARGIN_X + 245, $sigY, self::MARGIN_X + 395, $sigY, [0.35, 0.40, 0.48], 0.7);
        $pdf->drawLine(self::MARGIN_X + 415, $sigY, self::PAGE_W - self::MARGIN_X, $sigY, [0.35, 0.40, 0.48], 0.7);
        $pdf->drawText(self::MARGIN_X, $sigY - 12, 'Returning Officer Name & Signature', 'F1', 8.0, [0.38, 0.44, 0.53]);
        $pdf->drawText(self::MARGIN_X + 245, $sigY - 12, 'Electoral Committee Witness', 'F1', 8.0, [0.38, 0.44, 0.53]);
        $pdf->drawText(self::MARGIN_X + 415, $sigY - 12, 'Date', 'F1', 8.0, [0.38, 0.44, 0.53]);

        return $pdf->serialize();
    }

    private function addPage(): void {
        $this->pages[] = '';
        $this->currentPage = count($this->pages) - 1;
        $this->y = self::PAGE_H - self::MARGIN_TOP;
    }

    private function ensureSpace(float $needed): void {
        if ($this->y - $needed < self::MARGIN_BOTTOM) {
            $this->addPage();
        }
    }

    private function drawSectionHeading(string $title): void {
        $this->ensureSpace(34.0);
        $contentW = self::PAGE_W - (2 * self::MARGIN_X);
        $this->drawText(self::MARGIN_X, $this->y - 11.0, $title, 'F2', 10.2, $this->primaryRgb);
        $this->drawLine(self::MARGIN_X, $this->y - 16.0, self::MARGIN_X + $contentW, $this->y - 16.0, $this->accentRgb, 1.2);
        $this->y -= 24.0;
    }

    /**
     * @param array{0: float, 1: float, 2: float} $rgb
     */
    private function drawWrappedParagraph(string $text, string $font, float $size, array $rgb): void {
        $contentW = self::PAGE_W - (2 * self::MARGIN_X);
        $lines = $this->wrapText($text, $size, $contentW, $font);
        $leading = $size * 1.42;
        foreach ($lines as $line) {
            $this->ensureSpace($leading + 2.0);
            $this->drawText(self::MARGIN_X, $this->y - $size, $line, $font, $size, $rgb);
            $this->y -= $leading;
        }
        $this->y -= 6.0;
    }

    /**
     * @param array<int, array{label: string, w: float, align: string}> $cols
     * @param array<int, array<int, string>> $rows
     * @param array{0: float, 1: float, 2: float} $headerRgb
     */
    private function drawTable(array $cols, array $rows, array $headerRgb): void {
        $contentW = self::PAGE_W - (2 * self::MARGIN_X);
        $headerH = 20.0;
        $rowH = 19.0;

        $drawHeader = function () use ($cols, $contentW, $headerH, $headerRgb): void {
            $top = $this->y;
            $bot = $top - $headerH;
            $this->drawFilledRect(self::MARGIN_X, $bot, $contentW, $headerH, $headerRgb);
            $cx = self::MARGIN_X;
            foreach ($cols as $c) {
                $txt = $this->truncateToWidth($c['label'], 8.3, $c['w'] - 10.0, 'F2');
                $tx = $c['align'] === 'R'
                    ? ($cx + $c['w'] - 5.0 - $this->estimateTextWidth($txt, 8.3, 'F2'))
                    : ($cx + 5.0);
                $this->drawText($tx, $bot + 6.5, $txt, 'F2', 8.3, [1.0, 1.0, 1.0]);
                $cx += $c['w'];
            }
            $this->y = $bot;
        };

        $this->ensureSpace($headerH + $rowH + 6.0);
        $drawHeader();

        foreach ($rows as $rIdx => $r) {
            if ($this->y - $rowH < self::MARGIN_BOTTOM) {
                $this->addPage();
                $drawHeader();
            }
            $top = $this->y;
            $bot = $top - $rowH;
            if ($rIdx % 2 === 1) {
                $this->drawFilledRect(self::MARGIN_X, $bot, $contentW, $rowH, [0.97, 0.98, 0.99]);
            }
            $this->drawLine(self::MARGIN_X, $bot, self::MARGIN_X + $contentW, $bot, [0.87, 0.89, 0.93], 0.45);
            $cx = self::MARGIN_X;
            foreach ($cols as $cIdx => $c) {
                $val = (string)($r[$cIdx] ?? '');
                $isBold = ($cIdx === 1 || str_starts_with($val, 'Elected'));
                $font = $isBold ? 'F2' : 'F1';
                $txt = $this->truncateToWidth($val, 8.5, $c['w'] - 10.0, $font);
                $color = str_starts_with($val, 'Elected') ? [0.08, 0.48, 0.24] : [0.12, 0.16, 0.23];
                $tx = $c['align'] === 'R'
                    ? ($cx + $c['w'] - 5.0 - $this->estimateTextWidth($txt, 8.5, $font))
                    : ($cx + 5.0);
                $this->drawText($tx, $bot + 6.0, $txt, $font, 8.5, $color);
                $cx += $c['w'];
            }
            $this->y = $bot;
        }
        $this->y -= 10.0;
    }

    /**
     * @param array{0: float, 1: float, 2: float} $rgb
     */
    private function drawFilledRect(float $x, float $y, float $w, float $h, array $rgb): void {
        $this->pages[$this->currentPage] .= sprintf(
            "q %.3f %.3f %.3f rg %.2f %.2f %.2f %.2f re f Q\n",
            $rgb[0], $rgb[1], $rgb[2], $x, $y, $w, $h
        );
    }

    /**
     * @param array{0: float, 1: float, 2: float} $rgb
     */
    private function drawStrokedRect(float $x, float $y, float $w, float $h, array $rgb, float $lineW = 0.6): void {
        $this->pages[$this->currentPage] .= sprintf(
            "q %.3f %.3f %.3f RG %.2f w %.2f %.2f %.2f %.2f re S Q\n",
            $rgb[0], $rgb[1], $rgb[2], $lineW, $x, $y, $w, $h
        );
    }

    /**
     * @param array{0: float, 1: float, 2: float} $rgb
     */
    private function drawLine(float $x1, float $y1, float $x2, float $y2, array $rgb, float $lineW = 0.6): void {
        $this->pages[$this->currentPage] .= sprintf(
            "q %.3f %.3f %.3f RG %.2f w %.2f %.2f m %.2f %.2f l S Q\n",
            $rgb[0], $rgb[1], $rgb[2], $lineW, $x1, $y1, $x2, $y2
        );
    }

    /**
     * @param array{0: float, 1: float, 2: float} $rgb
     */
    private function drawText(float $x, float $y, string $text, string $font, float $size, array $rgb): void {
        $escaped = self::escapePdfText($text);
        $this->pages[$this->currentPage] .= sprintf(
            "BT /%s %.2f Tf %.3f %.3f %.3f rg 1 0 0 1 %.2f %.2f Tm (%s) Tj ET\n",
            $font, $size, $rgb[0], $rgb[1], $rgb[2], $x, $y, $escaped
        );
    }

    /**
     * @return array<int, string>
     */
    private function wrapText(string $text, float $fontSize, float $maxWidth, string $font = 'F1'): array {
        $clean = trim((string)preg_replace('/\s+/u', ' ', $text));
        if ($clean === '') {
            return [];
        }
        $words = explode(' ', $clean);
        $lines = [];
        $current = '';
        foreach ($words as $w) {
            // Break overlong individual words cleanly so they never overflow page margins
            if ($this->estimateTextWidth($w, $fontSize, $font) > $maxWidth) {
                if ($current !== '') {
                    $lines[] = $current;
                    $current = '';
                }
                $chars = preg_split('//u', $w, -1, PREG_SPLIT_NO_EMPTY) ?: [];
                $chunk = '';
                foreach ($chars as $ch) {
                    if ($chunk !== '' && $this->estimateTextWidth($chunk . $ch, $fontSize, $font) > $maxWidth) {
                        $lines[] = $chunk;
                        $chunk = $ch;
                    } else {
                        $chunk .= $ch;
                    }
                }
                $current = $chunk;
                continue;
            }
            $candidate = $current === '' ? $w : ($current . ' ' . $w);
            if ($this->estimateTextWidth($candidate, $fontSize, $font) <= $maxWidth) {
                $current = $candidate;
            } else {
                if ($current !== '') {
                    $lines[] = $current;
                }
                $current = $w;
            }
        }
        if ($current !== '') {
            $lines[] = $current;
        }
        return $lines;
    }

    private function truncateToWidth(string $text, float $fontSize, float $maxWidth, string $font = 'F1'): string {
        $clean = trim((string)preg_replace('/\s+/u', ' ', $text));
        if ($this->estimateTextWidth($clean, $fontSize, $font) <= $maxWidth) {
            return $clean;
        }
        $ellipsis = '...';
        while (mb_strlen($clean, 'UTF-8') > 1 && $this->estimateTextWidth($clean . $ellipsis, $fontSize, $font) > $maxWidth) {
            $clean = mb_substr($clean, 0, mb_strlen($clean, 'UTF-8') - 1, 'UTF-8');
        }
        return rtrim($clean) . $ellipsis;
    }

    public static function measureTextWidth(string $text, float $fontSize, string $font = 'F1'): float {
        $winBytes = self::encodeWinAnsiBytes($text);
        $table = ($font === 'F2') ? self::HELVETICA_BOLD_WIDTHS : self::HELVETICA_WIDTHS;
        $totalThousandths = 0;
        $len = strlen($winBytes);
        for ($i = 0; $i < $len; $i++) {
            $idx = ord($winBytes[$i]) - 0x20;
            $totalThousandths += ($idx >= 0 && $idx < 224) ? $table[$idx] : 556;
        }
        return ($totalThousandths / 1000.0) * $fontSize;
    }

    private function estimateTextWidth(string $text, float $fontSize, string $font = 'F1'): float {
        return self::measureTextWidth($text, $fontSize, $font);
    }

    /**
     * Encode UTF-8 text into PDF WinAnsiEncoding (Windows-1252) bytes, preserving accented Latin-1
     * names (e.g. José, Élodie, François) and typographic dashes/quotes natively.
     */
    private static function encodeWinAnsiBytes(string $text): string {
        $text = str_replace("\xC2\xA0", ' ', $text);
        $conv = @iconv('UTF-8', 'Windows-1252//TRANSLIT//IGNORE', $text);
        if (!is_string($conv) || ($conv === '' && $text !== '')) {
            $conv = @iconv('UTF-8', 'ISO-8859-1//IGNORE', $text);
        }
        if (!is_string($conv)) {
            $conv = $text;
        }
        // Strip disallowed C0 control bytes while keeping printable ASCII (0x20-0x7E) & WinAnsi (0x80-0xFF)
        return (string)preg_replace('/[\x00-\x1F\x7F]/', '', $conv);
    }

    private static function escapePdfText(string $text): string {
        $winBytes = self::encodeWinAnsiBytes($text);
        $out = '';
        $len = strlen($winBytes);
        for ($i = 0; $i < $len; $i++) {
            $c = $winBytes[$i];
            $o = ord($c);
            if ($c === '\\' || $c === '(' || $c === ')') {
                $out .= '\\' . $c;
            } elseif ($o >= 0x80) {
                $out .= sprintf('\\%03o', $o);
            } else {
                $out .= $c;
            }
        }
        return $out;
    }

    /**
     * @param array{0: float, 1: float, 2: float} $fallback
     * @return array{0: float, 1: float, 2: float}
     */
    private static function hexToRgb(string $hex, array $fallback): array {
        $hex = ltrim(trim($hex), '#');
        if (!preg_match('/^[0-9a-fA-F]{6}$/', $hex)) {
            return $fallback;
        }
        return [
            round(hexdec(substr($hex, 0, 2)) / 255.0, 3),
            round(hexdec(substr($hex, 2, 2)) / 255.0, 3),
            round(hexdec(substr($hex, 4, 2)) / 255.0, 3),
        ];
    }

    private function serialize(): string {
        $totalPages = count($this->pages);
        $contentW = self::PAGE_W - (2 * self::MARGIN_X);

        // Stamp clean footers with Page X of Y on every page
        $safeFooter = $this->truncateToWidth($this->footerTitle, 7.6, $contentW - 84.0);
        for ($i = 0; $i < $totalPages; $i++) {
            $this->currentPage = $i;
            $this->drawLine(self::MARGIN_X, 38.0, self::MARGIN_X + $contentW, 38.0, [0.85, 0.88, 0.92], 0.5);
            $this->drawText(self::MARGIN_X, 26.0, $safeFooter, 'F1', 7.6, [0.42, 0.47, 0.55]);
            $pageLbl = sprintf('Page %d of %d', $i + 1, $totalPages);
            $px = self::PAGE_W - self::MARGIN_X - $this->estimateTextWidth($pageLbl, 7.6);
            $this->drawText($px, 26.0, $pageLbl, 'F1', 7.6, [0.42, 0.47, 0.55]);
        }

        // PDF Object numbering:
        // 1 = Catalog, 2 = Pages, 3 = F1 (Helvetica), 4 = F2 (Helvetica-Bold), 5 = F3 (Helvetica-Oblique)
        // 6.. = alternating Page obj and Content stream obj
        $objects = [];
        $objects[3] = '<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica /Encoding /WinAnsiEncoding >>';
        $objects[4] = '<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica-Bold /Encoding /WinAnsiEncoding >>';
        $objects[5] = '<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica-Oblique /Encoding /WinAnsiEncoding >>';

        $pageRefs = [];
        $nextId = 6;
        foreach ($this->pages as $stream) {
            $pageId = $nextId++;
            $contentId = $nextId++;
            $pageRefs[] = "{$pageId} 0 R";
            $objects[$pageId] = sprintf(
                '<< /Type /Page /Parent 2 0 R /MediaBox [0 0 %.2f %.2f] /Resources << /Font << /F1 3 0 R /F2 4 0 R /F3 5 0 R >> >> /Contents %d 0 R >>',
                self::PAGE_W,
                self::PAGE_H,
                $contentId
            );
            $objects[$contentId] = sprintf(
                "<< /Length %d >>\nstream\n%sendstream",
                strlen($stream),
                $stream
            );
        }

        $objects[1] = '<< /Type /Catalog /Pages 2 0 R >>';
        $objects[2] = sprintf('<< /Type /Pages /Kids [ %s ] /Count %d >>', implode(' ', $pageRefs), count($pageRefs));
        ksort($objects);

        $pdf = "%PDF-1.4\n%\xE2\xE3\xCF\xD3\n";
        $offsets = [0];
        foreach ($objects as $id => $body) {
            $offsets[$id] = strlen($pdf);
            $pdf .= "{$id} 0 obj\n{$body}\nendobj\n";
        }

        $xrefOffset = strlen($pdf);
        $count = count($objects) + 1;
        $pdf .= "xref\n0 {$count}\n";
        $pdf .= "0000000000 65535 f \n";
        for ($i = 1; $i < $count; $i++) {
            $pdf .= sprintf("%010d 00000 n \n", $offsets[$i]);
        }
        $pdf .= "trailer\n<< /Size {$count} /Root 1 0 R >>\nstartxref\n{$xrefOffset}\n%%EOF\n";
        return $pdf;
    }
}
