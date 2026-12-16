<?php
namespace ElectionEngine;

/**
 * Assembles the Official Winners' Dashboard, All-Candidates Breakdown, Tie-Break Run-Off outcomes,
 * and formal Executive Written Report prose for an election after formal poll closure.
 */
class ReportGenerator {
    /**
     * Build the complete structured report payload shared by the RO Winners' Dashboard,
     * the standalone /<slug>/report HTML page, and the native PDF download.
     *
     * @return array<string, mixed>
     */
    public static function buildReportData(TenantConfig $tenant, VoteEngine $engine, ?array $verifiedPubSnap = null): array {
        $results = $engine->getResults();
        $quorum = $engine->getQuorumStats();
        $pubSnap = $verifiedPubSnap ?? $engine->getPublicationSnapshot();
        $allRunoffs = $engine->getAllRunoffRounds();
        $pollsClosedAtRaw = $engine->getPollsClosedAt();

        // Use the immutable quorum record captured inside the poll-closure transaction for certified reports
        if ($engine->isPollsFormallyClosed()) {
            $certQ = $engine->getCertifiedQuorumSnapshot();
            if (is_array($certQ)) {
                foreach (['total_voters', 'quorum_enabled', 'threshold_pct', 'required_count', 'quorum_count', 'quorum_basis', 'deliberative_count', 'ballots_cast', 'is_quorum_met', 'verified_quorum'] as $qk) {
                    if (array_key_exists($qk, $certQ)) {
                        $quorum[$qk] = $certQ[$qk];
                    }
                }
                $quorum['quorum_satisfied'] = !empty($quorum['is_quorum_met']);
                $quorum['certified_snapshot'] = true;
            }
        }
        $pollsClosedLabel = $pollsClosedAtRaw !== ''
            ? (strtotime($pollsClosedAtRaw) !== false ? $tenant->formatTimestamp((int)strtotime($pollsClosedAtRaw)) : $pollsClosedAtRaw)
            : 'Pending Formal Closure';

        // Group closed run-offs by position_id (with hydrated results)
        $runoffsByPosition = [];
        foreach ($allRunoffs as $ro) {
            $posId = (string)($ro['position_id'] ?? 'default');
            $roData = $engine->getRunoffResults((int)$ro['id']);
            $runoffsByPosition[$posId][] = [
                'id'             => (int)$ro['id'],
                'round_number'   => (int)$ro['round_number'],
                'position_id'    => $posId,
                'position_title' => (string)$ro['position_title'],
                'seats_to_fill'  => (int)$ro['seats_to_fill'],
                'status'         => (string)$ro['status'],
                'ballots_cast'   => (int)$roData['ballots_cast'],
                'classified'     => $roData['classified'],
            ];
        }

        // Photo lookup across all configured candidates
        $photoLookup = [];
        foreach ($tenant->positions as $p) {
            foreach ($p['candidates'] as $c) {
                $photoLookup[$p['id'] . '|' . $c['name']] = (string)($c['photo'] ?? '');
            }
        }

        $winners = [];
        $positionsReport = [];
        $pendingTiePositions = [];

        foreach ($results['positions'] as $posId => $posRes) {
            $posTitle = (string)$posRes['title'];
            $seats = (int)$posRes['seats'];
            $classified = $posRes['classified'];
            $rows = $classified['rows'];
            $posRunoffs = $runoffsByPosition[$posId] ?? [];

            $posWinners = [];
            $winnerNamesSeen = [];

            foreach ($rows as $row) {
                if (($row['seat_status'] ?? '') === 'elected') {
                    $cName = (string)$row['name'];
                    $entry = [
                        'position_id'    => (string)$posId,
                        'position_title' => $posTitle,
                        'candidate_name' => $cName,
                        'photo'          => (string)($row['photo'] ?? ($photoLookup[$posId . '|' . $cName] ?? '')),
                        'votes'          => (int)$row['tally'],
                        'percent'        => (float)$row['percent'],
                        'basis'          => 'Primary Round',
                    ];
                    $posWinners[] = $entry;
                    $winners[] = $entry;
                    $winnerNamesSeen[strtolower($cName)] = true;
                }
            }

            // Promote winners from closed tie-break run-off rounds for this position
            foreach ($posRunoffs as $ro) {
                if ($ro['status'] !== 'closed') {
                    continue;
                }
                foreach ($ro['classified']['rows'] as $rRow) {
                    if (($rRow['seat_status'] ?? '') === 'elected') {
                        $cName = (string)$rRow['name'];
                        if (isset($winnerNamesSeen[strtolower($cName)])) {
                            continue;
                        }
                        $entry = [
                            'position_id'    => (string)$posId,
                            'position_title' => $posTitle,
                            'candidate_name' => $cName,
                            'photo'          => (string)($photoLookup[$posId . '|' . $cName] ?? ''),
                            'votes'          => (int)$rRow['tally'],
                            'percent'        => (float)$rRow['percent'],
                            'basis'          => 'Tie-Break Run-Off (Round ' . (int)$ro['round_number'] . ')',
                        ];
                        $posWinners[] = $entry;
                        $winners[] = $entry;
                        $winnerNamesSeen[strtolower($cName)] = true;
                    }
                }
            }

            $hasUnresolvedTie = !empty($classified['has_cutoff_tie']) && (count($posWinners) < $seats);
            if ($hasUnresolvedTie) {
                $pendingTiePositions[] = $posTitle;
            }

            $positionsReport[] = [
                'id'                 => (string)$posId,
                'title'              => $posTitle,
                'seats'              => $seats,
                'rows'               => $rows,
                'winners'            => $posWinners,
                'has_cutoff_tie'     => !empty($classified['has_cutoff_tie']),
                'cutoff_tally'       => (int)($classified['cutoff_tally'] ?? 0),
                'has_unresolved_tie' => $hasUnresolvedTie,
                'runoffs'            => $posRunoffs,
            ];
        }

        // Build formal executive written report narrative
        $totalVoters = (int)$results['total_voters'];
        $ballotsCast = (int)$results['ballots_cast'];
        $turnoutPct = number_format((float)$results['turnout_pct'], 1);
        $isAgm = $tenant->isAgmMode();
        $modeLabel = $isAgm ? 'Annual General Meeting (AGM) Election' : 'Standalone Electronic Election';

        if ($tenant->quorumEnabled) {
            $qSatisfied = !empty($quorum['is_quorum_met']);
            $qSentence = sprintf(
                'Under %s (%s), the required quorum of %d member%s was %s (%d recorded).',
                $tenant->governingRule,
                $tenant->quorumRuleLabel,
                (int)$quorum['required_count'],
                (int)$quorum['required_count'] === 1 ? '' : 's',
                $qSatisfied ? 'duly attained' : 'not yet attained at report generation',
                (int)$quorum['quorum_count']
            );
        } else {
            $qSentence = sprintf('No constitutional quorum gate was configured under %s.', $tenant->governingRule);
        }

        $overviewPara = sprintf(
            'This official Returning Officer report certifies the outcomes of the %s — %s (%s), governed by %s. Out of %d accredited voting member%s on the verified electorate roll, %d cast valid secret ballots, representing an overall voter turnout of %s%%. %s',
            $tenant->orgName,
            $tenant->electionTitle,
            $modeLabel,
            $tenant->governingRule,
            $totalVoters,
            $totalVoters === 1 ? '' : 's',
            $ballotsCast,
            $turnoutPct,
            $qSentence
        );

        $positionNarratives = [];
        $winnersOnlyNarratives = [];
        foreach ($positionsReport as $pr) {
            $seatWord = $pr['seats'] === 1 ? '1 seat' : ($pr['seats'] . ' seats');
            $candCount = count($pr['rows']);
            if ($ballotsCast === 0) {
                $positionNarratives[] = sprintf(
                    'For %s (%s contested by %d candidate%s), no ballots were cast before poll closure.',
                    $pr['title'],
                    $seatWord,
                    $candCount,
                    $candCount === 1 ? '' : 's'
                );
                $winnersOnlyNarratives[] = sprintf(
                    'For %s (%s), no ballots were recorded prior to poll closure.',
                    $pr['title'],
                    $seatWord
                );
                continue;
            }

            if (!empty($pr['winners'])) {
                $winnerPhrases = array_map(static function (array $w): string {
                    $via = $w['basis'] !== 'Primary Round' ? (' via ' . $w['basis']) : '';
                    return sprintf(
                        '%s with %d vote%s (%s%%%s)',
                        $w['candidate_name'],
                        $w['votes'],
                        $w['votes'] === 1 ? '' : 's',
                        number_format((float)$w['percent'], 1),
                        $via
                    );
                }, $pr['winners']);
                $winnerNamesOnly = array_map(static function (array $w): string {
                    $via = $w['basis'] !== 'Primary Round' ? (' (' . $w['basis'] . ')') : '';
                    return $w['candidate_name'] . $via;
                }, $pr['winners']);

                $joinedWinners = self::joinNaturalList($winnerPhrases);
                $verb = count($pr['winners']) === 1 ? 'was duly elected' : 'were duly elected';
                $text = sprintf(
                    'For %s (%s; %d candidate%s on the ballot), %s %s.',
                    $pr['title'],
                    $seatWord,
                    $candCount,
                    $candCount === 1 ? '' : 's',
                    $joinedWinners,
                    $verb
                );
                $woText = sprintf(
                    'For %s (%s), %s %s.',
                    $pr['title'],
                    $seatWord,
                    self::joinNaturalList($winnerNamesOnly),
                    $verb
                );

                // Mention runners-up concisely (RO/Full Tally narrative only)
                $winnerSet = [];
                foreach ($pr['winners'] as $w) {
                    $winnerSet[strtolower($w['candidate_name'])] = true;
                }
                $runners = [];
                foreach ($pr['rows'] as $r) {
                    if (!isset($winnerSet[strtolower((string)$r['name'])])) {
                        $runners[] = sprintf(
                            '%s (%d vote%s, %s%%)',
                            $r['name'],
                            (int)$r['tally'],
                            (int)$r['tally'] === 1 ? '' : 's',
                            number_format((float)$r['percent'], 1)
                        );
                    }
                }
                if (!empty($runners)) {
                    $text .= ' Other candidates received: ' . self::joinNaturalList($runners) . '.';
                }
                if ($pr['has_unresolved_tie']) {
                    $text .= sprintf(
                        ' Note: A cutoff tie at %d vote%s remains pending a tie-break run-off for remaining seat(s).',
                        $pr['cutoff_tally'],
                        $pr['cutoff_tally'] === 1 ? '' : 's'
                    );
                    $woText .= ' A tie-break run-off remains pending for the remaining seat(s).';
                }
                $positionNarratives[] = $text;
                $winnersOnlyNarratives[] = $woText;
            } elseif ($pr['has_unresolved_tie']) {
                $tiedNames = [];
                foreach ($pr['rows'] as $r) {
                    if (($r['seat_status'] ?? '') === 'tied_cutoff') {
                        $tiedNames[] = (string)$r['name'];
                    }
                }
                $positionNarratives[] = sprintf(
                    'For %s (%s), no candidate could be declared elected yet due to a cutoff tie at %d vote%s between %s. A tie-break run-off is required to resolve the seat.',
                    $pr['title'],
                    $seatWord,
                    $pr['cutoff_tally'],
                    $pr['cutoff_tally'] === 1 ? '' : 's',
                    self::joinNaturalList($tiedNames)
                );
                $winnersOnlyNarratives[] = sprintf(
                    'For %s (%s), a cutoff tie requires a tie-break run-off before a winner can be declared.',
                    $pr['title'],
                    $seatWord
                );
            } else {
                $positionNarratives[] = sprintf(
                    'For %s (%s), %d candidate%s appeared on the ballot with no decisive winner recorded.',
                    $pr['title'],
                    $seatWord,
                    $candCount,
                    $candCount === 1 ? '' : 's'
                );
                $winnersOnlyNarratives[] = sprintf(
                    'For %s (%s), no decisive winner was recorded.',
                    $pr['title'],
                    $seatWord
                );
            }
        }

        $integrityPara = sprintf(
            'Electoral Integrity Attestation: All votes were cast using single-use HMAC-SHA256 voter access keys sealed inside exclusive atomic database transactions. Voter identity records remain physically decoupled from cast ballot selections in accordance with %s and %s, ensuring complete ballot secrecy and zero double-voting.',
            $tenant->governingRule,
            $tenant->privacyLawName ?: 'applicable data protection standards'
        );

        // Cryptographic provenance & mechanical invariant verification (#206, #210, #211)
        $board = $engine->getPublicBulletinBoard($tenant);
        $invariants = $engine->verifyElectionInvariants($tenant);
        $seal = $engine->getCertifiedCryptoSeal();
        $sealVerified = false;
        if (is_array($seal) && !empty($seal['canonical_message']) && !empty($seal['signature'])) {
            $sealVerified = $tenant->verifyDigestSignature(
                (string)$seal['canonical_message'],
                (string)$seal['signature'],
                (string)($seal['public_key'] ?? $tenant->signingPublicKey),
                (string)($seal['algorithm'] ?? $tenant->signingAlgorithm)
            );
        }
        $provenance = [
            'source_snapshot'     => ($pubSnap['ok'] && $pubSnap['polls_closed'] && $engine->getCertifiedQuorumSnapshot() !== null)
                ? 'certified_closure_snapshot'
                : 'live_read_snapshot',
            'merkle_root'         => (string)$board['merkle_root'],
            'chain_tip'           => (string)$board['chain_tip'],
            'runoff_merkle_root'  => (string)$board['runoff_merkle_root'],
            'ballots_in_ledger'   => (int)$board['ballots_count'],
            'invariants_verified' => !empty($invariants['ok']),
            'invariants_count'    => count($invariants['checks'] ?? []),
            'signature_algorithm' => (string)($seal['algorithm'] ?? $tenant->signingAlgorithm),
            'key_fingerprint'     => (string)($seal['key_fingerprint'] ?? $tenant->signingPublicKeyFingerprint()),
            'signing_public_key'  => (string)($seal['public_key'] ?? $tenant->signingPublicKey),
            'signature'           => (string)($seal['signature'] ?? ''),
            'signature_verified'  => $sealVerified,
            'signed_at'           => (string)($seal['signed_at'] ?? ''),
            'verify_url'          => $tenant->url('verify'),
        ];

        return [
            'meta' => [
                'org_name'            => $tenant->orgName,
                'registration_number' => $tenant->registrationNumber,
                'election_title'      => $tenant->electionTitle,
                'governing_rule'      => $tenant->governingRule,
                'election_mode'       => $tenant->electionMode,
                'election_mode_label' => $modeLabel,
                'polls_open_label'    => $tenant->electionDateLabel(),
                'polls_close_label'   => $tenant->hasScheduledClose() ? $tenant->pollsCloseLabel() : '',
                'voting_window_label' => $tenant->votingWindowSummaryLabel(),
                'polls_closed_label'  => $pollsClosedLabel,
                'generated_label'     => $tenant->formatTimestamp(time()),
                'is_published'        => $pubSnap['ok'] && $pubSnap['results_published'],
                'public_report_mode'  => $pubSnap['public_report_mode'],
                'polls_closed'        => $pubSnap['ok'] && $pubSnap['polls_closed'],
                'quorum_enabled'      => $tenant->quorumEnabled,
                'quorum_rule_label'   => $tenant->quorumRuleLabel,
                'quorum_satisfied'    => !empty($quorum['is_quorum_met']),
                'quorum_count'        => (int)$quorum['quorum_count'],
                'quorum_required'     => (int)$quorum['required_count'],
            ],
            'turnout' => [
                'total_voters'   => $totalVoters,
                'ballots_cast'   => $ballotsCast,
                'turnout_pct'    => (float)$results['turnout_pct'],
                'remaining'      => max(0, $totalVoters - $ballotsCast),
                'present_live'   => (int)($quorum['present_live_count'] ?? 0),
                'proxy_count'    => (int)($quorum['proxy_count'] ?? 0),
                'apology_count'  => (int)($quorum['apology_count'] ?? 0),
            ],
            'winners'      => $winners,
            'pending_ties' => $pendingTiePositions,
            'positions'    => $positionsReport,
            'provenance'   => $provenance,
            'narrative'    => [
                'overview'               => $overviewPara,
                'positions'              => $positionNarratives,
                'winners_only_positions' => $winnersOnlyNarratives,
                'integrity'              => $integrityPara,
            ],
        ];
    }

    /**
     * Assemble start-to-finish system operations & anonymized audit log data for the
     * Comprehensive System Operations & Audit Log PDF (strictly RO / Super-Admin only).
     *
     * @return array<string, mixed>
     */
    public static function buildOperationalAuditData(TenantConfig $tenant, VoteEngine $engine): array {
        $results = $engine->getResults();
        $quorum = $engine->getQuorumStats();
        $dispatch = $engine->getDispatchSummaryStats();
        $integrity = $engine->getBallotIntegrityStats();
        $runoffs = $engine->getAllRunoffRounds();
        $pubSnap = $engine->getPublicationSnapshot();
        $rawAudit = $engine->getAuditLogEntries(null);
        $rawDispatches = $engine->getAnonymizedDispatchEvents();

        $nomSummary = [
            'enabled'         => !empty($tenant->modules['nominations']),
            'total_entries'   => 0,
            'accepted'        => 0,
            'declined'        => 0,
            'pending'         => 0,
            'photos_ready'    => 0,
            'writeups_ready'  => 0,
            'last_processed'  => '',
        ];
        if (!empty($tenant->modules['nominations'])) {
            try {
                $nomEngine = new NominationEngine($tenant);
                $reg = $nomEngine->getCommitteeNominationsByPosition();
                $s = $reg['summary'] ?? [];
                $nomSummary['total_entries'] = (int)($s['total_entries'] ?? 0);
                $nomSummary['accepted'] = (int)($s['accepted_count'] ?? 0);
                $nomSummary['declined'] = (int)($s['declined_count'] ?? 0);
                $nomSummary['pending'] = (int)($s['pending_count'] ?? 0);
                $nomSummary['photos_ready'] = (int)($s['photos_ready_count'] ?? 0);
                $nomSummary['writeups_ready'] = (int)($s['writeups_ready_count'] ?? 0);
                $nomSummary['last_processed'] = $nomEngine->getLastProcessedAt();
            } catch (\Throwable $ignored) {
            }
        }

        $events = [];
        foreach ($rawAudit as $row) {
            $action = (string)($row['action'] ?? '');
            $detailsRaw = (string)($row['details'] ?? '');
            $decoded = json_decode($detailsRaw, true);
            $summary = self::summarizeAuditDetails($action, is_array($decoded) ? $decoded : []);
            $events[] = [
                'id'         => (int)($row['id'] ?? 0),
                'created_at' => (string)($row['created_at'] ?? ''),
                'action'     => $action,
                'summary'    => $summary,
                '_sort_src'  => 0,
            ];
        }
        // Merge anonymized dispatch_log events (zero voter PII/emails/codes) into the chronological ledger
        foreach ($rawDispatches as $dRow) {
            $st = strtoupper((string)($dRow['status'] ?? 'UNKNOWN'));
            $tr = (string)($dRow['transport'] ?? 'mail');
            $ch = strtoupper((string)($dRow['channel'] ?? 'email'));
            $events[] = [
                'id'         => (int)($dRow['id'] ?? 0),
                'created_at' => (string)($dRow['dispatched_at'] ?? ''),
                'action'     => 'DISPATCH_' . $st,
                'summary'    => sprintf('%s: %s (%s)', ucfirst(strtolower($ch)), strtolower($st), $tr),
                '_sort_src'  => 1,
            ];
        }
        usort($events, static function (array $a, array $b): int {
            $cmp = strcmp((string)$a['created_at'], (string)$b['created_at']);
            if ($cmp !== 0) {
                return $cmp;
            }
            $srcCmp = ((int)$a['_sort_src']) <=> ((int)$b['_sort_src']);
            return $srcCmp !== 0 ? $srcCmp : (((int)$a['id']) <=> ((int)$b['id']));
        });
        foreach ($events as &$ev) {
            unset($ev['_sort_src']);
        }
        unset($ev);

        $pollsClosedAtRaw = $engine->getPollsClosedAt();
        $pollsClosedLabel = $pollsClosedAtRaw !== ''
            ? (strtotime($pollsClosedAtRaw) !== false ? $tenant->formatTimestamp((int)strtotime($pollsClosedAtRaw)) : $pollsClosedAtRaw)
            : 'Open / Not Yet Closed';

        return [
            'meta' => [
                'org_name'            => $tenant->orgName,
                'tenant_id'           => $tenant->tenantId,
                'election_title'      => $tenant->electionTitle,
                'governing_rule'      => $tenant->governingRule,
                'privacy_law'         => $tenant->privacyLawName ?: 'Kenya Data Protection Act, 2019 (Sections 29 & 32)',
                'election_mode_label' => $tenant->isAgmMode() ? 'AGM Election' : 'Standalone Electronic Election',
                'created_at'          => $tenant->createdAt,
                'billing_status'      => $tenant->billingStatus,
                'design_status'       => $tenant->designStatus,
                'finalized_at'        => $tenant->designFinalizedAt,
                'finalized_by'        => $tenant->designFinalizedBy,
                'edit_deadline_label' => $tenant->editDeadlineLabel(),
                'polls_open_label'    => $tenant->electionDateLabel(),
                'polls_close_label'   => $tenant->hasScheduledClose() ? $tenant->pollsCloseLabel() : 'Manual RO Closure',
                'voting_window_label' => $tenant->votingWindowSummaryLabel() ?: 'Manual RO Closure',
                'polls_closed_label'  => $pollsClosedLabel,
                'public_report_mode'  => $pubSnap['public_report_mode'],
                'is_published'        => $pubSnap['ok'] && $pubSnap['results_published'],
                'generated_label'     => $tenant->formatTimestamp(time()),
                'app_version'         => defined('EE_APP_VERSION') ? EE_APP_VERSION : '0.10.0',
            ],
            'turnout' => [
                'total_voters'     => (int)$results['total_voters'],
                'ballots_cast'     => (int)$results['ballots_cast'],
                'turnout_pct'      => (float)$results['turnout_pct'],
                'quorum_enabled'   => $tenant->quorumEnabled,
                'quorum_count'     => (int)$quorum['quorum_count'],
                'quorum_required'  => (int)$quorum['required_count'],
                'quorum_satisfied' => !empty($quorum['is_quorum_met']),
            ],
            'nominations' => $nomSummary,
            'dispatch'    => $dispatch,
            'integrity'   => [
                'distinct_ballots'    => $integrity['distinct_ballots'],
                'total_vote_rows'     => $integrity['total_vote_rows'],
                'distinct_cast_dates' => $integrity['distinct_cast_dates'],
                'runoff_rounds_count' => count($runoffs),
                'positions_count'     => count($tenant->positions),
                'candidates_count'    => count($tenant->getAllCandidates()),
            ],
            'events' => $events,
        ];
    }

    /**
     * Produce a privacy-safe, concise operational summary for each audit_log JSON payload.
     *
     * @param array<string, mixed> $d
     */
    private static function summarizeAuditDetails(string $action, array $d): string {
        if (empty($d)) {
            return 'Recorded';
        }
        $safePairs = [];
        $allowedKeys = [
            'ballot_id', 'selections_count', 'is_simulation', 'polls_closed',
            'results_published', 'public_report_mode', 'actor', 'finalized_by',
            'reset_test_data', 'populated_positions', 'populated_candidates',
            'photos_attached', 'writeups_attached', 'cleared_nominations',
            'cleared_decisions', 'cleared_bios', 'cleared_candidates', 'deleted_photos',
            'files_inspected', 'matched_photos', 'matched_writeups', 'open',
            'position_id', 'status', 'round_number', 'source', 'submitted_count',
        ];
        foreach ($allowedKeys as $k) {
            if (!array_key_exists($k, $d)) {
                continue;
            }
            $v = $d[$k];
            if (is_bool($v)) {
                $v = $v ? 'yes' : 'no';
            } elseif (is_array($v)) {
                $v = (string)count($v);
            }
            $safePairs[] = str_replace('_', ' ', $k) . '=' . trim((string)$v);
        }
        if (empty($safePairs)) {
            return ucwords(strtolower(str_replace('_', ' ', $action)));
        }
        return implode(', ', $safePairs);
    }

    /**
     * @param array<int, string> $items
     */
    private static function joinNaturalList(array $items): string {
        $n = count($items);
        if ($n === 0) {
            return '';
        }
        if ($n === 1) {
            return $items[0];
        }
        if ($n === 2) {
            return $items[0] . ' and ' . $items[1];
        }
        $last = array_pop($items);
        return implode(', ', $items) . ', and ' . $last;
    }
}
