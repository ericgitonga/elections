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
    public static function buildReportData(TenantConfig $tenant, VoteEngine $engine): array {
        $results = $engine->getResults();
        $quorum = $engine->getQuorumStats();
        $allRunoffs = $engine->getAllRunoffRounds();
        $pollsClosedAtRaw = $engine->getPollsClosedAt();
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
            $qSatisfied = !empty($quorum['quorum_satisfied']);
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

                // Mention runners-up concisely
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
                }
                $positionNarratives[] = $text;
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
            } else {
                $positionNarratives[] = sprintf(
                    'For %s (%s), %d candidate%s appeared on the ballot with no decisive winner recorded.',
                    $pr['title'],
                    $seatWord,
                    $candCount,
                    $candCount === 1 ? '' : 's'
                );
            }
        }

        $integrityPara = sprintf(
            'Electoral Integrity Attestation: All votes were cast using single-use HMAC-SHA256 voter access keys sealed inside exclusive atomic database transactions. Voter identity records remain physically decoupled from cast ballot selections in accordance with %s and %s, ensuring complete ballot secrecy and zero double-voting.',
            $tenant->governingRule,
            $tenant->privacyLawName ?: 'applicable data protection standards'
        );

        return [
            'meta' => [
                'org_name'            => $tenant->orgName,
                'registration_number' => $tenant->registrationNumber,
                'election_title'      => $tenant->electionTitle,
                'governing_rule'      => $tenant->governingRule,
                'election_mode'       => $tenant->electionMode,
                'election_mode_label' => $modeLabel,
                'polls_open_label'    => $tenant->electionDateLabel(),
                'polls_closed_label'  => $pollsClosedLabel,
                'generated_label'     => $tenant->formatTimestamp(time()),
                'is_published'        => $engine->isResultsPublished(),
                'polls_closed'        => $engine->isPollsFormallyClosed(),
                'quorum_enabled'      => $tenant->quorumEnabled,
                'quorum_rule_label'   => $tenant->quorumRuleLabel,
                'quorum_satisfied'    => !empty($quorum['quorum_satisfied']),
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
            'narrative'    => [
                'overview'  => $overviewPara,
                'positions' => $positionNarratives,
                'integrity' => $integrityPara,
            ],
        ];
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
