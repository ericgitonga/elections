<?php
namespace ElectionEngine;

use InvalidArgumentException;
use DateTimeImmutable;
use DateTimeZone;

/**
 * Immutable validated configuration model for a single election organization (tenant).
 */
class TenantConfig {
    public const RESERVED_SLUGS = [
        'demo', 'demo-reset', 'setup', 'admin', 'api', 'assets', 'src', 'data',
        'tenants', 'fixtures', 'tests', 'scripts', 'practice', 'test_poll',
        'index', 'submit', 'receipt', 'results', 'report', 'telemetry',
        'nominees', 'nominate', 'nominations', 'register', 'jd', 'safeguards', 'guide', 'info', 'media', 'health',
        'privacy', 'verify', 'scrutineer',
    ];

    public const MAX_POSITIONS = 30;
    public const MAX_SEATS_PER_POSITION = 50;
    public const MAX_TOTAL_SELECTIONS = 150;

    public string $tenantId;
    public string $instanceId;
    public bool $isDemo;
    public string $baseUrlPath;
    public string $createdAt;

    // Billing / Activation Lifecycle ('demo' | 'sandbox' | 'pending_verification' | 'active')
    public string $billingStatus;
    public ?int $ownerUserId;
    public string $ownerEmail;
    public string $paymentReference;
    public string $paymentVerifiedAt;
    public int $approvedPaymentId;

    // Portal Design Review & Constitutional Freeze Lifecycle ('demo' | 'review' | 'finalized')
    public string $designStatus;
    public string $designFinalizedAt;
    public string $designFinalizedBy;
    public string $editDeadlineAt;
    public ?int $editDeadlineTimestamp;
    public string $editDeadlineNote;

    // Organization identity & branding
    public string $orgName;
    public string $shortCode;
    public string $tagline;
    public string $electionTitle;
    public string $logoUrl;
    public string $crestIcon;
    public string $primaryColor;
    public string $accentColor;
    public string $timezone;
    public string $timezoneAbbr;
    public string $contactLabel;
    public string $contactEmail;
    public string $registrationNumber;
    public string $governingRule;
    public string $governingDocumentUrl;
    public string $governingDocumentName;
    public string $privacyLawName;
    public array $footerLinks;

    // Schedule & poll controls
    public string $pollsOpenAt;
    public int $pollsOpenTimestamp;
    public string $pollsCloseAt;
    public ?int $pollsCloseTimestamp;
    public int $votingWindowHours;
    public int $tallyRevealDelaySeconds;
    public int $tallyRevealTimestamp;
    public string $pollsStatusOverride;

    // Governance & quorum
    public const ELECTION_MODES = ['agm', 'standalone'];
    public const PUBLIC_REPORT_MODES = ['winners_only', 'full_tally'];

    public string $electionMode;
    public bool $quorumEnabled;
    public int $quorumNumerator;
    public int $quorumDenominator;
    public float $quorumThresholdPercent;
    public string $quorumRuleLabel;
    public bool $allowEarlyVoting;
    public bool $enableRunoffs;
    public bool $allowSelfNomination;
    public string $publicReportMode;
    public ?array $verifiedMeetingQuorum;
    public int $maxProxiesPerHolder;
    public int $piiRetentionDays;
    public bool $controllerAdultEligibilityConfirmed = false;

    // Feature modules
    public array $modules;

    // Ballot structure: array of positions, each with id, title, description, seats, configuredSeats, minSelections, maxSelections, configuredMaxSelections, candidates[]
    public array $positions;
    /** @var array<string, array<int, string>> Positions with duplicate legacy candidate display names */
    public array $ambiguousPositions = [];

    // Optional supporting content (JD / role profile, public register metadata & voter education guide)
    public array $roleProfile;
    public array $publicRegisterMeta;
    public array $voterGuide;

    // Per-tenant cryptographic secrets & storage
    public string $appSecret;
    public string $registrarPinHash;
    public string $registrarPinPlain;
    public string $scrutineerPinHash;
    public string $scrutineerPinPlain;
    public string $signingPublicKey;
    public string $signingSecretKey;
    public string $signingAlgorithm;
    public string $testVoterToken;
    public string $dbType;
    public string $sqlitePath;
    public array $mysqlConfig;
    public string $tenantDir;
    public array $demoVotersSeed;

    public static function isValidSlug(string $slug, bool $allowDemo = false): bool {
        if ($allowDemo && $slug === 'demo') {
            return true;
        }
        if (!preg_match('/^[a-z0-9][a-z0-9-]{1,48}[a-z0-9]$/', $slug)) {
            return false;
        }
        return !in_array($slug, self::RESERVED_SLUGS, true);
    }

    public static function sanitizeShortCode(string $raw, string $fallback = 'VOTE'): string {
        $clean = strtoupper(preg_replace('/[^A-Za-z0-9]/', '', trim($raw)));
        if (strlen($clean) < 2) {
            return $fallback;
        }
        return substr($clean, 0, 8);
    }

    public static function sanitizeHexColor(?string $hex, string $fallback): string {
        $hex = trim((string)$hex);
        if (preg_match('/^#[0-9a-fA-F]{6}$/', $hex)) {
            return strtolower($hex);
        }
        return $fallback;
    }

    public static function adjustHexLuminance(string $hex, float $factor): string {
        $hex = ltrim(self::sanitizeHexColor($hex, '#1a2b4c'), '#');
        $r = hexdec(substr($hex, 0, 2));
        $g = hexdec(substr($hex, 2, 2));
        $b = hexdec(substr($hex, 4, 2));

        if ($factor < 0) {
            $scale = 1.0 + max(-1.0, $factor);
            $r = (int)round($r * $scale);
            $g = (int)round($g * $scale);
            $b = (int)round($b * $scale);
        } else {
            $t = min(1.0, $factor);
            $r = (int)round($r + (255 - $r) * $t);
            $g = (int)round($g + (255 - $g) * $t);
            $b = (int)round($b + (255 - $b) * $t);
        }

        return sprintf('#%02x%02x%02x', max(0, min(255, $r)), max(0, min(255, $g)), max(0, min(255, $b)));
    }

    /**
     * Sanitize fallback crest icon to safe plain text / Unicode glyph (never raw HTML markup).
     */
    public static function sanitizeCrestIcon(?string $raw, string $fallback = "\u{2696}"): string {
        $text = trim((string)$raw);
        if ($text === '') {
            return $fallback;
        }
        $decoded = html_entity_decode($text, ENT_QUOTES | ENT_HTML5, 'UTF-8');
        $clean = strip_tags($decoded);
        $clean = preg_replace('/[\x00-\x1F\x7F<>]+/u', '', $clean) ?? '';
        $clean = trim($clean);
        if ($clean === '') {
            return $fallback;
        }
        return mb_substr($clean, 0, 8, 'UTF-8');
    }

    /**
     * Strictly parse an ISO-8601 schedule timestamp (YYYY-MM-DD[T ]HH:MM[:SS][offset]).
     * Rejects relative expressions, impossible calendar dates (e.g. Feb 30), and nonexistent
     * DST local times; interprets offset-free timestamps strictly in the tenant's DateTimeZone.
     */
    public static function parseScheduleTimestamp(string $raw, DateTimeZone $tz): ?int {
        $raw = trim($raw);
        if ($raw === '') {
            return null;
        }
        $pattern = '/^(\d{4})-(\d{2})-(\d{2})[T ](\d{2}):(\d{2})(?::(\d{2})(?:\.\d{1,6})?)?(?:([Zz])|([+-])(\d{2}):?(\d{2}))?$/';
        if (!preg_match($pattern, $raw, $m)) {
            return null;
        }
        $year = (int)$m[1];
        $month = (int)$m[2];
        $day = (int)$m[3];
        $hour = (int)$m[4];
        $minute = (int)$m[5];
        $second = ($m[6] ?? '') !== '' ? (int)$m[6] : 0;

        if (!checkdate($month, $day, $year)) {
            return null;
        }
        if ($hour < 0 || $hour > 23 || $minute < 0 || $minute > 59 || $second < 0 || $second > 59) {
            return null;
        }
        $hasOffset = (($m[7] ?? '') !== '' || ($m[8] ?? '') !== '');
        if (($m[8] ?? '') !== '') {
            $offH = (int)($m[9] ?? 0);
            $offM = (int)($m[10] ?? 0);
            if ($offH > 14 || $offM > 59 || ($offH === 14 && $offM > 0)) {
                return null;
            }
        }

        try {
            $dt = $hasOffset
                ? new DateTimeImmutable($raw)
                : new DateTimeImmutable(sprintf('%04d-%02d-%02d %02d:%02d:%02d', $year, $month, $day, $hour, $minute, $second), $tz);
            $errs = DateTimeImmutable::getLastErrors();
            if (is_array($errs) && (($errs['warning_count'] ?? 0) > 0 || ($errs['error_count'] ?? 0) > 0)) {
                return null;
            }
            // Reject nonexistent local times (e.g. DST spring-forward gap) where PHP shifted the wall clock
            if (!$hasOffset) {
                $expectedWall = sprintf('%04d-%02d-%02d %02d:%02d:%02d', $year, $month, $day, $hour, $minute, $second);
                if ($dt->format('Y-m-d H:i:s') !== $expectedWall) {
                    return null;
                }
            }
            return $dt->getTimestamp();
        } catch (\Throwable $e) {
            return null;
        }
    }

    /**
     * Generate a guaranteed-unique normalized position ID within an election slate.
     *
     * @param array<string, bool> $seen
     */
    public static function canonicalizePositionId(string $rawId, int $index, array &$seen, bool $preserveLegacyNumeric = false): string {
        $base = strtolower((string)preg_replace('/[^a-z0-9_]+/i', '_', trim($rawId)));
        $base = trim($base, '_') ?: ('pos_' . ($index + 1));
        // Prevent purely numeric position IDs on new/mutated slates so PHP array keys never coerce them to integers,
        // while preserving persisted legacy numeric IDs on disk loads so historical votes stay attached.
        if (!$preserveLegacyNumeric && ctype_digit($base)) {
            $base = 'pos_' . $base;
        }
        $candidate = $base;
        $suffix = $index + 1;
        while (isset($seen[$candidate])) {
            $candidate = $base . '_' . $suffix;
            $suffix++;
        }
        $seen[$candidate] = true;
        return $candidate;
    }

    /**
     * Write-time helper: deterministically disambiguate duplicate display names within a position's
     * nominated candidates so ballot selections and tallies never merge two distinct nominees.
     *
     * @param array<int, array<string, mixed>> $candidates
     * @return array<int, array<string, mixed>>
     */
    public static function disambiguateCandidateNames(array $candidates): array {
        $seen = [];
        $out = [];
        foreach ($candidates as $cand) {
            if (!is_array($cand)) {
                continue;
            }
            $name = trim((string)($cand['name'] ?? ''));
            if ($name === '') {
                continue;
            }
            $subtitle = trim((string)($cand['subtitle'] ?? ''));
            $norm = mb_strtolower($name, 'UTF-8');
            if (isset($seen[$norm])) {
                if ($subtitle !== '' && !isset($seen[mb_strtolower($name . ' (' . $subtitle . ')', 'UTF-8')])) {
                    $name = $name . ' (' . $subtitle . ')';
                } else {
                    $n = 2;
                    while (isset($seen[mb_strtolower($name . ' (#' . $n . ')', 'UTF-8')])) {
                        $n++;
                    }
                    $name = $name . ' (#' . $n . ')';
                }
                $norm = mb_strtolower($name, 'UTF-8');
            }
            $seen[$norm] = true;
            $cand['name'] = $name;
            $out[] = $cand;
        }
        return $out;
    }

    /**
     * Write-time guard: reject duplicate candidate display names within the same position
     * so tallies (grouped by candidate_name) can never silently merge two distinct candidates.
     *
     * @param array<int, array<string, mixed>> $candidates
     */
    public static function assertUniqueCandidateNames(array $candidates, string $positionTitle): void {
        $seen = [];
        foreach ($candidates as $cand) {
            if (!is_array($cand)) {
                continue;
            }
            $name = trim((string)($cand['name'] ?? ''));
            if ($name === '') {
                continue;
            }
            $norm = mb_strtolower($name, 'UTF-8');
            if (isset($seen[$norm])) {
                throw new InvalidArgumentException("Duplicate candidate name '{$name}' in position '{$positionTitle}'. Give each candidate a distinct display name.");
            }
            $seen[$norm] = true;
        }
    }

    public function hasAmbiguousCandidateNames(): bool {
        return !empty($this->ambiguousPositions);
    }

    public function sessionKey(): string {
        return $this->tenantId . ':' . $this->instanceId;
    }

    public static function fromArray(array $data, array $secrets = [], string $tenantDir = '', string $baseUrlPath = '', bool $allowLegacyCompat = false): self {
        $cfg = new self();
        $slug = strtolower(trim((string)($data['tenantId'] ?? 'demo')));
        $isDemo = !empty($data['isDemo']) || $slug === 'demo';
        if (!self::isValidSlug($slug, $isDemo)) {
            throw new InvalidArgumentException("Invalid tenant identifier: '{$slug}'.");
        }

        $cfg->tenantId = $slug;
        $cfg->isDemo = $isDemo;
        $rawInstanceId = trim((string)($data['instanceId'] ?? ''));
        if ($rawInstanceId !== '' && preg_match('/^[a-zA-Z0-9_-]{4,64}$/', $rawInstanceId)) {
            $cfg->instanceId = $rawInstanceId;
        } elseif ($isDemo) {
            $cfg->instanceId = 'demo';
        } elseif (!empty($secrets['APP_SECRET']) && is_string($secrets['APP_SECRET'])) {
            $cfg->instanceId = substr(hash('sha256', 'inst:' . $slug . ':' . $secrets['APP_SECRET']), 0, 24);
        } else {
            $cfg->instanceId = 'legacy_' . substr(hash('sha256', $slug . '|' . (string)($data['createdAt'] ?? '')), 0, 16);
        }
        $cfg->baseUrlPath = rtrim($baseUrlPath, '/');
        $cfg->tenantDir = $tenantDir !== '' ? rtrim($tenantDir, '/') : (EE_TENANTS_DIR . '/' . $slug);

        $rawCreatedAt = trim((string)($data['createdAt'] ?? ''));
        if ($rawCreatedAt !== '' && strtotime($rawCreatedAt) !== false) {
            $cfg->createdAt = $rawCreatedAt;
        } elseif (!$isDemo && is_file($cfg->tenantDir . '/config.json')) {
            $mtime = @filemtime($cfg->tenantDir . '/config.json');
            $cfg->createdAt = $mtime ? date('c', $mtime) : '';
        } else {
            $cfg->createdAt = '';
        }

        // Billing & ownership state (backward compatible: legacy non-demo configs without billing block default to 'active')
        $billing = is_array($data['billing'] ?? null) ? $data['billing'] : [];
        if ($isDemo) {
            $cfg->billingStatus = 'demo';
        } else {
            $rawStatus = strtolower(trim((string)($billing['status'] ?? 'active')));
            $cfg->billingStatus = in_array($rawStatus, ['sandbox', 'pending_verification', 'active'], true) ? $rawStatus : 'sandbox';
        }
        $cfg->ownerUserId = isset($billing['ownerUserId']) && $billing['ownerUserId'] !== null && $billing['ownerUserId'] !== '' ? (int)$billing['ownerUserId'] : null;
        $cfg->ownerEmail = trim((string)($billing['ownerEmail'] ?? ''));
        $cfg->paymentReference = trim((string)($billing['paymentReference'] ?? ''));
        $cfg->paymentVerifiedAt = trim((string)($billing['verifiedAt'] ?? ''));
        $cfg->approvedPaymentId = isset($billing['approvedPaymentId']) && is_numeric($billing['approvedPaymentId']) ? max(0, (int)$billing['approvedPaymentId']) : 0;

        $gov = is_array($data['governance'] ?? null) ? $data['governance'] : [];
        $rawMode = strtolower(trim((string)($gov['electionMode'] ?? 'agm')));
        $cfg->electionMode = in_array($rawMode, self::ELECTION_MODES, true) ? $rawMode : 'agm';

        $org = is_array($data['organization'] ?? null) ? $data['organization'] : [];
        $cfg->orgName = trim((string)($org['name'] ?? 'Societies Elections Demo')) ?: 'Societies Elections Demo';
        $cfg->shortCode = self::sanitizeShortCode((string)($org['shortCode'] ?? ($isDemo ? 'DEMO' : 'VOTE')), $isDemo ? 'DEMO' : 'VOTE');
        $defaultTagline = $cfg->electionMode === 'standalone' ? 'Official Electronic Voting Portal' : 'Annual General Meeting & Elections';
        $cfg->tagline = trim((string)($org['tagline'] ?? $defaultTagline)) ?: $defaultTagline;
        $cfg->electionTitle = trim((string)($org['electionTitle'] ?? 'Executive & Committee Elections')) ?: 'Executive & Committee Elections';
        $cfg->logoUrl = trim((string)($org['logoUrl'] ?? ''));
        $cfg->crestIcon = self::sanitizeCrestIcon($org['crestIcon'] ?? null);
        $cfg->primaryColor = self::sanitizeHexColor($org['primaryColor'] ?? null, '#1a2b4c');
        $cfg->accentColor = self::sanitizeHexColor($org['accentColor'] ?? null, '#c59b27');

        $tzName = trim((string)($org['timezone'] ?? 'Africa/Nairobi'));
        try {
            $tzObj = new DateTimeZone($tzName);
        } catch (\Throwable $e) {
            $tzName = 'Africa/Nairobi';
            $tzObj = new DateTimeZone($tzName);
        }
        $cfg->timezone = $tzName;
        $nowInTz = new DateTimeImmutable('now', $tzObj);
        $cfg->timezoneAbbr = trim((string)($org['timezoneAbbr'] ?? '')) ?: $nowInTz->format('T');

        $cfg->contactLabel = trim((string)($org['contactLabel'] ?? 'the Secretariat or Returning Officer')) ?: 'the Secretariat or Returning Officer';
        $cfg->contactEmail = trim((string)($org['contactEmail'] ?? ''));
        $cfg->registrationNumber = trim((string)($org['registrationNumber'] ?? ''));
        $cfg->governingRule = trim((string)($org['governingRule'] ?? 'Society Constitution & Election Bylaws')) ?: 'Society Constitution & Election Bylaws';
        $rawGovDocUrl = trim((string)($org['governingDocumentUrl'] ?? ''));
        if ($rawGovDocUrl !== '' && preg_match('#^/' . preg_quote($slug, '#') . '/media/[a-zA-Z0-9_-]+\.(pdf|docx|txt)$#i', $rawGovDocUrl)) {
            $cfg->governingDocumentUrl = $rawGovDocUrl;
        } else {
            $cfg->governingDocumentUrl = '';
        }
        $rawGovDocName = preg_replace('/[\x00-\x1F\x7F]+/', '', trim((string)($org['governingDocumentName'] ?? '')));
        $cfg->governingDocumentName = $cfg->governingDocumentUrl !== ''
            ? (mb_substr($rawGovDocName !== '' ? $rawGovDocName : basename($cfg->governingDocumentUrl), 0, 120))
            : '';
        $cfg->privacyLawName = trim((string)($org['privacyLawName'] ?? 'Kenya Data Protection Act, 2019 (Sections 29 & 32)'));
        $cfg->footerLinks = is_array($org['footerLinks'] ?? null) ? $org['footerLinks'] : [];

        // Schedule (fail closed on malformed timestamps; parse offset-free timestamps in tenant timezone)
        $sched = is_array($data['schedule'] ?? null) ? $data['schedule'] : [];
        $defaultOpen = $isDemo
            ? (new DateTimeImmutable('@' . (time() - 3600)))->setTimezone($tzObj)->format('c')
            : (new DateTimeImmutable('@' . (time() + 86400)))->setTimezone($tzObj)->format('c');
        $rawOpen = trim((string)($sched['pollsOpenAt'] ?? $defaultOpen));
        $parsedOpen = self::parseScheduleTimestamp($rawOpen, $tzObj);
        $minValidTs = strtotime('2024-01-01T00:00:00Z');
        if ($parsedOpen === null || $parsedOpen < $minValidTs) {
            // Fail closed to far future on malformed schedule for non-demo tenants
            $parsedOpen = $isDemo ? (time() - 3600) : (time() + 86400 * 30);
            $rawOpen = (new DateTimeImmutable('@' . $parsedOpen))->setTimezone($tzObj)->format('c');
        } else {
            $rawOpen = (new DateTimeImmutable('@' . $parsedOpen))->setTimezone($tzObj)->format('c');
        }
        $cfg->pollsOpenAt = $rawOpen;
        $cfg->pollsOpenTimestamp = $parsedOpen;

        $rawClose = trim((string)($sched['pollsCloseAt'] ?? ''));
        $rawWinHrs = isset($sched['votingWindowHours']) ? max(0, min(720, (int)$sched['votingWindowHours'])) : 0;
        if ($rawClose !== '') {
            $parsedClose = self::parseScheduleTimestamp($rawClose, $tzObj);
            if ($parsedClose === null || $parsedClose <= $cfg->pollsOpenTimestamp) {
                throw new InvalidArgumentException('Configured polls closing time is invalid or not after the opening time.');
            }
            $cfg->pollsCloseAt = (new DateTimeImmutable('@' . $parsedClose))->setTimezone($tzObj)->format('c');
            $cfg->pollsCloseTimestamp = $parsedClose;
            $cfg->votingWindowHours = $rawWinHrs > 0
                ? $rawWinHrs
                : max(1, (int)round(($parsedClose - $cfg->pollsOpenTimestamp) / 3600));
        } elseif ($rawWinHrs > 0) {
            $cfg->pollsCloseTimestamp = $cfg->pollsOpenTimestamp + ($rawWinHrs * 3600);
            $cfg->pollsCloseAt = (new DateTimeImmutable('@' . $cfg->pollsCloseTimestamp))->setTimezone($tzObj)->format('c');
            $cfg->votingWindowHours = $rawWinHrs;
        } else {
            $cfg->pollsCloseAt = '';
            $cfg->pollsCloseTimestamp = null;
            $cfg->votingWindowHours = 0;
        }

        $delaySec = isset($sched['tallyRevealDelaySeconds']) ? max(0, (int)$sched['tallyRevealDelaySeconds']) : ($isDemo ? 0 : 1800);
        $cfg->tallyRevealDelaySeconds = $delaySec;
        $cfg->tallyRevealTimestamp = $cfg->pollsOpenTimestamp + $delaySec;
        $cfg->pollsStatusOverride = trim((string)($sched['statusOverride'] ?? ''));

        // Portal Design Review & Constitutional Modification Deadline
        $design = is_array($data['design'] ?? null) ? $data['design'] : [];
        if ($isDemo) {
            $cfg->designStatus = 'demo';
            $cfg->designFinalizedAt = '';
            $cfg->designFinalizedBy = '';
            $cfg->editDeadlineAt = '';
            $cfg->editDeadlineTimestamp = null;
            $cfg->editDeadlineNote = '';
        } else {
            $rawDesignStatus = strtolower(trim((string)($design['status'] ?? 'review')));
            $cfg->designStatus = in_array($rawDesignStatus, ['review', 'finalized'], true) ? $rawDesignStatus : 'review';
            $cfg->designFinalizedAt = trim((string)($design['finalizedAt'] ?? ''));
            $cfg->designFinalizedBy = mb_substr(trim((string)($design['finalizedBy'] ?? '')), 0, 120);
            $rawDeadline = trim((string)($design['editDeadlineAt'] ?? ''));
            $parsedDeadline = $rawDeadline !== '' ? self::parseScheduleTimestamp($rawDeadline, $tzObj) : null;
            if ($parsedDeadline !== null && $parsedDeadline >= $minValidTs) {
                $cfg->editDeadlineAt = (new DateTimeImmutable('@' . $parsedDeadline))->setTimezone($tzObj)->format('c');
                $cfg->editDeadlineTimestamp = $parsedDeadline;
            } else {
                $cfg->editDeadlineAt = '';
                $cfg->editDeadlineTimestamp = null;
            }
            $cfg->editDeadlineNote = mb_substr(trim((string)($design['editDeadlineNote'] ?? '')), 0, 220);
        }

        // Governance
        $cfg->quorumEnabled = array_key_exists('quorumEnabled', $gov) ? (bool)$gov['quorumEnabled'] : true;
        $num = max(1, (int)($gov['quorumNumerator'] ?? 2));
        $den = max(1, (int)($gov['quorumDenominator'] ?? 3));
        if ($num > $den) {
            $num = 1;
            $den = 2;
        }
        $cfg->quorumNumerator = $num;
        $cfg->quorumDenominator = $den;
        $cfg->quorumThresholdPercent = round(($num / $den) * 100, 1);
        $defaultQuorumLabel = $cfg->electionMode === 'standalone'
            ? sprintf('%d/%d minimum voter turnout', $num, $den)
            : sprintf('%d/%d of registered voting members', $num, $den);
        $cfg->quorumRuleLabel = trim((string)($gov['quorumRuleLabel'] ?? $defaultQuorumLabel));
        $cfg->allowEarlyVoting = array_key_exists('allowEarlyVoting', $gov) ? (bool)$gov['allowEarlyVoting'] : ($cfg->electionMode === 'agm');
        $cfg->enableRunoffs = array_key_exists('enableRunoffs', $gov) ? (bool)$gov['enableRunoffs'] : true;
        $cfg->allowSelfNomination = array_key_exists('allowSelfNomination', $gov) ? (bool)$gov['allowSelfNomination'] : true;
        $rawPubMode = strtolower(trim((string)($gov['publicReportMode'] ?? 'full_tally')));
        $cfg->publicReportMode = in_array($rawPubMode, self::PUBLIC_REPORT_MODES, true) ? $rawPubMode : 'full_tally';
        $cfg->verifiedMeetingQuorum = ($cfg->electionMode === 'agm' && is_array($gov['verifiedMeetingQuorum'] ?? null)) ? $gov['verifiedMeetingQuorum'] : null;
        $cfg->maxProxiesPerHolder = array_key_exists('maxProxiesPerHolder', $gov)
            ? max(0, min(50, (int)$gov['maxProxiesPerHolder']))
            : 3;
        $cfg->piiRetentionDays = array_key_exists('piiRetentionDays', $gov)
            ? max(1, min(3650, (int)$gov['piiRetentionDays']))
            : 30;
        $cfg->controllerAdultEligibilityConfirmed = !empty($gov['controllerAdultEligibilityConfirmed']);

        // Modules (fail-closed privacy default for public register when omitted — #230 M-08)
        $mods = is_array($data['modules'] ?? null) ? $data['modules'] : [];
        $cfg->modules = [
            'nominees'    => array_key_exists('nominees', $mods) ? (bool)$mods['nominees'] : true,
            'nominations' => array_key_exists('nominations', $mods) ? (bool)$mods['nominations'] : true,
            'register'    => array_key_exists('register', $mods) ? (bool)$mods['register'] : false,
            'jd'          => array_key_exists('jd', $mods) ? (bool)$mods['jd'] : false,
            'safeguards'  => array_key_exists('safeguards', $mods) ? (bool)$mods['safeguards'] : true,
            'guide'       => array_key_exists('guide', $mods) ? (bool)$mods['guide'] : true,
            'practice'    => array_key_exists('practice', $mods) ? (bool)$mods['practice'] : true,
        ];

        // Positions & Candidates
        $rawPositions = is_array($data['positions'] ?? null) ? $data['positions'] : [];
        if (empty($rawPositions)) {
            throw new InvalidArgumentException('Election configuration must define at least one position.');
        }
        $normalizedPositions = [];
        $seenPosIds = [];
        foreach ($rawPositions as $idx => $pos) {
            if (!is_array($pos)) {
                continue;
            }
            if (count($normalizedPositions) >= self::MAX_POSITIONS) {
                break;
            }
            $posTitle = trim((string)($pos['title'] ?? ''));
            if ($posTitle === '') {
                continue;
            }
            $posId = self::canonicalizePositionId((string)($pos['id'] ?? $posTitle), (int)$idx, $seenPosIds, $allowLegacyCompat);

            $rawCands = is_array($pos['candidates'] ?? null) ? $pos['candidates'] : [];
            $cands = [];
            $seenCandIds = [];
            $seenCandKeys = [];
            $seenNameCounts = [];
            foreach ($rawCands as $cIdx => $cand) {
                if (!is_array($cand)) {
                    continue;
                }
                $cName = trim((string)($cand['name'] ?? ''));
                if ($cName === '') {
                    continue;
                }
                $explicitId = trim((string)($cand['id'] ?? ''));
                $voterId = isset($cand['voter_id']) && is_numeric($cand['voter_id']) ? (int)$cand['voter_id'] : 0;
                $voterHash = trim((string)($cand['voter_token_hash'] ?? ''));
                // Preserve exact stored display names on load so historical votes in `votes` are never orphaned;
                // never collapse two differently named candidates whose explicit IDs collide (case-insensitively).
                if ($voterId > 0) {
                    $dedupKey = 'v:' . $voterId;
                } elseif ($voterHash !== '') {
                    $dedupKey = 'vh:' . strtolower($voterHash);
                } elseif ($explicitId !== '') {
                    $dedupKey = 'idname:' . strtolower($explicitId) . '|' . $cName;
                } else {
                    $dedupKey = 'name:' . $cName;
                }
                if (isset($seenCandKeys[$dedupKey])) {
                    continue;
                }
                $seenCandKeys[$dedupKey] = true;
                $cId = $explicitId !== '' ? $explicitId : ($voterId > 0 ? ($posId . '_voter_' . $voterId) : ($posId . '_cand_' . ($cIdx + 1)));
                $cIdSuffix = 2;
                $baseCId = $cId;
                while (isset($seenCandIds[strtolower($cId)])) {
                    $cId = $baseCId . '_' . $cIdSuffix;
                    $cIdSuffix++;
                }
                $seenCandIds[strtolower($cId)] = true;
                $normNameKey = mb_strtolower($cName, 'UTF-8');
                $seenNameCounts[$normNameKey] = ($seenNameCounts[$normNameKey] ?? 0) + 1;
                if ($seenNameCounts[$normNameKey] > 1) {
                    $cfg->ambiguousPositions[$posId][$normNameKey] = $cName;
                }
                $manifestoRaw = $cand['manifesto'] ?? ($cand['statements'] ?? []);
                if (is_string($manifestoRaw)) {
                    $paragraphs = array_values(array_filter(array_map('trim', preg_split('/\R{2,}/', $manifestoRaw) ?: [])));
                } elseif (is_array($manifestoRaw)) {
                    $paragraphs = array_values(array_filter(array_map(static fn($p) => trim((string)$p), $manifestoRaw)));
                } else {
                    $paragraphs = [];
                }
                $entry = [
                    'id'         => $cId,
                    'name'       => $cName,
                    'photo'      => trim((string)($cand['photoUrl'] ?? ($cand['photo'] ?? ''))),
                    'subtitle'   => trim((string)($cand['subtitle'] ?? '')),
                    'statements' => $paragraphs,
                ];
                if ($voterId > 0) {
                    $entry['voter_id'] = $voterId;
                }
                if ($voterHash !== '') {
                    $entry['voter_token_hash'] = strtolower($voterHash);
                }
                $cands[] = $entry;
            }

            $rawSeats = max(1, min(self::MAX_SEATS_PER_POSITION, (int)($pos['seats'] ?? 1)));
            $rawMax = max(1, min(self::MAX_SEATS_PER_POSITION, (int)($pos['maxSelections'] ?? $rawSeats)));
            if (empty($cands)) {
                $seats = $rawSeats;
                $maxSel = $rawMax;
                $minSel = isset($pos['minSelections']) ? max(0, min($maxSel, (int)$pos['minSelections'])) : (!empty($pos['allowAbstain']) ? 0 : 1);
            } else {
                $maxSel = max(1, min(count($cands), $rawMax));
                $minSel = isset($pos['minSelections']) ? max(0, min($maxSel, (int)$pos['minSelections'])) : (!empty($pos['allowAbstain']) ? 0 : 1);
                $seats = max(1, min(count($cands), $rawSeats));
            }

            $normalizedPositions[] = [
                'id'                      => $posId,
                'title'                   => $posTitle,
                'description'             => trim((string)($pos['description'] ?? '')),
                'seats'                   => $seats,
                'configuredSeats'         => $rawSeats,
                'minSelections'           => $minSel,
                'maxSelections'           => $maxSel,
                'configuredMaxSelections' => $rawMax,
                'candidates'              => $cands,
            ];
        }

        if (empty($normalizedPositions)) {
            throw new InvalidArgumentException('Election configuration must contain at least one valid position.');
        }
        $totalMaxSelections = 0;
        $totalSeats = 0;
        foreach ($normalizedPositions as $np) {
            $totalMaxSelections += (int)$np['maxSelections'];
            $totalSeats += (int)$np['seats'];
        }
        if (!$allowLegacyCompat && ($totalMaxSelections > self::MAX_TOTAL_SELECTIONS || $totalSeats > self::MAX_TOTAL_SELECTIONS)) {
            throw new InvalidArgumentException(
                'Total ballot selections and nomination seats across all positions cannot exceed ' . self::MAX_TOTAL_SELECTIONS . '.'
            );
        }
        $cfg->positions = $normalizedPositions;

        $cfg->roleProfile = is_array($data['roleProfile'] ?? null) ? $data['roleProfile'] : [];
        $cfg->publicRegisterMeta = is_array($data['publicRegister'] ?? null) ? $data['publicRegister'] : [];
        $rawGuide = is_array($data['voterGuide'] ?? null) ? $data['voterGuide'] : [];
        $cfg->voterGuide = [
            'nominationsWindowLabel' => mb_substr(trim((string)($rawGuide['nominationsWindowLabel'] ?? '')), 0, 180),
            'customNotices'          => mb_substr(trim((string)($rawGuide['customNotices'] ?? '')), 0, 4000),
            'supportContactNote'     => mb_substr(trim((string)($rawGuide['supportContactNote'] ?? '')), 0, 300),
        ];
        $cfg->demoVotersSeed = is_array($data['demoVoters'] ?? null) ? $data['demoVoters'] : [];

        // Secrets & DB
        $cfg->appSecret = (string)($secrets['APP_SECRET'] ?? ($isDemo ? 'ee_societies_elections_demo_secret_v1' : ''));
        $cfg->registrarPinHash = (string)($secrets['REGISTRAR_PIN_HASH'] ?? '');
        $cfg->registrarPinPlain = (string)($secrets['REGISTRAR_PIN'] ?? ($isDemo ? '246810' : ''));
        $cfg->scrutineerPinHash = (string)($secrets['SCRUTINEER_PIN_HASH'] ?? '');
        $cfg->scrutineerPinPlain = (string)($secrets['SCRUTINEER_PIN'] ?? ($isDemo ? '135790' : ''));

        $secBlock = is_array($data['security'] ?? null) ? $data['security'] : [];
        $cfg->signingSecretKey = (string)($secrets['SIGNING_SECRET_KEY'] ?? '');
        $cfg->signingPublicKey = (string)($secrets['SIGNING_PUBLIC_KEY'] ?? ($secBlock['signingPublicKey'] ?? ''));
        $cfg->signingAlgorithm = (string)($secBlock['signingAlgorithm'] ?? '');
        if ($cfg->signingSecretKey === '' && $cfg->appSecret !== '' && function_exists('sodium_crypto_sign_seed_keypair')) {
            $seed = hash('sha256', 'ee_ed25519_keypair:' . $cfg->tenantId . ':' . $cfg->instanceId . ':' . $cfg->appSecret, true);
            $kp = sodium_crypto_sign_seed_keypair($seed);
            $cfg->signingPublicKey = base64_encode(sodium_crypto_sign_publickey($kp));
            $cfg->signingSecretKey = base64_encode(sodium_crypto_sign_secretkey($kp));
            $cfg->signingAlgorithm = 'Ed25519';
        } elseif ($cfg->signingSecretKey !== '' && function_exists('sodium_crypto_sign_detached')) {
            if ($cfg->signingAlgorithm === '') {
                $cfg->signingAlgorithm = 'Ed25519';
            }
            if ($cfg->signingPublicKey === '') {
                $rawSk = base64_decode($cfg->signingSecretKey, true);
                if (is_string($rawSk) && strlen($rawSk) === SODIUM_CRYPTO_SIGN_SECRETKEYBYTES) {
                    $cfg->signingPublicKey = base64_encode(sodium_crypto_sign_publickey_from_secretkey($rawSk));
                }
            }
        } else {
            $cfg->signingAlgorithm = 'HMAC-SHA256';
        }

        $cfg->testVoterToken = $cfg->shortCode . '-TEST-PREVIEW';

        $cfg->dbType = (string)($secrets['DB_TYPE'] ?? 'sqlite');
        $cfg->sqlitePath = (string)($secrets['SQLITE_PATH'] ?? ($cfg->tenantDir . '/election.sqlite'));
        $cfg->mysqlConfig = [
            'host' => (string)($secrets['DB_HOST'] ?? 'localhost'),
            'name' => (string)($secrets['DB_NAME'] ?? ''),
            'user' => (string)($secrets['DB_USER'] ?? ''),
            'pass' => (string)($secrets['DB_PASS'] ?? ''),
        ];

        return $cfg;
    }

    public function applyTimezone(): void {
        @date_default_timezone_set($this->timezone);
    }

    public function formatTimestamp(int $ts, string $format = 'l, jS F Y \a\t H:i'): string {
        $dt = (new DateTimeImmutable('@' . $ts))->setTimezone(new DateTimeZone($this->timezone));
        return $dt->format($format) . ' ' . $this->timezoneAbbr;
    }

    public function electionDateLabel(): string {
        return $this->formatTimestamp($this->pollsOpenTimestamp);
    }

    public function tallyRevealLabel(): string {
        return $this->formatTimestamp($this->tallyRevealTimestamp);
    }

    public function isSandbox(): bool {
        return !$this->isDemo && $this->billingStatus !== 'active';
    }

    public function isLiveProduction(): bool {
        return !$this->isDemo && $this->billingStatus === 'active';
    }

    public function isAgmMode(): bool {
        return $this->electionMode === 'agm';
    }

    public function isStandaloneMode(): bool {
        return $this->electionMode === 'standalone';
    }

    public function isInReviewMode(): bool {
        return !$this->isDemo && $this->designStatus === 'review';
    }

    public function isDesignFinalized(): bool {
        return !$this->isDemo && $this->designStatus === 'finalized';
    }

    public function effectiveEditDeadlineTimestamp(): ?int {
        if ($this->isDemo) {
            return null;
        }
        if ($this->pollsStatusOverride === 'open') {
            return 0;
        }
        if ($this->editDeadlineTimestamp !== null) {
            return $this->editDeadlineTimestamp;
        }
        return $this->pollsOpenTimestamp;
    }

    public function isEditDeadlinePassed(?int $nowTs = null): bool {
        if ($this->isDemo) {
            return false;
        }
        $deadline = $this->effectiveEditDeadlineTimestamp();
        if ($deadline === null) {
            return false;
        }
        $now = $nowTs ?? time();
        return $now >= $deadline;
    }

    public function isDesignEditable(?int $nowTs = null): bool {
        return $this->isInReviewMode() && !$this->isEditDeadlinePassed($nowTs);
    }

    public function editDeadlineLabel(): string {
        $ts = $this->effectiveEditDeadlineTimestamp();
        if ($ts === null) {
            return 'Until design is confirmed';
        }
        if ($ts <= 0) {
            return 'Locked (polls open)';
        }
        return $this->formatTimestamp($ts);
    }

    public function designLockReason(?int $nowTs = null): string {
        if ($this->isDesignFinalized()) {
            $who = $this->designFinalizedBy !== '' ? (' by ' . $this->designFinalizedBy) : '';
            $when = '';
            if ($this->designFinalizedAt !== '') {
                $ts = strtotime($this->designFinalizedAt);
                $when = $ts !== false ? (' on ' . $this->formatTimestamp($ts)) : (' on ' . $this->designFinalizedAt);
            }
            return "Portal design was formally confirmed and baked in stone{$when}{$who}.";
        }
        if ($this->pollsStatusOverride === 'open') {
            return 'Polls are open for official voting — portal configuration is locked.';
        }
        if ($this->isEditDeadlinePassed($nowTs)) {
            $note = $this->editDeadlineNote !== '' ? (' (' . $this->editDeadlineNote . ')') : '';
            return 'Constitutional modification deadline passed on ' . $this->editDeadlineLabel() . $note . '.';
        }
        return '';
    }

    public function pollsOpenLabel(): string {
        return $this->electionDateLabel();
    }

    public function hasScheduledClose(): bool {
        return $this->pollsCloseTimestamp !== null && $this->pollsCloseTimestamp > $this->pollsOpenTimestamp;
    }

    public function pollsCloseLabel(): string {
        return $this->pollsCloseTimestamp !== null ? $this->formatTimestamp($this->pollsCloseTimestamp) : '';
    }

    public function votingWindowSummaryLabel(): string {
        if (!$this->hasScheduledClose()) {
            return '';
        }
        $hrs = $this->votingWindowHours;
        if ($hrs >= 24 && $hrs % 24 === 0) {
            $days = (int)($hrs / 24);
            return sprintf('%d-hour (%d-day) voting window', $hrs, $days);
        }
        return sprintf('%d-hour voting window', $hrs);
    }

    public function isVotingWindowExpired(?int $nowTs = null): bool {
        if ($this->isDemo || $this->isSandbox() || EE_APP_ENV === 'preview') {
            return false;
        }
        if (!$this->hasScheduledClose() || $this->pollsStatusOverride === 'open') {
            return false;
        }
        $now = $nowTs ?? time();
        return $now >= $this->pollsCloseTimestamp;
    }

    public function isPollsOpenBySchedule(bool $isPractice = false, ?int $nowTs = null): bool {
        if ($isPractice || $this->isDemo || $this->isSandbox() || EE_APP_ENV === 'preview') {
            return true;
        }
        $now = $nowTs ?? time();
        if ($this->pollsStatusOverride === 'coming_soon') {
            return false;
        }
        // Official ballots MUST NOT open while an active live election is still in editable Review Mode
        if ($this->isDesignEditable($now)) {
            return false;
        }
        if ($this->isVotingWindowExpired($now)) {
            return false;
        }
        if ($this->pollsStatusOverride === 'open') {
            return true;
        }
        return $now >= $this->pollsOpenTimestamp;
    }

    public function verifyRegistrarPin(string $submittedPin): bool {
        if ($submittedPin === '') {
            return false;
        }
        if ($this->registrarPinHash !== '') {
            return password_verify($submittedPin, $this->registrarPinHash);
        }
        return $this->registrarPinPlain !== '' && hash_equals($this->registrarPinPlain, $submittedPin);
    }

    public function hasScrutineerAccess(): bool {
        return $this->scrutineerPinHash !== '' || $this->scrutineerPinPlain !== '';
    }

    public function verifyScrutineerPin(string $submittedPin): bool {
        if ($submittedPin === '') {
            return false;
        }
        if ($this->scrutineerPinHash !== '') {
            return password_verify($submittedPin, $this->scrutineerPinHash);
        }
        return $this->scrutineerPinPlain !== '' && hash_equals($this->scrutineerPinPlain, $submittedPin);
    }

    /**
     * Return the effective signing algorithm that signDigest() will actually execute ('Ed25519' or 'HMAC-SHA256').
     */
    public function effectiveSigningAlgorithm(): string {
        if ($this->signingAlgorithm === 'Ed25519' && $this->signingSecretKey !== '' && function_exists('sodium_crypto_sign_detached')) {
            $rawSk = base64_decode($this->signingSecretKey, true);
            if (is_string($rawSk) && strlen($rawSk) === SODIUM_CRYPTO_SIGN_SECRETKEYBYTES) {
                return 'Ed25519';
            }
        }
        return 'HMAC-SHA256';
    }

    /**
     * Sign a canonical JSON/text digest with the tenant's Ed25519 secret key (or HMAC-SHA256 fallback).
     */
    public function signDigest(string $message): string {
        if ($this->signingAlgorithm === 'Ed25519' && $this->signingSecretKey !== '' && function_exists('sodium_crypto_sign_detached')) {
            $rawSk = base64_decode($this->signingSecretKey, true);
            if (is_string($rawSk) && strlen($rawSk) === SODIUM_CRYPTO_SIGN_SECRETKEYBYTES) {
                return base64_encode(sodium_crypto_sign_detached($message, $rawSk));
            }
        }
        return hash_hmac('sha256', 'ee_tally_seal:' . $this->tenantId . ':' . $message, $this->appSecret);
    }

    /**
     * Independently verify a signature over a canonical digest.
     */
    public function verifyDigestSignature(string $message, string $signature, ?string $publicKeyB64 = null, ?string $algorithm = null): bool {
        $alg = $algorithm ?? $this->signingAlgorithm;
        if ($alg === 'Ed25519' && function_exists('sodium_crypto_sign_verify_detached')) {
            $pkB64 = $publicKeyB64 ?? $this->signingPublicKey;
            $rawPk = base64_decode($pkB64, true);
            $rawSig = base64_decode($signature, true);
            if (!is_string($rawPk) || !is_string($rawSig)
                || strlen($rawPk) !== SODIUM_CRYPTO_SIGN_PUBLICKEYBYTES
                || strlen($rawSig) !== SODIUM_CRYPTO_SIGN_BYTES) {
                return false;
            }
            return sodium_crypto_sign_verify_detached($rawSig, $message, $rawPk);
        }
        $expected = hash_hmac('sha256', 'ee_tally_seal:' . $this->tenantId . ':' . $message, $this->appSecret);
        return hash_equals($expected, $signature);
    }

    public function signingPublicKeyFingerprint(): string {
        if ($this->signingPublicKey !== '') {
            return strtoupper(substr(hash('sha256', $this->signingPublicKey), 0, 16));
        }
        return strtoupper(substr(hash('sha256', 'hmac:' . $this->tenantId . ':' . $this->instanceId), 0, 16));
    }

    public function getPosition(string $positionId): ?array {
        foreach ($this->positions as $pos) {
            if ($pos['id'] === $positionId) {
                return $pos;
            }
        }
        return null;
    }

    public function isMultiPosition(): bool {
        return count($this->positions) > 1;
    }

    /**
     * Returns true iff every configured position has at least one vetted candidate populated.
     */
    public function hasPopulatedCandidates(): bool {
        if (empty($this->positions)) {
            return false;
        }
        foreach ($this->positions as $pos) {
            if (empty($pos['candidates'])) {
                return false;
            }
        }
        return true;
    }

    /**
     * Return titles of positions still awaiting candidates from the Nominations Process.
     *
     * @return array<int, string>
     */
    public function positionsPendingCandidates(): array {
        $pending = [];
        foreach ($this->positions as $pos) {
            if (empty($pos['candidates'])) {
                $pending[] = (string)$pos['title'];
            }
        }
        return $pending;
    }

    public function getAllCandidates(): array {
        $out = [];
        foreach ($this->positions as $pos) {
            foreach ($pos['candidates'] as $cand) {
                $cand['position_id'] = $pos['id'];
                $cand['position_title'] = $pos['title'];
                $out[] = $cand;
            }
        }
        return $out;
    }

    /**
     * Practice sandbox uses neutral bundled mock candidates so rehearsal never favours real nominees.
     */
    public function getPracticePositions(): array {
        if ($this->isDemo) {
            return $this->positions;
        }
        $mockSlate = self::bundledMockCandidates();
        $out = [];
        $offset = 0;
        foreach ($this->positions as $pos) {
            $candCount = count($pos['candidates']);
            $targetMockCount = $candCount > 0 ? $candCount : max((int)$pos['seats'] + 2, 3);
            $needed = max(2, min(count($mockSlate), $targetMockCount));
            $cands = [];
            for ($i = 0; $i < $needed; $i++) {
                $m = $mockSlate[($offset + $i) % count($mockSlate)];
                $cands[] = [
                    'id'         => $pos['id'] . '_mock_' . ($i + 1),
                    'name'       => $m['name'],
                    'photo'      => $m['photo'],
                    'subtitle'   => 'Practice Demonstration Candidate',
                    'statements' => $m['statements'],
                ];
            }
            $offset += $needed;
            $out[] = [
                'id'            => $pos['id'],
                'title'         => $pos['title'],
                'description'   => $pos['description'],
                'seats'         => min($pos['seats'], count($cands)),
                'minSelections' => min($pos['minSelections'], count($cands)),
                'maxSelections' => min($pos['maxSelections'], count($cands)),
                'candidates'    => $cands,
            ];
        }
        return $out;
    }

    public static function bundledMockCandidates(): array {
        return [
            [
                'id' => 'mock_1',
                'name' => 'Aaron Brady',
                'photo' => '/assets/photos/fake/aaron_brady.png',
                'statements' => ['Aaron Brady brings 11 years of community governance and financial oversight experience, advocating for transparent quarterly reporting and accessible digital participation for diaspora members.'],
            ],
            [
                'id' => 'mock_2',
                'name' => 'Bramwel Chan',
                'photo' => '/assets/photos/fake/bramwel_chan.png',
                'statements' => ['Bramwel Chan focuses on member onboarding, mentoring younger cohorts, and modernizing society records so every member can verify standing in seconds.'],
            ],
            [
                'id' => 'mock_3',
                'name' => 'Diego Haaland',
                'photo' => '/assets/photos/fake/diego_haaland.png',
                'statements' => ['Diego Haaland has coordinated regional outreach chapters for six years and champions structured annual calendars with clear committee accountability.'],
            ],
            [
                'id' => 'mock_4',
                'name' => 'Halima Duchamps',
                'photo' => '/assets/photos/fake/halima_duchamps.png',
                'statements' => ['Halima Duchamps is a governance strategist committed to inclusive bylaws, timely AGM notices, and sustainable fundraising partnerships.'],
            ],
            [
                'id' => 'mock_5',
                'name' => 'Rodman Jordan',
                'photo' => '/assets/photos/fake/rodman_jordan.png',
                'statements' => ['Rodman Jordan leads operations and logistics workshops, prioritizing disciplined budgeting and transparent vendor procurement.'],
            ],
            [
                'id' => 'mock_6',
                'name' => 'Sophia Perez',
                'photo' => '/assets/photos/fake/sophia_perez.png',
                'statements' => ['Sophia Perez emphasizes member welfare, active sub-committee participation, and practical digital communication channels.'],
            ],
            [
                'id' => 'mock_7',
                'name' => 'Vanessa Navratilova',
                'photo' => '/assets/photos/fake/vanessa_navratilova.png',
                'statements' => ['Vanessa Navratilova brings audit and risk management expertise to safeguard member funds and institutional continuity.'],
            ],
            [
                'id' => 'mock_8',
                'name' => 'Zoe Patel',
                'photo' => '/assets/photos/fake/zoe_patel.png',
                'statements' => ['Zoe Patel focuses on strategic partnerships, alumni engagement across time zones, and clear annual impact reviews.'],
            ],
        ];
    }

    public function url(string $subPath = ''): string {
        $subPath = ltrim($subPath, '/');
        if ($this->baseUrlPath === '') {
            return $subPath === '' ? '/' : '/' . $subPath;
        }
        return $subPath === '' ? $this->baseUrlPath . '/' : $this->baseUrlPath . '/' . $subPath;
    }

    public function isValidBallotId(string $ballotId): bool {
        $prefix = preg_quote($this->shortCode, '/');
        return (bool)preg_match('/^' . $prefix . '-(?:TEST-|R\d+-)?[0-9A-F]{12,16}$/', $ballotId);
    }

    public function quorumRequired(int $totalVoters): int {
        if (!$this->quorumEnabled || $totalVoters <= 0 || $this->quorumDenominator <= 0) {
            return 0;
        }
        return intdiv(($totalVoters * $this->quorumNumerator) + $this->quorumDenominator - 1, $this->quorumDenominator);
    }

    public function cssThemeVariables(): array {
        return [
            '--brand-primary'       => $this->primaryColor,
            '--brand-primary-dark'  => self::adjustHexLuminance($this->primaryColor, -0.35),
            '--brand-primary-light' => self::adjustHexLuminance($this->primaryColor, 0.18),
            '--brand-accent'        => $this->accentColor,
            '--brand-accent-light'  => self::adjustHexLuminance($this->accentColor, 0.22),
            '--brand-accent-subtle' => self::adjustHexLuminance($this->accentColor, 0.88),
            '--brand-accent-border' => self::adjustHexLuminance($this->accentColor, 0.45),
        ];
    }

    /**
     * Extract a normalized basename if $url references this tenant's /media/<filename> route (#219 H-02).
     */
    public static function extractMediaFilename(string $url): ?string {
        $raw = trim($url);
        if ($raw === '') {
            return null;
        }
        $path = (string)(parse_url($raw, PHP_URL_PATH) ?? '');
        if ($path === '') {
            return null;
        }
        if (preg_match('#/media/([a-zA-Z0-9_-]+\.(?:png|jpg|jpeg|webp|pdf|docx|txt))$#i', $path, $m)) {
            return strtolower($m[1]);
        }
        return null;
    }

    /**
     * Return a lookup set of all media filenames currently published in live config.json (#219 H-02).
     *
     * @return array<string, bool>
     */
    public function getPublishedMediaFilenames(): array {
        $published = [];
        foreach ([$this->logoUrl, $this->governingDocumentUrl] as $u) {
            $fname = self::extractMediaFilename((string)$u);
            if ($fname !== null) {
                $published[$fname] = true;
            }
        }
        foreach ($this->positions as $pos) {
            if (!is_array($pos) || !is_array($pos['candidates'] ?? null)) {
                continue;
            }
            foreach ($pos['candidates'] as $cand) {
                if (!is_array($cand)) {
                    continue;
                }
                $fname = self::extractMediaFilename((string)($cand['photo'] ?? ''));
                if ($fname !== null) {
                    $published[$fname] = true;
                }
            }
        }
        return $published;
    }
}
