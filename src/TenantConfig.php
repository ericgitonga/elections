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
        'demo', 'setup', 'admin', 'api', 'assets', 'src', 'data',
        'tenants', 'fixtures', 'tests', 'practice', 'test_poll',
        'index', 'submit', 'receipt', 'results', 'report', 'telemetry',
        'nominees', 'nominate', 'nominations', 'register', 'jd', 'safeguards', 'guide', 'info', 'media', 'health',
    ];

    public string $tenantId;
    public bool $isDemo;
    public string $baseUrlPath;
    public string $createdAt;

    // Billing / Activation Lifecycle ('demo' | 'sandbox' | 'pending_verification' | 'active')
    public string $billingStatus;
    public ?int $ownerUserId;
    public string $ownerEmail;
    public string $paymentReference;
    public string $paymentVerifiedAt;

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

    // Feature modules
    public array $modules;

    // Ballot structure: array of positions, each with id, title, description, seats, minSelections, maxSelections, candidates[]
    public array $positions;

    // Optional supporting content (JD / role profile, public register metadata & voter education guide)
    public array $roleProfile;
    public array $publicRegisterMeta;
    public array $voterGuide;

    // Per-tenant cryptographic secrets & storage
    public string $appSecret;
    public string $registrarPinHash;
    public string $registrarPinPlain;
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

    public static function fromArray(array $data, array $secrets = [], string $tenantDir = '', string $baseUrlPath = ''): self {
        $cfg = new self();
        $slug = strtolower(trim((string)($data['tenantId'] ?? 'demo')));
        $isDemo = !empty($data['isDemo']) || $slug === 'demo';
        if (!self::isValidSlug($slug, $isDemo)) {
            throw new InvalidArgumentException("Invalid tenant identifier: '{$slug}'.");
        }

        $cfg->tenantId = $slug;
        $cfg->isDemo = $isDemo;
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
        $cfg->crestIcon = trim((string)($org['crestIcon'] ?? '&#9878;')) ?: '&#9878;';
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

        // Schedule (fail closed on malformed timestamps)
        $sched = is_array($data['schedule'] ?? null) ? $data['schedule'] : [];
        $defaultOpen = $isDemo ? date('c', time() - 3600) : date('c', time() + 86400);
        $rawOpen = trim((string)($sched['pollsOpenAt'] ?? $defaultOpen));
        $parsedOpen = strtotime($rawOpen);
        $minValidTs = strtotime('2024-01-01T00:00:00Z');
        if ($parsedOpen === false || $parsedOpen < $minValidTs) {
            // Fail closed to far future on malformed schedule for non-demo tenants
            $parsedOpen = $isDemo ? (time() - 3600) : (time() + 86400 * 30);
            $rawOpen = date('c', $parsedOpen);
        }
        $cfg->pollsOpenAt = $rawOpen;
        $cfg->pollsOpenTimestamp = $parsedOpen;

        $rawClose = trim((string)($sched['pollsCloseAt'] ?? ''));
        $rawWinHrs = isset($sched['votingWindowHours']) ? max(0, min(720, (int)$sched['votingWindowHours'])) : 0;
        $parsedClose = $rawClose !== '' ? strtotime($rawClose) : false;
        if ($parsedClose !== false && $parsedClose > $cfg->pollsOpenTimestamp) {
            $cfg->pollsCloseAt = $rawClose;
            $cfg->pollsCloseTimestamp = $parsedClose;
            $cfg->votingWindowHours = $rawWinHrs > 0
                ? $rawWinHrs
                : max(1, (int)round(($parsedClose - $cfg->pollsOpenTimestamp) / 3600));
        } elseif ($rawWinHrs > 0) {
            $cfg->pollsCloseTimestamp = $cfg->pollsOpenTimestamp + ($rawWinHrs * 3600);
            $cfg->pollsCloseAt = date('c', $cfg->pollsCloseTimestamp);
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
            $parsedDeadline = $rawDeadline !== '' ? strtotime($rawDeadline) : false;
            if ($parsedDeadline !== false && $parsedDeadline >= $minValidTs) {
                $cfg->editDeadlineAt = $rawDeadline;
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

        // Modules
        $mods = is_array($data['modules'] ?? null) ? $data['modules'] : [];
        $cfg->modules = [
            'nominees'    => array_key_exists('nominees', $mods) ? (bool)$mods['nominees'] : true,
            'nominations' => array_key_exists('nominations', $mods) ? (bool)$mods['nominations'] : true,
            'register'    => array_key_exists('register', $mods) ? (bool)$mods['register'] : true,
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
            $posTitle = trim((string)($pos['title'] ?? ''));
            if ($posTitle === '') {
                continue;
            }
            $posId = strtolower(preg_replace('/[^a-z0-9_]+/i', '_', trim((string)($pos['id'] ?? $posTitle))));
            $posId = trim($posId, '_') ?: ('pos_' . ($idx + 1));
            if (isset($seenPosIds[$posId])) {
                $posId .= '_' . ($idx + 1);
            }
            $seenPosIds[$posId] = true;

            $rawCands = is_array($pos['candidates'] ?? null) ? $pos['candidates'] : [];
            $cands = [];
            $seenCandNames = [];
            foreach ($rawCands as $cIdx => $cand) {
                if (!is_array($cand)) {
                    continue;
                }
                $cName = trim((string)($cand['name'] ?? ''));
                if ($cName === '' || isset($seenCandNames[strtolower($cName)])) {
                    continue;
                }
                $seenCandNames[strtolower($cName)] = true;
                $cId = trim((string)($cand['id'] ?? '')) ?: ($posId . '_cand_' . ($cIdx + 1));
                $manifestoRaw = $cand['manifesto'] ?? ($cand['statements'] ?? []);
                if (is_string($manifestoRaw)) {
                    $paragraphs = array_values(array_filter(array_map('trim', preg_split('/\R{2,}/', $manifestoRaw) ?: [])));
                } elseif (is_array($manifestoRaw)) {
                    $paragraphs = array_values(array_filter(array_map(static fn($p) => trim((string)$p), $manifestoRaw)));
                } else {
                    $paragraphs = [];
                }
                $cands[] = [
                    'id'         => $cId,
                    'name'       => $cName,
                    'photo'      => trim((string)($cand['photoUrl'] ?? ($cand['photo'] ?? ''))),
                    'subtitle'   => trim((string)($cand['subtitle'] ?? '')),
                    'statements' => $paragraphs,
                ];
            }

            $rawSeats = max(1, (int)($pos['seats'] ?? 1));
            $rawMax = max(1, (int)($pos['maxSelections'] ?? $rawSeats));
            if (empty($cands)) {
                $seats = $rawSeats;
                $maxSel = $rawMax;
                $minSel = isset($pos['minSelections']) ? max(0, min($maxSel, (int)$pos['minSelections'])) : (!empty($pos['allowAbstain']) ? 0 : 1);
            } else {
                $maxSel = max(1, min(count($cands), $rawMax));
                $minSel = isset($pos['minSelections']) ? max(0, min($maxSel, (int)$pos['minSelections'])) : (!empty($pos['allowAbstain']) ? 0 : 1);
                $seats = max(1, min(count($cands), (int)($pos['seats'] ?? $maxSel)));
            }

            $normalizedPositions[] = [
                'id'            => $posId,
                'title'         => $posTitle,
                'description'   => trim((string)($pos['description'] ?? '')),
                'seats'         => $seats,
                'minSelections' => $minSel,
                'maxSelections' => $maxSel,
                'candidates'    => $cands,
            ];
        }

        if (empty($normalizedPositions)) {
            throw new InvalidArgumentException('Election configuration must contain at least one valid position.');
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
        if ($this->editDeadlineTimestamp !== null) {
            return $this->editDeadlineTimestamp;
        }
        if ($this->pollsStatusOverride === 'open') {
            return null;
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
        if ($this->isDemo || $this->isSandbox() || $this->isDesignEditable() || EE_APP_ENV === 'preview') {
            return false;
        }
        if (!$this->hasScheduledClose() || $this->pollsStatusOverride === 'open') {
            return false;
        }
        $now = $nowTs ?? time();
        return $now >= $this->pollsCloseTimestamp;
    }

    public function isPollsOpenBySchedule(bool $isPractice = false): bool {
        if ($isPractice || $this->isDemo || $this->isSandbox() || EE_APP_ENV === 'preview') {
            return true;
        }
        if ($this->pollsStatusOverride === 'coming_soon') {
            return false;
        }
        if ($this->isVotingWindowExpired()) {
            return false;
        }
        if ($this->pollsStatusOverride === 'open' || $this->isDesignEditable()) {
            return true;
        }
        return time() >= $this->pollsOpenTimestamp;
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
}
