<?php
/**
 * Societies Elections Platform — Automated Unit & Multi-Tenant Engine Test Suite
 * Run: php -d zend.assertions=1 tests/test_voting.php
 */

declare(strict_types=1);

define('EE_TESTING', true);

$tmpBase = sys_get_temp_dir() . '/ee_unit_' . bin2hex(random_bytes(4));
mkdir($tmpBase . '/tenants', 0755, true);
mkdir($tmpBase . '/data', 0755, true);
putenv('EE_TENANTS_DIR=' . $tmpBase . '/tenants');
putenv('EE_DATA_DIR=' . $tmpBase . '/data');
putenv('APP_ENV=development');

require_once __DIR__ . '/../bootstrap.php';
require_once __DIR__ . '/../src/TenantConfig.php';
require_once __DIR__ . '/../src/Database.php';
require_once __DIR__ . '/../src/VoteEngine.php';
require_once __DIR__ . '/../src/TenantManager.php';
require_once __DIR__ . '/../src/PlatformAuth.php';
require_once __DIR__ . '/../src/Mailer.php';
require_once __DIR__ . '/../src/NominationEngine.php';
require_once __DIR__ . '/../src/ReportGenerator.php';
require_once __DIR__ . '/../src/PdfBuilder.php';

use ElectionEngine\TenantConfig;
use ElectionEngine\TenantManager;
use ElectionEngine\PlatformAuth;
use ElectionEngine\Database;
use ElectionEngine\VoteEngine;
use ElectionEngine\NominationEngine;
use ElectionEngine\ReportGenerator;
use ElectionEngine\PdfBuilder;
use ElectionEngine\ElectionRuleException;

$passed = 0;

function test_case(string $name, callable $fn): void {
    global $passed;
    echo "[Test " . ($passed + 1) . "] {$name}... ";
    $fn();
    $passed++;
    echo "PASSED\n";
}

function assert_true(bool $cond, string $msg): void {
    if (!$cond) {
        throw new RuntimeException("Assertion failed: {$msg}");
    }
}

function assert_eq($expected, $actual, string $msg): void {
    if ($expected !== $actual) {
        throw new RuntimeException("Assertion failed ({$msg}): expected " . var_export($expected, true) . ", got " . var_export($actual, true));
    }
}

try {
    // 1. Demo fixture integrity & zero AAMC PII
    test_case('Bundled Societies Elections Demo fixture & 8 mock candidates', function () {
        $demo = TenantManager::loadDemo('/');
        assert_eq('Societies Elections Demo', $demo->orgName, 'Demo org name');
        assert_eq('DEMO', $demo->shortCode, 'Demo shortCode');
        assert_true($demo->isDemo, 'isDemo flag');
        assert_eq(2, count($demo->positions), 'Demo has 2 positions');
        $allCands = $demo->getAllCandidates();
        assert_eq(8, count($allCands), 'Demo has all 8 mock candidates');
        $names = array_column($allCands, 'name');
        assert_true(in_array('Aaron Brady', $names, true), 'Contains Aaron Brady');
        assert_true(in_array('Vanessa Navratilova', $names, true), 'Contains Vanessa Navratilova');
        $fixtureRaw = file_get_contents(TenantManager::demoFixturePath());
        assert_true(stripos((string)$fixtureRaw, 'Alliance Alumni Mixed Choir') === false, 'No AAMC name in demo fixture');
        assert_true(stripos((string)$fixtureRaw, 'SOCA-L5SEYGP') === false, 'No AAMC reg no in demo fixture');
    });

    // 2. Slug validation & reserved blocklist
    test_case('Tenant slug allowlist & reserved slug blocking', function () {
        assert_true(TenantConfig::isValidSlug('agaa-2027'), 'Valid slug accepted');
        assert_true(TenantConfig::isValidSlug('kilimani-estate'), 'Valid hyphenated slug accepted');
        assert_true(!TenantConfig::isValidSlug('demo'), 'Reserved demo rejected for live tenants');
        assert_true(!TenantConfig::isValidSlug('setup'), 'Reserved setup rejected');
        assert_true(!TenantConfig::isValidSlug('../etc'), 'Path traversal rejected');
        assert_true(!TenantConfig::isValidSlug('UPPER_CASE'), 'Uppercase/underscore rejected');
        assert_true(!TenantConfig::isValidSlug('ab'), 'Too short slug rejected');
    });

    // 3. Dynamic hex color sanitization & shade derivation
    test_case('Dynamic brand CSS theming & XSS color rejection', function () {
        assert_eq('#1b4332', TenantConfig::sanitizeHexColor('#1B4332', '#1a2b4c'), 'Valid hex normalized');
        assert_eq('#1a2b4c', TenantConfig::sanitizeHexColor('red; background:url(x)', '#1a2b4c'), 'CSS injection rejected');
        $demo = TenantManager::loadDemo('/');
        $vars = $demo->cssThemeVariables();
        assert_true(isset($vars['--brand-primary'], $vars['--brand-primary-dark'], $vars['--brand-accent']), 'Theme CSS vars present');
        foreach ($vars as $v) {
            assert_true((bool)preg_match('/^#[0-9a-f]{6}$/', $v), "Derived shade {$v} is safe hex");
        }
    });

    // 4. Multi-position atomic ballot casting, validation & double-vote blocking on Demo
    test_case('Multi-position atomic ballot casting & double-vote blocking', function () {
        $demo = TenantManager::loadDemo('/');
        $engine = new VoteEngine($demo);

        // Missing chairperson selection rejected
        $threw = false;
        try {
            $engine->castBallot('DEMO-VOTR-0001', ['chairperson' => [], 'general_committee' => ['Bramwel Chan']]);
        } catch (ElectionRuleException $e) {
            $threw = true;
        }
        assert_true($threw, 'Empty required position rejected');

        // Exceeding maxSelections rejected
        $threw = false;
        try {
            $engine->castBallot('DEMO-VOTR-0001', [
                'chairperson' => ['Aaron Brady'],
                'general_committee' => ['Bramwel Chan', 'Diego Haaland', 'Rodman Jordan', 'Sophia Perez'],
            ]);
        } catch (ElectionRuleException $e) {
            $threw = true;
        }
        assert_true($threw, 'Over-selection (>3) rejected');

        // Valid multi-position ballot accepted
        $receipt = $engine->castBallot('DEMO-VOTR-0001', [
            'chairperson' => ['Halima Duchamps'],
            'general_committee' => ['Bramwel Chan', 'Vanessa Navratilova'],
        ]);
        assert_true($receipt['success'], 'Valid ballot recorded');
        assert_true($demo->isValidBallotId($receipt['ballot_id']), 'Receipt ID matches DEMO prefix');
        assert_eq(3, $receipt['selections_count'], '3 total selections across 2 positions');

        // Replay blocked atomically
        $replayed = false;
        try {
            $engine->castBallot('DEMO-VOTR-0001', [
                'chairperson' => ['Aaron Brady'],
                'general_committee' => ['Sophia Perez'],
            ]);
        } catch (ElectionRuleException $e) {
            $replayed = true;
        }
        assert_true($replayed, 'Double-vote blocked');

        // Ballot secrecy: date-only cast_date & zero voter linkage
        $pdo = $engine->getDb();
        $voteRows = $pdo->query('SELECT ballot_id, position_id, candidate_name, cast_date FROM votes')->fetchAll(PDO::FETCH_ASSOC);
        assert_eq(3, count($voteRows), '3 decoupled vote rows stored');
        foreach ($voteRows as $vr) {
            assert_true((bool)preg_match('/^\d{4}-\d{2}-\d{2}$/', $vr['cast_date']), 'cast_date is date-only');
        }
        $consumedAt = (string)$pdo->query("SELECT consumed_at FROM voters WHERE consumed = 1 LIMIT 1")->fetchColumn();
        assert_true(str_ends_with($consumedAt, ':00:00'), 'consumed_at is hour-bucketed');
    });

    // 5. Practice sandbox isolation
    test_case('Practice sandbox dry-run isolation', function () {
        $demo = TenantManager::loadDemo('/');
        $engine = new VoteEngine($demo);
        $beforeCount = (int)$engine->getDb()->query('SELECT COUNT(*) FROM votes')->fetchColumn();
        $sim = $engine->castBallot($demo->testVoterToken, [
            'chairperson' => ['Aaron Brady'],
            'general_committee' => ['Diego Haaland'],
        ], true);
        assert_true(!empty($sim['is_test']), 'Marked as test ballot');
        assert_true(str_starts_with($sim['ballot_id'], 'DEMO-TEST-'), 'Uses DEMO-TEST- prefix');
        $afterCount = (int)$engine->getDb()->query('SELECT COUNT(*) FROM votes')->fetchColumn();
        assert_eq($beforeCount, $afterCount, 'Practice ballot did not alter official votes');
    });

    // 6. Demo reset
    test_case('One-click Demo reset clears ballots & resets turnout', function () {
        assert_true(TenantManager::resetDemo(), 'resetDemo succeeded');
        $demo = TenantManager::loadDemo('/');
        $engine = new VoteEngine($demo);
        $turnout = $engine->getAggregateTurnout();
        assert_eq(0, $turnout['ballots_cast'], 'Zero ballots after demo reset');
        assert_eq(18, $turnout['total_voters'], '18 accredited demo voters preserved');
    });

    // 7. Tenant instantiation, CSV token minting, abstain support & cross-tenant isolation
    test_case('Tenant instantiation, CSV token generation, abstain & cross-tenant isolation', function () {
        $csv = "Name,Email,Phone,Group,Eligible\n"
            . "Alice Njeri,alice@acme.org,+254700111222,Full,Y\n"
            . "Bob Omondi,bob@acme.org,+254700111223,Full,Y\n"
            . "Carol Wambui,carol@acme.org,+254700111224,Full,Y\n"
            . "David Observer,david@acme.org,+254700111225,Associate,N\n";

        $payload = [
            'tenantId' => 'acme-society',
            'organization' => [
                'name' => 'Acme Residents Society',
                'shortCode' => 'ACME',
                'tagline' => '2027 Estate AGM',
                'electionTitle' => 'Estate Board Elections',
                'primaryColor' => '#1b4332',
                'accentColor' => '#d4a017',
                'timezone' => 'Africa/Nairobi',
            ],
            'schedule' => [
                'pollsOpenAt' => date('c', time() - 3600),
                'tallyRevealDelaySeconds' => 0,
                'statusOverride' => 'open',
            ],
            'governance' => [
                'quorumEnabled' => true,
                'quorumNumerator' => 2,
                'quorumDenominator' => 3,
                'allowEarlyVoting' => true,
                'enableRunoffs' => true,
            ],
            'positions' => [
                [
                    'id' => 'chair',
                    'title' => 'Chairperson',
                    'seats' => 1,
                    'minSelections' => 1,
                    'maxSelections' => 1,
                    'candidates' => [
                        ['name' => 'Candidate Alpha'],
                        ['name' => 'Candidate Beta'],
                    ],
                ],
                [
                    'id' => 'treasurer',
                    'title' => 'Treasurer',
                    'seats' => 1,
                    'minSelections' => 0, // Abstain allowed!
                    'maxSelections' => 1,
                    'candidates' => [
                        ['name' => 'Candidate Gamma'],
                        ['name' => 'Candidate Delta'],
                    ],
                ],
            ],
        ];

        $res = TenantManager::instantiateTenant($payload, 'SecPin9876', $csv, 'https://elections.ericgitonga.com');
        assert_eq(3, $res['voters_seeded'], '3 eligible voters seeded (1 observer excluded)');
        assert_eq(4, count($res['dispatch_rows']), '4 dispatch rows (including observer notice)');
        $aliceCode = $res['dispatch_rows'][0]['access_code'];
        $bobCode = $res['dispatch_rows'][1]['access_code'];
        $carolCode = $res['dispatch_rows'][2]['access_code'];
        assert_true(str_starts_with($aliceCode, 'ACME-'), 'Token uses ACME- prefix');
        assert_eq('', $res['dispatch_rows'][3]['access_code'], 'Observer gets no voting code');

        $acme = TenantManager::loadTenant('acme-society');
        assert_true($acme !== null, 'Tenant loaded from disk');
        assert_true($acme->verifyRegistrarPin('SecPin9876'), 'Hashed RO PIN verified');
        assert_true(!$acme->verifyRegistrarPin('wrongpin'), 'Wrong RO PIN rejected');

        // Cross-tenant isolation: DEMO token must NEVER work on ACME, and ACME token must NEVER work on DEMO
        $acmeEngine = new VoteEngine($acme);
        $demoEngine = new VoteEngine(TenantManager::loadDemo('/'));
        assert_true($acmeEngine->verifyToken('DEMO-VOTR-0001') === null, 'Demo token rejected on ACME');
        assert_true($demoEngine->verifyToken($aliceCode) === null, 'ACME token rejected on Demo');

        // Cast ballot with abstention on optional Treasurer position
        $r1 = $acmeEngine->castBallot($aliceCode, ['chair' => ['Candidate Alpha'], 'treasurer' => []]);
        assert_true(str_starts_with($r1['ballot_id'], 'ACME-'), 'ACME receipt prefix');
        assert_eq(1, $r1['selections_count'], 'Abstain accepted when minSelections=0');

        // Create a tie for Chairperson (1-1) so we test per-position cutoff tie-break run-off!
        $acmeEngine->castBallot($bobCode, ['chair' => ['Candidate Beta'], 'treasurer' => ['Candidate Gamma']]);
        // Quorum is 2/3 of 3 = 2 -> 2 ballots cast satisfies quorum!
        assert_true($acmeEngine->setPollsClosed(true, true, false), 'Polls closed after meeting 2/3 quorum');

        $ties = $acmeEngine->getPendingCutoffTies();
        assert_true(isset($ties['chair']), 'Cutoff tie detected on chair');
        assert_true(!isset($ties['treasurer']), 'No tie on treasurer (1-0)');

        // Launch & complete run-off round 1 for Chairperson
        $ro = $acmeEngine->launchRunoffFromTie('chair');
        assert_eq(1, $ro['round_number'], 'Run-off Round 1 created');
        $roBallot = $acmeEngine->castRunoffBallot($carolCode, ['Candidate Alpha']);
        assert_true(str_starts_with($roBallot['ballot_id'], 'ACME-R1-'), 'Run-off ballot ID has ACME-R1- prefix');
        assert_true($acmeEngine->closeRunoffRound($ro['id']), 'Run-off round closed');
        $roRes = $acmeEngine->getRunoffResults($ro['id']);
        assert_eq('Candidate Alpha', $roRes['classified']['rows'][0]['name'], 'Run-off winner resolved');
        assert_eq('elected', $roRes['classified']['rows'][0]['seat_status'], 'Run-off winner marked elected');
        assert_eq([], $acmeEngine->getPendingCutoffTies(), 'No pending ties remaining');

        // Standalone ZIP export
        $zipPath = TenantManager::buildStandaloneExportZip('acme-society');
        assert_true(is_file($zipPath) && filesize($zipPath) > 200, 'Standalone ZIP export generated');
        @unlink($zipPath);

        // Tenant list & purge
        $tenants = TenantManager::listTenants();
        assert_eq(1, count($tenants), '1 instantiated tenant listed');
        assert_true(TenantManager::purgeTenant('acme-society'), 'Tenant purged cleanly');
        assert_true(!TenantManager::tenantExists('acme-society'), 'Purged tenant no longer exists');
    });

    // 8. CSV formula neutralization & masked IP telemetry
    test_case('CSV formula neutralization & masked IP telemetry', function () {
        assert_eq("'=CMD()", VoteEngine::sanitizeCsvCell('=CMD()'), 'Leading = neutralized');
        assert_eq("'+1+1", VoteEngine::sanitizeCsvCell('+1+1'), 'Leading + neutralized');
        assert_eq("'@SUM(A1)", VoteEngine::sanitizeCsvCell('@SUM(A1)'), 'Leading @ neutralized');
        assert_eq('197.232.***.***', VoteEngine::maskIpForStorage('197.232.14.99'), 'IPv4 masked to /16');
    });

    // 9. Outside-webroot storage auto-isolation when deployed under .../html
    test_case('Outside-webroot storage isolation under html/ webroot', function () use ($tmpBase) {
        $fakeSite = $tmpBase . '/fake_site';
        $fakeHtml = $fakeSite . '/html';
        mkdir($fakeHtml, 0755, true);
        copy(__DIR__ . '/../bootstrap.php', $fakeHtml . '/bootstrap.php');
        file_put_contents($fakeHtml . '/VERSION', "0.2.0\n");
        $cmd = sprintf(
            'php -r %s',
            escapeshellarg('putenv("EE_TENANTS_DIR="); putenv("EE_DATA_DIR="); require ' . var_export($fakeHtml . '/bootstrap.php', true) . '; echo EE_TENANTS_DIR . "|" . EE_DATA_DIR;')
        );
        $out = trim((string)shell_exec($cmd));
        [$tDir, $dDir] = explode('|', $out, 2);
        assert_eq($fakeSite . '/tenants', $tDir, 'EE_TENANTS_DIR resolves one level above html/');
        assert_eq($fakeSite . '/data', $dDir, 'EE_DATA_DIR resolves one level above html/');
    });

    // 10. Client Organizer accounts, approval workflow, password reset & anti-spam gate
    test_case('PlatformAuth accounts, approval workflow & 7-layer anti-spam', function () {
        $pending = PlatformAuth::createUser('client1@org.ke', 'Mary Wanjiku', 'Runda Estate', 'StrongPass123!', 'self', false);
        assert_eq('pending', $pending['status'], 'Self-registered account starts pending');

        $authPending = PlatformAuth::authenticateClient('client1@org.ke', 'StrongPass123!');
        assert_true(!$authPending['ok'] && $authPending['reason'] === 'pending', 'Pending user blocked with pending reason');

        $authWrong = PlatformAuth::authenticateClient('client1@org.ke', 'WrongPass');
        assert_true(!$authWrong['ok'] && $authWrong['reason'] === 'invalid', 'Wrong password returns invalid (no enumeration)');

        assert_true(PlatformAuth::setUserStatus((int)$pending['id'], 'approved'), 'Super-Admin approves user');
        $authOk = PlatformAuth::authenticateClient('client1@org.ke', 'StrongPass123!');
        assert_true($authOk['ok'], 'Approved user authenticates cleanly');

        assert_true(PlatformAuth::resetUserPassword((int)$pending['id'], 'RotatedPass99!'), 'Password reset works');
        assert_true(PlatformAuth::authenticateClient('client1@org.ke', 'RotatedPass99!')['ok'], 'New password accepted');

        // Anti-spam checks
        $trap = PlatformAuth::mintRegistrationTrap();
        $honeypotHit = PlatformAuth::verifyRegistrationAntiSpam([
            'website' => 'https://spam.ru',
            'reg_trap' => $trap['trap'],
            'reg_human' => $trap['human'],
            'reg_name' => 'Test User',
            'reg_org' => 'Test Org',
        ], '10.0.0.1', false);
        assert_eq('spam_honeypot', $honeypotHit, 'Honeypot catches bot');

        $noJsHit = PlatformAuth::verifyRegistrationAntiSpam([
            'website' => '',
            'reg_trap' => $trap['trap'],
            'reg_human' => '',
            'reg_name' => 'Test User',
            'reg_org' => 'Test Org',
        ], '10.0.0.2', false);
        assert_true($noJsHit !== null, 'Missing JS human proof rejected');

        $urlHit = PlatformAuth::verifyRegistrationAntiSpam([
            'website' => '',
            'reg_trap' => $trap['trap'],
            'reg_human' => $trap['human'],
            'reg_name' => 'Visit https://evil.xyz now',
            'reg_org' => 'Test Org',
        ], '10.0.0.3', false);
        assert_true($urlHit !== null, 'URL in name rejected');
    });

    // 11. Unpaid Sandbox billing lock -> Proof of Payment -> Super-Admin activation unlocks live voting, CSV & ZIP
    test_case('Sandbox billing lock -> Proof of Payment -> Live activation & deterministic CSV', function () {
        $csv = "Name,Email,Phone,Group,Eligible\nGrace Achieng,g@runda.ke,+254700222111,Homeowner,Y\nJames Mwangi,j@runda.ke,+254700222112,Homeowner,Y\n";
        $payload = [
            'tenantId' => 'runda-hoa',
            'organization' => [
                'name' => 'Runda Homeowners Association',
                'shortCode' => 'RHA',
                'tagline' => '2027 AGM',
                'electionTitle' => 'Estate Board Election',
                'primaryColor' => '#1b4332',
                'accentColor' => '#d4a017',
            ],
            'schedule' => ['pollsOpenAt' => date('c', time() - 3600), 'tallyRevealDelaySeconds' => 0, 'statusOverride' => 'open'],
            'governance' => ['quorumEnabled' => false],
            'positions' => [[
                'id' => 'chair',
                'title' => 'Chairperson',
                'seats' => 1,
                'minSelections' => 1,
                'maxSelections' => 1,
                'candidates' => [['name' => 'Candidate One'], ['name' => 'Candidate Two']],
            ]],
        ];

        $created = TenantManager::instantiateTenant($payload, 'RhaPin123', $csv, 'https://elections.ericgitonga.com', false, 'sandbox', 1, 'client1@org.ke');
        $realCode = $created['dispatch_rows'][0]['access_code'];
        $tenant = $created['tenant'];
        assert_true($tenant->isSandbox(), 'Tenant starts in sandbox mode');

        $engine = new VoteEngine($tenant);
        // Official token MUST be blocked in sandbox mode
        assert_true($engine->verifyToken($realCode) === null, 'Real voter token blocked while unpaid sandbox');
        $blockedOfficial = false;
        try {
            $engine->castBallot($realCode, ['chair' => ['Candidate One']]);
        } catch (ElectionRuleException $e) {
            $blockedOfficial = true;
        }
        assert_true($blockedOfficial, 'Official castBallot rejected while sandbox');

        // Simulation token works freely so client can play around
        $sim = $engine->castBallot($tenant->testVoterToken, ['chair' => ['Candidate One']]);
        assert_true(!empty($sim['is_test']), 'Simulation test ballot works in sandbox');

        // Dispatch CSV and Standalone ZIP strictly blocked while sandbox
        $csvBlocked = false;
        try {
            TenantManager::rebuildDispatchRows($tenant, 'https://elections.ericgitonga.com');
        } catch (\InvalidArgumentException $e) {
            $csvBlocked = true;
        }
        assert_true($csvBlocked, 'Deterministic Dispatch CSV locked while unpaid');

        $zipBlocked = false;
        try {
            TenantManager::buildStandaloneExportZip('runda-hoa', false);
        } catch (\InvalidArgumentException $e) {
            $zipBlocked = true;
        }
        assert_true($zipBlocked, 'Standalone ZIP locked while unpaid');

        // Client submits Proof of Payment -> Super-Admin verifies & activates
        $pop = PlatformAuth::submitPaymentProof('runda-hoa', 1, 'client1@org.ke', 'M-Pesa', 'SJL8K4M2P9', 'KES 35,000', 'Mary Wanjiku');
        assert_eq('pending', $pop['status'], 'Payment submission pending');
        $pendingTenant = TenantManager::loadTenant('runda-hoa');
        assert_eq('pending_verification', $pendingTenant->billingStatus, 'Tenant moves to pending_verification');
        assert_true($pendingTenant->isSandbox(), 'Tenant remains sandbox until admin approves');

        PlatformAuth::reviewPaymentSubmission((int)$pop['id'], 'approved', 'Verified on M-Pesa statement');
        $liveTenant = TenantManager::loadTenant('runda-hoa');
        assert_true($liveTenant->isLiveProduction() && !$liveTenant->isSandbox(), 'Tenant activated to Live Production');

        // Deterministic Dispatch CSV now unlocks and reproduces exact token!
        $rebuilt = TenantManager::rebuildDispatchRows($liveTenant, 'https://elections.ericgitonga.com');
        assert_eq(2, count($rebuilt), '2 dispatch rows rebuilt');
        assert_eq($realCode, $rebuilt[0]['access_code'], 'Rebuilt token deterministically matches original hash');

        // Official voting now works cleanly!
        $liveEngine = new VoteEngine($liveTenant);
        $ballot = $liveEngine->castBallot($realCode, ['chair' => ['Candidate One']]);
        assert_true($ballot['success'] && empty($ballot['is_test']), 'Official live ballot succeeds after payment activation');

        // Standalone ZIP now unlocks!
        $zipPath = TenantManager::buildStandaloneExportZip('runda-hoa', false);
        assert_true(is_file($zipPath), 'Standalone ZIP unlocked after payment');
        @unlink($zipPath);
        TenantManager::purgeTenant('runda-hoa');
    });

    // 12. Production-mode (APP_ENV=production) instantiation of sandbox & open-immediately orgs (#18)
    test_case('APP_ENV=production instantiation of sandbox and open-immediately orgs', function () use ($tmpBase) {
        $prodTmp = $tmpBase . '/prod_mode_test';
        mkdir($prodTmp . '/tenants', 0755, true);
        mkdir($prodTmp . '/data', 0755, true);
        $script = <<<'PHP'
putenv('APP_ENV=production');
putenv('EE_TENANTS_DIR=' . $argv[1]);
putenv('EE_DATA_DIR=' . $argv[2]);
require $argv[3] . '/bootstrap.php';
require $argv[3] . '/src/TenantConfig.php';
require $argv[3] . '/src/Database.php';
require $argv[3] . '/src/VoteEngine.php';
require $argv[3] . '/src/TenantManager.php';
$csv = "Name,Email,Phone,Group,Eligible\nVoter One,v1@test.ke,+25470001,Full,Y\n";
$basePayload = [
    'organization' => ['name' => 'Prod Test Org', 'shortCode' => 'PTO', 'tagline' => 'AGM', 'electionTitle' => 'Board'],
    'schedule' => ['pollsOpenAt' => date('c', time() - 3600), 'tallyRevealDelaySeconds' => 0, 'statusOverride' => 'open'],
    'governance' => ['quorumEnabled' => false],
    'positions' => [['id' => 'p1', 'title' => 'Chair', 'seats' => 1, 'minSelections' => 1, 'maxSelections' => 1, 'candidates' => [['name' => 'A'], ['name' => 'B']]]],
];
$p1 = $basePayload; $p1['tenantId'] = 'prod-sandbox-org';
$r1 = ElectionEngine\TenantManager::instantiateTenant($p1, 'Pin123456', $csv, 'https://elections.ericgitonga.com', false, 'sandbox', 1, 'u@test.ke');
$p2 = $basePayload; $p2['tenantId'] = 'prod-open-org';
$r2 = ElectionEngine\TenantManager::instantiateTenant($p2, 'Pin123456', $csv, 'https://elections.ericgitonga.com', false, 'active', null, 'admin');
echo ($r1['voters_seeded'] === 1 && $r2['voters_seeded'] === 1) ? 'PROD_OK' : 'PROD_FAIL';
PHP;
        $cmd = sprintf(
            'php -r %s -- %s %s %s',
            escapeshellarg($script),
            escapeshellarg($prodTmp . '/tenants'),
            escapeshellarg($prodTmp . '/data'),
            escapeshellarg(realpath(__DIR__ . '/..'))
        );
        $out = trim((string)shell_exec($cmd));
        assert_eq('PROD_OK', $out, 'Both sandbox and open-immediately orgs instantiate cleanly under APP_ENV=production');
    });

    // 13. Standalone vs AGM election mode decoupling
    test_case('Standalone vs AGM election mode decoupling (attendance, early voting & turnout quorum)', function () {
        $csv = "Name,Email,Phone,Group,Eligible\nVoter A,a@standalone.org,+254700101,Member,Y\nVoter B,b@standalone.org,+254700102,Member,Y\n";
        $standalonePayload = [
            'tenantId' => 'standalone-guild',
            'organization' => [
                'name' => 'Standalone Guild',
                'shortCode' => 'STG',
                'electionTitle' => 'Board Election',
            ],
            'schedule' => [
                'pollsOpenAt' => date('c', time() - 3600),
                'tallyRevealDelaySeconds' => 0,
                'statusOverride' => 'open',
            ],
            'governance' => [
                'electionMode' => 'standalone',
                'quorumEnabled' => true,
                'quorumNumerator' => 1,
                'quorumDenominator' => 2,
                'allowEarlyVoting' => true,
                'enableRunoffs' => true,
            ],
            'positions' => [
                [
                    'id' => 'president',
                    'title' => 'President',
                    'seats' => 1,
                    'minSelections' => 1,
                    'maxSelections' => 1,
                    'candidates' => [
                        ['name' => 'Alice M'],
                        ['name' => 'Brian K'],
                    ],
                ],
            ],
        ];

        $created = TenantManager::instantiateTenant($standalonePayload, 'STG-PIN-1234', $csv, 'https://elections.test');
        $tenant = $created['tenant'];
        assert_true($tenant->isStandaloneMode() && !$tenant->isAgmMode(), 'Tenant configured in standalone mode');
        assert_eq('Official Electronic Voting Portal', $tenant->tagline, 'Standalone mode defaults to non-AGM tagline');

        $engine = new VoteEngine($tenant);
        $quorum = $engine->getQuorumStats();
        assert_eq('standalone', $quorum['election_mode'], 'Quorum stats reports standalone mode');
        $firstVoterId = (int)$quorum['roster'][0]['id'];

        // recordCheckIn is a no-op in standalone mode
        assert_true($engine->recordCheckIn($firstVoterId) === false, 'recordCheckIn skipped in standalone mode');
        $afterCheckIn = $engine->getQuorumStats();
        assert_eq(0, $afterCheckIn['present_live_count'], 'Standalone check-in does not mark voter Present');

        // setAttendanceStatus throws ElectionRuleException in standalone mode
        $attendanceBlocked = false;
        try {
            $engine->setAttendanceStatus($firstVoterId, 'Present');
        } catch (ElectionRuleException $e) {
            $attendanceBlocked = str_contains($e->getMessage(), 'standalone');
        }
        assert_true($attendanceBlocked, 'setAttendanceStatus rejected in standalone mode');

        // Early voting in standalone mode does NOT alter attendance_status to Apology
        assert_true($engine->setEarlyVoteAllowed($firstVoterId, true) === true, 'Early vote allowed in standalone mode');
        $afterEarly = $engine->getQuorumStats();
        assert_eq('Pending', (string)$afterEarly['roster'][0]['attendance_status'], 'Standalone early voting does not mark Apology');
        assert_eq(1, (int)$afterEarly['roster'][0]['early_vote_allowed'], 'Standalone early_vote_allowed persisted');

        // Poll closure enforces turnout quorum strictly by ballots_cast
        $turnoutBlocked = false;
        try {
            $engine->setPollsClosed(true, true, false);
        } catch (ElectionRuleException $e) {
            $turnoutBlocked = str_contains($e->getMessage(), 'turnout quorum');
        }
        assert_true($turnoutBlocked, 'Standalone quorum gate blocks closure until ballots cast meet threshold');

        // Cast 1 of 2 ballots (50% >= 1/2) -> closure succeeds
        $token1 = $created['dispatch_rows'][0]['access_code'];
        $cast = $engine->castBallot($token1, ['president' => ['Alice M']], false);
        assert_true(!empty($cast['success']), 'Standalone voter cast ballot');
        assert_true($engine->setPollsClosed(true, true, false) === true, 'Standalone polls close once turnout quorum met');

        TenantManager::purgeTenant('standalone-guild');
    });

    // 14. Tenant createdAt enrichment & Constitution / Election Rules upload validation
    test_case('Tenant createdAt enrichment & Constitution / Election Rules document validation', function () use ($tmpBase) {
        $payload = [
            'tenantId'     => 'rules-society',
            'isDemo'       => false,
            'organization' => [
                'name'          => 'Kenya Rules Society',
                'shortCode'     => 'KRS',
                'electionTitle' => 'Annual Council Elections',
                'governingRule' => 'KRS Constitution 2026',
            ],
            'schedule' => ['pollsOpenAt' => date('c', time() + 86400), 'tallyRevealDelaySeconds' => 0, 'statusOverride' => ''],
            'governance' => ['electionMode' => 'standalone', 'quorumEnabled' => false],
            'positions' => [[
                'id' => 'chair', 'title' => 'Chair', 'seats' => 1, 'minSelections' => 1, 'maxSelections' => 1,
                'candidates' => [['id' => 'c1', 'name' => 'Grace O'], ['id' => 'c2', 'name' => 'Peter K']],
            ]],
        ];
        $csv = "Name,Email,Phone,Group,Eligible\nMember One,m1@krs.ke,+254700001,Full,Y\nMember Two,m2@krs.ke,+254700002,Full,Y\n";
        $created = TenantManager::instantiateTenant($payload, 'KRS-PIN-123', $csv, 'https://elections.test');
        $tenant = $created['tenant'];
        assert_true($tenant->createdAt !== '' && strtotime($tenant->createdAt) !== false, 'createdAt ISO timestamp persisted');

        // Valid PDF upload (minimal valid structure with xref + /Root)
        $pdfTmp = $tmpBase . '/sample_constitution.pdf';
        file_put_contents($pdfTmp, "%PDF-1.4\n1 0 obj << /Type /Catalog >> endobj\nxref\n0 2\ntrailer << /Size 2 /Root 1 0 R >>\n%%EOF\n");
        $storedPdf = TenantManager::storeGoverningDocument($pdfTmp, 'rules-society', 'KRS Constitution 2026.pdf');
        assert_true(str_starts_with($storedPdf['url'], '/rules-society/media/governing_rules_') && str_ends_with($storedPdf['url'], '.pdf'), 'Valid PDF stored under tenant media');
        assert_eq('KRS Constitution 2026.pdf', $storedPdf['name'], 'Sanitized PDF display name preserved');

        // Reject PDF containing active JavaScript actions
        $jsPdf = $tmpBase . '/active_js.pdf';
        file_put_contents($jsPdf, "%PDF-1.4\n1 0 obj << /Type /Catalog /OpenAction << /S /JavaScript /JS (app.alert(1)) >> >> endobj\nxref\ntrailer << /Root 1 0 R >>\n%%EOF\n");
        $rejectedJsPdf = false;
        try {
            TenantManager::storeGoverningDocument($jsPdf, 'rules-society', 'evil_js.pdf');
        } catch (InvalidArgumentException $e) {
            $rejectedJsPdf = true;
        }
        assert_true($rejectedJsPdf, 'PDF with active JavaScript/OpenAction rejected');

        // Valid DOCX upload (ZIP containing [Content_Types].xml and word/document.xml)
        $docxTmp = $tmpBase . '/bylaws.docx';
        $zip = new ZipArchive();
        $zip->open($docxTmp, ZipArchive::CREATE | ZipArchive::OVERWRITE);
        $zip->addFromString('[Content_Types].xml', '<?xml version="1.0" encoding="UTF-8"?><Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"/>');
        $zip->addFromString('word/document.xml', '<w:document><w:body><w:p>Election Bylaws</w:p></w:body></w:document>');
        $zip->close();
        $storedDocx = TenantManager::storeGoverningDocument($docxTmp, 'rules-society', 'Election Bylaws.docx');
        assert_true(str_ends_with($storedDocx['url'], '.docx'), 'Valid DOCX stored cleanly');

        // Valid TXT upload
        $txtTmp = $tmpBase . '/rules.txt';
        file_put_contents($txtTmp, "Article 1: All accredited members may vote once.\n");
        $storedTxt = TenantManager::storeGoverningDocument($txtTmp, 'rules-society', 'Rules Summary.txt');
        assert_true(str_ends_with($storedTxt['url'], '.txt'), 'Valid UTF-8 TXT stored cleanly');

        // Reject spoofed PHP disguised as .pdf
        $spoofPdf = $tmpBase . '/evil.pdf';
        file_put_contents($spoofPdf, "<?php echo 'pwned'; ?>");
        $rejectedPdf = false;
        try {
            TenantManager::storeGoverningDocument($spoofPdf, 'rules-society', 'evil.pdf');
        } catch (InvalidArgumentException $e) {
            $rejectedPdf = true;
        }
        assert_true($rejectedPdf, 'Spoofed PHP disguised as PDF rejected');

        // Reject plain ZIP disguised as .docx (missing word/document.xml)
        $fakeDocx = $tmpBase . '/fake.docx';
        $fzip = new ZipArchive();
        $fzip->open($fakeDocx, ZipArchive::CREATE | ZipArchive::OVERWRITE);
        $fzip->addFromString('evil.txt', 'not a word doc');
        $fzip->close();
        $rejectedDocx = false;
        try {
            TenantManager::storeGoverningDocument($fakeDocx, 'rules-society', 'fake.docx');
        } catch (InvalidArgumentException $e) {
            $rejectedDocx = true;
        }
        assert_true($rejectedDocx, 'ZIP missing word/document.xml rejected as DOCX');

        // Reject HTML/script payload disguised as .txt
        $htmlTxt = $tmpBase . '/xss.txt';
        file_put_contents($htmlTxt, "<html><body><script>alert(1)</script></body></html>");
        $rejectedTxt = false;
        try {
            TenantManager::storeGoverningDocument($htmlTxt, 'rules-society', 'xss.txt');
        } catch (InvalidArgumentException $e) {
            $rejectedTxt = true;
        }
        assert_true($rejectedTxt, 'HTML/script payload disguised as TXT rejected');

        // Update tenant config with PDF and verify listTenants enrichment + Standalone ZIP inclusion
        $reloaded = TenantManager::updateGoverningDocument('rules-society', $storedPdf['url'], $storedPdf['name'], 'KRS Constitution (Amended 2026)');
        assert_eq($storedPdf['url'], $reloaded->governingDocumentUrl, 'Reloaded TenantConfig exposes governingDocumentUrl');
        assert_eq('KRS Constitution (Amended 2026)', $reloaded->governingRule, 'Reloaded TenantConfig exposes updated governingRule');

        $listed = TenantManager::listTenants(null);
        $match = array_values(array_filter($listed, static fn($row) => ($row['slug'] ?? '') === 'rules-society'));
        assert_eq(1, count($match), 'Tenant appears in listTenants');
        assert_eq('scheduled', $match[0]['pollsStatus'], 'listTenants reports scheduled pollsStatus during Review Mode');
        assert_eq($storedPdf['url'], $match[0]['governingDocumentUrl'], 'listTenants includes governingDocumentUrl');
        assert_true(!empty($match[0]['createdAt']), 'listTenants includes createdAt');

        // TenantConfig rejects cross-tenant or javascript: governingDocumentUrl
        $badCfg = TenantConfig::fromArray([
            'tenantId' => 'rules-society',
            'organization' => [
                'name' => 'Kenya Rules Society',
                'governingDocumentUrl' => '/other-org/media/rules.pdf',
            ],
            'positions' => $payload['positions'],
        ]);
        assert_eq('', $badCfg->governingDocumentUrl, 'Cross-tenant governingDocumentUrl rejected by TenantConfig');

        // Standalone export ZIP includes uploaded governing document
        $zipPath = TenantManager::buildStandaloneExportZip('rules-society', true);
        $checkZip = new ZipArchive();
        $checkZip->open($zipPath);
        $pdfBasename = basename($storedPdf['url']);
        assert_true($checkZip->locateName("tenants/rules-society/uploads/{$pdfBasename}") !== false, 'Standalone ZIP includes uploaded constitution PDF');
        $checkZip->close();
        @unlink($zipPath);

        TenantManager::purgeTenant('rules-society');
    });

    // 15. Portal Review Mode, 3-column CSV, voter/candidate/timing edits, constitutional deadline & permanent finalization
    test_case('Portal Review Mode, 3-column CSV, edits, constitutional freeze deadline & finalization', function () {
        $futureOpen = date('c', time() + 86400 * 14);
        $futureDeadline = date('c', time() + 86400 * 7);
        $payload = [
            'tenantId'     => 'agaa-review-test',
            'isDemo'       => false,
            'organization' => [
                'name'          => 'AGAA Review Test',
                'shortCode'     => 'AGAA',
                'electionTitle' => '2027 Committee Elections',
                'timezone'      => 'Africa/Nairobi',
                'governingRule' => 'AGAA Constitution Art. 5',
            ],
            'schedule' => [
                'pollsOpenAt'             => $futureOpen,
                'tallyRevealDelaySeconds' => 0,
                'statusOverride'          => '',
            ],
            'design' => [
                'editDeadlineAt'   => $futureDeadline,
                'editDeadlineNote' => 'Constitution Art. 5.2 — freezes 7 days prior',
            ],
            'governance' => ['electionMode' => 'standalone', 'quorumEnabled' => false],
            'positions' => [[
                'id' => 'chair', 'title' => 'Chairperson', 'seats' => 1, 'minSelections' => 1, 'maxSelections' => 1,
                'candidates' => [
                    ['id' => 'c1', 'name' => 'Grace W'],
                    ['id' => 'c2', 'name' => 'Faith K'],
                ],
            ]],
        ];

        // 3-column headerless CSV (Name,Email,Y/N)
        $csv = "C.N.,cnyabz@gmail.com,Y\nA.K.,angelakiriga@gmail.com,Y\nObs One,obs@agaa.org,N\n";
        $created = TenantManager::instantiateTenant($payload, 'AGAA-PIN-999', $csv, 'https://elections.test');
        $tenant = $created['tenant'];
        assert_true($tenant->isInReviewMode(), 'New tenant starts in Review Mode');
        assert_true($tenant->isDesignEditable(), 'New tenant is editable before constitutional deadline');
        assert_eq(2, $created['voters_seeded'], '3-column CSV seeds 2 eligible voters and skips N observer');
        assert_eq('', $created['dispatch_rows'][0]['telephone'], '3-column CSV does not treat Y as telephone');

        $cnOriginalCode = $created['dispatch_rows'][0]['access_code'];

        // Add E.G,egmgem@gmail.com,Y during Review Mode
        $added = TenantManager::addVotersToTenant('agaa-review-test', "E.G,egmgem@gmail.com,Y\n", 'https://elections.test');
        assert_eq(1, $added['added'], 'Added E.G voter cleanly');
        assert_eq(3, $added['voters_total'], 'Total accredited roll is now 3');
        $egToken = $added['added_dispatch_rows'][0]['access_code'];
        assert_true(str_starts_with($egToken, 'AGAA-'), 'New voter received AGAA-prefixed access code');

        // Verify C.N.'s deterministic code did NOT change
        $reloadedAfterAdd = TenantManager::loadTenant('agaa-review-test');
        $allDispatch = TenantManager::rebuildDispatchRows($reloadedAfterAdd, 'https://elections.test');
        assert_eq($cnOriginalCode, $allDispatch[0]['access_code'], 'Existing voter deterministic access code preserved');
        assert_eq('egmgem@gmail.com', $allDispatch[2]['email'], 'Added voter email persisted for dispatch');

        // Official ballot MUST be blocked while still in editable Review Mode (rehearsal stays in Practice mode)
        $engine = new VoteEngine($reloadedAfterAdd);
        assert_true(!$reloadedAfterAdd->isPollsOpenBySchedule(false), 'Editable Review Mode blocks official voting before finalization');
        $blockedOfficialInReview = false;
        try {
            $engine->castBallot($egToken, ['chair' => ['Grace W']], false);
        } catch (ElectionRuleException $e) {
            $blockedOfficialInReview = str_contains($e->getMessage(), 'Review Mode');
        }
        assert_true($blockedOfficialInReview, 'Official castBallot rejected while portal is still in editable Review Mode');
        $practicePos = $reloadedAfterAdd->getPracticePositions()[0];
        $practiceCast = $engine->castBallot($egToken, [$practicePos['id'] => [$practicePos['candidates'][0]['name']]], true);
        assert_true(!empty($practiceCast['is_test']), 'Practice rehearsal ballot succeeds without touching official ballot box');
        assert_eq(0, (int)$engine->getAggregateTurnout()['ballots_cast'], 'Official ballot box remains untouched during Review Mode');

        // Update candidate list and timings in Review Mode
        $updatedCands = TenantManager::updateTenantPositionsAndCandidates('agaa-review-test', [[
            'id' => 'chair', 'title' => 'National Chairperson', 'seats' => 1, 'min' => 1, 'max' => 1,
            'candidates' => [
                ['id' => 'c1', 'name' => 'Grace Wanjiku', 'subtitle' => 'Incumbent'],
                ['id' => 'c2', 'name' => 'Faith Kamau', 'subtitle' => 'Treasurer'],
                ['id' => '', 'name' => 'Mercy Otieno', 'subtitle' => 'New Nominee'],
            ],
        ]]);
        assert_eq(3, count($updatedCands->positions[0]['candidates']), 'Candidate list updated to 3 nominees');
        assert_eq('National Chairperson', $updatedCands->positions[0]['title'], 'Position title updated');

        $updatedTiming = TenantManager::updateTenantTimingsAndRules('agaa-review-test', [
            'edit_deadline_note' => 'Constitution Art. 5.2 (Revised)',
            'tally_reveal_delay_min' => '15',
        ]);
        assert_eq(900, $updatedTiming->tallyRevealDelaySeconds, 'Tally reveal delay updated');
        assert_eq('Constitution Art. 5.2 (Revised)', $updatedTiming->editDeadlineNote, 'Deadline note updated');

        // Test constitutional deadline enforcement by setting deadline in the past
        $expiredTenant = TenantManager::updateTenantTimingsAndRules('agaa-review-test', [
            'edit_deadline_at' => date('Y-m-d\TH:i', time() - 3600),
        ]);
        assert_true($expiredTenant->isEditDeadlinePassed(), 'Past constitutional deadline detected');
        assert_true(!$expiredTenant->isDesignEditable(), 'Design automatically locks once constitutional deadline passes');

        $blockedByDeadline = false;
        try {
            TenantManager::addVotersToTenant('agaa-review-test', "Late Voter,late@agaa.org,Y", 'https://elections.test');
        } catch (ElectionRuleException $e) {
            $blockedByDeadline = str_contains($e->getMessage(), 'Constitutional modification deadline');
        }
        assert_true($blockedByDeadline, 'Adding voter blocked server-side after constitutional deadline');

        // Confirm Design & Finalize Portal (wipes rehearsal ballots & bakes in stone)
        $finalized = TenantManager::finalizeTenantDesign('agaa-review-test', 'Returning Officer', true);
        assert_true($finalized->isDesignFinalized(), 'Tenant marked finalized');
        assert_true(!$finalized->isDesignEditable(), 'Finalized tenant is immutable');
        assert_true(!$finalized->isPollsOpenBySchedule(false), 'Finalized future election enforces scheduled time-bar');

        $freshEngine = new VoteEngine($finalized);
        assert_eq(0, (int)$freshEngine->getAggregateTurnout()['ballots_cast'], 'Finalization cleared rehearsal test ballots');

        $blockedAfterFinalize = false;
        try {
            TenantManager::updateTenantTimingsAndRules('agaa-review-test', ['org_name' => 'Tampered']);
        } catch (ElectionRuleException $e) {
            $blockedAfterFinalize = str_contains($e->getMessage(), 'baked in stone');
        }
        assert_true($blockedAfterFinalize, 'Finalized portal permanently blocks timing/config edits');

        TenantManager::purgeTenant('agaa-review-test');
    });

    // 16. Integrated Nominations Workflow: good-standing dropdown, Accept/Decline, folder/ZIP ingestion & auto-population
    test_case('Integrated Nominations Workflow: good-standing roll, Accept/Decline, folder ZIP & auto-populate nominees', function () use ($tmpBase) {
        $futureOpen = date('c', time() + 86400 * 14);
        $payload = [
            'tenantId'     => 'nom-workflow-test',
            'isDemo'       => false,
            'organization' => [
                'name'          => 'Alumni Governance Association',
                'shortCode'     => 'AGA',
                'electionTitle' => '2027 Executive Elections',
            ],
            'schedule' => ['pollsOpenAt' => $futureOpen, 'tallyRevealDelaySeconds' => 0, 'statusOverride' => ''],
            'governance' => ['electionMode' => 'standalone', 'quorumEnabled' => false],
            'modules' => ['nominees' => true, 'nominations' => true, 'register' => true, 'safeguards' => true, 'practice' => true],
            'positions' => [
                [
                    'id' => 'chairperson', 'title' => 'Chairperson', 'seats' => 1, 'minSelections' => 1, 'maxSelections' => 1,
                    'candidates' => [['id' => 'p1', 'name' => 'Placeholder Chair']],
                ],
                [
                    'id' => 'exec_comm', 'title' => 'Executive Committee', 'seats' => 2, 'minSelections' => 1, 'maxSelections' => 2,
                    'candidates' => [['id' => 'p2', 'name' => 'Placeholder Comm 1'], ['id' => 'p3', 'name' => 'Placeholder Comm 2']],
                ],
            ],
        ];
        $csv = "Jane Wanjiku,jane@aga.org,Y\nPeter Otieno,peter@aga.org,Y\nMary Njeri,mary@aga.org,Y\nDavid Kamau,david@aga.org,Y\nGuest Observer,obs@aga.org,N\n";
        $created = TenantManager::instantiateTenant($payload, 'AGA-PIN-2027', $csv, 'https://elections.test');
        $tenant = $created['tenant'];
        $nom = new NominationEngine($tenant);

        // Only 4 good-standing members returned (observer excluded, no email in public list)
        $members = $nom->getGoodStandingMembers(false);
        assert_eq(4, count($members), 'Exactly 4 good-standing members listed');
        assert_true(!array_key_exists('email', $members[0]), 'Public good-standing list exposes zero email PII');

        $byName = [];
        foreach ($members as $m) {
            $byName[$m['member_name']] = (int)$m['id'];
        }

        // Email-only lookup MUST be rejected (anti-impersonation); require Personal Access Code
        assert_true($nom->verifyNominator('david@aga.org') === null, 'Unauthenticated email-only nominator lookup rejected');
        assert_true($nom->verifyNominator('obs@aga.org') === null, 'Non-voting observer rejected as nominator');
        $davidCode = '';
        foreach ($created['dispatch_rows'] as $dr) {
            if (($dr['member_name'] ?? '') === 'David Kamau') {
                $davidCode = (string)$dr['access_code'];
            }
        }
        assert_true($davidCode !== '', 'David Kamau received a personal access code');
        $verified = $nom->verifyNominator($davidCode);
        assert_true($verified !== null && $verified['member_name'] === 'David Kamau', 'Nominator verified strictly by Personal Access Code');

        $sub1 = $nom->submitNominationForm($byName['David Kamau'], [
            'chairperson' => [$byName['Jane Wanjiku']],
            'exec_comm'   => [$byName['Peter Otieno'], $byName['Mary Njeri']],
        ], 'online');
        assert_eq(3, $sub1['submitted_count'], '3 nominations recorded across 2 positions');

        $sub2 = $nom->submitNominationForm($byName['Mary Njeri'], [
            'chairperson' => [$byName['David Kamau']],
        ], 'online');
        assert_eq(1, $sub2['submitted_count'], 'Second member nominated David Kamau for Chair');

        // Close nominations period -> new online nomination blocked
        $nom->setNominationsOpen(false);
        $blockedAfterClose = false;
        try {
            $nom->submitNominationForm($byName['Peter Otieno'], ['chairperson' => [$byName['Mary Njeri']]], 'online');
        } catch (ElectionRuleException $e) {
            $blockedAfterClose = str_contains($e->getMessage(), 'closed');
        }
        assert_true($blockedAfterClose, 'Online nominations blocked once nomination period closes');

        // Committee marks Accept / Decline
        $nom->setNomineeDecision('chairperson', $byName['Jane Wanjiku'], 'accepted');
        $nom->setNomineeDecision('chairperson', $byName['David Kamau'], 'declined');
        $nom->setNomineeDecision('exec_comm', $byName['Peter Otieno'], 'accepted');
        $nom->setNomineeDecision('exec_comm', $byName['Mary Njeri'], 'accepted');

        $reg = $nom->getCommitteeNominationsByPosition();
        assert_eq('Chairperson', $reg['positions'][0]['position_title'], 'Chair listed first in committee register');
        assert_eq('Executive Committee', $reg['positions'][1]['position_title'], 'Exec Comm listed second');
        assert_eq(3, $reg['summary']['accepted_count'], '3 accepted nominees');
        assert_eq(1, $reg['summary']['declined_count'], '1 declined nominee');

        // Build a real ZIP bundle containing flat files (Jane) + per-nominee subfolder + DOCX (Peter)
        $tinyPng = base64_decode('iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mP8z8BQDwAEhQGAhKmMIQAAAABJRU5ErkJggg==');
        $docxTmp = $tmpBase . '/peter_goals.docx';
        $dzip = new ZipArchive();
        $dzip->open($docxTmp, ZipArchive::CREATE | ZipArchive::OVERWRITE);
        $dzip->addFromString('word/document.xml', '<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main"><w:body><w:p><w:r><w:t>Transparent financial reporting for all alumni.</w:t></w:r></w:p><w:p><w:r><w:t>Strengthen mentorship chapters nationwide.</w:t></w:r></w:p></w:body></w:document>');
        $dzip->close();

        $bundleZip = $tmpBase . '/nominees_folder.zip';
        $bzip = new ZipArchive();
        $bzip->open($bundleZip, ZipArchive::CREATE | ZipArchive::OVERWRITE);
        $bzip->addFromString('Nominees/Jane_Wanjiku.png', (string)$tinyPng);
        $bzip->addFromString('Nominees/Jane_Wanjiku.txt', "Goal 1: Modernize alumni governance.\n\nGoal 2: Expand annual scholarships.");
        $bzip->addFromString('Nominees/Peter Otieno/passport.png', (string)$tinyPng);
        $bzip->addFile($docxTmp, 'Nominees/Peter Otieno/goals.docx');
        $bzip->addFromString('Nominees/Unknown_Person.txt', 'Should be reported unmatched');
        $bzip->close();

        $ingest = $nom->ingestNomineeFolderUploads([], $bundleZip);
        assert_eq(2, $ingest['matched_photos'], 'Matched both flat and subfolder passport photos');
        assert_eq(2, $ingest['matched_writeups'], 'Matched both .txt and .docx goals write-ups');
        assert_eq(1, count($ingest['unmatched_files']), 'Unmatched file clearly reported');

        // Process & auto-populate official nominees list
        $pop = $nom->processAndPopulateNomineesList('Electoral Committee');
        assert_eq(2, $pop['populated_positions'], 'Populated both positions');
        assert_eq(3, $pop['populated_candidates'], 'Populated 3 accepted candidates (declined excluded)');
        assert_eq(2, $pop['photos_attached'], '2 passport photos attached');
        assert_eq(2, $pop['writeups_attached'], '2 goals write-ups attached');

        $reloaded = TenantManager::loadTenant('nom-workflow-test');
        assert_eq(1, count($reloaded->positions[0]['candidates']), 'Chairperson has only accepted Jane Wanjiku (declined David excluded)');
        assert_eq('Jane Wanjiku', $reloaded->positions[0]['candidates'][0]['name'], 'Jane Wanjiku populated as Chair nominee');
        assert_true(str_starts_with($reloaded->positions[0]['candidates'][0]['photo'], '/nom-workflow-test/media/nom_'), 'Sanitized passport photo URL attached to Jane Wanjiku');
        assert_true(str_contains($reloaded->positions[0]['candidates'][0]['statements'][0] ?? '', 'Modernize alumni governance'), 'TXT write-up paragraphs attached');

        $execCands = [];
        foreach ($reloaded->positions[1]['candidates'] as $ec) {
            $execCands[$ec['name']] = $ec;
        }
        assert_true(isset($execCands['Peter Otieno']) && isset($execCands['Mary Njeri']), 'Both accepted Exec Comm nominees populated');
        assert_true(str_contains($execCands['Peter Otieno']['statements'][0] ?? '', 'Transparent financial reporting'), 'DOCX goals write-up extracted & attached to Peter Otieno');

        // Finalize portal -> subsequent nomination processing strictly blocked
        TenantManager::finalizeTenantDesign('nom-workflow-test', 'Electoral Committee', true);
        $lockedNom = new NominationEngine(TenantManager::loadTenant('nom-workflow-test'));
        $blockedFinal = false;
        try {
            $lockedNom->setNomineeDecision('chairperson', $byName['Jane Wanjiku'], 'declined');
        } catch (ElectionRuleException $e) {
            $blockedFinal = true;
        }
        assert_true($blockedFinal, 'Finalized portal locks nomination decisions');

        TenantManager::purgeTenant('nom-workflow-test');
    });

    // 17. Official Winners' Dashboard, Executive Written Report, Native PDF 1.4 Generation & Results Publishing Gate
    test_case('Official Winners Dashboard, written report prose, native PDF 1.4 generation & publish gate', function () {
        $demo = TenantManager::loadDemo('/');
        $engine = new VoteEngine($demo);
        $engine->resetElectionState(true);

        // Cast 3 ballots with clear Chair and Committee winners
        $c1 = $engine->castBallot('DEMO-VOTR-0001', ['chairperson' => ['Aaron Brady'], 'general_committee' => ['Diego Haaland', 'Rodman Jordan', 'Sophia Perez']], false);
        $c2 = $engine->castBallot('DEMO-VOTR-0002', ['chairperson' => ['Aaron Brady'], 'general_committee' => ['Diego Haaland', 'Rodman Jordan', 'Vanessa Navratilova']], false);
        $c3 = $engine->castBallot('DEMO-VOTR-0003', ['chairperson' => ['Halima Duchamps'], 'general_committee' => ['Diego Haaland', 'Sophia Perez', 'Bramwel Chan']], false);
        assert_true(!empty($c1['success']) && !empty($c2['success']) && !empty($c3['success']), '3 demo ballots cast');

        // Cannot publish results before polls are formally closed
        $pubBlocked = false;
        try {
            $engine->setResultsPublished(true);
        } catch (ElectionRuleException $e) {
            $pubBlocked = str_contains($e->getMessage(), 'formally closed');
        }
        assert_true($pubBlocked, 'Results publishing strictly blocked while polls are open');

        // Close polls & build report data
        $engine->setPollsClosed(true, false, true);
        $report = ReportGenerator::buildReportData($demo, $engine);

        assert_eq(3, $report['turnout']['ballots_cast'], 'Report records 3 cast ballots');
        assert_true(count($report['winners']) >= 1, 'Winners dashboard populated');
        assert_eq('Aaron Brady', $report['winners'][0]['candidate_name'], 'Aaron Brady is Chair winner');
        assert_eq('Executive Chairperson', $report['winners'][0]['position_title'], 'Winner position title matches');
        assert_eq(2, $report['winners'][0]['votes'], 'Aaron Brady vote count accurate');
        assert_true(str_contains($report['narrative']['overview'], '3 cast valid secret ballots'), 'Executive overview prose cites exact ballots cast');
        assert_true(str_contains($report['narrative']['positions'][0], 'Aaron Brady') && str_contains($report['narrative']['positions'][0], 'Halima Duchamps'), 'Written position prose covers both winner and runner-up');

        // Render native PDF 1.4 binary
        $pdfBytes = PdfBuilder::renderElectionReportPdf($demo, $report);
        assert_true(str_starts_with($pdfBytes, '%PDF-1.4'), 'PDF starts with %PDF-1.4 header');
        assert_true(str_contains($pdfBytes, 'xref') && str_ends_with(trim($pdfBytes), '%%EOF'), 'PDF has valid xref table and %%EOF trailer');
        assert_true(str_contains($pdfBytes, "OFFICIAL WINNERS' DASHBOARD"), 'PDF includes Winners Dashboard section');
        assert_true(str_contains($pdfBytes, 'EXECUTIVE WRITTEN REPORT'), 'PDF includes Executive Written Report section');
        assert_true(str_contains($pdfBytes, 'Aaron Brady') && str_contains($pdfBytes, 'Halima Duchamps') && str_contains($pdfBytes, 'Diego Haaland'), 'PDF contains both winners and all-candidate results');
        assert_true(str_contains($pdfBytes, 'Page 1 of '), 'PDF stamps Page X of Y footer');

        // Publish results to members & verify reset clears publication flag
        $engine->setResultsPublished(true);
        assert_true($engine->isResultsPublished() === true, 'Results marked published after poll closure');
        $engine->resetElectionState(true);
        assert_true($engine->isResultsPublished() === false, 'Resetting election clears published flag');
    });

    // 18. Position-only setup (zero initial candidates) -> Nominations auto-population -> voting & finalization unlock
    test_case('Position-only setup (zero initial candidates) -> Nominations populate ballot & unlock finalization', function () {
        $payload = [
            'tenantId'     => 'pos-only-setup',
            'isDemo'       => false,
            'organization' => [
                'name'          => 'Position Only Society',
                'shortCode'     => 'POS',
                'electionTitle' => '2027 Council Elections',
            ],
            'schedule'   => ['pollsOpenAt' => date('c', time() + 86400 * 7), 'tallyRevealDelaySeconds' => 0, 'statusOverride' => ''],
            'governance' => ['electionMode' => 'standalone', 'quorumEnabled' => false],
            'positions'  => [
                ['id' => 'chair', 'title' => 'Chairperson', 'seats' => 1, 'minSelections' => 1, 'maxSelections' => 1, 'candidates' => []],
                ['id' => 'exec_comm', 'title' => 'Executive Committee', 'seats' => 2, 'minSelections' => 1, 'maxSelections' => 2, 'candidates' => []],
            ],
        ];
        $csv = "Alice One,alice@pos.org,Y\nBob Two,bob@pos.org,Y\nCarol Three,carol@pos.org,Y\n";
        $created = TenantManager::instantiateTenant($payload, 'POS-PIN-2027', $csv, 'https://elections.test');
        $tenant = $created['tenant'];

        assert_true(!$tenant->hasPopulatedCandidates(), 'Fresh position-only tenant reports candidates pending');
        assert_eq(['Chairperson', 'Executive Committee'], $tenant->positionsPendingCandidates(), 'Both positions reported pending');
        assert_true(count($tenant->getPracticePositions()[0]['candidates']) >= 2, 'Practice sandbox still provides mock candidates before nominations');

        // Official ballot casting blocked before candidates populated
        $engine = new VoteEngine($tenant);
        $voteBlocked = false;
        try {
            $engine->castBallot($created['dispatch_rows'][0]['access_code'], ['chair' => ['Alice One']], false);
        } catch (ElectionRuleException $e) {
            $voteBlocked = str_contains($e->getMessage(), 'Nominations Process');
        }
        assert_true($voteBlocked, 'Official ballot casting blocked until nominations populate candidates');

        // Finalizing design blocked before candidates populated
        $finBlocked = false;
        try {
            TenantManager::finalizeTenantDesign('pos-only-setup', 'RO', true);
        } catch (ElectionRuleException $e) {
            $finBlocked = str_contains($e->getMessage(), 'no candidates yet');
        }
        assert_true($finBlocked, 'Design finalization blocked while positions lack candidates');

        // Run nominations -> Accept -> Submit auto-population
        $nom = new NominationEngine($tenant);
        $members = $nom->getGoodStandingMembers(false);
        $byName = [];
        foreach ($members as $m) {
            $byName[$m['member_name']] = (int)$m['id'];
        }
        $nom->submitNominationForm($byName['Alice One'], [
            'chair'     => [$byName['Bob Two']],
            'exec_comm' => [$byName['Alice One'], $byName['Carol Three']],
        ], 'online');
        $nom->setNomineeDecision('chair', $byName['Bob Two'], 'accepted');
        $nom->setNomineeDecision('exec_comm', $byName['Alice One'], 'accepted');
        $nom->setNomineeDecision('exec_comm', $byName['Carol Three'], 'accepted');
        $nom->processAndPopulateNomineesList('Electoral Committee');

        $populated = TenantManager::loadTenant('pos-only-setup');
        assert_true($populated->hasPopulatedCandidates(), 'Tenant reports all positions populated after Nominations Submit');

        // Finalize design first (blocks official ballots until finalized), then official vote succeeds once polls open
        $finalized = TenantManager::finalizeTenantDesign('pos-only-setup', 'RO', true);
        assert_true($finalized->isDesignFinalized(), 'Finalization succeeds once all positions have vetted candidates');
        $eng2 = new VoteEngine($finalized);
        $cast = $eng2->castBallot($created['dispatch_rows'][0]['access_code'], [
            'chair'     => ['Bob Two'],
            'exec_comm' => ['Alice One', 'Carol Three'],
        ], false, true);
        assert_true(!empty($cast['success']), 'Official vote succeeds once nominees are populated and design finalized');

        TenantManager::purgeTenant('pos-only-setup');
    });

    // 19. Super-Admin Freeze Deadline Recovery (Issue #60)
    test_case('Super-Admin Adjust Freeze Deadline recovers early-frozen unfinalized portal before ballots are cast', function () {
        $pastDeadline = date('c', time() - 3600);
        $futureOpen   = date('c', time() + 86400 * 5);
        $laterDeadline = date('c', time() + 86400 * 10);
        $validNewDeadline = date('c', time() + 86400 * 2);

        $created = TenantManager::instantiateTenant(
            [
                'tenantId'     => 'freeze-recover-test',
                'isDemo'       => false,
                'organization' => [
                    'name'          => 'Freeze Recovery Society',
                    'shortCode'     => 'FRZ',
                    'electionTitle' => '2027 Recovery Test',
                    'timezone'      => 'Africa/Nairobi',
                ],
                'schedule' => [
                    'pollsOpenAt'             => $futureOpen,
                    'tallyRevealDelaySeconds' => 0,
                ],
                'governance' => [
                    'electionMode'  => 'standalone',
                    'quorumEnabled' => false,
                ],
                'design' => [
                    'editDeadlineAt'   => $pastDeadline,
                    'editDeadlineNote' => 'Early rehearsal freeze',
                ],
                'positions' => [
                    [
                        'id'            => 'chair',
                        'title'         => 'Chairperson',
                        'seats'         => 1,
                        'minSelections' => 1,
                        'maxSelections' => 1,
                        'candidates'    => [
                            ['id' => 'c1', 'name' => 'Alice Chair'],
                            ['id' => 'c2', 'name' => 'Bob Chair'],
                        ],
                    ],
                ],
            ],
            'FRZ-PIN-9999',
            "Alice Chair,alice@frz.org,Y\nBob Chair,bob@frz.org,Y",
            'https://elections.ericgitonga.com',
            false,
            'active',
            null,
            'super-admin'
        );

        $t = TenantManager::loadTenant('freeze-recover-test');
        assert_true(!$t->isDesignEditable(), 'Portal with past freeze deadline starts edit-locked');

        // Reject deadline later than pollsOpenAt with helpful timestamps
        $caughtLater = '';
        try {
            TenantManager::adminAdjustEditDeadline('freeze-recover-test', $laterDeadline);
        } catch (InvalidArgumentException $e) {
            $caughtLater = $e->getMessage();
        }
        assert_true(str_contains($caughtLater, 'cannot be later than Polls Opening'), 'adminAdjustEditDeadline rejects deadline later than pollsOpenAt');

        // Reject deadline still in the past
        $caughtPast = '';
        try {
            TenantManager::adminAdjustEditDeadline('freeze-recover-test', date('c', time() - 60));
        } catch (InvalidArgumentException $e) {
            $caughtPast = $e->getMessage();
        }
        assert_true(str_contains($caughtPast, 'still in the past'), 'adminAdjustEditDeadline rejects deadline still in the past');

        // Valid future deadline unlocks the portal and logs audit entry
        $updated = TenantManager::adminAdjustEditDeadline('freeze-recover-test', $validNewDeadline);
        assert_true($updated->isDesignEditable(), 'adminAdjustEditDeadline unlocks Review Mode edits');

        $pdo = Database::forTenant($updated);
        $auditCount = (int)$pdo->query("SELECT COUNT(*) FROM audit_log WHERE action = 'ADMIN_DEADLINE_ADJUSTED'")->fetchColumn();
        assert_true($auditCount === 1, 'ADMIN_DEADLINE_ADJUSTED audit log entry recorded');

        // Adding a voter now succeeds
        $addRes = TenantManager::addVotersToTenant('freeze-recover-test', "Carol New,carol@frz.org,Y", 'https://elections.ericgitonga.com');
        assert_true(($addRes['added'] ?? 0) === 1, 'Voter addition succeeds after freeze deadline recovery');

        // Transition past freeze deadline and open polls -> cast official ballot
        $lockedForVote = TenantManager::updateTenantTimingsAndRules('freeze-recover-test', [
            'edit_deadline_at' => date('c', time() - 120),
            'polls_open_at'    => date('c', time() - 60),
        ]);
        $eng = new VoteEngine($lockedForVote);
        $cast = $eng->castBallot($created['dispatch_rows'][0]['access_code'], ['chair' => ['Alice Chair']], false);
        assert_true(!empty($cast['success']), 'Official vote cast cleanly after edit deadline passed and polls opened');

        $caughtCast = '';
        try {
            TenantManager::adminAdjustEditDeadline('freeze-recover-test', date('c', time() + 86400 * 3));
        } catch (\RuntimeException $e) {
            $caughtCast = $e->getMessage();
        }
        assert_true(str_contains($caughtCast, 'already been cast'), 'adminAdjustEditDeadline blocks changes once ballots are cast');

        // Finalizing WITH resetTestData=true MUST refuse to erase official ballots; resetTestData=false locks cleanly
        $refusedWipe = false;
        try {
            TenantManager::finalizeTenantDesign('freeze-recover-test', 'RO', true);
        } catch (ElectionRuleException $e) {
            $refusedWipe = str_contains($e->getMessage(), 'official ballots');
        }
        assert_true($refusedWipe, 'finalizeTenantDesign refuses to wipe official ballots');

        TenantManager::finalizeTenantDesign('freeze-recover-test', 'RO', false);
        $caughtFin = '';
        try {
            TenantManager::adminAdjustEditDeadline('freeze-recover-test', date('c', time() + 86400 * 3));
        } catch (\RuntimeException $e) {
            $caughtFin = $e->getMessage();
        }
        assert_true(str_contains($caughtFin, 'baked in stone'), 'adminAdjustEditDeadline blocks changes once design is finalized');

        TenantManager::purgeTenant('freeze-recover-test');
    });

    // =========================================================================
    // TEST 20: Testing-Period Full Nominations Reset (Nominees, Photos, Bios)
    // =========================================================================
    test_case('Testing-Period Nominations Reset clears entries, photos, bios & guards finalized portals', function () {
        $futureOpen = date('c', time() + 86400 * 14);
        $futureFreeze = date('c', time() + 86400 * 7);

        TenantManager::instantiateTenant(
            [
                'tenantId'     => 'nom-reset-test',
                'isDemo'       => false,
                'organization' => [
                    'name'          => 'Nominations Reset Test Society',
                    'shortCode'     => 'NRST',
                    'electionTitle' => 'NRST 2027 Elections',
                    'timezone'      => 'Africa/Nairobi',
                ],
                'schedule' => [
                    'pollsOpenAt'             => $futureOpen,
                    'tallyRevealDelaySeconds' => 0,
                ],
                'governance' => [
                    'electionMode'  => 'standalone',
                    'quorumEnabled' => false,
                ],
                'design' => [
                    'editDeadlineAt' => $futureFreeze,
                ],
                'modules' => [
                    'nominations' => true,
                    'nominees'    => true,
                ],
                'positions' => [
                    ['id' => 'chair', 'title' => 'Chairperson', 'seats' => 1, 'minSelections' => 1, 'maxSelections' => 1, 'candidates' => []],
                    ['id' => 'treasurer', 'title' => 'Treasurer', 'seats' => 1, 'minSelections' => 1, 'maxSelections' => 1, 'candidates' => []],
                ],
            ],
            'NRST-PIN-2027',
            "Alice Alpha,alice@nrst.org,Y\nBob Beta,bob@nrst.org,Y\nCarol Gamma,carol@nrst.org,Y",
            'https://elections.ericgitonga.com',
            false,
            'active',
            null,
            'super-admin'
        );

        $t = TenantManager::loadTenant('nom-reset-test');
        $nom = new \ElectionEngine\NominationEngine($t);
        assert_true($nom->canResetNominations(), 'Review-mode tenant permits testing-period nominations reset');

        // Place a mock organization logo in uploads/ to prove reset NEVER touches org_logo_*
        $uploadsDir = TenantManager::tenantDir('nom-reset-test') . '/uploads';
        @mkdir($uploadsDir, 0755, true);
        $logoFile = $uploadsDir . '/org_logo_keep.png';
        $tinyPng = base64_decode('iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mNk+M9QDwADhgGAWjR9awAAAABJRU5ErkJggg==');
        file_put_contents($logoFile, $tinyPng);

        // Submit online & committee nominations, accept, attach photo + bio, and populate ballot
        $members = $nom->getGoodStandingMembers(false);
        $aliceId = (int)$members[0]['id'];
        $bobId = (int)$members[1]['id'];
        $carolId = (int)$members[2]['id'];

        $nom->submitNominationForm($carolId, ['chair' => [$aliceId], 'treasurer' => [$bobId]], 'online');
        $nom->submitNominationForm(0, ['chair' => [$aliceId]], 'committee');
        $nom->setNomineeDecision('chair', $aliceId, 'accepted');
        $nom->setNomineeDecision('treasurer', $bobId, 'accepted');

        $tmpPhoto = tempnam(sys_get_temp_dir(), 'nrst_photo_');
        file_put_contents($tmpPhoto, $tinyPng);
        try {
            $nom->updateNomineeProfileManual('chair', $aliceId, "Alice's leadership manifesto paragraph 1.\n\nParagraph 2.", $tmpPhoto);
            $nom->updateNomineeProfileManual('treasurer', $bobId, "Bob's fiscal transparency plan.", $tmpPhoto);
        } finally {
            @unlink($tmpPhoto);
        }

        $pop = $nom->processAndPopulateNomineesList('Electoral Committee');
        assert_true($pop['populated_candidates'] === 2 && $pop['photos_attached'] === 2 && $pop['writeups_attached'] === 2, 'Accepted nominees, photos, and bios populated');

        $tPop = TenantManager::loadTenant('nom-reset-test');
        assert_true($tPop->hasPopulatedCandidates(), 'Tenant has populated candidates before reset');
        $nomPhotosBefore = glob($uploadsDir . '/nom_*.png') ?: [];
        assert_true(count($nomPhotosBefore) >= 2, 'Uploaded nominee photos exist on disk before reset');

        // Execute testing-period full nominations reset
        $resetRes = $nom->resetNominationsState('Electoral Committee');
        assert_true($resetRes['cleared_nominations'] === 3, 'All 3 nomination rows cleared');
        assert_true($resetRes['cleared_decisions'] === 2, 'All 2 decision rows cleared');
        assert_true($resetRes['cleared_bios'] === 2, 'All 2 write-up bios cleared');
        assert_true($resetRes['cleared_candidates'] === 2, 'All 2 populated ballot candidates cleared');
        assert_true($resetRes['deleted_photos'] >= 2, 'Uploaded nominee photo files deleted from disk');

        // Verify clean post-reset state across DB, filesystem, and config.json
        $tAfter = TenantManager::loadTenant('nom-reset-test');
        assert_true(!$tAfter->hasPopulatedCandidates(), 'Official ballot candidates cleared back to empty awaiting nominations');
        assert_true(count($tAfter->positions) === 2, 'Election positions preserved intact after reset');
        assert_true(is_file($logoFile), 'Organization logo in uploads/ strictly preserved');
        assert_true(empty(glob($uploadsDir . '/nom_*.png') ?: []), 'Zero nom_*.png files remain in uploads/');

        $nomAfter = new \ElectionEngine\NominationEngine($tAfter);
        $regAfter = $nomAfter->getCommitteeNominationsByPosition();
        assert_true((int)$regAfter['summary']['total_entries'] === 0, 'Nominations register is completely empty');
        assert_true($nomAfter->isNominationsOpen(), 'Nominations period automatically reopened for next test run');
        assert_true($nomAfter->getLastProcessedAt() === '', 'Last processed timestamp cleared');

        $pdoAfter = Database::forTenant($tAfter);
        $resetAudit = (int)$pdoAfter->query("SELECT COUNT(*) FROM audit_log WHERE action = 'NOMINATIONS_RESET'")->fetchColumn();
        assert_true($resetAudit === 1, 'NOMINATIONS_RESET audit entry recorded');

        // Re-populate and finalize -> reset must now be strictly prohibited
        $nomAfter->submitNominationForm($carolId, ['chair' => [$aliceId], 'treasurer' => [$bobId]], 'online');
        $nomAfter->setNomineeDecision('chair', $aliceId, 'accepted');
        $nomAfter->setNomineeDecision('treasurer', $bobId, 'accepted');
        $nomAfter->processAndPopulateNomineesList('Electoral Committee');
        TenantManager::finalizeTenantDesign('nom-reset-test', 'RO', true);

        $tFinal = TenantManager::loadTenant('nom-reset-test');
        $nomFinal = new \ElectionEngine\NominationEngine($tFinal);
        assert_true(!$nomFinal->canResetNominations(), 'Finalized portal reports canResetNominations() = false');
        $caughtFinal = '';
        try {
            $nomFinal->resetNominationsState('RO');
        } catch (ElectionRuleException $e) {
            $caughtFinal = $e->getMessage();
        }
        assert_true(str_contains($caughtFinal, 'finalized'), 'Finalized portal strictly throws ElectionRuleException on resetNominationsState()');
        assert_true(TenantManager::loadTenant('nom-reset-test')->hasPopulatedCandidates(), 'Finalized portal candidates remain completely untouched');

        TenantManager::purgeTenant('nom-reset-test');
    });

    // =========================================================================
    // TEST 21: 48h Voting Window (#66), Winners-Only Mode (#67), Audit PDF (#68), Self-Nomination (#70)
    // =========================================================================
    test_case('48h voting window expiry, self-nomination governance, Winners-Only PDF & Operational Audit PDF', function () {
        $futureOpen = date('c', time() + 86400 * 7);
        $futureClose = date('c', time() + 86400 * 9); // 48h voting window

        $created = TenantManager::instantiateTenant(
            [
                'tenantId'     => 'agaa-ec-v010',
                'isDemo'       => false,
                'organization' => [
                    'name'          => 'AGAA EC Readiness Test',
                    'shortCode'     => 'AGEC',
                    'electionTitle' => 'AGEC 2027 Elections',
                    'timezone'      => 'Africa/Nairobi',
                ],
                'schedule' => [
                    'pollsOpenAt'             => $futureOpen,
                    'pollsCloseAt'            => $futureClose,
                    'votingWindowHours'       => 48,
                    'tallyRevealDelaySeconds' => 0,
                ],
                'governance' => [
                    'electionMode'        => 'standalone',
                    'quorumEnabled'       => false,
                    'allowSelfNomination' => true,
                    'publicReportMode'    => 'winners_only',
                ],
                'modules' => [
                    'nominations' => true,
                    'nominees'    => true,
                    'guide'       => true,
                ],
                'positions' => [
                    ['id' => 'chair', 'title' => 'Chairperson', 'seats' => 1, 'minSelections' => 1, 'maxSelections' => 1, 'candidates' => []],
                ],
            ],
            'AGEC-PIN-2027',
            "Alice One,alice@agec.org,Y\nBob Two,bob@agec.org,Y",
            'https://elections.ericgitonga.com',
            false,
            'active',
            null,
            'super-admin'
        );

        $t = TenantManager::loadTenant('agaa-ec-v010');
        assert_true($t->hasScheduledClose(), 'Scheduled close parsed cleanly');
        assert_true($t->votingWindowHours === 48, '48-hour voting window detected');
        assert_true(str_contains($t->votingWindowSummaryLabel(), '48-hour'), 'Voting window summary label describes 48-hour window');
        assert_true($t->publicReportMode === 'winners_only', 'Public report mode parsed as winners_only');
        assert_true($t->allowSelfNomination === true, 'allowSelfNomination defaults/parses true');

        // Self-nomination succeeds when allowSelfNomination is true
        $nom = new \ElectionEngine\NominationEngine($t);
        $members = $nom->getGoodStandingMembers(false);
        $aliceId = (int)$members[0]['id'];
        $bobId = (int)$members[1]['id'];
        $selfSub = $nom->submitNominationForm($aliceId, ['chair' => [$aliceId]], 'online');
        assert_true($selfSub['submitted_count'] === 1, 'Self-nomination allowed when allowSelfNomination=true');

        // Disable self-nomination -> self-nomination blocked while nominating another member works
        TenantManager::updateTenantTimingsAndRules('agaa-ec-v010', ['allow_self_nomination' => false]);
        $tNoSelf = TenantManager::loadTenant('agaa-ec-v010');
        $nomNoSelf = new \ElectionEngine\NominationEngine($tNoSelf);
        $caughtSelf = '';
        try {
            $nomNoSelf->submitNominationForm($bobId, ['chair' => [$bobId]], 'online');
        } catch (ElectionRuleException $e) {
            $caughtSelf = $e->getMessage();
        }
        assert_true(str_contains($caughtSelf, 'Self-nomination is not permitted'), 'Self-nomination rejected when allowSelfNomination=false');
        $otherSub = $nomNoSelf->submitNominationForm($bobId, ['chair' => [$aliceId]], 'online');
        assert_true($otherSub['submitted_count'] === 1, 'Nominating another member still succeeds when self-nomination disabled');

        // Populate candidates, shift window into the past to simulate expired 48h window, then finalize
        $nomNoSelf->setNomineeDecision('chair', $aliceId, 'accepted');
        $nomNoSelf->processAndPopulateNomineesList('Electoral Committee');
        TenantManager::updateTenantTimingsAndRules('agaa-ec-v010', [
            'polls_open_at'       => date('Y-m-d\TH:i', time() - 86400 * 4),
            'voting_window_hours' => '48',
        ]);
        TenantManager::finalizeTenantDesign('agaa-ec-v010', 'RO', false);
        $tFin = TenantManager::loadTenant('agaa-ec-v010');
        assert_true($tFin->isVotingWindowExpired(), 'Finalized portal with past pollsCloseAt reports isVotingWindowExpired() = true');
        assert_true(!$tFin->isPollsOpenBySchedule(false), 'Finalized portal with expired voting window reports schedule closed');

        $engFin = new VoteEngine($tFin);
        $caughtExp = '';
        try {
            $engFin->castBallot($created['dispatch_rows'][0]['access_code'], ['chair' => ['Alice One']], false);
        } catch (ElectionRuleException $e) {
            $caughtExp = $e->getMessage();
        }
        assert_true(str_contains($caughtExp, 'scheduled voting window'), 'castBallot rejects votes after scheduled voting window expires');

        // Close polls, publish in winners_only mode, and verify both Winners-Only PDF (#67) & Operational Audit PDF (#68)
        $engFin->setPollsClosed(true, false, true);
        $engFin->setResultsPublished(true, 'winners_only');
        assert_true($engFin->getPublicReportMode() === 'winners_only', 'Public report mode persisted as winners_only');

        $reportData = \ElectionEngine\ReportGenerator::buildReportData($tFin, $engFin);
        $woPdf = \ElectionEngine\PdfBuilder::renderElectionReportPdf($tFin, $reportData, true);
        assert_true(str_starts_with($woPdf, '%PDF-1.4'), 'Winners-Only PDF is valid %PDF-1.4');
        assert_true(!str_contains($woPdf, 'FULL RESULTS BREAKDOWN'), 'Winners-Only PDF omits full all-candidates breakdown');

        $auditData = \ElectionEngine\ReportGenerator::buildOperationalAuditData($tFin, $engFin);
        assert_true(!empty($auditData['events']), 'Operational audit data includes recorded lifecycle events');
        $auditPdf = \ElectionEngine\PdfBuilder::renderOperationalAuditPdf($tFin, $auditData);
        assert_true(str_starts_with($auditPdf, '%PDF-1.4'), 'Operational Audit Log PDF is valid %PDF-1.4');
        assert_true(str_contains($auditPdf, 'CHRONOLOGICAL SYSTEM AUDIT LEDGER'), 'Operational Audit Log PDF contains chronological audit ledger');

        TenantManager::purgeTenant('agaa-ec-v010');
    });

    // 22. Audit Regression: Payment Replay/Instance-Binding, Live-Tenant Downgrade Guard, Session Version & Rate Limits (HIGH-02, MED-08, MED-10, LOW-01, LOW-02)
    test_case('Audit Regression: Payment instance-binding, downgrade lock, session_version & registration limits', function () {
        // Reserved slug 'demo-reset' must be rejected (LOW-02)
        assert_true(in_array('demo-reset', TenantConfig::RESERVED_SLUGS, true), 'demo-reset is a reserved slug');
        $caughtSlug = '';
        try {
            TenantManager::instantiateTenant(
                [
                    'tenantId'     => 'demo-reset',
                    'organization' => ['name' => 'Demo Reset Spoof', 'shortCode' => 'DRS', 'electionTitle' => 'Spoof'],
                    'positions'    => [['id' => 'chair', 'title' => 'Chair', 'seats' => 1, 'minSelections' => 1, 'maxSelections' => 1]],
                ],
                'DRS-PIN-999',
                "Alice,a@drs.org,Y",
                'https://elections.ericgitonga.com',
                false,
                'active',
                null,
                'super-admin'
            );
        } catch (InvalidArgumentException $e) {
            $caughtSlug = $e->getMessage();
        }
        assert_true(stripos($caughtSlug, 'reserved') !== false, 'Instantiating reserved slug demo-reset is rejected');

        // Organizer password reset & suspension bump session_version (MED-08)
        $u = \ElectionEngine\PlatformAuth::createUser('audituser@example.org', 'Audit Org User', 'Audit Org', 'InitPass#2027', 'admin', true);
        $v0 = (int)(\ElectionEngine\PlatformAuth::getUserById((int)$u['id'])['session_version'] ?? 0);
        assert_true($v0 >= 1, 'New user starts with session_version >= 1');
        assert_true(\ElectionEngine\PlatformAuth::resetUserPassword((int)$u['id'], 'NewPass#2027'), 'resetUserPassword succeeds for real user');
        $v1 = (int)(\ElectionEngine\PlatformAuth::getUserById((int)$u['id'])['session_version'] ?? 0);
        assert_true($v1 === $v0 + 1, 'resetUserPassword increments session_version');
        assert_true(!\ElectionEngine\PlatformAuth::resetUserPassword(999999, 'Missing#2027'), 'resetUserPassword returns false for nonexistent user');
        assert_true(!\ElectionEngine\PlatformAuth::setUserStatus(999999, 'approved'), 'setUserStatus returns false for nonexistent user');

        // 3-tier registration anti-spam rate limit (<= 2 per 15 min per IP) (LOW-01)
        $ipTest = '198.51.100.42';
        $t1 = \ElectionEngine\PlatformAuth::mintRegistrationTrap();
        $r1 = \ElectionEngine\PlatformAuth::verifyRegistrationAntiSpam(['reg_trap' => $t1['trap'], 'reg_human' => $t1['human'], 'website' => '', 'reg_name' => 'Grace Wanjiru', 'reg_org' => 'Kilimani Club'], $ipTest, false);
        assert_true($r1 === null, 'First registration from IP passes');
        $t2 = \ElectionEngine\PlatformAuth::mintRegistrationTrap();
        $r2 = \ElectionEngine\PlatformAuth::verifyRegistrationAntiSpam(['reg_trap' => $t2['trap'], 'reg_human' => $t2['human'], 'website' => '', 'reg_name' => 'Daniel Mwangi', 'reg_org' => 'Kilimani Club'], $ipTest, false);
        assert_true($r2 === null, 'Second registration from IP passes');
        $t3 = \ElectionEngine\PlatformAuth::mintRegistrationTrap();
        $r3 = \ElectionEngine\PlatformAuth::verifyRegistrationAntiSpam(['reg_trap' => $t3['trap'], 'reg_human' => $t3['human'], 'website' => '', 'reg_name' => 'Faith Njeri', 'reg_org' => 'Kilimani Club'], $ipTest, false);
        assert_true($r3 !== null && stripos($r3, 'too many') !== false, 'Third registration within 15 min from same IP blocked');

        // Sandbox -> payment submission -> approval clears sandbox nominations & rotates instanceId; replay rejected; live downgrade blocked (HIGH-02, MED-10)
        $futureOpen = (new DateTimeImmutable('+10 days', new DateTimeZone('Africa/Nairobi')))->format('c');
        $created = TenantManager::instantiateTenant(
            [
                'tenantId'     => 'pay-audit-club',
                'organization' => ['name' => 'Pay Audit Club', 'shortCode' => 'PAC', 'electionTitle' => 'PAC Election', 'timezone' => 'Africa/Nairobi'],
                'schedule'     => ['pollsOpenAt' => $futureOpen, 'tallyRevealDelaySeconds' => 0, 'statusOverride' => ''],
                'governance'   => ['electionMode' => 'standalone', 'quorumEnabled' => false],
                'modules'      => ['nominations' => true, 'nominees' => true],
                'positions'    => [['id' => 'chair', 'title' => 'Chair', 'seats' => 1, 'minSelections' => 1, 'maxSelections' => 1, 'candidates' => []]],
            ],
            'PAC-PIN-2027',
            "Alice One,alice@pac.org,Y\nBob Two,bob@pac.org,Y",
            'https://elections.ericgitonga.com',
            false,
            'sandbox',
            (int)$u['id'],
            'client'
        );
        $tSand = TenantManager::loadTenant('pay-audit-club');
        $origInstanceId = $tSand->instanceId;
        // Seed a sandbox nomination & verify it is wiped upon activation (MED-10)
        $nomSand = new \ElectionEngine\NominationEngine($tSand);
        $ms = $nomSand->getGoodStandingMembers(false);
        $nomSand->submitNominationForm((int)$ms[0]['id'], ['chair' => [(int)$ms[1]['id']]], 'committee');
        assert_true(($nomSand->getCommitteeNominationsByPosition()['summary']['total_entries'] ?? 0) === 1, 'Sandbox nomination exists prior to activation');

        $pay1 = \ElectionEngine\PlatformAuth::submitPaymentProof('pay-audit-club', (int)$u['id'], 'audituser@example.org', 'M-Pesa', 'TXAUDIT01', 'KES 35,000', 'Audit Org User');
        $pay2 = \ElectionEngine\PlatformAuth::submitPaymentProof('pay-audit-club', (int)$u['id'], 'audituser@example.org', 'M-Pesa', 'TXAUDIT02', 'KES 35,000', 'Audit Org User');
        $rev1 = \ElectionEngine\PlatformAuth::reviewPaymentSubmission((int)$pay1['id'], 'approved', 'Verified');
        assert_true($rev1['status'] === 'approved', 'First payment approved');
        $pay2Sup = \ElectionEngine\PlatformAuth::getPaymentSubmission((int)$pay2['id']);
        assert_true(($pay2Sup['status'] ?? '') === 'superseded', 'Sibling pending payment superseded atomically upon approval');
        $tActive = TenantManager::loadTenant('pay-audit-club');
        assert_true($tActive->isLiveProduction(), 'Tenant promoted to active');
        assert_true($tActive->instanceId !== $origInstanceId, 'Activation rotates tenant instanceId');
        $nomActive = new \ElectionEngine\NominationEngine($tActive);
        assert_true(($nomActive->getCommitteeNominationsByPosition()['summary']['total_entries'] ?? -1) === 0, 'Sandbox nominations wiped on payment activation');

        // Re-reviewing an already approved payment MUST fail (HIGH-02)
        $caughtReplay = '';
        try {
            \ElectionEngine\PlatformAuth::reviewPaymentSubmission((int)$pay1['id'], 'rejected', 'Replay attempt');
        } catch (InvalidArgumentException $e) {
            $caughtReplay = $e->getMessage();
        }
        assert_true(stripos($caughtReplay, 'already been reviewed') !== false, 'Payment decision replay blocked');

        // Downgrading a finalized live election back to sandbox MUST be blocked
        $nomActive->submitNominationForm((int)$ms[0]['id'], ['chair' => [(int)$ms[1]['id']]], 'committee');
        $nomActive->setNomineeDecision('chair', (int)$ms[1]['id'], 'accepted');
        $nomActive->processAndPopulateNomineesList('Committee');
        TenantManager::finalizeTenantDesign('pay-audit-club', 'RO', false);
        $caughtDown = '';
        try {
            TenantManager::updateBillingStatus('pay-audit-club', 'sandbox');
        } catch (RuntimeException $e) {
            $caughtDown = $e->getMessage();
        }
        assert_true($caughtDown !== '', 'Downgrading a finalized live election back to sandbox is blocked');
        TenantManager::purgeTenant('pay-audit-club');

        // Purging a sandbox tenant with pending payments retires those pending payments (HIGH-02)
        TenantManager::instantiateTenant(
            [
                'tenantId'     => 'pay-purge-club',
                'organization' => ['name' => 'Pay Purge Club', 'shortCode' => 'PPC', 'electionTitle' => 'PPC Election', 'timezone' => 'Africa/Nairobi'],
                'schedule'     => ['pollsOpenAt' => $futureOpen, 'tallyRevealDelaySeconds' => 0, 'statusOverride' => ''],
                'governance'   => ['electionMode' => 'standalone', 'quorumEnabled' => false],
                'positions'    => [['id' => 'chair', 'title' => 'Chair', 'seats' => 1, 'minSelections' => 1, 'maxSelections' => 1, 'candidates' => []]],
            ],
            'PPC-PIN-2027',
            "Alice One,alice@ppc.org,Y",
            'https://elections.ericgitonga.com',
            false,
            'sandbox',
            (int)$u['id'],
            'client'
        );
        $payPurge = \ElectionEngine\PlatformAuth::submitPaymentProof('pay-purge-club', (int)$u['id'], 'audituser@example.org', 'M-Pesa', 'TXPURGE01', 'KES 35,000', 'Audit Org User');
        TenantManager::purgeTenant('pay-purge-club');
        $payPurgeRow = \ElectionEngine\PlatformAuth::getPaymentSubmission((int)$payPurge['id']);
        assert_true(($payPurgeRow['status'] ?? '') === 'superseded', 'Purging tenant retires remaining pending payment submissions');
    });

    // 23. Audit Regression: WITHOUT ROWID Run-Offs, Stale Round Rejection, All-Abstention Header, Atomic Publish & Timezone/Close Validation (HIGH-03, HIGH-08, MED-01, MED-03, MED-04)
    test_case('Audit Regression: WITHOUT ROWID run-offs, stale round ID, all-abstention header, atomic publish & timezone parsing', function () {
        // Explicit timezone parsing & invalid pollsCloseAt rejection (MED-03)
        $caughtClose = '';
        try {
            TenantConfig::fromArray([
                'organization' => ['name' => 'Bad Close Org', 'shortCode' => 'BCO', 'electionTitle' => 'T', 'timezone' => 'UTC'],
                'schedule'     => ['pollsOpenAt' => '2027-03-01T08:00:00', 'pollsCloseAt' => 'not-a-valid-date'],
                'positions'    => [['id' => 'chair', 'title' => 'Chair', 'seats' => 1, 'minSelections' => 1, 'maxSelections' => 1, 'candidates' => [['name' => 'A']]]],
            ], ['appSecret' => str_repeat('a', 64), 'registrarPinHash' => password_hash('123456', PASSWORD_DEFAULT)], sys_get_temp_dir(), '/bco');
        } catch (InvalidArgumentException $e) {
            $caughtClose = $e->getMessage();
        }
        assert_true(stripos($caughtClose, 'polls closing time') !== false, 'Malformed explicit pollsCloseAt rejected');

        $tUtc = TenantConfig::fromArray([
            'organization' => ['name' => 'UTC Org', 'shortCode' => 'UTO', 'electionTitle' => 'T', 'timezone' => 'UTC'],
            'schedule'     => ['pollsOpenAt' => '2027-03-01T08:00:00', 'pollsCloseAt' => '2027-03-03T08:00:00'],
            'positions'    => [['id' => 'chair', 'title' => 'Chair', 'seats' => 1, 'minSelections' => 1, 'maxSelections' => 1, 'candidates' => [['name' => 'A']]]],
        ], ['appSecret' => str_repeat('b', 64), 'registrarPinHash' => password_hash('123456', PASSWORD_DEFAULT)], sys_get_temp_dir(), '/uto');
        $tNbo = TenantConfig::fromArray([
            'organization' => ['name' => 'NBO Org', 'shortCode' => 'NBO', 'electionTitle' => 'T', 'timezone' => 'Africa/Nairobi'],
            'schedule'     => ['pollsOpenAt' => '2027-03-01T08:00:00', 'pollsCloseAt' => '2027-03-03T08:00:00'],
            'positions'    => [['id' => 'chair', 'title' => 'Chair', 'seats' => 1, 'minSelections' => 1, 'maxSelections' => 1, 'candidates' => [['name' => 'A']]]],
        ], ['appSecret' => str_repeat('c', 64), 'registrarPinHash' => password_hash('123456', PASSWORD_DEFAULT)], sys_get_temp_dir(), '/nbo');
        assert_true($tUtc->pollsOpenTimestamp - $tNbo->pollsOpenTimestamp === 10800, 'Offset-free timestamp parsed in tenant timezone (UTC vs Africa/Nairobi = +3h)');

        // Create finalized live tenant with minSelections=0 (abstention allowed) + runoffs enabled
        $pastOpen = (new DateTimeImmutable('-1 hour', new DateTimeZone('Africa/Nairobi')))->format('c');
        $created = TenantManager::instantiateTenant(
            [
                'tenantId'     => 'runoff-audit',
                'organization' => ['name' => 'Runoff Audit Org', 'shortCode' => 'RAO', 'electionTitle' => 'RAO 2027', 'timezone' => 'Africa/Nairobi'],
                'schedule'     => ['pollsOpenAt' => $pastOpen, 'tallyRevealDelaySeconds' => 0, 'statusOverride' => 'open'],
                'governance'   => ['electionMode' => 'standalone', 'quorumEnabled' => false, 'enableRunoffs' => true],
                'positions'    => [[
                    'id' => 'chair', 'title' => 'Chair', 'seats' => 1, 'minSelections' => 0, 'maxSelections' => 1,
                    'candidates' => [['id' => 'c1', 'name' => 'Cand A'], ['id' => 'c2', 'name' => 'Cand B']],
                ]],
            ],
            'RAO-PIN-2027',
            "V1,v1@rao.org,Y\nV2,v2@rao.org,Y\nV3,v3@rao.org,Y",
            'https://elections.ericgitonga.com',
            false,
            'active',
            null,
            'super-admin'
        );
        TenantManager::finalizeTenantDesign('runoff-audit', 'RO', false);
        $t = TenantManager::loadTenant('runoff-audit');
        $eng = new VoteEngine($t);
        $pdo = Database::forTenant($t);

        // Verify WITHOUT ROWID schema on runoff_ballot_consumption & runoff_votes (no synthetic id column) (HIGH-03)
        $ddlCons = (string)$pdo->query("SELECT sql FROM sqlite_master WHERE type='table' AND name='runoff_ballot_consumption'")->fetchColumn();
        $ddlVotes = (string)$pdo->query("SELECT sql FROM sqlite_master WHERE type='table' AND name='runoff_votes'")->fetchColumn();
        assert_true(stripos($ddlCons, 'WITHOUT ROWID') !== false && stripos($ddlCons, 'AUTOINCREMENT') === false, 'runoff_ballot_consumption is WITHOUT ROWID');
        assert_true(stripos($ddlVotes, 'WITHOUT ROWID') !== false && stripos($ddlVotes, 'AUTOINCREMENT') === false, 'runoff_votes is WITHOUT ROWID');

        // Cast 1 vote for A, 1 vote for B, and 1 all-abstention ballot (MED-04)
        $rA = $eng->castBallot($created['dispatch_rows'][0]['access_code'], ['chair' => ['Cand A']], false);
        $rB = $eng->castBallot($created['dispatch_rows'][1]['access_code'], ['chair' => ['Cand B']], false);
        $rAbst = $eng->castBallot($created['dispatch_rows'][2]['access_code'], ['chair' => []], false);
        assert_true($rAbst['selections_count'] === 0, 'All-abstention ballot accepted when minSelections=0');
        $integrity = $eng->getBallotIntegrityStats();
        assert_true((int)$integrity['distinct_ballots'] === 3 && (int)$integrity['total_vote_rows'] === 2, 'All-abstention ballot counted in distinct_ballots (3) even with only 2 vote rows');

        // Close primary -> open tie-break run-off -> verify stale round ID rejected (MED-01)
        $eng->setPollsClosed(true, false, true);
        $r1 = $eng->launchRunoffFromTie('chair');
        $caughtStale = '';
        try {
            $eng->castRunoffBallot($created['dispatch_rows'][0]['access_code'], ['Cand A'], ((int)$r1['id']) + 99);
        } catch (ElectionRuleException $e) {
            $caughtStale = $e->getMessage();
        }
        assert_true(stripos($caughtStale, 'different or closed round') !== false, 'Stale run-off round ID rejected under lock');
        $roRec = $eng->castRunoffBallot($created['dispatch_rows'][0]['access_code'], ['Cand A'], (int)$r1['id']);
        assert_true(!empty($roRec['is_runoff']), 'Valid run-off ballot succeeds with matching round ID');
        $eng->closeRunoffRound((int)$r1['id']);

        // Atomic publication snapshot (HIGH-08)
        $eng->setResultsPublished(true, 'winners_only');
        $snap = $eng->getPublicationSnapshot();
        assert_true($snap['results_published'] === true && $snap['public_report_mode'] === 'winners_only', 'Atomic getPublicationSnapshot matches setResultsPublished');

        // Reset election refused on live voted tenant
        $caughtReset = '';
        try {
            $eng->resetElectionState(true);
        } catch (ElectionRuleException $e) {
            $caughtReset = $e->getMessage();
        }
        assert_true(stripos($caughtReset, 'Cannot reset') !== false, 'resetElectionState refuses wiping live voted tenant');

        TenantManager::purgeTenant('runoff-audit');
    });

    // 24. Audit Regression: 6+6 High-Entropy Codes, Strict CSV Allowlist, Position ID Disambiguation, Same-Name Candidates, Nomination Integrity & Bounded Uploads (MED-05, MED-09, MED-11..MED-16)
    test_case('Audit Regression: 6+6 codes, CSV validation, position disambiguation, nomination integrity & upload bounds', function () {
        // CSV eligibility allowlist rejects typos; conflicting duplicate email rejected (MED-16)
        $caughtElig = '';
        try {
            TenantManager::parseVoterCsvAndGenerateTokens("Name,Email,Eligible\nAlice,a@x.org,MAYBE", 'TST', str_repeat('a', 64), 'https://elections.ericgitonga.com/tst');
        } catch (InvalidArgumentException $e) {
            $caughtElig = $e->getMessage();
        }
        assert_true(stripos($caughtElig, 'eligibility') !== false, 'Ambiguous CSV eligibility value rejected');

        $caughtDup = '';
        try {
            TenantManager::parseVoterCsvAndGenerateTokens("Name,Email,Eligible\nAlice One,same@x.org,Y\nBob Two,same@x.org,Y", 'TST', str_repeat('a', 64), 'https://elections.ericgitonga.com/tst');
        } catch (InvalidArgumentException $e) {
            $caughtDup = $e->getMessage();
        }
        assert_true(stripos($caughtDup, 'Duplicate email') !== false, 'Conflicting duplicate email in CSV rejected');

        // Position ID disambiguation & same-name distinct candidates preserved by voter_id (MED-05)
        $cfg = TenantConfig::fromArray([
            'organization' => ['name' => 'Disambig Org', 'shortCode' => 'DMO', 'electionTitle' => 'DMO'],
            'positions'    => [
                ['id' => 'chair', 'title' => 'Chair', 'seats' => 1, 'minSelections' => 1, 'maxSelections' => 1, 'candidates' => [
                    ['id' => 'v1', 'voter_id' => 1, 'name' => 'John Kamau'],
                    ['id' => 'v2', 'voter_id' => 2, 'name' => 'John Kamau'],
                ]],
                ['id' => 'chair', 'title' => 'Chair (Branch B)', 'seats' => 1, 'minSelections' => 1, 'maxSelections' => 1, 'candidates' => []],
            ],
        ], ['appSecret' => str_repeat('d', 64), 'registrarPinHash' => password_hash('123456', PASSWORD_DEFAULT)], sys_get_temp_dir(), '/dmo');
        assert_true($cfg->positions[0]['id'] === 'chair' && $cfg->positions[1]['id'] === 'chair_2', 'Duplicate normalized position IDs disambiguated cleanly');
        assert_true(count($cfg->positions[0]['candidates']) === 2, 'Distinct voters sharing identical display name both preserved');

        // 6+6 Crockford Base32 access codes (~60-bit entropy) + nomination invariants (MED-09, MED-11, MED-12, MED-13)
        $futureOpen = (new DateTimeImmutable('+10 days', new DateTimeZone('Africa/Nairobi')))->format('c');
        $created = TenantManager::instantiateTenant(
            [
                'tenantId'     => 'nom-audit-org',
                'organization' => ['name' => 'Nom Audit Org', 'shortCode' => 'NAO', 'electionTitle' => 'NAO 2027', 'timezone' => 'Africa/Nairobi'],
                'schedule'     => ['pollsOpenAt' => $futureOpen, 'tallyRevealDelaySeconds' => 0, 'statusOverride' => ''],
                'governance'   => ['electionMode' => 'standalone', 'quorumEnabled' => false],
                'modules'      => ['nominations' => true, 'nominees' => true],
                'positions'    => [['id' => 'chair', 'title' => 'Chair', 'seats' => 1, 'minSelections' => 1, 'maxSelections' => 1, 'candidates' => []]],
            ],
            'NAO-PIN-2027',
            "Jane Wanjiku,jane1@nao.org,Y\nJane Wanjiku,jane2@nao.org,Y\nPeter Otieno,peter@nao.org,Y",
            'https://elections.ericgitonga.com',
            false,
            'active',
            null,
            'super-admin'
        );
        $code0 = (string)$created['dispatch_rows'][0]['access_code'];
        assert_true((bool)preg_match('/^NAO-[2-9A-HJKMNP-Z]{6}-[2-9A-HJKMNP-Z]{6}$/', $code0), 'New voter access code uses 6+6 unambiguous Base32 format (~60 bits)');

        $t = TenantManager::loadTenant('nom-audit-org');
        $nom = new \ElectionEngine\NominationEngine($t);
        $ms = $nom->getGoodStandingMembers(false);
        $jane1Id = (int)$ms[0]['id'];
        $jane2Id = (int)$ms[1]['id'];
        $peterId = (int)$ms[2]['id'];

        // Nominate both Janes -> accept both -> ambiguous bulk upload for "Jane Wanjiku.txt" must NOT attach to wrong person (MED-13)
        $nom->submitNominationForm($peterId, ['chair' => [$jane1Id]], 'online');
        $nom->submitNominationForm($jane1Id, ['chair' => [$jane2Id]], 'online');
        $nom->setNomineeDecision('chair', $jane1Id, 'accepted');
        $nom->setNomineeDecision('chair', $jane2Id, 'accepted');
        $tmpTxt = tempnam(sys_get_temp_dir(), 'ambig_');
        file_put_contents($tmpTxt, 'Bio text for Jane');
        $ambigRes = $nom->ingestNomineeFolderUploads([[
            'rel_path' => 'Jane_Wanjiku.txt',
            'tmp_name' => $tmpTxt,
            'error' => UPLOAD_ERR_OK,
        ]]);
        @unlink($tmpTxt);
        assert_true($ambigRes['matched_writeups'] === 0 && !empty($ambigRes['errors']) && stripos($ambigRes['errors'][0], 'ambiguous') !== false, 'Ambiguous filename matching 2 accepted nominees with same name is rejected with explicit ambiguity error');

        // Withdrawing last supporting nomination invalidates accepted decision (MED-12)
        $nom->submitNominationForm($peterId, ['chair' => [$peterId]], 'online'); // replaces Peter's nomination of Jane 1
        $regAfterIds = array_column($nom->getCommitteeNominationsByPosition()['positions'][0]['nominees'] ?? [], 'nominee_voter_id');
        assert_true(!in_array($jane1Id, $regAfterIds, true), 'Withdrawing last supporting nomination clears orphaned accepted decision');

        // Removing a voter purges their nominations cleanly (MED-12)
        TenantManager::removeVoterFromTenant('nom-audit-org', $jane1Id);
        $nomAfterRem = new \ElectionEngine\NominationEngine(TenantManager::loadTenant('nom-audit-org'));
        $regAfterRemIds = array_column($nomAfterRem->getCommitteeNominationsByPosition()['positions'][0]['nominees'] ?? [], 'nominee_voter_id');
        assert_true(!in_array($jane2Id, $regAfterRemIds, true), 'Removing nominator purges their submitted nominations');

        // Oversized image dimensions rejected before GD decode (MED-14)
        $imgPath = tempnam(sys_get_temp_dir(), 'tiny_');
        file_put_contents($imgPath, base64_decode('iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mP8z8BQDwAEhQGAhKmMIQAAAABJRU5ErkJggg=='));
        $caughtDim = '';
        try {
            \ElectionEngine\PlatformAuth::validateImageDimensions($imgPath, 0, 1);
        } catch (InvalidArgumentException $e) {
            $caughtDim = $e->getMessage();
        }
        @unlink($imgPath);
        assert_true(stripos($caughtDim, 'dimensions') !== false || stripos($caughtDim, 'resolution') !== false, 'validateImageDimensions enforces dimension caps before decode');

        TenantManager::purgeTenant('nom-audit-org');
    });

    // 25. Audit Regression: Quorum Label Sync, Full Unbounded Audit Ledger, Mailer RFC2047/From Validation, WinAnsi PDF & Clean ZIP Export (MED-20, LOW-05, LOW-07, LOW-08)
    test_case('Audit Regression: Quorum sync, unbounded audit ledger, Mailer RFC2047, WinAnsi PDF & clean ZIP export', function () {
        // Mailer From validation & RFC 2047 UTF-8 folding (LOW-07)
        $prevFrom = getenv('MAIL_FROM_EMAIL');
        putenv("MAIL_FROM_EMAIL=evil@example.org\r\nBcc: victim@example.org");
        assert_true(\ElectionEngine\Mailer::resolveValidatedFromEmail() === null, 'Mailer rejects CRLF-injected MAIL_FROM_EMAIL');
        putenv('MAIL_FROM_EMAIL=elections@ericgitonga.com');
        assert_true(\ElectionEngine\Mailer::resolveValidatedFromEmail() === 'elections@ericgitonga.com', 'Mailer accepts valid MAIL_FROM_EMAIL');
        if ($prevFrom === false) {
            putenv('MAIL_FROM_EMAIL');
        } else {
            putenv('MAIL_FROM_EMAIL=' . $prevFrom);
        }
        $encodedSubj = \ElectionEngine\Mailer::encodeMimeHeader('Élections Générales — Assemblée Annuelle de l’Association des Membres 2027 (Très Long Sujet)');
        assert_true(str_contains($encodedSubj, '=?UTF-8?B?'), 'Non-ASCII subject encoded with RFC 2047 UTF-8 Base64');
        foreach (explode("\r\n ", $encodedSubj) as $chunk) {
            assert_true(strlen($chunk) <= 76, 'Each folded RFC 2047 encoded-word chunk stays within 75-char RFC limit');
        }

        // Unbounded audit log retrieval, ReportGenerator quorum status alignment & WinAnsi PDF (MED-20, LOW-08)
        $pastOpen = (new DateTimeImmutable('-1 hour', new DateTimeZone('Africa/Nairobi')))->format('c');
        $created = TenantManager::instantiateTenant(
            [
                'tenantId'     => 'report-sync-org',
                'organization' => ['name' => 'José Álvarez Society', 'shortCode' => 'RSO', 'electionTitle' => 'RSO 2027', 'timezone' => 'Africa/Nairobi'],
                'schedule'     => ['pollsOpenAt' => $pastOpen, 'tallyRevealDelaySeconds' => 0, 'statusOverride' => 'open'],
                'governance'   => ['electionMode' => 'standalone', 'quorumEnabled' => true, 'quorumNumerator' => 1, 'quorumDenominator' => 2],
                'positions'    => [['id' => 'chair', 'title' => 'Chair', 'seats' => 1, 'minSelections' => 1, 'maxSelections' => 1, 'candidates' => [['name' => 'José María']]]],
            ],
            'RSO-PIN-2027',
            "V1,v1@rso.org,Y\nV2,v2@rso.org,Y",
            'https://elections.ericgitonga.com',
            false,
            'active',
            null,
            'super-admin'
        );
        TenantManager::finalizeTenantDesign('report-sync-org', 'RO', false);
        $t = TenantManager::loadTenant('report-sync-org');
        $eng = new VoteEngine($t);
        $eng->castBallot($created['dispatch_rows'][0]['access_code'], ['chair' => ['José María']], false);
        $eng->setPollsClosed(true, false, true);

        // Insert 520 audit events to prove full unbounded audit export doesn't truncate at 500
        $pdo = Database::forTenant($t);
        $ins = $pdo->prepare('INSERT INTO audit_log (action, details, created_at) VALUES (:a, :d, :c)');
        for ($i = 0; $i < 520; $i++) {
            $ins->execute([':a' => 'TEST_EVT', ':d' => '{"i":' . $i . '}', ':c' => '2027-01-01 00:00:00']);
        }
        $auditData = \ElectionEngine\ReportGenerator::buildOperationalAuditData($t, $eng);
        assert_true(count($auditData['events']) >= 520, 'Operational audit ledger is unbounded (includes > 500 events)');

        $pdfSample = \ElectionEngine\PdfBuilder::renderOperationalAuditPdf($t, $auditData);
        assert_true(str_starts_with($pdfSample, '%PDF-1.4') && str_contains($pdfSample, '/Encoding /WinAnsiEncoding'), 'PDF declares WinAnsiEncoding for accented Latin-1 characters');
        assert_true(str_contains($pdfSample, 'Jos' . chr(0xE9)) || str_contains($pdfSample, 'Jos\\351'), 'Accented character é preserved as WinAnsi 0xE9 instead of stripped');

        $qStats = $eng->getQuorumStats();
        assert_true(!empty($qStats['quorum_satisfied']) && !empty($qStats['is_quorum_met']), 'VoteEngine::getQuorumStats exposes both quorum_satisfied and is_quorum_met = true');
        $repData = \ElectionEngine\ReportGenerator::buildReportData($t, $eng);
        assert_true(!empty($repData['meta']['quorum_satisfied']), 'ReportGenerator meta.quorum_satisfied matches attained quorum');
        assert_true(stripos((string)($repData['narrative']['overview'] ?? ''), 'attained') !== false, 'Written report narrative accurately states quorum was duly attained');

        // Standalone ZIP export cleans up cleanly with no sibling temp file leak (LOW-05)
        $zipPath = TenantManager::buildStandaloneExportZip('report-sync-org');
        assert_true(is_file($zipPath) && filesize($zipPath) > 0, 'Standalone ZIP built cleanly');
        assert_true(!str_ends_with($zipPath, '.zip') || !is_file(substr($zipPath, 0, -4)), 'No leaked sibling temp file from tempnam()');
        @unlink($zipPath);

        TenantManager::purgeTenant('report-sync-org');
    });

    // 26. Round 2 Audit Regressions: Candidate Name Uniqueness, WITHOUT ROWID Primary Votes, Compressed PDF JS Rejection, Strict ISO Dates, Unterminated CSV, Activation Slate Wipe, Dispatch Claiming & Mailer Folding
    test_case('Round 2 Audit Regressions: unique candidate names, WITHOUT ROWID votes, compressed PDF scan, strict dates & Mailer RFC2047', function () {
        // R2-HIGH-01 & R3-HIGH-03: Write-time disambiguation prevents tally merging without mutating loaded historical names
        $disambig = TenantConfig::disambiguateCandidateNames([
            ['id' => 'v1', 'voter_id' => 1, 'name' => 'John Kamau'],
            ['id' => 'v2', 'voter_id' => 2, 'name' => 'John Kamau'],
        ]);
        assert_true(count($disambig) === 2 && $disambig[0]['name'] !== $disambig[1]['name'], 'Write-time disambiguateCandidateNames gives distinct display names');
        $cfgPreserve = TenantConfig::fromArray([
            'organization' => ['name' => 'Preserve Org', 'shortCode' => 'PRO', 'electionTitle' => 'PRO'],
            'positions'    => [[
                'id' => 'chair', 'title' => 'Chair', 'seats' => 1, 'minSelections' => 1, 'maxSelections' => 1,
                'candidates' => [
                    ['id' => 'c1', 'name' => 'Élodie'],
                    ['id' => 'c2', 'name' => 'élodie'],
                ],
            ]],
        ], ['appSecret' => str_repeat('f', 64), 'registrarPinHash' => password_hash('123456', PASSWORD_DEFAULT)], sys_get_temp_dir(), '/pro');
        assert_true($cfgPreserve->positions[0]['candidates'][0]['name'] === 'Élodie' && $cfgPreserve->positions[0]['candidates'][1]['name'] === 'élodie', 'Loading existing config preserves exact stored names so historical votes stay matched');

        // R2-MED-04: Strict ISO-8601 date validation rejects Feb 30 and relative strings
        $tz = new DateTimeZone('Africa/Nairobi');
        assert_true(TenantConfig::parseScheduleTimestamp('2027-02-30T08:00', $tz) === null, 'Impossible calendar date 2027-02-30 rejected');
        assert_true(TenantConfig::parseScheduleTimestamp('next monday', $tz) === null, 'Relative date expression rejected');
        assert_true(TenantConfig::parseScheduleTimestamp('2027-03-01T08:00', $tz) !== null, 'Valid ISO-8601 local timestamp accepted');

        // R2-MED-02: Compressed /FlateDecode PDF containing /JavaScript & #XX hex-escaped /J#61vaScript rejected
        $compStream = gzcompress('<< /S /JavaScript /JS (app.alert(1)) >>');
        $compLen = strlen((string)$compStream);
        $evilCompPdf = "%PDF-1.4\n1 0 obj << /Type /Catalog /Filter /FlateDecode /Length {$compLen} >>\nstream\n{$compStream}\nendstream\nendobj\nxref\n0 2\ntrailer << /Size 2 /Root 1 0 R >>\n%%EOF\n";
        $tmpPdf1 = tempnam(sys_get_temp_dir(), 'pdfcomp_');
        file_put_contents($tmpPdf1, $evilCompPdf);
        $caughtComp = '';
        try {
            \ElectionEngine\PlatformAuth::validateSafePdfFile($tmpPdf1);
        } catch (InvalidArgumentException $e) {
            $caughtComp = $e->getMessage();
        }
        @unlink($tmpPdf1);
        assert_true(stripos($caughtComp, 'compressed active') !== false || stripos($caughtComp, 'not permitted') !== false, 'Compressed /FlateDecode PDF with /JavaScript rejected');

        $evilHexPdf = "%PDF-1.4\n1 0 obj << /Type /Catalog /J#61vaScript (1) >> endobj\nxref\n0 2\ntrailer << /Size 2 /Root 1 0 R >>\n%%EOF\n";
        $tmpPdf2 = tempnam(sys_get_temp_dir(), 'pdfhex_');
        file_put_contents($tmpPdf2, $evilHexPdf);
        $caughtHex = '';
        try {
            \ElectionEngine\PlatformAuth::validateSafePdfFile($tmpPdf2);
        } catch (InvalidArgumentException $e) {
            $caughtHex = $e->getMessage();
        }
        @unlink($tmpPdf2);
        assert_true(stripos($caughtHex, 'not permitted') !== false, 'Hex-escaped /J#61vaScript PDF rejected');

        // R2-MED-05 & R3-MED-03: Unterminated quoted CSV rejected even with literal quote in unquoted name; duplicate observers & voters deduplicated
        $caughtQuote = '';
        try {
            TenantManager::parseVoterCsvAndGenerateTokens("Name,Email,Eligible\n\"Alice Unclosed,a@x.org,Y\nBob,b@x.org,Y", 'TST', str_repeat('a', 64), 'https://elections.ericgitonga.com/tst');
        } catch (InvalidArgumentException $e) {
            $caughtQuote = $e->getMessage();
        }
        assert_true(stripos($caughtQuote, 'unterminated quoted') !== false, 'Unterminated quoted CSV field rejected');

        $caughtLitQuote = '';
        try {
            TenantManager::parseVoterCsvAndGenerateTokens("Name,Email,Group,Eligible\nA\"B,a@x.org,\"Unclosed,Y\nBob,b@x.org,G,Y", 'TST', str_repeat('a', 64), 'https://elections.ericgitonga.com/tst');
        } catch (InvalidArgumentException $e) {
            $caughtLitQuote = $e->getMessage();
        }
        assert_true(stripos($caughtLitQuote, 'unterminated quoted') !== false, 'Literal quote inside unquoted field cannot cancel out an unterminated quoted field');

        $dedupCsv = TenantManager::parseVoterCsvAndGenerateTokens("Name,Email,Eligible\nAlice,a@x.org,Y\nAlice,a@x.org,Y\nObs,o@x.org,N\nObs,o@x.org,N", 'TST', str_repeat('a', 64), 'https://elections.ericgitonga.com/tst');
        assert_true(count($dedupCsv['seed_rows']) === 1 && count($dedupCsv['public_register']) === 2, 'Identical duplicate voters & observers each produce exactly 1 public register entry');

        // R2-LOW-02 & R3-MED-06: Mailer::formatAddressHeader quotes ASCII specials and keeps line 1 <= 76 chars even for 74-char ASCII name
        $quotedFrom = \ElectionEngine\Mailer::formatAddressHeader('Board: Elections', 'elections@ericgitonga.com');
        assert_true(str_starts_with($quotedFrom, '"Board: Elections"'), 'ASCII display name with colon is RFC 5322 quoted');
        foreach ([
            \ElectionEngine\Mailer::formatAddressHeader('Élections Générales — Association Nationale des Membres', 'elections@ericgitonga.com'),
            \ElectionEngine\Mailer::formatAddressHeader(str_repeat('A', 74), 'elections@ericgitonga.com'),
        ] as $hdrVal) {
            foreach (explode("\r\n", 'From: ' . $hdrVal) as $hLine) {
                assert_true(strlen($hLine) <= 76, 'Folded From header line <= 76 chars (got ' . strlen($hLine) . ')');
            }
        }

        // R2-HIGH-05, R2-HIGH-08, R2-HIGH-09, R2-MED-11, R2-MED-13: WITHOUT ROWID votes, activation slate wipe, voter removal candidate reconcile, atomic dispatch claim & audit PDF dispatch events
        $futureOpen = (new DateTimeImmutable('+10 days', new DateTimeZone('Africa/Nairobi')))->format('c');
        TenantManager::instantiateTenant(
            [
                'tenantId'     => 'r2-verify-org',
                'organization' => ['name' => 'R2 Verify Org', 'shortCode' => 'R2V', 'electionTitle' => 'R2V 2027', 'timezone' => 'Africa/Nairobi'],
                'schedule'     => ['pollsOpenAt' => $futureOpen, 'tallyRevealDelaySeconds' => 0, 'statusOverride' => ''],
                'governance'   => ['electionMode' => 'standalone', 'quorumEnabled' => false],
                'modules'      => ['nominations' => true, 'nominees' => true],
                'positions'    => [['id' => 'chair', 'title' => 'Chair', 'seats' => 1, 'minSelections' => 1, 'maxSelections' => 1, 'candidates' => []]],
            ],
            'R2V-PIN-2027',
            "Alice One,alice@r2v.org,Y\nBob Two,bob@r2v.org,Y",
            'https://elections.ericgitonga.com',
            false,
            'sandbox',
            null,
            'super-admin'
        );
        $tSand = TenantManager::loadTenant('r2-verify-org');
        $pdo = Database::forTenant($tSand);
        $votesDdl = (string)$pdo->query("SELECT sql FROM sqlite_master WHERE type='table' AND name='votes'")->fetchColumn();
        assert_true(stripos($votesDdl, 'WITHOUT ROWID') !== false && stripos($votesDdl, 'AUTOINCREMENT') === false, 'Primary votes table uses WITHOUT ROWID');

        // Populate rehearsal nominee & finalize sandbox -> activate -> rehearsal slate cleared AND design reset to review (R2-HIGH-05, R3-HIGH-02)
        $nomSand = new \ElectionEngine\NominationEngine($tSand);
        $ms = $nomSand->getGoodStandingMembers(false);
        $nomSand->submitNominationForm((int)$ms[0]['id'], ['chair' => [(int)$ms[1]['id']]], 'committee');
        $nomSand->setNomineeDecision('chair', (int)$ms[1]['id'], 'accepted');
        $nomSand->processAndPopulateNomineesList('Committee');
        TenantManager::finalizeTenantDesign('r2-verify-org', 'Sandbox RO', false);
        assert_true(TenantManager::loadTenant('r2-verify-org')->isDesignFinalized(), 'Sandbox finalized during rehearsal');

        TenantManager::activateTenantAfterPayment('r2-verify-org', 'R2PAY001');
        $tLive = TenantManager::loadTenant('r2-verify-org');
        assert_true(!$tLive->hasPopulatedCandidates(), 'Payment activation wipes rehearsal published nomination candidates from config.json');
        assert_true(!$tLive->isDesignFinalized() && $tLive->isDesignEditable(), 'Payment activation resets sandbox design lock back to editable Review Mode');

        // Populate nominee on live Review Mode org -> remove that voter -> candidate MUST be removed from config.json (R2-HIGH-09)
        $nomLive = new \ElectionEngine\NominationEngine($tLive);
        $nomLive->submitNominationForm((int)$ms[0]['id'], ['chair' => [(int)$ms[1]['id']]], 'online');
        $nomLive->setNomineeDecision('chair', (int)$ms[1]['id'], 'accepted');
        $nomLive->processAndPopulateNomineesList('Committee');
        assert_true(TenantManager::loadTenant('r2-verify-org')->hasPopulatedCandidates(), 'Nominee published to live config.json');
        TenantManager::removeVoterFromTenant('r2-verify-org', (int)$ms[1]['id']);
        assert_true(!TenantManager::loadTenant('r2-verify-org')->hasPopulatedCandidates(), 'Removing nominated voter reconciles published config.json candidates');

        // Atomic dispatch slot claiming prevents concurrent double-send & surfaces in audit PDF ledger (R2-MED-11, R2-MED-13)
        $engLive = new VoteEngine(TenantManager::loadTenant('r2-verify-org'));
        $slot1 = $engLive->claimDispatchSlot((int)$ms[0]['id'], 'alice@r2v.org', 'simulated', true);
        assert_true($slot1 !== null && $slot1 > 0, 'First dispatch slot claimed atomically');
        $slotDup = $engLive->claimDispatchSlot((int)$ms[0]['id'], 'alice@r2v.org', 'simulated', true);
        assert_true($slotDup === null, 'Concurrent second dispatch claim skipped while in-flight');
        $engLive->finalizeDispatchSlot($slot1, 'simulated', 'demo_simulator', 'OK');
        $auditWithDisp = \ElectionEngine\ReportGenerator::buildOperationalAuditData(TenantManager::loadTenant('r2-verify-org'), $engLive);
        $dispActions = array_filter($auditWithDisp['events'], static fn($ev) => str_starts_with((string)($ev['action'] ?? ''), 'DISPATCH_'));
        assert_true(!empty($dispActions), 'Anonymized dispatch_log events included in chronological Operational Audit ledger');

        // R2-LOW-01: canonicalPortalBaseUrl honors SINGLE_TENANT_SLUG
        $prevSingle = getenv('SINGLE_TENANT_SLUG');
        putenv('SINGLE_TENANT_SLUG=r2-verify-org');
        assert_true(!str_ends_with(TenantManager::canonicalPortalBaseUrl('r2-verify-org'), '/r2-verify-org'), 'SINGLE_TENANT_SLUG omits /<slug> from canonical portal URL');
        if ($prevSingle === false) {
            putenv('SINGLE_TENANT_SLUG');
        } else {
            putenv('SINGLE_TENANT_SLUG=' . $prevSingle);
        }

        TenantManager::purgeTenant('r2-verify-org');
    });

    // =========================================================================
    // TEST 27: Round 4 Audit Regressions (R4-H1..R4-L5)
    // =========================================================================
    test_case('Round 4 Regressions: PDF fail-closed streams, APP_CANONICAL_ORIGIN, 150-slot cap, CSV whitespace quotes, same-name register, pre-upload uniqueness, Mailer 76-char, PdfBuilder Ø, in_flight stats', function () {
        // 27a. R4-H1: PDF with >512-byte dict + unreadable FlateDecode stream fails closed; indirect /Filter fails closed; valid PdfBuilder PDF passes
        $pad = str_repeat(' ', 700);
        $badFlate = "%PDF-1.4\n1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n3 0 obj\n<< /Filter /FlateDecode {$pad} /Length 12 >>\nstream\nNOTVALIDZLIB\nendstream\nendobj\nxref\n0 1\n0000000000 65535 f \ntrailer\n<< /Root 1 0 R >>\nstartxref\n0\n%%EOF\n";
        $tmpPdf1 = tempnam(sys_get_temp_dir(), 'ee_r4pdf1_');
        file_put_contents($tmpPdf1, $badFlate);
        $threw1 = false;
        try {
            \ElectionEngine\PlatformAuth::validateSafePdfFile($tmpPdf1);
        } catch (InvalidArgumentException $e) {
            $threw1 = true;
        }
        @unlink($tmpPdf1);
        assert_true($threw1, 'PDF with >512-byte dict and unreadable FlateDecode stream fails closed');

        $indirectFilter = "%PDF-1.4\n1 0 obj\n<< /Type /Catalog >>\nendobj\n3 0 obj\n<< /Filter 9 0 R /Length 4 >>\nstream\nABCD\nendstream\nendobj\nxref\n0 1\ntrailer\n<< /Root 1 0 R >>\n%%EOF\n";
        $tmpPdf2 = tempnam(sys_get_temp_dir(), 'ee_r4pdf2_');
        file_put_contents($tmpPdf2, $indirectFilter);
        $threw2 = false;
        try {
            \ElectionEngine\PlatformAuth::validateSafePdfFile($tmpPdf2);
        } catch (InvalidArgumentException $e) {
            $threw2 = true;
        }
        @unlink($tmpPdf2);
        assert_true($threw2, 'PDF with indirect /Filter reference fails closed');

        // 27b. R4-H2: ee_canonical_base_url honors APP_CANONICAL_ORIGIN
        $prevAppUrl = getenv('APP_URL');
        $prevAppOrig = getenv('APP_CANONICAL_ORIGIN');
        $prevCanOrig = getenv('CANONICAL_ORIGIN');
        putenv('APP_URL=');
        putenv('CANONICAL_ORIGIN=');
        putenv('APP_CANONICAL_ORIGIN=https://vote.dedicated-society.org/');
        assert_eq('https://vote.dedicated-society.org', ee_canonical_base_url(), 'ee_canonical_base_url honors APP_CANONICAL_ORIGIN');
        if ($prevAppUrl === false) { putenv('APP_URL'); } else { putenv('APP_URL=' . $prevAppUrl); }
        if ($prevAppOrig === false) { putenv('APP_CANONICAL_ORIGIN'); } else { putenv('APP_CANONICAL_ORIGIN=' . $prevAppOrig); }
        if ($prevCanOrig === false) { putenv('CANONICAL_ORIGIN'); } else { putenv('CANONICAL_ORIGIN=' . $prevCanOrig); }

        // 27c. R4-H3: TenantConfig enforces MAX_TOTAL_SELECTIONS (150) across positions
        $tooManyPos = [];
        for ($pi = 1; $pi <= 4; $pi++) {
            $tooManyPos[] = ['id' => 'p' . $pi, 'title' => 'Pos ' . $pi, 'seats' => 40, 'minSelections' => 0, 'maxSelections' => 40, 'candidates' => []];
        }
        $threwCap = false;
        try {
            TenantConfig::fromArray([
                'tenantId'     => 'r4-cap-test',
                'organization' => ['name' => 'Cap Org', 'shortCode' => 'CAP', 'electionTitle' => 'Cap 2027'],
                'schedule'     => ['pollsOpenAt' => date('c', time() + 3600)],
                'positions'    => $tooManyPos,
            ], ['APP_SECRET' => str_repeat('a', 32), 'REGISTRAR_PIN_HASH' => password_hash('1234', PASSWORD_DEFAULT)], sys_get_temp_dir(), '/r4-cap-test');
        } catch (InvalidArgumentException $e) {
            $threwCap = str_contains($e->getMessage(), '150');
        }
        assert_true($threwCap, 'TenantConfig rejects total maxSelections exceeding 150');

        // 27d. R4-M1: CSV leading-whitespace unclosed quote in Group column is rejected
        $threwCsv = false;
        try {
            TenantManager::parseVoterCsvAndGenerateTokens(
                "Name,Email,Phone,Group,Eligible\nAlice,alice@x.org,0700, \"GroupA\nBob,bob@x.org,0701,GroupB,Y",
                'R4T',
                str_repeat('b', 32),
                'https://elections.ericgitonga.com/r4'
            );
        } catch (InvalidArgumentException $e) {
            $threwCsv = true;
        }
        assert_true($threwCsv, 'CSV parser rejects leading-whitespace unclosed quote in Group column');

        // 27e. R4-L4: Mailer From: & Subject: lines strictly <= 76 chars including field-name prefix
        $ascii72 = str_repeat('A', 72);
        $subjHeader = 'Subject: ' . \ElectionEngine\Mailer::encodeMimeHeader($ascii72, 9);
        foreach (explode("\r\n", $subjHeader) as $line) {
            assert_true(strlen($line) <= 76, 'Encoded Subject header line <= 76 chars (got ' . strlen($line) . ')');
        }
        $fromHeader = 'From: ' . \ElectionEngine\Mailer::formatAddressHeader($ascii72, 'vote@example.org');
        foreach (explode("\r\n", $fromHeader) as $line) {
            assert_true(strlen($line) <= 76, 'Encoded From header line <= 76 chars (got ' . strlen($line) . ')');
        }

        // 27f. R4-L5 & R6-C5: PdfBuilder truncates 45x Ø (0xD8, emitted as \330) and 49x ¾ (0xBE, emitted as \276) within 475.28 pt
        $demoT = TenantManager::loadDemo();
        $demoEng = new VoteEngine($demoT);
        $rep = \ElectionEngine\ReportGenerator::buildReportData($demoT, $demoEng);
        $decodePdfBanner = static function (string $pdf): string {
            if (!preg_match('#/F2 14\.50 Tf [^\n]*\(([^)]*)\) Tj#', $pdf, $m)) {
                return '';
            }
            $rawWin = preg_replace_callback('/\\\\([0-7]{3})/', static fn($o) => chr(octdec($o[1])), $m[1]);
            return (string)@iconv('Windows-1252', 'UTF-8//IGNORE', (string)$rawWin);
        };
        $rep['meta']['org_name'] = str_repeat('Ø', 45);
        $pdfBytes = \ElectionEngine\PdfBuilder::renderElectionReportPdf($demoT, $rep, false);
        $bannerOslash = $decodePdfBanner($pdfBytes);
        assert_true($bannerOslash !== '' && str_ends_with($bannerOslash, '...') && \ElectionEngine\PdfBuilder::measureTextWidth($bannerOslash, 14.5, 'F2') <= 475.28, 'PdfBuilder truncates 45x Ø banner title within 475.28 pt Helvetica-Bold bounds');
        $rep['meta']['org_name'] = str_repeat('¾', 49);
        $pdfFrac = \ElectionEngine\PdfBuilder::renderElectionReportPdf($demoT, $rep, false);
        $bannerFrac = $decodePdfBanner($pdfFrac);
        assert_true($bannerFrac !== '' && str_ends_with($bannerFrac, '...') && \ElectionEngine\PdfBuilder::measureTextWidth($bannerFrac, 14.5, 'F2') <= 475.28, 'PdfBuilder truncates 49x ¾ banner title within 475.28 pt Helvetica-Bold bounds');
        $tmpGenPdf = tempnam(sys_get_temp_dir(), 'ee_r4gen_');
        file_put_contents($tmpGenPdf, $pdfBytes);
        \ElectionEngine\PlatformAuth::validateSafePdfFile($tmpGenPdf);
        @unlink($tmpGenPdf);

        // 27g. R4-M2, R4-M3, R4-L1, R4-L3 on a fresh tenant
        $futureOpen = date('Y-m-d\TH:i', time() + 86400 * 14);
        TenantManager::instantiateTenant(
            [
                'tenantId'     => 'r4-verify-org',
                'organization' => ['name' => 'R4 Verify Org', 'shortCode' => 'R4V', 'electionTitle' => 'R4V 2027', 'timezone' => 'Africa/Nairobi'],
                'schedule'     => ['pollsOpenAt' => $futureOpen, 'tallyRevealDelaySeconds' => 0, 'statusOverride' => ''],
                'governance'   => ['electionMode' => 'standalone', 'quorumEnabled' => false],
                'modules'      => ['nominations' => true, 'nominees' => true, 'register' => true],
                'positions'    => [
                    ['id' => 'chair', 'title' => 'Chair', 'seats' => 1, 'minSelections' => 1, 'maxSelections' => 1, 'candidates' => [['name' => 'Cand One', 'subtitle' => 'A']]],
                    ['id' => 'sec', 'title' => 'Secretary', 'seats' => 1, 'minSelections' => 1, 'maxSelections' => 1, 'candidates' => []],
                ],
            ],
            'R4V-PIN-2027',
            "Name,Email,Phone,Group,Eligible\nJane Doe,jane1@r4v.org,0700111,Class 2001,Y\nBob Smith,bob@r4v.org,0700222,Class 2002,Y",
            'https://elections.ericgitonga.com',
            false,
            'active',
            null,
            'super-admin'
        );

        // R4-M2: Add second Jane Doe in Class 2010 -> remove second Jane Doe -> Class 2001 Jane Doe stays in publicRegister
        $addRes = TenantManager::addVotersToTenant('r4-verify-org', "Name,Email,Phone,Group,Eligible\nJane Doe,jane2@r4v.org,0700333,Class 2010,Y", 'https://elections.ericgitonga.com');
        assert_eq(1, $addRes['added'], 'Added second same-name voter with distinct email & group');
        $tAfterAdd = TenantManager::loadTenant('r4-verify-org');
        $regJanes = array_values(array_filter($tAfterAdd->publicRegisterMeta['members'] ?? [], static fn($m) => ($m['name'] ?? '') === 'Jane Doe'));
        assert_eq(2, count($regJanes), 'Public register keeps both same-name voters with distinct groups');
        $jane2Id = (int)($addRes['added_dispatch_rows'][0]['voter_id'] ?? 0);
        assert_true($jane2Id > 0, 'Located voter_id for newly added Jane Doe');
        TenantManager::removeVoterFromTenant('r4-verify-org', $jane2Id);
        $tAfterRem = TenantManager::loadTenant('r4-verify-org');
        $regJanesAfter = array_values(array_filter($tAfterRem->publicRegisterMeta['members'] ?? [], static fn($m) => ($m['name'] ?? '') === 'Jane Doe'));
        assert_eq(1, count($regJanesAfter), 'Removing second Jane Doe preserves original Jane Doe in publicRegister');
        assert_eq('Class 2001', (string)($regJanesAfter[0]['member_group'] ?? ''), 'Remaining publicRegister entry belongs to original Class 2001 Jane Doe');

        // R4-M3: Rejected duplicate-name edit does NOT overwrite existing candidate photo
        $png1 = base64_decode('iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mP8z8BQDwAEhQGAhKmMIQAAAABJRU5ErkJggg==');
        $png2 = base64_decode('iVBORw0KGgoAAAANSUhEUgAAAAIAAAACCAYAAABytg0kAAAAEklEQVR42mNk+M9QzwAEjDAGACCKAoFFt3mKAAAAAElFTkSuQmCC');
        $tmpImg1 = tempnam(sys_get_temp_dir(), 'ee_r4i1_');
        $tmpImg2 = tempnam(sys_get_temp_dir(), 'ee_r4i2_');
        file_put_contents($tmpImg1, (string)$png1);
        file_put_contents($tmpImg2, (string)$png2);
        $tSaved = TenantManager::updateTenantPositionsAndCandidates('r4-verify-org', [
            ['id' => 'chair', 'title' => 'Chair', 'seats' => 1, 'min' => 1, 'max' => 1, 'candidates' => [['name' => 'Alpha', 'subtitle' => 'A']]],
        ], [
            'tmp_name' => [0 => ['candidates' => [0 => ['photo' => $tmpImg1]]]],
            'error'    => [0 => ['candidates' => [0 => ['photo' => UPLOAD_ERR_OK]]]],
        ]);
        $savedPhotoPath = $tSaved->tenantDir . '/uploads/' . basename((string)$tSaved->positions[0]['candidates'][0]['photo']);
        $origHash = sha1_file($savedPhotoPath);
        $threwDup = false;
        try {
            TenantManager::updateTenantPositionsAndCandidates('r4-verify-org', [
                ['id' => 'chair', 'title' => 'Chair', 'seats' => 1, 'min' => 1, 'max' => 1, 'candidates' => [
                    ['name' => 'Alpha', 'subtitle' => 'A', 'existing_photo' => (string)$tSaved->positions[0]['candidates'][0]['photo']],
                    ['name' => 'Alpha', 'subtitle' => 'Dup'],
                ]],
            ], [
                'tmp_name' => [0 => ['candidates' => [0 => ['photo' => $tmpImg2]]]],
                'error'    => [0 => ['candidates' => [0 => ['photo' => UPLOAD_ERR_OK]]]],
            ]);
        } catch (InvalidArgumentException $e) {
            $threwDup = true;
        }
        @unlink($tmpImg1);
        @unlink($tmpImg2);
        assert_true($threwDup, 'Duplicate candidate names rejected');
        assert_eq($origHash, sha1_file($savedPhotoPath), 'Rejected duplicate-name edit left existing candidate photo untouched on disk');

        // Prepare two positions with accepted nominees published to config.json
        TenantManager::updateTenantPositionsAndCandidates('r4-verify-org', [
            ['id' => 'chair', 'title' => 'Chair', 'seats' => 1, 'min' => 1, 'max' => 1, 'candidates' => [['name' => 'Manual Chair']]],
            ['id' => 'sec', 'title' => 'Secretary', 'seats' => 1, 'min' => 1, 'max' => 1, 'candidates' => [['name' => 'Manual Sec']]],
        ]);
        $tForNom = TenantManager::loadTenant('r4-verify-org');
        $nomEng = new \ElectionEngine\NominationEngine($tForNom);
        $gs = $nomEng->getGoodStandingMembers(false);
        $nomEng->submitNominationForm((int)$gs[0]['id'], ['chair' => [(int)$gs[1]['id']], 'sec' => [(int)$gs[0]['id']]], 'committee');
        $nomEng->setNomineeDecision('chair', (int)$gs[1]['id'], 'accepted');
        $nomEng->setNomineeDecision('sec', (int)$gs[0]['id'], 'accepted');
        $nomEng->processAndPopulateNomineesList('Committee');

        // R5-B1: Declining an accepted nominee IMMEDIATELY prunes them from published config.json
        $nomEng->setNomineeDecision('sec', (int)$gs[0]['id'], 'declined');
        $tAfterDecline = TenantManager::loadTenant('r4-verify-org');
        assert_eq(0, count($tAfterDecline->positions[1]['candidates']), 'Declining an accepted nominee immediately prunes them from config.json');

        // R4-L1: applyNominatedCandidatesToTenant distinguishes cleared_positions vs unchanged_positions when reconciling a stale nominee
        $nomEng->setNomineeDecision('sec', (int)$gs[0]['id'], 'accepted');
        $nomEng->processAndPopulateNomineesList('Committee');
        $rePop = TenantManager::applyNominatedCandidatesToTenant('r4-verify-org', [
            'chair' => [[
                'id'         => 'chair_nom_' . (int)$gs[1]['id'],
                'voter_id'   => (int)$gs[1]['id'],
                'name'       => (string)$gs[1]['member_name'],
                'subtitle'   => 'Accredited Nominee',
                'photoUrl'   => '',
                'statements' => [],
            ]],
        ], true);
        assert_true(in_array('Secretary', $rePop['cleared_positions'] ?? [], true), 'Position with cleared stale nominees reported in cleared_positions');
        assert_true(!in_array('Secretary', $rePop['unchanged_positions'] ?? [], true), 'Position with cleared stale nominees omitted from unchanged_positions');

        // R4-L3 & R5-C8: in-flight `sending` dispatch slot counted in in_flight, NOT failed, and reports atomic skipReason
        $engR4 = new VoteEngine(TenantManager::loadTenant('r4-verify-org'));
        $engR4->claimDispatchSlot((int)$gs[0]['id'], 'jane1@r4v.org', 'smtp', true);
        $skipWhy = null;
        $dupSlot = $engR4->claimDispatchSlot((int)$gs[0]['id'], 'jane1@r4v.org', 'smtp', true, $skipWhy);
        assert_true($dupSlot === null && $skipWhy === 'sending', 'claimDispatchSlot atomically reports skipReason=sending');
        $dStats = $engR4->getDispatchSummaryStats();
        assert_eq(1, $dStats['in_flight'], 'In-flight sending dispatch counted in in_flight');
        assert_eq(0, $dStats['failed'], 'In-flight sending dispatch NOT counted as failed');

        TenantManager::purgeTenant('r4-verify-org');
    });

    // =========================================================================
    // TEST 28: Round 5 Audit Regressions (R5-A1..R5-C9)
    // =========================================================================
    test_case('Round 5 Regressions: locked ownership check, PDF indirect/0-byte Flate, observer register, dup IDs, APP_CANONICAL_ORIGIN precedence, seats cap, early-voting disable, numeric pos ID, fresh setPollsClosed, Mailer quotes', function () {
        // 28a. R5-A2: Unresolved indirect /Length and 0-byte /FlateDecode fail closed
        $unresolvedLenPdf = "%PDF-1.4\n1 0 obj\n<< /Type /Catalog >>\nendobj\n3 0 obj\n<< /Length 99 0 R /Filter /FlateDecode >>\nstream\nABCD\nendstream\nendobj\nxref\n0 1\ntrailer << /Root 1 0 R >>\n%%EOF\n";
        $tmpU = tempnam(sys_get_temp_dir(), 'ee_r5u_');
        file_put_contents($tmpU, $unresolvedLenPdf);
        $threwU = false;
        try { \ElectionEngine\PlatformAuth::validateSafePdfFile($tmpU); } catch (InvalidArgumentException $e) { $threwU = true; }
        @unlink($tmpU);
        assert_true($threwU, 'Unresolved indirect /Length fails closed');

        $zeroFlatePdf = "%PDF-1.4\n1 0 obj\n<< /Type /Catalog >>\nendobj\n3 0 obj\n<< /Length 0 /Filter /FlateDecode >>\nstream\n\nendstream\nendobj\nxref\n0 1\ntrailer << /Root 1 0 R >>\n%%EOF\n";
        $tmpZ = tempnam(sys_get_temp_dir(), 'ee_r5z_');
        file_put_contents($tmpZ, $zeroFlatePdf);
        $threwZ = false;
        try { \ElectionEngine\PlatformAuth::validateSafePdfFile($tmpZ); } catch (InvalidArgumentException $e) { $threwZ = true; }
        @unlink($tmpZ);
        assert_true($threwZ, 'Zero-byte /FlateDecode stream fails closed');

        // 28b. R5-A6: APP_CANONICAL_ORIGIN takes precedence over APP_URL
        $prevU = getenv('APP_URL'); $prevA = getenv('APP_CANONICAL_ORIGIN');
        putenv('APP_URL=https://platform.example.com');
        putenv('APP_CANONICAL_ORIGIN=https://dedicated.example.org');
        assert_eq('https://dedicated.example.org', ee_canonical_base_url(), 'APP_CANONICAL_ORIGIN takes precedence over APP_URL');
        if ($prevU === false) { putenv('APP_URL'); } else { putenv('APP_URL=' . $prevU); }
        if ($prevA === false) { putenv('APP_CANONICAL_ORIGIN'); } else { putenv('APP_CANONICAL_ORIGIN=' . $prevA); }

        // 28c. R5-A7: CSV header embedded newline & vertical tab rejected
        $threwHdr = false;
        try {
            TenantManager::parseVoterCsvAndGenerateTokens("Name,\"Notes\nBreak\",Email\nAlice,x,a@b.org", 'R5H', str_repeat('a', 32), 'https://x.org');
        } catch (InvalidArgumentException $e) { $threwHdr = true; }
        assert_true($threwHdr, 'CSV header row with embedded newline rejected');

        $threwVt = false;
        try {
            TenantManager::parseVoterCsvAndGenerateTokens("Name,Email\n\x0B\"Alice\",a@b.org", 'R5V', str_repeat('a', 32), 'https://x.org');
        } catch (InvalidArgumentException $e) { $threwVt = true; }
        assert_true($threwVt, 'CSV containing vertical tab control char rejected');

        // 28d. R5-B3 & R5-B7: Total seats > 150 rejected; purely numeric position ID prefixed with pos_
        $seenP = [];
        assert_eq('pos_123', TenantConfig::canonicalizePositionId('123', 0, $seenP), 'Purely numeric position ID prefixed with pos_');
        $manySeats = [];
        for ($i = 1; $i <= 4; $i++) {
            $manySeats[] = ['id' => 's' . $i, 'title' => 'Seat ' . $i, 'seats' => 40, 'minSelections' => 0, 'maxSelections' => 5, 'candidates' => []];
        }
        $threwSeats = false;
        try {
            TenantConfig::fromArray([
                'tenantId'     => 'r5-seats',
                'organization' => ['name' => 'Seats', 'shortCode' => 'STS', 'electionTitle' => 'Seats 2027'],
                'schedule'     => ['pollsOpenAt' => date('c', time() + 3600)],
                'positions'    => $manySeats,
            ], ['APP_SECRET' => str_repeat('s', 32), 'REGISTRAR_PIN_HASH' => password_hash('1234', PASSWORD_DEFAULT)], sys_get_temp_dir(), '/r5-seats');
        } catch (InvalidArgumentException $e) { $threwSeats = true; }
        assert_true($threwSeats, 'TenantConfig rejects cumulative seats > 150 even when maxSelections is small');

        // 28e. R5-C5: Mailer formatAddressHeader never drops quotes when quoted ASCII exceeds 76 chars
        $specialName = str_repeat('A', 64) . ' (Org)'; // raw = 70 (6+70=76), quoted = 72 (6+72=78 > 76)
        $fromHdr = \ElectionEngine\Mailer::formatAddressHeader($specialName, 'vote@example.org');
        assert_true(str_contains($fromHdr, '=?UTF-8?B?'), 'Long ASCII display name with specials uses RFC 2047 Base64 instead of unquoted fallback');

        // 28f. R5-A1, R5-A3, R5-A4, R5-B2, R5-B6 on a live Review Mode tenant
        $futureOpen = date('Y-m-d\TH:i', time() + 86400 * 14);
        TenantManager::instantiateTenant(
            [
                'tenantId'     => 'r5-verify-org',
                'organization' => ['name' => 'R5 Verify', 'shortCode' => 'R5V', 'electionTitle' => 'R5V 2027', 'timezone' => 'Africa/Nairobi'],
                'schedule'     => ['pollsOpenAt' => $futureOpen, 'tallyRevealDelaySeconds' => 0, 'statusOverride' => ''],
                'governance'   => ['electionMode' => 'standalone', 'quorumEnabled' => false, 'allowEarlyVoting' => true],
                'modules'      => ['nominations' => true, 'nominees' => true, 'register' => true],
                'positions'    => [['id' => 'chair', 'title' => 'Chair', 'seats' => 1, 'minSelections' => 1, 'maxSelections' => 1, 'candidates' => [['name' => 'Alpha']]]],
            ],
            'R5V-PIN-2027',
            "Name,Email,Phone,Group,Eligible\nSam Same,obs@r5.org,07001,North,N\nSam Same,vot@r5.org,07002,North,Y\nBob Voter,bob@r5.org,07003,North,Y",
            'https://elections.ericgitonga.com',
            false,
            'active',
            42,
            'owner@r5.org'
        );

        // R5-A1: Wrong expectedInstanceId or expectedOwnerUserId rejected inside tenant lock
        $threwOwn = false;
        try {
            TenantManager::addVotersToTenant('r5-verify-org', "Extra,e@r5.org,Y", 'https://elections.ericgitonga.com', 'wrong-instance-id', 42);
        } catch (InvalidArgumentException $e) { $threwOwn = true; }
        assert_true($threwOwn, 'addVotersToTenant rejects mismatched expectedInstanceId inside tenant lock');

        // R5-A3: Removing eligible Sam Same preserves observer Sam Same in publicRegister
        $t5 = TenantManager::loadTenant('r5-verify-org');
        $pdo5 = Database::forTenant($t5);
        $samVoterId = (int)$pdo5->query("SELECT id FROM voters WHERE email = 'vot@r5.org'")->fetchColumn();
        TenantManager::removeVoterFromTenant('r5-verify-org', $samVoterId);
        $t5After = TenantManager::loadTenant('r5-verify-org');
        $samEntries = array_values(array_filter($t5After->publicRegisterMeta['members'] ?? [], static fn($m) => ($m['name'] ?? '') === 'Sam Same'));
        assert_eq(1, count($samEntries), 'One Sam Same entry remains in publicRegister after removing voter');
        assert_true(empty($samEntries[0]['voting_eligible']), 'Remaining Sam Same entry is the observer (voting_eligible=false)');

        // R5-A4: Duplicate explicit candidate IDs do NOT silently drop distinct candidates
        $tDupId = TenantManager::updateTenantPositionsAndCandidates('r5-verify-org', [[
            'id' => 'chair', 'title' => 'Chair', 'seats' => 1, 'min' => 1, 'max' => 1,
            'candidates' => [
                ['id' => 'same_id', 'name' => 'First Cand'],
                ['id' => 'same_id', 'name' => 'Second Cand'],
            ],
        ]]);
        assert_eq(2, count($tDupId->positions[0]['candidates']), 'Duplicate explicit candidate IDs disambiguated instead of silently dropping candidate');

        // R5-B6: Disabling allowEarlyVoting blocks stale early_vote_allowed while permitting revocation
        $eng5 = new VoteEngine(TenantManager::loadTenant('r5-verify-org'));
        $bobId = (int)$pdo5->query("SELECT id FROM voters WHERE email = 'bob@r5.org'")->fetchColumn();
        assert_true($eng5->setEarlyVoteAllowed($bobId, true), 'Granted early vote while enabled');
        TenantManager::updateTenantTimingsAndRules('r5-verify-org', ['allow_early_voting' => '0']);
        $eng5Disabled = new VoteEngine(TenantManager::loadTenant('r5-verify-org'));
        $bobHash = (string)$pdo5->query("SELECT token_hash FROM voters WHERE id = {$bobId}")->fetchColumn();
        $threwEarly = false;
        try {
            $eng5Disabled->castBallotForHash($bobHash, ['chair' => ['First Cand']]);
        } catch (ElectionRuleException $e) { $threwEarly = true; }
        assert_true($threwEarly, 'Disabling allowEarlyVoting blocks casting via stale early_vote_allowed flag');
        assert_true($eng5Disabled->setEarlyVoteAllowed($bobId, false), 'RO can still revoke stale early_vote_allowed after allowEarlyVoting is disabled');

        // R5-B2: setPollsClosed reloads fresh config inside tenant lock (enforces newly enabled quorum)
        $staleEng = new VoteEngine(TenantManager::loadTenant('r5-verify-org')); // quorumEnabled=false in stale snapshot
        TenantManager::updateTenantTimingsAndRules('r5-verify-org', ['quorum_preset' => '2/3']);
        $threwFreshQ = false;
        try {
            $staleEng->setPollsClosed(true, true, false);
        } catch (ElectionRuleException $e) {
            $threwFreshQ = str_contains($e->getMessage(), 'quorum');
        }
        assert_true($threwFreshQ, 'setPollsClosed reloads fresh TenantConfig inside lock and enforces newly enabled quorum');

        TenantManager::purgeTenant('r5-verify-org');
    });

    // =========================================================================
    // TEST 29: Round 6 Audit Regressions (R6-A1..R6-C8)
    // =========================================================================
    test_case('Round 6 Regressions: legacy numeric pos IDs & seats compat, purged DB guard, CSV strict Eligible, dup IDs/names, PDF comment stream, withdrawn nominee prune, partial slate seats, empty runoff void, certified quorum lock, audit PDF timestamps & Mailer punctuation', function () {
        // 29a. R6-A1 & R6-A7: Legacy persisted config with numeric position ID '123' & >150 cumulative seats loads cleanly under allowLegacyCompat
        $legacyCfg = TenantConfig::fromArray([
            'tenantId'     => 'r6-legacy-mem',
            'organization' => ['name' => 'Legacy Org', 'shortCode' => 'LEG', 'electionTitle' => 'Legacy 2026'],
            'schedule'     => ['pollsOpenAt' => date('c', time() - 3600)],
            'positions'    => [
                ['id' => '123', 'title' => 'Legacy Seat', 'seats' => 40, 'minSelections' => 1, 'maxSelections' => 1, 'candidates' => [
                    ['id' => 'CandA', 'name' => 'First Legacy'],
                    ['id' => 'canda', 'name' => 'Second Legacy'], // R6-A6: case-colliding explicit IDs must NOT drop second candidate
                ]],
                ['id' => 'p2', 'title' => 'Board 2', 'seats' => 40, 'minSelections' => 1, 'maxSelections' => 1, 'candidates' => []],
                ['id' => 'p3', 'title' => 'Board 3', 'seats' => 40, 'minSelections' => 1, 'maxSelections' => 1, 'candidates' => []],
                ['id' => 'p4', 'title' => 'Board 4', 'seats' => 40, 'minSelections' => 1, 'maxSelections' => 1, 'candidates' => []],
            ],
        ], ['APP_SECRET' => str_repeat('k', 32), 'REGISTRAR_PIN_HASH' => password_hash('1234', PASSWORD_DEFAULT)], sys_get_temp_dir(), '/r6-legacy-mem', true);
        assert_eq('123', $legacyCfg->positions[0]['id'], 'R6-A1: Persisted legacy numeric position ID 123 preserved on load');
        assert_eq(2, count($legacyCfg->positions[0]['candidates']), 'R6-A6: Case-colliding explicit IDs preserve both candidates on load');
        assert_true(
            strtolower($legacyCfg->positions[0]['candidates'][0]['id']) !== strtolower($legacyCfg->positions[0]['candidates'][1]['id']),
            'R6-A6: Case-colliding explicit candidate IDs are disambiguated'
        );

        // 29b. R6-A5: Explicit Eligible header rejects short row and blank cell
        $threwShort = false;
        try {
            TenantManager::parseVoterCsvAndGenerateTokens("Name,Email,Phone,Group,Eligible\nAlice,a@r6.org,07001,North", 'R6S', str_repeat('a', 32), 'https://x.org');
        } catch (InvalidArgumentException $e) { $threwShort = true; }
        assert_true($threwShort, 'R6-A5: Short CSV row missing declared Eligible column is rejected');

        $threwBlank = false;
        try {
            TenantManager::parseVoterCsvAndGenerateTokens("Name,Email,Phone,Group,Eligible\nAlice,a@r6.org,07001,North,   ", 'R6B', str_repeat('a', 32), 'https://x.org');
        } catch (InvalidArgumentException $e) { $threwBlank = true; }
        assert_true($threwBlank, 'R6-A5: Blank cell under declared Eligible column is rejected');

        // 29c. R6-A9: Valid PDF containing a harmless `% ... stream` comment passes validateSafePdfFile()
        $commentPdf = "%PDF-1.4\n% Generated by harmless pdf stream\n1 0 obj\n<< /Type /Catalog >>\nendobj\nxref\n0 1\ntrailer << /Root 1 0 R >>\n%%EOF\n";
        $tmpC = tempnam(sys_get_temp_dir(), 'ee_r6c_');
        file_put_contents($tmpC, $commentPdf);
        \ElectionEngine\PlatformAuth::validateSafePdfFile($tmpC);
        @unlink($tmpC);

        // 29d. R6-C6: Mailer::formatAddressHeader preserves printable punctuation like commas via quoting
        $punctFrom = \ElectionEngine\Mailer::formatAddressHeader('Members, Ltd.', 'sender@example.test');
        assert_eq('"Members, Ltd." <sender@example.test>', $punctFrom, 'R6-C6: Printable punctuation preserved inside quoted display name');

        // 29e. R6-C4: Operational audit PDF preserves full HH:MM:SS timestamps without truncation
        $demoT6 = TenantManager::loadDemo();
        $demoEng6 = new VoteEngine($demoT6);
        $auditData6 = \ElectionEngine\ReportGenerator::buildOperationalAuditData($demoT6, $demoEng6);
        $auditData6['events'] = [[
            'id'         => 1,
            'created_at' => '2026-12-11 18:42:39',
            'action'     => 'POLLS_CLOSED',
            'summary'    => 'Formal closure test',
        ]];
        $auditPdf6 = \ElectionEngine\PdfBuilder::renderOperationalAuditPdf($demoT6, $auditData6);
        assert_true(str_contains($auditPdf6, '(2026-12-11 18:42:39)'), 'R6-C4: Operational audit PDF preserves full seconds timestamp without truncation');

        // 29f. R6-B1: Legacy duplicate candidate display names are detected, blocked from voting, and never double-counted in tally
        $futureOpen6 = date('Y-m-d\TH:i', time() + 86400 * 14);
        TenantManager::instantiateTenant(
            [
                'tenantId'     => 'r6-verify-org',
                'organization' => ['name' => 'R6 Verify', 'shortCode' => 'R6V', 'electionTitle' => 'R6V 2027', 'timezone' => 'Africa/Nairobi'],
                'schedule'     => ['pollsOpenAt' => $futureOpen6, 'tallyRevealDelaySeconds' => 0, 'statusOverride' => ''],
                'governance'   => ['electionMode' => 'agm', 'quorumEnabled' => true, 'quorumNumerator' => 1, 'quorumDenominator' => 2, 'quorumRuleLabel' => '50%', 'allowEarlyVoting' => true, 'enableRunoffs' => true],
                'modules'      => ['nominations' => true, 'nominees' => true, 'register' => true],
                'positions'    => [['id' => 'board', 'title' => 'Board Member', 'seats' => 3, 'minSelections' => 1, 'maxSelections' => 3, 'candidates' => []]],
            ],
            'R6V-PIN-2027',
            "Name,Email,Phone,Group,Eligible\nAlice One,a1@r6.org,07001,North,Y\nBob Two,b2@r6.org,07002,North,Y\nCarol Three,c3@r6.org,07003,North,Y\nDave Four,d4@r6.org,07004,North,Y",
            'https://elections.ericgitonga.com',
            false,
            'active',
            42,
            'owner@r6.org'
        );

        // R6-B3: Publishing 1 accepted nominee into a 3-seat position keeps configuredSeats=3 in config.json!
        $t6 = TenantManager::loadTenant('r6-verify-org');
        $nom6 = new \ElectionEngine\NominationEngine($t6);
        $gs6 = $nom6->getGoodStandingMembers(false);
        $nom6->submitNominationForm((int)$gs6[0]['id'], ['board' => [(int)$gs6[1]['id']]], 'online');
        $nom6->setNomineeDecision('board', (int)$gs6[1]['id'], 'accepted');
        $nom6->processAndPopulateNomineesList('Committee');
        $t6Partial = TenantManager::loadTenant('r6-verify-org');
        assert_eq(3, (int)$t6Partial->positions[0]['configuredSeats'], 'R6-B3: Partial 1-nominee publish preserves configuredSeats=3');
        assert_eq(1, (int)$t6Partial->positions[0]['seats'], 'R6-B3: Effective runtime seats capped to current candidate count 1');

        // R6-B2: Reopen nominations, then withdraw the last supporting nomination via online revision -> IMMEDIATELY prunes accepted candidate from config.json
        $nom6->setNominationsOpen(true);
        $nom6->submitNominationForm((int)$gs6[0]['id'], ['board' => [(int)$gs6[2]['id']]], 'online');
        $t6Pruned = TenantManager::loadTenant('r6-verify-org');
        assert_eq(0, count($t6Pruned->positions[0]['candidates']), 'R6-B2: Revising away the last supporting nomination immediately prunes accepted nominee from config.json');

        // Now accept 3 nominees into the 3-seat position and confirm seats restores to 3 (not permanently shrunk to 1!)
        $nom6->submitNominationForm((int)$gs6[0]['id'], ['board' => [(int)$gs6[1]['id'], (int)$gs6[2]['id'], (int)$gs6[3]['id']]], 'online');
        $nom6->setNomineeDecision('board', (int)$gs6[1]['id'], 'accepted');
        $nom6->setNomineeDecision('board', (int)$gs6[2]['id'], 'accepted');
        $nom6->setNomineeDecision('board', (int)$gs6[3]['id'], 'accepted');
        $nom6->processAndPopulateNomineesList('Committee');
        $t6Full = TenantManager::loadTenant('r6-verify-org');
        assert_eq(3, (int)$t6Full->positions[0]['seats'], 'R6-B3: Later 3-nominee republish elects full 3 seats');

        // R6-B4: Stale VoteEngine cannot grant early vote after allowEarlyVoting is disabled in config.json
        $staleEarlyEng = new VoteEngine(TenantManager::loadTenant('r6-verify-org')); // allowEarlyVoting=true in stale snapshot
        TenantManager::updateTenantTimingsAndRules('r6-verify-org', ['allow_early_voting' => '0']);
        assert_true(!$staleEarlyEng->setEarlyVoteAllowed((int)$gs6[0]['id'], true), 'R6-B4: Stale VoteEngine reloads config under lock and refuses early-vote grant after disable');

        // Finalize, cast 2 tied votes (for 1-seat test) and verify R6-B6 (empty runoff void) & R6-B7 (certified quorum lock)
        TenantManager::updateTenantPositionsAndCandidates('r6-verify-org', [[
            'id' => 'board', 'title' => 'Chair', 'seats' => 1, 'min' => 1, 'max' => 1,
            'candidates' => [
                ['id' => 'c1', 'name' => 'Alpha Cand'],
                ['id' => 'c2', 'name' => 'Beta Cand'],
            ],
        ]]);
        TenantManager::updateTenantTimingsAndRules('r6-verify-org', ['polls_status_override' => 'open']);
        TenantManager::finalizeTenantDesign('r6-verify-org', 'Tester', true);
        $t6Live = TenantManager::loadTenant('r6-verify-org');
        $eng6 = new VoteEngine($t6Live);
        $pdo6 = Database::forTenant($t6Live);
        $vRows6 = $pdo6->query('SELECT id, token_hash FROM voters WHERE voting_eligible = 1 ORDER BY id ASC')->fetchAll(PDO::FETCH_ASSOC);
        // Mark 2 of 4 voters Present (exact 50% AGM quorum) while casting 2 tied ballots (1 each -> 1-1 cutoff tie)
        assert_true($eng6->setAttendanceStatus((int)$vRows6[0]['id'], 'Present'), 'Marked voter 1 Present before closure');
        assert_true($eng6->setAttendanceStatus((int)$vRows6[1]['id'], 'Present'), 'Marked voter 2 Present before closure');
        $eng6->castBallotForHash((string)$vRows6[0]['token_hash'], ['board' => ['Alpha Cand']]);
        $eng6->castBallotForHash((string)$vRows6[1]['token_hash'], ['board' => ['Beta Cand']]);
        assert_true($eng6->setPollsClosed(true, true, false), 'Polls closed with exact quorum');

        // R6-B7: Post-closure attendance edit is rejected AND certified quorum snapshot stays intact in reports
        $threwPostAtt = false;
        try {
            $eng6->setAttendanceStatus((int)$vRows6[0]['id'], 'Pending');
        } catch (ElectionRuleException $e) { $threwPostAtt = true; }
        assert_true($threwPostAtt, 'R6-B7: Attendance edits rejected after formal poll closure');
        $certSnap = $eng6->getCertifiedQuorumSnapshot();
        assert_true(is_array($certSnap) && !empty($certSnap['is_quorum_met']), 'R6-B7: Certified quorum snapshot persisted at closure');
        $rep6 = \ElectionEngine\ReportGenerator::buildReportData($t6Live, $eng6);
        assert_true(!empty($rep6['meta']['quorum_satisfied']), 'R6-B7: Report reads certified quorum snapshot');

        // R6-B6: Launching and immediately closing an empty run-off marks it 'void' and preserves pending tie for relaunch
        $tiesBefore = $eng6->getPendingCutoffTies();
        assert_true(isset($tiesBefore['board']), 'Primary 1-1 cutoff tie detected');
        $ro1 = $eng6->launchRunoffFromTie('board');
        assert_true($eng6->closeRunoffRound((int)$ro1['id']), 'Empty run-off closed cleanly');
        $ro1Reload = $eng6->getRunoffRoundByNumber((int)$ro1['round_number']);
        assert_eq('void', (string)($ro1Reload['status'] ?? ''), 'R6-B6: Empty run-off closed with 0 ballots recorded as status=void');
        $tiesAfterVoid = $eng6->getPendingCutoffTies();
        assert_true(isset($tiesAfterVoid['board']), 'R6-B6: Pending cutoff tie remains available for relaunch after void empty run-off');
        $ro2 = $eng6->launchRunoffFromTie('board');
        assert_eq(2, (int)$ro2['round_number'], 'R6-B6: Fresh Round 2 run-off relaunched cleanly');

        // R6-B1 & R7-B1: Exact duplicate candidate name is not double-counted, while case-variant historical name preserves all stored votes
        $cfgPath6 = $t6Live->tenantDir . '/config.json';
        $rawCfg6 = json_decode((string)file_get_contents($cfgPath6), true);
        $rawCfg6['positions'][0]['candidates'][] = ['id' => 'c1_dup', 'name' => 'Alpha Cand'];
        $rawCfg6['positions'][0]['candidates'][] = ['id' => 'c1_upper', 'name' => 'ALPHA CAND'];
        TenantManager::writeJsonAtomic($cfgPath6, $rawCfg6);
        // Inject a historical vote under case-variant 'ALPHA CAND'
        $pdo6->exec("INSERT INTO ballots (ballot_id, cast_date) VALUES ('R6V-HISTUPPER', '" . date('Y-m-d') . "')");
        $pdo6->exec("INSERT INTO votes (ballot_id, position_id, candidate_name, cast_date) VALUES ('R6V-HISTUPPER', 'board', 'ALPHA CAND', '" . date('Y-m-d') . "')");
        $t6Dup = TenantManager::loadTenant('r6-verify-org');
        assert_true($t6Dup->hasAmbiguousCandidateNames(), 'R6-B1: Legacy duplicate candidate display name flagged on load');
        $eng6Dup = new VoteEngine($t6Dup);
        $res6Dup = $eng6Dup->getResults();
        $alphaRows = array_filter($res6Dup['positions']['board']['tallies'], static fn($r) => $r['name'] === 'Alpha Cand');
        $upperRows = array_values(array_filter($res6Dup['positions']['board']['tallies'], static fn($r) => $r['name'] === 'ALPHA CAND'));
        assert_eq(1, count($alphaRows), 'R6-B1: Legacy exact duplicate candidate display name is NOT double-counted in tally');
        assert_eq(1, count($upperRows), 'R7-B1: Case-variant legacy candidate name ALPHA CAND stays present in tally');
        assert_eq(1, (int)$upperRows[0]['tally'], 'R7-B1: Case-variant historical votes for ALPHA CAND are preserved');

        // R7-A1: TenantManager RO mutation methods reject mismatched expectedInstanceId under tenant lock
        $threwInstMut = false;
        try {
            TenantManager::updateTenantTimingsAndRules('r6-verify-org', ['governing_rule' => 'Wrong Inst'], 'wrong-instance-id');
        } catch (InvalidArgumentException $e) { $threwInstMut = true; }
        assert_true($threwInstMut, 'R7-A1: updateTenantTimingsAndRules rejects mismatched expectedInstanceId inside lock');

        // R6-A2: rebuildDispatchRows rejects mismatched ownerUserId under lock
        $threwOwnerCsv = false;
        try {
            TenantManager::rebuildDispatchRows($t6Live, 'https://elections.ericgitonga.com', 999);
        } catch (RuntimeException $e) { $threwOwnerCsv = true; }
        assert_true($threwOwnerCsv, 'R6-A2: rebuildDispatchRows rejects unauthorized owner under lock');

        // R6-A4: Stale TenantConfig loaded before purge MUST NOT recreate purged tenant directory when Database::forTenant() is called
        $staleRefBeforePurge = TenantManager::loadTenant('r6-verify-org');
        $purgedDirPath = $staleRefBeforePurge->tenantDir;
        TenantManager::purgeTenant('r6-verify-org');
        Database::resetConnections();
        $threwPurgedDb = false;
        try {
            Database::forTenant($staleRefBeforePurge);
        } catch (RuntimeException $e) { $threwPurgedDb = true; }
        assert_true($threwPurgedDb, 'R6-A4: Database::forTenant rejects stale reference to purged tenant');
        assert_true(!is_dir($purgedDirPath), 'R6-A4: Purged tenant directory is NOT recreated by stale DB connection attempt');
    });

    // 30. Organization setup slug availability check (empty, reserved, invalid, taken, case-insensitive, released)
    test_case('Slug availability check flags existing and reserved slugs cleanly', function () {
        $empty = TenantManager::checkSlugAvailability('   ');
        assert_true($empty['available'] === false && $empty['reason'] === 'empty', 'Empty slug rejected');

        $reserved = TenantManager::checkSlugAvailability('demo');
        assert_true($reserved['available'] === false && $reserved['reason'] === 'reserved', 'Reserved slug demo rejected');
        assert_true(stripos($reserved['message'], 'not available') !== false, 'Reserved slug message flags unavailability');

        $badFmt = TenantManager::checkSlugAvailability('../etc');
        assert_true($badFmt['available'] === false && $badFmt['reason'] === 'invalid_format', 'Path traversal rejected as invalid format');

        $avail = TenantManager::checkSlugAvailability('agaa');
        assert_true($avail['available'] === true && $avail['reason'] === 'available', 'Unused slug agaa reported available');

        TenantManager::reserveNewTenantSlug('agaa');
        try {
            $taken = TenantManager::checkSlugAvailability('agaa');
            assert_true($taken['available'] === false && $taken['reason'] === 'taken', 'Reserved/existing slug agaa reported taken');
            assert_true(
                stripos($taken['message'], 'not available') !== false && stripos($taken['message'], 'choose another') !== false,
                'Taken slug message instructs user to choose another'
            );

            $takenUpper = TenantManager::checkSlugAvailability('  AGAA  ');
            assert_true($takenUpper['available'] === false && $takenUpper['reason'] === 'taken' && $takenUpper['slug'] === 'agaa', 'Case-insensitive taken check catches AGAA');
        } finally {
            TenantManager::releaseFailedTenantReservation('agaa');
        }

        $availAfter = TenantManager::checkSlugAvailability('agaa');
        assert_true($availAfter['available'] === true && $availAfter['reason'] === 'available', 'Released slug becomes available again');
    });

    // 31. Gateway timeout / 504 hardening + crash-proof FULL durability: zero-write SQLite reconnect, WAL/FULL pragmas, non-upgrading shared lock & visit retention
    test_case('Zero-write SQLite read reconnect, WAL/FULL pragmas, non-upgrading shared lock & visit pruning', function () {
        $demo = TenantManager::loadDemo('');
        $pdo = Database::forTenant($demo);
        assert_eq(7, (int)$pdo->query('PRAGMA user_version')->fetchColumn(), 'Tenant DB stamped with schema user_version=7');
        assert_eq('wal', strtolower((string)$pdo->query('PRAGMA journal_mode')->fetchColumn()), 'Tenant DB uses WAL mode');
        assert_eq(5000, (int)$pdo->query('PRAGMA busy_timeout')->fetchColumn(), 'Tenant DB sets busy_timeout=5000');
        assert_eq(2, (int)$pdo->query('PRAGMA synchronous')->fetchColumn(), 'Tenant DB uses synchronous=FULL (2) for acknowledged ballot durability');

        $platPdo = Database::forPlatform();
        assert_eq(5, (int)$platPdo->query('PRAGMA user_version')->fetchColumn(), 'Platform DB stamped with schema user_version=5');
        assert_eq('wal', strtolower((string)$platPdo->query('PRAGMA journal_mode')->fetchColumn()), 'Platform DB uses WAL mode');
        assert_eq(5000, (int)$platPdo->query('PRAGMA busy_timeout')->fetchColumn(), 'Platform DB sets busy_timeout=5000');
        assert_eq(2, (int)$platPdo->query('PRAGMA synchronous')->fetchColumn(), 'Platform DB uses synchronous=FULL (2)');

        // Hold an active SQLite write lock on a separate connection; Database::forTenant() + health reads MUST NOT block or write
        Database::resetConnections();
        $writer = new PDO('sqlite:' . $demo->sqlitePath);
        $writer->setAttribute(PDO::ATTR_ERRMODE, PDO::ERRMODE_EXCEPTION);
        $writer->exec('BEGIN IMMEDIATE');
        try {
            $t0 = microtime(true);
            $reader = Database::forTenant($demo);
            $cnt = (int)$reader->query('SELECT COUNT(*) FROM voters')->fetchColumn();
            $elapsed = microtime(true) - $t0;
            assert_true($cnt > 0, 'Read-only health check succeeded while writer held BEGIN IMMEDIATE');
            assert_true($elapsed < 2.0, 'Zero-write reconnect completed immediately without waiting on writer lock');
        } finally {
            $writer->exec('ROLLBACK');
            $writer = null;
        }

        // Nested TenantManager::withTenantSharedLock MUST stay LOCK_SH (never upgrade to LOCK_EX, which deadlocks concurrent voters)
        $lockSlug = 'shared-lock-reentry';
        $probeSucceeded = false;
        TenantManager::withTenantSharedLock($lockSlug, static function () use ($lockSlug, &$probeSucceeded): void {
            TenantManager::withTenantSharedLock($lockSlug, static function () use ($lockSlug, &$probeSucceeded): void {
                $probeFp = fopen(EE_DATA_DIR . '/locks/' . $lockSlug . '.lock', 'c+');
                assert_true($probeFp !== false, 'Opened probe handle on shared lock file');
                try {
                    $probeSucceeded = flock($probeFp, LOCK_SH | LOCK_NB);
                    if ($probeSucceeded) {
                        flock($probeFp, LOCK_UN);
                    }
                } finally {
                    fclose($probeFp);
                }
            });
        });
        assert_true($probeSucceeded, 'Nested withTenantSharedLock remains LOCK_SH and allows concurrent readers without deadlock');

        // recordVisit() prunes expired (>90 day) rows when present and keeps fresh visits
        $eng = new VoteEngine($demo);
        $db = Database::forTenant($demo);
        $oldTs = date('Y-m-d H:i:s', time() - (120 * 86400));
        $db->prepare("INSERT INTO page_visits (visited_at, route, token_label, ip_address, country, country_code, city, isp, device_type, user_agent) VALUES (:ts, '/stale', 'No Token', '127.0.***.***', 'Local', 'LOC', 'Not Tracked', 'Not Tracked', 'Desktop', 'Test')")
            ->execute([':ts' => $oldTs]);
        assert_true($eng->recordVisit('/fresh-check', ''), 'recordVisit succeeds and triggers indexed retention prune');
        $staleLeft = (int)$db->query("SELECT COUNT(*) FROM page_visits WHERE route = '/stale'")->fetchColumn();
        $freshLeft = (int)$db->query("SELECT COUNT(*) FROM page_visits WHERE route = '/fresh-check'")->fetchColumn();
        assert_eq(0, $staleLeft, 'Expired >90-day visit row pruned');
        assert_true($freshLeft >= 1, 'Fresh visit row retained');
    });

    // 32. Voter-only private selections summary returned in-memory for official, practice & dry-run receipts
    test_case('Cast ballot receipts include voter-only selections_summary without DB voter-ballot linkage', function () {
        $demo = TenantManager::loadDemo('');
        $eng = new VoteEngine($demo);
        $eng->resetElectionState(true);

        // Official ballot returns ordered selections_summary
        $official = $eng->castBallot('DEMO-VOTR-0005', [
            'chairperson'       => ['Aaron Brady'],
            'general_committee' => ['Bramwel Chan', 'Sophia Perez'],
        ]);
        assert_true(isset($official['selections_summary']) && is_array($official['selections_summary']), 'Official receipt carries selections_summary');
        assert_eq(2, count($official['selections_summary']), 'Official summary covers both positions');
        assert_eq(['Aaron Brady'], $official['selections_summary'][0]['candidates'], 'Chairperson selection recorded in summary');
        assert_eq(['Bramwel Chan', 'Sophia Perez'], $official['selections_summary'][1]['candidates'], 'General committee selections recorded in summary');

        // Dry-run / simulation ballot also returns selections_summary
        $dryRun = $eng->castBallot($demo->testVoterToken, [
            'chairperson'       => ['Halima Duchamps'],
            'general_committee' => ['Diego Haaland'],
        ]);
        assert_true(!empty($dryRun['is_test']), 'Dry-run receipt flagged as simulation');
        assert_eq(['Halima Duchamps'], $dryRun['selections_summary'][0]['candidates'], 'Dry-run summary includes Chairperson selection');
        assert_eq(['Diego Haaland'], $dryRun['selections_summary'][1]['candidates'], 'Dry-run summary includes General Committee selection');
    });

    // 33. Per-position Abstain box support (allows abstaining on min>=1 positions, rejects candidate+abstain conflict)
    test_case('Per-position Abstain succeeds on required positions and rejects candidate + abstain conflict', function () {
        $demo = TenantManager::loadDemo('');
        $eng = new VoteEngine($demo);
        $eng->resetElectionState(true);

        // Combining Abstain + candidate for the same position MUST be rejected
        $conflictRejected = false;
        try {
            $eng->castBallot('DEMO-VOTR-0008', [
                'chairperson'       => ['Aaron Brady'],
                'general_committee' => ['Bramwel Chan'],
            ], false, null, ['chairperson' => '1']);
        } catch (ElectionRuleException $e) {
            $conflictRejected = stripos($e->getMessage(), 'both Abstain and a candidate') !== false;
        }
        assert_true($conflictRejected, 'Selecting both Abstain and a candidate for the same position is rejected');

        // Explicit Abstain on Chairperson (min=1) + vote on General Committee succeeds cleanly
        $mixed = $eng->castBallot('DEMO-VOTR-0008', [
            'chairperson'       => [],
            'general_committee' => ['Bramwel Chan'],
        ], false, null, ['chairperson' => '1']);
        assert_true($mixed['success'], 'Mixed abstain + vote ballot recorded cleanly');
        assert_eq(1, $mixed['selections_count'], 'Only non-abstained selection counted');
        assert_eq([], $mixed['selections_summary'][0]['candidates'], 'Abstained position has empty candidate list in summary');
        assert_eq(['Bramwel Chan'], $mixed['selections_summary'][1]['candidates'], 'Voted position preserved in summary');

        // Full all-position Abstain ballot records ballots header, consumes voter, and writes 0 votes rows
        $allAbstain = $eng->castBallot('DEMO-VOTR-0009', [], false, null, [
            'chairperson'       => '1',
            'general_committee' => '1',
        ]);
        assert_true($allAbstain['success'], 'All-position explicit Abstain ballot recorded');
        assert_eq(0, $allAbstain['selections_count'], 'All-abstain ballot has 0 selections');
        assert_eq(2, (int)$eng->getAggregateTurnout()['ballots_cast'], 'Both mixed and all-abstain ballots counted in turnout');

        // Dry-run abstain works too
        $dryAbstain = $eng->castBallot($demo->testVoterToken, [], false, null, [
            'chairperson'       => '1',
            'general_committee' => '1',
        ]);
        assert_true(!empty($dryAbstain['is_test']) && $dryAbstain['selections_count'] === 0, 'Dry-run abstain ballot succeeds');
    });

    // 34. Spoof-proof Cloudflare real-IP resolution (#180)
    test_case('VoteEngine::getTrustedClientIp trusts CF-Connecting-IP strictly from published Cloudflare CIDRs (#180)', function () {
        $origRemote = $_SERVER['REMOTE_ADDR'] ?? null;
        $origCf = $_SERVER['HTTP_CF_CONNECTING_IP'] ?? null;
        try {
            // 1. Direct untrusted peer attempting to spoof CF-Connecting-IP -> header ignored
            $_SERVER['REMOTE_ADDR'] = '41.90.42.10';
            $_SERVER['HTTP_CF_CONNECTING_IP'] = '198.51.100.99';
            assert_true(!VoteEngine::isTrustedCloudflareProxy('41.90.42.10'), 'Ordinary ISP IP is not a Cloudflare proxy');
            assert_eq('41.90.42.10', VoteEngine::getTrustedClientIp(), 'Spoofed CF-Connecting-IP from untrusted peer is ignored');

            // 2. Trusted Cloudflare IPv4 proxy -> returns real visitor IP
            $_SERVER['REMOTE_ADDR'] = '104.21.66.51';
            $_SERVER['HTTP_CF_CONNECTING_IP'] = '102.215.32.7';
            assert_true(VoteEngine::isTrustedCloudflareProxy('104.21.66.51'), 'Cloudflare IPv4 CIDR is trusted');
            assert_eq('102.215.32.7', VoteEngine::getTrustedClientIp(), 'Trusted Cloudflare IPv4 proxy resolves CF-Connecting-IP');

            // 3. Trusted Cloudflare IPv6 proxy -> returns real visitor IPv6
            $_SERVER['REMOTE_ADDR'] = '2606:4700:3030::6815:4233';
            $_SERVER['HTTP_CF_CONNECTING_IP'] = '2c0f:fe38:2201::42';
            assert_true(VoteEngine::isTrustedCloudflareProxy('2606:4700:3030::6815:4233'), 'Cloudflare IPv6 CIDR is trusted');
            assert_eq('2c0f:fe38:2201::42', VoteEngine::getTrustedClientIp(), 'Trusted Cloudflare IPv6 proxy resolves CF-Connecting-IP');

            // 4. Dual-stack IPv4-mapped IPv6 Cloudflare peer -> unwraps and resolves real IP
            $_SERVER['REMOTE_ADDR'] = '::ffff:172.67.156.250';
            $_SERVER['HTTP_CF_CONNECTING_IP'] = '::ffff:197.232.10.22';
            assert_true(VoteEngine::isTrustedCloudflareProxy('::ffff:172.67.156.250'), 'IPv4-mapped IPv6 Cloudflare peer is trusted');
            assert_eq('197.232.10.22', VoteEngine::getTrustedClientIp(), 'IPv4-mapped IPv6 peer and header unwrap cleanly');

            // 5. Trusted Cloudflare proxy with invalid/empty CF-Connecting-IP -> falls back safely to normalized peer IP
            $_SERVER['REMOTE_ADDR'] = '172.67.156.250';
            $_SERVER['HTTP_CF_CONNECTING_IP'] = 'not-an-ip; DROP TABLE votes';
            assert_eq('172.67.156.250', VoteEngine::getTrustedClientIp(), 'Malformed CF-Connecting-IP falls back to REMOTE_ADDR');

            // 6. Missing REMOTE_ADDR -> defaults to 127.0.0.1
            unset($_SERVER['REMOTE_ADDR'], $_SERVER['HTTP_CF_CONNECTING_IP']);
            assert_eq('127.0.0.1', VoteEngine::getTrustedClientIp(), 'Missing REMOTE_ADDR defaults to 127.0.0.1');
        } finally {
            if ($origRemote === null) {
                unset($_SERVER['REMOTE_ADDR']);
            } else {
                $_SERVER['REMOTE_ADDR'] = $origRemote;
            }
            if ($origCf === null) {
                unset($_SERVER['HTTP_CF_CONNECTING_IP']);
            } else {
                $_SERVER['HTTP_CF_CONNECTING_IP'] = $origCf;
            }
        }
    });

    // 35. Codex Pairing Audit Regressions (#184, #185, #188, #190): runoff all-abstain voiding + runoff_ballots header,
    // strict boolean parser, requireExplicitDecision, and telemetry read/export 90-day pruning
    test_case('Codex Pairing Regressions: all-abstain runoff preserves tie + runoff_ballots, strict bool flags, explicit decision & telemetry read pruning', function () {
        $demo = TenantManager::loadDemo('');
        $eng = new VoteEngine($demo);
        $eng->resetElectionState(true);

        // Strict boolean flag parser (#188 D-09)
        assert_true(VoteEngine::parseStrictBoolFlag('1') === true && VoteEngine::parseStrictBoolFlag('on') === true, 'parseStrictBoolFlag accepts true/1/on');
        assert_true(VoteEngine::parseStrictBoolFlag('0') === false && VoteEngine::parseStrictBoolFlag(null) === false, 'parseStrictBoolFlag accepts false/0/null');
        $badFlagRejected = false;
        try {
            VoteEngine::parseStrictBoolFlag(['evil'], 'run-off abstention');
        } catch (ElectionRuleException $e) {
            $badFlagRejected = true;
        }
        assert_true($badFlagRejected, 'parseStrictBoolFlag rejects array payloads');
        $badStrRejected = false;
        try {
            VoteEngine::parseStrictBoolFlag('maybe', 'run-off abstention');
        } catch (ElectionRuleException $e) {
            $badStrRejected = true;
        }
        assert_true($badStrRejected, 'parseStrictBoolFlag rejects unsupported non-boolean strings');

        // requireExplicitDecision=true rejects untouched minSelections=0 position unless explicit abstain (#188 D-08)
        $minZeroSlug = 'explicit-dec-' . bin2hex(random_bytes(3));
        $minZeroCsv = "Name,Email,Phone,Group,Voting Eligible\n"
            . "Voter One,v1@exp.org,+254700001,Member,Y\n"
            . "Voter Two,v2@exp.org,+254700002,Member,Y\n"
            . "Observer One,obs@exp.org,,Observer,No\n";
        $mzRes = TenantManager::instantiateTenant([
            'tenantId'     => $minZeroSlug,
            'organization' => ['name' => 'Explicit Decision Org', 'shortCode' => 'EDO', 'tagline' => 'AGM', 'electionTitle' => 'Board'],
            'schedule'     => ['pollsOpenAt' => date('c', time() - 3600), 'tallyRevealDelaySeconds' => 0, 'statusOverride' => 'open'],
            'governance'   => ['electionMode' => 'agm', 'quorumEnabled' => false, 'enableRunoffs' => true],
            'positions'    => [[
                'id' => 'chair', 'title' => 'Chair', 'seats' => 1, 'minSelections' => 0, 'maxSelections' => 1,
                'candidates' => [['name' => 'Alpha'], ['name' => 'Beta']],
            ]],
        ], 'Pin123456', $minZeroCsv, 'https://elections.ericgitonga.com', false, 'active');

        // Verify R7-A4: 'Voting Eligible' (with space!) excluded Observer One from voting roll & dispatch credentials
        $mzTenant = $mzRes['tenant'];
        $mzPdo = Database::forTenant($mzTenant);
        $obsRow = $mzPdo->query("SELECT voting_eligible FROM voters WHERE member_name = 'Observer One'")->fetch(PDO::FETCH_ASSOC);
        assert_true($obsRow === false, 'R7-A4: Voting Eligible spaced header excludes Observer One from eligible voters table');
        $issuedTokens = array_values(array_filter($mzRes['dispatch_rows'], static fn($r) => !empty($r['access_code'])));
        assert_eq(2, count($issuedTokens), 'R7-A4: Only the 2 voting-eligible members receive access tokens');

        $v1Code = $mzRes['dispatch_rows'][0]['access_code'];
        $v2Code = $mzRes['dispatch_rows'][1]['access_code'];
        $mzEng = new VoteEngine($mzTenant, $mzPdo);

        $untouchedRejected = false;
        try {
            $mzEng->castBallot($v1Code, [], false, null, [], true);
        } catch (ElectionRuleException $e) {
            $untouchedRejected = stripos($e->getMessage(), 'Abstain') !== false;
        }
        assert_true($untouchedRejected, 'D-08: requireExplicitDecision=true rejects untouched minSelections=0 position without explicit abstain');

        // Create 1-1 tie on Chair, close polls, test R7-B2 (recordCheckIn blocked) and R7-B3 (idempotent setPollsClosed)
        $mzEng->castBallot($v1Code, ['chair' => ['Alpha']], false, null, [], true);
        $mzEng->castBallot($v2Code, ['chair' => ['Beta']], false, null, [], true);
        assert_true($mzEng->setPollsClosed(true, true, true), 'Primary polls closed cleanly');
        $snap1 = (string)$mzPdo->query("SELECT setting_value FROM election_settings WHERE setting_key = 'certified_quorum_snapshot'")->fetchColumn();
        $auditCount1 = (int)$mzPdo->query("SELECT COUNT(*) FROM audit_log WHERE action = 'POLLS_CLOSED'")->fetchColumn();

        // Second setPollsClosed(true) MUST be idempotent (#169 R7-B3)
        assert_true($mzEng->setPollsClosed(true, true, true), 'Second setPollsClosed(true) returns true idempotently');
        $snap2 = (string)$mzPdo->query("SELECT setting_value FROM election_settings WHERE setting_key = 'certified_quorum_snapshot'")->fetchColumn();
        $auditCount2 = (int)$mzPdo->query("SELECT COUNT(*) FROM audit_log WHERE action = 'POLLS_CLOSED'")->fetchColumn();
        assert_eq($snap1, $snap2, 'R7-B3: certified_quorum_snapshot preserved unchanged on repeated close');
        assert_eq($auditCount1, $auditCount2, 'R7-B3: no duplicate POLLS_CLOSED audit entry written');

        // recordCheckIn MUST NOT mutate attendance after primary polls closed (#169 R7-B2)
        $v1Id = (int)$mzPdo->query("SELECT id FROM voters WHERE member_name = 'Voter One'")->fetchColumn();
        assert_true($mzEng->recordCheckIn($v1Id) === false, 'R7-B2: recordCheckIn returns false once primary polls are closed');
        $v1Att = (string)$mzPdo->query("SELECT attendance_status FROM voters WHERE id = {$v1Id}")->fetchColumn();
        assert_eq('Pending', $v1Att, 'R7-B2: Voter One attendance status remains unchanged after poll closure');

        // Launch run-off, cast ONLY an Abstain ballot, close run-off -> MUST become 'void', persist runoff_ballots header, and keep pending tie! (#185 D-04 + D-10)
        $tiesBefore = $mzEng->getPendingCutoffTies();
        assert_true(isset($tiesBefore['chair']), 'Pending tie detected for Chair before run-off');
        $round = $mzEng->launchRunoffFromTie('chair');
        $roRec = $mzEng->castRunoffBallot($v1Code, [], (int)$round['id'], true);
        assert_true($roRec['success'] && $roRec['selections_count'] === 0, 'All-abstention run-off ballot accepted');
        $hdrCnt = (int)$mzPdo->query('SELECT COUNT(*) FROM runoff_ballots WHERE round_id = ' . (int)$round['id'])->fetchColumn();
        assert_eq(1, $hdrCnt, 'D-10: runoff_ballots header row persisted for abstaining run-off voter');

        assert_true($mzEng->closeRunoffRound((int)$round['id']), 'All-abstention run-off closed');
        $roundStatus = (string)$mzPdo->query('SELECT status FROM runoff_rounds WHERE id = ' . (int)$round['id'])->fetchColumn();
        assert_eq('void', $roundStatus, 'D-04: All-abstention run-off marked void so tie is not lost');
        $tiesAfter = $mzEng->getPendingCutoffTies();
        assert_true(isset($tiesAfter['chair']), 'D-04: Pending cutoff tie preserved for relaunch after all-abstention run-off');

        // Legacy status='closed' zero-vote run-off row MUST ALSO preserve pending tie (#169 R7-B6)
        $mzPdo->exec("UPDATE runoff_rounds SET status = 'closed' WHERE id = " . (int)$round['id']);
        $tiesLegacy = $mzEng->getPendingCutoffTies();
        assert_true(isset($tiesLegacy['chair']), 'R7-B6: Legacy zero-vote closed run-off row still preserves pending tie');

        // Telemetry read/export pruning for inactive tenants (#190 D-15 + R1-03 + #169 R7-C3)
        $veryOld = date('Y-m-d H:i:s', time() - (120 * 86400));
        $mzPdo->prepare("INSERT INTO page_visits (visited_at, route, token_label, ip_address, country, country_code, city, isp, device_type, user_agent) VALUES (:ts, '/ancient', 'No Token', '127.0.***.***', 'Local', 'LOC', 'Not Tracked', 'Not Tracked', 'Desktop', 'Test')")
            ->execute([':ts' => $veryOld]);
        $tStats = $mzEng->getTrafficStats();
        assert_eq(0, (int)$tStats['total_visits'], 'R7-C3: getTrafficStats() prunes and excludes >90-day rows without requiring a new visit');
        assert_eq(0, count($mzEng->getAllVisitsForExport()), 'R7-C3: getAllVisitsForExport() never exposes expired telemetry');

        // purgeTenant rejects mismatched expectedInstanceId (#169 R7-A5)
        assert_true(TenantManager::purgeTenant($minZeroSlug, 'wrong-instance-id') === false, 'R7-A5: purgeTenant refuses mismatched expectedInstanceId');
        assert_true(TenantManager::tenantExists($minZeroSlug), 'R7-A5: Tenant untouched after mismatched purge attempt');
        assert_true(TenantManager::purgeTenant($minZeroSlug, $mzTenant->instanceId) === true, 'R7-A5: purgeTenant succeeds with matching expectedInstanceId');
    });

    // 36. Remaining #169 Hardening Regressions (R7-A6 case-variant dedup, R7-A7 PDF /stream & comment obj, R7-B4 sole nomination withdrawal, R7-C4 Resend from header)
    test_case('Issue #169 Regressions: exact-case cand dedup, PDF /stream & comment obj, sole online nomination clear & Mailer Resend header', function () {
        // R7-A6: Explicit ID collision with case-variant display names MUST NOT merge into 1 candidate
        $cfgCase = TenantConfig::fromArray([
            'tenantId' => 'case-dedup-test',
            'organization' => ['name' => 'Case Dedup', 'shortCode' => 'CDT', 'tagline' => 'AGM', 'electionTitle' => 'Board'],
            'positions' => [[
                'id' => 'chair', 'title' => 'Chair', 'seats' => 1, 'minSelections' => 1, 'maxSelections' => 1,
                'candidates' => [
                    ['id' => 'cand_1', 'name' => 'Jane Doe'],
                    ['id' => 'CAND_1', 'name' => 'jane doe'],
                ],
            ]],
        ], ['app_secret' => str_repeat('a', 32), 'registrar_pin_hash' => ''], EE_TENANTS_DIR . '/case-dedup-test', '/case-dedup-test', false);
        assert_eq(2, count($cfgCase->positions[0]['candidates']), 'R7-A6: Case-variant legacy candidate pair with colliding explicit IDs is preserved');

        // R7-A7: PDF containing `/stream\n` name token and commented `% 99 0 obj` before valid stream passes safely
        $pdfTmp = tempnam(sys_get_temp_dir(), 'ee_pdf_r7a7_');
        $streamBody = 'BT /F1 12 Tf (Hello Bylaws) Tj ET';
        $validPdf = "%PDF-1.4\n"
            . "1 0 obj << /Type /Catalog /Key /stream\n /Next 2 0 R >> endobj\n"
            . "2 0 obj << /Length " . strlen($streamBody) . " >>\n% 99 0 obj fake commented header\nstream\n{$streamBody}\nendstream\nendobj\n"
            . "xref\n0 3\ntrailer << /Size 3 /Root 1 0 R >>\n%%EOF\n";
        file_put_contents($pdfTmp, $validPdf);
        try {
            PlatformAuth::validateSafePdfFile($pdfTmp);
        } finally {
            @unlink($pdfTmp);
        }

        // R7-B4: Member can cleanly clear/withdraw their sole online nomination
        $nomSlug = 'nom-clear-' . bin2hex(random_bytes(3));
        $nomCsv = "Name,Email,Phone,Group,Eligible\n"
            . "Alice N,a@nom.org,+254700011,Member,Y\n"
            . "Bob N,b@nom.org,+254700012,Member,Y\n";
        $nRes = TenantManager::instantiateTenant([
            'tenantId' => $nomSlug,
            'organization' => ['name' => 'Nom Clear Org', 'shortCode' => 'NCO', 'tagline' => 'AGM', 'electionTitle' => 'Board'],
            'schedule' => ['pollsOpenAt' => date('c', time() + 86400), 'tallyRevealDelaySeconds' => 0],
            'governance' => ['quorumEnabled' => false, 'allowSelfNomination' => true],
            'modules' => ['nominations' => true, 'nominees' => true],
            'positions' => [['id' => 'chair', 'title' => 'Chair', 'seats' => 1, 'minSelections' => 1, 'maxSelections' => 1, 'candidates' => []]],
        ], 'Pin123456', $nomCsv, 'https://elections.ericgitonga.com', false, 'active');
        $nTenant = $nRes['tenant'];
        $nPdo = Database::forTenant($nTenant);
        $nEng = new NominationEngine($nTenant, $nPdo);
        $aliceId = (int)$nPdo->query("SELECT id FROM voters WHERE member_name = 'Alice N'")->fetchColumn();
        $bobId = (int)$nPdo->query("SELECT id FROM voters WHERE member_name = 'Bob N'")->fetchColumn();

        // Empty submission when user has NO existing nominations still throws
        $emptyFirstFailed = false;
        try {
            $nEng->submitNominationForm($aliceId, [], 'online');
        } catch (InvalidArgumentException $e) {
            $emptyFirstFailed = true;
        }
        assert_true($emptyFirstFailed, 'Empty initial online nomination still rejected');

        // Submit 1 nomination, then clear it with empty selections -> succeeds and removes row
        $nEng->submitNominationForm($aliceId, ['chair' => [$bobId]], 'online');
        assert_eq(1, count($nEng->getNominatorSelections($aliceId)['chair'] ?? []), 'Initial online nomination saved');
        $cleared = $nEng->submitNominationForm($aliceId, ['chair' => []], 'online');
        assert_eq(0, (int)$cleared['submitted_count'], 'R7-B4: Sole online nomination cleared cleanly');
        assert_eq(0, count($nEng->getNominatorSelections($aliceId)), 'R7-B4: Zero nominations remain for Alice');
        TenantManager::purgeTenant($nomSlug, $nTenant->instanceId);

        // R7-C4: formatAddressHeader preserves printable punctuation for display names
        $formatted = \ElectionEngine\Mailer::formatAddressHeader("St. Jude's (Kenya) Elections", 'elections@example.org');
        assert_true(str_contains($formatted, "St. Jude's") && str_contains($formatted, '<elections@example.org>'), 'R7-C4: Mailer::formatAddressHeader preserves apostrophes & punctuation');

        // R2-10: Every internal directory including 'scripts' is reserved as a tenant slug
        foreach (['tenants', 'data', 'src', 'fixtures', 'tests', 'scripts', 'api', 'assets', 'setup', 'admin'] as $resSlug) {
            assert_true(!TenantConfig::isValidSlug($resSlug), "R2-10: Reserved directory '{$resSlug}' is rejected as a tenant slug");
        }

        // R2-08: Server-side CSV importer enforces contact info (Email or Phone) for voting-eligible members
        // while allowing contactless non-voting observers (matching setup.js contract 100%)
        $contactlessEligRejected = false;
        try {
            TenantManager::parseVoterCsvAndGenerateTokens(
                "Name,Email,Phone,Group,Voting Eligible\nNo Contact Voter,\xC2\xA0,\xC2\xA0,Full,Y\n",
                'CTR',
                str_repeat('b', 32),
                'https://elections.ericgitonga.com'
            );
        } catch (InvalidArgumentException $e) {
            $contactlessEligRejected = stripos($e->getMessage(), 'contact info') !== false;
        }
        assert_true($contactlessEligRejected, 'R2-08: Eligible voter with empty or NBSP-only contact info is rejected by PHP CSV importer');

        $contactlessObsParsed = TenantManager::parseVoterCsvAndGenerateTokens(
            "Name,Email,Phone,Group,Voting Eligible\nEligible Ok,ok@ctr.org,,Full,Y\nSilent Observer,,,Observer,No\n",
            'CTR',
            str_repeat('b', 32),
            'https://elections.ericgitonga.com'
        );
        assert_eq(1, count($contactlessObsParsed['seed_rows']), 'R2-08: Contactless observer accepted alongside eligible member');

        // R2-01 + R2-05: CLI scripts/prune_telemetry.php sweeps non-demo inactive tenants (reading 'slug') and prunes >90-day rows
        $sweepSlug = 'inactive-sweep-' . bin2hex(random_bytes(3));
        $swRes = TenantManager::instantiateTenant([
            'tenantId'     => $sweepSlug,
            'organization' => ['name' => 'Inactive Sweep Org', 'shortCode' => 'ISO', 'tagline' => 'AGM', 'electionTitle' => 'Board'],
            'schedule'     => ['pollsOpenAt' => date('c', time() + 86400), 'tallyRevealDelaySeconds' => 0],
            'governance'   => ['quorumEnabled' => false],
            'positions'    => [['id' => 'chair', 'title' => 'Chair', 'seats' => 1, 'minSelections' => 1, 'maxSelections' => 1, 'candidates' => [['name' => 'A'], ['name' => 'B']]]],
        ], 'Pin123456', "Name,Email\nSweep Voter,s@iso.org", 'https://elections.ericgitonga.com', false, 'active');
        $swTenant = $swRes['tenant'];
        $swPdo = Database::forTenant($swTenant);
        $oldVisitTs = date('Y-m-d H:i:s', time() - (130 * 86400));
        $swPdo->prepare("INSERT INTO page_visits (visited_at, route, token_label, ip_address, country, country_code, city, isp, device_type, user_agent) VALUES (:ts, '/old-inactive', 'No Token', '127.0.***.***', 'Local', 'LOC', 'Not Tracked', 'Not Tracked', 'Desktop', 'Test')")
            ->execute([':ts' => $oldVisitTs]);
        $cmdOut = [];
        $cmdExit = 0;
        exec(
            'EE_TENANTS_DIR=' . escapeshellarg(EE_TENANTS_DIR) . ' EE_DATA_DIR=' . escapeshellarg(EE_DATA_DIR) . ' php ' . escapeshellarg(EE_ROOT . '/scripts/prune_telemetry.php'),
            $cmdOut,
            $cmdExit
        );
        assert_eq(0, $cmdExit, 'R2-01: scripts/prune_telemetry.php exits 0 on healthy sweep');
        $oldRemaining = (int)$swPdo->query("SELECT COUNT(*) FROM page_visits WHERE route = '/old-inactive'")->fetchColumn();
        assert_eq(0, $oldRemaining, 'R2-01: CLI sweep actually pruned >90-day telemetry from non-demo inactive organization');
        TenantManager::purgeTenant($sweepSlug, $swTenant->instanceId);
    });

    // 37. Scrutiny v0.11.0: DDE pipe/CR (#199), payment_ref replay (#200), consent (#203), proxy cap (#208), pre-flight (#209), retention sweep (#202)
    test_case('Scrutiny v0.11.0 Security, DPA 2019 Consent/Retention, Proxy Cap & Pre-Flight Diagnostics', function () {
        // #199: Leading pipe '|' and CR formula neutralization
        assert_eq("'|cmd /c calc", VoteEngine::sanitizeCsvCell('|cmd /c calc'), '#199: Leading pipe neutralized');
        assert_eq("' |cmd", VoteEngine::sanitizeCsvCell(' |cmd'), '#199: Whitespace + pipe neutralized');
        assert_eq("' =SUM(A1)", VoteEngine::sanitizeCsvCell("\r=SUM(A1)"), '#199: Leading CR + formula neutralized');

        // #203: Timestamped privacy consent version persisted on PlatformAuth::createUser
        $uConsent = PlatformAuth::createUser(
            'consent.org.' . bin2hex(random_bytes(3)) . '@example.org',
            'Consent Organizer',
            'Consent Society',
            'ConsentPass#2027',
            'self',
            true,
            PlatformAuth::CURRENT_PRIVACY_POLICY_VERSION,
            '2026-12-16 12:00:00'
        );
        $uRow = PlatformAuth::getUserById((int)$uConsent['id']);
        assert_eq(PlatformAuth::CURRENT_PRIVACY_POLICY_VERSION, (string)($uRow['policy_version'] ?? ''), '#203: policy_version persisted');
        assert_eq('2026-12-16 12:00:00', (string)($uRow['consent_accepted_at'] ?? ''), '#203: consent_accepted_at persisted');

        // #200: Cross-tenant transaction_ref replay blocked across pending and approved submissions
        $paySlug1 = 'pay-rep-1-' . bin2hex(random_bytes(3));
        $paySlug2 = 'pay-rep-2-' . bin2hex(random_bytes(3));
        $basePayCfg = static fn(string $s, string $code) => [
            'tenantId'     => $s,
            'organization' => ['name' => "Org {$code}", 'shortCode' => $code, 'tagline' => 'AGM', 'electionTitle' => 'AGM'],
            'schedule'     => ['pollsOpenAt' => date('c', time() + 86400), 'tallyRevealDelaySeconds' => 0],
            'governance'   => ['quorumEnabled' => false],
            'positions'    => [['id' => 'chair', 'title' => 'Chair', 'seats' => 1, 'minSelections' => 1, 'maxSelections' => 1, 'candidates' => [['name' => 'A'], ['name' => 'B']]]],
        ];
        $p1 = TenantManager::instantiateTenant($basePayCfg($paySlug1, 'PR1'), 'Pin123456', "Name,Email\nAlice,a@pr1.org", 'https://elections.ericgitonga.com', false, 'sandbox', (int)$uConsent['id'], (string)$uConsent['email']);
        $p2 = TenantManager::instantiateTenant($basePayCfg($paySlug2, 'PR2'), 'Pin123456', "Name,Email\nBob,b@pr2.org", 'https://elections.ericgitonga.com', false, 'sandbox', (int)$uConsent['id'], (string)$uConsent['email']);
        $sharedRef = 'MPESA-' . strtoupper(bin2hex(random_bytes(4)));
        $sub1 = PlatformAuth::submitPaymentProof($paySlug1, (int)$uConsent['id'], (string)$uConsent['email'], 'M-Pesa', $sharedRef, '5000', 'Consent Organizer', 'First org', null, $p1['tenant']->instanceId);
        $dupPendingBlocked = false;
        try {
            PlatformAuth::submitPaymentProof($paySlug2, (int)$uConsent['id'], (string)$uConsent['email'], 'M-Pesa', $sharedRef, '5000', 'Consent Organizer', 'Replay while pending', null, $p2['tenant']->instanceId);
        } catch (InvalidArgumentException $e) {
            $dupPendingBlocked = stripos($e->getMessage(), 'cannot be reused') !== false;
        }
        assert_true($dupPendingBlocked, '#200: Duplicate pending transaction_ref rejected across tenants');

        // Approve first submission -> still blocked on second tenant
        PlatformAuth::reviewPaymentSubmission((int)$sub1['id'], 'approved', 'Verified');
        $dupApprovedBlocked = false;
        try {
            PlatformAuth::submitPaymentProof($paySlug2, (int)$uConsent['id'], (string)$uConsent['email'], 'M-Pesa', $sharedRef, '5000', 'Consent Organizer', 'Replay after approval', null, $p2['tenant']->instanceId);
        } catch (InvalidArgumentException $e) {
            $dupApprovedBlocked = stripos($e->getMessage(), 'cannot be reused') !== false;
        }
        assert_true($dupApprovedBlocked, '#200: Duplicate approved transaction_ref rejected across tenants');
        TenantManager::purgeTenant($paySlug1, $p1['tenant']->instanceId);
        TenantManager::purgeTenant($paySlug2, $p2['tenant']->instanceId);

        // #208 Proxy cap + #209 Pre-flight + #202 Post-election PII retention
        $govSlug = 'gov-scrut-' . bin2hex(random_bytes(3));
        $govCsv = "Name,Email,Phone,Group,Eligible\n"
            . "Voter One,v1@gov.org,+254700001,Member,Y\n"
            . "Voter Two,v2@gov.org,+254700002,Member,Y\n"
            . "Voter Three,v3@gov.org,+254700003,Member,Y\n"
            . "Voter Four,v4@gov.org,+254700004,Member,Y\n"
            . "Voter Five,v5@gov.org,+254700005,Member,Y\n";
        $gRes = TenantManager::instantiateTenant([
            'tenantId'       => $govSlug,
            '_scrutineerPin' => 'ScrutPin99',
            'organization'   => ['name' => 'Gov Scrutiny Org', 'shortCode' => 'GSO', 'tagline' => 'AGM', 'electionTitle' => 'AGM 2027'],
            'schedule'       => ['pollsOpenAt' => date('c', time() - 3600), 'tallyRevealDelaySeconds' => 0, 'statusOverride' => 'open'],
            'governance'     => ['electionMode' => 'agm', 'quorumEnabled' => false, 'maxProxiesPerHolder' => 2, 'piiRetentionDays' => 30],
            'positions'      => [['id' => 'chair', 'title' => 'Chair', 'seats' => 1, 'minSelections' => 1, 'maxSelections' => 1, 'candidates' => []]],
        ], 'RoPin9999', $govCsv, 'https://elections.ericgitonga.com', false, 'active');
        $gTenant = $gRes['tenant'];
        assert_true($gTenant->hasScrutineerAccess() && $gTenant->verifyScrutineerPin('ScrutPin99'), '#207: Scrutineer PIN verified');
        assert_true(!$gTenant->verifyScrutineerPin('RoPin9999'), '#207: RO PIN rejected as Scrutineer PIN');
        $gEng = new VoteEngine($gTenant);

        // #209 Pre-flight flags empty candidate slate as blocking error
        $pfBefore = $gEng->runPreFlightDiagnostics();
        assert_true($pfBefore['ready'] === false && $pfBefore['errors'] >= 1, '#209: Pre-flight blocks when position has zero candidates');

        // #208 Proxy cap=2: self-proxy blocked, 1st & 2nd pass, 3rd blocked, revoke 1st allows 3rd
        $gPdo = Database::forTenant($gTenant);
        $vIds = $gPdo->query('SELECT id, member_name FROM voters ORDER BY id ASC')->fetchAll(PDO::FETCH_ASSOC);
        $selfBlocked = false;
        try {
            $gEng->setAttendanceStatus((int)$vIds[0]['id'], 'Proxy', (string)$vIds[0]['member_name']);
        } catch (ElectionRuleException $e) {
            $selfBlocked = true;
        }
        assert_true($selfBlocked, '#208: Self-proxy mandate rejected');

        $emptyHolderBlocked = false;
        try {
            $gEng->setAttendanceStatus((int)$vIds[0]['id'], 'Proxy', '');
        } catch (ElectionRuleException $e) {
            $emptyHolderBlocked = true;
        }
        assert_true($emptyHolderBlocked, '#208: Empty proxy holder rejected');

        assert_true($gEng->setAttendanceStatus((int)$vIds[0]['id'], 'Proxy', 'Holder Alpha'), '#208: 1st proxy accepted');
        assert_true($gEng->setAttendanceStatus((int)$vIds[1]['id'], 'Proxy', 'holder alpha'), '#208: 2nd proxy (case-insensitive match) accepted');
        $thirdBlocked = false;
        try {
            $gEng->setAttendanceStatus((int)$vIds[2]['id'], 'Proxy', 'Holder Alpha');
        } catch (ElectionRuleException $e) {
            $thirdBlocked = stripos($e->getMessage(), 'maximum of 2') !== false;
        }
        assert_true($thirdBlocked, '#208: 3rd proxy exceeding cap of 2 rejected');
        assert_true($gEng->setAttendanceStatus((int)$vIds[0]['id'], 'Present'), '#208: Revoking 1st proxy frees slot');
        assert_true($gEng->setAttendanceStatus((int)$vIds[2]['id'], 'Proxy', 'Holder Alpha'), '#208: 3rd voter succeeds after slot freed');

        // #202 Post-election PII anonymizer: skipped while polls open, scrubbed after 30 days closed, CLI sweep works
        $openScrub = $gEng->anonymizePostElectionPii(30);
        assert_eq('polls_open', $openScrub['reason'], '#202: Retention sweep skips open polls');
        $gEng->setPollsClosed(true, false);
        $freshScrub = $gEng->anonymizePostElectionPii(30);
        assert_eq('retention_window_active', $freshScrub['reason'], '#202: Retention sweep respects 30-day window');

        // Backdate polls_closed updated_at by 35 days and invoke CLI scripts/enforce_retention.php
        $pastClosed = date('Y-m-d H:i:s', time() - (35 * 86400));
        $gPdo->prepare("UPDATE election_settings SET updated_at = :at WHERE setting_key = 'polls_closed'")->execute([':at' => $pastClosed]);
        $retOut = [];
        $retExit = 0;
        exec(
            'EE_TENANTS_DIR=' . escapeshellarg(EE_TENANTS_DIR) . ' EE_DATA_DIR=' . escapeshellarg(EE_DATA_DIR) . ' php ' . escapeshellarg(EE_ROOT . '/scripts/enforce_retention.php'),
            $retOut,
            $retExit
        );
        assert_eq(0, $retExit, '#202: scripts/enforce_retention.php exits 0');
        $emailsLeft = (int)$gPdo->query("SELECT COUNT(*) FROM voters WHERE email IS NOT NULL AND email != ''")->fetchColumn();
        $phonesLeft = (int)$gPdo->query("SELECT COUNT(*) FROM voters WHERE telephone IS NOT NULL AND telephone != ''")->fetchColumn();
        assert_eq(0, $emailsLeft, '#202: All voter emails scrubbed after 30 days');
        assert_eq(0, $phonesLeft, '#202: All voter telephones scrubbed after 30 days');
        assert_true(!is_file($gTenant->tenantDir . '/seed_voters.json'), '#202: seed_voters.json removed after retention sweep');
        $scrubAudit = (int)$gPdo->query("SELECT COUNT(*) FROM audit_log WHERE action = 'POST_ELECTION_PII_SCRUBBED'")->fetchColumn();
        assert_eq(1, $scrubAudit, '#202: POST_ELECTION_PII_SCRUBBED audit entry recorded');
        TenantManager::purgeTenant($govSlug, $gTenant->instanceId);
    });

    // 38. Cryptographic Hash Chain (#206), Mechanical Invariant Judge (#210) & Provenance-Tagged Report/PDF (#211)
    test_case('SHA-256 Hash-Chained Ledger, Ed25519 Closure Seal, Mechanical Invariant Judge & Provenance PDF', function () {
        $cSlug = 'crypto-verif-' . bin2hex(random_bytes(3));
        $cCsv = "Name,Email,Phone,Group,Eligible\n"
            . "Voter A,a@cv.org,+254710001,Member,Y\n"
            . "Voter B,b@cv.org,+254710002,Member,Y\n"
            . "Voter C,c@cv.org,+254710003,Member,Y\n";
        $cRes = TenantManager::instantiateTenant([
            'tenantId'     => $cSlug,
            'organization' => ['name' => 'Crypto Audit Society', 'shortCode' => 'CAS', 'tagline' => 'AGM', 'electionTitle' => 'Board 2027'],
            'schedule'     => ['pollsOpenAt' => date('c', time() - 3600), 'tallyRevealDelaySeconds' => 0, 'statusOverride' => 'open'],
            'governance'   => ['electionMode' => 'standalone', 'quorumEnabled' => false],
            'positions'    => [[
                'id' => 'chair', 'title' => 'Chair', 'seats' => 1, 'minSelections' => 1, 'maxSelections' => 1,
                'candidates' => [['name' => 'Alice'], ['name' => 'Bob']],
            ]],
        ], 'CryptoPin#9', $cCsv, 'https://elections.ericgitonga.com', false, 'active');
        $cTenant = $cRes['tenant'];
        $cEng = new VoteEngine($cTenant);
        $cPdo = Database::forTenant($cTenant);

        // Pre-flight passes cleanly now that candidates exist
        $pfOk = $cEng->runPreFlightDiagnostics();
        assert_true($pfOk['ready'] === true && $pfOk['errors'] === 0, '#209: Pre-flight ready when slate, electorate & crypto are valid');

        // Cast 3 ballots and verify hash-chain linkage
        $r1 = $cEng->castBallot($cRes['dispatch_rows'][0]['access_code'], ['chair' => ['Alice']]);
        $r2 = $cEng->castBallot($cRes['dispatch_rows'][1]['access_code'], ['chair' => ['Alice']]);
        $r3 = $cEng->castBallot($cRes['dispatch_rows'][2]['access_code'], ['chair' => ['Bob']]);
        assert_true(strlen((string)$r1['ballot_hash']) === 64 && (int)$r1['chain_seq'] === 1, '#206: Ballot 1 chained at seq 1');
        assert_true(strlen((string)$r3['ballot_hash']) === 64 && (int)$r3['chain_seq'] === 3, '#206: Ballot 3 chained at seq 3');

        $invClean = $cEng->verifyElectionInvariants();
        assert_true($invClean['ok'] === true && count($invClean['checks']) === 6, '#210: All 6 accounting invariants pass on clean ledger');

        // Tamper 1 vote row -> invariant judge MUST catch tamper and block poll closure!
        $cPdo->prepare("UPDATE votes SET candidate_name = 'Bob' WHERE ballot_id = :bid")->execute([':bid' => $r1['ballot_id']]);
        $invTampered = $cEng->verifyElectionInvariants();
        assert_true($invTampered['ok'] === false && !empty($invTampered['failures']), '#206/#210: 1-row vote tamper detected by hash-chain invariant');

        $closeBlocked = false;
        try {
            $cEng->setPollsClosed(true, true);
        } catch (ElectionRuleException $e) {
            $closeBlocked = stripos($e->getMessage(), 'accounting invariants failed') !== false;
        }
        assert_true($closeBlocked, '#210: Poll closure blocked when ledger invariant fails');
        assert_true(!$cEng->isPollsFormallyClosed(), '#210: Polls remain open after invariant failure');
        $failAudit = (int)$cPdo->query("SELECT COUNT(*) FROM audit_log WHERE action = 'INVARIANTS_FAILED'")->fetchColumn();
        assert_eq(1, $failAudit, '#210: INVARIANTS_FAILED logged in audit_log');

        // Restore tampered row -> closure succeeds and signs Ed25519 certificate
        $cPdo->prepare("UPDATE votes SET candidate_name = 'Alice' WHERE ballot_id = :bid")->execute([':bid' => $r1['ballot_id']]);
        assert_true($cEng->setPollsClosed(true, true), '#206/#210: Poll closure succeeds after ledger integrity verified');
        $passAudit = (int)$cPdo->query("SELECT COUNT(*) FROM audit_log WHERE action = 'INVARIANTS_VERIFIED'")->fetchColumn();
        assert_eq(1, $passAudit, '#210: INVARIANTS_VERIFIED logged on clean closure');

        $seal = $cEng->getCertifiedCryptoSeal();
        assert_true(is_array($seal) && !empty($seal['signature']), '#206: Signed closure seal persisted');
        assert_true(
            $cTenant->verifyDigestSignature((string)$seal['canonical_message'], (string)$seal['signature'], (string)$seal['public_key'], (string)$seal['algorithm']),
            '#206: Closure signature verifies cleanly against tenant public key'
        );
        assert_true(
            !$cTenant->verifyDigestSignature((string)$seal['canonical_message'] . ' ', (string)$seal['signature'], (string)$seal['public_key'], (string)$seal['algorithm']),
            '#206: 1-byte tamper in signed seal payload fails signature verification'
        );

        // Bulletin board lookup finds ballot without exposing selections
        $found = $cEng->findBallotReceiptOnBoard((string)$r2['ballot_id']);
        assert_true(is_array($found) && $found['ballot_hash'] === $r2['ballot_hash'] && !isset($found['selections']), '#206: Receipt lookup confirms inclusion with zero selections');

        // #211: ReportGenerator provenance & PdfBuilder seal section
        $rep = ReportGenerator::buildReportData($cTenant, $cEng);
        assert_eq('certified_closure_snapshot', (string)($rep['provenance']['source_snapshot'] ?? ''), '#211: Report provenance cites certified_closure_snapshot');
        assert_true(!empty($rep['provenance']['invariants_verified']) && !empty($rep['provenance']['signature_verified']), '#211: Report provenance carries verified invariants & signature');
        $pdfBytes = PdfBuilder::renderElectionReportPdf($cTenant, $rep, false);
        assert_true(str_starts_with($pdfBytes, '%PDF-1.4') && str_contains($pdfBytes, 'CRYPTOGRAPHIC LEDGER SEAL'), '#211: Official PDF embeds cryptographic ledger seal & provenance');

        TenantManager::purgeTenant($cSlug, $cTenant->instanceId);
    });

    // 39. Persistent 2-Step Super-Admin Purge Confirmation Modal Markup & Strict CSP Compliance (#214)
    test_case('Persistent 2-step Super-Admin purge confirmation modal markup & CSP compliance (#214)', function () {
        $adminModal = ee_render_purge_confirm_modal('csrf-tok-123', '/admin', 'admin_action', 'purge_tenant');
        assert_true(str_contains($adminModal, 'id="ee-purge-confirm-modal"'), '#214: Renders modal container');
        assert_true(str_contains($adminModal, 'Unexpected bad things will happen if you don\'t read this!'), '#214: Renders Busherian-Biasharas-style danger warning');
        assert_true(str_contains($adminModal, 'id="purge-modal-step-1"'), '#214: Renders Step 1 intent check');
        assert_true(str_contains($adminModal, 'id="btn-purge-step1-cancel"') && str_contains($adminModal, 'No, Keep Instance'), '#214: Renders Step 1 cancel button');
        assert_true(str_contains($adminModal, 'id="btn-purge-step1-yes"') && str_contains($adminModal, 'Yes, I am sure'), '#214: Renders Step 1 proceed button');
        assert_true(str_contains($adminModal, 'id="purge-modal-step-2"') && str_contains($adminModal, 'action="/admin"'), '#214: Renders Step 2 form targeting /admin');
        assert_true(str_contains($adminModal, 'name="admin_action" id="purge-modal-action-field" value="purge_tenant"'), '#214: Embeds admin_action=purge_tenant');
        assert_true(str_contains($adminModal, 'name="expected_instance_id"'), '#214: Embeds expected_instance_id hidden input');
        assert_true(str_contains($adminModal, 'id="purge-confirm-name-input" name="confirm_org_name"'), '#214: Renders exact org-name text input');
        assert_true(str_contains($adminModal, 'id="btn-purge-final-submit"') && str_contains($adminModal, 'disabled>'), '#214: Final purge submit starts disabled');
        assert_true(!str_contains(strtolower($adminModal), '<script') && !str_contains(strtolower($adminModal), 'onclick='), '#214: Modal markup has zero inline scripts/handlers (strict CSP)');

        $setupModal = ee_render_purge_confirm_modal('csrf-setup-456', '/setup', 'setup_action', 'purge_tenant');
        assert_true(str_contains($setupModal, 'action="/setup"') && str_contains($setupModal, 'name="setup_action"'), '#214: Supports /setup action target cleanly');
    });

    // 40. Returning Officer Nominee Congratulation, Accept/Decline & Write-Up/Photo Email (#216)
    test_case('Returning Officer nominee congratulation, accept/decline & photo/write-up email (#216)', function () {
        $demoTenant = TenantManager::loadDemo('');

        // Build standard email & verify content + HTML escaping
        $built = \ElectionEngine\Mailer::buildNomineeNotificationEmail($demoTenant, [
            'member_name'    => 'Amina <Ochieng>',
            'email'          => 'amina@example.org',
            'position_title' => 'Chairperson',
        ]);
        assert_true(str_contains($built['subject'], 'Congratulations on Your Nomination') && str_contains($built['subject'], 'Chairperson'), '#216: Subject congratulates nominee and names position');
        assert_true(str_contains($built['text'], 'Congratulations! You have been nominated for the position of Chairperson'), '#216: Plain-text body congratulates nominee');
        assert_true(str_contains($built['text'], 'ACCEPT or DECLINE'), '#216: Plain-text body asks nominee to accept or decline');
        assert_true(str_contains($built['text'], 'write-up') && str_contains($built['text'], 'passport-style photograph'), '#216: Plain-text body requests write-up and photograph if accepting');
        assert_true(str_contains($built['html'], 'Amina &lt;Ochieng&gt;') && !str_contains($built['html'], '<Ochieng>'), '#216: HTML body escapes nominee name');

        // Send on Demo simulates cleanly; missing email fails validation
        $sim = \ElectionEngine\Mailer::sendNomineeNotification($demoTenant, [
            'member_name'    => 'Amina Ochieng',
            'email'          => 'amina@example.org',
            'position_title' => 'Chairperson',
        ]);
        assert_true($sim['ok'] === true && $sim['status'] === 'simulated', '#216: Demo nominee notification simulates cleanly');

        $noEmail = \ElectionEngine\Mailer::sendNomineeNotification($demoTenant, [
            'member_name'    => 'No Mail Member',
            'email'          => '',
            'position_title' => 'Chairperson',
        ]);
        assert_true($noEmail['ok'] === false && $noEmail['status'] === 'failed', '#216: Missing email fails validation cleanly');

        // Unpaid sandbox tenant blocks outbound nominee notification
        $futureOpen = (new DateTimeImmutable('+10 days', new DateTimeZone('Africa/Nairobi')))->format('c');
        $sbSlug = 'nom-mail-sb-' . bin2hex(random_bytes(3));
        $sbCreated = TenantManager::instantiateTenant(
            [
                'tenantId'     => $sbSlug,
                'organization' => ['name' => 'Sandbox Mail Org', 'shortCode' => 'SMO', 'electionTitle' => 'SMO 2027', 'timezone' => 'Africa/Nairobi'],
                'schedule'     => ['pollsOpenAt' => $futureOpen, 'tallyRevealDelaySeconds' => 0, 'statusOverride' => ''],
                'governance'   => ['electionMode' => 'standalone', 'quorumEnabled' => false],
                'modules'      => ['nominations' => true, 'nominees' => true],
                'positions'    => [['id' => 'chair', 'title' => 'Chair', 'seats' => 1, 'minSelections' => 1, 'maxSelections' => 1, 'candidates' => []]],
            ],
            'SMO-PIN-2027',
            "Wanjiku N,wanjiku@smo.org,Y",
            'https://elections.ericgitonga.com',
            false,
            'sandbox',
            null,
            'super-admin'
        );
        $sbTenant = $sbCreated['tenant'];
        $lockedRes = \ElectionEngine\Mailer::sendNomineeNotification($sbTenant, [
            'member_name'    => 'Wanjiku N',
            'email'          => 'wanjiku@smo.org',
            'position_title' => 'Chair',
        ]);
        assert_true($lockedRes['ok'] === false && $lockedRes['status'] === 'locked', '#216: Unpaid Sandbox locks nominee notification email');

        // NominationEngine notified_at persistence & audit log
        $sbNom = new NominationEngine($sbTenant);
        $members = $sbNom->getGoodStandingMembers(false);
        assert_true(count($members) === 1, '#216: Good-standing member present');
        $vid = (int)$members[0]['id'];
        $sbNom->submitNominationForm(0, ['chair' => [$vid]], 'committee');
        $regBefore = $sbNom->getCommitteeNominationsByPosition();
        assert_eq('', (string)$regBefore['positions'][0]['nominees'][0]['notified_at'], '#216: notified_at starts blank');
        assert_eq(0, (int)$regBefore['summary']['notified_count'], '#216: notified_count starts at 0');

        assert_true($sbNom->recordNomineeNotifiedAfterDispatch('chair', $vid), '#216: recordNomineeNotifiedAfterDispatch records timestamp');
        $regAfter = $sbNom->getCommitteeNominationsByPosition();
        assert_true($regAfter['positions'][0]['nominees'][0]['notified_at'] !== '', '#216: notified_at populated after dispatch');
        assert_eq(1, (int)$regAfter['summary']['notified_count'], '#216: notified_count increments to 1');

        $sbPdo = Database::forTenant($sbTenant);
        $notifiedAudit = (int)$sbPdo->query("SELECT COUNT(*) FROM audit_log WHERE action = 'NOMINEE_NOTIFIED'")->fetchColumn();
        assert_eq(1, $notifiedAudit, '#216: NOMINEE_NOTIFIED audit log entry recorded');

        TenantManager::purgeTenant($sbSlug, $sbTenant->instanceId);
    });

    // 41. Codex Pairing Hardening: Single-Use Invites (#218), Media Allowlist (#219), 3-Phase Payment Recovery (#220), Retention Hardening (#221)
    test_case('Codex Pairing Hardening: single-use invites, media allowlist, restartable billing & retention (#218-#221)', function () {
        // #218 H-01: Single-use, revocable, short-lived signed voter invitations
        $invSlug = 'codex-inv-' . bin2hex(random_bytes(3));
        $futureOpen = (new DateTimeImmutable('+2 days', new DateTimeZone('Africa/Nairobi')))->format('c');
        $invCreated = TenantManager::instantiateTenant(
            [
                'tenantId'     => $invSlug,
                'organization' => ['name' => 'Invite Hardening Org', 'shortCode' => 'IHO', 'electionTitle' => 'IHO 2027', 'timezone' => 'Africa/Nairobi'],
                'schedule'     => ['pollsOpenAt' => $futureOpen, 'tallyRevealDelaySeconds' => 0, 'statusOverride' => 'open'],
                'governance'   => ['electionMode' => 'standalone', 'quorumEnabled' => false],
                'modules'      => ['nominations' => true, 'nominees' => true],
                'positions'    => [['id' => 'chair', 'title' => 'Chair', 'seats' => 1, 'minSelections' => 1, 'maxSelections' => 1, 'candidates' => [['name' => 'Alice']]]],
            ],
            'IHO-PIN-2027',
            "Wanjiku One,w1@iho.org,Y\nKamau Two,k2@iho.org,Y",
            'https://elections.ericgitonga.com',
            false,
            'active',
            null,
            'super-admin'
        );
        $invTenant = $invCreated['tenant'];
        $invPdo = Database::forTenant($invTenant);
        $invEng = new VoteEngine($invTenant, $invPdo);
        $vRow = $invPdo->query('SELECT id, token_hash FROM voters ORDER BY id ASC LIMIT 1')->fetch(PDO::FETCH_ASSOC);
        $vid = (int)$vRow['id'];
        $th = (string)$vRow['token_hash'];

        $tok1 = $invEng->mintSignedInviteToken($vid, $th);
        $tok2 = $invEng->mintSignedInviteToken($vid, $th); // sibling unconsumed invite
        // Raw invite token must never be stored in voter_invites
        $rawMatch = (int)$invPdo->query("SELECT COUNT(*) FROM voter_invites WHERE invite_hash = " . $invPdo->quote($tok1))->fetchColumn();
        assert_eq(0, $rawMatch, '#218: Raw invite token is never persisted in voter_invites');

        // Read-only verify works twice without consuming
        assert_true(is_array($invEng->verifySignedInviteToken($tok1)), '#218: Read-only verifySignedInviteToken succeeds (1st)');
        assert_true(is_array($invEng->verifySignedInviteToken($tok1)), '#218: Read-only verifySignedInviteToken succeeds (2nd)');

        // Atomic single-use consume succeeds once, rejects replay, and revokes sibling invite tok2
        $redeemed = $invEng->consumeSignedInviteToken($tok1);
        assert_true(is_array($redeemed) && (int)$redeemed['id'] === $vid, '#218: First consumeSignedInviteToken succeeds');
        assert_true($invEng->consumeSignedInviteToken($tok1) === null, '#218: Replayed consumeSignedInviteToken rejected');
        assert_true($invEng->verifySignedInviteToken($tok1) === null, '#218: Consumed invite rejected on GET preview');
        assert_true($invEng->verifySignedInviteToken($tok2) === null, '#218: Sibling unconsumed invite revoked upon redemption');

        // Reissue with revokePrior=true revokes previous unconsumed invite
        $tok3 = $invEng->mintSignedInviteToken($vid, $th, true);
        $tok4 = $invEng->mintSignedInviteToken($vid, $th, true);
        assert_true($invEng->verifySignedInviteToken($tok3) === null, '#218: Prior invite revoked when RO reissues');
        assert_true(is_array($invEng->verifySignedInviteToken($tok4)), '#218: Reissued invite is valid');

        // Expiry boundary: oversized ttlOverride is strictly clamped to MAX_INVITE_TTL_SECONDS (7 days)
        $nowFixed = time();
        $tokOversize = $invEng->mintSignedInviteToken($vid, $th, false, 86400 * 30, $nowFixed);
        $latestExp = (string)$invPdo->query('SELECT expires_at FROM voter_invites ORDER BY id DESC LIMIT 1')->fetchColumn();
        assert_true(strtotime($latestExp) <= ($nowFixed + VoteEngine::MAX_INVITE_TTL_SECONDS), '#218: Explicit ttlOverride clamped to MAX_INVITE_TTL_SECONDS');

        // Backdated expired invite rejected on both verify and consume
        $invPdo->prepare("UPDATE voter_invites SET expires_at = :exp WHERE id = (SELECT MAX(id) FROM voter_invites)")
            ->execute([':exp' => date('Y-m-d H:i:s', $nowFixed - 60)]);
        assert_true($invEng->verifySignedInviteToken($tokOversize) === null, '#218: Expired invite rejected by verifySignedInviteToken');
        assert_true($invEng->consumeSignedInviteToken($tokOversize) === null, '#218: Expired invite rejected by consumeSignedInviteToken');

        // #219 H-02: Published media filename allowlist
        assert_eq('nom_abc123.webp', TenantConfig::extractMediaFilename('/iho/media/nom_abc123.webp?v=1'), '#219: extractMediaFilename parses /media/ URL cleanly');
        assert_true(TenantConfig::extractMediaFilename('/assets/img/logo.png') === null, '#219: Non-media URL ignored');
        $pubFiles = $invTenant->getPublishedMediaFilenames();
        assert_true(!isset($pubFiles['nom_unpublished_999.jpg']), '#219: Unpublished filename not in published allowlist');

        TenantManager::purgeTenant($invSlug, $invTenant->instanceId);

        // #220 H-03: Authoritative 3-phase payment activation — live status NEVER precedes approved payment,
        // and interruptions after Phase 1 OR Phase 2 recover deterministically preserving instanceId
        $paySlug = 'codex-pay-' . bin2hex(random_bytes(3));
        $payCreated = TenantManager::instantiateTenant(
            [
                'tenantId'     => $paySlug,
                'organization' => ['name' => 'Billing Recovery Org', 'shortCode' => 'BRO', 'electionTitle' => 'BRO 2027', 'timezone' => 'Africa/Nairobi'],
                'schedule'     => ['pollsOpenAt' => $futureOpen, 'tallyRevealDelaySeconds' => 0, 'statusOverride' => ''],
                'governance'   => ['electionMode' => 'standalone', 'quorumEnabled' => false],
                'modules'      => ['nominations' => true, 'nominees' => true],
                'positions'    => [['id' => 'chair', 'title' => 'Chair', 'seats' => 1, 'minSelections' => 1, 'maxSelections' => 1, 'candidates' => []]],
            ],
            'BRO-PIN-2027',
            "Mercy One,m1@bro.org,Y",
            'https://elections.ericgitonga.com',
            false,
            'sandbox',
            null,
            'super-admin'
        );
        $refUnique = 'MPESA-REC-' . strtoupper(bin2hex(random_bytes(3)));
        $sub1 = PlatformAuth::submitPaymentProof($paySlug, null, 'org@bro.org', 'M-Pesa', $refUnique, 'KES 35,000', 'Mercy One', '', null);
        $sub2 = PlatformAuth::submitPaymentProof($paySlug, null, 'org@bro.org', 'M-Pesa', 'MPESA-OTHER-' . strtoupper(bin2hex(random_bytes(2))), 'KES 35,000', 'Mercy One', '', null);
        $payId1 = (int)$sub1['id'];
        $payId2 = (int)$sub2['id'];

        // Simulate crash AFTER Phase 1 (tenant prepared, NOT live yet) and BEFORE Phase 2 (platform approval):
        $platPdo = Database::forPlatform();
        $platPdo->prepare("UPDATE payment_submissions SET activation_phase = 'tenant_preparing', activation_started_at = :at WHERE id = :id")
            ->execute([':at' => date('Y-m-d H:i:s'), ':id' => $payId1]);
        $prepared = TenantManager::prepareTenantForLiveActivation($paySlug, $refUnique, $payId1);
        assert_true(!$prepared->isLiveProduction() && $prepared->billingStatus === 'pending_verification', '#220: Phase 1 keeps tenant pending_verification (never live before payment approval)');
        assert_eq($payId1, $prepared->approvedPaymentId, '#220: Phase 1 binds approvedPaymentId');
        $preparedAgain = TenantManager::prepareTenantForLiveActivation($paySlug, $refUnique, $payId1);
        assert_eq($prepared->instanceId, $preparedAgain->instanceId, '#220: Phase 1 prepare is idempotent and preserves rotated instanceId');

        // Now simulate crash AFTER Phase 2 (payment authoritatively approved in platform.sqlite) and BEFORE Phase 3 (live flag):
        $platPdo->prepare("UPDATE payment_submissions SET status = 'approved', activation_phase = 'payment_approved', reviewed_at = :at WHERE id = :id")
            ->execute([':at' => date('Y-m-d H:i:s'), ':id' => $payId1]);
        $stillPendingLive = TenantManager::loadTenant($paySlug);
        assert_true(!$stillPendingLive->isLiveProduction(), '#220: Before Phase 3 completes, tenant is not prematurely live');

        // Resuming reviewPaymentSubmission($payId1, 'approved') completes Phase 3 cleanly and preserves instanceId
        $resumed = PlatformAuth::reviewPaymentSubmission($payId1, 'approved', 'Resumed Phase 3');
        assert_eq('approved', (string)$resumed['status'], '#220: Resumed Phase 3 keeps status=approved');
        assert_eq('completed', (string)$resumed['activation_phase'], '#220: Resumed Phase 3 marks activation_phase=completed');
        $liveAfterRec = TenantManager::loadTenant($paySlug);
        assert_true($liveAfterRec->isLiveProduction() && $liveAfterRec->instanceId === $prepared->instanceId, '#220: Phase 3 activates tenant preserving prepared instanceId');

        // A DIFFERENT pending payment MUST still be blocked from approving an already-live tenant
        $blockedOther = false;
        try {
            PlatformAuth::reviewPaymentSubmission($payId2, 'approved', 'Wrong payment');
        } catch (InvalidArgumentException $e) {
            $blockedOther = str_contains($e->getMessage(), 'already active');
        }
        assert_true($blockedOther, '#220: Unrelated payment blocked when tenant is already active for another submission');

        TenantManager::purgeTenant($paySlug, $liveAfterRec->instanceId);

        // #221 H-04: Retention triggers on elapsed scheduled close, strictly read-only inspection never provisions missing DB,
        // checkpoints WAL before completion, and deterministically surfaces unlink + checkpoint failures
        $retSlug = 'codex-ret-' . bin2hex(random_bytes(3));
        $pastOpen = (new DateTimeImmutable('-40 days', new DateTimeZone('Africa/Nairobi')))->format('c');
        $pastClose = (new DateTimeImmutable('-35 days', new DateTimeZone('Africa/Nairobi')))->format('c');
        $retCreated = TenantManager::instantiateTenant(
            [
                'tenantId'     => $retSlug,
                'organization' => ['name' => 'Retention Hardening Org', 'shortCode' => 'RHO', 'electionTitle' => 'RHO 2026', 'timezone' => 'Africa/Nairobi'],
                'schedule'     => ['pollsOpenAt' => $pastOpen, 'pollsCloseAt' => $pastClose, 'tallyRevealDelaySeconds' => 0, 'statusOverride' => ''],
                'governance'   => ['electionMode' => 'standalone', 'quorumEnabled' => false, 'piiRetentionDays' => 30],
                'modules'      => ['nominations' => false, 'nominees' => false],
                'positions'    => [['id' => 'chair', 'title' => 'Chair', 'seats' => 1, 'minSelections' => 1, 'maxSelections' => 1, 'candidates' => [['name' => 'Grace']]]],
            ],
            'RHO-PIN-2026',
            "Grace Voter,grace@rho.org,+254700111222,Member,Y",
            'https://elections.ericgitonga.com',
            false,
            'active',
            null,
            'super-admin'
        );
        $retTenant = $retCreated['tenant'];
        $retPdo = Database::forTenant($retTenant);
        $retEng = new VoteEngine($retTenant, $retPdo);

        // #218 boundary: final 59 seconds before close grace deadline never extends past deadline; exact deadline refuses minting
        $closeGrace = $retTenant->pollsCloseTimestamp + 3600;
        $tokFinal25 = $retEng->mintSignedInviteToken(1, str_repeat('b', 64), false, null, $closeGrace - 25);
        $expFinal25 = (string)$retPdo->query('SELECT expires_at FROM voter_invites ORDER BY id DESC LIMIT 1')->fetchColumn();
        assert_true(strtotime($expFinal25) === $closeGrace, '#218: Final-minute invite expiry bounded strictly to closing grace deadline (25s, never extended to 60s)');
        $exactDeadlineRefused = false;
        try {
            $retEng->mintSignedInviteToken(1, str_repeat('b', 64), false, null, $closeGrace);
        } catch (ElectionRuleException $e) {
            $exactDeadlineRefused = str_contains($e->getMessage(), 'scheduled voting window has closed');
        }
        assert_true($exactDeadlineRefused, '#218: Minting voter invite at exact closing grace deadline is refused');

        // #218 boundary: minting an invite after pollsCloseTimestamp + 3600 elapsed is refused
        $closedMintRefused = false;
        try {
            $retEng->mintSignedInviteToken(1, str_repeat('a', 64));
        } catch (ElectionRuleException $e) {
            $closedMintRefused = str_contains($e->getMessage(), 'scheduled voting window has closed');
        }
        assert_true($closedMintRefused, '#218: Minting voter invite after scheduled close elapsed is refused');

        // #219 boundary: deterministic media cleanup failure & subsequent independent retry recovery
        $retUploadsDir = $retTenant->tenantDir . '/uploads';
        if (!is_dir($retUploadsDir)) {
            mkdir($retUploadsDir, 0755, true);
        }
        $orphanNomPath = $retUploadsDir . '/nom_retry_check.png';
        file_put_contents($orphanNomPath, 'stub');
        $pruneFail = TenantManager::pruneUnreferencedNomineeMedia($retSlug, static fn(string $p): bool => false);
        assert_true($pruneFail['pruned'] === 0 && in_array('nom_retry_check.png', $pruneFail['failed'], true) && is_file($orphanNomPath), '#219: Failed media cleanup explicitly surfaces failed filename');
        $pruneScanFail = TenantManager::pruneUnreferencedNomineeMedia($retSlug, null, static fn(string $d) => false);
        assert_true($pruneScanFail['pruned'] === 0 && in_array('uploads_dir_unreadable', $pruneScanFail['failed'], true), '#219: Unreadable uploads directory surfaces uploads_dir_unreadable failure instead of success');
        $pruneRetry = TenantManager::pruneUnreferencedNomineeMedia($retSlug);
        assert_true($pruneRetry['pruned'] === 1 && empty($pruneRetry['failed']) && !is_file($orphanNomPath), '#219: Independent retryable cleanup removes previously failed unreferenced file');

        assert_true(!$retEng->isPollsFormallyClosed(), '#221: Polls were NOT formally closed by RO');
        $retStatus = VoteEngine::inspectPiiRetentionReadOnly($retTenant);
        assert_true($retStatus['status'] === 'ok' && $retStatus['overdue'] === true && $retStatus['trigger'] === 'scheduled_close', '#221: Read-only inspection detects overdue scheduled-close tenant');

        // Deterministic checkpoint failure marks completed=false, persists incomplete_checkpoint, AND stays visible in subsequent inspection!
        $incompleteRes = $retEng->anonymizePostElectionPii(null, false, null, null, static fn(\PDO $db): bool => false);
        assert_true(
            $incompleteRes['completed'] === false
            && $incompleteRes['wal_checkpointed'] === false
            && $incompleteRes['reason'] === 'incomplete_checkpoint',
            '#221: Failed WAL checkpoint surfaces completed=false and reason=incomplete_checkpoint'
        );
        $metaRow = (string)$retPdo->query("SELECT setting_value FROM election_settings WHERE setting_key = 'pii_retention_last_run'")->fetchColumn();
        assert_true(str_contains($metaRow, '"status":"incomplete_checkpoint"'), '#221: Incomplete checkpoint persisted in election_settings');
        $midInspect = VoteEngine::inspectPiiRetentionReadOnly($retTenant);
        assert_true(
            $midInspect['status'] === 'ok'
            && $midInspect['overdue'] === true
            && $midInspect['reason'] === 'incomplete_checkpoint'
            && $midInspect['incomplete_run_status'] === 'incomplete_checkpoint',
            '#221: Subsequent read-only inspection keeps failed checkpoint visible as overdue until reconciled'
        );

        // Interruption before Phase C metadata write (e.g. crash during checkpoint) leaves durable `pending_checkpoint` visible as overdue
        $crashCaught = false;
        try {
            $retEng->anonymizePostElectionPii(null, false, null, null, static function (\PDO $db): bool {
                throw new \RuntimeException('Simulated mid-checkpoint crash');
            });
        } catch (\RuntimeException $e) {
            $crashCaught = str_contains($e->getMessage(), 'Simulated mid-checkpoint crash');
        }
        assert_true($crashCaught, '#221: Simulated checkpoint crash propagated');
        $crashInspect = VoteEngine::inspectPiiRetentionReadOnly($retTenant);
        assert_true(
            $crashInspect['status'] === 'ok'
            && $crashInspect['overdue'] === true
            && $crashInspect['reason'] === 'pending_checkpoint'
            && $crashInspect['incomplete_run_status'] === 'pending_checkpoint',
            '#221: Crash between DB commit and Phase C leaves durable pending_checkpoint visible as overdue'
        );

        // Re-running with normal checkpoint completes cleanly and clears pending/incomplete status in inspection
        $scrubRes = $retEng->anonymizePostElectionPii();
        assert_true(
            $scrubRes['completed'] === true
            && $scrubRes['wal_checkpointed'] === true
            && $scrubRes['reason'] === 'already_clean',
            '#221: Subsequent retention sweep completes WAL checkpoint cleanly'
        );
        $cleanInspect = VoteEngine::inspectPiiRetentionReadOnly($retTenant);
        assert_true($cleanInspect['status'] === 'ok' && $cleanInspect['overdue'] === false && $cleanInspect['reason'] === 'already_clean', '#221: Inspection clears overdue status only after clean checkpoint');

        // Deterministic unlink failure injection (filesystem-permission independent)
        $seedPath = $retTenant->tenantDir . '/seed_voters.json';
        file_put_contents($seedPath, '[]');
        $unlinkCaught = false;
        try {
            $retEng->anonymizePostElectionPii(null, false, null, static fn(string $p): bool => false);
        } catch (\RuntimeException $e) {
            $unlinkCaught = str_contains($e->getMessage(), 'Failed to remove seed_voters.json');
        }
        @unlink($seedPath);
        assert_true($unlinkCaught, '#221: Deterministic unlink failure throws RuntimeException instead of silently succeeding');

        // Strictly read-only inspection on a tenant with a missing SQLite DB returns unavailable and NEVER creates the file
        Database::resetConnections();
        @unlink($retTenant->sqlitePath);
        @unlink($retTenant->sqlitePath . '-wal');
        @unlink($retTenant->sqlitePath . '-shm');
        $missingInspect = VoteEngine::inspectPiiRetentionReadOnly($retTenant);
        assert_true(
            $missingInspect['status'] === 'unavailable'
            && $missingInspect['reason'] === 'store_unavailable'
            && !is_file($retTenant->sqlitePath),
            '#221: Read-only retention inspection reports unavailable without creating a missing tenant DB'
        );
        // Existing-only maintenance sweep connection also refuses missing DB and NEVER creates it
        $missingMaint = Database::openTenantExistingForMaintenance($retTenant);
        assert_true($missingMaint === null && !is_file($retTenant->sqlitePath), '#221: Maintenance sweep connection returns null without provisioning missing tenant DB');

        TenantManager::purgeTenant($retSlug, $retTenant->instanceId);
    });

    // 42. Codex-Pair MEDIUM Hardening (#223 M-01, #224 M-02, #226 M-04, #227 M-05, #229 M-07, #230 M-08, #231 M-10)
    test_case('Codex-Pair MEDIUM Hardening (#223-#231): atomic reg replay/quota, consent basis, nominee outbox, purge receipt cleanup, fail-closed register & missing DB', function () {
        // #223 M-01: Replaying an already-used registration nonce MUST NOT consume IP rate-limit quota
        $mIp = '203.0.113.77';
        $mTrap1 = PlatformAuth::mintRegistrationTrap();
        $res1 = PlatformAuth::verifyRegistrationAntiSpam([
            'website' => '', 'reg_trap' => $mTrap1['trap'], 'reg_human' => $mTrap1['human'],
            'reg_name' => 'Amina Hassan', 'reg_org' => 'Mombasa Guild',
        ], $mIp, false);
        assert_true($res1 === null, '#223: First unique registration passes');

        // Replay the same trap 3 times — must reject as replay WITHOUT consuming the 2nd IP slot
        for ($i = 0; $i < 3; $i++) {
            $rep = PlatformAuth::verifyRegistrationAntiSpam([
                'website' => '', 'reg_trap' => $mTrap1['trap'], 'reg_human' => $mTrap1['human'],
                'reg_name' => 'Amina Hassan', 'reg_org' => 'Mombasa Guild',
            ], $mIp, false);
            assert_true($rep !== null && stripos($rep, 'already been submitted') !== false, '#223: Replay rejected with replay message');
        }

        // Second legitimate unique trap from the same IP must STILL succeed (slot 2 of 2 was not burned by replays)
        $mTrap2 = PlatformAuth::mintRegistrationTrap();
        $res2 = PlatformAuth::verifyRegistrationAntiSpam([
            'website' => '', 'reg_trap' => $mTrap2['trap'], 'reg_human' => $mTrap2['human'],
            'reg_name' => 'Peter Kamau', 'reg_org' => 'Mombasa Guild',
        ], $mIp, false);
        assert_true($res2 === null, '#223: Second legitimate registration succeeds because replays did not burn IP quota');

        // Third unique trap from same IP is rate-limited AND its unused nonce is rolled back (not burned)
        $mTrap3 = PlatformAuth::mintRegistrationTrap();
        $res3 = PlatformAuth::verifyRegistrationAntiSpam([
            'website' => '', 'reg_trap' => $mTrap3['trap'], 'reg_human' => $mTrap3['human'],
            'reg_name' => 'Lucy Wambui', 'reg_org' => 'Mombasa Guild',
        ], $mIp, false);
        assert_true($res3 !== null && stripos($res3, 'too many') !== false, '#223: Third unique registration rate-limited');
        $res3OtherIp = PlatformAuth::verifyRegistrationAntiSpam([
            'website' => '', 'reg_trap' => $mTrap3['trap'], 'reg_human' => $mTrap3['human'],
            'reg_name' => 'Lucy Wambui', 'reg_org' => 'Mombasa Guild',
        ], '203.0.113.78', false);
        assert_true($res3OtherIp === null, '#223: Rate-limited rollback preserves unused nonce cleanly');

        // #230 M-08 & #229 M-07: TenantConfig fails closed on omitted modules.register and parses controllerAdultEligibilityConfirmed
        $minimalCfg = TenantConfig::fromArray([
            'tenantId'     => 'fail-closed-reg',
            'organization' => ['name' => 'Fail Closed Org', 'shortCode' => 'FCO', 'electionTitle' => 'AGM', 'timezone' => 'Africa/Nairobi'],
            'schedule'     => ['pollsOpenAt' => date('c', time() + 3600)],
            'positions'    => [['id' => 'chair', 'title' => 'Chair', 'seats' => 1, 'minSelections' => 1, 'maxSelections' => 1, 'candidates' => []]],
        ]);
        assert_true($minimalCfg->modules['register'] === false, '#230: Omitted modules.register defaults to false (fail-closed)');
        assert_true($minimalCfg->controllerAdultEligibilityConfirmed === false, '#229: Omitted controllerAdultEligibilityConfirmed defaults to false');

        $declaredCfg = TenantConfig::fromArray([
            'tenantId'     => 'declared-reg',
            'organization' => ['name' => 'Declared Org', 'shortCode' => 'DEC', 'electionTitle' => 'AGM', 'timezone' => 'Africa/Nairobi'],
            'schedule'     => ['pollsOpenAt' => date('c', time() + 3600)],
            'governance'   => ['controllerAdultEligibilityConfirmed' => true],
            'modules'      => ['register' => true],
            'positions'    => [['id' => 'chair', 'title' => 'Chair', 'seats' => 1, 'minSelections' => 1, 'maxSelections' => 1, 'candidates' => []]],
        ]);
        assert_true($declaredCfg->modules['register'] === true && $declaredCfg->controllerAdultEligibilityConfirmed === true, '#229/#230: Explicit register + adult declaration parsed cleanly');

        // #224 M-02 & #226 M-04: Candidate consent basis tracking + atomic nominee dispatch outbox lock + PII scrubbing
        $medSlug = 'codex-med-org';
        $medCreated = TenantManager::instantiateTenant(
            [
                'tenantId'     => $medSlug,
                'organization' => ['name' => 'Codex Medium Org', 'shortCode' => 'CMO', 'electionTitle' => 'CMO AGM', 'timezone' => 'Africa/Nairobi'],
                'schedule'     => ['pollsOpenAt' => date('c', time() + 86400 * 5), 'statusOverride' => ''],
                'governance'   => ['electionMode' => 'standalone', 'quorumEnabled' => false, 'allowSelfNomination' => true, 'piiRetentionDays' => 30],
                'modules'      => ['nominations' => true, 'nominees' => true],
                'positions'    => [['id' => 'chair', 'title' => 'Chair', 'seats' => 1, 'minSelections' => 1, 'maxSelections' => 1, 'candidates' => []]],
            ],
            'CMO-PIN-2027',
            "Wanjiku Self,wanjiku@cmo.org,+254711000111,Member,Y\nKamau Other,kamau@cmo.org,+254711000222,Member,Y\nGrace Third,grace@cmo.org,+254711000333,Member,Y",
            'https://elections.ericgitonga.com',
            false,
            'active'
        );
        $medTenant = $medCreated['tenant'];
        $medPdo = Database::forTenant($medTenant);
        $nomEng = new NominationEngine($medTenant, $medPdo);
        $voters = $medPdo->query('SELECT id, member_name FROM voters ORDER BY id ASC')->fetchAll(PDO::FETCH_ASSOC);
        $vSelfId = (int)$voters[0]['id'];
        $vOtherId = (int)$voters[1]['id'];
        $vThirdId = (int)$voters[2]['id'];

        // Self-nomination vs third-party nomination (#224 M-02: never auto-infer publication consent from nomination alone)
        $nomEng->submitNominationForm($vSelfId, ['chair' => [$vSelfId]], 'online');
        $nomEng->submitNominationForm($vThirdId, ['chair' => [$vOtherId]], 'online');

        // Legacy/unattested accepted row (empty consent_confirmed_at & consent_basis) MUST be refused at ballot publication
        $medPdo->prepare("UPDATE nomination_decisions SET status = 'accepted', consent_confirmed_at = NULL, consent_basis = '' WHERE position_id = 'chair' AND nominee_voter_id = :vid")
            ->execute([':vid' => $vSelfId]);
        $legacyPubBlocked = false;
        try {
            $nomEng->processAndPopulateNomineesList('Test Committee');
        } catch (ElectionRuleException $e) {
            $legacyPubBlocked = stripos($e->getMessage(), 'acceptance evidence') !== false;
        }
        assert_true($legacyPubBlocked, '#224: Unattested legacy accepted nominee is blocked from publication');

        $nomEng->setNomineeDecision('chair', $vSelfId, 'accepted', 'nominee_self_submitted_confirmed');
        $nomEng->setNomineeDecision('chair', $vOtherId, 'accepted', 'written_acceptance_on_file');
        $reg = $nomEng->getCommitteeNominationsByPosition();
        $byId = [];
        foreach ($reg['positions'][0]['nominees'] as $nr) {
            $byId[(int)$nr['nominee_voter_id']] = $nr;
        }
        assert_eq('nominee_self_submitted_confirmed', $byId[$vSelfId]['consent_basis'], '#224: Confirmed self-submitted candidate records explicit basis');
        assert_true($byId[$vSelfId]['consent_confirmed_at'] !== '', '#224: Accepted candidate records consent_confirmed_at');
        assert_eq('written_acceptance_on_file', $byId[$vOtherId]['consent_basis'], '#224: Committee-accepted candidate records written_acceptance_on_file basis');
        assert_true($byId[$vOtherId]['consent_confirmed_at'] !== '', '#224: Third-party accepted candidate records consent_confirmed_at');

        // Organizer self-registration persists separate dpa_terms_version & dpa_terms_accepted_at (#224 M-02)
        $termsUser = PlatformAuth::createUser(
            'terms-org@example.org',
            'Terms Verifier',
            'Terms Society',
            'TermsPass#2027',
            'self',
            false,
            PlatformAuth::CURRENT_PRIVACY_POLICY_VERSION,
            date('Y-m-d H:i:s'),
            PlatformAuth::CURRENT_DPA_TERMS_VERSION,
            date('Y-m-d H:i:s')
        );
        assert_eq(PlatformAuth::CURRENT_DPA_TERMS_VERSION, (string)($termsUser['dpa_terms_version'] ?? ''), '#224: Separate dpa_terms_version persisted on platform_users');
        assert_true(!empty($termsUser['dpa_terms_accepted_at']), '#224: Separate dpa_terms_accepted_at persisted on platform_users');

        // Un-accepting / declining clears consent basis and timestamp
        $nomEng->setNomineeDecision('chair', $vOtherId, 'declined');
        $regAfterDecline = $nomEng->getCommitteeNominationsByPosition();
        foreach ($regAfterDecline['positions'][0]['nominees'] as $nr) {
            if ((int)$nr['nominee_voter_id'] === $vOtherId) {
                assert_eq('', $nr['consent_basis'], '#224: Declining candidate clears consent_basis');
                assert_eq('', $nr['consent_confirmed_at'], '#224: Declining candidate clears consent_confirmed_at');
            }
        }

        // #226 M-04: Atomic nominee_dispatch_log claim blocks concurrent in-flight sends, bulk duplicates & unknown_delivery
        $skip1 = null;
        $slot1 = $nomEng->claimNomineeDispatchSlot('chair', $vSelfId, 'notice', 'wanjiku@cmo.org', 'demo_simulator', true, $skip1);
        assert_true(is_int($slot1) && $slot1 > 0, '#226: Initial nominee notice slot claimed');
        $skip2 = null;
        $slot2 = $nomEng->claimNomineeDispatchSlot('chair', $vSelfId, 'notice', 'wanjiku@cmo.org', 'demo_simulator', false, $skip2);
        assert_true($slot2 === null && $skip2 === 'sending', '#226: Concurrent send blocked while slot is in-flight (sending)');
        $nomEng->finalizeNomineeDispatchSlot($slot1, 'unknown_delivery', 'smtp', 'result=unknown_delivery');
        $skipUnk = null;
        $slotUnkBulk = $nomEng->claimNomineeDispatchSlot('chair', $vSelfId, 'notice', 'wanjiku@cmo.org', 'smtp', true, $skipUnk);
        assert_true($slotUnkBulk === null && $skipUnk === 'unknown_delivery', '#226: Uncertain delivery (unknown_delivery) is never auto-retried in bulk');
        $skipManual = null;
        $slot4 = $nomEng->claimNomineeDispatchSlot('chair', $vSelfId, 'notice', 'wanjiku@cmo.org', 'smtp', false, $skipManual);
        assert_true(is_int($slot4) && $slot4 > $slot1, '#226: Explicit single resend allowed after operator reconciliation');
        // Inject a legacy note containing an email address to prove retention scrubs BOTH recipient_email AND note
        $nomEng->finalizeNomineeDispatchSlot($slot4, 'sent', 'smtp', 'Legacy note to wanjiku@cmo.org');

        // #225 M-03: Retention picks the EARLIER of scheduled_close and formal_closure when both exist
        $medEng = new VoteEngine($medTenant, $medPdo);
        $earlierSchedTs = time() - (40 * 86400);
        $laterFormalStr = date('Y-m-d H:i:s', time() - (10 * 86400));
        $medTenant->pollsCloseTimestamp = $earlierSchedTs;
        $medPdo->prepare("INSERT OR REPLACE INTO election_settings (setting_key, setting_value, updated_at) VALUES ('polls_closed', '1', :at)")->execute([':at' => $laterFormalStr]);
        $medPdo->prepare("INSERT OR REPLACE INTO election_settings (setting_key, setting_value, updated_at) VALUES ('polls_closed_at', :ts, :at)")->execute([':ts' => $laterFormalStr, ':at' => $laterFormalStr]);
        $medStatus = $medEng->getPiiRetentionStatus();
        assert_eq('scheduled_close', $medStatus['trigger'], '#225: Retention chooses earlier scheduled_close even when formal_closure was recorded later');
        assert_true($medStatus['eligible'] === true && $medStatus['pending_dispatch_rows'] >= 2, '#226: Retention status counts nominee_dispatch_log recipient emails and PII notes');
        $medScrub = $medEng->anonymizePostElectionPii();
        assert_true($medScrub['completed'] === true && $medScrub['dispatch_scrubbed'] >= 2, '#226: Post-election anonymizer redacts nominee_dispatch_log recipient emails & PII notes');
        $remainingNomEmails = (int)$medPdo->query("SELECT COUNT(*) FROM nominee_dispatch_log WHERE recipient_email != '[redacted]' OR note LIKE '%@%'")->fetchColumn();
        assert_eq(0, $remainingNomEmails, '#226: Zero raw emails remain in nominee_dispatch_log recipient_email or note after retention scrub');

        // #226 M-04: Transport outcome classification + SMTP response parser completeness (complete, truncated multiline, EOF, rejected)
        assert_eq('sent', \ElectionEngine\Mailer::classifyResendHttpStatus(200), '#226: Resend HTTP 200 -> sent');
        assert_eq('unknown_delivery', \ElectionEngine\Mailer::classifyResendHttpStatus(0), '#226: Resend missing HTTP status (0) -> unknown_delivery');
        assert_eq('failed', \ElectionEngine\Mailer::classifyResendHttpStatus(422), '#226: Resend HTTP 422 -> definitive failed');

        $parseSmtpStream = static function (string $wire): array {
            $fp = fopen('php://memory', 'r+');
            fwrite($fp, $wire);
            rewind($fp);
            $res = \ElectionEngine\Mailer::readSmtpResponse($fp);
            fclose($fp);
            return $res;
        };
        [$cOk, $mOk, $doneOk] = $parseSmtpStream("250-Queued\r\n250 2.0.0 OK\r\n");
        assert_true($doneOk === true && \ElectionEngine\Mailer::classifySmtpError(\ElectionEngine\Mailer::interpretSmtpDataResponse($cOk, $mOk, $doneOk)) === 'sent', '#226: Complete multiline SMTP 250 -> sent');
        [$cTrunc, $mTrunc, $doneTrunc] = $parseSmtpStream("250-Queued without final line\r\n");
        assert_true($doneTrunc === false && \ElectionEngine\Mailer::classifySmtpError(\ElectionEngine\Mailer::interpretSmtpDataResponse($cTrunc, $mTrunc, $doneTrunc)) === 'unknown_delivery', '#226: Incomplete multiline SMTP 250- without terminator -> unknown_delivery');
        [$cEof, $mEof, $doneEof] = $parseSmtpStream('');
        assert_true($doneEof === false && \ElectionEngine\Mailer::classifySmtpError(\ElectionEngine\Mailer::interpretSmtpDataResponse($cEof, $mEof, $doneEof)) === 'unknown_delivery', '#226: Empty EOF SMTP post-DATA -> unknown_delivery');
        [$cRej, $mRej, $doneRej] = $parseSmtpStream("550 5.7.1 Rejected\r\n");
        assert_true($doneRej === true && \ElectionEngine\Mailer::classifySmtpError(\ElectionEngine\Mailer::interpretSmtpDataResponse($cRej, $mRej, $doneRej)) === 'failed', '#226: Complete SMTP 550 rejection -> definitive failed');

        // #225 L-03: effectiveSigningAlgorithm() falls back to HMAC-SHA256 when signingSecretKey is malformed,
        // and readCertifiedSealAlgorithmReadOnly() reads recorded certified_crypto_seal independently of current runtime config
        $badKeyTenant = clone $medTenant;
        $badKeyTenant->signingAlgorithm = 'Ed25519';
        $badKeyTenant->signingSecretKey = 'not-a-valid-ed25519-key';
        assert_eq('HMAC-SHA256', $badKeyTenant->effectiveSigningAlgorithm(), '#225 L-03: effectiveSigningAlgorithm detects invalid Ed25519 key and reports HMAC-SHA256');
        $medPdo->prepare("INSERT OR REPLACE INTO election_settings (setting_key, setting_value, updated_at) VALUES ('certified_crypto_seal', :val, :at)")
            ->execute([':val' => json_encode(['algorithm' => 'HMAC-SHA256', 'signature' => 'abc']), ':at' => date('Y-m-d H:i:s')]);
        assert_eq('HMAC-SHA256', VoteEngine::readCertifiedSealAlgorithmReadOnly($medTenant), '#225 L-03: Shared read-only accessor reads recorded certified_crypto_seal algorithm');

        // Sandbox-to-live activation clears nominee_dispatch_log so rehearsed simulated sends never block live dispatches
        $sbNomSlug = 'codex-sb-nom-live';
        $sbNomRes = TenantManager::instantiateTenant(
            [
                'tenantId'     => $sbNomSlug,
                'organization' => ['name' => 'Sandbox Live Nom Org', 'shortCode' => 'SLN', 'electionTitle' => 'AGM', 'timezone' => 'Africa/Nairobi'],
                'schedule'     => ['pollsOpenAt' => date('c', time() + 86400 * 5)],
                'governance'   => ['electionMode' => 'standalone', 'quorumEnabled' => false],
                'modules'      => ['nominations' => true, 'nominees' => true],
                'positions'    => [['id' => 'chair', 'title' => 'Chair', 'seats' => 1, 'minSelections' => 1, 'maxSelections' => 1, 'candidates' => []]],
            ],
            'SLN-PIN-2027',
            "Rehearse One,r1@sln.org,Y\nRehearse Two,r2@sln.org,Y",
            'https://elections.ericgitonga.com',
            false,
            'sandbox'
        );
        $sbNomTenant = $sbNomRes['tenant'];
        $sbNomPdo = Database::forTenant($sbNomTenant);
        $sbNomEng = new NominationEngine($sbNomTenant, $sbNomPdo);
        $sbV1 = (int)$sbNomPdo->query('SELECT id FROM voters ORDER BY id ASC LIMIT 1')->fetchColumn();
        $sbSlot = $sbNomEng->claimNomineeDispatchSlot('chair', $sbV1, 'notice', 'r1@sln.org', 'demo_simulator', true);
        $sbNomEng->finalizeNomineeDispatchSlot((int)$sbSlot, 'simulated', 'demo_simulator', 'result=simulated');
        assert_eq(1, (int)$sbNomPdo->query('SELECT COUNT(*) FROM nominee_dispatch_log')->fetchColumn(), '#226: Rehearsal nominee_dispatch_log row recorded in sandbox');
        $sbPay = PlatformAuth::submitPaymentProof($sbNomSlug, null, 'admin@sln.org', 'M-Pesa', 'MPESA-SLN-226', '15000', 'SLN');
        PlatformAuth::reviewPaymentSubmission((int)$sbPay['id'], 'approved', 'Verified');
        $liveSln = TenantManager::loadTenant($sbNomSlug);
        $liveSlnPdo = Database::forTenant($liveSln);
        assert_eq(0, (int)$liveSlnPdo->query('SELECT COUNT(*) FROM nominee_dispatch_log')->fetchColumn(), '#226: Sandbox-to-live activation clears rehearsed nominee_dispatch_log');
        TenantManager::purgeTenant($sbNomSlug, $liveSln->instanceId);

        // #231 M-10: Missing OR 0-byte election.sqlite on normal Database::forTenant() fails closed and NEVER creates/seeds DB
        Database::resetConnections();
        @unlink($medTenant->sqlitePath);
        @unlink($medTenant->sqlitePath . '-wal');
        @unlink($medTenant->sqlitePath . '-shm');
        $missingCaught = false;
        try {
            Database::forTenant($medTenant);
        } catch (\RuntimeException $e) {
            $missingCaught = stripos($e->getMessage(), 'database file is missing') !== false;
        }
        clearstatcache(true, $medTenant->sqlitePath);
        assert_true($missingCaught && !is_file($medTenant->sqlitePath), '#231: Database::forTenant() fails closed when election.sqlite is missing and never creates replacement file');

        // 0-byte file must also fail closed across normal, read-only inspection, and maintenance helpers without initializing/seeding
        file_put_contents($medTenant->sqlitePath, '');
        $zeroByteCaught = false;
        try {
            Database::forTenant($medTenant);
        } catch (\RuntimeException $e) {
            $zeroByteCaught = stripos($e->getMessage(), 'empty or corrupted') !== false;
        }
        $roZero = Database::openTenantReadOnly($medTenant);
        $maintZero = Database::openTenantExistingForMaintenance($medTenant);
        clearstatcache(true, $medTenant->sqlitePath);
        assert_true(
            $zeroByteCaught && $roZero === null && $maintZero === null && filesize($medTenant->sqlitePath) === 0,
            '#231: Normal, read-only, and maintenance helpers all refuse 0-byte election.sqlite without initializing or seeding it'
        );

        // #227 M-05: Failed receipt unlink during purge stays in durable orphan retry queue and succeeds after tenant dir is gone; unapproved metadata is minimized
        $pDir = PlatformAuth::paymentProofsDir();
        $pendingReceiptFile = 'codex_med_pending_proof.pdf';
        $approvedReceiptFile = 'codex_med_approved_proof.pdf';
        file_put_contents($pDir . '/' . $pendingReceiptFile, "%PDF-1.4\n%%EOF\n");
        file_put_contents($pDir . '/' . $approvedReceiptFile, "%PDF-1.4\n%%EOF\n");

        $platPdo = Database::forPlatform();
        $nowSql = date('Y-m-d H:i:s');
        $platPdo->prepare("
            INSERT INTO payment_submissions (tenant_slug, tenant_instance_id, submitted_by_email, payment_method, transaction_ref, amount_kes, payer_name, notes, receipt_filename, status, submitted_at)
            VALUES (:slug, :inst, 'payer-pii@cmo.org', 'M-Pesa', 'MPESA-PEND-227', '15000', 'Payer Full Name', 'Private note', :rf, 'pending', :at)
        ")->execute([':slug' => $medSlug, ':inst' => $medTenant->instanceId, ':rf' => $pendingReceiptFile, ':at' => $nowSql]);
        $platPdo->prepare("
            INSERT INTO payment_submissions (tenant_slug, tenant_instance_id, submitted_by_email, payment_method, transaction_ref, amount_kes, payer_name, receipt_filename, status, submitted_at)
            VALUES (:slug, :inst, 'a@cmo.org', 'M-Pesa', 'MPESA-APPR-227', '15000', 'CMO', :rf, 'approved', :at)
        ")->execute([':slug' => $medSlug, ':inst' => $medTenant->instanceId, ':rf' => $approvedReceiptFile, ':at' => $nowSql]);

        // Simulate deterministic unlink failure during purge
        $purgeFailInv = TenantManager::purgeTenantWithSummary($medSlug, $medTenant->instanceId, static fn(string $p): bool => false);
        $minRow = $platPdo->query("SELECT submitted_by_email, payer_name, transaction_ref, notes, receipt_filename FROM payment_submissions WHERE tenant_slug = '{$medSlug}' AND status = 'superseded' LIMIT 1")->fetch(PDO::FETCH_ASSOC);
        $orphans = PlatformAuth::listOrphanedUnapprovedReceipts();
        assert_true(
            $purgeFailInv['purged'] === true
            && $purgeFailInv['unapproved_minimized_count'] >= 1
            && in_array($pendingReceiptFile, $purgeFailInv['receipts_failed'], true)
            && ($minRow['submitted_by_email'] ?? '') === '[redacted]'
            && ($minRow['payer_name'] ?? '') === '[redacted]'
            && ($minRow['notes'] ?? '') === ''
            && count($orphans) >= 1,
            '#227: Purge minimizes unapproved payment metadata and retains failed receipt in durable orphan queue'
        );

        // Now retry cleanup AFTER tenant directory no longer exists -> deletes orphaned file cleanly while preserving approved receipt
        $retryRes = PlatformAuth::retryOrphanedReceiptCleanup();
        clearstatcache(true, $pDir . '/' . $pendingReceiptFile);
        clearstatcache(true, $pDir . '/' . $approvedReceiptFile);
        assert_true(
            $retryRes['receipts_removed'] >= 1
            && empty($retryRes['receipts_failed'])
            && !is_file($pDir . '/' . $pendingReceiptFile)
            && is_file($pDir . '/' . $approvedReceiptFile),
            '#227: Durable retryOrphanedReceiptCleanup removes failed receipt after tenant purge while preserving approved statutory receipt'
        );
        @unlink($pDir . '/' . $approvedReceiptFile);
    });

    // 43. Shared-host SQLite non-URI fallback & degraded tenant visibility (#233)
    test_case('Shared-host SQLite non-URI fallback preserves M-10 fail-closed guarantees & keeps tenants visible (#233)', function () {
        $fbSlug = 'fb-host-' . substr(bin2hex(random_bytes(4)), 0, 6);
        $fbRes = TenantManager::instantiateTenant(
            [
                'tenantId'     => $fbSlug,
                'organization' => [
                    'name'          => 'Fallback Host Society',
                    'shortCode'     => 'FHS',
                    'electionTitle' => '2026 AGM Elections',
                    'timezone'      => 'Africa/Nairobi',
                ],
                'schedule'     => [
                    'pollsOpenAt'       => date('c', time() - 3600),
                    'votingWindowHours' => 24,
                    'statusOverride'    => '',
                ],
                'positions'    => [
                    [
                        'id'            => 'chair',
                        'title'         => 'Chairperson',
                        'seats'         => 1,
                        'minSelections' => 1,
                        'maxSelections' => 1,
                        'candidates'    => [['name' => 'Amina Otieno', 'subtitle' => 'Member'], ['name' => 'Brian Kamau', 'subtitle' => 'Member']],
                    ],
                ],
            ],
            'FHS-PIN-2026',
            "Name,Email,Phone,Group,Voting Eligible\nAmina Otieno,amina@fhs.org,,Member,Y\nBrian Kamau,brian@fhs.org,,Member,Y\n",
            'https://elections.ericgitonga.com',
            false,
            'sandbox'
        );

        $fbTenant = $fbRes['tenant'];
        try {
            // Simulate a shared host whose pdo_sqlite / open_basedir rejects sqlite:file:... URI DSNs
            Database::resetConnections();
            Database::setForcePlainSqliteFallbackForTesting(true);

            // 1. Valid existing DB opens cleanly across forTenant, openTenantReadOnly, and openTenantExistingForMaintenance
            $pdoRw = Database::forTenant($fbTenant);
            assert_eq(2, (int)$pdoRw->query('SELECT COUNT(*) FROM voters')->fetchColumn(), '#233: Fallback forTenant() opens valid existing SQLite DB');

            $pdoRo = Database::openTenantReadOnly($fbTenant);
            assert_true($pdoRo !== null, '#233: Fallback openTenantReadOnly() opens valid existing SQLite DB');
            $roBlocked = false;
            try {
                $pdoRo->exec("DELETE FROM voters WHERE id = 1");
            } catch (\Throwable $e) {
                $roBlocked = true;
            }
            assert_true($roBlocked, '#233: Fallback openTenantReadOnly() enforces PRAGMA query_only = ON');

            $pdoMaint = Database::openTenantExistingForMaintenance($fbTenant);
            assert_true($pdoMaint !== null, '#233: Fallback openTenantExistingForMaintenance() opens valid existing SQLite DB');

            // 2. Missing DB still fails closed without creating replacement file AND tenant remains visible in listTenants()
            Database::resetConnections();
            @unlink($fbTenant->sqlitePath);
            @unlink($fbTenant->sqlitePath . '-wal');
            @unlink($fbTenant->sqlitePath . '-shm');

            $missingCaught = false;
            try {
                Database::forTenant($fbTenant);
            } catch (\RuntimeException $e) {
                $missingCaught = stripos($e->getMessage(), 'database file is missing') !== false;
            }
            clearstatcache(true, $fbTenant->sqlitePath);
            assert_true(
                $missingCaught && !is_file($fbTenant->sqlitePath),
                '#233: Fallback forTenant() still fails closed when DB is missing and never creates a replacement file'
            );

            $listed = TenantManager::listTenants(null);
            $matched = array_values(array_filter($listed, static fn($t) => ($t['slug'] ?? '') === $fbSlug));
            assert_eq(1, count($matched), '#233: Tenant with unavailable DB remains visible in listTenants() instead of silently disappearing');
            assert_true(!empty($matched[0]['dbUnavailable']) && ($matched[0]['pollsStatus'] ?? '') === 'unavailable', '#233: listTenants() marks degraded tenant as dbUnavailable/unavailable');
            clearstatcache(true, $fbTenant->sqlitePath);
            assert_true(!is_file($fbTenant->sqlitePath), '#233: listTenants() does not create a blank DB for degraded tenant');

            // 3. 0-byte file also fails closed across all 3 helpers in fallback mode
            file_put_contents($fbTenant->sqlitePath, '');
            $zeroCaught = false;
            try {
                Database::forTenant($fbTenant);
            } catch (\RuntimeException $e) {
                $zeroCaught = stripos($e->getMessage(), 'empty or corrupted') !== false;
            }
            assert_true(
                $zeroCaught
                && Database::openTenantReadOnly($fbTenant) === null
                && Database::openTenantExistingForMaintenance($fbTenant) === null
                && filesize($fbTenant->sqlitePath) === 0,
                '#233: Fallback helpers still refuse 0-byte SQLite files without initializing them'
            );
        } finally {
            Database::setForcePlainSqliteFallbackForTesting(false);
            Database::resetConnections();
            TenantManager::purgeTenant($fbSlug, $fbTenant->instanceId);
        }
    });

    echo "\n>>> ALL {$passed} UNIT & MULTI-TENANT ENGINE TESTS PASSED SUCCESSFULLY! <<<\n";
} finally {
    Database::resetConnections();
    // Cleanup temporary test directory
    $it = new RecursiveIteratorIterator(
        new RecursiveDirectoryIterator($tmpBase, RecursiveDirectoryIterator::SKIP_DOTS),
        RecursiveIteratorIterator::CHILD_FIRST
    );
    foreach ($it as $file) {
        $file->isDir() ? @rmdir($file->getPathname()) : @unlink($file->getPathname());
    }
    @rmdir($tmpBase);
}
