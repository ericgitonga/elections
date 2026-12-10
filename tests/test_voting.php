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
            'schedule' => ['pollsOpenAt' => date('c', time() - 600), 'tallyRevealDelaySeconds' => 0, 'statusOverride' => 'open'],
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

        // Valid PDF upload
        $pdfTmp = $tmpBase . '/sample_constitution.pdf';
        file_put_contents($pdfTmp, "%PDF-1.4\n1 0 obj << /Type /Catalog >> endobj\n%%EOF\n");
        $storedPdf = TenantManager::storeGoverningDocument($pdfTmp, 'rules-society', 'KRS Constitution 2026.pdf');
        assert_true(str_starts_with($storedPdf['url'], '/rules-society/media/governing_rules_') && str_ends_with($storedPdf['url'], '.pdf'), 'Valid PDF stored under tenant media');
        assert_eq('KRS Constitution 2026.pdf', $storedPdf['name'], 'Sanitized PDF display name preserved');

        // Valid DOCX upload (ZIP containing word/document.xml)
        $docxTmp = $tmpBase . '/bylaws.docx';
        $zip = new ZipArchive();
        $zip->open($docxTmp, ZipArchive::CREATE | ZipArchive::OVERWRITE);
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
        assert_eq('open', $match[0]['pollsStatus'], 'listTenants reports live pollsStatus');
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

        // Cast rehearsal ballot with E.G's code even though pollsOpenAt is 14 days away (allowed in Review Mode)
        $engine = new VoteEngine($reloadedAfterAdd);
        assert_true($reloadedAfterAdd->isPollsOpenBySchedule(false), 'Review Mode permits rehearsal voting before scheduled open');
        $cast = $engine->castBallot($egToken, ['chair' => ['Grace W']], false);
        assert_true(!empty($cast['success']), 'Rehearsal ballot succeeded using added voter token');
        assert_eq(1, (int)$engine->getAggregateTurnout()['ballots_cast'], 'Rehearsal ballot recorded');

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

        // Verify nominator by registered email and submit online nominations
        $verified = $nom->verifyNominator('david@aga.org');
        assert_true($verified !== null && $verified['member_name'] === 'David Kamau', 'Nominator verified by registered email');
        assert_true($nom->verifyNominator('obs@aga.org') === null, 'Non-voting observer rejected as nominator');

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

        // Official rehearsal vote & finalization now succeed cleanly
        $eng2 = new VoteEngine($populated);
        $cast = $eng2->castBallot($created['dispatch_rows'][0]['access_code'], [
            'chair'     => ['Bob Two'],
            'exec_comm' => ['Alice One', 'Carol Three'],
        ], false);
        assert_true(!empty($cast['success']), 'Official vote succeeds once nominees are populated');
        $finalized = TenantManager::finalizeTenantDesign('pos-only-setup', 'RO', true);
        assert_true($finalized->isDesignFinalized(), 'Finalization succeeds once all positions have vetted candidates');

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

        // Once a ballot is cast, adminAdjustEditDeadline refuses
        $eng = new VoteEngine($updated, $pdo);
        $cast = $eng->castBallot($created['dispatch_rows'][0]['access_code'], ['chair' => ['Alice Chair']], false);
        assert_true(!empty($cast['success']), 'Official vote cast cleanly');

        $caughtCast = '';
        try {
            TenantManager::adminAdjustEditDeadline('freeze-recover-test', date('c', time() + 86400 * 3));
        } catch (\RuntimeException $e) {
            $caughtCast = $e->getMessage();
        }
        assert_true(str_contains($caughtCast, 'already been cast'), 'adminAdjustEditDeadline blocks changes once ballots are cast');

        // Once finalized (clearing rehearsal ballots), adminAdjustEditDeadline still refuses
        TenantManager::finalizeTenantDesign('freeze-recover-test', 'RO', true);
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
