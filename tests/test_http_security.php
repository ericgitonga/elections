<?php
/**
 * Societies Elections Platform — HTTP Security, Cross-Tenant Isolation, Setup Wizard & Opera Mini Tests
 * Run: php -d zend.assertions=1 tests/test_http_security.php
 */

declare(strict_types=1);

$tmpBase = sys_get_temp_dir() . '/ee_http_' . bin2hex(random_bytes(4));
mkdir($tmpBase . '/tenants', 0755, true);
mkdir($tmpBase . '/data', 0755, true);
mkdir($tmpBase . '/sessions', 0700, true);

$port = 18700 + random_int(1, 900);
$baseUrl = "http://127.0.0.1:{$port}";
$adminPass = 'TestAdminSecret#2026';
$adminHash = password_hash($adminPass, PASSWORD_DEFAULT);

$env = array_merge($_ENV, [
    'EE_TENANTS_DIR'      => $tmpBase . '/tenants',
    'EE_DATA_DIR'         => $tmpBase . '/data',
    'APP_ENV'             => 'development',
    'PLATFORM_ADMIN_HASH' => $adminHash,
    'EE_SKIP_REG_DELAY'   => '1',
]);

$cmd = sprintf('php -d session.save_path=%s -S 127.0.0.1:%d %s', escapeshellarg($tmpBase . '/sessions'), $port, escapeshellarg(realpath(__DIR__ . '/../router.php')));
$proc = proc_open($cmd, [0 => ['pipe', 'r'], 1 => ['pipe', 'w'], 2 => ['pipe', 'w']], $pipes, realpath(__DIR__ . '/..'), $env);
if (!is_resource($proc)) {
    throw new RuntimeException('Failed to spawn test PHP server.');
}

// Wait for server readiness
$ready = false;
for ($i = 0; $i < 40; $i++) {
    $fp = @fsockopen('127.0.0.1', $port, $errno, $errstr, 0.2);
    if (is_resource($fp)) {
        fclose($fp);
        $ready = true;
        break;
    }
    usleep(100000);
}
if (!$ready) {
    proc_terminate($proc);
    throw new RuntimeException('Test PHP server did not become ready.');
}

function http_req(string $method, string $url, array $postFields = [], array &$cookies = [], array $extraHeaders = []): array {
    $headers = [];
    if (!empty($cookies)) {
        $pairs = [];
        foreach ($cookies as $k => $v) {
            $pairs[] = "{$k}={$v}";
        }
        $headers[] = 'Cookie: ' . implode('; ', $pairs);
    }
    $body = '';
    if ($method === 'POST') {
        $body = http_build_query($postFields);
        $headers[] = 'Content-Type: application/x-www-form-urlencoded';
        $headers[] = 'Content-Length: ' . strlen($body);
    }
    foreach ($extraHeaders as $h) {
        $headers[] = $h;
    }

    $ctx = stream_context_create([
        'http' => [
            'method'          => $method,
            'header'          => implode("\r\n", $headers),
            'content'         => $body,
            'ignore_errors'   => true,
            'follow_location' => 0,
            'timeout'         => 10,
        ],
    ]);

    $respBody = (string)@file_get_contents($url, false, $ctx);
    $rawHeaders = $http_response_header ?? [];
    $status = 0;
    $location = '';
    $csp = '';
    foreach ($rawHeaders as $h) {
        if (preg_match('#^HTTP/\S+\s+(\d{3})#', $h, $m)) {
            $status = (int)$m[1];
        } elseif (stripos($h, 'Set-Cookie:') === 0) {
            if (preg_match('/Set-Cookie:\s*([^=;\s]+)=([^;\s]+)/i', $h, $cm)) {
                $cookies[$cm[1]] = $cm[2];
            }
        } elseif (stripos($h, 'Location:') === 0) {
            $location = trim(substr($h, 9));
        } elseif (stripos($h, 'Content-Security-Policy:') === 0) {
            $csp = trim(substr($h, 24));
        }
    }
    return ['status' => $status, 'body' => $respBody, 'location' => $location, 'csp' => $csp, 'headers' => $rawHeaders];
}

function http_multipart_post(string $url, array $fields, array $files, array &$cookies = []): array {
    $boundary = '----EETestBoundary' . bin2hex(random_bytes(8));
    $body = '';
    foreach ($fields as $k => $v) {
        $body .= "--{$boundary}\r\n";
        $body .= "Content-Disposition: form-data; name=\"{$k}\"\r\n\r\n";
        $body .= "{$v}\r\n";
    }
    foreach ($files as $fieldName => $fileSpec) {
        $fname = $fileSpec['filename'] ?? 'upload.bin';
        $ctype = $fileSpec['content_type'] ?? 'application/octet-stream';
        $content = $fileSpec['content'] ?? '';
        $body .= "--{$boundary}\r\n";
        $body .= "Content-Disposition: form-data; name=\"{$fieldName}\"; filename=\"{$fname}\"\r\n";
        $body .= "Content-Type: {$ctype}\r\n\r\n";
        $body .= "{$content}\r\n";
    }
    $body .= "--{$boundary}--\r\n";

    $headers = [
        "Content-Type: multipart/form-data; boundary={$boundary}",
        'Content-Length: ' . strlen($body),
    ];
    if (!empty($cookies)) {
        $pairs = [];
        foreach ($cookies as $k => $v) {
            $pairs[] = "{$k}={$v}";
        }
        $headers[] = 'Cookie: ' . implode('; ', $pairs);
    }

    $ctx = stream_context_create([
        'http' => [
            'method'          => 'POST',
            'header'          => implode("\r\n", $headers),
            'content'         => $body,
            'ignore_errors'   => true,
            'follow_location' => 0,
            'timeout'         => 10,
        ],
    ]);
    $respBody = (string)@file_get_contents($url, false, $ctx);
    $rawHeaders = $http_response_header ?? [];
    $status = 0;
    $location = '';
    foreach ($rawHeaders as $h) {
        if (preg_match('#^HTTP/\S+\s+(\d{3})#', $h, $m)) {
            $status = (int)$m[1];
        } elseif (stripos($h, 'Set-Cookie:') === 0) {
            if (preg_match('/Set-Cookie:\s*([^=;\s]+)=([^;\s]+)/i', $h, $cm)) {
                $cookies[$cm[1]] = $cm[2];
            }
        } elseif (stripos($h, 'Location:') === 0) {
            $location = trim(substr($h, 9));
        }
    }
    return ['status' => $status, 'body' => $respBody, 'location' => $location, 'headers' => $rawHeaders];
}

function extract_input(string $html, string $name): string {
    if (preg_match('/name="' . preg_quote($name, '/') . '"[^>]*value="([^"]*)"/i', $html, $m)) {
        return html_entity_decode($m[1], ENT_QUOTES, 'UTF-8');
    }
    if (preg_match('/value="([^"]*)"[^>]*name="' . preg_quote($name, '/') . '"/i', $html, $m)) {
        return html_entity_decode($m[1], ENT_QUOTES, 'UTF-8');
    }
    return '';
}

function extract_purge_instance_id(string $html, string $slug): string {
    if (preg_match('/data-purge-slug="' . preg_quote($slug, '/') . '"[^>]*data-purge-instance-id="([^"]+)"/i', $html, $m)) {
        return html_entity_decode($m[1], ENT_QUOTES, 'UTF-8');
    }
    return '';
}

function assert_ok(bool $cond, string $msg): void {
    if (!$cond) {
        throw new RuntimeException("HTTP Security Assertion Failed: {$msg}");
    }
}

$passed = 0;
function http_test(string $name, callable $fn): void {
    global $passed;
    echo "[HTTP " . ($passed + 1) . "] {$name}... ";
    $fn();
    $passed++;
    echo "PASSED\n";
}

try {
    // 1. Health readiness & directory protection
    http_test('Health probe, 403 internal dirs & 404 unknown tenant', function () use ($baseUrl) {
        $c = [];
        $r = http_req('GET', "{$baseUrl}/api/health", [], $c);
        assert_ok($r['status'] === 200, 'Health 200');
        $json = json_decode($r['body'], true);
        assert_ok(($json['status'] ?? '') === 'ok' && ($json['schema_ready'] ?? false) === true, 'Health JSON ok');
        assert_ok(!isset($json['total_voters']) && !isset($json['ballots_cast']), 'Zero counts leaked in health');

        foreach (['/tenants/demo/election.sqlite', '/data/platform.sqlite', '/src/VoteEngine.php', '/.env'] as $blocked) {
            $b = http_req('GET', "{$baseUrl}{$blocked}", [], $c);
            assert_ok($b['status'] === 403, "Blocked path {$blocked} returns 403");
        }

        $nf = http_req('GET', "{$baseUrl}/nonexistent-org-xyz", [], $c);
        assert_ok($nf['status'] === 404, 'Unknown tenant returns 404');
    });

    // 2. Demo presentation mode, GET confirmation interstitial (no passive GET session mutation), POST auth & receipt
    http_test('Societies Elections Demo confirmation POST, multi-position vote & receipt', function () use ($baseUrl) {
        $c = [];
        $r1 = http_req('GET', "{$baseUrl}/?token=DEMO-VOTR-0001", [], $c);
        assert_ok($r1['status'] === 200 && str_contains($r1['body'], 'Confirm Voter Sign-In'), 'GET ?token= renders POST confirmation card without mutating session');

        $confirmCsrf = extract_input($r1['body'], 'csrf_token');
        $confirmProof = extract_input($r1['body'], 'form_proof');
        assert_ok($confirmCsrf !== '', 'Confirmation CSRF token present');

        $r2 = http_req('POST', "{$baseUrl}/", [
            'csrf_token' => $confirmCsrf,
            'form_proof' => $confirmProof,
            'token'      => 'DEMO-VOTR-0001',
        ], $c);
        assert_ok($r2['status'] === 200, 'Confirmed POST opens Demo ballot 200');
        assert_ok(str_contains($r2['body'], 'Societies Elections Demo'), 'Shows Societies Elections Demo');
        assert_ok(str_contains($r2['body'], 'Aaron Brady') && str_contains($r2['body'], 'Vanessa Navratilova'), 'Shows mock candidates');

        $csrf = extract_input($r2['body'], 'csrf_token');
        assert_ok($csrf !== '', 'Post-auth rotated CSRF token present');

        $sub = http_req('POST', "{$baseUrl}/submit", [
            'csrf_token'       => $csrf,
            'token'            => 'DEMO-VOTR-0001',
            'ballot_type'      => 'primary',
            'selections'       => [
                'chairperson' => ['Aaron Brady'],
                'general_committee' => ['Bramwel Chan', 'Sophia Perez'],
            ],
            'ballot_form_tail' => '1',
        ], $c);
        assert_ok($sub['status'] === 303 && str_contains($sub['location'], '/receipt?id=DEMO-'), 'Redirects to DEMO receipt');

        $rec = http_req('GET', "{$baseUrl}{$sub['location']}", [], $c);
        assert_ok($rec['status'] === 200 && str_contains($rec['body'], 'Official Secret Ballot Receipt'), 'Receipt renders cleanly');
    });

    // 3. Opera Mini / cookie-blocked stateless fallback + cross-site rejection
    http_test('Opera Mini stateless HMAC voting without cookies & cross-site block', function () use ($baseUrl) {
        $noCookies = [];
        $operaHeaders = ['User-Agent: Opera/9.80 (Android; Opera Mini/36.2.2254/119.132; U; en) Presto/2.12.423 Version/12.16'];
        $r0 = http_req('GET', "{$baseUrl}/?token=DEMO-VOTR-0002", [], $noCookies, $operaHeaders);
        assert_ok($r0['status'] === 200 && str_contains($r0['body'], 'form_proof'), 'Opera Mini renders confirmation card with stateless form_proof');
        $entryProof = extract_input($r0['body'], 'form_proof');
        $noCookies2 = [];
        $r1 = http_req('POST', "{$baseUrl}/", [
            'form_proof' => $entryProof,
            'token'      => 'DEMO-VOTR-0002',
        ], $noCookies2, array_merge($operaHeaders, ['Sec-Fetch-Site: same-origin']));
        assert_ok($r1['status'] === 200 && str_contains($r1['body'], 'ballot_proof'), 'Opera Mini renders ballot directly with ballot_proof on stateless POST');

        $proof = extract_input($r1['body'], 'ballot_proof');
        assert_ok($proof !== '', 'Stateless ballot_proof minted');

        // Cross-site POST with stateless proof must be rejected
        $emptyC = [];
        $xsite = http_req('POST', "{$baseUrl}/submit", [
            'token'            => 'DEMO-VOTR-0002',
            'ballot_proof'     => $proof,
            'ballot_type'      => 'primary',
            'selections'       => ['chairperson' => ['Zoe Patel'], 'general_committee' => ['Diego Haaland']],
            'ballot_form_tail' => '1',
        ], $emptyC, array_merge($operaHeaders, ['Sec-Fetch-Site: cross-site']));
        assert_ok($xsite['status'] === 303 && !str_contains($xsite['location'], '/receipt'), 'Cross-site stateless POST rejected');

        // Legitimate same-origin stateless POST succeeds with zero cookies
        $emptyC2 = [];
        $sub = http_req('POST', "{$baseUrl}/submit", [
            'token'            => 'DEMO-VOTR-0002',
            'ballot_proof'     => $proof,
            'ballot_type'      => 'primary',
            'selections'       => ['chairperson' => ['Zoe Patel'], 'general_committee' => ['Diego Haaland']],
            'ballot_form_tail' => '1',
        ], $emptyC2, array_merge($operaHeaders, ['Sec-Fetch-Site: same-origin']));
        assert_ok($sub['status'] === 303 && str_contains($sub['location'], '&rp='), 'Stateless receipt includes signed rp proof');

        $emptyC3 = [];
        $rec = http_req('GET', "{$baseUrl}{$sub['location']}", [], $emptyC3, $operaHeaders);
        assert_ok($rec['status'] === 200 && str_contains($rec['body'], 'Official Secret Ballot Receipt'), 'Stateless receipt verified without cookies');
    });

    // 4. /setup Platform Admin authentication, rate-limit lockout & live tenant instantiation
    http_test('Setup Wizard auth lockout, instantiation, Dispatch CSV, ZIP & cross-tenant isolation', function () use ($baseUrl, $adminPass) {
        $c = [];
        $getSetup = http_req('GET', "{$baseUrl}/setup", [], $c);
        assert_ok($getSetup['status'] === 200 && str_contains($getSetup['body'], 'Platform Administrator Sign-In'), '/setup requires admin sign-in');
        assert_ok(str_contains($getSetup['csp'], "script-src 'self'"), '/setup enforces strict script-src CSP');
        $loginCsrf = extract_input($getSetup['body'], 'login_csrf_token');

        // Wrong password increments lockout counter (test 2 failures then valid login)
        $bad = http_req('POST', "{$baseUrl}/setup", ['login_csrf_token' => $loginCsrf, 'platform_password' => 'wrong'], $c);
        assert_ok(str_contains($bad['body'], 'Invalid Platform Admin password'), 'Invalid admin password rejected');

        // Valid login succeeds and redirects Super-Admin to dedicated /admin dashboard
        $okLogin = http_req('POST', "{$baseUrl}/setup", ['login_csrf_token' => $loginCsrf, 'platform_password' => $adminPass], $c);
        assert_ok($okLogin['status'] === 303 && $okLogin['location'] === '/admin', 'Super-Admin sign-in on /setup redirects 303 to /admin');
        $setupAuthed = http_req('GET', "{$baseUrl}/setup", [], $c);
        assert_ok($setupAuthed['status'] === 200 && str_contains($setupAuthed['body'], 'Instantiate a New Organization Election'), 'Admin can open /setup wizard');
        $setupCsrf = extract_input($setupAuthed['body'], 'csrf_token');

        // Instantiate a new organization ("kilimani-hoa") via POST
        $create = http_req('POST', "{$baseUrl}/setup", [
            'csrf_token' => $setupCsrf,
            'setup_action' => 'instantiate_tenant',
            'org_name' => 'Kilimani Residents Association',
            'tenant_slug' => 'kilimani-hoa',
            'short_code' => 'KRA',
            'election_title' => '2027 Estate Committee Election',
            'tagline' => 'Annual General Meeting',
            'primary_color' => '#1b4332',
            'accent_color' => '#d4a017',
            'timezone' => 'Africa/Nairobi',
            'polls_open_at' => '2026-01-01T08:00',
            'tally_reveal_delay_min' => '0',
            'polls_status_override' => 'open',
            'quorum_preset' => '1/2',
            'registrar_pin' => 'KRA-RO-9999',
            'allow_early_voting' => '1',
            'enable_runoffs' => '1',
            'mod_nominees' => '1',
            'mod_register' => '1',
            'controller_adult_eligibility' => '1',
            'mod_safeguards' => '1',
            'mod_practice' => '1',
            'voter_csv_text' => "Name,Email,Phone,Group,Eligible\nWanjiku Mwangi,w@kra.org,+254700000101,Homeowner,Y\nOtieno Owuor,o@kra.org,+254700000102,Homeowner,Y",
            'positions' => [
                0 => [
                    'title' => 'Estate Chairperson',
                    'seats' => '1',
                    'min' => '1',
                    'max' => '1',
                    'candidates' => [
                        0 => ['name' => 'Faith Mutua', 'manifesto' => 'Security and water reliability.'],
                        1 => ['name' => 'Samuel Kipchoge', 'manifesto' => 'Transparent service charge audits.'],
                    ],
                ],
            ],
        ], $c);
        assert_ok($create['status'] === 303 && $create['location'] === '/setup', 'Instantiation redirects cleanly to /setup');

        $after = http_req('GET', "{$baseUrl}/setup", [], $c);
        assert_ok(str_contains($after['body'], 'Kilimani Residents Association'), 'Instantiated tenant confirmation shown');

        // Download Dispatch CSV
        $csvResp = http_req('GET', "{$baseUrl}/setup?download=dispatch_csv&slug=kilimani-hoa", [], $c);
        assert_ok($csvResp['status'] === 200 && str_contains($csvResp['body'], 'KRA-'), 'Dispatch CSV contains minted KRA- tokens');
        preg_match('/KRA-[A-Z0-9]{4,6}-[A-Z0-9]{4,6}/', $csvResp['body'], $tm);
        assert_ok(!empty($tm[0]), 'Extracted real KRA voter code from dispatch CSV');
        $kraToken = $tm[0];
        assert_ok(str_contains($csvResp['body'], '/kilimani-hoa/?invite='), 'Dispatch CSV uses signed ?invite= links rather than raw voting codes in URL');
        assert_ok(!str_contains($csvResp['body'], '?token=' . $kraToken), 'Raw voting code never placed in personal voting link URL');

        // Download Standalone ZIP
        $zipResp = http_req('GET', "{$baseUrl}/setup?download=standalone_zip&slug=kilimani-hoa", [], $c);
        assert_ok($zipResp['status'] === 200 && str_starts_with($zipResp['body'], 'PK'), 'Standalone ZIP starts with PK signature');

        // Visit live tenant portal & verify dynamic branding (#1b4332)
        $vc = [];
        $portal = http_req('GET', "{$baseUrl}/kilimani-hoa/", [], $vc);
        assert_ok($portal['status'] === 200 && str_contains($portal['body'], 'Kilimani Residents Association'), 'New org portal live');
        assert_ok(str_contains($portal['body'], '--brand-primary: #1b4332'), 'Custom primary brand color injected');

        // Cross-tenant session isolation: authenticate as RO on Demo (PIN 246810) and verify /kilimani-hoa/results STILL rejects!
        $roC = [];
        $demoRoGet = http_req('GET', "{$baseUrl}/results", [], $roC);
        $demoRoCsrf = extract_input($demoRoGet['body'], 'login_csrf_token');
        $demoRoLogin = http_req('POST', "{$baseUrl}/results", ['login_csrf_token' => $demoRoCsrf, 'pin' => '246810'], $roC);
        assert_ok(str_contains($demoRoLogin['body'], 'Accredited Voters'), 'Demo RO authenticated');

        $kraRoCheck = http_req('GET', "{$baseUrl}/kilimani-hoa/results", [], $roC);
        assert_ok(str_contains($kraRoCheck['body'], 'Returning Officer Sign-In'), 'Demo RO session CANNOT access kilimani-hoa RO dashboard');

        // Vote on kilimani-hoa via secure POST with minted KRA token (GET ?token= rejected on live org)
        $kRawGet = http_req('GET', "{$baseUrl}/kilimani-hoa/?token={$kraToken}", [], $vc);
        assert_ok($kRawGet['status'] === 200 && str_contains($kRawGet['body'], 'not accepted via URL links'), 'Live org rejects raw voting code in GET URL');
        $kEntryCsrf = extract_input($kRawGet['body'], 'csrf_token');
        $k2 = http_req('POST', "{$baseUrl}/kilimani-hoa/", [
            'csrf_token' => $kEntryCsrf,
            'token'      => $kraToken,
        ], $vc);
        assert_ok(str_contains($k2['body'], 'Faith Mutua'), 'KRA ballot shows Faith Mutua after POST auth');
        $kCsrf = extract_input($k2['body'], 'csrf_token');
        $kSub = http_req('POST', "{$baseUrl}/kilimani-hoa/submit", [
            'csrf_token'       => $kCsrf,
            'token'            => $kraToken,
            'ballot_type'      => 'primary',
            'selections'       => ['estate_chairperson' => ['Faith Mutua']],
            'ballot_form_tail' => '1',
        ], $vc);
        assert_ok($kSub['status'] === 303 && str_contains($kSub['location'], '/kilimani-hoa/receipt?id=KRA-'), 'KRA ballot cast cleanly');
    });

    // 5. Client Self-Registration -> Admin Approval -> Forced Sandbox Mode -> Proof of Payment -> Super-Admin Activation
    http_test('Client self-registration, approval, unpaid sandbox lock & payment activation', function () use ($baseUrl, $adminPass) {
        // 5a. Self-register as new client organizer
        $cc = [];
        $setupPage = http_req('GET', "{$baseUrl}/setup", [], $cc);
        $regCsrf = extract_input($setupPage['body'], 'login_csrf_token');
        $regTrap = extract_input($setupPage['body'], 'reg_trap');
        preg_match('/data-human-proof="([0-9a-f]{64})"/', $setupPage['body'], $hm);
        assert_ok(!empty($hm[1]), 'Human proof attribute present');

        // 5a-0. Self-registration without DPA s.32 privacy consent checkbox must be rejected (HTTP 400)
        $noConsentResp = http_req('POST', "{$baseUrl}/setup", [
            'login_csrf_token' => $regCsrf,
            'auth_action'      => 'self_register',
            'reg_trap'         => $regTrap,
            'reg_human'        => $hm[1],
            'website'          => '',
            'reg_name'         => 'Wanjiru Kamau',
            'reg_org'          => 'Karen Golf Society',
            'reg_email'        => 'wanjiru@karengolf.ke',
            'reg_password'     => 'KarenPass#2027',
        ], $cc);
        assert_ok($noConsentResp['status'] === 400 && str_contains($noConsentResp['body'], 'Data Protection'), '#203: Missing privacy consent checkbox rejected with HTTP 400');

        // 5a-1. Missing Data Processing Terms checkbox (reg_dpa_terms) must also be rejected (HTTP 400 — #224 M-02)
        $regTrap1b = extract_input($noConsentResp['body'], 'reg_trap');
        preg_match('/data-human-proof="([0-9a-f]{64})"/', $noConsentResp['body'], $hm1b);
        $noTermsResp = http_req('POST', "{$baseUrl}/setup", [
            'login_csrf_token'    => extract_input($noConsentResp['body'], 'login_csrf_token'),
            'auth_action'         => 'self_register',
            'reg_trap'            => $regTrap1b,
            'reg_human'           => $hm1b[1] ?? $hm[1],
            'website'             => '',
            'reg_name'            => 'Wanjiru Kamau',
            'reg_org'             => 'Karen Golf Society',
            'reg_email'           => 'wanjiru@karengolf.ke',
            'reg_password'        => 'KarenPass#2027',
            'reg_privacy_consent' => '1',
        ], $cc);
        assert_ok($noTermsResp['status'] === 400 && str_contains($noTermsResp['body'], 'Data Processing Terms'), '#224: Missing contractual Data Processing Terms checkbox rejected with HTTP 400');

        // Re-extract fresh single-use reg_trap & human proof after the rejected form re-renders
        $regTrap2 = extract_input($noTermsResp['body'], 'reg_trap');
        preg_match('/data-human-proof="([0-9a-f]{64})"/', $noTermsResp['body'], $hm2);
        $regResp = http_req('POST', "{$baseUrl}/setup", [
            'login_csrf_token'    => extract_input($noTermsResp['body'], 'login_csrf_token'),
            'auth_action'         => 'self_register',
            'reg_trap'            => $regTrap2,
            'reg_human'           => $hm2[1] ?? $hm[1],
            'website'             => '',
            'reg_name'            => 'Wanjiru Kamau',
            'reg_org'             => 'Karen Golf Society',
            'reg_email'           => 'wanjiru@karengolf.ke',
            'reg_password'        => 'KarenPass#2027',
            'reg_privacy_consent' => '1',
            'reg_dpa_terms'       => '1',
        ], $cc);
        assert_ok($regResp['status'] === 200 && str_contains($regResp['body'], 'pending administrator approval'), 'Self-registration enters pending approval state');

        // 5b. Pending client CANNOT sign in yet
        $loginCsrf2 = extract_input($regResp['body'], 'login_csrf_token');
        $pendingLogin = http_req('POST', "{$baseUrl}/setup", [
            'login_csrf_token' => $loginCsrf2,
            'auth_action'      => 'client_login',
            'client_email'     => 'wanjiru@karengolf.ke',
            'client_password'  => 'KarenPass#2027',
        ], $cc);
        assert_ok(str_contains($pendingLogin['body'], 'pending administrator approval'), 'Unapproved client blocked from signing in');

        // 5c. Super-Admin signs in (lands on /admin) and sees & approves Wanjiru
        $ac = [];
        $aGet = http_req('GET', "{$baseUrl}/setup", [], $ac);
        $aLoginCsrf = extract_input($aGet['body'], 'login_csrf_token');
        $aLogin = http_req('POST', "{$baseUrl}/setup", [
            'login_csrf_token'  => $aLoginCsrf,
            'auth_action'       => 'super_admin_login',
            'platform_password' => $adminPass,
        ], $ac);
        assert_ok($aLogin['status'] === 303 && $aLogin['location'] === '/admin', 'Super-Admin login redirects to /admin');
        $aDash = http_req('GET', "{$baseUrl}/admin", [], $ac);
        assert_ok($aDash['status'] === 200 && str_contains($aDash['body'], 'wanjiru@karengolf.ke'), 'Super-Admin sees pending self-registered user on /admin');
        $aCsrf = extract_input($aDash['body'], 'csrf_token');

        $approve = http_req('POST', "{$baseUrl}/admin", [
            'csrf_token'   => $aCsrf,
            'admin_action' => 'set_user_status',
            'user_id'      => '1',
            'status'       => 'approved',
        ], $ac);
        assert_ok($approve['status'] === 303 && str_starts_with($approve['location'], '/admin'), 'Super-Admin approved client on /admin');

        // 5d. Approved client signs in & creates org (attempting to spoof initial_billing_status=active MUST be ignored!)
        $cc2 = [];
        $cGet = http_req('GET', "{$baseUrl}/setup", [], $cc2);
        $cLoginCsrf = extract_input($cGet['body'], 'login_csrf_token');
        $cLogin = http_req('POST', "{$baseUrl}/setup", [
            'login_csrf_token' => $cLoginCsrf,
            'auth_action'      => 'client_login',
            'client_email'     => 'wanjiru@karengolf.ke',
            'client_password'  => 'KarenPass#2027',
        ], $cc2);
        assert_ok(str_contains($cLogin['body'], 'Organizer Workspace'), 'Approved client signed into workspace');
        $cCsrf = extract_input($cLogin['body'], 'csrf_token');

        // Client CANNOT purge another org (kilimani-hoa)
        $forbPurge = http_req('POST', "{$baseUrl}/setup", [
            'csrf_token'   => $cCsrf,
            'setup_action' => 'purge_tenant',
            'slug'         => 'kilimani-hoa',
        ], $cc2);
        assert_ok($forbPurge['status'] === 303, 'Forbidden purge redirected with error');
        $afterPurgeAttempt = http_req('GET', "{$baseUrl}/kilimani-hoa/", [], $cc2);
        assert_ok($afterPurgeAttempt['status'] === 200, 'Other client org untouched after forbidden purge attempt');

        // Client creates karen-golf (even sending initial_billing_status=active must stay SANDBOX!)
        $cCreate = http_req('POST', "{$baseUrl}/setup", [
            'csrf_token'             => $cCsrf,
            'setup_action'           => 'instantiate_tenant',
            'initial_billing_status' => 'active',
            'org_name'               => 'Karen Golf Society',
            'tenant_slug'            => 'karen-golf',
            'short_code'             => 'KGS',
            'election_title'         => 'Captain Election',
            'polls_open_at'          => date('Y-m-d\TH:i', time() + 86400 * 7),
            'tally_reveal_delay_min' => '0',
            'polls_status_override'  => 'auto',
            'quorum_preset'          => 'none',
            'mod_safeguards'         => '1',
            'registrar_pin'          => 'KGS-PIN-888',
            'voter_csv_text'         => "Name,Email,Phone,Group,Eligible\nMember A,a@kgs.ke,+254700009,Full,Y\nMember B,b@kgs.ke,+254700010,Full,Y",
            'positions' => [0 => [
                'title' => 'Club Captain', 'seats' => '1', 'min' => '1', 'max' => '1',
                'candidates' => [0 => ['name' => 'Capt Alpha'], 1 => ['name' => 'Capt Beta']],
            ]],
        ], $cc2);
        assert_ok($cCreate['status'] === 303, 'Client org created in sandbox');

        // Verify Sandbox banner on /karen-golf/ AND HTTP 403 on Dispatch CSV & Standalone ZIP
        $pubC = [];
        $kgPortal = http_req('GET', "{$baseUrl}/karen-golf/", [], $pubC);
        assert_ok(str_contains($kgPortal['body'], 'Sandbox / Demo Mode'), 'Unpaid sandbox banner shown on /karen-golf/');
        $lockedCsv = http_req('GET', "{$baseUrl}/setup?download=dispatch_csv&slug=karen-golf", [], $cc2);
        assert_ok($lockedCsv['status'] === 403, 'Dispatch CSV returns HTTP 403 while unpaid sandbox');
        $lockedZip = http_req('GET', "{$baseUrl}/setup?download=standalone_zip&slug=karen-golf", [], $cc2);
        assert_ok($lockedZip['status'] === 403, 'Standalone ZIP returns HTTP 403 while unpaid sandbox');

        // 5e. Client submits Proof of Payment -> Super-Admin approves -> CSV & ZIP unlock with HTTP 200!
        $popPost = http_req('POST', "{$baseUrl}/setup", [
            'csrf_token'      => $cCsrf,
            'setup_action'    => 'submit_payment',
            'tenant_slug'     => 'karen-golf',
            'payment_method'  => 'M-Pesa',
            'transaction_ref' => 'MPESA998877',
            'amount_kes'      => 'KES 35,000',
            'payer_name'      => 'Wanjiru Kamau',
        ], $cc2);
        assert_ok($popPost['status'] === 303, 'Proof of payment submitted');

        $aApprovePay = http_req('POST', "{$baseUrl}/setup", [
            'csrf_token'   => $aCsrf,
            'setup_action' => 'review_payment',
            'payment_id'   => '1',
            'decision'     => 'approved',
        ], $ac);
        assert_ok($aApprovePay['status'] === 303, 'Super-Admin approved payment');

        // Sandbox banner gone, Dispatch CSV & ZIP now return HTTP 200 for client!
        $kgLive = http_req('GET', "{$baseUrl}/karen-golf/", [], $pubC);
        assert_ok(!str_contains($kgLive['body'], 'Sandbox / Demo Mode'), 'Sandbox banner removed after payment confirmation');
        $unlockedCsv = http_req('GET', "{$baseUrl}/setup?download=dispatch_csv&slug=karen-golf", [], $cc2);
        assert_ok($unlockedCsv['status'] === 200 && str_contains($unlockedCsv['body'], 'KGS-'), 'Client downloads deterministic Dispatch CSV after payment');
        $unlockedZip = http_req('GET', "{$baseUrl}/setup?download=standalone_zip&slug=karen-golf", [], $cc2);
        assert_ok($unlockedZip['status'] === 200 && str_starts_with($unlockedZip['body'], 'PK'), 'Client downloads Standalone ZIP after payment');
    });

    // 6. AJAX in-place RO roster updates (attendance, proxy, early voting) & Super-Admin-only Telemetry RBAC
    http_test('AJAX in-place RO roster updates & Super-Admin-only Telemetry RBAC', function () use ($baseUrl, $adminPass) {
        // 6a. Sign in as Demo RO only (not Super-Admin)
        $roC = [];
        $roGet = http_req('GET', "{$baseUrl}/results", [], $roC);
        $roLoginCsrf = extract_input($roGet['body'], 'login_csrf_token');
        $roLogin = http_req('POST', "{$baseUrl}/results", ['login_csrf_token' => $roLoginCsrf, 'pin' => '246810'], $roC);
        assert_ok($roLogin['status'] === 200 && str_contains($roLogin['body'], 'Accredited Voters'), 'Demo RO authenticated');
        assert_ok(!str_contains($roLogin['body'], '/telemetry'), 'Telemetry button hidden from non-super-admin RO');

        // Direct Telemetry & CSV export must return 403 for RO-only session
        $telForbidden = http_req('GET', "{$baseUrl}/telemetry", [], $roC);
        assert_ok($telForbidden['status'] === 403 && str_contains($telForbidden['body'], 'Portal Telemetry Restricted'), 'RO blocked from /telemetry with HTTP 403');
        $telCsvForbidden = http_req('GET', "{$baseUrl}/telemetry?export=traffic", [], $roC);
        assert_ok($telCsvForbidden['status'] === 403, 'RO blocked from /telemetry?export=traffic with HTTP 403');

        // AJAX set_attendance (Proxy) returns JSON 200 without redirect (pick an unvoted member with early-vote form)
        $roCsrf = extract_input($roLogin['body'], 'csrf_token');
        preg_match('/name="action" value="toggle_early_vote">\s*<input type="hidden" name="voter_id" value="(\d+)"/', $roLogin['body'], $vm);
        $voterId = (int)($vm[1] ?? 0);
        assert_ok($voterId > 0, 'Extracted unvoted voter row ID from roster');

        $ajaxHeaders = ['X-Requested-With: XMLHttpRequest', 'Accept: application/json'];
        $attResp = http_req('POST', "{$baseUrl}/results", [
            'csrf_token'   => $roCsrf,
            'action'       => 'set_attendance',
            'voter_id'     => (string)$voterId,
            'status'       => 'Proxy',
            'proxy_holder' => 'Mary Njeri',
        ], $roC, $ajaxHeaders);
        assert_ok($attResp['status'] === 200, 'AJAX set_attendance returned HTTP 200 (no redirect)');
        $attJson = json_decode($attResp['body'], true);
        assert_ok(is_array($attJson) && !empty($attJson['ok']), 'AJAX set_attendance returned ok=true');
        assert_ok(($attJson['voter']['attendance_status'] ?? '') === 'Proxy' && ($attJson['voter']['proxy_holder'] ?? '') === 'Mary Njeri', 'AJAX response includes updated Proxy status and holder');
        assert_ok(((int)($attJson['quorum']['deliberative_count'] ?? 0)) >= 1, 'AJAX response returns updated live quorum count');

        // AJAX toggle_early_vote returns JSON 200 without redirect
        $evResp = http_req('POST', "{$baseUrl}/results", [
            'csrf_token' => $roCsrf,
            'action'     => 'toggle_early_vote',
            'voter_id'   => (string)$voterId,
            'allow'      => '1',
        ], $roC, $ajaxHeaders);
        assert_ok($evResp['status'] === 200, 'AJAX toggle_early_vote returned HTTP 200');
        $evJson = json_decode($evResp['body'], true);
        assert_ok(is_array($evJson) && !empty($evJson['ok']) && ($evJson['voter']['early_vote_allowed'] ?? false) === true, 'AJAX toggle_early_vote unlocked early voting');

        // 6b. Sign in as Platform Super-Admin -> Telemetry becomes accessible (200) and button appears on /results
        $saC = $roC;
        $saGet = http_req('GET', "{$baseUrl}/setup", [], $saC);
        $saLoginCsrf = extract_input($saGet['body'], 'login_csrf_token');
        $saLogin = http_req('POST', "{$baseUrl}/setup", ['login_csrf_token' => $saLoginCsrf, 'platform_password' => $adminPass], $saC);
        assert_ok($saLogin['status'] === 303 && $saLogin['location'] === '/admin', 'Super-Admin authenticated and redirected to /admin');

        $telAllowed = http_req('GET', "{$baseUrl}/telemetry", [], $saC);
        assert_ok($telAllowed['status'] === 200 && str_contains($telAllowed['body'], 'Portal Access Telemetry'), 'Super-Admin can view /telemetry');
        $telCsvAllowed = http_req('GET', "{$baseUrl}/telemetry?export=traffic", [], $saC);
        assert_ok($telCsvAllowed['status'] === 200 && str_contains($telCsvAllowed['body'], 'Masked IP'), 'Super-Admin can export telemetry CSV');

        $roAsSuper = http_req('GET', "{$baseUrl}/results", [], $saC);
        assert_ok(str_contains($roAsSuper['body'], '/telemetry'), 'Super-Admin sees Telemetry button on /results');
    });

    // 7. Standalone election instantiation via /setup (decoupled from AGM)
    http_test('Standalone election instantiation via /setup omits AGM attendance & exports turnout CSV', function () use ($baseUrl, $adminPass) {
        $ac = [];
        $get = http_req('GET', "{$baseUrl}/setup", [], $ac);
        $lCsrf = extract_input($get['body'], 'login_csrf_token');
        $login = http_req('POST', "{$baseUrl}/setup", ['login_csrf_token' => $lCsrf, 'platform_password' => $adminPass], $ac);
        assert_ok($login['status'] === 303 && $login['location'] === '/admin', 'Super-Admin login redirects to /admin');
        $setupPage = http_req('GET', "{$baseUrl}/setup", [], $ac);
        $sCsrf = extract_input($setupPage['body'], 'csrf_token');

        $create = http_req('POST', "{$baseUrl}/setup", [
            'csrf_token' => $sCsrf,
            'setup_action' => 'instantiate_tenant',
            'election_mode' => 'standalone',
            'org_name' => 'Nakuru Golf Club',
            'tenant_slug' => 'nakuru-golf',
            'short_code' => 'NGC',
            'election_title' => 'Club Captain Election',
            'tagline' => 'Official Electronic Voting Portal',
            'primary_color' => '#14532d',
            'accent_color' => '#ca8a04',
            'timezone' => 'Africa/Nairobi',
            'polls_open_at' => '2026-01-01T08:00',
            'tally_reveal_delay_min' => '0',
            'polls_status_override' => 'open',
            'quorum_preset' => 'none',
            'registrar_pin' => 'NGC-PIN-888',
            'enable_runoffs' => '1',
            'mod_nominees' => '1',
            'mod_register' => '1',
            'controller_adult_eligibility' => '1',
            'mod_safeguards' => '1',
            'mod_practice' => '1',
            'voter_csv_text' => "Name,Email,Phone,Group,Eligible\nDaniel Kip,d@ngc.org,+254700201,Member,Y\nLucy Wairimu,l@ngc.org,+254700202,Member,Y",
            'positions' => [
                0 => [
                    'title' => 'Club Captain',
                    'seats' => '1',
                    'min' => '1',
                    'max' => '1',
                    'candidates' => [
                        0 => ['name' => 'George Mburu'],
                        1 => ['name' => 'Mercy Chebet'],
                    ],
                ],
            ],
        ], $ac);
        assert_ok($create['status'] === 303 && $create['location'] === '/setup', 'Standalone org instantiated cleanly');

        // Sign into /nakuru-golf/results as RO (clean cookie jar)
        $roC = [];
        $rGet = http_req('GET', "{$baseUrl}/nakuru-golf/results", [], $roC);
        $rLoginCsrf = extract_input($rGet['body'], 'login_csrf_token');
        $rDash = http_req('POST', "{$baseUrl}/nakuru-golf/results", ['login_csrf_token' => $rLoginCsrf, 'pin' => 'NGC-PIN-888'], $roC);
        assert_ok($rDash['status'] === 200 && str_contains($rDash['body'], 'Standalone Election'), 'Standalone badge displayed on RO dashboard');
        assert_ok(str_contains($rDash['body'], 'Remaining Voters'), 'Remaining Voters KPI card shown when quorum disabled in standalone mode');
        assert_ok(!str_contains($rDash['body'], 'attendance-status-select'), 'Attendance dropdown omitted in standalone mode');

        // Turnout CSV omits Attendance Status / Proxy Holder columns
        $csv = http_req('GET', "{$baseUrl}/nakuru-golf/results?export=quorum", [], $roC);
        assert_ok($csv['status'] === 200 && str_contains($csv['body'], 'Member Name') && str_contains($csv['body'], 'Ballot Cast') && str_contains($csv['body'], "\r\n"), 'Standalone Turnout CSV downloaded as RFC 4180 CRLF table');
        assert_ok(!str_contains($csv['body'], 'Attendance Status') && !str_contains($csv['body'], 'Proxy Holder'), 'Standalone Turnout CSV omits AGM attendance columns');

        // Instance RO panel exposes Voter Codes CSV (?export=dispatch) for Live Active orgs
        assert_ok(str_contains($rDash['body'], '?export=dispatch'), 'Live instance RO dashboard shows Voter Codes CSV button');
        $roDispatch = http_req('GET', "{$baseUrl}/nakuru-golf/results?export=dispatch", [], $roC);
        assert_ok($roDispatch['status'] === 200 && str_contains($roDispatch['body'], 'NGC-') && str_contains($roDispatch['body'], 'Personal Voting Link'), 'Instance RO downloads deterministic Voter Codes CSV');

        // Unauthenticated visitor cannot download ?export=dispatch
        $anonC = [];
        $anonDispatch = http_req('GET', "{$baseUrl}/nakuru-golf/results?export=dispatch", [], $anonC);
        assert_ok(!str_contains($anonDispatch['body'], 'NGC-'), 'Unauthenticated request cannot access instance Voter Codes CSV');

        // Demo RO dashboard supports Voter Codes CSV & Live Simulated Email Dispatch with preview
        $demoRoC = [];
        $dGet = http_req('GET', "{$baseUrl}/results", [], $demoRoC);
        $dLoginCsrf = extract_input($dGet['body'], 'login_csrf_token');
        $dDash = http_req('POST', "{$baseUrl}/results", ['login_csrf_token' => $dLoginCsrf, 'pin' => '246810'], $demoRoC);
        assert_ok($dDash['status'] === 200 && str_contains($dDash['body'], 'Voter Access Codes &amp; Email Dispatch'), 'Demo RO renders Voter Access Codes & Email Dispatch panel');
        $demoCsv = http_req('GET', "{$baseUrl}/results?export=dispatch", [], $demoRoC);
        assert_ok($demoCsv['status'] === 200 && str_contains($demoCsv['body'], 'DEMO-VOTR-0001'), 'Demo RO downloads Demo Voter Codes CSV');
        $dCsrf = extract_input($dDash['body'], 'csrf_token');
        $simSend = http_req('POST', "{$baseUrl}/results", [
            'csrf_token'     => $dCsrf,
            'action'         => 'send_voter_email',
            'dispatch_scope' => 'single',
            'voter_id'       => '1',
        ], $demoRoC);
        assert_ok($simSend['status'] === 303 && str_contains($simSend['location'], '#voter-dispatch'), 'Demo RO simulates single voter invitation email');
        $dAfter = http_req('GET', "{$baseUrl}/results", [], $demoRoC);
        assert_ok(str_contains($dAfter['body'], 'Live Demo Email Preview') && str_contains($dAfter['body'], 'DEMO-VOTR-0001'), 'Demo RO displays live rendered invitation email preview with access code');

        // Direct set_attendance POST rejected with 422 JSON in standalone mode
        $rCsrf = extract_input($rDash['body'], 'csrf_token');
        $badAtt = http_req('POST', "{$baseUrl}/nakuru-golf/results", [
            'csrf_token' => $rCsrf,
            'action' => 'set_attendance',
            'voter_id' => '1',
            'status' => 'Present',
        ], $roC, ['X-Requested-With: XMLHttpRequest', 'Accept: application/json']);
        assert_ok($badAtt['status'] === 422, 'set_attendance rejected with 422 in standalone mode');
    });

    // 8. Pre-filled prefix & segmented access code POST (with & without JS)
    http_test('Pre-filled prefix access code form & server-side segment assembly', function () use ($baseUrl) {
        $c = [];
        $portal = http_req('GET', "{$baseUrl}/", [], $c);
        assert_ok($portal['status'] === 200, 'Voter portal loads 200');
        assert_ok(str_contains($portal['body'], 'data-token-prefix="DEMO"'), 'Demo portal pre-fills DEMO prefix');
        assert_ok(str_contains($portal['body'], 'name="token_part1"') && str_contains($portal['body'], 'name="token_part2"'), 'Segmented code inputs rendered');
        $csrf = extract_input($portal['body'], 'csrf_token');
        assert_ok($csrf !== '', 'Entry CSRF token present');

        // Simulate no-JS submit where hidden token is blank and only part1/part2 are posted
        $unlock = http_req('POST', "{$baseUrl}/", [
            'csrf_token'  => $csrf,
            'token'       => '',
            'token_part1' => 'votr',
            'token_part2' => '0006',
        ], $c);
        assert_ok($unlock['status'] === 200 && str_contains($unlock['body'], 'Secret Ballot Active'), 'Server-side segment assembly unlocks ballot without JS');

        // Backward compatibility: direct full token POST without part1/part2 still works
        $c2 = [];
        $portal2 = http_req('GET', "{$baseUrl}/", [], $c2);
        $csrf2 = extract_input($portal2['body'], 'csrf_token');
        $unlockLegacy = http_req('POST', "{$baseUrl}/", [
            'csrf_token' => $csrf2,
            'token'      => 'DEMO-VOTR-0007',
        ], $c2);
        assert_ok($unlockLegacy['status'] === 200 && str_contains($unlockLegacy['body'], 'Secret Ballot Active'), 'Direct full token POST remains supported');

        // Custom org tenant pre-fills its own shortCode prefix (NGC for Nakuru Golf Club)
        $ngcPortal = http_req('GET', "{$baseUrl}/nakuru-golf/", [], $c2);
        assert_ok($ngcPortal['status'] === 200 && str_contains($ngcPortal['body'], 'data-token-prefix="NGC"'), 'Custom tenant portal pre-fills its own shortCode prefix');
    });

    // 9. Super-Admin Dashboard (/admin): RBAC isolation, org directory, filters & CSV exports
    http_test('Super-Admin Dashboard (/admin) RBAC, signed-up orgs overview & CSV exports', function () use ($baseUrl, $adminPass) {
        // 9a. Unauthenticated visitor sees sign-in gate (strict CSP) and gets 403 on CSV exports
        $anon = [];
        $unauth = http_req('GET', "{$baseUrl}/admin", [], $anon);
        assert_ok($unauth['status'] === 200 && str_contains($unauth['body'], 'Platform Super-Admin Sign-In'), '/admin shows sign-in gate when unauthenticated');
        assert_ok(str_contains($unauth['csp'], "script-src 'self'"), '/admin enforces strict script-src CSP');
        $unauthCsv = http_req('GET', "{$baseUrl}/admin?export=orgs_csv", [], $anon);
        assert_ok($unauthCsv['status'] === 403, 'Unauthenticated /admin?export=orgs_csv returns HTTP 403');
        $unauthOrgCsv = http_req('GET', "{$baseUrl}/admin?export=organizers_csv", [], $anon);
        assert_ok($unauthOrgCsv['status'] === 403, 'Unauthenticated /admin?export=organizers_csv returns HTTP 403');

        // 9b. Client Organizer (wanjiru@karengolf.ke) is strictly blocked from /admin with HTTP 403
        $clientC = [];
        $sGet = http_req('GET', "{$baseUrl}/setup", [], $clientC);
        $sCsrf = extract_input($sGet['body'], 'login_csrf_token');
        $cLogin = http_req('POST', "{$baseUrl}/setup", [
            'login_csrf_token' => $sCsrf,
            'auth_action'      => 'client_login',
            'client_email'     => 'wanjiru@karengolf.ke',
            'client_password'  => 'KarenPass#2027',
        ], $clientC);
        assert_ok($cLogin['status'] === 200 && str_contains($cLogin['body'], 'Organizer Workspace'), 'Client organizer signed in');

        $clientAdmin = http_req('GET', "{$baseUrl}/admin", [], $clientC);
        assert_ok($clientAdmin['status'] === 403 && str_contains($clientAdmin['body'], 'Super-Admin Dashboard Restricted'), 'Client organizer blocked from /admin with HTTP 403');
        $clientExport = http_req('GET', "{$baseUrl}/admin?export=orgs_csv", [], $clientC);
        assert_ok($clientExport['status'] === 403, 'Client organizer blocked from /admin?export=orgs_csv with HTTP 403');

        // 9c. Direct Super-Admin sign-in on /admin shows all signed-up orgs, organizer instances & CSV exports
        $adminC = [];
        $aGet = http_req('GET', "{$baseUrl}/admin", [], $adminC);
        $aLoginCsrf = extract_input($aGet['body'], 'login_csrf_token');
        $aPost = http_req('POST', "{$baseUrl}/admin", [
            'login_csrf_token'  => $aLoginCsrf,
            'auth_action'       => 'super_admin_login',
            'platform_password' => $adminPass,
        ], $adminC);
        assert_ok($aPost['status'] === 303 && $aPost['location'] === '/admin', 'Direct POST /admin sign-in redirects 303 to /admin');

        $dash = http_req('GET', "{$baseUrl}/admin", [], $adminC);
        assert_ok($dash['status'] === 200 && str_contains($dash['body'], 'Signed-Up Organizations'), '/admin dashboard renders signed-up orgs heading');
        assert_ok(str_contains($dash['body'], 'Kilimani Residents Association'), '/admin lists kilimani-hoa');
        assert_ok(str_contains($dash['body'], 'Karen Golf Society'), '/admin lists karen-golf');
        assert_ok(str_contains($dash['body'], 'Nakuru Golf Club'), '/admin lists nakuru-golf');
        assert_ok(str_contains($dash['body'], 'Wanjiru Kamau') && str_contains($dash['body'], '/karen-golf'), '/admin cross-joins organizer name and provisioned instance slug');

        // Export signed-up organizations CSV
        $orgsCsv = http_req('GET', "{$baseUrl}/admin?export=orgs_csv", [], $adminC);
        assert_ok($orgsCsv['status'] === 200 && str_contains($orgsCsv['body'], 'Organization Name') && str_contains($orgsCsv['body'], 'Karen Golf Society'), 'Super-Admin exports signed-up orgs CSV');

        // Export organizer accounts CSV
        $usersCsv = http_req('GET', "{$baseUrl}/admin?export=organizers_csv", [], $adminC);
        assert_ok($usersCsv['status'] === 200 && str_contains($usersCsv['body'], 'Provisioned Instances') && str_contains($usersCsv['body'], 'wanjiru@karengolf.ke'), 'Super-Admin exports organizers CSV');

        // Create organizer account via /admin POST
        $adminCsrf = extract_input($dash['body'], 'csrf_token');
        $newOrgUser = http_req('POST', "{$baseUrl}/admin", [
            'csrf_token'        => $adminCsrf,
            'admin_action'      => 'create_user',
            'new_user_name'     => 'David Mutiso',
            'new_user_email'    => 'david@eldoretclub.ke',
            'new_user_org'      => 'Eldoret Sports Club',
            'new_user_password' => 'EldoretPass#2027',
        ], $adminC);
        assert_ok($newOrgUser['status'] === 303 && str_starts_with($newOrgUser['location'], '/admin'), 'Super-Admin created organizer via /admin');
        $dashAfter = http_req('GET', "{$baseUrl}/admin", [], $adminC);
        assert_ok(str_contains($dashAfter['body'], 'david@eldoretclub.ke'), 'Newly created organizer listed on /admin');
    });

    // 10. Constitution / Election Rules Document Upload, Safe Streaming & Portal Links
    http_test('Constitution / election rules upload, magic-byte rejection, streaming & portal links', function () use ($baseUrl, $adminPass) {
        // 10a. Super-Admin cannot replace constitution on open/voted kilimani-hoa, CAN upload valid PDF to editable karen-golf
        $adminC = [];
        $aGet = http_req('GET', "{$baseUrl}/admin", [], $adminC);
        $aLoginCsrf = extract_input($aGet['body'], 'login_csrf_token');
        http_req('POST', "{$baseUrl}/admin", [
            'login_csrf_token'  => $aLoginCsrf,
            'auth_action'       => 'super_admin_login',
            'platform_password' => $adminPass,
        ], $adminC);
        $dash = http_req('GET', "{$baseUrl}/admin", [], $adminC);
        $aCsrf = extract_input($dash['body'], 'csrf_token');

        $pdfBytes = "%PDF-1.4\n1 0 obj << /Type /Catalog >> endobj\nxref\n0 2\ntrailer << /Size 2 /Root 1 0 R >>\n%%EOF\n";
        // Attempting to upload to open/voted kilimani-hoa must be blocked by design freeze
        $blockedLockedDoc = http_multipart_post(
            "{$baseUrl}/admin",
            [
                'csrf_token'     => $aCsrf,
                'admin_action'   => 'upload_governing_doc',
                'slug'           => 'kilimani-hoa',
                'governing_rule' => 'Tampered After Vote',
            ],
            [
                'governing_doc' => [
                    'filename'     => 'Late_Change.pdf',
                    'content_type' => 'application/pdf',
                    'content'      => $pdfBytes,
                ],
            ],
            $adminC
        );
        $dashLockedErr = http_req('GET', "{$baseUrl}/admin", [], $adminC);
        assert_ok(str_contains($dashLockedErr['body'], 'frozen') || str_contains($dashLockedErr['body'], 'locked'), 'Governing rules replacement blocked after voting begins');

        // Upload valid PDF constitution to editable Review Mode org (karen-golf)
        $upPdf = http_multipart_post(
            "{$baseUrl}/admin",
            [
                'csrf_token'     => $aCsrf,
                'admin_action'   => 'upload_governing_doc',
                'slug'           => 'karen-golf',
                'governing_rule' => 'Karen Golf Constitution & 2027 Bylaws',
            ],
            [
                'governing_doc' => [
                    'filename'     => 'Karen_Constitution_2027.pdf',
                    'content_type' => 'application/pdf',
                    'content'      => $pdfBytes,
                ],
            ],
            $adminC
        );
        assert_ok($upPdf['status'] === 303 && str_starts_with($upPdf['location'], '/admin'), 'Constitution PDF uploaded via /admin to editable org');

        // Verify portal & safeguards pages link to the uploaded PDF
        $pub = [];
        $portal = http_req('GET', "{$baseUrl}/karen-golf/", [], $pub);
        assert_ok($portal['status'] === 200 && str_contains($portal['body'], 'Election Rules'), 'Voter portal header displays Election Rules link');
        assert_ok(preg_match('#(/karen-golf/media/governing_rules_[a-zA-Z0-9_]+\.pdf)#', $portal['body'], $docMatch) === 1, 'Portal footer/header links to tenant constitution PDF');
        $docUrl = $docMatch[1];

        $safeguards = http_req('GET', "{$baseUrl}/karen-golf/safeguards", [], $pub);
        assert_ok($safeguards['status'] === 200 && str_contains($safeguards['body'], 'Governing Constitution &amp; Election Rules') && str_contains($safeguards['body'], $docUrl), 'Safeguards page links to uploaded constitution PDF');

        // Stream the PDF and check hardened download + sandbox CSP headers
        $stream = http_req('GET', "{$baseUrl}{$docUrl}", [], $pub);
        assert_ok($stream['status'] === 200 && str_starts_with($stream['body'], '%PDF-'), 'Constitution PDF streams with 200 and intact PDF bytes');
        $joinedHeaders = implode("\n", $stream['headers']);
        assert_ok(stripos($joinedHeaders, 'Content-Type: application/pdf') !== false, 'PDF streamed with application/pdf Content-Type');
        assert_ok(stripos($joinedHeaders, 'X-Content-Type-Options: nosniff') !== false, 'PDF streamed with X-Content-Type-Options: nosniff');
        assert_ok(stripos($joinedHeaders, 'Content-Disposition: attachment') !== false, 'PDF served with attachment disposition');
        assert_ok(stripos($joinedHeaders, 'Content-Security-Policy: sandbox') !== false, 'PDF served with sandbox CSP');

        // 10b. Reject spoofed PHP payload disguised as PDF
        $badUpload = http_multipart_post(
            "{$baseUrl}/admin",
            [
                'csrf_token'   => $aCsrf,
                'admin_action' => 'upload_governing_doc',
                'slug'         => 'karen-golf',
            ],
            [
                'governing_doc' => [
                    'filename'     => 'malicious.pdf',
                    'content_type' => 'application/pdf',
                    'content'      => '<?php system($_GET["c"]); ?>',
                ],
            ],
            $adminC
        );
        assert_ok($badUpload['status'] === 303, 'Malformed upload redirected with error flash');
        $dashErr = http_req('GET', "{$baseUrl}/admin", [], $adminC);
        assert_ok(str_contains($dashErr['body'], 'Unsupported constitution') || str_contains($dashErr['body'], 'Invalid PDF'), 'Error flash explains invalid file rejection');

        // 10c. Client Organizer can upload TXT rules to own org (karen-golf) and is blocked from kilimani-hoa
        $clientC = [];
        $sGet = http_req('GET', "{$baseUrl}/setup", [], $clientC);
        $sLoginCsrf = extract_input($sGet['body'], 'login_csrf_token');
        $cDash = http_req('POST', "{$baseUrl}/setup", [
            'login_csrf_token' => $sLoginCsrf,
            'auth_action'      => 'client_login',
            'client_email'     => 'wanjiru@karengolf.ke',
            'client_password'  => 'KarenPass#2027',
        ], $clientC);
        $cCsrf = extract_input($cDash['body'], 'csrf_token');

        $ownUpload = http_multipart_post(
            "{$baseUrl}/setup",
            [
                'csrf_token'   => $cCsrf,
                'setup_action' => 'upload_governing_doc',
                'slug'         => 'karen-golf',
            ],
            [
                'governing_doc' => [
                    'filename'     => 'Karen_Golf_Rules.txt',
                    'content_type' => 'text/plain',
                    'content'      => "Rule 1: Paid-up club members get one secret ballot.\n",
                ],
            ],
            $clientC
        );
        assert_ok($ownUpload['status'] === 303 && $ownUpload['location'] === '/setup', 'Client organizer uploaded TXT rules to own org');
        $kgPortal = http_req('GET', "{$baseUrl}/karen-golf/", [], $pub);
        assert_ok(preg_match('#(/karen-golf/media/governing_rules_[a-zA-Z0-9_]+\.txt)#', $kgPortal['body'], $txtMatch) === 1, 'Client org portal links to uploaded TXT rules');
        $txtStream = http_req('GET', "{$baseUrl}{$txtMatch[1]}", [], $pub);
        assert_ok($txtStream['status'] === 200 && str_contains($txtStream['body'], 'Paid-up club members'), 'TXT rules stream cleanly');
        assert_ok(stripos(implode("\n", $txtStream['headers']), 'Content-Type: text/plain') !== false, 'TXT rules streamed strictly as text/plain');

        // Attempt to upload to another org (kilimani-hoa) -> rejected!
        $crossUpload = http_multipart_post(
            "{$baseUrl}/setup",
            [
                'csrf_token'   => $cCsrf,
                'setup_action' => 'upload_governing_doc',
                'slug'         => 'kilimani-hoa',
            ],
            [
                'governing_doc' => [
                    'filename'     => 'hijack.txt',
                    'content_type' => 'text/plain',
                    'content'      => "Hijacked rules\n",
                ],
            ],
            $clientC
        );
        assert_ok($crossUpload['status'] === 303, 'Cross-tenant document upload redirected with permission error');
        $kraCheck = http_req('GET', "{$baseUrl}/kilimani-hoa/", [], $pub);
        assert_ok(!str_contains($kraCheck['body'], 'hijack.txt'), 'Other org remained untouched after unauthorized upload attempt');
    });

    // 11. Portal Review Mode HTTP workflow: add voter, edit candidates/timings, constitutional deadline & Confirm Design lock
    http_test('Portal Review Mode: add voter, edit candidates/timings, constitutional deadline & Confirm Design lock', function () use ($baseUrl, $adminPass) {
        $adminC = [];
        $sGet = http_req('GET', "{$baseUrl}/setup", [], $adminC);
        $sLoginCsrf = extract_input($sGet['body'], 'login_csrf_token');
        http_req('POST', "{$baseUrl}/setup", [
            'login_csrf_token'  => $sLoginCsrf,
            'auth_action'       => 'super_admin_login',
            'platform_password' => $adminPass,
        ], $adminC);
        $setupPage = http_req('GET', "{$baseUrl}/setup", [], $adminC);
        $setupCsrf = extract_input($setupPage['body'], 'csrf_token');

        $futureOpen = date('Y-m-d\TH:i', time() + 86400 * 10);
        $futureDeadline = date('Y-m-d\TH:i', time() + 86400 * 5);

        $createRes = http_req('POST', "{$baseUrl}/setup", [
            'csrf_token'             => $setupCsrf,
            'setup_action'           => 'instantiate_tenant',
            'election_mode'          => 'standalone',
            'org_name'               => 'AGAA Alumni Test',
            'tenant_slug'            => 'agaa-http-test',
            'short_code'             => 'AGAA',
            'election_title'         => 'AGAA 2027 Elections',
            'polls_open_at'          => $futureOpen,
            'edit_deadline_at'       => $futureDeadline,
            'edit_deadline_note'     => 'Constitution Art. 5.2',
            'tally_reveal_delay_min' => '0',
            'quorum_preset'          => 'none',
            'registrar_pin'          => 'AGAA-RO-2027',
            'initial_billing_status' => 'active',
            'voter_csv_text'         => "C.N.,cnyabz@gmail.com,Y\nA.K.,angelakiriga@gmail.com,Y",
            'mod_nominees'           => '1',
            'mod_register'           => '1',
            'controller_adult_eligibility' => '1',
            'mod_safeguards'         => '1',
            'mod_practice'           => '1',
            'positions'              => [
                [
                    'title' => 'Chairperson',
                    'seats' => '1',
                    'min'   => '1',
                    'max'   => '1',
                    'candidates' => [
                        ['name' => 'Jane Original', 'manifesto' => 'Initial bio'],
                        ['name' => 'Mary Second', 'manifesto' => 'Second bio'],
                    ],
                ],
            ],
        ], $adminC);
        assert_ok($createRes['status'] === 303 && $createRes['location'] === '/setup', 'Instantiated AGAA test portal in Review Mode');

        // Review Mode banner visible on public portal
        $pub = [];
        $portalPage = http_req('GET', "{$baseUrl}/agaa-http-test/", [], $pub);
        assert_ok($portalPage['status'] === 200 && str_contains($portalPage['body'], 'Review Mode'), 'Portal renders Review Mode banner before finalization');

        // Sign in as RO on /agaa-http-test/results
        $roC = [];
        $roGet = http_req('GET', "{$baseUrl}/agaa-http-test/results", [], $roC);
        $roLoginCsrf = extract_input($roGet['body'], 'login_csrf_token');
        $roLogin = http_req('POST', "{$baseUrl}/agaa-http-test/results", [
            'login_csrf_token' => $roLoginCsrf,
            'pin'              => 'AGAA-RO-2027',
        ], $roC);
        assert_ok($roLogin['status'] === 200 && str_contains($roLogin['body'], 'Portal in Review Mode'), 'RO dashboard shows Review Mode Console');
        $roCsrf = extract_input($roLogin['body'], 'csrf_token');

        // Add E.G,egmgem@gmail.com,Y via RO console
        $addRes = http_req('POST', "{$baseUrl}/agaa-http-test/results", [
            'csrf_token'     => $roCsrf,
            'action'         => 'add_voters',
            'voter_csv_text' => 'E.G,egmgem@gmail.com,Y',
        ], $roC);
        assert_ok($addRes['status'] === 303, 'RO add_voters succeeded with 303');
        $roAfterAdd = http_req('GET', "{$baseUrl}/agaa-http-test/results", [], $roC);
        assert_ok(str_contains($roAfterAdd['body'], 'egmgem@gmail.com') && str_contains($roAfterAdd['body'], 'E.G'), 'E.G appears in RO roster and Email Dispatch console');

        // Verify Dispatch CSV includes E.G with an AGAA- access code
        $csvRes = http_req('GET', "{$baseUrl}/agaa-http-test/results?export=dispatch", [], $roC);
        assert_ok($csvRes['status'] === 200 && str_contains($csvRes['body'], 'egmgem@gmail.com') && str_contains($csvRes['body'], 'AGAA-'), 'Dispatch CSV includes newly added voter and deterministic code');

        // Update candidate name via RO console
        $candRes = http_req('POST', "{$baseUrl}/agaa-http-test/results", [
            'csrf_token' => $roCsrf,
            'action'     => 'update_candidates',
            'positions'  => [
                [
                    'id'    => 'chairperson',
                    'title' => 'Executive Chairperson',
                    'seats' => '1',
                    'min'   => '1',
                    'max'   => '1',
                    'candidates' => [
                        ['id' => 'c1', 'name' => 'Jane Updated', 'subtitle' => 'Updated Subtitle', 'manifesto' => 'Updated bio'],
                        ['id' => 'c2', 'name' => 'Mary Second', 'manifesto' => 'Second bio'],
                    ],
                ],
            ],
        ], $roC);
        assert_ok($candRes['status'] === 303, 'RO update_candidates succeeded');
        $nominees = http_req('GET', "{$baseUrl}/agaa-http-test/nominees", [], $pub);
        assert_ok(str_contains($nominees['body'], 'Jane Updated') && str_contains($nominees['body'], 'Executive Chairperson'), 'Updated candidate and position title reflected on /nominees');

        // Confirm Design & Finalize Portal
        $finRes = http_req('POST', "{$baseUrl}/agaa-http-test/results", [
            'csrf_token'      => $roCsrf,
            'action'          => 'finalize_design',
            'reset_test_data' => '1',
        ], $roC);
        assert_ok($finRes['status'] === 303, 'RO finalize_design succeeded');
        $roLocked = http_req('GET', "{$baseUrl}/agaa-http-test/results", [], $roC);
        assert_ok(str_contains($roLocked['body'], 'Portal Design Confirmed') && !str_contains($roLocked['body'], 'Quick add voter:'), 'Finalized RO dashboard locks and hides edit forms');

        // Attempt to add another voter after finalization -> blocked!
        $blockedAdd = http_req('POST', "{$baseUrl}/agaa-http-test/results", [
            'csrf_token'     => $roCsrf,
            'action'         => 'add_voters',
            'voter_csv_text' => 'Sneaky Voter,sneaky@example.org,Y',
        ], $roC);
        assert_ok($blockedAdd['status'] === 303, 'Post-finalization add_voters redirects with lock error');
        $roErr = http_req('GET', "{$baseUrl}/agaa-http-test/results", [], $roC);
        assert_ok(str_contains($roErr['body'], 'baked in stone') && !str_contains($roErr['body'], 'sneaky@example.org'), 'Finalized portal strictly blocks post-lock voter additions');
    });

    // 12. Integrated Nominations HTTP workflow, Committee-only RBAC, RO button isolation & folder ZIP auto-population
    http_test('Integrated Nominations HTTP workflow, Committee-only RBAC, RO button isolation & ZIP auto-population', function () use ($baseUrl, $adminPass) {
        $adminC = [];
        $sGet = http_req('GET', "{$baseUrl}/setup", [], $adminC);
        $sLoginCsrf = extract_input($sGet['body'], 'login_csrf_token');
        http_req('POST', "{$baseUrl}/setup", [
            'login_csrf_token'  => $sLoginCsrf,
            'auth_action'       => 'super_admin_login',
            'platform_password' => $adminPass,
        ], $adminC);
        $setupPage = http_req('GET', "{$baseUrl}/setup", [], $adminC);
        $setupCsrf = extract_input($setupPage['body'], 'csrf_token');

        $futureOpen = date('Y-m-d\TH:i', time() + 86400 * 10);
        $createRes = http_req('POST', "{$baseUrl}/setup", [
            'csrf_token'             => $setupCsrf,
            'setup_action'           => 'instantiate_tenant',
            'election_mode'          => 'standalone',
            'org_name'               => 'AGAA Nominations Test',
            'tenant_slug'            => 'agaa-nom-http',
            'short_code'             => 'AGAN',
            'election_title'         => '2027 Council Elections',
            'polls_open_at'          => $futureOpen,
            'tally_reveal_delay_min' => '0',
            'quorum_preset'          => 'none',
            'registrar_pin'          => 'NOM-COMM-2027',
            'initial_billing_status' => 'active',
            'voter_csv_text'         => "Jane Wanjiku,jane@agan.org,Y\nPeter Otieno,peter@agan.org,Y\nMary Njeri,mary@agan.org,Y",
            'mod_nominees'           => '1',
            'mod_nominations'        => '1',
            'mod_register'           => '1',
            'controller_adult_eligibility' => '1',
            'mod_safeguards'         => '1',
            'mod_practice'           => '1',
            'positions'              => [
                [
                    'title' => 'Chairperson', 'seats' => '1', 'min' => '1', 'max' => '1',
                    'candidates' => [['name' => 'Initial Placeholder']],
                ],
                [
                    'title' => 'Executive Committee', 'seats' => '2', 'min' => '1', 'max' => '2',
                    'candidates' => [['name' => 'Initial Exec 1'], ['name' => 'Initial Exec 2']],
                ],
            ],
        ], $adminC);
        assert_ok($createRes['status'] === 303, 'Created agaa-nom-http tenant with nominations enabled');

        // 12a. Regular member pages must NOT expose Returning Officer button, and show smart Admin link -> /<slug>/nominations (and /admin on Demo)
        $pub = [];
        $demoRootHtml = http_req('GET', "{$baseUrl}/", [], $pub);
        assert_ok($demoRootHtml['status'] === 200 && str_contains($demoRootHtml['body'], 'href="/admin" class="ro-badge-btn admin-header-btn"'), 'Demo root header displays smart Admin link -> /admin');
        $portalHtml = http_req('GET', "{$baseUrl}/agaa-nom-http/", [], $pub);
        assert_ok($portalHtml['status'] === 200 && !str_contains($portalHtml['body'], 'ro-trigger-btn') && str_contains($portalHtml['body'], 'href="/agaa-nom-http/nominations" class="ro-badge-btn admin-header-btn"'), 'Regular member ballot portal hides Returning Officer button and links Admin -> /<slug>/nominations');
        $nomFormGate = http_req('GET', "{$baseUrl}/agaa-nom-http/nominate", [], $pub);
        assert_ok($nomFormGate['status'] === 200 && !str_contains($nomFormGate['body'], 'ro-trigger-btn') && !str_contains($nomFormGate['body'], 'Electoral Committee View'), 'Member nomination form hides Returning Officer & Committee buttons');

        // 12b. Committee console (/nominations) strictly gated from anonymous visitors
        $unauthComm = http_req('GET', "{$baseUrl}/agaa-nom-http/nominations", [], $pub);
        assert_ok($unauthComm['status'] === 200 && str_contains($unauthComm['body'], 'Electoral Committee Sign-In') && !str_contains($unauthComm['body'], 'id="nominations-register"') && !str_contains($unauthComm['body'], 'Jane Wanjiku'), 'Anonymous visitor sees Committee Sign-In wall only');
        $unauthCsv = http_req('GET', "{$baseUrl}/agaa-nom-http/nominations?export=accepted_csv", [], $pub);
        assert_ok($unauthCsv['status'] === 403, 'Anonymous accepted nominees CSV export blocked with 403');

        // 12c. Email-only nomination impersonation MUST fail; Personal Access Code succeeds
        $memC = [];
        $nf1 = http_req('GET', "{$baseUrl}/agaa-nom-http/nominate", [], $memC);
        $nfCsrf = extract_input($nf1['body'], 'csrf_token');
        $emailTry = http_req('POST', "{$baseUrl}/agaa-nom-http/nominate", [
            'csrf_token'        => $nfCsrf,
            'nom_action'        => 'verify_nominator',
            'member_credential' => 'mary@agan.org',
        ], $memC);
        $afterEmailTry = http_req('GET', "{$baseUrl}/agaa-nom-http/nominate", [], $memC);
        assert_ok(str_contains($afterEmailTry['body'], 'Email addresses alone are not accepted'), 'Unauthenticated email-only nominator login rejected');

        // Extract Mary's personal access code from admin dispatch CSV
        $aganCsv = http_req('GET', "{$baseUrl}/setup?download=dispatch_csv&slug=agaa-nom-http", [], $adminC);
        assert_ok(preg_match('/Mary Njeri[^\n]*?(AGAN-[A-Z0-9]{4,6}-[A-Z0-9]{4,6})/', $aganCsv['body'], $mMaryCode) === 1, 'Extracted Mary Njeri personal access code');
        $nfCsrfRetry = extract_input($afterEmailTry['body'], 'csrf_token');
        $verRes = http_req('POST', "{$baseUrl}/agaa-nom-http/nominate", [
            'csrf_token'        => $nfCsrfRetry,
            'nom_action'        => 'verify_nominator',
            'member_credential' => $mMaryCode[1],
        ], $memC);
        assert_ok($verRes['status'] === 303, 'Good-standing member verified by Personal Access Code');
        $nf2 = http_req('GET', "{$baseUrl}/agaa-nom-http/nominate", [], $memC);
        assert_ok(str_contains($nf2['body'], 'Jane Wanjiku') && str_contains($nf2['body'], 'Peter Otieno') && str_contains($nf2['body'], 'Chairperson') && str_contains($nf2['body'], 'Executive Committee'), 'Nomination form lists Chair -> Exec Comm and good-standing members');
        $nfCsrf2 = extract_input($nf2['body'], 'csrf_token');

        // Extract Jane and Peter voter IDs from the <option> tags
        assert_ok(preg_match('/<option value="(\d+)"[^>]*>Jane Wanjiku/', $nf2['body'], $mJane) === 1, 'Jane Wanjiku option present');
        assert_ok(preg_match('/<option value="(\d+)"[^>]*>Peter Otieno/', $nf2['body'], $mPeter) === 1, 'Peter Otieno option present');
        $janeId = $mJane[1];
        $peterId = $mPeter[1];

        $subRes = http_req('POST', "{$baseUrl}/agaa-nom-http/nominate", [
            'csrf_token'  => $nfCsrf2,
            'nom_action'  => 'submit_nomination',
            'nominations' => [
                'chairperson'         => [$janeId],
                'executive_committee' => [$peterId],
            ],
        ], $memC);
        assert_ok($subRes['status'] === 303, 'Online nomination form submitted cleanly');

        // 12d. Electoral Committee signs into /nominations -> sees Returning Officer button + Confidential Register
        $commC = [];
        $cGet = http_req('GET', "{$baseUrl}/agaa-nom-http/nominations", [], $commC);
        $cLoginCsrf = extract_input($cGet['body'], 'login_csrf_token');
        $cAuth = http_req('POST', "{$baseUrl}/agaa-nom-http/nominations", [
            'login_csrf_token' => $cLoginCsrf,
            'pin'              => 'NOM-COMM-2027',
        ], $commC);
        assert_ok($cAuth['status'] === 303, 'Electoral Committee signed in');
        $cDash = http_req('GET', "{$baseUrl}/agaa-nom-http/nominations", [], $commC);
        assert_ok(str_contains($cDash['body'], 'Returning Officer Dashboard') && str_contains($cDash['body'], 'ro-trigger-btn'), 'Committee Console displays Returning Officer button');
        assert_ok(str_contains($cDash['body'], 'Jane Wanjiku') && str_contains($cDash['body'], 'Peter Otieno'), 'Submitted nominations appear in Committee Register');
        $cCsrf = extract_input($cDash['body'], 'csrf_token');

        // Mark Jane Accepted and Peter Declined
        $accRes = http_req('POST', "{$baseUrl}/agaa-nom-http/nominations", [
            'csrf_token'       => $cCsrf,
            'committee_action' => 'set_decision',
            'position_id'      => 'chairperson',
            'nominee_voter_id' => $janeId,
            'decision_status'  => 'accepted',
        ], $commC, ['X-Requested-With: XMLHttpRequest', 'Accept: application/json']);
        assert_ok($accRes['status'] === 200 && str_contains($accRes['body'], '"ok":true'), 'Committee marked Jane Wanjiku Accepted via AJAX');

        http_req('POST', "{$baseUrl}/agaa-nom-http/nominations", [
            'csrf_token'       => $cCsrf,
            'committee_action' => 'set_decision',
            'position_id'      => 'executive_committee',
            'nominee_voter_id' => $peterId,
            'decision_status'  => 'declined',
        ], $commC, ['X-Requested-With: XMLHttpRequest', 'Accept: application/json']);

        // Upload a ZIP bundle with Jane's passport photo & goals write-up
        $tinyPng = base64_decode('iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mP8z8BQDwAEhQGAhKmMIQAAAABJRU5ErkJggg==');
        $tmpZip = sys_get_temp_dir() . '/http_nom_bundle_' . bin2hex(random_bytes(4)) . '.zip';
        $zip = new ZipArchive();
        $zip->open($tmpZip, ZipArchive::CREATE | ZipArchive::OVERWRITE);
        $zip->addFromString('AGAA_Nominees/Jane_Wanjiku.png', (string)$tinyPng);
        $zip->addFromString('AGAA_Nominees/Jane_Wanjiku.txt', "Build an accountable alumni endowment fund.");
        $zip->close();
        $zipBytes = (string)file_get_contents($tmpZip);
        @unlink($tmpZip);

        $upRes = http_multipart_post(
            "{$baseUrl}/agaa-nom-http/nominations",
            [
                'csrf_token'       => $cCsrf,
                'committee_action' => 'upload_nominee_folder',
            ],
            [
                'nominee_bundle_zip' => [
                    'filename'     => 'AGAA_Nominees.zip',
                    'content_type' => 'application/zip',
                    'content'      => $zipBytes,
                ],
            ],
            $commC
        );
        assert_ok($upRes['status'] === 303, 'Committee uploaded nominees ZIP folder cleanly');

        // Press Submit to process online nominations + uploaded folder -> auto-populate /nominees
        $popRes = http_req('POST', "{$baseUrl}/agaa-nom-http/nominations", [
            'csrf_token'       => $cCsrf,
            'committee_action' => 'submit_populate_nominees',
        ], $commC);
        assert_ok($popRes['status'] === 303, 'Committee submitted & auto-populated official nominees');

        $nomineesPage = http_req('GET', "{$baseUrl}/agaa-nom-http/nominees", [], $pub);
        assert_ok(
            $nomineesPage['status'] === 200
            && str_contains($nomineesPage['body'], 'Jane Wanjiku')
            && str_contains($nomineesPage['body'], 'Build an accountable alumni endowment fund.')
            && !str_contains($nomineesPage['body'], 'Peter Otieno')
            && str_contains($nomineesPage['body'], '/agaa-nom-http/media/nom_'),
            '/nominees auto-populated with accepted Jane Wanjiku, her passport photo & goals write-up (declined Peter excluded)'
        );
    });

    // 13. RO Winners' Dashboard, Full Written Report Page, Native PDF Download & Member Publishing Gate
    http_test('RO Winners Dashboard, full written report page, PDF download & member publishing gate', function () use ($baseUrl) {
        // Ensure Demo is reset and sign in as RO
        $roC = [];
        $rGet = http_req('GET', "{$baseUrl}/results", [], $roC);
        $rLoginCsrf = extract_input($rGet['body'], 'login_csrf_token');
        $rDash = http_req('POST', "{$baseUrl}/results", [
            'login_csrf_token' => $rLoginCsrf,
            'pin'              => '246810',
        ], $roC);
        $rCsrf = extract_input($rDash['body'], 'csrf_token');
        http_req('POST', "{$baseUrl}/results", ['csrf_token' => $rCsrf, 'action' => 'reset_election'], $roC);

        // 13a. While polls are open, /report and /report?download=pdf strictly return 403 (even for RO)
        $sealedHtml = http_req('GET', "{$baseUrl}/report", [], $roC);
        assert_ok($sealedHtml['status'] === 403 && str_contains($sealedHtml['body'], 'Sealed'), '/report returns 403 while polls are open');
        $sealedPdf = http_req('GET', "{$baseUrl}/report?download=pdf", [], $roC);
        assert_ok($sealedPdf['status'] === 403, '/report?download=pdf returns 403 while polls are open');

        // Cast 2 votes on Demo via POST so there is a clear winner
        foreach (['DEMO-VOTR-0006', 'DEMO-VOTR-0007'] as $tok) {
            $vc = [];
            $entry = http_req('GET', "{$baseUrl}/", [], $vc);
            $eCsrf = extract_input($entry['body'], 'csrf_token');
            $ballotPage = http_req('POST', "{$baseUrl}/", ['csrf_token' => $eCsrf, 'token' => $tok], $vc);
            $vCsrf = extract_input($ballotPage['body'], 'csrf_token');
            http_req('POST', "{$baseUrl}/submit", [
                'csrf_token'       => $vCsrf,
                'ballot_type'      => 'primary',
                'selections'       => [
                    'chairperson'       => ['Aaron Brady'],
                    'general_committee' => ['Diego Haaland', 'Rodman Jordan', 'Sophia Perez'],
                ],
                'ballot_form_tail' => '1',
            ], $vc);
        }

        // 13b. RO closes polls -> Winners' Dashboard renders on /results
        $closeRes = http_req('POST', "{$baseUrl}/results", ['csrf_token' => $rCsrf, 'action' => 'close_polls'], $roC);
        assert_ok($closeRes['status'] === 303, 'RO closed Demo polls');
        $afterClose = http_req('GET', "{$baseUrl}/results", [], $roC);
        assert_ok(str_contains($afterClose['body'], 'id="ro-winners-dashboard"') && str_contains($afterClose['body'], 'Aaron Brady') && str_contains($afterClose['body'], 'Download Report PDF'), 'RO dashboard renders Winners Dashboard with report & PDF links');

        // 13c. Before RO clicks Publish, public members still get 403 on /report
        $pub = [];
        $pubUnpub = http_req('GET', "{$baseUrl}/report", [], $pub);
        assert_ok($pubUnpub['status'] === 403, 'Unpublished report remains 403 for public visitors');
        $pubUnpubPdf = http_req('GET', "{$baseUrl}/report?download=pdf", [], $pub);
        assert_ok($pubUnpubPdf['status'] === 403, 'Unpublished PDF remains 403 for public visitors');

        // 13d. Authenticated RO accesses /report HTML and downloads binary PDF
        $roReport = http_req('GET', "{$baseUrl}/report", [], $roC);
        assert_ok(
            $roReport['status'] === 200
            && str_contains($roReport['body'], 'id="winners-dashboard"')
            && str_contains($roReport['body'], 'Executive Written Report')
            && str_contains($roReport['body'], 'Full Results Breakdown')
            && str_contains($roReport['body'], 'Aaron Brady')
            && str_contains($roReport['body'], 'Halima Duchamps'),
            'RO views full written report page including Winners Dashboard and all candidates'
        );

        $roPdf = http_req('GET', "{$baseUrl}/report?download=pdf", [], $roC);
        assert_ok($roPdf['status'] === 200 && str_starts_with($roPdf['body'], '%PDF-1.4') && str_contains($roPdf['body'], 'Aaron Brady'), 'RO downloads valid binary PDF report');
        assert_ok(stripos(implode("\n", $roPdf['headers']), 'Content-Type: application/pdf') !== false, 'Report PDF served as application/pdf');

        // 13e. RO publishes results -> public member can view /report, download PDF & sees link on closed portal
        $pubRes = http_req('POST', "{$baseUrl}/results", [
            'csrf_token'    => $rCsrf,
            'action'        => 'publish_results',
            'publish_state' => '1',
        ], $roC);
        assert_ok($pubRes['status'] === 303, 'RO published results to members');

        $memberReport = http_req('GET', "{$baseUrl}/report", [], $pub);
        assert_ok($memberReport['status'] === 200 && str_contains($memberReport['body'], 'Published to Members') && !str_contains($memberReport['body'], 'ro-trigger-btn'), 'Public member views published report cleanly without RO header button');
        $memberPdf = http_req('GET', "{$baseUrl}/report?download=pdf", [], $pub);
        assert_ok($memberPdf['status'] === 200 && str_starts_with($memberPdf['body'], '%PDF-1.4'), 'Public member downloads published PDF report');
        $closedPortal = http_req('GET', "{$baseUrl}/", [], $pub);
        assert_ok($closedPortal['status'] === 200 && str_contains($closedPortal['body'], 'View Official Winners'), 'Closed voter portal shows direct link to published Winners & Report');

        // Clean up Demo back to open state
        http_req('POST', "{$baseUrl}/results", ['csrf_token' => $rCsrf, 'action' => 'reset_election'], $roC);
    });

    // 14. Purge clears stale Live Election Ready banner, failed recreate leaves no stale banner/orphans, and Adjust Freeze recovers early deadline (Issue #60)
    http_test('Purge clears stale ready banner, failed recreate stays clean, and Super-Admin Adjust Freeze unlocks early deadline', function () use ($baseUrl, $adminPass, $tmpBase) {
        $adminC = [];
        $sGet = http_req('GET', "{$baseUrl}/setup", [], $adminC);
        $sLoginCsrf = extract_input($sGet['body'], 'login_csrf_token');
        http_req('POST', "{$baseUrl}/setup", [
            'login_csrf_token'  => $sLoginCsrf,
            'auth_action'       => 'super_admin_login',
            'platform_password' => $adminPass,
        ], $adminC);
        $setupPage = http_req('GET', "{$baseUrl}/setup", [], $adminC);
        $setupCsrf = extract_input($setupPage['body'], 'csrf_token');

        $futureOpen = date('Y-m-d\TH:i', time() + 86400 * 7);
        $pastFreeze = date('Y-m-d\TH:i', time() - 3600);
        $invalidLaterFreeze = date('Y-m-d\TH:i', time() + 86400 * 14);
        $validNewFreeze = date('Y-m-d\TH:i', time() + 86400 * 3);

        // 14a. Create tenant cleanly -> Live Election Ready banner renders
        $createRes = http_req('POST', "{$baseUrl}/setup", [
            'csrf_token'             => $setupCsrf,
            'setup_action'           => 'instantiate_tenant',
            'election_mode'          => 'standalone',
            'org_name'               => 'AGAA Repro Test',
            'tenant_slug'            => 'agaa-repro',
            'short_code'             => 'AGAR',
            'election_title'         => 'AGAA 2027 Repro',
            'polls_open_at'          => $futureOpen,
            'edit_deadline_at'       => $pastFreeze,
            'tally_reveal_delay_min' => '0',
            'quorum_preset'          => 'none',
            'registrar_pin'          => 'AGAR-RO-2027',
            'initial_billing_status' => 'active',
            'voter_csv_text'         => "Alice One,alice@agar.org,Y\nBob Two,bob@agar.org,Y",
            'positions'              => [
                ['title' => 'Chairperson', 'seats' => '1', 'min' => '1', 'max' => '1'],
            ],
        ], $adminC);
        assert_ok($createRes['status'] === 303 && $createRes['location'] === '/setup', 'Created /agaa-repro/ successfully');

        $afterCreate = http_req('GET', "{$baseUrl}/setup", [], $adminC);
        assert_ok(str_contains($afterCreate['body'], 'Live Election Ready') && str_contains($afterCreate['body'], '/agaa-repro/'), 'Setup displays Live Election Ready banner right after creation');
        assert_ok(str_contains($afterCreate['body'], 'Adjust Freeze'), 'Setup shows Adjust Freeze button for early-frozen unfinalized tenant');

        // 14b. Purge tenant via /setup -> stale green banner is gone & portal 404s
        $setupInst = extract_purge_instance_id($afterCreate['body'], 'agaa-repro');
        assert_ok($setupInst !== '', 'Setup purge button embeds non-empty data-purge-instance-id for agaa-repro');
        $purgeRes = http_req('POST', "{$baseUrl}/setup", [
            'csrf_token'           => $setupCsrf,
            'setup_action'         => 'purge_tenant',
            'slug'                 => 'agaa-repro',
            'expected_instance_id' => $setupInst,
            'confirm_org_name'     => 'AGAA Repro Test',
        ], $adminC);
        assert_ok($purgeRes['status'] === 303, 'Purge tenant returned 303');

        $afterPurge = http_req('GET', "{$baseUrl}/setup", [], $adminC);
        assert_ok(!str_contains($afterPurge['body'], 'Live Election Ready'), 'Stale Live Election Ready banner is cleared after purge');
        $portal404 = http_req('GET', "{$baseUrl}/agaa-repro/", [], $adminC);
        assert_ok($portal404['status'] === 404, 'Purged portal returns 404');

        // 14c. Attempt failed recreation with edit_deadline_at > polls_open_at -> clear error, NO stale banner, NO orphan dir
        $failRecreate = http_req('POST', "{$baseUrl}/setup", [
            'csrf_token'             => $setupCsrf,
            'setup_action'           => 'instantiate_tenant',
            'election_mode'          => 'standalone',
            'org_name'               => 'AGAA Repro Test',
            'tenant_slug'            => 'agaa-repro',
            'short_code'             => 'AGAR',
            'election_title'         => 'AGAA 2027 Repro',
            'polls_open_at'          => $futureOpen,
            'edit_deadline_at'       => $invalidLaterFreeze,
            'tally_reveal_delay_min' => '0',
            'quorum_preset'          => 'none',
            'registrar_pin'          => 'AGAR-RO-2027',
            'initial_billing_status' => 'active',
            'voter_csv_text'         => "Alice One,alice@agar.org,Y\nBob Two,bob@agar.org,Y",
            'positions'              => [
                ['title' => 'Chairperson', 'seats' => '1', 'min' => '1', 'max' => '1'],
            ],
        ], $adminC);
        assert_ok($failRecreate['status'] === 303 && $failRecreate['location'] === '/setup', 'Failed recreation redirects via PRG back to /setup');
        $afterFail = http_req('GET', "{$baseUrl}/setup", [], $adminC);
        assert_ok(
            $afterFail['status'] === 200
            && stripos($afterFail['body'], 'cannot be later than the scheduled polls opening time') !== false
            && !str_contains($afterFail['body'], 'Live Election Ready'),
            'Failed recreation shows clear deadline error without any stale Live Election Ready banner'
        );
        assert_ok(!is_dir("{$tmpBase}/tenants/agaa-repro"), 'Failed recreation leaves no orphan tenant directory on disk');

        // 14d. Recreate with early past freeze deadline -> unlock via Super-Admin Adjust Freeze on /admin
        $recreate2 = http_req('POST', "{$baseUrl}/setup", [
            'csrf_token'             => $setupCsrf,
            'setup_action'           => 'instantiate_tenant',
            'election_mode'          => 'standalone',
            'org_name'               => 'AGAA Repro Test',
            'tenant_slug'            => 'agaa-repro',
            'short_code'             => 'AGAR',
            'election_title'         => 'AGAA 2027 Repro',
            'polls_open_at'          => $futureOpen,
            'edit_deadline_at'       => $pastFreeze,
            'tally_reveal_delay_min' => '0',
            'quorum_preset'          => 'none',
            'registrar_pin'          => 'AGAR-RO-2027',
            'initial_billing_status' => 'active',
            'voter_csv_text'         => "Alice One,alice@agar.org,Y\nBob Two,bob@agar.org,Y",
            'positions'              => [
                ['title' => 'Chairperson', 'seats' => '1', 'min' => '1', 'max' => '1'],
            ],
        ], $adminC);
        assert_ok($recreate2['status'] === 303, 'Recreated /agaa-repro/ cleanly');

        $adminPage = http_req('GET', "{$baseUrl}/admin", [], $adminC);
        assert_ok(str_contains($adminPage['body'], 'Adjust Freeze'), '/admin shows Adjust Freeze recovery control for early-frozen tenant');
        $adminCsrf = extract_input($adminPage['body'], 'csrf_token');

        $adjRes = http_req('POST', "{$baseUrl}/admin", [
            'csrf_token'       => $adminCsrf,
            'admin_action'     => 'adjust_deadline',
            'slug'             => 'agaa-repro',
            'edit_deadline_at' => $validNewFreeze,
        ], $adminC);
        assert_ok($adjRes['status'] === 303, 'Super-Admin adjust_deadline returned 303');

        $adminAfter = http_req('GET', "{$baseUrl}/admin", [], $adminC);
        assert_ok(
            str_contains($adminAfter['body'], 'Review Mode edits are now unlocked')
            && str_contains($adminAfter['body'], 'voter-drawer-agaa-repro'),
            'Super-Admin Adjust Freeze unlocked Review Mode and restored + Add Voters drawer'
        );

        // 14e. Purge via /admin also clears /setup cached banner (binding real expected_instance_id & exact org name)
        $reproInst = extract_purge_instance_id($adminAfter['body'], 'agaa-repro');
        assert_ok($reproInst !== '', 'Admin purge button renders non-empty data-purge-instance-id for agaa-repro');
        http_req('POST', "{$baseUrl}/admin", [
            'csrf_token'           => $adminCsrf,
            'admin_action'         => 'purge_tenant',
            'slug'                 => 'agaa-repro',
            'expected_instance_id' => $reproInst,
            'confirm_org_name'     => 'AGAA Repro Test',
        ], $adminC);
        $setupFinal = http_req('GET', "{$baseUrl}/setup", [], $adminC);
        assert_ok(!str_contains($setupFinal['body'], 'Live Election Ready'), 'Purging via /admin also clears stale /setup banner');
    });

    // =========================================================================
    // HTTP TEST 15: Testing-Period Full Nominations Reset (Auth, CSRF, Media, Lock)
    // =========================================================================
    http_test('Testing-Period Nominations Reset via Committee & RO Consoles + Finalization Lock', function () use ($baseUrl, $adminPass) {
        $adminC = [];
        $commC = [];
        $anonC = [];

        $sGet = http_req('GET', "{$baseUrl}/setup", [], $adminC);
        $sLoginCsrf = extract_input($sGet['body'], 'login_csrf_token');
        http_req('POST', "{$baseUrl}/setup", [
            'login_csrf_token'  => $sLoginCsrf,
            'auth_action'       => 'super_admin_login',
            'platform_password' => $adminPass,
        ], $adminC);

        $setupGet = http_req('GET', "{$baseUrl}/setup", [], $adminC);
        $setupCsrf = extract_input($setupGet['body'], 'csrf_token');
        $futureOpen = date('Y-m-d\TH:i', time() + 86400 * 14);
        $futureFreeze = date('Y-m-d\TH:i', time() + 86400 * 7);

        $inst = http_req('POST', "{$baseUrl}/setup", [
            'csrf_token'             => $setupCsrf,
            'setup_action'           => 'instantiate_tenant',
            'election_mode'          => 'standalone',
            'org_name'               => 'HTTP Nom Reset Org',
            'tenant_slug'            => 'http-nom-reset',
            'short_code'             => 'HNRS',
            'election_title'         => 'HNRS 2027',
            'polls_open_at'          => $futureOpen,
            'edit_deadline_at'       => $futureFreeze,
            'tally_reveal_delay_min' => '0',
            'quorum_preset'          => 'none',
            'registrar_pin'          => 'HNRS-RO-2027',
            'initial_billing_status' => 'active',
            'voter_csv_text'         => "Alice One,alice@hnrs.org,Y\nBob Two,bob@hnrs.org,Y",
            'mod_nominees'           => '1',
            'mod_nominations'        => '1',
            'positions'              => [
                ['title' => 'Chairperson', 'seats' => '1', 'min' => '1', 'max' => '1'],
            ],
        ], $adminC);
        assert_ok($inst['status'] === 303, 'Instantiated /http-nom-reset/ cleanly');

        // Sign into Electoral Committee Console
        $commLoginGet = http_req('GET', "{$baseUrl}/http-nom-reset/nominations", [], $commC);
        $commLoginCsrf = extract_input($commLoginGet['body'], 'login_csrf_token');
        $commLoginPost = http_req('POST', "{$baseUrl}/http-nom-reset/nominations", [
            'login_csrf_token' => $commLoginCsrf,
            'pin'              => 'HNRS-RO-2027',
        ], $commC);
        assert_ok($commLoginPost['status'] === 303, 'Committee PIN sign-in succeeded');

        $commPage = http_req('GET', "{$baseUrl}/http-nom-reset/nominations", [], $commC);
        assert_ok(str_contains($commPage['body'], 'Reset All Nominations'), 'Committee console displays Reset All Nominations during testing period');
        $roCsrf = extract_input($commPage['body'], 'csrf_token');

        // Add floor nomination, accept, add manual bio + photo, and submit/populate
        assert_ok(preg_match('/<option value="(\d+)">Alice One<\/option>/', $commPage['body'], $mAlice) === 1, 'Found Alice voter ID');
        $aliceId = $mAlice[1];

        http_req('POST', "{$baseUrl}/http-nom-reset/nominations", [
            'csrf_token'       => $roCsrf,
            'committee_action' => 'add_committee_nomination',
            'position_id'      => 'chairperson',
            'nominee_voter_id' => $aliceId,
        ], $commC);
        http_req('POST', "{$baseUrl}/http-nom-reset/nominations", [
            'csrf_token'       => $roCsrf,
            'committee_action' => 'set_decision',
            'position_id'      => 'chairperson',
            'nominee_voter_id' => $aliceId,
            'decision_status'  => 'accepted',
        ], $commC);

        $tinyPng = (string)base64_decode('iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mNk+M9QDwADhgGAWjR9awAAAABJRU5ErkJggg==');
        $upManual = http_multipart_post(
            "{$baseUrl}/http-nom-reset/nominations",
            [
                'csrf_token'       => $roCsrf,
                'committee_action' => 'update_nominee_manual',
                'position_id'      => 'chairperson',
                'nominee_voter_id' => $aliceId,
                'writeup_text'     => 'Alice vision statement for HTTP reset test.',
            ],
            [
                'nominee_photo' => [
                    'filename'     => 'alice.png',
                    'content_type' => 'image/png',
                    'content'      => $tinyPng,
                ],
            ],
            $commC
        );
        assert_ok($upManual['status'] === 303, 'Manual nominee photo & bio uploaded cleanly');

        http_req('POST', "{$baseUrl}/http-nom-reset/nominations", [
            'csrf_token'       => $roCsrf,
            'committee_action' => 'submit_populate_nominees',
        ], $commC);

        $nomineesBefore = http_req('GET', "{$baseUrl}/http-nom-reset/nominees", [], $anonC);
        assert_ok(
            str_contains($nomineesBefore['body'], 'Alice One')
            && str_contains($nomineesBefore['body'], 'Alice vision statement for HTTP reset test.'),
            '/nominees displays populated candidate and bio before reset'
        );
        assert_ok(preg_match('#src="(/http-nom-reset/media/nom_[^"]+)"#', $nomineesBefore['body'], $mPhoto) === 1, 'Captured nominee uploaded photo URL');
        $photoUrl = $mPhoto[1];
        $photoCheckBefore = http_req('GET', "{$baseUrl}{$photoUrl}", [], $anonC);
        assert_ok($photoCheckBefore['status'] === 200, 'Uploaded nominee photo serves HTTP 200 before reset');

        // Unauthenticated POST attempting reset_nominations must NOT reset anything
        http_req('POST', "{$baseUrl}/http-nom-reset/nominations", [
            'csrf_token'       => $roCsrf,
            'committee_action' => 'reset_nominations',
        ], $anonC);
        $stillPop = http_req('GET', "{$baseUrl}/http-nom-reset/nominees", [], $anonC);
        assert_ok(str_contains($stillPop['body'], 'Alice One'), 'Unauthenticated reset_nominations POST cannot clear nominees');

        // Authenticated Committee Reset All Nominations clears everything
        $resetPost = http_req('POST', "{$baseUrl}/http-nom-reset/nominations", [
            'csrf_token'       => $roCsrf,
            'committee_action' => 'reset_nominations',
        ], $commC);
        assert_ok($resetPost['status'] === 303, 'Authenticated reset_nominations redirects cleanly');

        $commAfter = http_req('GET', "{$baseUrl}/http-nom-reset/nominations", [], $commC);
        assert_ok(str_contains($commAfter['body'], 'All nominations reset cleanly'), 'Committee console displays nominations reset confirmation flash');
        $nomineesAfter = http_req('GET', "{$baseUrl}/http-nom-reset/nominees", [], $anonC);
        assert_ok(
            !str_contains($nomineesAfter['body'], 'Alice One')
            && str_contains($nomineesAfter['body'], 'Nominations in Progress'),
            '/nominees returns to Nominations in Progress with candidate & bio removed'
        );
        $photoCheckAfter = http_req('GET', "{$baseUrl}{$photoUrl}", [], $anonC);
        assert_ok($photoCheckAfter['status'] === 404, 'Deleted nominee photo returns HTTP 404 after reset');

        // Re-populate, then verify RO Dashboard (/results) Reset Nominations also works
        http_req('POST', "{$baseUrl}/http-nom-reset/nominations", [
            'csrf_token'       => $roCsrf,
            'committee_action' => 'add_committee_nomination',
            'position_id'      => 'chairperson',
            'nominee_voter_id' => $aliceId,
        ], $commC);
        http_req('POST', "{$baseUrl}/http-nom-reset/nominations", [
            'csrf_token'       => $roCsrf,
            'committee_action' => 'set_decision',
            'position_id'      => 'chairperson',
            'nominee_voter_id' => $aliceId,
            'decision_status'  => 'accepted',
        ], $commC);
        http_req('POST', "{$baseUrl}/http-nom-reset/nominations", [
            'csrf_token'       => $roCsrf,
            'committee_action' => 'submit_populate_nominees',
        ], $commC);

        $roPage = http_req('GET', "{$baseUrl}/http-nom-reset/results", [], $commC);
        assert_ok(str_contains($roPage['body'], 'Reset Nominations'), 'RO Dashboard displays Reset Nominations button during testing period');
        $roResetPost = http_req('POST', "{$baseUrl}/http-nom-reset/results", [
            'csrf_token' => $roCsrf,
            'action'     => 'reset_nominations',
        ], $commC);
        assert_ok($roResetPost['status'] === 303, 'RO reset_nominations redirects cleanly');
        $nomineesAfterRo = http_req('GET', "{$baseUrl}/http-nom-reset/nominees", [], $anonC);
        assert_ok(!str_contains($nomineesAfterRo['body'], 'Alice One'), 'RO reset_nominations cleared populated candidates');

        // Re-populate and finalize portal -> Reset Nominations must be hidden & server-blocked
        http_req('POST', "{$baseUrl}/http-nom-reset/nominations", [
            'csrf_token'       => $roCsrf,
            'committee_action' => 'add_committee_nomination',
            'position_id'      => 'chairperson',
            'nominee_voter_id' => $aliceId,
        ], $commC);
        http_req('POST', "{$baseUrl}/http-nom-reset/nominations", [
            'csrf_token'       => $roCsrf,
            'committee_action' => 'set_decision',
            'position_id'      => 'chairperson',
            'nominee_voter_id' => $aliceId,
            'decision_status'  => 'accepted',
        ], $commC);
        http_req('POST', "{$baseUrl}/http-nom-reset/nominations", [
            'csrf_token'       => $roCsrf,
            'committee_action' => 'submit_populate_nominees',
        ], $commC);
        http_req('POST', "{$baseUrl}/http-nom-reset/results", [
            'csrf_token'      => $roCsrf,
            'action'          => 'finalize_design',
            'reset_test_data' => '1',
        ], $commC);

        $commLocked = http_req('GET', "{$baseUrl}/http-nom-reset/nominations", [], $commC);
        assert_ok(!str_contains($commLocked['body'], 'open-reset-nominations-modal-btn'), 'Reset All Nominations button hidden once portal is finalized');
        http_req('POST', "{$baseUrl}/http-nom-reset/nominations", [
            'csrf_token'       => $roCsrf,
            'committee_action' => 'reset_nominations',
        ], $commC);
        $commLockedErr = http_req('GET', "{$baseUrl}/http-nom-reset/nominations", [], $commC);
        assert_ok(str_contains($commLockedErr['body'], 'finalized'), 'Direct POST reset_nominations rejected after finalization');
        $nomineesFinal = http_req('GET', "{$baseUrl}/http-nom-reset/nominees", [], $anonC);
        assert_ok(str_contains($nomineesFinal['body'], 'Alice One'), 'Finalized candidates stay intact after rejected reset POST');
    });

    // =========================================================================
    // HTTP TEST 16: 48h Window (#66), Winners-Only Public Mode (#67), Audit PDF RBAC (#68), Guide Hub (#69), Self-Nom (#70)
    // =========================================================================
    http_test('48h Voting Window, Voter Guide Hub, Self-Nomination UX, Winners-Only Public Report & RO-Only Audit PDF', function () use ($baseUrl, $adminPass) {
        $adminC = [];
        $commC = [];
        $pubC = [];

        $sGet = http_req('GET', "{$baseUrl}/setup", [], $adminC);
        $sLoginCsrf = extract_input($sGet['body'], 'login_csrf_token');
        http_req('POST', "{$baseUrl}/setup", [
            'login_csrf_token'  => $sLoginCsrf,
            'auth_action'       => 'super_admin_login',
            'platform_password' => $adminPass,
        ], $adminC);

        $setupGet = http_req('GET', "{$baseUrl}/setup", [], $adminC);
        $setupCsrf = extract_input($setupGet['body'], 'csrf_token');
        $futureOpen = date('Y-m-d\TH:i', time() + 86400 * 7);

        $inst = http_req('POST', "{$baseUrl}/setup", [
            'csrf_token'                    => $setupCsrf,
            'setup_action'                  => 'instantiate_tenant',
            'election_mode'                 => 'standalone',
            'org_name'                      => 'AGAA v010 HTTP Org',
            'tenant_slug'                   => 'agaa-v010-http',
            'short_code'                    => 'AG10',
            'election_title'                => 'AG10 2027',
            'polls_open_at'                 => $futureOpen,
            'voting_window_hours'           => '48',
            'tally_reveal_delay_min'        => '0',
            'quorum_preset'                 => 'none',
            'public_report_mode'            => 'winners_only',
            'allow_self_nomination_present' => '1',
            'allow_self_nomination'         => '1',
            'mod_guide_present'             => '1',
            'mod_guide'                     => '1',
            'mod_nominees'                  => '1',
            'mod_nominations'               => '1',
            'mod_register'                  => '1',
            'controller_adult_eligibility'  => '1',
            'mod_safeguards'                => '1',
            'mod_practice'                  => '1',
            'registrar_pin'                 => 'AG10-RO-2027',
            'initial_billing_status'        => 'active',
            'voter_csv_text'                => "Alice Winner,alice@ag10.org,Y\nBob Runner,bob@ag10.org,Y",
            'positions'                     => [
                ['title' => 'Chairperson', 'seats' => '1', 'min' => '1', 'max' => '1'],
            ],
        ], $adminC);
        assert_ok($inst['status'] === 303, 'Instantiated /agaa-v010-http/ with 48h window, winners_only & guide');

        // 16a. Voter Guide Hub (/guide and /info) renders 48-hour window & local timezone hint
        $guideRes = http_req('GET', "{$baseUrl}/agaa-v010-http/guide", [], $pubC);
        assert_ok(
            $guideRes['status'] === 200
            && str_contains($guideRes['body'], 'Voter &amp; Civic Education Hub')
            && str_contains($guideRes['body'], '48-hour')
            && str_contains($guideRes['body'], 'ee-local-tz-hint'),
            '/guide renders Voter & Civic Education Hub with 48-hour window and timezone helper'
        );
        $infoRes = http_req('GET', "{$baseUrl}/agaa-v010-http/info", [], $pubC);
        assert_ok($infoRes['status'] === 200 && str_contains($infoRes['body'], 'Voter &amp; Civic Education Hub'), '/info alias resolves cleanly');

        // 16b. Voter portal shows 48-hour voting window banner
        $portalRes = http_req('GET', "{$baseUrl}/agaa-v010-http/", [], $pubC);
        assert_ok($portalRes['status'] === 200 && str_contains($portalRes['body'], '48-hour'), 'Voter portal displays 48-hour voting window banner');

        // 16c. Self-nomination button & submission via /nominate (using Personal Access Code)
        $ag10CsvInit = http_req('GET', "{$baseUrl}/setup?download=dispatch_csv&slug=agaa-v010-http", [], $adminC);
        assert_ok(preg_match('/Alice Winner[^\n]*?(AG10-[A-Z0-9]{4,6}-[A-Z0-9]{4,6})/', $ag10CsvInit['body'], $mAliceCode) === 1, 'Extracted Alice Winner access code');
        $nomC = [];
        $nomGet = http_req('GET', "{$baseUrl}/agaa-v010-http/nominate", [], $nomC);
        $nomCsrf = extract_input($nomGet['body'], 'csrf_token');
        http_req('POST', "{$baseUrl}/agaa-v010-http/nominate", [
            'csrf_token'        => $nomCsrf,
            'nom_action'        => 'verify_nominator',
            'member_credential' => $mAliceCode[1],
        ], $nomC);
        $nomForm = http_req('GET', "{$baseUrl}/agaa-v010-http/nominate", [], $nomC);
        assert_ok(str_contains($nomForm['body'], 'Nominate Myself') && str_contains($nomForm['body'], 'nominate yourself'), '/nominate displays Nominate Myself button & guidance');

        // Sign into Committee / RO Console, populate Alice & Bob, open polls & finalize, cast 1 ballot for Alice, close polls
        $cGet = http_req('GET', "{$baseUrl}/agaa-v010-http/nominations", [], $commC);
        $cLoginCsrf = extract_input($cGet['body'], 'login_csrf_token');
        http_req('POST', "{$baseUrl}/agaa-v010-http/nominations", [
            'login_csrf_token' => $cLoginCsrf,
            'pin'              => 'AG10-RO-2027',
        ], $commC);
        $cDash = http_req('GET', "{$baseUrl}/agaa-v010-http/nominations", [], $commC);
        $roCsrf = extract_input($cDash['body'], 'csrf_token');
        preg_match('/<option value="(\d+)">Alice Winner<\/option>/', $cDash['body'], $mA);
        preg_match('/<option value="(\d+)">Bob Runner<\/option>/', $cDash['body'], $mB);

        foreach ([$mA[1], $mB[1]] as $vid) {
            http_req('POST', "{$baseUrl}/agaa-v010-http/nominations", [
                'csrf_token'       => $roCsrf,
                'committee_action' => 'add_committee_nomination',
                'position_id'      => 'chairperson',
                'nominee_voter_id' => $vid,
            ], $commC);
            http_req('POST', "{$baseUrl}/agaa-v010-http/nominations", [
                'csrf_token'       => $roCsrf,
                'committee_action' => 'set_decision',
                'position_id'      => 'chairperson',
                'nominee_voter_id' => $vid,
                'decision_status'  => 'accepted',
            ], $commC);
        }
        http_req('POST', "{$baseUrl}/agaa-v010-http/nominations", [
            'csrf_token'       => $roCsrf,
            'committee_action' => 'submit_populate_nominees',
        ], $commC);

        // Set polls open to 2 minutes ago (in tenant timezone) and finalize design before casting official vote
        $openNowNairobi = (new DateTimeImmutable('-2 minutes', new DateTimeZone('Africa/Nairobi')))->format('Y-m-d\TH:i');
        http_req('POST', "{$baseUrl}/agaa-v010-http/results", [
            'csrf_token'          => $roCsrf,
            'action'              => 'update_timings',
            'polls_open_at'       => $openNowNairobi,
            'voting_window_hours' => '48',
        ], $commC);
        http_req('POST', "{$baseUrl}/agaa-v010-http/results", [
            'csrf_token'      => $roCsrf,
            'action'          => 'finalize_design',
            'reset_test_data' => '1',
        ], $commC);

        // Export voter codes CSV (signed ?invite= link) and cast 1 official vote for Alice Winner
        $csvRes = http_req('GET', "{$baseUrl}/agaa-v010-http/results?export=dispatch", [], $commC);
        assert_ok(preg_match('/AG10-[A-Z0-9]{4,6}-[A-Z0-9]{4,6}/', $csvRes['body'], $mTok) === 1, 'Extracted AG10 voter token');
        assert_ok(preg_match('/\?invite=([A-Za-z0-9._%-]+)/', $csvRes['body'], $mInv) === 1, 'Extracted AG10 signed invite token');
        $vC = [];
        $invGet = http_req('GET', "{$baseUrl}/agaa-v010-http/?invite=" . $mInv[1], [], $vC);
        assert_ok($invGet['status'] === 200 && str_contains($invGet['body'], 'Confirm Voter Sign-In'), 'Signed invite link shows GET confirmation interstitial');
        $invCsrf = extract_input($invGet['body'], 'csrf_token');
        $invVal = extract_input($invGet['body'], 'invite_token');
        $vBallot = http_req('POST', "{$baseUrl}/agaa-v010-http/", [
            'csrf_token'   => $invCsrf,
            'invite_token' => $invVal,
        ], $vC);
        $vCsrf = extract_input($vBallot['body'], 'csrf_token');
        $vProof = extract_input($vBallot['body'], 'ballot_proof');
        $subBallot = http_req('POST', "{$baseUrl}/agaa-v010-http/submit", [
            'csrf_token'       => $vCsrf,
            'ballot_proof'     => $vProof,
            'ballot_type'      => 'primary',
            'selections'       => ['chairperson' => ['Alice Winner']],
            'ballot_form_tail' => '1',
        ], $vC);
        assert_ok($subBallot['status'] === 303 && str_contains($subBallot['location'], '/receipt?id=AG10-'), 'Official vote cast for Alice Winner via signed invite');

        // Close polls and publish in Winners-Only mode
        http_req('POST', "{$baseUrl}/agaa-v010-http/results", [
            'csrf_token' => $roCsrf,
            'action'     => 'close_polls',
        ], $commC);
        http_req('POST', "{$baseUrl}/agaa-v010-http/results", [
            'csrf_token'         => $roCsrf,
            'action'             => 'publish_results',
            'publish_state'      => '1',
            'public_report_mode' => 'winners_only',
        ], $commC);

        // 16d. Public member /report shows ONLY Alice Winner with ZERO candidate vote counts & hides Bob Runner
        $pubReport = http_req('GET', "{$baseUrl}/agaa-v010-http/report", [], $pubC);
        assert_ok(
            $pubReport['status'] === 200
            && str_contains($pubReport['body'], 'Alice Winner')
            && str_contains($pubReport['body'], 'Duly Elected')
            && !str_contains($pubReport['body'], 'Full Results Breakdown')
            && !str_contains($pubReport['body'], 'Bob Runner'),
            sprintf(
                'Public winners_only /report check failed (status=%d subLoc=%s alice=%d duly=%d full=%d bob=%d)',
                $pubReport['status'],
                (string)$subBallot['location'],
                str_contains($pubReport['body'], 'Alice Winner') ? 1 : 0,
                str_contains($pubReport['body'], 'Duly Elected') ? 1 : 0,
                str_contains($pubReport['body'], 'Full Results Breakdown') ? 1 : 0,
                str_contains($pubReport['body'], 'Bob Runner') ? 1 : 0
            )
        );

        // Public winners-only PDF download succeeds without full breakdown
        $pubPdf = http_req('GET', "{$baseUrl}/agaa-v010-http/report?download=pdf", [], $pubC);
        assert_ok($pubPdf['status'] === 200 && str_starts_with($pubPdf['body'], '%PDF-1.4') && !str_contains($pubPdf['body'], 'FULL RESULTS BREAKDOWN'), 'Public winners_only PDF returns valid %PDF-1.4 without full tally');

        // 16e. Operational Audit Log PDF (?download=audit_pdf) strictly blocks public (403) and succeeds for RO (200)
        $pubAudit = http_req('GET', "{$baseUrl}/agaa-v010-http/report?download=audit_pdf", [], $pubC);
        assert_ok($pubAudit['status'] === 403, 'Public visitor receives HTTP 403 on ?download=audit_pdf');

        $roAudit = http_req('GET', "{$baseUrl}/agaa-v010-http/report?download=audit_pdf", [], $commC);
        assert_ok($roAudit['status'] === 200 && str_starts_with($roAudit['body'], '%PDF-1.4') && str_contains($roAudit['body'], 'CHRONOLOGICAL SYSTEM AUDIT LEDGER'), 'Authenticated RO downloads valid Operational Audit Log %PDF-1.4');

        // Authenticated RO still sees Full Results Breakdown on /report
        $roReport = http_req('GET', "{$baseUrl}/agaa-v010-http/report", [], $commC);
        assert_ok($roReport['status'] === 200 && str_contains($roReport['body'], 'Full Results Breakdown') && str_contains($roReport['body'], 'Bob Runner'), 'Authenticated RO still sees full candidate breakdown');
    });

    // =========================================================================
    // HTTP TEST 17: Audit Regressions — Slug Upload Isolation (HIGH-05), Instance Session Scoping (HIGH-06),
    //               Module 404 Gates (HIGH-09), Sandbox /demo-reset RBAC (MED-06), Root /guide (LOW-02)
    // =========================================================================
    http_test('Audit Regressions: Slug upload isolation, instance session scoping, module 404 gates & sandbox reset RBAC', function () use ($baseUrl, $adminPass, $tmpBase) {
        // Root /guide resolves cleanly (LOW-02)
        $pub = [];
        $rootGuide = http_req('GET', "{$baseUrl}/guide", [], $pub);
        assert_ok($rootGuide['status'] === 200 && str_contains($rootGuide['body'], 'Voter &amp; Civic Education Hub'), 'Root /guide resolves with HTTP 200');

        // Sign in as Super-Admin
        $adminC = [];
        $sGet = http_req('GET', "{$baseUrl}/setup", [], $adminC);
        $sLoginCsrf = extract_input($sGet['body'], 'login_csrf_token');
        http_req('POST', "{$baseUrl}/setup", [
            'login_csrf_token'  => $sLoginCsrf,
            'auth_action'       => 'super_admin_login',
            'platform_password' => $adminPass,
        ], $adminC);
        $setupPage = http_req('GET', "{$baseUrl}/setup", [], $adminC);
        $setupCsrf = extract_input($setupPage['body'], 'csrf_token');

        $futureOpen = date('Y-m-d\TH:i', time() + 86400 * 7);
        // Create sandbox org with register, nominees, safeguards disabled (HIGH-09, MED-06)
        $inst = http_req('POST', "{$baseUrl}/setup", [
            'csrf_token'             => $setupCsrf,
            'setup_action'           => 'instantiate_tenant',
            'election_mode'          => 'agm',
            'org_name'               => 'Audit Sec Org',
            'tenant_slug'            => 'audit-sec-org',
            'short_code'             => 'ASO',
            'election_title'         => 'ASO 2027',
            'polls_open_at'          => $futureOpen,
            'tally_reveal_delay_min' => '0',
            'quorum_preset'          => 'none',
            'registrar_pin'          => 'ASO-PIN-2027',
            'initial_billing_status' => 'sandbox',
            'voter_csv_text'         => "Alice One,alice@aso.org,Y\nBob Two,bob@aso.org,Y",
            'positions'              => [
                ['title' => 'Chair', 'seats' => '1', 'min' => '1', 'max' => '1'],
            ],
        ], $adminC);
        assert_ok($inst['status'] === 303, 'Created /audit-sec-org/ in sandbox with optional modules disabled');

        // HIGH-09: Disabled modules must return HTTP 404
        $reg404 = http_req('GET', "{$baseUrl}/audit-sec-org/register", [], $pub);
        $nom404 = http_req('GET', "{$baseUrl}/audit-sec-org/nominees", [], $pub);
        $saf404 = http_req('GET', "{$baseUrl}/audit-sec-org/safeguards", [], $pub);
        assert_ok($reg404['status'] === 404, 'Disabled /register returns HTTP 404');
        assert_ok($nom404['status'] === 404, 'Disabled /nominees returns HTTP 404');
        assert_ok($saf404['status'] === 404, 'Disabled /safeguards returns HTTP 404');

        // MED-06: Anonymous POST to organization sandbox /demo-reset returns 403
        $anonPortal = http_req('GET', "{$baseUrl}/audit-sec-org/", [], $pub);
        assert_ok(!str_contains($anonPortal['body'], '/audit-sec-org/demo-reset'), 'Sandbox reset button hidden from anonymous visitors');
        $anonReset = http_req('POST', "{$baseUrl}/audit-sec-org/demo-reset", ['csrf_token' => 'fake'], $pub);
        assert_ok($anonReset['status'] === 403, 'Anonymous POST to org sandbox /demo-reset blocked with HTTP 403');

        // HIGH-05: Duplicate slug creation with uploaded PDF MUST NOT write into existing tenant uploads/
        $uploadsDir = "{$tmpBase}/tenants/audit-sec-org/uploads";
        $beforeFiles = is_dir($uploadsDir) ? array_values(array_diff(scandir($uploadsDir) ?: [], ['.', '..'])) : [];
        $pdfBytes = "%PDF-1.4\n1 0 obj << /Type /Catalog >> endobj\nxref\n0 2\ntrailer << /Size 2 /Root 1 0 R >>\n%%EOF\n";
        $dupCreate = http_multipart_post(
            "{$baseUrl}/setup",
            [
                'csrf_token'             => $setupCsrf,
                'setup_action'           => 'instantiate_tenant',
                'election_mode'          => 'standalone',
                'org_name'               => 'Hijack Org',
                'tenant_slug'            => 'audit-sec-org',
                'short_code'             => 'HJK',
                'election_title'         => 'Hijack',
                'polls_open_at'          => $futureOpen,
                'tally_reveal_delay_min' => '0',
                'quorum_preset'          => 'none',
                'registrar_pin'          => 'HJK-PIN-2027',
                'voter_csv_text'         => "Eve,eve@hjk.org,Y",
                'positions[0][title]'    => 'Chair',
                'positions[0][seats]'    => '1',
                'positions[0][min]'      => '1',
                'positions[0][max]'      => '1',
            ],
            [
                'governing_doc' => [
                    'filename'     => 'hijack.pdf',
                    'content_type' => 'application/pdf',
                    'content'      => $pdfBytes,
                ],
            ],
            $adminC
        );
        assert_ok($dupCreate['status'] === 303, 'Duplicate slug creation redirected with error');
        $afterFiles = is_dir($uploadsDir) ? array_values(array_diff(scandir($uploadsDir) ?: [], ['.', '..'])) : [];
        assert_ok($beforeFiles === $afterFiles, 'Duplicate slug creation wrote ZERO files into existing tenant uploads/');

        // HIGH-06: Sign into RO on /audit-sec-org/results -> purge & recreate slug -> old RO session MUST NOT access new instance
        $oldRoC = [];
        $rGet = http_req('GET', "{$baseUrl}/audit-sec-org/results", [], $oldRoC);
        $rLoginCsrf = extract_input($rGet['body'], 'login_csrf_token');
        $rAuth = http_req('POST', "{$baseUrl}/audit-sec-org/results", [
            'login_csrf_token' => $rLoginCsrf,
            'pin'              => 'ASO-PIN-2027',
        ], $oldRoC);
        assert_ok($rAuth['status'] === 200 && str_contains($rAuth['body'], 'Accredited Voters'), 'RO authenticated on first instance of audit-sec-org');

        // Purge and recreate /audit-sec-org/ with a new instanceId
        $asoSetup1 = http_req('GET', "{$baseUrl}/setup", [], $adminC);
        $asoInst1 = extract_purge_instance_id($asoSetup1['body'], 'audit-sec-org');
        assert_ok($asoInst1 !== '', 'Extracted instanceId for audit-sec-org v1');
        http_req('POST', "{$baseUrl}/setup", [
            'csrf_token'           => $setupCsrf,
            'setup_action'         => 'purge_tenant',
            'slug'                 => 'audit-sec-org',
            'expected_instance_id' => $asoInst1,
            'confirm_org_name'     => 'Audit Sec Org',
        ], $adminC);
        http_req('POST', "{$baseUrl}/setup", [
            'csrf_token'             => $setupCsrf,
            'setup_action'           => 'instantiate_tenant',
            'election_mode'          => 'agm',
            'org_name'               => 'Audit Sec Org v2',
            'tenant_slug'            => 'audit-sec-org',
            'short_code'             => 'AS2',
            'election_title'         => 'AS2 2027',
            'polls_open_at'          => $futureOpen,
            'tally_reveal_delay_min' => '0',
            'quorum_preset'          => 'none',
            'registrar_pin'          => 'AS2-NEW-999',
            'initial_billing_status' => 'active',
            'voter_csv_text'         => "Carol Three,carol@as2.org,Y",
            'positions'              => [['title' => 'Chair', 'seats' => '1', 'min' => '1', 'max' => '1']],
        ], $adminC);
        $oldRoCheck = http_req('GET', "{$baseUrl}/audit-sec-org/results", [], $oldRoC);
        assert_ok(str_contains($oldRoCheck['body'], 'Returning Officer Sign-In'), 'Old RO session invalidated when slug is purged and recreated (instanceId scoping)');

        // Clean up
        $asoSetup2 = http_req('GET', "{$baseUrl}/setup", [], $adminC);
        $asoInst2 = extract_purge_instance_id($asoSetup2['body'], 'audit-sec-org');
        assert_ok($asoInst2 !== '', 'Extracted instanceId for audit-sec-org v2');
        http_req('POST', "{$baseUrl}/setup", [
            'csrf_token'           => $setupCsrf,
            'setup_action'         => 'purge_tenant',
            'slug'                 => 'audit-sec-org',
            'expected_instance_id' => $asoInst2,
            'confirm_org_name'     => 'Audit Sec Org v2',
        ], $adminC);
    });

    // =========================================================================
    // HTTP TEST 18: Audit Regressions — GET ?invite= Read-Only AGM Attendance (MED-07),
    //               Organizer Session Revocation on Password Reset (MED-08), Switch Member & Missing User Errors (LOW-04)
    // =========================================================================
    http_test('Audit Regressions: GET ?invite= non-mutating attendance, password-reset session revocation & Switch Member', function () use ($baseUrl, $adminPass) {
        // MED-07: On AGM Demo, GET /?token=DEMO-VOTR-0010 MUST NOT mark attendance until POST confirmation
        $roC = [];
        $rGet = http_req('GET', "{$baseUrl}/results", [], $roC);
        $rLoginCsrf = extract_input($rGet['body'], 'login_csrf_token');
        $rDash = http_req('POST', "{$baseUrl}/results", ['login_csrf_token' => $rLoginCsrf, 'pin' => '246810'], $roC);
        $rCsrf = extract_input($rDash['body'], 'csrf_token');
        http_req('POST', "{$baseUrl}/results", ['csrf_token' => $rCsrf, 'action' => 'reset_election'], $roC);

        $vc = [];
        $getPreview = http_req('GET', "{$baseUrl}/?token=DEMO-VOTR-0010", [], $vc);
        assert_ok($getPreview['status'] === 200 && str_contains($getPreview['body'], 'Confirm Voter Sign-In'), 'GET ?token= renders read-only confirmation interstitial');
        $roAfterGet = http_req('GET', "{$baseUrl}/results", [], $roC);
        assert_ok(!str_contains($roAfterGet['body'], 'Present (Online)</span>') && !preg_match('/<option value="Present" selected>/', $roAfterGet['body']), 'Passive GET link did NOT mark AGM voter Present');

        // Confirm via POST -> NOW AGM attendance IS recorded
        $confirmCsrf = extract_input($getPreview['body'], 'csrf_token');
        $confirmPost = http_req('POST', "{$baseUrl}/", ['csrf_token' => $confirmCsrf, 'token' => 'DEMO-VOTR-0010'], $vc);
        assert_ok($confirmPost['status'] === 200 && str_contains($confirmPost['body'], 'id="ballot-form"'), 'POST confirmation opens secret ballot');
        $roAfterPost = http_req('GET', "{$baseUrl}/results", [], $roC);
        assert_ok((bool)preg_match('/<option value="Present" selected>/', $roAfterPost['body']), 'Confirmed POST sign-in recorded AGM Present attendance');

        // LOW-04: "Switch Member" on /nominate stays logged out (does not auto-relogin from active voter session)
        $nomLogged = http_req('GET', "{$baseUrl}/nominate", [], $vc);
        assert_ok(str_contains($nomLogged['body'], 'Switch Member'), 'Authenticated voter auto-recognized on /nominate initially');
        $nomLogoutCsrf = extract_input($nomLogged['body'], 'csrf_token');
        $nomSwitch = http_req('POST', "{$baseUrl}/nominate", [
            'csrf_token' => $nomLogoutCsrf,
            'nom_action' => 'logout_nominator',
        ], $vc);
        assert_ok($nomSwitch['status'] === 303, 'Switch Member POST redirects cleanly');
        $nomAfterSwitch = http_req('GET', "{$baseUrl}/nominate", [], $vc);
        assert_ok(str_contains($nomAfterSwitch['body'], 'member-credential') && str_contains($nomAfterSwitch['body'], 'Continue to Nomination Form'), 'Switch Member on /nominate keeps user logged out instead of auto-relogging in');

        // MED-08 & LOW-04: Organizer session revoked immediately after Super-Admin resets password; missing user returns error
        $adminC = [];
        $aGet = http_req('GET', "{$baseUrl}/admin", [], $adminC);
        $aLoginCsrf = extract_input($aGet['body'], 'login_csrf_token');
        http_req('POST', "{$baseUrl}/admin", [
            'login_csrf_token'  => $aLoginCsrf,
            'auth_action'       => 'super_admin_login',
            'platform_password' => $adminPass,
        ], $adminC);
        $aDash = http_req('GET', "{$baseUrl}/admin", [], $adminC);
        $aCsrf = extract_input($aDash['body'], 'csrf_token');

        // Create approved organizer & sign them in on /setup
        http_req('POST', "{$baseUrl}/admin", [
            'csrf_token'        => $aCsrf,
            'admin_action'      => 'create_user',
            'new_user_name'     => 'Revoke Test User',
            'new_user_org'      => 'Revoke Org',
            'new_user_email'    => 'revoke@example.org',
            'new_user_password' => 'BeforeReset#2027',
        ], $adminC);
        $aDash2 = http_req('GET', "{$baseUrl}/admin", [], $adminC);
        assert_ok(preg_match('/<tr[^>]*>(?:(?!<\/tr>).)*?revoke@example\.org(?:(?!<\/tr>).)*?name="user_id" value="(\d+)"/s', $aDash2['body'], $mUid) === 1, 'Found created organizer user_id');
        $uid = $mUid[1];

        $orgC = [];
        $oGet = http_req('GET', "{$baseUrl}/setup", [], $orgC);
        $oLoginCsrf = extract_input($oGet['body'], 'login_csrf_token');
        $oLogin = http_req('POST', "{$baseUrl}/setup", [
            'login_csrf_token' => $oLoginCsrf,
            'auth_action'      => 'client_login',
            'client_email'     => 'revoke@example.org',
            'client_password'  => 'BeforeReset#2027',
        ], $orgC);
        assert_ok(str_contains($oLogin['body'], 'Organizer Workspace'), 'Organizer signed into /setup cleanly');

        // Super-Admin resets organizer's password -> existing organizer session MUST be invalidated immediately
        http_req('POST', "{$baseUrl}/admin", [
            'csrf_token'   => $aCsrf,
            'admin_action' => 'reset_user_password',
            'user_id'      => $uid,
            'new_password' => 'AfterReset#2027',
        ], $adminC);
        $oAfterReset = http_req('GET', "{$baseUrl}/setup", [], $orgC);
        assert_ok(
            !str_contains($oAfterReset['body'], 'id="setup-wizard-form"')
            && str_contains($oAfterReset['body'], 'client_login')
            && str_contains($oAfterReset['body'], 'account status or password changed'),
            'Organizer session invalidated immediately after password reset (session_version)'
        );

        // LOW-04: Resetting password on nonexistent user returns clear error flash
        http_req('POST', "{$baseUrl}/admin", [
            'csrf_token'   => $aCsrf,
            'admin_action' => 'reset_user_password',
            'user_id'      => '999999',
            'new_password' => 'NopePass#2027',
        ], $adminC);
        $aErrDash = http_req('GET', "{$baseUrl}/admin", [], $adminC);
        assert_ok(stripos($aErrDash['body'], 'not found') !== false, 'Nonexistent user password reset reports clear not-found error');

        // Reset Demo back to clean state
        http_req('POST', "{$baseUrl}/results", ['csrf_token' => $rCsrf, 'action' => 'reset_election'], $roC);
    });

    // =========================================================================
    // HTTP TEST 19: Round 2 Regressions — Disabled /practice 404 (R2-MED-09),
    //               Practice Invite Isolation (R2-HIGH-06), Post-Finalization Profile Request Block (R2-MED-08)
    // =========================================================================
    http_test('Round 2 Regressions: disabled /practice 404, practice invite isolation & finalized profile-request lock', function () use ($baseUrl, $adminPass) {
        $adminC = [];
        $sGet = http_req('GET', "{$baseUrl}/setup", [], $adminC);
        $sLoginCsrf = extract_input($sGet['body'], 'login_csrf_token');
        http_req('POST', "{$baseUrl}/setup", [
            'login_csrf_token'  => $sLoginCsrf,
            'auth_action'       => 'super_admin_login',
            'platform_password' => $adminPass,
        ], $adminC);
        $setupPage = http_req('GET', "{$baseUrl}/setup", [], $adminC);
        $setupCsrf = extract_input($setupPage['body'], 'csrf_token');

        $futureOpen = date('Y-m-d\TH:i', time() + 86400 * 7);
        // 19a. Tenant with practice disabled MUST return 404 on /practice, /practice/submit, /practice/receipt (R2-MED-09)
        http_req('POST', "{$baseUrl}/setup", [
            'csrf_token'             => $setupCsrf,
            'setup_action'           => 'instantiate_tenant',
            'election_mode'          => 'standalone',
            'org_name'               => 'No Practice Org',
            'tenant_slug'            => 'no-practice-org',
            'short_code'             => 'NPO',
            'election_title'         => 'NPO 2027',
            'polls_open_at'          => $futureOpen,
            'tally_reveal_delay_min' => '0',
            'quorum_preset'          => 'none',
            'registrar_pin'          => 'NPO-PIN-2027',
            'initial_billing_status' => 'active',
            'voter_csv_text'         => "Alice One,alice@npo.org,Y",
            'positions'              => [['title' => 'Chair', 'seats' => '1', 'min' => '1', 'max' => '1']],
        ], $adminC);
        $pub = [];
        assert_ok(http_req('GET', "{$baseUrl}/no-practice-org/practice", [], $pub)['status'] === 404, 'Disabled /practice returns 404');
        assert_ok(http_req('POST', "{$baseUrl}/no-practice-org/practice/submit", [], $pub)['status'] === 404, 'Disabled /practice/submit returns 404');
        assert_ok(http_req('GET', "{$baseUrl}/no-practice-org/practice/receipt", [], $pub)['status'] === 404, 'Disabled /practice/receipt returns 404');
        $npoSetup = http_req('GET', "{$baseUrl}/setup", [], $adminC);
        $npoInst = extract_purge_instance_id($npoSetup['body'], 'no-practice-org');
        assert_ok($npoInst !== '', 'Extracted instanceId for no-practice-org');
        http_req('POST', "{$baseUrl}/setup", [
            'csrf_token'           => $setupCsrf,
            'setup_action'         => 'purge_tenant',
            'slug'                 => 'no-practice-org',
            'expected_instance_id' => $npoInst,
            'confirm_org_name'     => 'No Practice Org',
        ], $adminC);

        // 19b. Signed invite presented on /practice is rejected (R2-HIGH-06)
        $ag10Csv = http_req('GET', "{$baseUrl}/setup?download=dispatch_csv&slug=agaa-v010-http", [], $adminC);
        assert_ok(preg_match('/\?invite=([A-Za-z0-9._%-]+)/', $ag10Csv['body'], $mInv) === 1, 'Extracted signed invite for practice isolation test');
        $pC = [];
        $pracInvGet = http_req('GET', "{$baseUrl}/agaa-v010-http/practice?invite=" . $mInv[1], [], $pC);
        assert_ok($pracInvGet['status'] === 200 && str_contains($pracInvGet['body'], 'cannot be used in the Practice Sandbox'), 'Practice portal rejects ?invite= links');

        // 19c. Profile request POST on finalized /agaa-v010-http/nominations is blocked (R2-MED-08)
        $commC = [];
        $cGet = http_req('GET', "{$baseUrl}/agaa-v010-http/nominations", [], $commC);
        $cLoginCsrf = extract_input($cGet['body'], 'login_csrf_token');
        http_req('POST', "{$baseUrl}/agaa-v010-http/nominations", [
            'login_csrf_token' => $cLoginCsrf,
            'pin'              => 'AG10-RO-2027',
        ], $commC);
        $cDash = http_req('GET', "{$baseUrl}/agaa-v010-http/nominations", [], $commC);
        $cCsrf = extract_input($cDash['body'], 'csrf_token');
        http_req('POST', "{$baseUrl}/agaa-v010-http/nominations", [
            'csrf_token'       => $cCsrf,
            'committee_action' => 'request_nominee_profile',
            'request_scope'    => 'all_missing',
        ], $commC);
        $cAfter = http_req('GET', "{$baseUrl}/agaa-v010-http/nominations", [], $commC);
        assert_ok(stripos($cAfter['body'], 'cannot be modified') !== false, 'request_nominee_profile rejected after poll closure/finalization');

        http_req('POST', "{$baseUrl}/agaa-v010-http/nominations", [
            'csrf_token'       => $cCsrf,
            'committee_action' => 'send_nominee_notice',
            'notice_scope'     => 'all_unnotified',
        ], $commC);
        $cNoticeAfter = http_req('GET', "{$baseUrl}/agaa-v010-http/nominations", [], $commC);
        assert_ok(stripos($cNoticeAfter['body'], 'cannot be modified') !== false, '#216: send_nominee_notice rejected after poll closure/finalization');
    });

    // =========================================================================
    // HTTP TEST 20: Round 4 Regression — Ballot Form Truncation Sentinel (R4-H3)
    // =========================================================================
    http_test('Round 4 Regression: ballot form truncation sentinel rejects missing ballot_form_tail without consuming voter token', function () use ($baseUrl) {
        // Ensure Demo is reset first
        $roC = [];
        $rGet = http_req('GET', "{$baseUrl}/results", [], $roC);
        $rLoginCsrf = extract_input($rGet['body'], 'login_csrf_token');
        $rDash = http_req('POST', "{$baseUrl}/results", [
            'login_csrf_token' => $rLoginCsrf,
            'pin'              => '246810',
        ], $roC);
        $rCsrf = extract_input($rDash['body'], 'csrf_token');
        http_req('POST', "{$baseUrl}/results", ['csrf_token' => $rCsrf, 'action' => 'reset_election'], $roC);

        $vc = [];
        $entry = http_req('GET', "{$baseUrl}/", [], $vc);
        $eCsrf = extract_input($entry['body'], 'csrf_token');
        $ballotPage = http_req('POST', "{$baseUrl}/", ['csrf_token' => $eCsrf, 'token' => 'DEMO-VOTR-0008'], $vc);
        assert_ok(
            str_contains($ballotPage['body'], 'name="selections_present"')
            && str_contains($ballotPage['body'], 'name="ballot_form_tail"'),
            'Ballot form renders both selections_present head and ballot_form_tail end sentinel'
        );
        $vCsrf = extract_input($ballotPage['body'], 'csrf_token');

        // Simulate PHP max_input_vars truncation: selections_present arrives, ballot_form_tail is dropped
        $truncRes = http_req('POST', "{$baseUrl}/submit", [
            'csrf_token'         => $vCsrf,
            'ballot_type'        => 'primary',
            'selections_present' => '1',
            'selections'         => [
                'chairperson'       => ['Aaron Brady'],
                'general_committee' => ['Diego Haaland', 'Rodman Jordan', 'Sophia Perez'],
            ],
        ], $vc);
        assert_ok($truncRes['status'] === 303 && !str_contains($truncRes['location'], '/receipt'), 'Truncated ballot missing ballot_form_tail is rejected');
        $portalErr = http_req('GET', "{$baseUrl}/", [], $vc);
        assert_ok(stripos($portalErr['body'], 'truncated') !== false, 'Truncated ballot shows clear truncation error');

        // Voter credential MUST still be unconsumed and succeed when ballot_form_tail=1 is included
        $vCsrf2 = extract_input($portalErr['body'], 'csrf_token');
        $okRes = http_req('POST', "{$baseUrl}/submit", [
            'csrf_token'         => $vCsrf2,
            'ballot_type'        => 'primary',
            'selections_present' => '1',
            'selections'         => [
                'chairperson'       => ['Aaron Brady'],
                'general_committee' => ['Diego Haaland', 'Rodman Jordan', 'Sophia Perez'],
            ],
            'ballot_form_tail'   => '1',
        ], $vc);
        assert_ok($okRes['status'] === 303 && str_contains($okRes['location'], '/receipt'), 'Complete ballot with ballot_form_tail=1 succeeds cleanly');

        http_req('POST', "{$baseUrl}/results", ['csrf_token' => $rCsrf, 'action' => 'reset_election'], $roC);
    });

    // =========================================================================
    // HTTP TEST 21: Round 6 Regressions — Unconditional Tail Sentinel (R6-B5),
    //   Guide Live Code Format (R6-C7), Register DPA Copy & Opt-In (R6-A8),
    //   Telemetry Notice (R6-C3), Revoke Early Visible When Disabled (R6-B4),
    //   Maintenance Gate 503 (R6-C1)
    // =========================================================================
    http_test('Round 6 Regressions: unconditional truncation sentinel, live guide code format, register DPA copy, telemetry notice & maintenance 503 gate', function () use ($baseUrl, $adminPass) {
        // 21a. R6-B5: Extreme truncation dropping BOTH selections_present AND ballot_form_tail is rejected without consuming voter token
        $vc = [];
        $entry = http_req('GET', "{$baseUrl}/", [], $vc);
        $eCsrf = extract_input($entry['body'], 'csrf_token');
        $ballotPage = http_req('POST', "{$baseUrl}/", ['csrf_token' => $eCsrf, 'token' => 'DEMO-VOTR-0005'], $vc);
        $vCsrf = extract_input($ballotPage['body'], 'csrf_token');
        $extremeTrunc = http_req('POST', "{$baseUrl}/submit", [
            'csrf_token'  => $vCsrf,
            'ballot_type' => 'primary',
        ], $vc);
        assert_ok($extremeTrunc['status'] === 303 && !str_contains($extremeTrunc['location'], '/receipt'), 'R6-B5: Truncated payload missing both selections_present and ballot_form_tail is rejected');
        $afterErr = http_req('GET', "{$baseUrl}/", [], $vc);
        assert_ok(stripos($afterErr['body'], 'truncated') !== false, 'R6-B5: Extreme truncation shows clear error and leaves token unconsumed');

        // 21b. R6-A8 & R6-C3: Register uses accurate DPA copy (not "Zero Personal Identifiers") and footer/safeguards disclose telemetry
        $pub = [];
        $regPage = http_req('GET', "{$baseUrl}/register", [], $pub);
        assert_ok($regPage['status'] === 200 && !str_contains($regPage['body'], 'Zero Personal Identifiers'), 'R6-A8: Register omits misleading Zero Personal Identifiers claim');
        assert_ok(str_contains($regPage['body'], 'masked IP address') && str_contains($regPage['body'], '90 days'), 'R6-C3: Footer notice discloses telemetry categories and 90-day retention');

        // 21c. R6-C7 & R6-A8: Live org /guide shows PREFIX-XXXXXX-XXXXXX (not 8-character), and /setup Public Register defaults unchecked
        $liveGuide = http_req('GET', "{$baseUrl}/agaa-v010-http/guide", [], $pub);
        assert_ok($liveGuide['status'] === 200 && str_contains($liveGuide['body'], 'AG10-XXXXXX-XXXXXX') && !str_contains($liveGuide['body'], '8-character'), 'R6-C7: Non-demo /guide shows live 6+6 code format instead of 8-character demo text');

        $adminC = [];
        $sGet = http_req('GET', "{$baseUrl}/setup", [], $adminC);
        $sLoginCsrf = extract_input($sGet['body'], 'login_csrf_token');
        http_req('POST', "{$baseUrl}/setup", [
            'login_csrf_token'  => $sLoginCsrf,
            'auth_action'       => 'super_admin_login',
            'platform_password' => $adminPass,
        ], $adminC);
        $setupPage = http_req('GET', "{$baseUrl}/setup", [], $adminC);
        assert_ok(
            str_contains($setupPage['body'], 'name="mod_register" value="1">')
            && !str_contains($setupPage['body'], 'name="mod_register" value="1" checked'),
            'R6-A8: Public Register checkbox defaults unchecked (opt-in) in Setup Wizard'
        );

        // 21d. R6-C1 & R7-C1: Active .maintenance_deploy.json marker returns HTTP 503 indefinitely (even > 30 min old) before loading app code
        $maintPath = dirname(__DIR__) . '/.maintenance_deploy.json';
        file_put_contents($maintPath, json_encode(['active' => true, 'mode' => 'prod', 'started_at_ts' => time() - 7200]));
        try {
            $maintResp = http_req('GET', "{$baseUrl}/", [], $pub);
            assert_ok($maintResp['status'] === 503 && str_contains($maintResp['body'], 'System Update In Progress'), 'R6-C1/R7-C1: Active .maintenance_deploy.json fails closed with 503 even past 30 minutes');
            $dotBlock = http_req('GET', "{$baseUrl}/.maintenance_deploy.json", [], $pub);
            assert_ok($dotBlock['status'] === 403, 'R6-C1: Direct GET /.maintenance_deploy.json blocked with 403');
        } finally {
            @unlink($maintPath);
        }
        $afterMaint = http_req('GET', "{$baseUrl}/api/health", [], $pub);
        assert_ok($afterMaint['status'] === 200, 'R6-C1: Portal recovers to 200 immediately after maintenance marker is cleared');
    });

    // 22. Authenticated /setup?check_slug=<slug> JSON availability endpoint & unauthenticated 401 gate
    http_test('Setup slug availability endpoint enforces auth and flags taken/reserved/available slugs', function () use ($baseUrl, $adminPass) {
        $unauth = [];
        $unauthResp = http_req('GET', "{$baseUrl}/setup?check_slug=agaa-v010-http", [], $unauth);
        $unauthJson = json_decode($unauthResp['body'], true);
        assert_ok(
            $unauthResp['status'] === 401 && is_array($unauthJson) && !empty($unauthJson['error']) && !array_key_exists('available', $unauthJson),
            'Unauthenticated /setup?check_slug is rejected with 401 JSON (no tenant enumeration)'
        );

        $adminC = [];
        $sGet = http_req('GET', "{$baseUrl}/setup", [], $adminC);
        $sLoginCsrf = extract_input($sGet['body'], 'login_csrf_token');
        $sLogin = http_req('POST', "{$baseUrl}/setup", [
            'login_csrf_token'  => $sLoginCsrf,
            'auth_action'       => 'super_admin_login',
            'platform_password' => $adminPass,
        ], $adminC);
        assert_ok($sLogin['status'] === 303 && $sLogin['location'] === '/admin', 'Super-Admin signed in for slug check');

        // Existing tenant from HTTP 16 (agaa-v010-http) must be flagged as taken
        $takenResp = http_req('GET', "{$baseUrl}/setup?check_slug=agaa-v010-http", [], $adminC);
        $takenJson = json_decode($takenResp['body'], true);
        assert_ok(
            $takenResp['status'] === 200
            && is_array($takenJson)
            && $takenJson['available'] === false
            && ($takenJson['reason'] ?? '') === 'taken'
            && stripos((string)($takenJson['message'] ?? ''), 'not available') !== false
            && stripos((string)($takenJson['message'] ?? ''), 'choose another') !== false,
            'Existing tenant slug returns available=false, reason=taken with choose-another guidance'
        );

        // Reserved slug must be flagged as reserved
        $resResp = http_req('GET', "{$baseUrl}/setup?check_slug=demo", [], $adminC);
        $resJson = json_decode($resResp['body'], true);
        assert_ok(
            $resResp['status'] === 200 && is_array($resJson) && $resJson['available'] === false && ($resJson['reason'] ?? '') === 'reserved',
            'Reserved slug demo returns available=false, reason=reserved'
        );

        // Fresh unused slug must be available
        $availResp = http_req('GET', "{$baseUrl}/setup?check_slug=agaa-brand-new-2027", [], $adminC);
        $availJson = json_decode($availResp['body'], true);
        assert_ok(
            $availResp['status'] === 200 && is_array($availJson) && $availJson['available'] === true && ($availJson['reason'] ?? '') === 'available',
            'Unused slug returns available=true, reason=available'
        );
    });

    // 23. Confirmation receipt shows recorded selections strictly to the voting browser session — never to RO or other sessions
    http_test('Confirmation receipt displays voter selections privately and blocks Returning Officer / other sessions', function () use ($baseUrl) {
        $voterC = [];
        $r1 = http_req('GET', "{$baseUrl}/?token=DEMO-VOTR-0006", [], $voterC);
        $r2 = http_req('POST', "{$baseUrl}/", [
            'csrf_token' => extract_input($r1['body'], 'csrf_token'),
            'form_proof' => extract_input($r1['body'], 'form_proof'),
            'token'      => 'DEMO-VOTR-0006',
        ], $voterC);
        assert_ok($r2['status'] === 200, 'Voter opened Demo ballot');

        $sub = http_req('POST', "{$baseUrl}/submit", [
            'csrf_token'       => extract_input($r2['body'], 'csrf_token'),
            'token'            => 'DEMO-VOTR-0006',
            'ballot_type'      => 'primary',
            'selections'       => [
                'chairperson'       => ['Aaron Brady'],
                'general_committee' => ['Bramwel Chan', 'Sophia Perez'],
            ],
            'ballot_form_tail' => '1',
        ], $voterC);
        assert_ok($sub['status'] === 303 && str_contains($sub['location'], '/receipt?id=DEMO-'), 'Voter redirected to receipt');
        assert_ok(
            !str_contains($sub['location'], 'Aaron') && !str_contains($sub['location'], 'Bramwel'),
            'Redirect URL never leaks candidate names into query strings or server logs'
        );

        // Voter's own session sees their exact recorded selections (and NOT unchosen candidates)
        $voterRec = http_req('GET', "{$baseUrl}{$sub['location']}", [], $voterC);
        assert_ok(
            $voterRec['status'] === 200
            && str_contains($voterRec['body'], 'Your Recorded Selections')
            && str_contains($voterRec['body'], 'Visible Only to You')
            && str_contains($voterRec['body'], 'Aaron Brady')
            && str_contains($voterRec['body'], 'Bramwel Chan')
            && str_contains($voterRec['body'], 'Sophia Perez')
            && !str_contains($voterRec['body'], 'Vanessa Navratilova'),
            'Voter confirmation page displays exact chosen candidates privately to the voter'
        );

        // Returning Officer authenticated in a separate session MUST NOT be able to view the voter's receipt or choices
        $roC = [];
        $roLoginPage = http_req('GET', "{$baseUrl}/results", [], $roC);
        $roAuth = http_req('POST', "{$baseUrl}/results", [
            'login_csrf_token' => extract_input($roLoginPage['body'], 'login_csrf_token'),
            'pin'              => '246810',
        ], $roC);
        assert_ok($roAuth['status'] === 200 && str_contains($roAuth['body'], 'Accredited Voters'), 'Returning Officer signed in');

        $roSnooping = http_req('GET', "{$baseUrl}{$sub['location']}", [], $roC);
        assert_ok(
            $roSnooping['status'] === 200
            && str_contains($roSnooping['body'], 'Receipt Verification Required')
            && !str_contains($roSnooping['body'], 'Aaron Brady')
            && !str_contains($roSnooping['body'], 'Bramwel Chan')
            && !str_contains($roSnooping['body'], 'Your Recorded Selections'),
            'Returning Officer session is blocked from viewing any voter receipt or selections'
        );
    });

    // 24. Per-position Abstain checkbox rendered on portal, accepted on POST, shown on private receipt, and conflicts rejected
    http_test('Per-position Abstain box renders, records mixed abstain/vote ballot, and rejects abstain+candidate conflict', function () use ($baseUrl) {
        $vc = [];
        $r1 = http_req('GET', "{$baseUrl}/?token=DEMO-VOTR-0011", [], $vc);
        $r2 = http_req('POST', "{$baseUrl}/", [
            'csrf_token' => extract_input($r1['body'], 'csrf_token'),
            'form_proof' => extract_input($r1['body'], 'form_proof'),
            'token'      => 'DEMO-VOTR-0011',
        ], $vc);
        assert_ok(
            $r2['status'] === 200
            && str_contains($r2['body'], 'name="abstain[chairperson]"')
            && str_contains($r2['body'], 'name="abstain[general_committee]"')
            && str_contains($r2['body'], 'id="ballot-validation-warning"'),
            'Ballot page renders per-position Abstain checkboxes and incomplete warning container'
        );

        $csrf = extract_input($r2['body'], 'csrf_token');

        // Conflict (both abstain and candidate in same position) must be rejected without consuming voter
        $badSub = http_req('POST', "{$baseUrl}/submit", [
            'csrf_token'       => $csrf,
            'token'            => 'DEMO-VOTR-0011',
            'ballot_type'      => 'primary',
            'selections'       => [
                'chairperson'       => ['Aaron Brady'],
                'general_committee' => ['Bramwel Chan'],
            ],
            'abstain'          => ['chairperson' => '1'],
            'ballot_form_tail' => '1',
        ], $vc);
        assert_ok($badSub['status'] === 303 && !str_contains($badSub['location'], '/receipt'), 'Abstain + candidate conflict rejected');

        // Valid mixed ballot: Abstain on Chairperson, vote for Diego Haaland on General Committee
        $r3 = http_req('GET', "{$baseUrl}/", [], $vc);
        assert_ok(str_contains($r3['body'], 'cannot select both Abstain and a candidate'), 'Conflict error message shown to voter');

        $okSub = http_req('POST', "{$baseUrl}/submit", [
            'csrf_token'       => extract_input($r3['body'], 'csrf_token'),
            'token'            => 'DEMO-VOTR-0011',
            'ballot_type'      => 'primary',
            'selections'       => [
                'general_committee' => ['Diego Haaland'],
            ],
            'abstain'          => ['chairperson' => '1'],
            'ballot_form_tail' => '1',
        ], $vc);
        assert_ok($okSub['status'] === 303 && str_contains($okSub['location'], '/receipt?id=DEMO-'), 'Mixed Abstain + vote ballot accepted');

        $rec = http_req('GET', "{$baseUrl}{$okSub['location']}", [], $vc);
        assert_ok(
            $rec['status'] === 200
            && str_contains($rec['body'], 'Abstained (no selection recorded)')
            && str_contains($rec['body'], 'Diego Haaland'),
            'Private confirmation receipt shows Abstained for Chairperson and chosen candidate for General Committee'
        );
    });

    // 25. /setup preserves all Step 1-3 wizard entries across server-side POST validation errors (#176, #178)
    http_test('/setup preserves Step 1-3 entries on server-side POST error with XSS escaping, safe PIN handling, and file re-attach notices', function () use ($baseUrl, $adminPass) {
        $adminC = [];
        $sGet = http_req('GET', "{$baseUrl}/setup", [], $adminC);
        $sLoginCsrf = extract_input($sGet['body'], 'login_csrf_token');
        $sLogin = http_req('POST', "{$baseUrl}/setup", [
            'login_csrf_token'  => $sLoginCsrf,
            'auth_action'       => 'super_admin_login',
            'platform_password' => $adminPass,
        ], $adminC);
        assert_ok($sLogin['status'] === 303 && $sLogin['location'] === '/admin', 'Super-Admin signed in for /setup draft test');

        $setupPage = http_req('GET', "{$baseUrl}/setup", [], $adminC);
        $setupCsrf = extract_input($setupPage['body'], 'csrf_token');

        $openAt = date('Y-m-d\TH:i', time() + 86400 * 14);
        $closeAt = date('Y-m-d\TH:i', time() + 86400 * 16);
        $freezeAt = date('Y-m-d\TH:i', time() + 86400 * 7);
        $xssOrg = 'Draft <script>alert("xss")</script> & "Co"';
        $csvPasted = "Name,Email,Phone,Group,Eligible\nGrace Njeri,grace@draft.org,+254700991,Member,Y\nDavid Kamau,david@draft.org,+254700992,Member,Y";

        // Trigger server-side validation error by attaching an invalid (non-image) org_logo file alongside full Steps 1-3 data
        $failedPost = http_multipart_post(
            "{$baseUrl}/setup",
            [
                'csrf_token'                    => $setupCsrf,
                'setup_action'                  => 'instantiate_tenant',
                'election_mode'                 => 'standalone',
                'org_name'                      => $xssOrg,
                'tenant_slug'                   => 'draft-preserve-2027',
                'short_code'                    => 'DRFT',
                'election_title'                => '2027 Draft Board Election',
                'tagline'                       => 'Member Democracy Portal',
                'timezone'                      => 'Europe/London',
                'primary_color'                 => '#223344',
                'accent_color'                  => '#abcdef',
                'governing_rule'                => 'Bylaws Section 12',
                'contact_label'                 => 'Returning Secretariat',
                'privacy_law'                   => 'UK GDPR & DPA',
                'polls_open_at'                 => $openAt,
                'voting_window_hours'           => '48',
                'polls_close_at'                => $closeAt,
                'tally_reveal_delay_min'        => '15',
                'public_report_mode'            => 'winners_only',
                'quorum_preset'                 => '1/3',
                'registrar_pin'                 => 'SUPER-SECRET-PIN-999',
                'polls_status_override'         => 'open',
                'edit_deadline_at'              => $freezeAt,
                'edit_deadline_note'            => 'Freeze 7 days prior',
                'initial_billing_status'        => 'sandbox',
                'mod_nominees'                  => '1',
                'mod_nominations'               => '1',
                'mod_register'                  => '1',
                'controller_adult_eligibility'  => '1',
                'allow_self_nomination_present' => '1',
                'mod_guide_present'             => '1',
                'mod_guide'                     => '1',
                'mod_safeguards'                => '1',
                'guide_nominations_window'      => 'May 1 - May 15, 2027',
                'guide_support_contact'         => 'help@draft.org',
                'guide_custom_notices'          => 'Remember to verify <img src=x onerror=alert(1)> details.',
                'voter_csv_text'                => $csvPasted,
                'positions[0][slate_key]'       => 'chairperson',
                'positions[0][title]'           => 'Chairperson',
                'positions[0][description]'     => 'Chairs all board sessions',
                'positions[0][seats]'           => '1',
                'positions[0][min]'             => '1',
                'positions[0][max]'             => '1',
                'positions[1][slate_key]'       => 'treasurer',
                'positions[1][title]'           => 'Treasurer',
                'positions[1][description]'     => 'Audits annual accounts',
                'positions[1][seats]'           => '1',
                'positions[1][min]'             => '0',
                'positions[1][max]'             => '1',
                'positions[2][slate_key]'       => '',
                'positions[2][title]'           => 'Chaplain',
                'positions[2][description]'     => 'Community welfare advisor',
                'positions[2][seats]'           => '2',
                'positions[2][min]'             => '0',
                'positions[2][max]'             => '2',
            ],
            [
                'org_logo' => [
                    'filename' => 'broken_logo.png',
                    'content'  => 'this is definitely not a valid image file',
                    'mime'     => 'image/png',
                ],
                'governing_doc' => [
                    'filename' => 'bylaws.pdf',
                    'content'  => "%PDF-1.4\n1 0 obj << /Type /Catalog >> endobj\nxref\n0 2\ntrailer << /Size 2 /Root 1 0 R >>\n%%EOF\n",
                    'mime'     => 'application/pdf',
                ],
                'voter_csv_file' => [
                    'filename' => 'members.csv',
                    'content'  => $csvPasted,
                    'mime'     => 'text/csv',
                ],
            ],
            $adminC
        );
        assert_ok($failedPost['status'] === 303 && $failedPost['location'] === '/setup', 'Failed /setup POST redirects 303 back to /setup');

        $reRendered = http_req('GET', "{$baseUrl}/setup", [], $adminC);
        $html = $reRendered['body'];
        assert_ok($reRendered['status'] === 200 && str_contains($html, 'id="setup-flash-error"'), 'Re-rendered /setup displays error banner');
        assert_ok(str_contains($html, 'data-has-draft="1"'), 'Form flags repopulated draft state');

        // XSS safety: raw script/img tags must never appear unescaped; escaped values must appear
        assert_ok(!str_contains($html, '<script>alert("xss")</script>'), 'XSS script payload in org_name is strictly escaped');
        assert_ok(!str_contains($html, '<img src=x onerror=alert(1)>'), 'XSS img payload in guide_custom_notices is strictly escaped');
        assert_ok(
            str_contains($html, htmlspecialchars($xssOrg, ENT_QUOTES, 'UTF-8'))
            && str_contains($html, 'value="draft-preserve-2027"')
            && str_contains($html, 'value="DRFT"')
            && str_contains($html, 'value="2027 Draft Board Election"')
            && str_contains($html, 'value="Member Democracy Portal"')
            && str_contains($html, '<option value="Europe/London" selected>')
            && str_contains($html, 'value="#223344"')
            && str_contains($html, 'value="#abcdef"')
            && str_contains($html, 'value="Bylaws Section 12"')
            && str_contains($html, 'value="Returning Secretariat"')
            && str_contains($html, 'value="UK GDPR &amp; DPA"')
            && (bool)preg_match('/id="election-mode-standalone"[^>]*checked/', $html),
            'All Step 1 fields and standalone election mode are preserved intact'
        );

        // Step 2 preservation + safe registrar_pin handling (never echoed!)
        assert_ok(
            !str_contains($html, 'SUPER-SECRET-PIN-999')
            && str_contains($html, 'id="registrar-pin-reenter-note"'),
            'registrar_pin is never echoed back into HTML and shows a re-entry notice'
        );
        assert_ok(
            str_contains($html, 'value="' . htmlspecialchars($openAt, ENT_QUOTES, 'UTF-8') . '"')
            && str_contains($html, 'value="48"')
            && str_contains($html, 'value="' . htmlspecialchars($closeAt, ENT_QUOTES, 'UTF-8') . '"')
            && str_contains($html, 'value="15"')
            && str_contains($html, '<option value="winners_only" selected>')
            && str_contains($html, '<option value="1/3" selected>')
            && str_contains($html, '<option value="open" selected>')
            && str_contains($html, 'value="' . htmlspecialchars($freezeAt, ENT_QUOTES, 'UTF-8') . '"')
            && str_contains($html, 'value="Freeze 7 days prior"')
            && str_contains($html, '<option value="sandbox" selected>')
            && str_contains($html, 'value="May 1 - May 15, 2027"')
            && str_contains($html, 'value="help@draft.org"')
            && str_contains($html, 'Grace Njeri,grace@draft.org,+254700991,Member,Y')
            && (bool)preg_match('/name="mod_register"[^>]*checked/', $html)
            && !(bool)preg_match('/name="allow_early_voting"[^>]*checked/', $html)
            && !(bool)preg_match('/name="allow_self_nomination"[^>]*checked/', $html),
            'All Step 2 schedule, governance checkboxes, guide fields, and pasted voter CSV rows are preserved intact'
        );

        // File re-attachment notices for all 3 previously attached files
        assert_ok(
            str_contains($html, 'id="org-logo-reattach-note"') && str_contains($html, 'broken_logo.png')
            && str_contains($html, 'id="governing-doc-reattach-note"') && str_contains($html, 'bylaws.pdf')
            && str_contains($html, 'id="voter-csv-file-reattach-note"') && str_contains($html, 'members.csv'),
            'File re-attachment notices render next to all previously attached file inputs'
        );

        // Step 3 exact positions & synced Standard Slate pills
        assert_ok(
            str_contains($html, 'Chairs all board sessions')
            && str_contains($html, 'Audits annual accounts')
            && str_contains($html, 'value="Chaplain"')
            && str_contains($html, 'Community welfare advisor')
            && (bool)preg_match('/class="standard-slate-checkbox" data-slate-key="chairperson" checked/', $html)
            && (bool)preg_match('/class="standard-slate-checkbox" data-slate-key="treasurer" checked/', $html)
            && !(bool)preg_match('/class="standard-slate-checkbox" data-slate-key="assistant_secretary" checked/', $html)
            && !(bool)preg_match('/class="standard-slate-checkbox" data-slate-key="vice_chairperson" checked/', $html),
            'Step 3 restores exact submitted positions and syncs Standard Slate checkboxes'
        );

        // Subsequent clean GET /setup consumes the one-time flash draft so fresh visits start clean
        $cleanNext = http_req('GET', "{$baseUrl}/setup", [], $adminC);
        assert_ok(
            $cleanNext['status'] === 200
            && !str_contains($cleanNext['body'], 'data-has-draft="1"')
            && !str_contains($cleanNext['body'], 'draft-preserve-2027'),
            'One-time draft is cleared on subsequent clean GET /setup'
        );
    });

    // HTTP 26: Codex Pairing Regressions — Receipt shared-device isolation, one-time selections consumption,
    // no-print coercion protection (#182, #183), and explicit no-JS ballot decision + strict runoff_abstain (#188)
    http_test('Receipt consumes selections_summary once, applies no-print, clears on next voter auth, and submit enforces explicit decision', function () use ($baseUrl) {
        $sharedC = [];
        $g1 = http_req('GET', "{$baseUrl}/?token=DEMO-VOTR-0014", [], $sharedC);
        $p1 = http_req('POST', "{$baseUrl}/", [
            'csrf_token' => extract_input($g1['body'], 'csrf_token'),
            'form_proof' => extract_input($g1['body'], 'form_proof'),
            'token'      => 'DEMO-VOTR-0014',
        ], $sharedC);
        assert_ok($p1['status'] === 200, 'Voter 1 opened Demo ballot');
        $cast1 = http_req('POST', "{$baseUrl}/submit", [
            'csrf_token'                => extract_input($p1['body'], 'csrf_token'),
            'token'                     => 'DEMO-VOTR-0014',
            'ballot_type'               => 'primary',
            'require_explicit_decision' => '1',
            'selections'                => ['chairperson' => ['Aaron Brady']],
            'abstain'                   => ['general_committee' => '1'],
            'ballot_form_tail'          => '1',
        ], $sharedC);
        assert_ok($cast1['status'] === 303 && str_contains($cast1['location'], '/receipt?id=DEMO-'), 'Voter 1 ballot redirects to receipt');
        $recUrl = $baseUrl . $cast1['location'];

        // First render displays selections_summary with no-print class & stable data-testid
        $r1 = http_req('GET', $recUrl, [], $sharedC);
        assert_ok(
            $r1['status'] === 200
            && str_contains($r1['body'], 'data-testid="receipt-selections-summary"')
            && str_contains($r1['body'], 'class="no-print receipt-selections-summary"')
            && str_contains($r1['body'], 'Aaron Brady')
            && str_contains($r1['body'], 'Abstained (no selection recorded)'),
            'First authorized render shows no-print selections_summary with chosen candidate and abstention'
        );

        // Second reload on same browser MUST NOT re-display candidate selections (consumed after first render, #182 D-01)
        $r2 = http_req('GET', $recUrl, [], $sharedC);
        assert_ok(
            $r2['status'] === 200
            && str_contains($r2['body'], 'Official Secret Ballot Receipt')
            && !str_contains($r2['body'], 'data-testid="receipt-selections-summary"')
            && !str_contains($r2['body'], 'Aaron Brady'),
            'Second reload retains candidate-free receipt metadata and omits consumed selections_summary'
        );

        // Next voter authenticating on the same shared browser clears prior voter receipt authorization completely (#182 D-01)
        $g2 = http_req('GET', "{$baseUrl}/?token=DEMO-VOTR-0015", [], $sharedC);
        http_req('POST', "{$baseUrl}/", [
            'csrf_token' => extract_input($g2['body'], 'csrf_token'),
            'form_proof' => extract_input($g2['body'], 'form_proof'),
            'token'      => 'DEMO-VOTR-0015',
        ], $sharedC);
        $r3 = http_req('GET', $recUrl, [], $sharedC);
        assert_ok(
            $r3['status'] === 200
            && str_contains($r3['body'], 'Receipt Verification Required')
            && !str_contains($r3['body'], 'Aaron Brady'),
            'Subsequent voter authentication on shared browser invalidates prior voter receipt URL'
        );

        // Malformed scalar abstain payload rejected (#188 D-09)
        $g3 = http_req('GET', "{$baseUrl}/?token=DEMO-VOTR-0016", [], $sharedC);
        $p3 = http_req('POST', "{$baseUrl}/", [
            'csrf_token' => extract_input($g3['body'], 'csrf_token'),
            'form_proof' => extract_input($g3['body'], 'form_proof'),
            'token'      => 'DEMO-VOTR-0016',
        ], $sharedC);
        $badAbst = http_req('POST', "{$baseUrl}/submit", [
            'csrf_token'                => extract_input($p3['body'], 'csrf_token'),
            'token'                     => 'DEMO-VOTR-0016',
            'ballot_type'               => 'primary',
            'require_explicit_decision' => '1',
            'abstain'                   => 'invalid-scalar',
            'ballot_form_tail'          => '1',
        ], $sharedC);
        assert_ok($badAbst['status'] === 303 && !str_contains($badAbst['location'], '/receipt'), 'Non-array abstain payload is rejected without casting');

        // Direct HTTP access to /scripts/prune_telemetry.php blocked with 403
        $scrRes = http_req('GET', "{$baseUrl}/scripts/prune_telemetry.php", [], $sharedC);
        assert_ok($scrRes['status'] === 403, 'Internal /scripts/ directory returns 403 Forbidden over HTTP');
    });

    // HTTP 27: Codex Pairing Regressions — Oversize >256KB pasted CSV not silently truncated (#186),
    // non-string color array never crashes draft recovery (#195), admin logout clears draft (#187),
    // admin purge verifies expected_instance_id (#169 R7-A5), and sandbox /guide shows preview instructions (#169 R7-C5)
    http_test('/setup oversize CSV never silently truncates, array color safe, /admin clears draft & binds purge instance, sandbox /guide copy', function () use ($baseUrl, $adminPass) {
        $adminC = [];
        $setupGet = http_req('GET', "{$baseUrl}/setup", [], $adminC);
        $loginCsrf = extract_input($setupGet['body'], 'login_csrf_token');
        http_req('POST', "{$baseUrl}/setup", [
            'login_csrf_token'  => $loginCsrf,
            'auth_action'       => 'super_admin_login',
            'platform_password' => $adminPass,
        ], $adminC);
        $dash = http_req('GET', "{$baseUrl}/setup", [], $adminC);
        $csrf = extract_input($dash['body'], 'csrf_token');

        // Build >270 KB pasted CSV + trigger a POST failure (reserved slug 'setup') + send non-string primary_color[] (#186, #195)
        $bigLines = ["Name,Email,Phone,Group,Eligible"];
        for ($i = 1; $i <= 4500; $i++) {
            $bigLines[] = sprintf("Member Number %04d,member%04d@oversize-test-org.example.org,+254700%06d,Full Member,Y", $i, $i, $i);
        }
        $bigCsv = implode("\n", $bigLines);
        assert_ok(strlen($bigCsv) > 270000, 'Test CSV exceeds 256 KB draft cap');

        $errPost = http_req('POST', "{$baseUrl}/setup", [
            'csrf_token'        => $csrf,
            'setup_action'      => 'instantiate_tenant',
            'org_name'          => 'Oversize Draft Org',
            'tenant_slug'       => 'setup', // Reserved slug -> fails validation
            'primary_color'     => ['#112233'], // Non-string array -> must NOT crash draft capture (#195)
            'voter_csv_text'    => $bigCsv,
            'registrar_pin'     => 'Pin123456',
            'positions'         => [['title' => 'Chair', 'seats' => '1', 'min' => '1', 'max' => '1']],
        ], $adminC);
        assert_ok($errPost['status'] === 303 && $errPost['location'] === '/setup', 'Oversize + array-color failed POST redirects cleanly without 500');

        $afterErr = http_req('GET', "{$baseUrl}/setup", [], $adminC);
        assert_ok(
            $afterErr['status'] === 200
            && str_contains($afterErr['body'], 'id="voter-csv-oversize-note"')
            && !str_contains($afterErr['body'], 'Member Number 0001'),
            'D-05: Oversize >256KB pasted CSV is omitted with loud alert rather than silently truncated'
        );

        // Trigger a small draft, then log out via /admin -> draft MUST be cleared (#187 D-07)
        $csrf2 = extract_input($afterErr['body'], 'csrf_token');
        http_req('POST', "{$baseUrl}/setup", [
            'csrf_token'        => $csrf2,
            'setup_action'      => 'instantiate_tenant',
            'org_name'          => 'Leaked Draft Check Org',
            'tenant_slug'       => 'admin', // Reserved -> triggers draft capture
            'voter_csv_text'    => "Name,Email\nLeak Test,leak@test.org",
            'registrar_pin'     => 'Pin123456',
            'positions'         => [['title' => 'Chair', 'seats' => '1', 'min' => '1', 'max' => '1']],
        ], $adminC);
        $adminDash = http_req('GET', "{$baseUrl}/admin", [], $adminC);
        $adminCsrf = extract_input($adminDash['body'], 'csrf_token');
        http_req('POST', "{$baseUrl}/admin", [
            'csrf_token'   => $adminCsrf,
            'admin_action' => 'logout',
        ], $adminC);
        // Re-sign in and verify previous draft did NOT survive logout/login transition
        $reLoginGet = http_req('GET', "{$baseUrl}/setup", [], $adminC);
        $reLoginCsrf = extract_input($reLoginGet['body'], 'login_csrf_token');
        http_req('POST', "{$baseUrl}/setup", [
            'login_csrf_token'  => $reLoginCsrf,
            'auth_action'       => 'super_admin_login',
            'platform_password' => $adminPass,
        ], $adminC);
        $reDash = http_req('GET', "{$baseUrl}/setup", [], $adminC);
        assert_ok(
            !str_contains($reDash['body'], 'Leaked Draft Check Org') && !str_contains($reDash['body'], 'leak@test.org'),
            'D-07: /admin logout and re-login clears setup_wizard_draft completely'
        );

        // Instantiate a sandbox org and verify /guide shows sandbox preview instructions (#169 R7-C5)
        // AND /admin purge form includes expected_instance_id and rejects stale instance (#169 R7-A5)
        $sbSlug = 'sb-guide-' . bin2hex(random_bytes(3));
        $csrf3 = extract_input($reDash['body'], 'csrf_token');
        $mkSb = http_req('POST', "{$baseUrl}/setup", [
            'csrf_token'             => $csrf3,
            'setup_action'           => 'instantiate_tenant',
            'org_name'               => 'Sandbox Guide Org',
            'tenant_slug'            => $sbSlug,
            'short_code'             => 'SBGO',
            'initial_billing_status' => 'sandbox',
            'mod_guide_present'      => '1',
            'mod_guide'              => '1',
            'voter_csv_text'         => "Name,Email\nAlice S,a@sbgo.org",
            'registrar_pin'          => 'Pin123456',
            'positions'              => [['title' => 'Chair', 'seats' => '1', 'min' => '1', 'max' => '1']],
        ], $adminC);
        assert_ok($mkSb['status'] === 303, 'Sandbox org instantiated cleanly');

        $sbGuide = http_req('GET', "{$baseUrl}/{$sbSlug}/guide", [], $adminC);
        assert_ok(
            $sbGuide['status'] === 200
            && str_contains($sbGuide['body'], 'SBGO-TEST-PREVIEW')
            && str_contains($sbGuide['body'], 'Unpaid Sandbox / Preview Mode'),
            'R7-C5: Unpaid Sandbox /guide displays sandbox preview code instructions instead of live 6+6 email instructions'
        );

        $admPage = http_req('GET', "{$baseUrl}/admin", [], $adminC);
        $sbInst = extract_purge_instance_id($admPage['body'], $sbSlug);
        assert_ok($sbInst !== '', 'R7-A5/#214: /admin purge trigger embeds non-empty data-purge-instance-id for tenant');
        assert_ok(
            str_contains($admPage['body'], 'id="ee-purge-confirm-modal"')
            && str_contains($admPage['body'], 'id="purge-modal-step-1"')
            && str_contains($admPage['body'], 'id="purge-confirm-name-input"')
            && str_contains($admPage['body'], 'data-open-purge-modal="1"')
            && str_contains($admPage['body'], '/assets/js/purge-confirm-modal.js'),
            '#214: /admin renders persistent 2-step purge confirmation modal and external strict-CSP script'
        );
        $setupPurgePage = http_req('GET', "{$baseUrl}/setup", [], $adminC);
        assert_ok(
            str_contains($setupPurgePage['body'], 'id="ee-purge-confirm-modal"')
            && extract_purge_instance_id($setupPurgePage['body'], $sbSlug) === $sbInst,
            '#214: /setup also renders persistent 2-step purge confirmation modal with matching instanceId'
        );

        $admCsrf2 = extract_input($admPage['body'], 'csrf_token');
        $emptyPurge = http_req('POST', "{$baseUrl}/admin", [
            'csrf_token'           => $admCsrf2,
            'admin_action'         => 'purge_tenant',
            'slug'                 => $sbSlug,
            'expected_instance_id' => '',
            'confirm_org_name'     => 'Sandbox Guide Org',
        ], $adminC);
        assert_ok($emptyPurge['status'] === 303, 'Empty expected_instance_id purge redirects back');
        assert_ok(http_req('GET', "{$baseUrl}/{$sbSlug}/guide", [], $adminC)['status'] === 200, 'R7-A5: Organization intact when expected_instance_id is empty');

        $badPurge = http_req('POST', "{$baseUrl}/admin", [
            'csrf_token'           => $admCsrf2,
            'admin_action'         => 'purge_tenant',
            'slug'                 => $sbSlug,
            'expected_instance_id' => 'stale-instance-id-mismatch',
            'confirm_org_name'     => 'Sandbox Guide Org',
        ], $adminC);
        assert_ok($badPurge['status'] === 303, 'Stale purge redirects back');
        $stillExists = http_req('GET', "{$baseUrl}/{$sbSlug}/guide", [], $adminC);
        assert_ok($stillExists['status'] === 200, 'R7-A5: Organization remains intact when /admin purge receives mismatched expected_instance_id');

        // #214: Missing, wrong, or wrong-case confirm_org_name MUST be rejected server-side on both /admin and /setup
        $missingConfirm = http_req('POST', "{$baseUrl}/admin", [
            'csrf_token'           => $admCsrf2,
            'admin_action'         => 'purge_tenant',
            'slug'                 => $sbSlug,
            'expected_instance_id' => $sbInst,
        ], $adminC);
        assert_ok($missingConfirm['status'] === 303, '#214: Missing confirm_org_name redirects back');
        $admErrPage = http_req('GET', "{$baseUrl}/admin", [], $adminC);
        assert_ok(str_contains($admErrPage['body'], 'Purge cancelled: You must type the exact organization name'), '#214: Flash error explains exact org-name confirmation requirement');
        assert_ok(http_req('GET', "{$baseUrl}/{$sbSlug}/guide", [], $adminC)['status'] === 200, '#214: Organization intact when confirm_org_name is missing');

        $wrongCaseConfirm = http_req('POST', "{$baseUrl}/admin", [
            'csrf_token'           => $admCsrf2,
            'admin_action'         => 'purge_tenant',
            'slug'                 => $sbSlug,
            'expected_instance_id' => $sbInst,
            'confirm_org_name'     => 'sandbox guide org',
        ], $adminC);
        assert_ok($wrongCaseConfirm['status'] === 303, '#214: Wrong-case confirm_org_name redirects back');
        assert_ok(http_req('GET', "{$baseUrl}/{$sbSlug}/guide", [], $adminC)['status'] === 200, '#214: Organization intact when confirm_org_name case does not match exactly');

        $setupCsrfPurge = extract_input($setupPurgePage['body'], 'csrf_token');
        $setupWrongConfirm = http_req('POST', "{$baseUrl}/setup", [
            'csrf_token'           => $setupCsrfPurge,
            'setup_action'         => 'purge_tenant',
            'slug'                 => $sbSlug,
            'expected_instance_id' => $sbInst,
            'confirm_org_name'     => 'Wrong Org Name',
        ], $adminC);
        assert_ok($setupWrongConfirm['status'] === 303, '#214: /setup purge with wrong confirm_org_name redirects back');
        assert_ok(http_req('GET', "{$baseUrl}/{$sbSlug}/guide", [], $adminC)['status'] === 200, '#214: Organization intact after /setup purge with wrong confirm_org_name');

        $goodPurge = http_req('POST', "{$baseUrl}/admin", [
            'csrf_token'           => $admCsrf2,
            'admin_action'         => 'purge_tenant',
            'slug'                 => $sbSlug,
            'expected_instance_id' => $sbInst,
            'confirm_org_name'     => 'Sandbox Guide Org',
        ], $adminC);
        assert_ok($goodPurge['status'] === 303, 'Matching expected_instance_id and confirm_org_name purge redirects cleanly');
        assert_ok(http_req('GET', "{$baseUrl}/{$sbSlug}/guide", [], $adminC)['status'] === 404, 'R7-A5/#214: Organization purged cleanly when expected_instance_id and exact org name match');
    });

    // =========================================================================
    // HTTP TEST 28: Section 29 /privacy (#201), /verify Bulletin Board & Bundle (#206), Read-Only /scrutineer RBAC (#207)
    // =========================================================================
    http_test('Section 29 /privacy, Public /verify Bulletin Board & Isolated Read-Only /scrutineer Console', function () use ($baseUrl, $adminPass) {
        $pubC = [];
        $adminC = [];
        $scrutC = [];
        $roC = [];

        // 28a. Root /privacy returns 200 with Section 29 Controller/Processor, Sub-Processor & Retention tables and zero external CDN links
        $rootPriv = http_req('GET', "{$baseUrl}/privacy", [], $pubC);
        assert_ok(
            $rootPriv['status'] === 200
            && str_contains($rootPriv['body'], 'Section 29 of the Kenya Data Protection Act, 2019')
            && str_contains($rootPriv['body'], 'Angry Hosting')
            && str_contains($rootPriv['body'], 'Cloudflare')
            && str_contains($rootPriv['body'], 'Office of the Data Protection Commissioner'),
            '#201: Root /privacy serves non-collapsed Section 29 notice with sub-processor & retention tables'
        );
        assert_ok(
            !preg_match('#<(?:link|script)\b[^>]*(?:href|src)="https?://#i', $rootPriv['body']),
            '#201: /privacy loads zero external CDN stylesheets or scripts'
        );

        // 28b. Instantiate an active organization with a dedicated Scrutineer PIN & max_proxies_per_holder=2
        $sGet = http_req('GET', "{$baseUrl}/setup", [], $adminC);
        $sLoginCsrf = extract_input($sGet['body'], 'login_csrf_token');
        http_req('POST', "{$baseUrl}/setup", [
            'login_csrf_token'  => $sLoginCsrf,
            'auth_action'       => 'super_admin_login',
            'platform_password' => $adminPass,
        ], $adminC);
        $sWizard = http_req('GET', "{$baseUrl}/setup", [], $adminC);
        $sCsrf = extract_input($sWizard['body'], 'csrf_token');

        $vSlug = 'verif-scrut-' . bin2hex(random_bytes(3));
        $mkOrg = http_req('POST', "{$baseUrl}/setup", [
            'csrf_token'             => $sCsrf,
            'setup_action'           => 'instantiate_tenant',
            'election_mode'          => 'agm',
            'org_name'               => 'Verifiable Guild Kenya',
            'tenant_slug'            => $vSlug,
            'short_code'             => 'VGK',
            'election_title'         => 'VGK AGM 2027',
            'polls_open_at'          => date('Y-m-d\TH:i', time() - 3600),
            'tally_reveal_delay_min' => '0',
            'quorum_preset'          => 'none',
            'polls_status_override'  => 'open',
            'max_proxies_per_holder' => '2',
            'registrar_pin'          => 'VgkRoPin#2027',
            'scrutineer_pin'         => 'VgkScrut#2027',
            'initial_billing_status' => 'active',
            'mod_safeguards'         => '1',
            'voter_csv_text'         => "Name,Email,Phone,Group,Eligible\nAmina K,amina.secret@vgk.org,+254701001,Member,Y\nBrian O,brian.secret@vgk.org,+254701002,Member,Y",
            'positions'              => [[
                'title'      => 'Chairperson',
                'seats'      => '1',
                'min'        => '1',
                'max'        => '1',
                'candidates' => [
                    ['name' => 'Candidate Alpha'],
                    ['name' => 'Candidate Beta'],
                ],
            ]],
        ], $adminC);
        assert_ok($mkOrg['status'] === 303, 'Instantiated /' . $vSlug . '/ with Scrutineer PIN');

        // 28c. Tenant /<slug>/privacy renders organization-specific Data Controller details
        $tPriv = http_req('GET', "{$baseUrl}/{$vSlug}/privacy", [], $pubC);
        assert_ok(
            $tPriv['status'] === 200
            && str_contains($tPriv['body'], 'Verifiable Guild Kenya')
            && str_contains($tPriv['body'], 'Data Controller'),
            '#201: Tenant /<slug>/privacy contextualizes organization as Data Controller'
        );

        // 28d. Scrutineer console sign-in, read-only visibility, zero PII/tallies & strict isolation from RO/Telemetry
        $scGet = http_req('GET', "{$baseUrl}/{$vSlug}/scrutineer", [], $scrutC);
        $scCsrf = extract_input($scGet['body'], 'scrutineer_csrf');
        assert_ok($scGet['status'] === 200 && $scCsrf !== '', '#207: Scrutineer login gate renders');

        $scBad = http_req('POST', "{$baseUrl}/{$vSlug}/scrutineer", [
            'scrutineer_csrf' => $scCsrf,
            'action'          => 'scrutineer_login',
            'scrutineer_pin'  => 'VgkRoPin#2027', // RO PIN must NOT unlock scrutineer console
        ], $scrutC);
        assert_ok(str_contains($scBad['body'], 'Invalid Scrutineer PIN'), '#207: RO PIN rejected by Scrutineer login');

        $scLogin = http_req('POST', "{$baseUrl}/{$vSlug}/scrutineer", [
            'scrutineer_csrf' => $scCsrf,
            'action'          => 'scrutineer_login',
            'scrutineer_pin'  => 'VgkScrut#2027',
        ], $scrutC);
        assert_ok($scLogin['status'] === 303, '#207: Valid Scrutineer PIN redirects cleanly');

        $scFeed = http_req('GET', "{$baseUrl}/{$vSlug}/scrutineer", [], $scrutC);
        assert_ok(
            $scFeed['status'] === 200
            && str_contains($scFeed['body'], 'Independent Audit Feed')
            && str_contains($scFeed['body'], 'LIVE MERKLE ROOT')
            && !str_contains($scFeed['body'], 'amina.secret@vgk.org')
            && !str_contains($scFeed['body'], 'Candidate Alpha'),
            '#207: Scrutineer console shows live Merkle root & turnout with ZERO voter emails and ZERO interim tallies'
        );

        // Scrutineer session MUST NOT have access to /telemetry or RO /results dashboard
        $scTel = http_req('GET', "{$baseUrl}/{$vSlug}/telemetry", [], $scrutC);
        assert_ok($scTel['status'] === 403, '#207: Scrutineer session denied HTTP 403 on /telemetry');
        $scRo = http_req('GET', "{$baseUrl}/{$vSlug}/results", [], $scrutC);
        assert_ok(
            str_contains($scRo['body'], 'Returning Officer') && str_contains($scRo['body'], 'ro-pin-input'),
            '#207: Scrutineer session does not inherit RO privileges on /results'
        );

        // 28e. Finalize design as RO, cast a ballot, verify /verify + ?download=verify_bundle gates before and after closure
        $roGet = http_req('GET', "{$baseUrl}/{$vSlug}/results", [], $roC);
        $roLoginCsrf = extract_input($roGet['body'], 'login_csrf_token');
        http_req('POST', "{$baseUrl}/{$vSlug}/results", [
            'login_csrf_token' => $roLoginCsrf,
            'pin'              => 'VgkRoPin#2027',
        ], $roC);
        $roDash = http_req('GET', "{$baseUrl}/{$vSlug}/results", [], $roC);
        assert_ok(str_contains($roDash['body'], 'Pre-Flight Election Day Readiness Check'), '#209: RO Review Mode renders Pre-Flight Readiness Check');
        $roCsrf = extract_input($roDash['body'], 'csrf_token');

        http_req('POST', "{$baseUrl}/{$vSlug}/results", [
            'csrf_token'      => $roCsrf,
            'action'          => 'finalize_design',
            'reset_test_data' => '1',
        ], $roC);

        // Export voter codes CSV as RO to grab Amina's live access code
        $csvRes = http_req('GET', "{$baseUrl}/{$vSlug}/results?export=dispatch", [], $roC);
        preg_match('/VGK-[A-Z0-9]{6}-[A-Z0-9]{6}/', $csvRes['body'], $codeM);
        assert_ok(!empty($codeM[0]), 'Retrieved live voter access code for verification test');

        $vC = [];
        $vGet = http_req('GET', "{$baseUrl}/{$vSlug}/", [], $vC);
        $vCsrf = extract_input($vGet['body'], 'csrf_token');
        $vProof = extract_input($vGet['body'], 'form_proof');
        $vBallot = http_req('POST', "{$baseUrl}/{$vSlug}/", [
            'csrf_token' => $vCsrf,
            'form_proof' => $vProof,
            'token'      => $codeM[0],
        ], $vC);
        $bCsrf = extract_input($vBallot['body'], 'csrf_token');
        $castResp = http_req('POST', "{$baseUrl}/{$vSlug}/submit", [
            'csrf_token'       => $bCsrf,
            'token'            => $codeM[0],
            'ballot_type'      => 'primary',
            'selections'       => ['chairperson' => ['Candidate Alpha']],
            'ballot_form_tail' => '1',
        ], $vC);
        assert_ok($castResp['status'] === 303 && str_contains($castResp['location'], '/receipt?id=VGK-'), '#206: Cast ballot redirects to receipt');
        preg_match('/VGK-[0-9A-F]{12,16}/', $castResp['location'], $bidM);
        assert_ok(!empty($bidM[0]), '#206: Cast ballot issued valid ballot receipt ID');
        $ballotRef = $bidM[0];

        // Before closure: ?download=verify_bundle must return 403 and public /verify lookup must stay gated
        $bundlePre = http_req('GET', "{$baseUrl}/{$vSlug}/report?download=verify_bundle", [], $pubC);
        assert_ok($bundlePre['status'] === 403, '#206: Verification bundle gated with HTTP 403 before poll closure');
        $verPre = http_req('GET', "{$baseUrl}/{$vSlug}/verify?ballot_id=" . urlencode($ballotRef), [], $pubC);
        assert_ok($verPre['status'] === 200 && str_contains($verPre['body'], 'opens automatically once polls are formally closed'), '#206: Public receipt lookup gated before poll closure');

        // Close polls & publish results
        http_req('POST', "{$baseUrl}/{$vSlug}/results", [
            'csrf_token' => $roCsrf,
            'action'     => 'close_polls',
        ], $roC);
        http_req('POST', "{$baseUrl}/{$vSlug}/results", [
            'csrf_token'         => $roCsrf,
            'action'             => 'publish_results',
            'publish_state'      => '1',
            'public_report_mode' => 'full_tally',
        ], $roC);

        // After closure & publication: /verify confirms receipt inclusion and ?download=verify_bundle returns verified JSON
        $verPost = http_req('GET', "{$baseUrl}/{$vSlug}/verify?ballot_id=" . urlencode($ballotRef), [], $pubC);
        assert_ok(
            $verPost['status'] === 200
            && str_contains($verPost['body'], 'Receipt Verified on Immutable Ledger')
            && !str_contains($verPost['body'], 'Candidate Alpha'),
            '#206: Public /verify confirms receipt inclusion after closure without exposing selections'
        );
        $bundlePost = http_req('GET', "{$baseUrl}/{$vSlug}/report?download=verify_bundle", [], $pubC);
        $bundleJson = json_decode($bundlePost['body'], true);
        assert_ok(
            $bundlePost['status'] === 200
            && is_array($bundleJson)
            && !empty($bundleJson['signature_verified'])
            && !empty($bundleJson['invariants']['ok'])
            && (int)($bundleJson['ballots_count'] ?? 0) === 1,
            '#206/#210: Public ?download=verify_bundle returns valid JSON with verified signature & invariants'
        );
    });

    // =========================================================================
    // HTTP TEST 29: Returning Officer Nominee Congratulation, Accept/Decline & Write-Up/Photo Email (#216)
    // =========================================================================
    http_test('Returning Officer nominee congratulation, accept/decline & write-up/photo email (#216)', function () use ($baseUrl) {
        // 29a. Unauthenticated POST cannot send nominee notices
        $anonC = [];
        $unauthPost = http_req('POST', "{$baseUrl}/nominations", [
            'csrf_token'       => 'fake',
            'committee_action' => 'send_nominee_notice',
            'notice_scope'     => 'all_unnotified',
        ], $anonC);
        assert_ok(str_contains($unauthPost['body'], 'Electoral Committee Sign-In'), '#216: Unauthenticated send_nominee_notice blocked');

        // 29b. Authenticate as Demo Returning Officer / Committee (PIN 246810) and reset nominations cleanly
        $roC = [];
        $nGet = http_req('GET', "{$baseUrl}/nominations", [], $roC);
        $nLoginCsrf = extract_input($nGet['body'], 'login_csrf_token');
        http_req('POST', "{$baseUrl}/nominations", [
            'login_csrf_token' => $nLoginCsrf,
            'pin'              => '246810',
        ], $roC);
        $dash = http_req('GET', "{$baseUrl}/nominations", [], $roC);
        $csrf = extract_input($dash['body'], 'csrf_token');
        assert_ok($csrf !== '' && str_contains($dash['body'], 'Confidential Nominations Register'), '#216: Signed into /nominations console');

        http_req('POST', "{$baseUrl}/nominations", [
            'csrf_token'       => $csrf,
            'committee_action' => 'reset_nominations',
        ], $roC);
        $dashClean = http_req('GET', "{$baseUrl}/nominations", [], $roC);
        $csrf = extract_input($dashClean['body'], 'csrf_token');

        // Extract first 3 member voter IDs and first position ID from the floor-nomination selects
        preg_match('/<select id="comm-add-pos"[^>]*>.*?<option value="([^"]+)"/s', $dashClean['body'], $mPos);
        $posId = $mPos[1] ?? '';
        preg_match_all('/<select id="comm-add-member"[^>]*>(.*?)<\/select>/s', $dashClean['body'], $mSel);
        preg_match_all('/<option value="(\d+)">([^<]+)<\/option>/', $mSel[1][0] ?? '', $mVoters);
        assert_ok($posId !== '' && count($mVoters[1]) >= 3, '#216: Found Demo position and >= 3 good-standing members');
        $v1 = $mVoters[1][0];
        $v2 = $mVoters[1][1];
        $v3 = $mVoters[1][2];

        // Add v1 & v2 as floor nominations; decline v2
        http_req('POST', "{$baseUrl}/nominations", [
            'csrf_token'       => $csrf,
            'committee_action' => 'add_committee_nomination',
            'position_id'      => $posId,
            'nominee_voter_id' => $v1,
        ], $roC);
        http_req('POST', "{$baseUrl}/nominations", [
            'csrf_token'       => $csrf,
            'committee_action' => 'add_committee_nomination',
            'position_id'      => $posId,
            'nominee_voter_id' => $v2,
        ], $roC);
        http_req('POST', "{$baseUrl}/nominations", [
            'csrf_token'       => $csrf,
            'committee_action' => 'set_decision',
            'position_id'      => $posId,
            'nominee_voter_id' => $v2,
            'decision_status'  => 'declined',
        ], $roC);

        $regPage = http_req('GET', "{$baseUrl}/nominations", [], $roC);
        assert_ok(str_contains($regPage['body'], 'Email Nominee'), '#216: Section 1 renders Email Nominee button');
        assert_ok(str_contains($regPage['body'], 'Email All Unnotified Nominees (1)'), '#216: Bulk button counts only non-declined unnotified nominees with email');

        // 29c. Declined nominee v2 cannot be emailed via single send_nominee_notice
        http_req('POST', "{$baseUrl}/nominations", [
            'csrf_token'       => $csrf,
            'committee_action' => 'send_nominee_notice',
            'notice_scope'     => 'single',
            'position_id'      => $posId,
            'nominee_voter_id' => $v2,
        ], $roC);
        $afterDeclined = http_req('GET', "{$baseUrl}/nominations", [], $roC);
        assert_ok(str_contains($afterDeclined['body'], 'No eligible nominees needed a nomination notification email'), '#216: Declined nominee skipped on single send_nominee_notice');

        // 29d. Single send_nominee_notice to pending nominee v1 sends standard congratulation/accept-decline/photo+writeup email
        http_req('POST', "{$baseUrl}/nominations", [
            'csrf_token'       => $csrf,
            'committee_action' => 'send_nominee_notice',
            'notice_scope'     => 'single',
            'position_id'      => $posId,
            'nominee_voter_id' => $v1,
        ], $roC);
        $afterV1 = http_req('GET', "{$baseUrl}/nominations", [], $roC);
        assert_ok(
            str_contains($afterV1['body'], 'Nomination congratulation &amp; acceptance notice sent to 1 nominee.')
            && str_contains($afterV1['body'], 'Last Nomination Notice Email (simulated)')
            && str_contains($afterV1['body'], 'Congratulations! You have been nominated')
            && str_contains($afterV1['body'], 'ACCEPT or DECLINE')
            && str_contains($afterV1['body'], 'passport-style photograph')
            && str_contains($afterV1['body'], 'write-up')
            && str_contains($afterV1['body'], 'Resend Notice'),
            '#216: Single send_nominee_notice simulates standard congratulation email, renders preview, and updates button to Resend Notice'
        );

        // 29e. Add v3 and bulk-email unnotified -> sends strictly to v3 (1 nominee), skipping already-notified v1 and declined v2
        http_req('POST', "{$baseUrl}/nominations", [
            'csrf_token'       => $csrf,
            'committee_action' => 'add_committee_nomination',
            'position_id'      => $posId,
            'nominee_voter_id' => $v3,
        ], $roC);
        http_req('POST', "{$baseUrl}/nominations", [
            'csrf_token'       => $csrf,
            'committee_action' => 'send_nominee_notice',
            'notice_scope'     => 'all_unnotified',
        ], $roC);
        $afterBulk = http_req('GET', "{$baseUrl}/nominations", [], $roC);
        assert_ok(
            str_contains($afterBulk['body'], 'Nomination congratulation &amp; acceptance notice sent to 1 nominee.'),
            '#216: Bulk all_unnotified emails only newly added unnotified nominee (skips notified & declined)'
        );

        // Clean up demo nominations
        http_req('POST', "{$baseUrl}/nominations", [
            'csrf_token'       => $csrf,
            'committee_action' => 'reset_nominations',
        ], $roC);
    });

    // =========================================================================
    // HTTP TEST 30: Codex Pairing Hardening — Single-Use Invite Replay (#218),
    //               Unpublished/Orphan Media Gate (#219), Admin Overdue Retention Scrub (#221)
    // =========================================================================
    http_test('Codex Pairing Hardening: single-use invite replay block, media publication gate & admin retention scrub (#218, #219, #221)', function () use ($baseUrl, $adminPass, $tmpBase) {
        $adminC = [];
        $sGet = http_req('GET', "{$baseUrl}/setup", [], $adminC);
        $sLoginCsrf = extract_input($sGet['body'], 'login_csrf_token');
        http_req('POST', "{$baseUrl}/setup", [
            'login_csrf_token'  => $sLoginCsrf,
            'auth_action'       => 'super_admin_login',
            'platform_password' => $adminPass,
        ], $adminC);
        $setupPage = http_req('GET', "{$baseUrl}/setup", [], $adminC);
        $setupCsrf = extract_input($setupPage['body'], 'csrf_token');

        $slug = 'codex-http-' . bin2hex(random_bytes(3));
        $futureOpen = date('Y-m-d\TH:i', time() + 86400 * 5);
        http_req('POST', "{$baseUrl}/setup", [
            'csrf_token'             => $setupCsrf,
            'setup_action'           => 'instantiate_tenant',
            'election_mode'          => 'standalone',
            'org_name'               => 'Codex HTTP Hardening Org',
            'tenant_slug'            => $slug,
            'short_code'             => 'CHHO',
            'election_title'         => 'CHHO 2027',
            'polls_open_at'          => $futureOpen,
            'tally_reveal_delay_min' => '0',
            'quorum_preset'          => 'none',
            'registrar_pin'          => 'CHHO-PIN-2027',
            'initial_billing_status' => 'active',
            'mod_nominations_present'=> '1',
            'mod_nominations'        => '1',
            'mod_nominees_present'   => '1',
            'mod_nominees'           => '1',
            'voter_csv_text'         => "Alice One,alice@chho.org,Y\nBob Two,bob@chho.org,Y",
            'positions'              => [['title' => 'Chair', 'seats' => '1', 'min' => '1', 'max' => '1']],
        ], $adminC);

        // 30a (#219 H-02): Unpublished nominee draft photo returns 404 anonymously, 200 private/no-store to RO, 200 public after publication; orphan file returns 404
        $roC = [];
        $nGet = http_req('GET', "{$baseUrl}/{$slug}/nominations", [], $roC);
        $nLoginCsrf = extract_input($nGet['body'], 'login_csrf_token');
        http_req('POST', "{$baseUrl}/{$slug}/nominations", [
            'login_csrf_token' => $nLoginCsrf,
            'pin'              => 'CHHO-PIN-2027',
        ], $roC);
        $nDash = http_req('GET', "{$baseUrl}/{$slug}/nominations", [], $roC);
        $nCsrf = extract_input($nDash['body'], 'csrf_token');
        preg_match('/<select id="comm-add-pos"[^>]*>.*?<option value="([^"]+)"/s', $nDash['body'], $mp);
        preg_match('/<select id="comm-add-member"[^>]*>.*?<option value="(\d+)"/s', $nDash['body'], $mv);
        $posId = $mp[1] ?? 'chair';
        $nomVid = $mv[1] ?? '1';

        http_req('POST', "{$baseUrl}/{$slug}/nominations", [
            'csrf_token'       => $nCsrf,
            'committee_action' => 'add_committee_nomination',
            'position_id'      => $posId,
            'nominee_voter_id' => $nomVid,
        ], $roC);
        http_req('POST', "{$baseUrl}/{$slug}/nominations", [
            'csrf_token'       => $nCsrf,
            'committee_action' => 'set_decision',
            'position_id'      => $posId,
            'nominee_voter_id' => $nomVid,
            'decision_status'  => 'accepted',
        ], $roC);

        // Create a valid 10x10 PNG in memory and upload as draft nominee photo (BEFORE publishing)
        $img = imagecreatetruecolor(10, 10);
        ob_start();
        imagepng($img);
        $pngBytes = (string)ob_get_clean();
        imagedestroy($img);

        http_multipart_post("{$baseUrl}/{$slug}/nominations", [
            'csrf_token'       => $nCsrf,
            'committee_action' => 'update_nominee_manual',
            'position_id'      => $posId,
            'nominee_voter_id' => $nomVid,
            'writeup_text'     => 'Draft manifesto for Alice.',
        ], [
            'nominee_photo' => [
                'filename'     => 'alice.png',
                'content_type' => 'image/png',
                'content'      => $pngBytes,
            ],
        ], $roC);

        $nAfterUp = http_req('GET', "{$baseUrl}/{$slug}/nominations", [], $roC);
        assert_ok(preg_match('#/' . preg_quote($slug, '#') . '/media/(nom_[a-zA-Z0-9_-]+\.(?:png|jpg|jpeg|webp))#', $nAfterUp['body'], $mPhoto) === 1, '#219: Extracted draft nominee photo URL');
        $draftFile = $mPhoto[1];

        $anonC = [];
        $anonDraft = http_req('GET', "{$baseUrl}/{$slug}/media/{$draftFile}", [], $anonC);
        assert_ok($anonDraft['status'] === 404, '#219: Unpublished nominee draft photo returns HTTP 404 to anonymous visitor');

        $roDraft = http_req('GET', "{$baseUrl}/{$slug}/media/{$draftFile}", [], $roC);
        $roDraftHeaders = implode("\n", $roDraft['headers']);
        assert_ok(
            $roDraft['status'] === 200 && stripos($roDraftHeaders, 'private, no-store') !== false,
            '#219: Authenticated RO can preview draft nominee photo with Cache-Control: private, no-store'
        );

        // Drop an unreferenced orphan file in uploads/ -> MUST return 404 even for authenticated RO
        $uploadsDir = "{$tmpBase}/tenants/{$slug}/uploads";
        file_put_contents("{$uploadsDir}/orphan_unlisted.png", $pngBytes);
        $roOrphan = http_req('GET', "{$baseUrl}/{$slug}/media/orphan_unlisted.png", [], $roC);
        assert_ok($roOrphan['status'] === 404, '#219: Unlisted/orphan file on disk returns HTTP 404 even for authenticated RO');

        // Publish accepted nominees -> draft photo is now publicly accessible with immediate revalidation + ETag
        http_req('POST', "{$baseUrl}/{$slug}/nominations", [
            'csrf_token'       => $nCsrf,
            'committee_action' => 'submit_populate_nominees',
        ], $roC);
        $anonPub = http_req('GET', "{$baseUrl}/{$slug}/media/{$draftFile}", [], $anonC);
        $anonPubHeaders = implode("\n", $anonPub['headers']);
        assert_ok(
            $anonPub['status'] === 200
            && stripos($anonPubHeaders, 'public, no-cache, must-revalidate') !== false
            && preg_match('/^ETag:\s*("[^"]+")/im', $anonPubHeaders, $mEtag) === 1,
            '#219: Published nominee photo serves publicly with no-cache, must-revalidate and strong ETag'
        );
        $reval304 = http_req('GET', "{$baseUrl}/{$slug}/media/{$draftFile}", [], $anonC, ['If-None-Match: ' . $mEtag[1]]);
        assert_ok($reval304['status'] === 304, '#219: Conditional ETag revalidation returns HTTP 304');

        // Withdrawal lifecycle: decline nominee & re-publish -> photo immediately 404s and unreferenced file is pruned
        http_req('POST', "{$baseUrl}/{$slug}/nominations", [
            'csrf_token'       => $nCsrf,
            'committee_action' => 'set_decision',
            'position_id'      => $posId,
            'nominee_voter_id' => $nomVid,
            'decision_status'  => 'declined',
        ], $roC);
        http_req('POST', "{$baseUrl}/{$slug}/nominations", [
            'csrf_token'       => $nCsrf,
            'committee_action' => 'submit_populate_nominees',
        ], $roC);
        assert_ok(http_req('GET', "{$baseUrl}/{$slug}/media/{$draftFile}", [], $anonC)['status'] === 404, '#219: Withdrawn nominee photo immediately returns HTTP 404 anonymously');
        assert_ok(http_req('GET', "{$baseUrl}/{$slug}/media/{$draftFile}", [], $roC)['status'] === 404, '#219: Withdrawn nominee photo returns HTTP 404 to RO too');
        assert_ok(!is_file("{$uploadsDir}/{$draftFile}"), '#219: Unreferenced withdrawn nominee photo pruned from uploads/');

        // Re-accept & re-populate nominee so ballot has a candidate for 30b single-use invite test
        http_req('POST', "{$baseUrl}/{$slug}/nominations", [
            'csrf_token'       => $nCsrf,
            'committee_action' => 'set_decision',
            'position_id'      => $posId,
            'nominee_voter_id' => $nomVid,
            'decision_status'  => 'accepted',
        ], $roC);
        http_req('POST', "{$baseUrl}/{$slug}/nominations", [
            'csrf_token'       => $nCsrf,
            'committee_action' => 'submit_populate_nominees',
        ], $roC);

        // Open polls and finalize portal design so official voting & signed ?invite= interstitial are live
        $rDash = http_req('GET', "{$baseUrl}/{$slug}/results", [], $roC);
        $rCsrf = extract_input($rDash['body'], 'csrf_token');
        $openNowNairobi = (new DateTimeImmutable('-5 minutes', new DateTimeZone('Africa/Nairobi')))->format('Y-m-d\TH:i');
        http_req('POST', "{$baseUrl}/{$slug}/results", [
            'csrf_token'          => $rCsrf,
            'action'              => 'update_timings',
            'polls_open_at'       => $openNowNairobi,
            'voting_window_hours' => '48',
        ], $roC);
        http_req('POST', "{$baseUrl}/{$slug}/results", [
            'csrf_token'      => $rCsrf,
            'action'          => 'finalize_design',
            'reset_test_data' => '1',
        ], $roC);

        // 30b (#218 H-01): Single-use invite link works once, then replay from a second session is rejected
        $csvRes = http_req('GET', "{$baseUrl}/setup?download=dispatch_csv&slug={$slug}", [], $adminC);
        assert_ok(preg_match('/\?invite=([A-Za-z0-9._%-]+)/', $csvRes['body'], $mInv) === 1, '#218: Extracted signed invite from dispatch CSV');
        $invTok = rawurldecode($mInv[1]);

        $v1C = [];
        $g1 = http_req('GET', "{$baseUrl}/{$slug}/?invite=" . rawurlencode($invTok), [], $v1C);
        assert_ok($g1['status'] === 200 && str_contains($g1['body'], 'invite_token'), '#218: First GET ?invite= shows confirmation interstitial');
        $g2 = http_req('GET', "{$baseUrl}/{$slug}/?invite=" . rawurlencode($invTok), [], $v1C);
        assert_ok($g2['status'] === 200 && str_contains($g2['body'], 'invite_token'), '#218: Second GET ?invite= still works (GET is non-mutating)');

        $v1Csrf = extract_input($g1['body'], 'csrf_token');
        $p1 = http_req('POST', "{$baseUrl}/{$slug}/", [
            'csrf_token'   => $v1Csrf,
            'invite_token' => $invTok,
        ], $v1C);
        assert_ok($p1['status'] === 200 && str_contains($p1['body'], 'Alice One') && !str_contains($p1['body'], 'already been used'), '#218: First POST redemption authenticates voter cleanly');

        // Attacker / second holder attempts to replay the same invite link
        $attackerC = [];
        $gReplay = http_req('GET', "{$baseUrl}/{$slug}/?invite=" . rawurlencode($invTok), [], $attackerC);
        assert_ok(str_contains($gReplay['body'], 'already been used, revoked, or has expired'), '#218: Consumed invite rejected on GET preview');
        $attCsrf = extract_input($gReplay['body'], 'csrf_token');
        $pReplay = http_req('POST', "{$baseUrl}/{$slug}/", [
            'csrf_token'   => $attCsrf,
            'invite_token' => $invTok,
        ], $attackerC);
        assert_ok(str_contains($pReplay['body'], 'already been used, revoked, or expired') && !str_contains($pReplay['body'], 'Official Ballot'), '#218: Replayed POST invite_token rejected');

        // 30c (#221 H-04): /admin surfaces overdue retention alert and scrubs cleanly via run_pii_retention
        $cfgFile = "{$tmpBase}/tenants/{$slug}/config.json";
        $cfgJson = json_decode((string)file_get_contents($cfgFile), true);
        $cfgJson['schedule']['pollsOpenAt'] = date('c', time() - 86400 * 37);
        $cfgJson['schedule']['pollsCloseAt'] = date('c', time() - 86400 * 35);
        $cfgJson['schedule']['statusOverride'] = '';
        file_put_contents($cfgFile, json_encode($cfgJson, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES));

        $admOverdue = http_req('GET', "{$baseUrl}/admin", [], $adminC);
        assert_ok(str_contains($admOverdue['body'], 'Post-Election PII Retention Overdue') && str_contains($admOverdue['body'], 'Scrub Overdue PII Now'), '#221: /admin alerts Super-Admin about overdue PII retention');

        $admCsrf = extract_input($admOverdue['body'], 'csrf_token');
        http_req('POST', "{$baseUrl}/admin", [
            'csrf_token'   => $admCsrf,
            'admin_action' => 'run_pii_retention',
            'slug'         => $slug,
        ], $adminC);
        $admAfterScrub = http_req('GET', "{$baseUrl}/admin", [], $adminC);
        assert_ok(
            str_contains($admAfterScrub['body'], 'PII retention scrub completed')
            && !str_contains($admAfterScrub['body'], 'Codex HTTP Hardening Org (/' . $slug . '/) still hold'),
            '#221: Super-Admin one-click retention scrub clears overdue tenant PII'
        );
        assert_ok(!is_file("{$tmpBase}/tenants/{$slug}/seed_voters.json"), '#221: seed_voters.json removed by /admin retention scrub');

        // 30d (#220 H-03): Interrupted Phase-2 payment activation surfaces Resume Activation on /admin and recovers cleanly via HTTP
        $recSlug = 'codex-rec-' . bin2hex(random_bytes(3));
        http_req('POST', "{$baseUrl}/setup", [
            'csrf_token'             => $setupCsrf,
            'setup_action'           => 'instantiate_tenant',
            'election_mode'          => 'standalone',
            'org_name'               => 'Codex Recovery Org',
            'tenant_slug'            => $recSlug,
            'short_code'             => 'CRO',
            'election_title'         => 'CRO 2027',
            'polls_open_at'          => $futureOpen,
            'tally_reveal_delay_min' => '0',
            'quorum_preset'          => 'none',
            'registrar_pin'          => 'CRO-PIN-2027',
            'initial_billing_status' => 'sandbox',
            'voter_csv_text'         => "Carol Three,carol@cro.org,Y",
            'positions'              => [['title' => 'Chair', 'seats' => '1', 'min' => '1', 'max' => '1']],
        ], $adminC);
        $recRef = 'MPESA-HTTP-REC-' . strtoupper(bin2hex(random_bytes(3)));
        http_req('POST', "{$baseUrl}/setup", [
            'csrf_token'      => $setupCsrf,
            'setup_action'    => 'submit_payment',
            'tenant_slug'     => $recSlug,
            'payment_method'  => 'M-Pesa',
            'transaction_ref' => $recRef,
            'amount_kes'      => 'KES 35,000',
            'payer_name'      => 'Carol Three',
        ], $adminC);

        // Simulate interruption right after Phase 2 committed `status='approved', activation_phase='payment_approved'` while tenant stayed `pending_verification`
        $platDb = new PDO('sqlite:' . "{$tmpBase}/data/platform.sqlite");
        $platDb->setAttribute(PDO::ATTR_ERRMODE, PDO::ERRMODE_EXCEPTION);
        $payId = (int)$platDb->query("SELECT id FROM payment_submissions WHERE tenant_slug = " . $platDb->quote($recSlug) . " ORDER BY id DESC LIMIT 1")->fetchColumn();
        assert_ok($payId > 0, '#220: Located payment submission for HTTP recovery test');
        $platDb->prepare("UPDATE payment_submissions SET status = 'approved', activation_phase = 'payment_approved', reviewed_at = :at WHERE id = :id")
            ->execute([':at' => date('Y-m-d H:i:s'), ':id' => $payId]);
        $recCfgFile = "{$tmpBase}/tenants/{$recSlug}/config.json";
        $recCfg = json_decode((string)file_get_contents($recCfgFile), true);
        $recCfg['billing']['status'] = 'pending_verification';
        $recCfg['billing']['approvedPaymentId'] = $payId;
        $recCfg['billing']['paymentReference'] = $recRef;
        $recCfg['billing']['preparedAt'] = date('c');
        file_put_contents($recCfgFile, json_encode($recCfg, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES));

        $admResume = http_req('GET', "{$baseUrl}/admin", [], $adminC);
        assert_ok(
            str_contains($admResume['body'], 'Approved — Finalization Pending')
            && str_contains($admResume['body'], 'Resume Activation'),
            '#220: /admin surfaces interrupted payment_approved activation with Resume Activation button'
        );
        $admCsrfRec = extract_input($admResume['body'], 'csrf_token');
        http_req('POST', "{$baseUrl}/admin", [
            'csrf_token'   => $admCsrfRec,
            'admin_action' => 'review_payment',
            'payment_id'   => (string)$payId,
            'decision'     => 'approved',
        ], $adminC);
        $admResumed = http_req('GET', "{$baseUrl}/admin", [], $adminC);
        $recCfgAfter = json_decode((string)file_get_contents($recCfgFile), true);
        $recPhaseAfter = (string)$platDb->query("SELECT activation_phase FROM payment_submissions WHERE id = {$payId}")->fetchColumn();
        assert_ok(
            ($recCfgAfter['billing']['status'] ?? '') === 'active'
            && $recPhaseAfter === 'completed'
            && !str_contains($admResumed['body'], 'Resume Activation'),
            '#220: Clicking Resume Activation on /admin completes Phase 3, activates tenant, and clears recovery prompt'
        );

        // Clean up both test tenants
        $recInstId = extract_purge_instance_id($admResumed['body'], $recSlug);
        http_req('POST', "{$baseUrl}/admin", [
            'csrf_token'           => $admCsrfRec,
            'admin_action'         => 'purge_tenant',
            'slug'                 => $recSlug,
            'expected_instance_id' => $recInstId,
            'confirm_org_name'     => 'Codex Recovery Org',
        ], $adminC);
        $instId = extract_purge_instance_id($admResumed['body'], $slug);
        http_req('POST', "{$baseUrl}/admin", [
            'csrf_token'           => $admCsrfRec,
            'admin_action'         => 'purge_tenant',
            'slug'                 => $slug,
            'expected_instance_id' => $instId,
            'confirm_org_name'     => 'Codex HTTP Hardening Org',
        ], $adminC);
    });

    // 31. Codex-Pair MEDIUM HTTP Regressions (#224 M-02, #225 M-03/M-09/L-03, #226 M-04, #227 M-05, #229 M-07, #231 M-10)
    http_test('Codex-Pair MEDIUM HTTP Hardening: /privacy zero telemetry + disclosures, DPA s.33 register gate, missing DB 503, nominee outbox & purge inventory', function () use ($baseUrl, $adminPass, $tmpBase) {
        $adminC = [];
        $setupGet = http_req('GET', "{$baseUrl}/setup", [], $adminC);
        $loginCsrf = extract_input($setupGet['body'], 'login_csrf_token');
        http_req('POST', "{$baseUrl}/setup", [
            'login_csrf_token'  => $loginCsrf,
            'auth_action'       => 'super_admin_login',
            'platform_password' => $adminPass,
        ], $adminC);

        $wizardGet = http_req('GET', "{$baseUrl}/setup", [], $adminC);
        $wizCsrf = extract_input($wizardGet['body'], 'csrf_token');
        $slug = 'codex-med-http-org';
        $openIso = date('Y-m-d\TH:i', time() + 86400 * 3);

        // #229 M-07: Enabling mod_register WITHOUT controller_adult_eligibility must be rejected
        $missingDecl = http_req('POST', "{$baseUrl}/setup", [
            'csrf_token'             => $wizCsrf,
            'setup_action'           => 'instantiate_tenant',
            'org_name'               => 'Codex Med HTTP Org',
            'tenant_slug'            => $slug,
            'short_code'             => 'CMH',
            'election_title'         => 'CMH AGM',
            'timezone'               => 'Africa/Nairobi',
            'election_mode'          => 'standalone',
            'polls_open_at'          => $openIso,
            'polls_status_override'  => '',
            'quorum_preset'          => 'none',
            'registrar_pin'          => 'CMH-PIN-2027',
            'initial_billing_status' => 'active',
            'mod_nominations'        => '1',
            'mod_nominees'           => '1',
            'mod_register'           => '1',
            'voter_csv_text'         => "Name,Email,Phone,Group,Eligible\nAlice One,alice@cmh.org,+254700001,Member,Y\nBob Two,bob@cmh.org,+254700002,Member,Y",
            'positions'              => [[
                'title' => 'Chair', 'seats' => '1', 'min' => '1', 'max' => '1',
                'candidates' => [
                    ['name' => 'Alice One', 'manifesto' => 'Governance'],
                    ['name' => 'Bob Two', 'manifesto' => 'Transparency'],
                ],
            ]],
        ], $adminC);
        $afterMissingDecl = http_req('GET', "{$baseUrl}/setup", [], $adminC);
        assert_ok(
            !is_dir("{$tmpBase}/tenants/{$slug}")
            && str_contains($afterMissingDecl['body'], 'DPA s.33'),
            '#229: Public Register creation without DPA s.33 adult-eligibility declaration is rejected'
        );

        // Re-submit WITH controller_adult_eligibility=1 -> succeeds
        $wizCsrf2 = extract_input($afterMissingDecl['body'], 'csrf_token');
        http_req('POST', "{$baseUrl}/setup", [
            'csrf_token'                   => $wizCsrf2,
            'setup_action'                 => 'instantiate_tenant',
            'org_name'                     => 'Codex Med HTTP Org',
            'tenant_slug'                  => $slug,
            'short_code'                   => 'CMH',
            'election_title'               => 'CMH AGM',
            'timezone'                     => 'Africa/Nairobi',
            'election_mode'                => 'standalone',
            'polls_open_at'                => $openIso,
            'polls_status_override'        => '',
            'quorum_preset'                => 'none',
            'registrar_pin'                => 'CMH-PIN-2027',
            'initial_billing_status'       => 'active',
            'mod_nominations'              => '1',
            'mod_nominees'                 => '1',
            'mod_register'                 => '1',
            'controller_adult_eligibility' => '1',
            'voter_csv_text'               => "Name,Email,Phone,Group,Eligible\nAlice One,alice@cmh.org,+254700001,Member,Y\nBob Two,bob@cmh.org,+254700002,Member,Y",
            'positions'                    => [[
                'title' => 'Chair', 'seats' => '1', 'min' => '1', 'max' => '1',
                'candidates' => [
                    ['name' => 'Alice One', 'manifesto' => 'Governance'],
                    ['name' => 'Bob Two', 'manifesto' => 'Transparency'],
                ],
            ]],
        ], $adminC);
        $cfgData = json_decode((string)file_get_contents("{$tmpBase}/tenants/{$slug}/config.json"), true);
        assert_ok(
            is_array($cfgData)
            && !empty($cfgData['governance']['controllerAdultEligibilityConfirmed'])
            && !empty($cfgData['modules']['register']),
            '#229: Public Register creation succeeds with controllerAdultEligibilityConfirmed=true stored in config.json'
        );

        // #225 M-03/M-09/L-03: GET /<slug>/privacy logs ZERO page_visits and contains Cookie Inventory + accurate disclosures
        $dbPath = "{$tmpBase}/tenants/{$slug}/election.sqlite";
        $tDb = new PDO('sqlite:' . $dbPath);
        $visitsBefore = (int)$tDb->query('SELECT COUNT(*) FROM page_visits')->fetchColumn();
        $pubC = [];
        $privResp = http_req('GET', "{$baseUrl}/{$slug}/privacy", [], $pubC);
        $visitsAfter = (int)$tDb->query('SELECT COUNT(*) FROM page_visits')->fetchColumn();
        assert_ok(
            $privResp['status'] === 200
            && $visitsAfter === $visitsBefore
            && str_contains($privResp['body'], 'Cookies &amp; Session Storage Inventory')
            && str_contains($privResp['body'], 'PHPSESSID')
            && str_contains($privResp['body'], 'SameSite=Lax')
            && str_contains($privResp['body'], 'scheduled poll-closing time')
            && str_contains($privResp['body'], 'id="data-processing-terms"')
            && str_contains($privResp['body'], 'php_mail')
            && str_contains($privResp['body'], 'offline copies'),
            '#225: /<slug>/privacy logs 0 telemetry visits and displays Cookie Inventory, DPA terms, php_mail, accurate retention, and transfer/offline caveats'
        );

        // #229 M-07: /<slug>/register enforces controllerAdultEligibilityConfirmed at runtime (returns 404 when false)
        $regOkResp = http_req('GET', "{$baseUrl}/{$slug}/register", [], $pubC);
        assert_ok($regOkResp['status'] === 200 && str_contains($regOkResp['body'], 'Alice One'), '#229: /<slug>/register renders when controllerAdultEligibilityConfirmed=true');
        $cfgFile = "{$tmpBase}/tenants/{$slug}/config.json";
        $origCfgJson = (string)file_get_contents($cfgFile);
        $unconfirmedCfg = json_decode($origCfgJson, true);
        $unconfirmedCfg['governance']['controllerAdultEligibilityConfirmed'] = false;
        file_put_contents($cfgFile, json_encode($unconfirmedCfg, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES));
        $regBlockedResp = http_req('GET', "{$baseUrl}/{$slug}/register", [], $pubC);
        file_put_contents($cfgFile, $origCfgJson);
        assert_ok(
            $regBlockedResp['status'] === 404 && str_contains($regBlockedResp['body'], 'DPA s.33'),
            '#229: /<slug>/register returns HTTP 404 when controllerAdultEligibilityConfirmed is false'
        );

        // #225 L-03 HTTP: Recorded certified_crypto_seal algorithm overrides prospective runtime Ed25519 on /<slug>/privacy
        $tDb->exec("INSERT OR REPLACE INTO election_settings (setting_key, setting_value, updated_at) VALUES ('certified_crypto_seal', '{\"algorithm\":\"HMAC-SHA256\",\"signature\":\"deadbeef\"}', datetime('now'))");
        $privRecordedResp = http_req('GET', "{$baseUrl}/{$slug}/privacy", [], $pubC);
        assert_ok(
            $privRecordedResp['status'] === 200
            && str_contains($privRecordedResp['body'], 'recorded HMAC-SHA256 keyed authentication seal'),
            '#225 L-03: /<slug>/privacy discloses recorded certified_crypto_seal algorithm (HMAC-SHA256) even when host supports Ed25519'
        );
        $tDb->exec("DELETE FROM election_settings WHERE setting_key = 'certified_crypto_seal'");

        // #226 M-04 HTTP: both send_nominee_notice AND request_nominee_profile write structured non-PII note (zero '@' in note)
        $tDb->exec("INSERT INTO nominations (position_id, nominee_voter_id, nominator_voter_id, source, submitted_at) VALUES ('chair', 1, 2, 'online', datetime('now'))");
        $tDb->exec("INSERT INTO nomination_decisions (position_id, nominee_voter_id, status, consent_confirmed_at, consent_basis, updated_at) VALUES ('chair', 1, 'accepted', datetime('now'), 'committee_verified_acceptance', datetime('now'))");
        $roC = [];
        $nomLoginGet = http_req('GET', "{$baseUrl}/{$slug}/nominations", [], $roC);
        $nomLoginCsrf = extract_input($nomLoginGet['body'], 'login_csrf_token');
        http_req('POST', "{$baseUrl}/{$slug}/nominations", [
            'login_csrf_token' => $nomLoginCsrf,
            'pin'              => 'CMH-PIN-2027',
        ], $roC);
        $nomDash = http_req('GET', "{$baseUrl}/{$slug}/nominations", [], $roC);
        $nomCsrf = extract_input($nomDash['body'], 'csrf_token');
        http_req('POST', "{$baseUrl}/{$slug}/nominations", [
            'csrf_token'       => $nomCsrf,
            'committee_action' => 'send_nominee_notice',
            'notice_scope'     => 'single',
            'position_id'      => 'chair',
            'nominee_voter_id' => '1',
        ], $roC);
        $nomDash2 = http_req('GET', "{$baseUrl}/{$slug}/nominations", [], $roC);
        $nomCsrf2 = extract_input($nomDash2['body'], 'csrf_token');
        http_req('POST', "{$baseUrl}/{$slug}/nominations", [
            'csrf_token'       => $nomCsrf2,
            'committee_action' => 'request_nominee_profile',
            'request_scope'    => 'single',
            'position_id'      => 'chair',
            'nominee_voter_id' => '1',
        ], $roC);
        $logRows = $tDb->query('SELECT email_type, status, note FROM nominee_dispatch_log ORDER BY id ASC')->fetchAll(PDO::FETCH_ASSOC);
        assert_ok(
            count($logRows) >= 2
            && str_starts_with((string)($logRows[0]['note'] ?? ''), 'result=')
            && !str_contains((string)($logRows[0]['note'] ?? ''), '@')
            && str_starts_with((string)($logRows[1]['note'] ?? ''), 'result=')
            && !str_contains((string)($logRows[1]['note'] ?? ''), '@'),
            '#226: Both send_nominee_notice and request_nominee_profile store structured non-identifying result codes in nominee_dispatch_log.note (zero email leak)'
        );

        // #231 M-10: Removing election.sqlite causes GET /<slug>/ to return HTTP 503 WITHOUT recreating election.sqlite,
        // while /<slug>/privacy still returns 200 and does NOT create election.sqlite
        $tDb = null;
        $bakPath = $dbPath . '.bak';
        rename($dbPath, $bakPath);
        @unlink($dbPath . '-wal');
        @unlink($dbPath . '-shm');
        $downResp = http_req('GET', "{$baseUrl}/{$slug}/", [], $pubC);
        clearstatcache(true, $dbPath);
        assert_ok(
            $downResp['status'] === 503
            && str_contains($downResp['body'], 'Election Store Unavailable')
            && !is_file($dbPath),
            '#231: Missing election.sqlite returns HTTP 503 and NEVER auto-creates a blank replacement database'
        );
        $privWhileDown = http_req('GET', "{$baseUrl}/{$slug}/privacy", [], $pubC);
        clearstatcache(true, $dbPath);
        assert_ok(
            $privWhileDown['status'] === 200 && !is_file($dbPath),
            '#231/#225: /<slug>/privacy stays readable when DB is missing and does not create election.sqlite'
        );

        // Explicit CLI provisioner rejects empty, object-typed, bad-hash, and invalid-eligibility seed_voters.json without leaving a partial DB file
        $seedFile = "{$tmpBase}/tenants/{$slug}/seed_voters.json";
        $origSeed = (string)file_get_contents($seedFile);
        $initCmd = sprintf(
            'EE_TENANTS_DIR=%s EE_DATA_DIR=%s php %s %s 2>&1',
            escapeshellarg($tmpBase . '/tenants'),
            escapeshellarg($tmpBase . '/data'),
            escapeshellarg(realpath(__DIR__ . '/../scripts/init_tenant_db.php')),
            escapeshellarg($slug)
        );
        $malformedSeeds = [
            '[]',
            '{"token_hash":"' . str_repeat('a', 64) . '","member_name":"Obj"}',
            '{"0":{"token_hash":"' . str_repeat('a', 64) . '","member_name":"Numeric Key Obj"}}',
            '[{"token_hash":"not-hex","member_name":"Bad Hash"}]',
            '[{"token_hash":"' . str_repeat('a', 64) . '","member_name":"Bad Elig","voting_eligible":"maybe"}]',
            '[{"token_hash":"' . str_repeat('a', 64) . '","member_name":"Bad Email","email":"not-an-email"}]',
        ];
        foreach ($malformedSeeds as $msIdx => $badJson) {
            file_put_contents($seedFile, $badJson);
            $badInitOut = [];
            $badInitCode = 0;
            exec($initCmd, $badInitOut, $badInitCode);
            clearstatcache(true, $dbPath);
            assert_ok(
                $badInitCode !== 0 && !is_file($dbPath),
                "#231: CLI init_tenant_db.php rejects malformed seed_voters.json case {$msIdx} and leaves no partial election.sqlite"
            );
        }
        file_put_contents($seedFile, $origSeed);

        // Explicit CLI provisioner scripts/init_tenant_db.php initializes a missing DB atomically when seed is valid
        $initOut = [];
        $initCode = 0;
        exec($initCmd, $initOut, $initCode);
        clearstatcache(true, $dbPath);
        assert_ok(
            $initCode === 0 && is_file($dbPath) && str_contains(implode("\n", $initOut), '2 seeded voters'),
            '#231: Explicit CLI scripts/init_tenant_db.php atomically provisions missing election.sqlite cleanly'
        );
        @unlink($bakPath);

        // #227 M-05: Purging tenant on /admin deletes unapproved payment receipts and surfaces copy-custody inventory
        $proofsDir = "{$tmpBase}/data/payment_proofs";
        if (!is_dir($proofsDir)) {
            mkdir($proofsDir, 0750, true);
        }
        $pendFile = 'cmh_http_unapproved.pdf';
        file_put_contents("{$proofsDir}/{$pendFile}", "%PDF-1.4\n%%EOF\n");
        $platDb = new PDO('sqlite:' . "{$tmpBase}/data/platform.sqlite");
        $admPage = http_req('GET', "{$baseUrl}/admin", [], $adminC);
        $instId = extract_purge_instance_id($admPage['body'], $slug);
        $platDb->prepare("
            INSERT INTO payment_submissions (tenant_slug, tenant_instance_id, submitted_by_email, payment_method, transaction_ref, amount_kes, payer_name, receipt_filename, status, submitted_at)
            VALUES (:slug, :inst, 'admin@cmh.org', 'M-Pesa', 'MPESA-HTTP-227', '15000', 'CMH', :rf, 'pending', :at)
        ")->execute([':slug' => $slug, ':inst' => $instId, ':rf' => $pendFile, ':at' => date('Y-m-d H:i:s')]);
        $admCsrf = extract_input($admPage['body'], 'csrf_token');
        http_req('POST', "{$baseUrl}/admin", [
            'csrf_token'           => $admCsrf,
            'admin_action'         => 'purge_tenant',
            'slug'                 => $slug,
            'expected_instance_id' => $instId,
            'confirm_org_name'     => 'Codex Med HTTP Org',
        ], $adminC);
        $admAfterPurge = http_req('GET', "{$baseUrl}/admin", [], $adminC);
        clearstatcache(true, "{$proofsDir}/{$pendFile}");
        assert_ok(
            !is_file("{$proofsDir}/{$pendFile}")
            && str_contains($admAfterPurge['body'], '1 unapproved receipt file(s) deleted')
            && str_contains($admAfterPurge['body'], 'minimized')
            && str_contains($admAfterPurge['body'], 'offline custody'),
            '#227: /admin purge deletes unapproved receipt file, minimizes unapproved metadata, and displays copy-custody completion inventory'
        );

        // #227 M-05 durable retry: orphaned receipt on an already-purged tenant is surfaced on /admin and cleaned via retry_receipt_cleanup
        $orphanFile = 'cmh_http_orphan_retry.pdf';
        file_put_contents("{$proofsDir}/{$orphanFile}", "%PDF-1.4\n%%EOF\n");
        $platDb->prepare("
            INSERT INTO payment_submissions (tenant_slug, tenant_instance_id, submitted_by_email, payment_method, transaction_ref, amount_kes, payer_name, receipt_filename, status, submitted_at)
            VALUES (:slug, 'purged-inst', '[redacted]', 'M-Pesa', '[redacted]', '15000', '[redacted]', :rf, 'superseded', :at)
        ")->execute([':slug' => $slug, ':rf' => $orphanFile, ':at' => date('Y-m-d H:i:s')]);
        $admWithOrphan = http_req('GET', "{$baseUrl}/admin", [], $adminC);
        assert_ok(
            str_contains($admWithOrphan['body'], 'retry_receipt_cleanup') && str_contains($admWithOrphan['body'], 'Orphaned Receipt'),
            '#227: /admin surfaces Retry Cleanup button for orphaned receipts on already-purged tenants'
        );
        $admCsrfOrphan = extract_input($admWithOrphan['body'], 'csrf_token');
        http_req('POST', "{$baseUrl}/admin", [
            'csrf_token'   => $admCsrfOrphan,
            'admin_action' => 'retry_receipt_cleanup',
        ], $adminC);
        $admAfterRetry = http_req('GET', "{$baseUrl}/admin", [], $adminC);
        clearstatcache(true, "{$proofsDir}/{$orphanFile}");
        assert_ok(
            !is_file("{$proofsDir}/{$orphanFile}") && str_contains($admAfterRetry['body'], 'Orphaned payment receipt cleanup complete'),
            '#227: /admin retry_receipt_cleanup deletes orphaned receipt after tenant directory is gone'
        );
    });

    echo "\n>>> ALL {$passed} HTTP SECURITY & MULTI-TENANT TESTS PASSED SUCCESSFULLY! <<<\n";
} finally {
    proc_terminate($proc);
    proc_close($proc);
    $it = new RecursiveIteratorIterator(
        new RecursiveDirectoryIterator($tmpBase, RecursiveDirectoryIterator::SKIP_DOTS),
        RecursiveIteratorIterator::CHILD_FIRST
    );
    foreach ($it as $file) {
        $file->isDir() ? @rmdir($file->getPathname()) : @unlink($file->getPathname());
    }
    @rmdir($tmpBase);
}
