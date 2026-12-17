<?php
namespace ElectionEngine;

/**
 * Zero-dependency Voter Invitation Email Dispatcher.
 *
 * Transport modes:
 *  - 'simulated': Demo & Preview environments — logs delivery and returns the exact rendered email
 *                 for live demonstration without transmitting external emails.
 *  - 'smtp':      Live Paid production when SMTP_HOST + SMTP_USER + SMTP_PASS (e.g. Google App Password
 *                 via smtp.gmail.com:587 STARTTLS or 465 SSL) are configured in elections_secrets.php / env.
 *  - 'resend':    Live Paid production when RESEND_API_KEY is configured in elections_secrets.php / env.
 *  - 'php_mail':  Live Paid production when EMAIL_TRANSPORT=php_mail is explicitly configured.
 *  - 'unconfigured': Live Paid production with no outbound relay configured yet (use Voter Codes CSV).
 */
class Mailer {
    public static function transportMode(TenantConfig $tenant): string {
        if ($tenant->isDemo || EE_APP_ENV === 'preview') {
            return 'simulated';
        }
        if ($tenant->isSandbox()) {
            return 'locked_sandbox';
        }
        if (
            (string)ee_cfg('SMTP_HOST', '') !== ''
            && (string)ee_cfg('SMTP_USER', '') !== ''
            && (string)ee_cfg('SMTP_PASS', '') !== ''
        ) {
            return 'smtp';
        }
        if ((string)ee_cfg('RESEND_API_KEY', '') !== '') {
            return 'resend';
        }
        if (strtolower((string)ee_cfg('EMAIL_TRANSPORT', '')) === 'php_mail') {
            return 'php_mail';
        }
        return 'unconfigured';
    }

    public static function transportLabel(string $mode): string {
        return match ($mode) {
            'simulated'      => 'Live Demo Simulator (Safe — No External Emails Sent)',
            'smtp'           => 'Authenticated SMTP Relay (Live — e.g. Google App Password)',
            'resend'         => 'Resend Transactional Email Relay (Live)',
            'php_mail'       => 'Server Mail Relay (Live)',
            'locked_sandbox' => 'Locked in Unpaid Sandbox',
            default          => 'CSV Dispatch Mode (Configure SMTP_HOST/USER/PASS or RESEND_API_KEY for 1-Click Email)',
        };
    }

    public static function stripHeaderControls(string $value): string {
        return trim((string)preg_replace('/[\r\n\x00-\x1F\x7F]+/', ' ', $value));
    }

    public static function sanitizeHeaderValue(string $value): string {
        return trim((string)preg_replace('/[\r\n\x00-\x1F\x7F<>",;]+/', ' ', $value));
    }

    /**
     * Build the official voter invitation email subject, plain-text body, and HTML body.
     *
     * @param array<string, mixed> $dispatchRow
     * @return array{to: string, subject: string, text: string, html: string, access_code: string, voting_link: string, member_name: string}
     */
    public static function buildInvitationEmail(TenantConfig $tenant, array $dispatchRow): array {
        $to = trim((string)($dispatchRow['email'] ?? ''));
        $memberName = trim((string)($dispatchRow['member_name'] ?? 'Accredited Member'));
        $accessCode = trim((string)($dispatchRow['access_code'] ?? ''));
        $votingLink = trim((string)($dispatchRow['voting_link'] ?? $tenant->url()));
        $openLabel = $tenant->electionDateLabel();

        $subject = sprintf('%s — Your Personal Voting Access Code (%s)', $tenant->orgName, $tenant->electionTitle);

        $textLines = [
            "Dear {$memberName},",
            '',
            "You are accredited to vote in the {$tenant->orgName} — {$tenant->electionTitle}.",
            "Polls Schedule: {$openLabel}",
            '',
            'YOUR PERSONAL SINGLE-USE ACCESS CODE:',
            "  {$accessCode}",
            '',
            'ONE-CLICK PERSONAL VOTING LINK:',
            "  {$votingLink}",
            '',
            'IMPORTANT SAFEGUARDS:',
            '- Do not forward this email or share your personal link; once your ballot is cast, your code is permanently consumed.',
            "- Your ballot choices are physically decoupled from the voter register under {$tenant->governingRule}.",
            '',
            "For assistance, contact {$tenant->contactLabel}.",
            '',
            "— {$tenant->orgName} Elections Secretariat",
        ];
        $text = implode("\n", $textLines);

        $escOrg = htmlspecialchars($tenant->orgName, ENT_QUOTES, 'UTF-8');
        $escTitle = htmlspecialchars($tenant->electionTitle, ENT_QUOTES, 'UTF-8');
        $escName = htmlspecialchars($memberName, ENT_QUOTES, 'UTF-8');
        $escCode = htmlspecialchars($accessCode, ENT_QUOTES, 'UTF-8');
        $escLink = htmlspecialchars($votingLink, ENT_QUOTES, 'UTF-8');
        $escOpen = htmlspecialchars($openLabel, ENT_QUOTES, 'UTF-8');
        $escRule = htmlspecialchars($tenant->governingRule, ENT_QUOTES, 'UTF-8');
        $escContact = htmlspecialchars($tenant->contactLabel, ENT_QUOTES, 'UTF-8');
        $primary = htmlspecialchars($tenant->primaryColor, ENT_QUOTES, 'UTF-8');
        $accent = htmlspecialchars($tenant->accentColor, ENT_QUOTES, 'UTF-8');

        $html = <<<HTML
<div style="font-family:system-ui,-apple-system,Segoe UI,Roboto,sans-serif;max-width:580px;margin:0 auto;color:#1e293b;border:1px solid #e2e8f0;border-radius:10px;overflow:hidden;">
  <div style="background:{$primary};color:#ffffff;padding:20px 24px;border-bottom:4px solid {$accent};">
    <div style="font-size:18px;font-weight:700;">{$escOrg}</div>
    <div style="font-size:13px;opacity:0.9;margin-top:4px;">{$escTitle}</div>
  </div>
  <div style="padding:24px;">
    <p style="margin:0 0 14px;">Dear <strong>{$escName}</strong>,</p>
    <p style="margin:0 0 14px;line-height:1.55;">You are accredited to vote in the upcoming <strong>{$escTitle}</strong> ({$escOpen}).</p>
    <div style="background:#f8fafc;border:1px solid #cbd5e1;border-radius:8px;padding:16px;text-align:center;margin:18px 0;">
      <div style="font-size:11px;text-transform:uppercase;letter-spacing:0.08em;color:#64748b;margin-bottom:6px;">Your Personal Single-Use Access Code</div>
      <div style="font-family:monospace;font-size:22px;font-weight:700;letter-spacing:0.08em;color:{$primary};">{$escCode}</div>
      <div style="margin-top:14px;">
        <a href="{$escLink}" style="display:inline-block;background:{$primary};color:#ffffff;text-decoration:none;font-weight:600;padding:10px 22px;border-radius:6px;">Open Personal Secret Ballot &rarr;</a>
      </div>
    </div>
    <p style="font-size:12px;color:#475569;line-height:1.5;margin:16px 0 0;">
      <strong>Ballot Secrecy:</strong> Do not forward this email. Once your ballot is submitted, your code is permanently consumed and your selections remain strictly decoupled from the voter roll under {$escRule}. Need help? Contact {$escContact}.
    </p>
  </div>
</div>
HTML;

        return [
            'to'          => $to,
            'subject'     => $subject,
            'text'        => $text,
            'html'        => $html,
            'access_code' => $accessCode,
            'voting_link' => $votingLink,
            'member_name' => $memberName,
        ];
    }

    /**
     * Dispatch (or safely simulate in Demo/Preview) a voter invitation email.
     *
     * @param array<string, mixed> $dispatchRow
     * @return array{ok: bool, status: string, transport: string, message: string, preview: array<string, string>}
     */
    public static function sendInvitation(TenantConfig $tenant, array $dispatchRow): array {
        $email = self::buildInvitationEmail($tenant, $dispatchRow);
        $to = $email['to'];
        if ($to === '' || !filter_var($to, FILTER_VALIDATE_EMAIL)) {
            return [
                'ok'        => false,
                'status'    => 'failed',
                'transport' => 'validation',
                'message'   => "No valid email address on file for {$email['member_name']}.",
                'preview'   => $email,
            ];
        }

        $mode = self::transportMode($tenant);
        if ($mode === 'locked_sandbox') {
            return [
                'ok'        => false,
                'status'    => 'locked',
                'transport' => 'locked_sandbox',
                'message'   => 'Voter email dispatch is locked while this organization is in Unpaid Sandbox mode.',
                'preview'   => $email,
            ];
        }

        if ($mode === 'simulated') {
            return [
                'ok'        => true,
                'status'    => 'simulated',
                'transport' => 'demo_simulator',
                'message'   => "Demo invitation simulated for {$email['member_name']} ({$to}).",
                'preview'   => $email,
            ];
        }

        $fromEmail = self::resolveValidatedFromEmail();
        if ($fromEmail === null) {
            return [
                'ok'        => false,
                'status'    => 'failed',
                'transport' => $mode,
                'message'   => 'Configured MAIL_FROM_EMAIL is invalid or contains disallowed header characters.',
                'preview'   => $email,
            ];
        }
        $fromName = self::stripHeaderControls($tenant->orgName . ' Elections');
        $fromHeader = self::formatAddressHeader($fromName, $fromEmail);
        $encodedSubject = self::encodeMimeHeader(self::stripHeaderControls($email['subject']));

        if ($mode === 'smtp') {
            $smtpHost = trim((string)ee_cfg('SMTP_HOST', 'smtp.gmail.com'));
            $smtpPort = (int)ee_cfg('SMTP_PORT', '587');
            $smtpUser = trim((string)ee_cfg('SMTP_USER', ''));
            $smtpPass = (string)ee_cfg('SMTP_PASS', '');
            $err = self::sendViaSmtp(
                $smtpHost,
                $smtpPort,
                $smtpUser,
                $smtpPass,
                $fromEmail,
                $fromName,
                $to,
                self::stripHeaderControls($email['subject']),
                $email['text'],
                $email['html']
            );
            $smtpStatus = self::classifySmtpError($err);
            if ($smtpStatus === 'sent') {
                return [
                    'ok'        => true,
                    'status'    => 'sent',
                    'transport' => 'smtp',
                    'message'   => "Invitation email sent via SMTP ({$smtpHost}) to {$to}.",
                    'preview'   => $email,
                ];
            }
            return [
                'ok'        => false,
                'status'    => $smtpStatus,
                'transport' => 'smtp',
                'message'   => $smtpStatus === 'unknown_delivery'
                    ? 'SMTP connection interrupted after message transmission; delivery uncertain — verify before resending.'
                    : "SMTP delivery failed: {$err}",
                'preview'   => $email,
            ];
        }

        if ($mode === 'resend') {
            $apiKey = (string)ee_cfg('RESEND_API_KEY', '');
            $payload = json_encode([
                'from'    => $fromHeader,
                'to'      => [$to],
                'subject' => self::stripHeaderControls($email['subject']),
                'html'    => $email['html'],
                'text'    => $email['text'],
            ], JSON_UNESCAPED_SLASHES);

            $ctx = stream_context_create([
                'http' => [
                    'method'        => 'POST',
                    'header'        => "Authorization: Bearer {$apiKey}\r\nContent-Type: application/json\r\n",
                    'content'       => (string)$payload,
                    'ignore_errors' => true,
                    'timeout'       => 10,
                ],
            ]);
            $resp = @file_get_contents('https://api.resend.com/emails', false, $ctx);
            $statusLine = $http_response_header[0] ?? '';
            $httpCode = preg_match('#^HTTP/\S+\s+(\d{3})#', $statusLine, $m) ? (int)$m[1] : 0;
            $resendStatus = self::classifyResendHttpStatus($httpCode);
            if ($resendStatus === 'sent') {
                return [
                    'ok'        => true,
                    'status'    => 'sent',
                    'transport' => 'resend',
                    'message'   => "Invitation email sent via Resend to {$to}.",
                    'preview'   => $email,
                ];
            }
            return [
                'ok'        => false,
                'status'    => $resendStatus,
                'transport' => 'resend',
                'message'   => $resendStatus === 'unknown_delivery'
                    ? 'Resend relay returned no HTTP acknowledgment (connection timeout/drop); verify delivery before resending.'
                    : "Resend relay returned HTTP {$httpCode}. Please verify RESEND_API_KEY and MAIL_FROM_EMAIL.",
                'preview'   => $email,
            ];
        }

        if ($mode === 'php_mail') {
            $headers = [
                'MIME-Version: 1.0',
                'Content-Type: text/plain; charset=UTF-8',
                'From: ' . $fromHeader,
            ];
            $sent = @mail($to, $encodedSubject, $email['text'], implode("\r\n", $headers));
            return [
                'ok'        => $sent,
                'status'    => $sent ? 'sent' : 'failed',
                'transport' => 'php_mail',
                'message'   => $sent ? "Invitation email handed to server mail relay for {$to}." : "Server mail() failed for {$to}.",
                'preview'   => $email,
            ];
        }

        return [
            'ok'        => false,
            'status'    => 'unconfigured',
            'transport' => 'unconfigured',
            'message'   => 'Outbound email relay is not yet configured on this server. Download Voter Codes CSV for mail-merge, or configure SMTP_HOST / SMTP_USER / SMTP_PASS (Google App Password) in elections_secrets.php to enable 1-click email dispatch.',
            'preview'   => $email,
        ];
    }

    /**
     * Build the Electoral Committee email requesting an accepted nominee's passport photo & goals write-up.
     *
     * @param array<string, mixed> $nominee
     * @return array{to: string, subject: string, text: string, html: string, member_name: string, position_title: string}
     */
    public static function buildNomineeProfileRequestEmail(TenantConfig $tenant, array $nominee): array {
        $to = trim((string)($nominee['email'] ?? ''));
        $memberName = trim((string)($nominee['member_name'] ?? 'Accredited Member'));
        $positionTitle = trim((string)($nominee['position_title'] ?? 'Office'));
        $safeStem = preg_replace('/[^A-Za-z0-9]+/', '_', $memberName);
        $safeStem = trim((string)$safeStem, '_') ?: 'Nominee';

        $subject = sprintf('%s — Request for Passport Photo & Goals Write-Up (%s)', $tenant->orgName, $positionTitle);

        $textLines = [
            "Dear {$memberName},",
            '',
            "Thank you for accepting your nomination for the position of {$positionTitle} in the {$tenant->orgName} — {$tenant->electionTitle}.",
            '',
            'To prepare the official Candidates Profile page ahead of voting, please reply to this email with:',
            "  1. A clear passport-style photograph (JPEG, PNG, or WebP — suggested filename: {$safeStem}.jpg)",
            "  2. A brief write-up of your goals in office (plain text .txt or Word .docx — suggested filename: {$safeStem}.txt)",
            '',
            "If you have any questions, please reach out to {$tenant->contactLabel}.",
            '',
            "— {$tenant->orgName} Electoral Committee",
        ];
        $text = implode("\n", $textLines);

        $escOrg = htmlspecialchars($tenant->orgName, ENT_QUOTES, 'UTF-8');
        $escTitle = htmlspecialchars($tenant->electionTitle, ENT_QUOTES, 'UTF-8');
        $escName = htmlspecialchars($memberName, ENT_QUOTES, 'UTF-8');
        $escPos = htmlspecialchars($positionTitle, ENT_QUOTES, 'UTF-8');
        $escStem = htmlspecialchars($safeStem, ENT_QUOTES, 'UTF-8');
        $escContact = htmlspecialchars($tenant->contactLabel, ENT_QUOTES, 'UTF-8');
        $primary = htmlspecialchars($tenant->primaryColor, ENT_QUOTES, 'UTF-8');
        $accent = htmlspecialchars($tenant->accentColor, ENT_QUOTES, 'UTF-8');

        $html = <<<HTML
<div style="font-family:system-ui,-apple-system,Segoe UI,Roboto,sans-serif;max-width:580px;margin:0 auto;color:#1e293b;border:1px solid #e2e8f0;border-radius:10px;overflow:hidden;">
  <div style="background:{$primary};color:#ffffff;padding:20px 24px;border-bottom:4px solid {$accent};">
    <div style="font-size:18px;font-weight:700;">{$escOrg}</div>
    <div style="font-size:13px;opacity:0.9;margin-top:4px;">Electoral Committee &mdash; {$escTitle}</div>
  </div>
  <div style="padding:24px;">
    <p style="margin:0 0 14px;">Dear <strong>{$escName}</strong>,</p>
    <p style="margin:0 0 14px;line-height:1.55;">Thank you for accepting your nomination for <strong>{$escPos}</strong>. To publish your official candidate profile, please reply with:</p>
    <ul style="margin:0 0 16px;padding-left:20px;line-height:1.6;">
      <li><strong>Passport Photograph</strong> (JPEG, PNG, or WebP &mdash; suggested filename: <code>{$escStem}.jpg</code>)</li>
      <li><strong>Brief Write-Up of Your Goals in Office</strong> (TXT or Word DOCX &mdash; suggested filename: <code>{$escStem}.txt</code>)</li>
    </ul>
    <p style="font-size:12px;color:#475569;margin:0;">Need assistance? Contact {$escContact}.</p>
  </div>
</div>
HTML;

        return [
            'to'             => $to,
            'subject'        => $subject,
            'text'           => $text,
            'html'           => $html,
            'member_name'    => $memberName,
            'position_title' => $positionTitle,
        ];
    }

    /**
     * Build the Returning Officer's standard nomination congratulation, accept/decline ask,
     * and photo + write-up request email (#216).
     *
     * @param array<string, mixed> $nominee
     * @return array{to: string, subject: string, text: string, html: string, member_name: string, position_title: string}
     */
    public static function buildNomineeNotificationEmail(TenantConfig $tenant, array $nominee): array {
        $to = trim((string)($nominee['email'] ?? ''));
        $memberName = trim((string)($nominee['member_name'] ?? 'Accredited Member'));
        $positionTitle = trim((string)($nominee['position_title'] ?? 'Office'));
        $safeStem = preg_replace('/[^A-Za-z0-9]+/', '_', $memberName);
        $safeStem = trim((string)$safeStem, '_') ?: 'Nominee';

        $subject = sprintf('%s — Congratulations on Your Nomination (%s)', $tenant->orgName, $positionTitle);

        $textLines = [
            "Dear {$memberName},",
            '',
            "Congratulations! You have been nominated for the position of {$positionTitle} in the {$tenant->orgName} — {$tenant->electionTitle}.",
            '',
            'Please reply to this email to let the Returning Officer know whether you ACCEPT or DECLINE this nomination.',
            '',
            'If you accept your nomination, please also share the following in your reply so we can prepare the official Candidates Profile page ahead of voting:',
            "  1. A brief write-up introducing yourself and your goals in office (in your reply, plain text .txt, or Word .docx — suggested filename: {$safeStem}.txt)",
            "  2. A clear passport-style photograph (JPEG, PNG, or WebP — suggested filename: {$safeStem}.jpg)",
            '',
            "If you have any questions, please reach out to {$tenant->contactLabel}.",
            '',
            "— Returning Officer, {$tenant->orgName}",
        ];
        $text = implode("\n", $textLines);

        $escOrg = htmlspecialchars($tenant->orgName, ENT_QUOTES, 'UTF-8');
        $escTitle = htmlspecialchars($tenant->electionTitle, ENT_QUOTES, 'UTF-8');
        $escName = htmlspecialchars($memberName, ENT_QUOTES, 'UTF-8');
        $escPos = htmlspecialchars($positionTitle, ENT_QUOTES, 'UTF-8');
        $escStem = htmlspecialchars($safeStem, ENT_QUOTES, 'UTF-8');
        $escContact = htmlspecialchars($tenant->contactLabel, ENT_QUOTES, 'UTF-8');
        $primary = htmlspecialchars($tenant->primaryColor, ENT_QUOTES, 'UTF-8');
        $accent = htmlspecialchars($tenant->accentColor, ENT_QUOTES, 'UTF-8');

        $html = <<<HTML
<div style="font-family:system-ui,-apple-system,Segoe UI,Roboto,sans-serif;max-width:580px;margin:0 auto;color:#1e293b;border:1px solid #e2e8f0;border-radius:10px;overflow:hidden;">
  <div style="background:{$primary};color:#ffffff;padding:20px 24px;border-bottom:4px solid {$accent};">
    <div style="font-size:18px;font-weight:700;">{$escOrg}</div>
    <div style="font-size:13px;opacity:0.9;margin-top:4px;">Returning Officer &mdash; {$escTitle}</div>
  </div>
  <div style="padding:24px;">
    <p style="margin:0 0 14px;">Dear <strong>{$escName}</strong>,</p>
    <p style="margin:0 0 14px;line-height:1.55;"><strong>Congratulations!</strong> You have been nominated for the position of <strong>{$escPos}</strong> in the <strong>{$escOrg} &mdash; {$escTitle}</strong>.</p>
    <p style="margin:0 0 14px;line-height:1.55;">Please reply to this email to let the Returning Officer know whether you <strong>ACCEPT</strong> or <strong>DECLINE</strong> this nomination.</p>
    <p style="margin:0 0 10px;line-height:1.55;">If you accept your nomination, please also share the following in your reply so we can prepare the official Candidates Profile page ahead of voting:</p>
    <ul style="margin:0 0 16px;padding-left:20px;line-height:1.6;">
      <li><strong>Brief Write-Up of Your Goals in Office</strong> (in your reply, TXT, or Word DOCX &mdash; suggested filename: <code>{$escStem}.txt</code>)</li>
      <li><strong>Passport Photograph</strong> (JPEG, PNG, or WebP &mdash; suggested filename: <code>{$escStem}.jpg</code>)</li>
    </ul>
    <p style="font-size:12px;color:#475569;margin:0;">If you have any questions, please reach out to {$escContact}.</p>
    <p style="font-size:12px;color:#475569;margin:10px 0 0;">&mdash; Returning Officer, {$escOrg}</p>
  </div>
</div>
HTML;

        return [
            'to'             => $to,
            'subject'        => $subject,
            'text'           => $text,
            'html'           => $html,
            'member_name'    => $memberName,
            'position_title' => $positionTitle,
        ];
    }

    /**
     * Send (or simulate in Demo/Preview) the Returning Officer's nomination congratulation,
     * accept/decline inquiry, and photo/write-up request email to a nominee (#216).
     *
     * @param array<string, mixed> $nominee
     * @return array{ok: bool, status: string, transport: string, message: string, preview: array<string, string>}
     */
    public static function sendNomineeNotification(TenantConfig $tenant, array $nominee): array {
        $email = self::buildNomineeNotificationEmail($tenant, $nominee);
        return self::deliverNomineeEmail(
            $tenant,
            $email,
            'Returning Officer',
            'Nomination notice emails unlock once this organization is activated from Unpaid Sandbox mode.',
            'Nomination congratulation & acceptance notice',
            'Outbound email relay is not configured on this server. Configure SMTP/Resend to email nominees directly.'
        );
    }

    /**
     * Send (or simulate in Demo/Preview) a passport photo & goals write-up request email to an accepted nominee.
     *
     * @param array<string, mixed> $nominee
     * @return array{ok: bool, status: string, transport: string, message: string, preview: array<string, string>}
     */
    public static function sendNomineeProfileRequest(TenantConfig $tenant, array $nominee): array {
        $email = self::buildNomineeProfileRequestEmail($tenant, $nominee);
        return self::deliverNomineeEmail(
            $tenant,
            $email,
            'Electoral Committee',
            'Nominee profile request emails unlock once this organization is activated from Unpaid Sandbox mode.',
            'Photo & goals request',
            'Outbound email relay is not configured on this server. Copy the Accepted Nominees checklist or configure SMTP/Resend.'
        );
    }

    /**
     * Shared validated transport dispatcher for nominee outreach emails.
     *
     * @param array{to: string, subject: string, text: string, html: string, member_name: string, position_title: string} $email
     * @return array{ok: bool, status: string, transport: string, message: string, preview: array<string, string>}
     */
    private static function deliverNomineeEmail(
        TenantConfig $tenant,
        array $email,
        string $senderRoleLabel,
        string $lockedMessage,
        string $label,
        string $unconfiguredMessage
    ): array {
        $to = $email['to'];
        if ($to === '' || !filter_var($to, FILTER_VALIDATE_EMAIL)) {
            return [
                'ok'        => false,
                'status'    => 'failed',
                'transport' => 'validation',
                'message'   => "No valid email address on file for {$email['member_name']}.",
                'preview'   => $email,
            ];
        }

        $mode = self::transportMode($tenant);
        if ($mode === 'locked_sandbox') {
            return [
                'ok'        => false,
                'status'    => 'locked',
                'transport' => 'locked_sandbox',
                'message'   => $lockedMessage,
                'preview'   => $email,
            ];
        }
        if ($mode === 'simulated') {
            return [
                'ok'        => true,
                'status'    => 'simulated',
                'transport' => 'demo_simulator',
                'message'   => "Demo {$label} simulated for {$email['member_name']} ({$to}).",
                'preview'   => $email,
            ];
        }

        $fromEmail = self::resolveValidatedFromEmail();
        if ($fromEmail === null) {
            return [
                'ok'        => false,
                'status'    => 'failed',
                'transport' => $mode,
                'message'   => 'Configured MAIL_FROM_EMAIL is invalid or contains disallowed header characters.',
                'preview'   => $email,
            ];
        }
        $fromName = self::stripHeaderControls($tenant->orgName . ' ' . $senderRoleLabel);
        $fromHeader = self::formatAddressHeader($fromName, $fromEmail);
        $encodedSubject = self::encodeMimeHeader(self::stripHeaderControls($email['subject']));

        if ($mode === 'smtp') {
            $err = self::sendViaSmtp(
                trim((string)ee_cfg('SMTP_HOST', 'smtp.gmail.com')),
                (int)ee_cfg('SMTP_PORT', '587'),
                trim((string)ee_cfg('SMTP_USER', '')),
                (string)ee_cfg('SMTP_PASS', ''),
                $fromEmail,
                $fromName,
                $to,
                self::stripHeaderControls($email['subject']),
                $email['text'],
                $email['html']
            );
            $smtpStatus = self::classifySmtpError($err);
            return [
                'ok'        => $smtpStatus === 'sent',
                'status'    => $smtpStatus,
                'transport' => 'smtp',
                'message'   => $smtpStatus === 'sent'
                    ? "{$label} emailed to {$email['member_name']} ({$to})."
                    : ($smtpStatus === 'unknown_delivery'
                        ? 'SMTP connection interrupted after message transmission; delivery uncertain — verify before resending.'
                        : "SMTP delivery failed: {$err}"),
                'preview'   => $email,
            ];
        }

        if ($mode === 'resend') {
            $apiKey = (string)ee_cfg('RESEND_API_KEY', '');
            $payload = json_encode([
                'from'    => $fromHeader,
                'to'      => [$to],
                'subject' => self::stripHeaderControls($email['subject']),
                'html'    => $email['html'],
                'text'    => $email['text'],
            ], JSON_UNESCAPED_SLASHES);
            $ctx = stream_context_create([
                'http' => [
                    'method'        => 'POST',
                    'header'        => "Authorization: Bearer {$apiKey}\r\nContent-Type: application/json\r\n",
                    'content'       => (string)$payload,
                    'ignore_errors' => true,
                    'timeout'       => 10,
                ],
            ]);
            @file_get_contents('https://api.resend.com/emails', false, $ctx);
            $statusLine = $http_response_header[0] ?? '';
            $httpCode = preg_match('#^HTTP/\S+\s+(\d{3})#', $statusLine, $m) ? (int)$m[1] : 0;
            $resendStatus = self::classifyResendHttpStatus($httpCode);
            return [
                'ok'        => $resendStatus === 'sent',
                'status'    => $resendStatus,
                'transport' => 'resend',
                'message'   => $resendStatus === 'sent'
                    ? "{$label} emailed via Resend to {$to}."
                    : ($resendStatus === 'unknown_delivery'
                        ? 'Resend relay returned no HTTP acknowledgment (connection timeout/drop); verify delivery before resending.'
                        : "Resend relay returned HTTP {$httpCode}."),
                'preview'   => $email,
            ];
        }

        if ($mode === 'php_mail') {
            $headers = [
                'MIME-Version: 1.0',
                'Content-Type: text/plain; charset=UTF-8',
                'From: ' . $fromHeader,
            ];
            $sent = @mail($to, $encodedSubject, $email['text'], implode("\r\n", $headers));
            return [
                'ok'        => $sent,
                'status'    => $sent ? 'sent' : 'failed',
                'transport' => 'php_mail',
                'message'   => $sent ? "{$label} handed to server mail relay for {$to}." : "Server mail() failed for {$to}.",
                'preview'   => $email,
            ];
        }

        return [
            'ok'        => false,
            'status'    => 'unconfigured',
            'transport' => 'unconfigured',
            'message'   => $unconfiguredMessage,
            'preview'   => $email,
        ];
    }

    /**
     * Strictly validate configured sender address as a single RFC mailbox with zero CR/LF or control characters.
     */
    public static function resolveValidatedFromEmail(): ?string {
        $raw = (string)ee_cfg('MAIL_FROM_EMAIL', (string)ee_cfg('SMTP_USER', 'elections@ericgitonga.com'));
        if (preg_match('/[\r\n\x00-\x1F\x7F<>,;]/', $raw)) {
            return null;
        }
        $clean = trim($raw);
        if ($clean === '' || !filter_var($clean, FILTER_VALIDATE_EMAIL)) {
            return null;
        }
        return $clean;
    }

    /**
     * RFC 2047 UTF-8 Base64 header encoder with <=76-char line budget (including header field-name prefix)
     * and CRLF+SP folding.
     */
    public static function encodeMimeHeader(string $value, int $headerPrefixLen = 9, bool $forceEncode = false): string {
        $value = self::stripHeaderControls($value);
        if ($value === '') {
            return '';
        }
        $prefixLen = max(0, min(32, $headerPrefixLen));
        if (!$forceEncode && preg_match('/^[\x20-\x7E]+$/', $value) && ($prefixLen + strlen($value)) <= 76) {
            return $value;
        }
        // RFC 2047 encoded-word overhead: "=?UTF-8?B?" (10) + "?=" (2) = 12 chars
        $firstLineMaxBytes = max(12, (int)floor((76 - $prefixLen - 12) / 4) * 3);
        $contLineMaxBytes = max(12, (int)floor((76 - 1 - 12) / 4) * 3);
        $words = [];
        $buf = '';
        $chars = preg_split('//u', $value, -1, PREG_SPLIT_NO_EMPTY) ?: [];
        foreach ($chars as $ch) {
            $limit = empty($words) ? $firstLineMaxBytes : $contLineMaxBytes;
            if (strlen($buf . $ch) > $limit) {
                $words[] = '=?UTF-8?B?' . base64_encode($buf) . '?=';
                $buf = $ch;
            } else {
                $buf .= $ch;
            }
        }
        if ($buf !== '') {
            $words[] = '=?UTF-8?B?' . base64_encode($buf) . '?=';
        }
        return implode("\r\n ", $words);
    }

    /**
     * Format a safe RFC 5322 From/To display-name + angle-addr header, quoting ASCII specials
     * and folding lines to remain strictly within RFC 2047/5322 76-character limits.
     */
    public static function formatAddressHeader(string $displayName, string $mailbox): string {
        $cleanName = self::stripHeaderControls($displayName);
        $addrSpec = "<{$mailbox}>";
        if ($cleanName === '') {
            return $addrSpec;
        }
        $isAscii = (bool)preg_match('/^[\x20-\x7E]+$/', $cleanName);
        $hasSpecials = $isAscii && (bool)preg_match('/[()<>@,;:\\\\".\[\]]/', $cleanName);
        if ($isAscii) {
            $formattedName = $hasSpecials
                ? ('"' . str_replace(['\\', '"'], ['\\\\', '\\"'], $cleanName) . '"')
                : $cleanName;
            // Account for "From: " (6 chars) on line 1 so every line stays strictly <= 76 chars
            if ((6 + strlen($formattedName) + 1 + strlen($addrSpec)) <= 76) {
                return "{$formattedName} {$addrSpec}";
            }
            if ((6 + strlen($formattedName)) <= 76) {
                return "{$formattedName}\r\n {$addrSpec}";
            }
        }
        // Force RFC 2047 encoding when ASCII display name contained specials so required quotes are never dropped
        $encoded = self::encodeMimeHeader($cleanName, 6, $hasSpecials);
        $parts = explode("\r\n ", $encoded);
        $lastLineLen = strlen((string)end($parts));
        $prefixPad = count($parts) === 1 ? 6 : 1;
        if (($prefixPad + $lastLineLen + 1 + strlen($addrSpec)) <= 76) {
            return "{$encoded} {$addrSpec}";
        }
        return "{$encoded}\r\n {$addrSpec}";
    }

    /**
     * Minimal, zero-dependency RFC 5321 SMTP client supporting STARTTLS (587) & implicit TLS (465) + AUTH LOGIN.
     * Returns null on success or an error string on failure.
     */
    /**
     * Classify an HTTP status code from the Resend API into 'sent', 'unknown_delivery'
     * (missing HTTP response / timeout after dispatch), or definitive 'failed' (4xx/5xx rejection) (#226 M-04).
     */
    public static function classifyResendHttpStatus(int $httpCode): string {
        if ($httpCode >= 200 && $httpCode < 300) {
            return 'sent';
        }
        if ($httpCode === 0) {
            return 'unknown_delivery';
        }
        return 'failed';
    }

    /**
     * Classify an SMTP transport result into 'sent', 'unknown_delivery' (ambiguous post-DATA socket loss),
     * or definitive 'failed' (#226 M-04).
     */
    public static function classifySmtpError(?string $err): string {
        if ($err === null) {
            return 'sent';
        }
        if (str_starts_with($err, 'UNKNOWN_DELIVERY:')) {
            return 'unknown_delivery';
        }
        return 'failed';
    }

    /**
     * Read a single or multiline SMTP response from a stream, tracking whether a complete
     * terminating response line (`NNN <text>` or `NNN`) was actually received (#226 M-04).
     *
     * @param resource $fp
     * @return array{0: int, 1: string, 2: bool} [code, joinedLines, complete]
     */
    public static function readSmtpResponse($fp): array {
        $lines = [];
        $code = 0;
        $complete = false;
        while (($line = fgets($fp, 1024)) !== false) {
            $trimmed = rtrim($line, "\r\n");
            $lines[] = $trimmed;
            if (preg_match('/^(\d{3})(?:([ -]).*)?$/', $trimmed, $m)) {
                $code = (int)$m[1];
                $sep = $m[2] ?? ' ';
                if ($sep === ' ') {
                    $complete = true;
                    break;
                }
            }
        }
        return [$code, implode(' | ', $lines), $complete];
    }

    /**
     * Classify the SMTP final response after transmitting DATA terminator "\r\n.\r\n" (#226 M-04).
     * Requires a complete terminating 250 acknowledgment for success; incomplete multiline responses
     * or absent responses (EOF/timeout) return UNKNOWN_DELIVERY so bulk dispatch never auto-retries.
     */
    public static function interpretSmtpDataResponse(int $dataCode, string $dataMsg, bool $complete = true): ?string {
        if ($complete && $dataCode === 250) {
            return null;
        }
        if (!$complete || $dataCode === 0) {
            return 'UNKNOWN_DELIVERY: SMTP connection closed before complete final DATA acknowledgment.';
        }
        return "SMTP DATA rejected ({$dataCode}): {$dataMsg}";
    }

    private static function sendViaSmtp(
        string $host,
        int $port,
        string $user,
        string $pass,
        string $fromEmail,
        string $fromName,
        string $toEmail,
        string $subject,
        string $textBody,
        string $htmlBody
    ): ?string {
        if (preg_match('/[\r\n\x00-\x1F\x7F<>]/', $fromEmail) || !filter_var($fromEmail, FILTER_VALIDATE_EMAIL)) {
            return 'Invalid sender email address.';
        }
        if (preg_match('/[\r\n\x00-\x1F\x7F<>]/', $toEmail) || !filter_var($toEmail, FILTER_VALIDATE_EMAIL)) {
            return 'Invalid recipient email address.';
        }
        $useImplicitTls = ($port === 465);
        $remote = ($useImplicitTls ? 'ssl://' : 'tcp://') . $host . ':' . $port;
        $ctx = stream_context_create(['ssl' => ['verify_peer' => true, 'verify_peer_name' => true]]);
        $sock = @stream_socket_client($remote, $errno, $errstr, 12, STREAM_CLIENT_CONNECT, $ctx);
        if (!is_resource($sock)) {
            return "Could not connect to {$host}:{$port} ({$errstr})";
        }
        stream_set_timeout($sock, 12);

        $cmd = static function ($fp, string $command, array $expect): ?string {
            fwrite($fp, $command . "\r\n");
            [$code, $msg, $complete] = self::readSmtpResponse($fp);
            return ($complete && in_array($code, $expect, true)) ? null : "SMTP {$code}: {$msg}";
        };

        try {
            [$greetCode, $greetMsg, $greetComplete] = self::readSmtpResponse($sock);
            if (!$greetComplete || $greetCode !== 220) {
                return "Unexpected greeting {$greetCode}: {$greetMsg}";
            }
            $ehloHost = preg_replace('/[^a-zA-Z0-9.-]/', '', (string)($_SERVER['HTTP_HOST'] ?? 'localhost')) ?: 'localhost';
            if ($e = $cmd($sock, "EHLO {$ehloHost}", [250])) return $e;

            if (!$useImplicitTls) {
                if ($e = $cmd($sock, 'STARTTLS', [220])) return $e;
                if (!@stream_socket_enable_crypto($sock, true, STREAM_CRYPTO_METHOD_TLS_CLIENT)) {
                    return 'Failed to negotiate STARTTLS encryption.';
                }
                if ($e = $cmd($sock, "EHLO {$ehloHost}", [250])) return $e;
            }

            if ($e = $cmd($sock, 'AUTH LOGIN', [334])) return $e;
            if ($e = $cmd($sock, base64_encode($user), [334])) return $e;
            if ($e = $cmd($sock, base64_encode($pass), [235])) return $e;
            if ($e = $cmd($sock, "MAIL FROM:<{$fromEmail}>", [250])) return $e;
            if ($e = $cmd($sock, "RCPT TO:<{$toEmail}>", [250, 251])) return $e;
            if ($e = $cmd($sock, 'DATA', [354])) return $e;

            $boundary = 'ee_alt_' . bin2hex(random_bytes(8));
            $encodedSubject = self::encodeMimeHeader($subject, 9);
            $encodedFrom = self::formatAddressHeader($fromName, $fromEmail);
            $mime = implode("\r\n", [
                "From: {$encodedFrom}",
                "To: <{$toEmail}>",
                "Subject: {$encodedSubject}",
                'Date: ' . date('r'),
                'MIME-Version: 1.0',
                "Content-Type: multipart/alternative; boundary=\"{$boundary}\"",
                '',
                "--{$boundary}",
                'Content-Type: text/plain; charset=UTF-8',
                'Content-Transfer-Encoding: base64',
                '',
                chunk_split(base64_encode($textBody)),
                "--{$boundary}",
                'Content-Type: text/html; charset=UTF-8',
                'Content-Transfer-Encoding: base64',
                '',
                chunk_split(base64_encode($htmlBody)),
                "--{$boundary}--",
                '',
            ]);
            // Dot-stuff per RFC 5321
            $safeData = preg_replace('/^\./m', '..', str_replace(["\r\n", "\r"], "\n", $mime));
            $safeData = str_replace("\n", "\r\n", $safeData);
            fwrite($sock, $safeData . "\r\n.\r\n");
            [$dataCode, $dataMsg, $dataComplete] = self::readSmtpResponse($sock);
            $dataErr = self::interpretSmtpDataResponse($dataCode, $dataMsg, $dataComplete);
            if ($dataErr !== null) {
                return $dataErr;
            }
            @fwrite($sock, "QUIT\r\n");
            return null;
        } finally {
            @fclose($sock);
        }
    }
}
