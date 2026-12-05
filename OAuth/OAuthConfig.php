<?php
declare(strict_types=1);

namespace AstrX\OAuth;

use AstrX\Config\InjectConfig;

/**
 * Settings of the site's OAuth 2.0 server for mail apps (OAuth.config.php,
 * section OAuthConfig).
 *
 *   mail_domain         the domain of the members' addresses: a token's
 *                       username is "<mailbox>@<mail_domain>", what Dovecot
 *                       compares with the name the app signs in with
 *   introspect_secret   the password Dovecot checks tokens with (HTTP Basic,
 *                       user "dovecot"); empty: no token can be checked, so
 *                       mail apps cannot sign in with one
 *   access_ttl          seconds an access token lasts
 *   refresh_ttl_days    days a refresh token lasts unused
 *   mail_server         the mail server's name, as members' apps reach it
 *                       (shown on the Mail apps page); empty: mail.<domain>
 *   imap_port           its IMAPS port (implicit TLS), shown there too
 *   smtp_port           its SMTPS port (implicit TLS), shown there too
 */
final class OAuthConfig
{
    private string $mailDomain       = 'localhost';
    private string $introspectSecret = '';
    private int    $accessTtl        = 3600;
    private int    $refreshTtlDays   = 90;
    private string $mailServer       = '';
    private int    $imapPort         = 993;
    private int    $smtpPort         = 465;

    #[InjectConfig('mail_domain')]
    public function setMailDomain(string $v): void { $this->mailDomain = strtolower(trim($v)); }

    #[InjectConfig('introspect_secret')]
    public function setIntrospectSecret(string $v): void { $this->introspectSecret = trim($v); }

    #[InjectConfig('access_ttl')]
    public function setAccessTtl(int $v): void { $this->accessTtl = max(300, min(86400, $v)); }

    #[InjectConfig('refresh_ttl_days')]
    public function setRefreshTtlDays(int $v): void { $this->refreshTtlDays = max(1, min(3650, $v)); }

    #[InjectConfig('mail_server')]
    public function setMailServer(string $v): void { $this->mailServer = strtolower(trim($v)); }

    #[InjectConfig('imap_port')]
    public function setImapPort(int $v): void { $this->imapPort = max(1, min(65535, $v)); }

    #[InjectConfig('smtp_port')]
    public function setSmtpPort(int $v): void { $this->smtpPort = max(1, min(65535, $v)); }

    public function mailDomain(): string       { return $this->mailDomain; }
    public function mailServer(): string       { return $this->mailServer !== '' ? $this->mailServer : 'mail.' . $this->mailDomain; }
    public function imapPort(): int            { return $this->imapPort; }
    public function smtpPort(): int            { return $this->smtpPort; }
    public function introspectSecret(): string { return $this->introspectSecret; }
    public function accessTtl(): int           { return $this->accessTtl; }
    public function refreshTtlDays(): int      { return $this->refreshTtlDays; }
}
