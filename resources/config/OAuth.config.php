<?php
declare(strict_types=1);

/**
 * OAuth 2.0 for mail apps — the site signs members in to IMAP and SMTP with
 * tokens instead of passwords, so a key-only (ZKP) account can use mail too.
 * See OAuthConfig for each key.
 */
return [
    'OAuthConfig' => [
        'mail_domain'       => getenv('MAIL_DOMAIN') ?: 'localhost',
        // Set by the deployment (sops) and given to Dovecot too; keep it out
        // of version control. Empty: mail apps cannot sign in with a token.
        'introspect_secret' => getenv('OAUTH_INTROSPECT_SECRET') ?: '',
        'access_ttl'        => 3600,
        'refresh_ttl_days'  => 90,
        // What the Mail apps page tells members to put in their app. The
        // webmail's IMAP_HOST is the mail server's public name too.
        'mail_server'       => getenv('IMAP_HOST') ?: '',
        'imap_port'         => 993,
        'smtp_port'         => 465,
    ],
];
