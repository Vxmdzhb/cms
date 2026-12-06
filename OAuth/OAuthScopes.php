<?php
declare(strict_types=1);

namespace AstrX\OAuth;

/**
 * What an app may ask for. A grant holds a set of these, space-separated in
 * a fixed order.
 *
 *   openid          sign in with this site: a stable id for the member,
 *                   different for every app (OpenID Connect)
 *   profile         the username, the display name and the avatar
 *   email           the member's address on this site (their mailbox)
 *   mail            read and send mail (IMAP and SMTP, XOAUTH2/OAUTHBEARER)
 *   chat            read the chat and post as the member (the chat's API)
 *   api             everything the site's API does as the member, as an API
 *                   key would
 *   offline_access  stay connected (refresh tokens); every grant has them
 *                   anyway, so it is accepted and not shown
 *
 * "mail" and "api" are sensitive: they reach the member's mail or act as
 * them. The consent page says so in bold, and Admin → Apps can keep them
 * from apps the site has not verified.
 */
final class OAuthScopes
{
    public const string OPENID  = 'openid';
    public const string PROFILE = 'profile';
    public const string EMAIL   = 'email';
    public const string MAIL    = 'mail';
    public const string CHAT    = 'chat';
    public const string API     = 'api';
    public const string OFFLINE = 'offline_access';

    /** Every scope, in the order grants list them. */
    public const array ALL = [self::OPENID, self::PROFILE, self::EMAIL, self::MAIL, self::CHAT, self::API, self::OFFLINE];

    /** The ones that reach the member's mail or act as them. */
    public const array SENSITIVE = [self::MAIL, self::API];

    /**
     * The known scopes of a request, in order, without repeats. Unknown ones
     * are left out (RFC 6749 §3.3 lets the server grant less than asked).
     *
     * @return list<string>
     */
    public static function parse(string $requested): array
    {
        $asked = preg_split('/\s+/', trim($requested), -1, PREG_SPLIT_NO_EMPTY) ?: [];
        return array_values(array_filter(self::ALL, static fn (string $s): bool => in_array($s, $asked, true)));
    }

    /** @param list<string> $scopes */
    public static function join(array $scopes): string
    {
        return implode(' ', array_values(array_filter(self::ALL, static fn (string $s): bool => in_array($s, $scopes, true))));
    }

    public static function has(string $granted, string $scope): bool
    {
        return in_array($scope, self::parse($granted), true);
    }

    /** Whether every scope of `$wanted` is in `$granted`. */
    public static function covers(string $granted, string $wanted): bool
    {
        return array_diff(self::parse($wanted), self::parse($granted)) === [];
    }

    /**
     * The scopes worth showing a member (offline_access is not).
     *
     * @return list<string>
     */
    public static function shown(string $scope): array
    {
        return array_values(array_filter(self::parse($scope), static fn (string $s): bool => $s !== self::OFFLINE));
    }

    public static function isSensitive(string $scope): bool
    {
        return in_array($scope, self::SENSITIVE, true);
    }
}
