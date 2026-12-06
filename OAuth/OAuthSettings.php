<?php
declare(strict_types=1);

namespace AstrX\OAuth;

/**
 * The switches of Admin → Apps, kept in `oauth_setting`:
 *
 *   registration   who may register an app on User → Apps: "members"
 *                  (default), "staff" (moderators and admins) or "off"
 *   dynamic        whether software may register itself at /oauth-register
 *                  (RFC 7591): "on" (default) or "off"
 *   sensitive      whether apps the site has not verified may ask for the
 *                  sensitive scopes (mail, api): "allow" (default; members
 *                  are warned) or "verified" (only verified apps)
 *
 * and the salt of the per-app member ids, made the first time it is needed.
 */
final class OAuthSettings
{
    public const array REGISTRATION = ['members', 'staff', 'off'];
    public const array DYNAMIC      = ['on', 'off'];
    public const array SENSITIVE    = ['allow', 'verified'];

    /** Apps one member may register. */
    public const int MEMBER_APPS = 20;
    /** Apps that may register themselves in an hour, all together. */
    public const int DYNAMIC_PER_HOUR = 30;
    /** Days an app that registered itself is kept with nobody using it. */
    public const int DYNAMIC_IDLE_DAYS = 30;

    /** @var array<string,string> */
    private array $cache = [];

    public function __construct(private readonly OAuthRepository $repo) {}

    public function registration(): string
    {
        return $this->choice('registration', self::REGISTRATION);
    }

    public function dynamic(): bool
    {
        return $this->choice('dynamic', self::DYNAMIC) === 'on';
    }

    public function sensitiveForUnverified(): bool
    {
        return $this->choice('sensitive', self::SENSITIVE) === 'allow';
    }

    /** @return bool false for an unknown name or value */
    public function set(string $name, string $value): bool
    {
        $allowed = match ($name) {
            'registration' => self::REGISTRATION,
            'dynamic'      => self::DYNAMIC,
            'sensitive'    => self::SENSITIVE,
            default        => [],
        };
        if (!in_array($value, $allowed, true)) {
            return false;
        }
        $r = $this->repo->setSetting($name, $value);
        if ($r->isOk()) {
            $this->cache[$name] = $value;
        }
        return $r->isOk();
    }

    /** The secret every per-app member id is derived with. */
    public function pairwiseSalt(): string
    {
        $r = $this->repo->setting('pairwise_salt');
        $salt = $r->isOk() ? $r->unwrap() : null;
        if ($salt === null || $salt === '') {
            $this->repo->setSetting('pairwise_salt', bin2hex(random_bytes(32)), true);
            $r = $this->repo->setting('pairwise_salt');
            $salt = $r->isOk() ? $r->unwrap() : null;
        }
        return $salt ?? '';
    }

    /** @param list<string> $choices the first is the default */
    private function choice(string $name, array $choices): string
    {
        if (!isset($this->cache[$name])) {
            $r = $this->repo->setting($name);
            $v = $r->isOk() ? $r->unwrap() : null;
            $this->cache[$name] = is_string($v) && in_array($v, $choices, true) ? $v : $choices[0];
        }
        return $this->cache[$name];
    }
}
