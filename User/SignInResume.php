<?php
declare(strict_types=1);

namespace AstrX\User;

/**
 * Where to go back to after signing in: a page that needs a signed-in member
 * (a mail app's consent page, say) sends the visitor to sign in, and the user
 * home page — where every way of signing in ends — sends them back. Kept ten
 * minutes, used once, and only ever a path on this site.
 */
final class SignInResume
{
    private const string KEY = '_signin_resume';
    private const int    TTL = 600;

    public static function remember(string $path): void
    {
        if (self::isLocal($path)) {
            $_SESSION[self::KEY] = ['path' => $path, 'at' => time()];
        }
    }

    /** The path to go back to, once; null when there is none (or it is stale). */
    public static function take(): ?string
    {
        $r = $_SESSION[self::KEY] ?? null;
        unset($_SESSION[self::KEY]);
        if (!is_array($r) || !is_string($r['path'] ?? null) || !is_int($r['at'] ?? null)) {
            return null;
        }
        if (time() - $r['at'] > self::TTL || !self::isLocal($r['path'])) {
            return null;
        }
        return $r['path'];
    }

    /** A path on this site: "/…", not "//host" nor "/\host". */
    private static function isLocal(string $path): bool
    {
        return preg_match('#^/(?![/\\\\])[^\x00-\x20\x7f]*$#', $path) === 1 && strlen($path) <= 4000;
    }
}
