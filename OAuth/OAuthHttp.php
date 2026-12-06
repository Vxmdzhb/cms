<?php
declare(strict_types=1);

namespace AstrX\OAuth;

use AstrX\Http\Request;

/**
 * The plumbing the OAuth endpoints share: a JSON answer that no cache keeps,
 * and a client's HTTP Basic credentials.
 */
final class OAuthHttp
{
    /**
     * Send `$body` as JSON with `$status`, and stop.
     *
     * `$cache` is the Cache-Control of an answer anyone may keep (the
     * metadata, the public keys); by default nothing is kept.
     *
     * @param array<string,mixed> $body
     * @param list<string>        $headers
     */
    public static function json(int $status, array $body, array $headers = [], string $cache = 'no-store'): never
    {
        http_response_code($status);
        if (!headers_sent()) {
            header('Content-Type: application/json; charset=utf-8');
            header('Cache-Control: ' . $cache);
            if ($cache === 'no-store') {
                header('Pragma: no-cache');
            }
            // Read by apps in browsers too (metadata, keys, userinfo).
            header('Access-Control-Allow-Origin: *');
            header('X-Content-Type-Options: nosniff');
            header("Content-Security-Policy: default-src 'none'; frame-ancestors 'none'");
            header('Referrer-Policy: no-referrer');
            foreach ($headers as $h) {
                header($h);
            }
        }
        echo json_encode($body === [] ? new \stdClass() : $body, JSON_UNESCAPED_SLASHES | JSON_THROW_ON_ERROR);
        exit;
    }

    /**
     * The user and password of an `Authorization: Basic` header, each
     * form-decoded as RFC 6749 §2.3.1 says, or null.
     *
     * @return array{0:string,1:string}|null
     */
    public static function basic(Request $request): ?array
    {
        $auth = $request->headers()->get('Authorization') ?? '';
        if (stripos($auth, 'Basic ') !== 0) {
            return null;
        }
        $raw = base64_decode(trim(substr($auth, 6)), true);
        if ($raw === false || !str_contains($raw, ':')) {
            return null;
        }
        [$user, $pass] = explode(':', $raw, 2);
        return [urldecode($user), urldecode($pass)];
    }

    /** Whether the request is a POST. */
    public static function isPost(Request $request): bool
    {
        return $request->method()->value === 'POST';
    }

    /** A form field of the body, '' when absent. */
    public static function field(Request $request, string $name): string
    {
        $v = $request->body()->get($name);
        return is_string($v) ? trim($v) : '';
    }
}
