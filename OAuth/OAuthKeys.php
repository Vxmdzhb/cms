<?php
declare(strict_types=1);

namespace AstrX\OAuth;

/**
 * The key ID tokens are signed with (RS256, RSA 2048), and the JSON Web
 * Tokens themselves (RFC 7519, compact form).
 *
 * The first ID token makes a key and keeps it in `oauth_key`; apps check the
 * signature with the public half, published at /oauth-jwks. Every key not
 * retired stays published, so tokens signed before a new key was made still
 * check.
 */
final class OAuthKeys
{
    public function __construct(private readonly OAuthRepository $repo) {}

    /**
     * Sign `$claims` as a JWT with the current key, made now if there is none.
     *
     * @param array<string,mixed> $claims
     */
    public function sign(array $claims): ?string
    {
        $key = $this->current();
        if ($key === null) {
            return null;
        }
        $private = openssl_pkey_get_private($key['private_pem']);
        if ($private === false) {
            return null;
        }
        $head = self::b64(self::json(['alg' => 'RS256', 'typ' => 'JWT', 'kid' => $key['kid']]));
        $body = self::b64(self::json($claims));
        if (!openssl_sign($head . '.' . $body, $sig, $private, OPENSSL_ALGO_SHA256) || !is_string($sig)) {
            return null;
        }
        return $head . '.' . $body . '.' . self::b64($sig);
    }

    /**
     * The JSON Web Key Set: the public halves of the keys in use.
     *
     * @return array{keys:list<array<string,string>>}
     */
    public function jwks(): array
    {
        $out = [];
        $keys = $this->repo->keys();
        foreach ($keys->isOk() ? $keys->unwrap() : [] as $k) {
            $jwk = self::jwk($k['kid'], $k['public_pem']);
            if ($jwk !== null) {
                $out[] = $jwk;
            }
        }
        return ['keys' => $out];
    }

    /**
     * The payload of a JWT this site signed, when the signature checks with
     * one of its keys; null otherwise. (Used by the tests, and for
     * id_token_hint.)
     *
     * @return array<string,mixed>|null
     */
    public function verify(string $jwt): ?array
    {
        $parts = explode('.', $jwt);
        if (count($parts) !== 3) {
            return null;
        }
        $head = json_decode(self::unb64($parts[0]), true);
        if (!is_array($head) || ($head['alg'] ?? '') !== 'RS256' || !is_string($head['kid'] ?? null)) {
            return null;
        }
        $keys = $this->repo->keys();
        foreach ($keys->isOk() ? $keys->unwrap() : [] as $k) {
            if ($k['kid'] !== $head['kid']) {
                continue;
            }
            $public = openssl_pkey_get_public($k['public_pem']);
            if ($public !== false
                && openssl_verify($parts[0] . '.' . $parts[1], self::unb64($parts[2]), $public, OPENSSL_ALGO_SHA256) === 1) {
                $body = json_decode(self::unb64($parts[1]), true);
                if (is_array($body)) {
                    /** @var array<string,mixed> $body */
                    return $body;
                }
            }
        }
        return null;
    }

    /** @return array{kid:string,private_pem:string,public_pem:string}|null */
    private function current(): ?array
    {
        $r = $this->repo->currentKey();
        $key = $r->isOk() ? $r->unwrap() : null;
        if ($key !== null) {
            return $key;
        }
        $made = openssl_pkey_new(['private_key_bits' => 2048, 'private_key_type' => OPENSSL_KEYTYPE_RSA]);
        if ($made === false || !openssl_pkey_export($made, $private) || !is_string($private)) {
            return null;
        }
        $details = openssl_pkey_get_details($made);
        if (!is_array($details) || !is_string($details['key'] ?? null)) {
            return null;
        }
        $kid = bin2hex(random_bytes(8));
        $this->repo->addKey($kid, $private, $details['key']);
        // Two requests may have made one at once: use whichever won.
        $r = $this->repo->currentKey();
        return $r->isOk() ? $r->unwrap() : null;
    }

    /** @return array<string,string>|null */
    private static function jwk(string $kid, string $publicPem): ?array
    {
        $public = openssl_pkey_get_public($publicPem);
        if ($public === false) {
            return null;
        }
        $d = openssl_pkey_get_details($public);
        if (!is_array($d) || !is_array($d['rsa'] ?? null) || !is_string($d['rsa']['n'] ?? null) || !is_string($d['rsa']['e'] ?? null)) {
            return null;
        }
        return [
            'kty' => 'RSA',
            'use' => 'sig',
            'alg' => 'RS256',
            'kid' => $kid,
            'n'   => self::b64($d['rsa']['n']),
            'e'   => self::b64($d['rsa']['e']),
        ];
    }

    /** @param array<string,mixed> $v */
    private static function json(array $v): string
    {
        return json_encode($v, JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE | JSON_THROW_ON_ERROR);
    }

    public static function b64(string $raw): string
    {
        return rtrim(strtr(base64_encode($raw), '+/', '-_'), '=');
    }

    private static function unb64(string $s): string
    {
        $raw = base64_decode(strtr($s, '-_', '+/'), true);
        return $raw === false ? '' : $raw;
    }
}
