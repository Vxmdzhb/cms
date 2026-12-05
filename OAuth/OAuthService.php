<?php
declare(strict_types=1);

namespace AstrX\OAuth;

use AstrX\Result\Result;

/**
 * The site's OAuth 2.0 authorization server, for mail apps (RFC 6749, with
 * PKCE, RFC 7636; token introspection, RFC 7662; revocation, RFC 7009).
 *
 * Why: the mail server checks a password, and an account that signs in with
 * a key (ZKP) has none. With OAuth, a mail app opens the site's sign-in page
 * in the browser — where the member signs in however they do, key included —
 * and gets a token, which it hands to IMAP and SMTP (XOAUTH2/OAUTHBEARER);
 * Dovecot asks the site (introspection) whether the token is good and whose
 * mailbox it opens. The password never reaches the app, and a member can
 * revoke one app without touching the others.
 *
 *   - Codes last 60 seconds and work once.
 *   - A client without a secret (Thunderbird and every other app on a
 *     member's computer) must use PKCE with S256.
 *   - Redirect URIs must match one registered for the client exactly, except
 *     that a client allowed loopback may use any port on http://127.0.0.1,
 *     http://[::1] or http://localhost (RFC 8252 §7.3), which is how desktop
 *     apps receive the code.
 *   - Refresh tokens rotate: each use gives a new one, and a refresh token
 *     used twice means it was copied, so the whole grant is revoked.
 *   - Only hashes of codes and tokens are stored.
 *   - The one scope is "mail".
 */
final class OAuthService
{
    public const string SCOPE    = 'mail';
    public const int    CODE_TTL = 60;

    public function __construct(
        private readonly OAuthRepository $repo,
        private readonly OAuthConfig     $config,
    ) {}

    public function config(): OAuthConfig
    {
        return $this->config;
    }

    // ── Authorization request ────────────────────────────────────────────────

    /**
     * Check an authorization request (the query of /oauth-authorize).
     *
     * On success: the client, and the request as it will be granted. On
     * failure: `error` (an RFC 6749 §4.1.2.1 code) and `redirect` — whether
     * the error may be sent back to the redirect URI (false when the client
     * or the URI itself is wrong: then the error is shown on the site, never
     * sent to an address nobody vouched for).
     *
     * @param array<string,mixed> $q
     * @return array{ok:true, client:array{client_id:string,name:string,secret_hash:?string,redirect_uris:list<string>,allow_loopback:bool}, redirect_uri:string, scope:string, state:string, code_challenge:?string}
     *        |array{ok:false, error:string, description:string, redirect:bool, redirect_uri:string, state:string}
     */
    public function checkAuthorize(array $q): array
    {
        $str = static fn (string $k): string => is_string($q[$k] ?? null) ? trim($q[$k]) : '';
        $state       = $str('state');
        $clientId    = $str('client_id');
        $redirectUri = $str('redirect_uri');
        $fail = static fn (string $error, string $description, bool $redirect = false, string $uri = '') => [
            'ok' => false, 'error' => $error, 'description' => $description,
            'redirect' => $redirect, 'redirect_uri' => $uri, 'state' => $state,
        ];

        if ($clientId === '') {
            return $fail('invalid_request', 'client_id is missing');
        }
        $client = self::value($this->repo->client($clientId), null);
        if ($client === null) {
            return $fail('invalid_client', 'unknown client');
        }
        if ($redirectUri === '' && count($client['redirect_uris']) === 1 && !$client['allow_loopback']) {
            $redirectUri = $client['redirect_uris'][0];
        }
        if (!self::redirectAllowed($client, $redirectUri)) {
            return $fail('invalid_request', 'redirect_uri is not registered for this client');
        }
        // From here on, errors go back to the app.
        if ($str('response_type') !== 'code') {
            return $fail('unsupported_response_type', 'only response_type=code is supported', true, $redirectUri);
        }
        $scope = self::scopeOf($str('scope'));
        if ($scope === null) {
            return $fail('invalid_scope', 'the only scope is "mail"', true, $redirectUri);
        }
        $challenge = $str('code_challenge');
        $method    = $str('code_challenge_method');
        if ($challenge !== '') {
            if ($method !== 'S256') {
                return $fail('invalid_request', 'code_challenge_method must be S256', true, $redirectUri);
            }
            if (preg_match('/^[A-Za-z0-9_-]{43}$/', $challenge) !== 1) {
                return $fail('invalid_request', 'code_challenge is not an S256 challenge', true, $redirectUri);
            }
        } elseif ($client['secret_hash'] === null) {
            return $fail('invalid_request', 'PKCE (code_challenge, S256) is required', true, $redirectUri);
        }
        return [
            'ok'             => true,
            'client'         => $client,
            'redirect_uri'   => $redirectUri,
            'scope'          => $scope,
            'state'          => $state,
            'code_challenge' => $challenge !== '' ? $challenge : null,
        ];
    }

    /**
     * The member said yes: a code for the app.
     *
     * @return Result<string> the code
     */
    public function issueCode(string $clientId, string $userHex, string $redirectUri, string $scope, ?string $challenge): Result
    {
        $code = self::randomToken();
        return $this->repo
            ->storeCode(self::hash($code), $clientId, $userHex, $redirectUri, $scope, $challenge, self::CODE_TTL)
            ->map(static fn () => $code);
    }

    /**
     * Where the browser goes with the answer: `$params` added to the URI's
     * query (empty ones left out).
     *
     * @param array<string,string> $params
     */
    public static function redirectWith(string $redirectUri, array $params): string
    {
        $params = array_filter($params, static fn (string $v): bool => $v !== '');
        return $redirectUri . (str_contains($redirectUri, '?') ? '&' : '?') . http_build_query($params);
    }

    // ── Token endpoint ───────────────────────────────────────────────────────

    /**
     * POST /oauth-token. `$basic` is the client's HTTP Basic credentials,
     * when it sent them.
     *
     * @param array<string,mixed> $form
     * @param array{0:string,1:string}|null $basic
     * @return array{status:int, body:array<string,mixed>}
     */
    public function token(array $form, ?array $basic): array
    {
        $str = static fn (string $k): string => is_string($form[$k] ?? null) ? trim($form[$k]) : '';
        $clientId = $basic[0] ?? $str('client_id');
        $secret   = $basic[1] ?? $str('client_secret');

        $client = $clientId === '' ? null : self::value($this->repo->client($clientId), null);
        if ($client === null) {
            return self::error(401, 'invalid_client', 'unknown client');
        }
        if ($client['secret_hash'] !== null && !password_verify($secret, $client['secret_hash'])) {
            return self::error(401, 'invalid_client', 'wrong client secret');
        }

        return match ($str('grant_type')) {
            'authorization_code' => $this->exchangeCode($client['client_id'], $str('code'), $str('redirect_uri'), $str('code_verifier')),
            'refresh_token'      => $this->refresh($client['client_id'], $str('refresh_token')),
            ''                   => self::error(400, 'invalid_request', 'grant_type is missing'),
            default              => self::error(400, 'unsupported_grant_type', 'use authorization_code or refresh_token'),
        };
    }

    /** @return array{status:int, body:array<string,mixed>} */
    private function exchangeCode(string $clientId, string $code, string $redirectUri, string $verifier): array
    {
        if ($code === '') {
            return self::error(400, 'invalid_request', 'code is missing');
        }
        $taken = $this->repo->takeCode(self::hash($code));
        if (!$taken->isOk()) {
            return self::error(500, 'server_error', 'try again later');
        }
        $row = $taken->unwrap();
        if ($row === null || $row['client_id'] !== $clientId) {
            return self::error(400, 'invalid_grant', 'the code is unknown, used or expired');
        }
        if ($row['redirect_uri'] !== $redirectUri) {
            return self::error(400, 'invalid_grant', 'redirect_uri differs from the authorization request');
        }
        if ($row['code_challenge'] !== null) {
            if (preg_match('/^[A-Za-z0-9._~-]{43,128}$/', $verifier) !== 1
                || !hash_equals($row['code_challenge'], self::s256($verifier))) {
                return self::error(400, 'invalid_grant', 'code_verifier does not match');
            }
        }
        if (self::value($this->repo->mailboxOf($row['user_id']), null) === null) {
            return self::error(400, 'invalid_grant', 'this account has no mailbox it may use');
        }
        $grantId = bin2hex(random_bytes(16));
        if (!self::value($this->repo->createGrant($grantId, $clientId, $row['user_id'], $row['scope']), false)) {
            return self::error(500, 'server_error', 'try again later');
        }
        return $this->tokensFor($grantId, $row['scope']);
    }

    /** @return array{status:int, body:array<string,mixed>} */
    private function refresh(string $clientId, string $refreshToken): array
    {
        if ($refreshToken === '') {
            return self::error(400, 'invalid_request', 'refresh_token is missing');
        }
        $hash = self::hash($refreshToken);
        $tok  = self::value($this->repo->token($hash), null);
        if ($tok === null || $tok['kind'] !== 'refresh' || $tok['client_id'] !== $clientId || $tok['revoked']) {
            return self::error(400, 'invalid_grant', 'the refresh token is unknown or revoked');
        }
        if ($tok['used'] || !self::value($this->repo->useRefresh($hash), false)) {
            // Used before: someone holds a copy. Nothing from this grant may go on.
            $this->repo->revokeGrant($tok['grant_id']);
            return self::error(400, 'invalid_grant', 'the refresh token was already used; sign in again');
        }
        if ($tok['expires_ts'] < time()) {
            return self::error(400, 'invalid_grant', 'the refresh token has expired; sign in again');
        }
        if (self::value($this->repo->mailboxOf($tok['user_id']), null) === null) {
            return self::error(400, 'invalid_grant', 'this account has no mailbox it may use');
        }
        return $this->tokensFor($tok['grant_id'], $tok['scope']);
    }

    /** @return array{status:int, body:array<string,mixed>} */
    private function tokensFor(string $grantId, string $scope): array
    {
        $access  = self::randomToken();
        $refresh = self::randomToken();
        $ok = self::value($this->repo->storeToken(self::hash($access), $grantId, 'access', $this->config->accessTtl()), false)
           && self::value($this->repo->storeToken(self::hash($refresh), $grantId, 'refresh', $this->config->refreshTtlDays() * 86400), false);
        if (!$ok) {
            return self::error(500, 'server_error', 'try again later');
        }
        $this->repo->touchGrant($grantId);
        return ['status' => 200, 'body' => [
            'access_token'  => $access,
            'token_type'    => 'Bearer',
            'expires_in'    => $this->config->accessTtl(),
            'refresh_token' => $refresh,
            'scope'         => $scope,
        ]];
    }

    /**
     * A token for the site's own webmail, which signs in to IMAP for a
     * member who has no password (a key-only account): short-lived, and its
     * grant is the webmail's.
     *
     * @return Result<?string> null when the account has no mailbox it may use
     */
    public function mintInternal(string $userHex, int $ttl = 600): Result
    {
        // Without the secret the mail server cannot check a token: no use.
        if ($this->config->introspectSecret() === '' || self::value($this->repo->mailboxOf($userHex), null) === null) {
            return Result::ok(null);
        }
        if (random_int(1, 50) === 1) {
            $this->repo->gc(); // now and then: old tokens and empty grants
        }
        // One grant per member for the webmail, used again and again.
        $grantId = self::value($this->repo->liveGrant(self::WEBMAIL_CLIENT, $userHex), null);
        if ($grantId === null) {
            $grantId = bin2hex(random_bytes(16));
            if (!self::value($this->repo->createGrant($grantId, self::WEBMAIL_CLIENT, $userHex, self::SCOPE), false)) {
                return Result::ok(null);
            }
        }
        $access = self::randomToken();
        return $this->repo->storeToken(self::hash($access), $grantId, 'access', max(60, $ttl))
            ->map(static fn (bool $ok): ?string => $ok ? $access : null);
    }

    /** The webmail's own client (seeded by the migration; never shown to members). */
    public const string WEBMAIL_CLIENT = 'site-webmail';

    // ── Introspection and revocation ─────────────────────────────────────────

    /**
     * RFC 7662: what Dovecot asks for every token a mail app presents.
     * Inactive whatever is wrong: unknown, expired, revoked, a refresh token,
     * or an account that may no longer use mail.
     *
     * @return array<string,mixed>
     */
    public function introspect(string $token): array
    {
        if ($token === '') {
            return ['active' => false];
        }
        $tok = self::value($this->repo->token(self::hash($token)), null);
        if ($tok === null || $tok['kind'] !== 'access' || $tok['revoked'] || $tok['expires_ts'] < time()) {
            return ['active' => false];
        }
        $mailbox = self::value($this->repo->mailboxOf($tok['user_id']), null);
        if ($mailbox === null) {
            return ['active' => false];
        }
        $this->repo->touchGrant($tok['grant_id']);
        return [
            'active'     => true,
            'username'   => $mailbox . '@' . $this->config->mailDomain(),
            'scope'      => $tok['scope'],
            'client_id'  => $tok['client_id'],
            'token_type' => 'Bearer',
            'exp'        => $tok['expires_ts'],
        ];
    }

    /** Whether `$user`/`$password` are Dovecot's introspection credentials. */
    public function introspectorOk(?string $user, ?string $password): bool
    {
        $secret = $this->config->introspectSecret();
        return $secret !== '' && $user === 'dovecot' && $password !== null && hash_equals($secret, $password);
    }

    /**
     * RFC 7009: the app gives a token back. Revoking either token of a grant
     * ends the grant. Unknown tokens are not an error.
     *
     * @return array{status:int, body:array<string,mixed>}
     */
    public function revoke(string $token, string $clientId, ?string $secret): array
    {
        $client = $clientId === '' ? null : self::value($this->repo->client($clientId), null);
        if ($client === null || ($client['secret_hash'] !== null && !password_verify((string) $secret, $client['secret_hash']))) {
            return self::error(401, 'invalid_client', 'unknown client or wrong secret');
        }
        $tok = $token === '' ? null : self::value($this->repo->token(self::hash($token)), null);
        if ($tok !== null && $tok['client_id'] === $client['client_id']) {
            $this->repo->revokeGrant($tok['grant_id']);
        }
        return ['status' => 200, 'body' => []];
    }

    /**
     * A member's apps.
     *
     * @return list<array{grant_id:string,client_id:string,client_name:string,scope:string,created_at:string,last_used_at:string}>
     */
    public function grantsOf(string $userHex): array
    {
        $out = [];
        foreach (self::value($this->repo->grantsOf($userHex), []) as $g) {
            if ($g['client_id'] !== self::WEBMAIL_CLIENT) {
                $out[] = $g;
            }
        }
        return $out;
    }

    public function revokeForUser(string $grantId, string $userHex): bool
    {
        return self::value($this->repo->revokeGrant($grantId, $userHex), false);
    }

    public function repository(): OAuthRepository
    {
        return $this->repo;
    }

    // ── Helpers ──────────────────────────────────────────────────────────────

    /**
     * A repository call's value, or `$default` when it failed (its
     * diagnostics were for the log; the caller answers as if nothing was found).
     *
     * @template V
     * @param Result<V> $r
     * @param V $default
     * @return V
     */
    private static function value(Result $r, mixed $default): mixed
    {
        return $r->isOk() ? $r->unwrap() : $default;
    }

    /** The mailbox of an account that may use mail now, or null. */
    public function mailboxOf(string $userHex): ?string
    {
        return self::value($this->repo->mailboxOf($userHex), null);
    }

    /**
     * Every client, with how many members it holds live grants of.
     *
     * @return list<array{client_id:string,name:string,secret_hash:?string,redirect_uris:list<string>,allow_loopback:bool,grants:int}>
     */
    public function clients(): array
    {
        return self::value($this->repo->clients(), []);
    }

    /**
     * Whether `$uri` is one of the client's redirect URIs, or a loopback URI
     * when the client may use one (any port, RFC 8252 §7.3).
     *
     * @param array{redirect_uris:list<string>,allow_loopback:bool} $client
     */
    public static function redirectAllowed(array $client, string $uri): bool
    {
        if ($uri === '' || strlen($uri) > 2000 || str_contains($uri, '#') || preg_match('/[\x00-\x20\x7f]/', $uri) === 1) {
            return false;
        }
        if (in_array($uri, $client['redirect_uris'], true)) {
            return true;
        }
        if (!$client['allow_loopback']) {
            return false;
        }
        $p = parse_url($uri);
        if (!is_array($p) || ($p['scheme'] ?? '') !== 'http' || isset($p['user']) || isset($p['pass'])) {
            return false;
        }
        $host = strtolower($p['host'] ?? '');
        return in_array($host, ['127.0.0.1', '[::1]', 'localhost'], true);
    }

    /** The scope granted for a requested one: "mail" (also when none is asked for). */
    public static function scopeOf(string $requested): ?string
    {
        $parts = preg_split('/\s+/', trim($requested), -1, PREG_SPLIT_NO_EMPTY) ?: [];
        foreach ($parts as $p) {
            // What generic apps add alongside: refresh tokens, an identity.
            if (!in_array($p, [self::SCOPE, 'email', 'openid', 'offline_access'], true)) {
                return null;
            }
        }
        return self::SCOPE;
    }

    public static function s256(string $verifier): string
    {
        return rtrim(strtr(base64_encode(hash('sha256', $verifier, true)), '+/', '-_'), '=');
    }

    public static function hash(string $token): string
    {
        return hash('sha256', $token);
    }

    public static function randomToken(): string
    {
        return rtrim(strtr(base64_encode(random_bytes(32)), '+/', '-_'), '=');
    }

    /** @return array{status:int, body:array<string,mixed>} */
    private static function error(int $status, string $error, string $description): array
    {
        return ['status' => $status, 'body' => ['error' => $error, 'error_description' => $description]];
    }
}
