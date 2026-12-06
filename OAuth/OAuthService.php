<?php
declare(strict_types=1);

namespace AstrX\OAuth;

use AstrX\Page\SiteAddress;
use AstrX\Result\Result;

/**
 * The site's OAuth 2.0 authorization server and OpenID Connect provider
 * (RFC 6749 with PKCE, RFC 7636; introspection, RFC 7662; revocation,
 * RFC 7009; dynamic registration, RFC 7591; the issuer in responses,
 * RFC 9207; OpenID Connect Core and Discovery).
 *
 * Any app may use it, the way people use "Sign in with" a big site:
 *   - the site's own apps (Thunderbird, the webmail);
 *   - apps members register on User → Apps;
 *   - software that registers itself at /oauth-register, with no one asked.
 * Each member decides, app by app, what it may have (OAuthScopes): a sign-in
 * (openid, profile, email), their mail, the chat, or the site's API. Admin →
 * Apps can verify an app, switch one off, and keep unverified apps from
 * the sensitive scopes.
 *
 *   - Codes last 60 seconds and work once.
 *   - A client without a secret (every app on a member's computer) must use
 *     PKCE with S256.
 *   - Redirect URIs must match one registered for the client exactly, except
 *     that a client allowed loopback may use any port on http://127.0.0.1,
 *     http://[::1] or http://localhost (RFC 8252 §7.3).
 *   - Refresh tokens rotate: each use gives a new one, and a refresh token
 *     used twice means it was copied, so the whole grant is revoked.
 *   - Only hashes of codes and tokens are stored.
 *   - ID tokens are signed RS256 (OAuthKeys). The member id in them ("sub")
 *     is different for every app, so two apps cannot tell they share a
 *     member by it.
 *
 * @phpstan-import-type Client from OAuthRepository
 * @phpstan-import-type ClientWithGrants from OAuthRepository
 */
final class OAuthService
{
    /** The mail scope, which mail apps and the webmail use. */
    public const string SCOPE    = OAuthScopes::MAIL;
    public const int    CODE_TTL = 60;

    /** The webmail's own client (seeded by the migration; never shown to members). */
    public const string WEBMAIL_CLIENT = 'site-webmail';

    public function __construct(
        private readonly OAuthRepository $repo,
        private readonly OAuthConfig     $config,
        private readonly OAuthSettings   $settings,
        private readonly OAuthKeys       $keys,
        private readonly SiteAddress     $site,
    ) {}

    public function config(): OAuthConfig
    {
        return $this->config;
    }

    public function settings(): OAuthSettings
    {
        return $this->settings;
    }

    public function keys(): OAuthKeys
    {
        return $this->keys;
    }

    /** The issuer: the site's address, as the app reached it (the onion over Tor). */
    public function issuer(): string
    {
        return $this->site->base();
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
     * @return array{ok:true, client:Client, redirect_uri:string, scope:string, state:string, code_challenge:?string, nonce:?string, prompt:list<string>}
     *        |array{ok:false, error:string, description:string, redirect:bool, redirect_uri:string, state:string, client:?Client}
     */
    public function checkAuthorize(array $q): array
    {
        $str = static fn (string $k): string => is_string($q[$k] ?? null) ? trim($q[$k]) : '';
        $state       = $str('state');
        $clientId    = $str('client_id');
        $redirectUri = $str('redirect_uri');
        if ($clientId === '') {
            return self::failure($state, 'invalid_request', 'client_id is missing');
        }
        $client = self::value($this->repo->client($clientId), null);
        if ($client === null) {
            return self::failure($state, 'invalid_client', 'unknown client');
        }
        if ($client['disabled']) {
            return self::failure($state, 'invalid_client', 'this app was switched off by the site', false, '', $client);
        }
        if ($redirectUri === '' && count($client['redirect_uris']) === 1 && !$client['allow_loopback']) {
            $redirectUri = $client['redirect_uris'][0];
        }
        if (!self::redirectAllowed($client, $redirectUri)) {
            return self::failure($state, 'invalid_request', 'redirect_uri is not registered for this client', false, '', $client);
        }
        // From here on, errors go back to the app.
        if ($str('response_type') !== 'code') {
            return self::failure($state, 'unsupported_response_type', 'only response_type=code is supported', true, $redirectUri, $client);
        }
        $scope = self::grantableScope($client, $str('scope'));
        if ($scope === null) {
            return self::failure($state, 'invalid_scope', 'none of the scopes asked for is known: use '
                . implode(', ', OAuthScopes::ALL), true, $redirectUri, $client);
        }
        if (!$client['verified'] && !$this->settings->sensitiveForUnverified()
            && array_intersect(OAuthScopes::parse($scope), OAuthScopes::SENSITIVE) !== []) {
            return self::failure($state, 'invalid_scope', 'only apps the site verified may ask for mail or api', true, $redirectUri, $client);
        }
        $challenge = $str('code_challenge');
        $method    = $str('code_challenge_method');
        if ($challenge !== '') {
            if ($method !== 'S256') {
                return self::failure($state, 'invalid_request', 'code_challenge_method must be S256', true, $redirectUri, $client);
            }
            if (preg_match('/^[A-Za-z0-9_-]{43}$/', $challenge) !== 1) {
                return self::failure($state, 'invalid_request', 'code_challenge is not an S256 challenge', true, $redirectUri, $client);
            }
        } elseif ($client['secret_hash'] === null) {
            return self::failure($state, 'invalid_request', 'PKCE (code_challenge, S256) is required', true, $redirectUri, $client);
        }
        $nonce = $str('nonce');
        if (strlen($nonce) > 255) {
            return self::failure($state, 'invalid_request', 'nonce is too long', true, $redirectUri, $client);
        }
        $prompt = preg_split('/\s+/', $str('prompt'), -1, PREG_SPLIT_NO_EMPTY) ?: [];
        if (in_array('none', $prompt, true) && count($prompt) > 1) {
            return self::failure($state, 'invalid_request', 'prompt=none goes alone', true, $redirectUri, $client);
        }
        return [
            'ok'             => true,
            'client'         => $client,
            'redirect_uri'   => $redirectUri,
            'scope'          => $scope,
            'state'          => $state,
            'code_challenge' => $challenge !== '' ? $challenge : null,
            'nonce'          => $nonce !== '' ? $nonce : null,
            'prompt'         => $prompt,
        ];
    }

    /**
     * @param Client|null $client
     * @return array{ok:false, error:string, description:string, redirect:bool, redirect_uri:string, state:string, client:?Client}
     */
    private static function failure(
        string $state, string $error, string $description, bool $redirect = false, string $uri = '', ?array $client = null,
    ): array
    {
        return [
            'ok' => false, 'error' => $error, 'description' => $description,
            'redirect' => $redirect, 'redirect_uri' => $uri, 'state' => $state, 'client' => $client,
        ];
    }

    /**
     * What a client gets for the scope it asked for: the known scopes of
     * the request, or the client's default ones when it asked for none.
     * A mail app (default scope "mail") gets mail whatever else it asks
     * for, as mail apps ask for "openid email" and the like. Null: nothing
     * known was asked for.
     *
     * @param Client $client
     */
    public static function grantableScope(array $client, string $requested): ?string
    {
        $scopes = trim($requested) === '' ? OAuthScopes::parse($client['default_scope']) : OAuthScopes::parse($requested);
        if ($scopes === []) {
            return null;
        }
        if (OAuthScopes::has($client['default_scope'], OAuthScopes::MAIL)) {
            $scopes[] = OAuthScopes::MAIL;
        }
        return OAuthScopes::join($scopes);
    }

    /**
     * Whether the member already allowed this app all of `$scope`, so they
     * need not be asked again (as a big site does when you sign in with it
     * twice). Only for a confidential app with an exact redirect URI: an
     * app on someone's computer can be imitated by any other program there,
     * so it is asked every time (RFC 8252 §8.6).
     *
     * @param Client $client
     */
    public function alreadyAllowed(array $client, string $userHex, string $redirectUri, string $scope): bool
    {
        if ($client['secret_hash'] === null || !in_array($redirectUri, $client['redirect_uris'], true)) {
            return false;
        }
        $allowed = self::value($this->repo->allowedScope($client['client_id'], $userHex), '');
        return $allowed !== '' && OAuthScopes::covers($allowed, $scope);
    }

    /**
     * The member said yes: a code for the app.
     *
     * @return Result<string> the code
     */
    public function issueCode(
        string $clientId, string $userHex, string $redirectUri, string $scope, ?string $challenge,
        ?string $nonce = null, ?int $authTime = null,
    ): Result {
        $code = self::randomToken();
        return $this->repo
            ->storeCode(self::hash($code), $clientId, $userHex, $redirectUri, $scope, $challenge, self::CODE_TTL, $nonce, $authTime)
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

    /**
     * The answer for an app, with the issuer (RFC 9207), so an app talking
     * to several servers knows which one answered.
     *
     * @param array<string,string> $params
     */
    public function answer(string $redirectUri, array $params): string
    {
        return self::redirectWith($redirectUri, $params + ['iss' => $this->issuer()]);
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
        if ($client === null || $client['disabled']) {
            return self::error(401, 'invalid_client', $client === null ? 'unknown client' : 'this app was switched off');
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
        $problem = $this->accountProblem($row['user_id'], $row['scope']);
        if ($problem !== null) {
            return self::error(400, 'invalid_grant', $problem);
        }
        $grantId = bin2hex(random_bytes(16));
        if (!self::value($this->repo->createGrant($grantId, $clientId, $row['user_id'], $row['scope']), false)) {
            return self::error(500, 'server_error', 'try again later');
        }
        return $this->tokensFor($grantId, $clientId, $row['user_id'], $row['scope'], $row['nonce'], $row['auth_time']);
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
        $problem = $this->accountProblem($tok['user_id'], $tok['scope']);
        if ($problem !== null) {
            return self::error(400, 'invalid_grant', $problem);
        }
        return $this->tokensFor($tok['grant_id'], $clientId, $tok['user_id'], $tok['scope'], null, null);
    }

    /** Why the account can't have tokens for `$scope` now, or null when it can. */
    private function accountProblem(string $userHex, string $scope): ?string
    {
        if (self::value($this->repo->accountOf($userHex), null) === null) {
            return 'this account can no longer sign in';
        }
        if (OAuthScopes::has($scope, OAuthScopes::MAIL) && self::value($this->repo->mailboxOf($userHex), null) === null) {
            return 'this account has no mailbox it may use';
        }
        return null;
    }

    /** @return array{status:int, body:array<string,mixed>} */
    private function tokensFor(string $grantId, string $clientId, string $userHex, string $scope, ?string $nonce, ?int $authTime): array
    {
        $access  = self::randomToken();
        $refresh = self::randomToken();
        $ok = self::value($this->repo->storeToken(self::hash($access), $grantId, 'access', $this->config->accessTtl()), false)
           && self::value($this->repo->storeToken(self::hash($refresh), $grantId, 'refresh', $this->config->refreshTtlDays() * 86400), false);
        if (!$ok) {
            return self::error(500, 'server_error', 'try again later');
        }
        $this->repo->touchGrant($grantId);
        $body = [
            'access_token'  => $access,
            'token_type'    => 'Bearer',
            'expires_in'    => $this->config->accessTtl(),
            'refresh_token' => $refresh,
            'scope'         => $scope,
        ];
        if (OAuthScopes::has($scope, OAuthScopes::OPENID)) {
            $idToken = $this->idToken($clientId, $userHex, $scope, $nonce, $authTime, $access);
            if ($idToken === null) {
                return self::error(500, 'server_error', 'could not sign the ID token');
            }
            $body['id_token'] = $idToken;
        }
        return ['status' => 200, 'body' => $body];
    }

    // ── OpenID Connect ───────────────────────────────────────────────────────

    /**
     * The member's id as one app sees it: stable for that app, different for
     * every other (a "pairwise" subject, OpenID Connect Core §8.1).
     */
    public function subjectFor(string $clientId, string $userHex): string
    {
        return OAuthKeys::b64(hash_hmac('sha256', $clientId . '|' . strtolower($userHex), $this->settings->pairwiseSalt(), true));
    }

    /**
     * What the scopes let the app know of the member (OpenID Connect claims).
     *
     * @return array<string,mixed>
     */
    public function claims(string $clientId, string $userHex, string $scope): array
    {
        $claims = ['sub' => $this->subjectFor($clientId, $userHex)];
        $account = self::value($this->repo->accountOf($userHex), null);
        if ($account === null) {
            return $claims;
        }
        if (OAuthScopes::has($scope, OAuthScopes::PROFILE)) {
            $claims['preferred_username'] = $account['username'];
            $claims['name'] = $account['display_name'] !== '' ? $account['display_name'] : $account['username'];
        }
        if (OAuthScopes::has($scope, OAuthScopes::EMAIL) && $account['mailbox'] !== null) {
            $claims['email'] = $account['mailbox'] . '@' . $this->config->mailDomain();
            $claims['email_verified'] = true;
        }
        return $claims;
    }

    private function idToken(string $clientId, string $userHex, string $scope, ?string $nonce, ?int $authTime, string $access): ?string
    {
        $now = time();
        $claims = [
            'iss' => $this->issuer(),
            'aud' => $clientId,
            'azp' => $clientId,
            'iat' => $now,
            'exp' => $now + $this->config->accessTtl(),
            // OpenID Connect Core §3.1.3.6: the left half of the access token's SHA-256.
            'at_hash' => OAuthKeys::b64(substr(hash('sha256', $access, true), 0, 16)),
        ] + $this->claims($clientId, $userHex, $scope);
        if ($nonce !== null) {
            $claims['nonce'] = $nonce;
        }
        if ($authTime !== null) {
            $claims['auth_time'] = $authTime;
        }
        return $this->keys->sign($claims);
    }

    /**
     * /oauth-userinfo: the claims of a live access token's member.
     *
     * @return array{status:int, body:array<string,mixed>}
     */
    public function userinfo(string $accessToken): array
    {
        $tok = $this->liveAccess($accessToken);
        if ($tok === null) {
            return self::error(401, 'invalid_token', 'the access token is unknown, expired or revoked');
        }
        if (!OAuthScopes::has($tok['scope'], OAuthScopes::OPENID)) {
            return self::error(403, 'insufficient_scope', 'the token was not granted openid');
        }
        return ['status' => 200, 'body' => $this->claims($tok['client_id'], $tok['user_id'], $tok['scope'])];
    }

    // ── Tokens the site's own pages accept ───────────────────────────────────

    /**
     * The member a bearer token acts for, when it is a live access token
     * granted `$scope` (the chat's API asks for "chat", the site's API for
     * "api"); null otherwise.
     */
    public function bearer(string $token, string $scope): ?string
    {
        $tok = $this->liveAccess($token);
        if ($tok === null || !OAuthScopes::has($tok['scope'], $scope)
            || self::value($this->repo->accountOf($tok['user_id']), null) === null) {
            return null;
        }
        $this->repo->touchGrant($tok['grant_id']);
        return $tok['user_id'];
    }

    /** @return array{grant_id:string,kind:string,expires_ts:int,used:bool,client_id:string,user_id:string,scope:string,revoked:bool}|null */
    private function liveAccess(string $token): ?array
    {
        if ($token === '' || strlen($token) > 200) {
            return null;
        }
        $tok = self::value($this->repo->token(self::hash($token)), null);
        if ($tok === null || $tok['kind'] !== 'access' || $tok['revoked'] || $tok['expires_ts'] < time()) {
            return null;
        }
        return $tok;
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

    // ── Introspection and revocation ─────────────────────────────────────────

    /**
     * RFC 7662: what Dovecot asks for every token a mail app presents.
     * Inactive whatever is wrong: unknown, expired, revoked, a refresh token,
     * a token without the mail scope (a sign-in is no key to the mailbox),
     * or an account that may no longer use mail.
     *
     * @return array<string,mixed>
     */
    public function introspect(string $token): array
    {
        $tok = $this->liveAccess($token);
        if ($tok === null || !OAuthScopes::has($tok['scope'], OAuthScopes::MAIL)) {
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

    // ── Registration ─────────────────────────────────────────────────────────

    /**
     * RFC 7591: software registers itself, with nobody asked. Off when
     * Admin → Apps says so; at most OAuthSettings::DYNAMIC_PER_HOUR an hour
     * all together; an app nobody uses for OAuthSettings::DYNAMIC_IDLE_DAYS
     * is forgotten. Such an app is never verified, and the consent page
     * says it registered itself.
     *
     * @param array<string,mixed> $meta the client metadata (JSON)
     * @return array{status:int, body:array<string,mixed>}
     */
    public function register(array $meta): array
    {
        if (!$this->settings->dynamic()) {
            return self::error(403, 'access_denied', 'this site does not let apps register themselves; ask its admin');
        }
        $this->repo->gcDynamic(OAuthSettings::DYNAMIC_IDLE_DAYS);
        if (self::value($this->repo->countRecent('dynamic', 3600), PHP_INT_MAX) >= OAuthSettings::DYNAMIC_PER_HOUR) {
            return self::error(429, 'temporarily_unavailable', 'too many apps registered in the last hour; try later');
        }

        $uris = $meta['redirect_uris'] ?? null;
        if (!is_array($uris) || $uris === [] || count($uris) > 10) {
            return self::error(400, 'invalid_redirect_uri', 'give redirect_uris: one to ten URIs');
        }
        $checked = self::checkRedirects(array_map(static fn (mixed $u): string => is_string($u) ? trim($u) : '', array_values($uris)), true);
        if (!$checked['ok']) {
            return self::error(400, 'invalid_redirect_uri', 'not a usable redirect URI: ' . $checked['bad']);
        }
        $name = is_string($meta['client_name'] ?? null) ? trim($meta['client_name']) : '';
        $name = $name === '' ? 'Unnamed app' : mb_substr($name, 0, 100);
        $homepage = is_string($meta['client_uri'] ?? null) ? trim($meta['client_uri']) : '';
        if ($homepage !== '' && !self::isHttpsUrl($homepage)) {
            return self::error(400, 'invalid_client_metadata', 'client_uri must be an https URL');
        }
        $auth = is_string($meta['token_endpoint_auth_method'] ?? null) ? $meta['token_endpoint_auth_method'] : 'client_secret_basic';
        if (!in_array($auth, ['none', 'client_secret_basic', 'client_secret_post'], true)) {
            return self::error(400, 'invalid_client_metadata', 'token_endpoint_auth_method: none, client_secret_basic or client_secret_post');
        }
        foreach (['grant_types' => ['authorization_code', 'refresh_token'], 'response_types' => ['code']] as $field => $allowed) {
            $v = $meta[$field] ?? null;
            if ($v !== null && (!is_array($v) || array_diff(array_map(static fn (mixed $x): string => is_string($x) ? $x : '?', $v), $allowed) !== [])) {
                return self::error(400, 'invalid_client_metadata', $field . ' may only hold ' . implode(', ', $allowed));
            }
        }
        $scope = OAuthScopes::join(OAuthScopes::parse(is_string($meta['scope'] ?? null) ? $meta['scope'] : ''));
        $scope = $scope === '' ? OAuthScopes::OPENID : $scope;

        $clientId = 'app-' . bin2hex(random_bytes(10));
        $secret   = $auth === 'none' ? null : self::randomToken();
        $made = self::value($this->repo->createClient(
            $clientId, $name, $secret === null ? null : password_hash($secret, PASSWORD_DEFAULT),
            $checked['uris'], $checked['loopback'], null, 'dynamic', $homepage, $scope,
        ), false);
        if (!$made) {
            return self::error(500, 'server_error', 'try again later');
        }
        $body = [
            'client_id'                  => $clientId,
            'client_id_issued_at'        => time(),
            'client_name'                => $name,
            'redirect_uris'              => array_values(array_map(static fn (mixed $u): string => is_string($u) ? trim($u) : '', $uris)),
            'grant_types'                => ['authorization_code', 'refresh_token'],
            'response_types'             => ['code'],
            'token_endpoint_auth_method' => $auth,
            'scope'                      => $scope,
        ];
        if ($homepage !== '') {
            $body['client_uri'] = $homepage;
        }
        if ($secret !== null) {
            $body['client_secret'] = $secret;
            $body['client_secret_expires_at'] = 0;
        }
        return ['status' => 201, 'body' => $body];
    }

    /**
     * Check redirect URIs an app registers: https anywhere; http only on a
     * loopback address (which then allows any port, RFC 8252 §7.3); with
     * `$native`, also a private-use scheme ("com.example.app:/callback",
     * RFC 8252 §7.1). Never a fragment, credentials or spaces.
     *
     * @param list<string> $uris
     * @return array{ok:true, uris:list<string>, loopback:bool}|array{ok:false, bad:string}
     */
    public static function checkRedirects(array $uris, bool $native): array
    {
        $out = [];
        $loopback = false;
        foreach ($uris as $u) {
            $p = parse_url($u);
            $bad = $u === '' || strlen($u) > 500 || str_contains($u, '#') || preg_match('/[\x00-\x20\x7f]/', $u) === 1
                || !is_array($p) || isset($p['user']) || isset($p['pass']);
            $scheme = is_array($p) ? strtolower($p['scheme'] ?? '') : '';
            $host   = is_array($p) ? strtolower($p['host'] ?? '') : '';
            if (!$bad) {
                if ($scheme === 'https' && $host !== '') {
                    // fine
                } elseif ($scheme === 'http' && in_array($host, ['127.0.0.1', '[::1]', 'localhost'], true)) {
                    $loopback = true;
                } elseif ($native && preg_match('/^[a-z][a-z0-9+.-]*\.[a-z0-9+.-]+$/', $scheme) === 1) {
                    // a private-use scheme: reverse domain name, with a dot
                } else {
                    $bad = true;
                }
            }
            if ($bad) {
                return ['ok' => false, 'bad' => $u];
            }
            $out[] = $u;
        }
        return ['ok' => true, 'uris' => array_values(array_unique($out)), 'loopback' => $loopback];
    }

    public static function isHttpsUrl(string $u): bool
    {
        $p = parse_url($u);
        return is_array($p) && strtolower($p['scheme'] ?? '') === 'https' && ($p['host'] ?? '') !== ''
            && strlen($u) <= 255 && preg_match('/[\x00-\x20\x7f]/', $u) !== 1;
    }

    // ── A member's view ──────────────────────────────────────────────────────

    /**
     * The apps a member let in.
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

    /** The mailbox of an account that may use mail now, or null. */
    public function mailboxOf(string $userHex): ?string
    {
        return self::value($this->repo->mailboxOf($userHex), null);
    }

    /**
     * Every client, with how many members it holds live grants of.
     *
     * @return list<ClientWithGrants>
     */
    public function clients(): array
    {
        return self::value($this->repo->clients(), []);
    }

    /**
     * The apps a member registered.
     *
     * @return list<ClientWithGrants>
     */
    public function clientsOf(string $ownerHex): array
    {
        return self::value($this->repo->clientsOf($ownerHex), []);
    }

    /** @return Client|null */
    public function client(string $clientId): ?array
    {
        return self::value($this->repo->client($clientId), null);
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
