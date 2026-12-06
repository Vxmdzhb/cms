<?php
declare(strict_types=1);

namespace AstrX\OAuth\Controller;

use AstrX\I18n\Translator;
use AstrX\Kernel\AbstractController;
use AstrX\Kernel\ReadsPathSegments;
use AstrX\OAuth\OAuthHttp;
use AstrX\OAuth\OAuthScopes;
use AstrX\OAuth\OAuthService;
use AstrX\Result\DiagnosticsCollector;
use AstrX\Result\Result;
use AstrX\Routing\UrlGenerator;

/**
 * The server's metadata (/oauth-metadata): OAuth 2.0 Authorization Server
 * Metadata (RFC 8414) and OpenID Connect Discovery in one document, also
 * answered at /.well-known/openid-configuration and
 * /.well-known/oauth-authorization-server (public/index.php). The endpoints
 * are on the address the client used (the onion over Tor).
 */
final class OAuthMetadataController extends AbstractController implements ReadsPathSegments
{
    public function __construct(
        DiagnosticsCollector          $collector,
        private readonly UrlGenerator $urlGen,
        private readonly Translator   $t,
        private readonly OAuthService $oauth,
    ) {
        parent::__construct($collector);
    }

    /** @return Result<mixed> */
    public function handle(): Result
    {
        $base = $this->oauth->issuer();
        $url  = fn (string $page): string => $base . $this->urlGen->toPage($this->t->t($page), [], false);
        $meta = [
            'issuer'                                => $base,
            'authorization_endpoint'                => $url('WORDING_OAUTH_AUTHORIZE'),
            'token_endpoint'                        => $url('WORDING_OAUTH_TOKEN'),
            'userinfo_endpoint'                     => $url('WORDING_OAUTH_USERINFO'),
            'jwks_uri'                              => $url('WORDING_OAUTH_JWKS'),
            'revocation_endpoint'                   => $url('WORDING_OAUTH_REVOKE'),
            'response_types_supported'              => ['code'],
            'response_modes_supported'              => ['query'],
            'grant_types_supported'                 => ['authorization_code', 'refresh_token'],
            'code_challenge_methods_supported'      => ['S256'],
            'scopes_supported'                      => OAuthScopes::ALL,
            'claims_supported'                      => ['sub', 'iss', 'aud', 'exp', 'iat', 'nonce', 'at_hash',
                                                        'preferred_username', 'name', 'email', 'email_verified'],
            'subject_types_supported'               => ['pairwise'],
            'id_token_signing_alg_values_supported' => ['RS256'],
            'prompt_values_supported'               => ['none', 'consent', 'login'],
            'token_endpoint_auth_methods_supported' => ['none', 'client_secret_basic', 'client_secret_post'],
            'revocation_endpoint_auth_methods_supported' => ['none', 'client_secret_basic', 'client_secret_post'],
            'authorization_response_iss_parameter_supported' => true,
        ];
        if ($this->oauth->settings()->dynamic()) {
            $meta['registration_endpoint'] = $url('WORDING_OAUTH_REGISTER');
        }
        OAuthHttp::json(200, $meta, [], 'public, max-age=3600');
    }
}
