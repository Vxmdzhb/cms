<?php
declare(strict_types=1);

namespace AstrX\OAuth\Controller;

use AstrX\I18n\Translator;
use AstrX\Kernel\AbstractController;
use AstrX\Kernel\ReadsPathSegments;
use AstrX\OAuth\OAuthHttp;
use AstrX\OAuth\OAuthService;
use AstrX\Page\SiteAddress;
use AstrX\Result\DiagnosticsCollector;
use AstrX\Result\Result;
use AstrX\Routing\UrlGenerator;

/**
 * Authorization server metadata (/oauth-metadata, RFC 8414), also served at
 * /.well-known/oauth-authorization-server by the deployment: the endpoints,
 * on the address the client used (the onion over Tor).
 */
final class OAuthMetadataController extends AbstractController implements ReadsPathSegments
{
    public function __construct(
        DiagnosticsCollector          $collector,
        private readonly UrlGenerator $urlGen,
        private readonly Translator   $t,
        private readonly SiteAddress  $site,
    ) {
        parent::__construct($collector);
    }

    /** @return Result<mixed> */
    public function handle(): Result
    {
        $base = $this->site->base();
        $url  = fn (string $page): string => $base . $this->urlGen->toPage($this->t->t($page), [], false);
        OAuthHttp::json(200, [
            'issuer'                                => $base,
            'authorization_endpoint'                => $url('WORDING_OAUTH_AUTHORIZE'),
            'token_endpoint'                        => $url('WORDING_OAUTH_TOKEN'),
            'revocation_endpoint'                   => $url('WORDING_OAUTH_REVOKE'),
            'response_types_supported'              => ['code'],
            'grant_types_supported'                 => ['authorization_code', 'refresh_token'],
            'code_challenge_methods_supported'      => ['S256'],
            'scopes_supported'                      => [OAuthService::SCOPE],
            'token_endpoint_auth_methods_supported' => ['none', 'client_secret_basic', 'client_secret_post'],
        ]);
    }
}
