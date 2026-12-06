<?php
declare(strict_types=1);

namespace AstrX\OAuth\Controller;

use AstrX\Kernel\AbstractController;
use AstrX\Kernel\ReadsPathSegments;
use AstrX\OAuth\OAuthHttp;
use AstrX\OAuth\OAuthService;
use AstrX\Result\DiagnosticsCollector;
use AstrX\Result\Result;

/**
 * The public keys ID tokens are signed with (/oauth-jwks, RFC 7517), for
 * apps to check them.
 */
final class OAuthJwksController extends AbstractController implements ReadsPathSegments
{
    public function __construct(
        DiagnosticsCollector          $collector,
        private readonly OAuthService $oauth,
    ) {
        parent::__construct($collector);
    }

    /** @return Result<mixed> */
    public function handle(): Result
    {
        OAuthHttp::json(200, $this->oauth->keys()->jwks(), [], 'public, max-age=3600');
    }
}
