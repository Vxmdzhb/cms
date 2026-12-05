<?php
declare(strict_types=1);

namespace AstrX\OAuth\Controller;

use AstrX\Http\Request;
use AstrX\Kernel\AbstractController;
use AstrX\Kernel\ReadsPathSegments;
use AstrX\OAuth\OAuthHttp;
use AstrX\OAuth\OAuthService;
use AstrX\Result\DiagnosticsCollector;
use AstrX\Result\Result;

/**
 * The token endpoint (/oauth-token, POST): a code for tokens, or a refresh
 * token for new ones (RFC 6749 §4.1.3 and §6). JSON, never cached.
 */
final class OAuthTokenController extends AbstractController implements ReadsPathSegments
{
    public function __construct(
        DiagnosticsCollector          $collector,
        private readonly Request      $request,
        private readonly OAuthService $oauth,
    ) {
        parent::__construct($collector);
    }

    /** @return Result<mixed> */
    public function handle(): Result
    {
        if (!OAuthHttp::isPost($this->request)) {
            OAuthHttp::json(405, ['error' => 'invalid_request', 'error_description' => 'use POST'], ['Allow: POST']);
        }
        $out = $this->oauth->token($this->request->body()->all(), OAuthHttp::basic($this->request));
        OAuthHttp::json(
            $out['status'],
            $out['body'],
            $out['status'] === 401 ? ['WWW-Authenticate: Basic realm="oauth"'] : [],
        );
    }
}
