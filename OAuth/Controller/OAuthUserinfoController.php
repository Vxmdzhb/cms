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
 * The UserInfo endpoint (/oauth-userinfo, OpenID Connect Core §5.3): what an
 * access token with the openid scope lets the app know of the member. GET or
 * POST, the token as a Bearer header (or, POST only, an access_token field).
 */
final class OAuthUserinfoController extends AbstractController implements ReadsPathSegments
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
        $token = $this->request->bearerToken() ?? '';
        if ($token === '' && OAuthHttp::isPost($this->request)) {
            $token = OAuthHttp::field($this->request, 'access_token');
        }
        if ($token === '') {
            OAuthHttp::json(401, ['error' => 'invalid_request', 'error_description' => 'send the access token as a Bearer header'],
                ['WWW-Authenticate: Bearer realm="oauth"']);
        }
        $out = $this->oauth->userinfo($token);
        $headers = [];
        if ($out['status'] !== 200) {
            $err = is_string($out['body']['error'] ?? null) ? $out['body']['error'] : 'invalid_token';
            $headers[] = 'WWW-Authenticate: Bearer realm="oauth", error="' . $err . '"';
        }
        OAuthHttp::json($out['status'], $out['body'], $headers);
    }
}
