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
 * Token revocation (/oauth-revoke, POST, RFC 7009): an app signing out gives
 * its token back, which ends its grant.
 */
final class OAuthRevokeController extends AbstractController implements ReadsPathSegments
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
            OAuthHttp::json(405, ['error' => 'invalid_request'], ['Allow: POST']);
        }
        $basic = OAuthHttp::basic($this->request);
        $out = $this->oauth->revoke(
            OAuthHttp::field($this->request, 'token'),
            $basic[0] ?? OAuthHttp::field($this->request, 'client_id'),
            $basic[1] ?? OAuthHttp::field($this->request, 'client_secret'),
        );
        OAuthHttp::json($out['status'], $out['body']);
    }
}
