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
 * Dynamic client registration (/oauth-register, RFC 7591): an app registers
 * itself with a JSON POST and gets its client_id (and a secret when it
 * asks for one), with no one at the site involved. Admin → Apps can turn it
 * off; OAuthService::register() has the rules.
 */
final class OAuthRegisterController extends AbstractController implements ReadsPathSegments
{
    /** A registration is a few hundred bytes; nothing needs 64 KiB. */
    private const int MAX_BODY = 65536;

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
            OAuthHttp::json(405, ['error' => 'invalid_request', 'error_description' => 'use POST with a JSON body'], ['Allow: POST']);
        }
        $type = strtolower($this->request->contentType() ?? '');
        if (!str_starts_with($type, 'application/json')) {
            OAuthHttp::json(400, ['error' => 'invalid_client_metadata', 'error_description' => 'send application/json']);
        }
        $raw  = (string) file_get_contents('php://input', false, null, 0, self::MAX_BODY);
        $meta = json_decode($raw, true);
        if (!is_array($meta) || array_is_list($meta) && $meta !== []) {
            OAuthHttp::json(400, ['error' => 'invalid_client_metadata', 'error_description' => 'the body is not a JSON object']);
        }
        /** @var array<string,mixed> $meta */
        $out = $this->oauth->register($meta);
        OAuthHttp::json($out['status'], $out['body']);
    }
}
