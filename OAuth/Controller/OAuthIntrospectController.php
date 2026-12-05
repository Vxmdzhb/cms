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
 * Token introspection (/oauth-introspect, POST, RFC 7662): how the mail
 * server learns whether a token a mail app presents is good, and whose
 * mailbox it opens. Only the mail server may ask: HTTP Basic, user
 * "dovecot", the shared secret (OAuth → introspect_secret). The deployment
 * also keeps the page off every public address.
 */
final class OAuthIntrospectController extends AbstractController implements ReadsPathSegments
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
            OAuthHttp::json(405, ['error' => 'use POST'], ['Allow: POST']);
        }
        $who = OAuthHttp::basic($this->request);
        if (!$this->oauth->introspectorOk($who[0] ?? null, $who[1] ?? null)) {
            OAuthHttp::json(401, ['error' => 'unauthorized'], ['WWW-Authenticate: Basic realm="introspect"']);
        }
        OAuthHttp::json(200, $this->oauth->introspect(OAuthHttp::field($this->request, 'token')));
    }
}
