<?php
declare(strict_types=1);

namespace AstrX\OAuth\Controller;

use AstrX\Csrf\CsrfHandler;
use AstrX\Http\Request;
use AstrX\Http\Response;
use AstrX\I18n\Translator;
use AstrX\Kernel\AbstractController;
use AstrX\Kernel\ReadsPathSegments;
use AstrX\User\SignInResume;
use AstrX\OAuth\OAuthService;
use AstrX\Result\DiagnosticsCollector;
use AstrX\Result\Result;
use AstrX\Routing\UrlGenerator;
use AstrX\Session\FlashBag;
use AstrX\Session\PrgHandler;
use AstrX\Template\TemplateVars;
use AstrX\User\UserSession;

/**
 * The consent page a mail app sends the member to (/oauth-authorize, the
 * authorization endpoint).
 *
 *   1. The request is checked (OAuthService::checkAuthorize). A bad client or
 *      redirect URI is shown here; any other error goes back to the app.
 *   2. Not signed in: the member is sent to sign in — with a password, a key
 *      or a login code — and the user home page sends them back here.
 *   3. The member sees which app asks, for what, and where the answer goes,
 *      and allows or denies (PRG + CSRF). The request waits in the session
 *      meanwhile, so nothing in the form can be tampered with.
 *   4. The answer goes back to the app's redirect URI. Not as an HTTP
 *      redirect: the site's Content-Security-Policy (form-action 'self')
 *      stops a form submission from being redirected to another origin, so
 *      the page says "go back to the app" and sends the browser on with a
 *      Refresh header (and a link, should that not work).
 */
final class OAuthAuthorizeController extends AbstractController implements ReadsPathSegments
{
    private const string FORM    = 'oauth_authorize';
    private const string PENDING = '_oauth_pending';

    public function __construct(
        DiagnosticsCollector           $collector,
        private readonly TemplateVars  $ctx,
        private readonly Request       $request,
        private readonly UserSession   $session,
        private readonly OAuthService  $oauth,
        private readonly CsrfHandler   $csrf,
        private readonly PrgHandler    $prg,
        private readonly UrlGenerator  $urlGen,
        private readonly Translator    $t,
        private readonly FlashBag      $flash,
    ) {
        parent::__construct($collector);
    }

    /** @return Result<mixed> */
    public function handle(): Result
    {
        $this->t->load('OAuth');
        $selfUrl = $this->urlGen->toPage($this->t->t('WORDING_OAUTH_AUTHORIZE'));
        $this->labels();

        $prgToken = $this->request->query()->get($this->prg->tokenQueryKey());
        if (is_string($prgToken) && $prgToken !== '') {
            $back = $this->decide($this->prg->pull($prgToken) ?? []);
            if ($back === null) {
                $this->ctx->set('oauth_error', $this->t->t('oauth.consent.expired'));
                return $this->ok();
            }
            return $this->sendBack($back['url'], $back['app'], $back['allowed']);
        }

        $req = $this->oauth->checkAuthorize($this->request->query()->all());
        if (!$req['ok']) {
            if ($req['redirect']) {
                Response::redirect(OAuthService::redirectWith($req['redirect_uri'], [
                    'error' => $req['error'], 'error_description' => $req['description'], 'state' => $req['state'],
                ]))->send()->drainTo($this->collector);
                exit;
            }
            http_response_code(400);
            $this->ctx->set('oauth_error', $this->t->t('oauth.consent.bad_request', ['why' => $req['description']]));
            return $this->ok();
        }

        if (!$this->session->isLoggedIn()) {
            SignInResume::remember($this->request->uri()->path() . '?' . $this->request->uri()->query());
            $this->flash->set('info', $this->t->t('oauth.consent.sign_in_first', ['app' => $req['client']['name']]));
            Response::redirect($this->urlGen->toPage($this->t->t('WORDING_LOGIN')))
                ->send()->drainTo($this->collector);
            exit;
        }

        $uid     = $this->session->userId();
        $mailbox = $this->oauth->mailboxOf($uid);
        $address = $mailbox === null ? '' : $mailbox . '@' . $this->oauth->config()->mailDomain();

        $id = bin2hex(random_bytes(12));
        $pending = is_array($_SESSION[self::PENDING] ?? null) ? $_SESSION[self::PENDING] : [];
        $pending = array_slice($pending, -4, null, true); // a handful at most
        $pending[$id] = [
            'client_id'      => $req['client']['client_id'],
            'name'           => $req['client']['name'],
            'redirect_uri'   => $req['redirect_uri'],
            'scope'          => $req['scope'],
            'state'          => $req['state'],
            'code_challenge' => $req['code_challenge'],
            'user'           => $uid,
            'at'             => time(),
        ];
        $_SESSION[self::PENDING] = $pending;

        $this->ctx->set('consent', [[
            'app'         => $req['client']['name'],
            'client_id'   => $req['client']['client_id'],
            'address'     => $address,
            'has_mailbox' => $mailbox !== null,
            'destination' => self::destination($req['redirect_uri']),
            'pending_id'  => $id,
            'heading'     => $this->t->t('oauth.consent.heading', ['app' => $req['client']['name']]),
            'asks'        => $this->t->t('oauth.consent.asks', ['app' => $req['client']['name'], 'address' => $address]),
            'no_mailbox'  => $this->t->t('oauth.consent.no_mailbox'),
            'goes_to'     => $this->t->t('oauth.consent.goes_to', ['where' => self::destination($req['redirect_uri'])]),
        ]]);
        $this->ctx->set('form_action', $selfUrl);
        $this->ctx->set('prg_id',      $this->prg->createId($selfUrl));
        $this->ctx->set('csrf_token',  $this->csrf->generate(self::FORM));
        return $this->ok();
    }

    /**
     * The member's answer: where it goes, or null when the request is gone
     * (used, stale, someone else's, or the form was forged).
     *
     * @param array<string,mixed> $posted
     * @return array{url:string, app:string, allowed:bool}|null
     */
    private function decide(array $posted): ?array
    {
        if (!$this->csrf->verify(self::FORM, self::mStr($posted, '_csrf', ''))->drainTo($this->collector)->isOk()) {
            return null;
        }
        $id      = self::mStr($posted, 'pending', '');
        $pending = is_array($_SESSION[self::PENDING] ?? null) ? $_SESSION[self::PENDING] : [];
        $req     = $pending[$id] ?? null;
        unset($pending[$id]);
        $_SESSION[self::PENDING] = $pending;
        if (!is_array($req) || !$this->session->isLoggedIn() || ($req['user'] ?? '') !== $this->session->userId()
            || !is_int($req['at'] ?? null) || time() - $req['at'] > 1800) {
            return null;
        }
        $s = static fn (string $k): string => is_string($req[$k] ?? null) ? $req[$k] : '';
        $state = $s('state');
        if (self::mStr($posted, 'decision', '') !== 'allow') {
            return ['url' => OAuthService::redirectWith($s('redirect_uri'), ['error' => 'access_denied', 'state' => $state]),
                    'app' => $s('name'), 'allowed' => false];
        }
        $challenge = is_string($req['code_challenge'] ?? null) ? $req['code_challenge'] : null;
        $code = $this->oauth->issueCode($s('client_id'), $s('user'), $s('redirect_uri'), $s('scope'), $challenge)
            ->drainTo($this->collector);
        if (!$code->isOk()) {
            return ['url' => OAuthService::redirectWith($s('redirect_uri'), ['error' => 'server_error', 'state' => $state]),
                    'app' => $s('name'), 'allowed' => false];
        }
        return ['url' => OAuthService::redirectWith($s('redirect_uri'), ['code' => $code->unwrap(), 'state' => $state]),
                'app' => $s('name'), 'allowed' => true];
    }

    /** @return Result<mixed> */
    private function sendBack(string $url, string $app, bool $allowed): Result
    {
        if (!headers_sent()) {
            header('Refresh: 0; url=' . $url);
            header('Cache-Control: no-store');
        }
        $this->ctx->set('done', [[
            'message'  => $this->t->t($allowed ? 'oauth.consent.allowed' : 'oauth.consent.denied', ['app' => $app]),
            'url'      => $url,
            'continue' => $this->t->t('oauth.consent.continue', ['app' => $app]),
        ]]);
        return $this->ok();
    }

    /** Where the answer goes, for the member to read: scheme, host and port. */
    private static function destination(string $uri): string
    {
        $p = parse_url($uri);
        if (!is_array($p) || !isset($p['scheme'], $p['host'])) {
            return $uri;
        }
        return $p['scheme'] . '://' . $p['host'] . (isset($p['port']) ? ':' . $p['port'] : '');
    }

    private function labels(): void
    {
        foreach ([
            'lbl_allow'   => 'oauth.consent.allow',
            'lbl_deny'    => 'oauth.consent.deny',
            'lbl_heading' => 'oauth.consent.title',
            'lbl_revoke_later' => 'oauth.consent.revoke_later',
        ] as $k => $key) {
            $this->ctx->set($k, $this->t->t($key));
        }
        $this->ctx->set('mail_apps_url', $this->urlGen->toPage($this->t->t('WORDING_MAIL_APPS')));
    }
}
