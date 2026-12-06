<?php
declare(strict_types=1);

namespace AstrX\OAuth\Controller;

use AstrX\Csrf\CsrfHandler;
use AstrX\Http\Request;
use AstrX\Http\Response;
use AstrX\I18n\Translator;
use AstrX\Kernel\AbstractController;
use AstrX\Kernel\ReadsPathSegments;
use AstrX\OAuth\OAuthRepository;
use AstrX\OAuth\OAuthScopes;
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
 * The page an app sends the member to (/oauth-authorize, the authorization
 * endpoint): "Sign in with this site", or "let this app use your mail".
 *
 *   1. The request is checked (OAuthService::checkAuthorize). A bad client or
 *      redirect URI is shown here. Any other mistake of the app is shown here
 *      too, in words, with a link that hands the error back to the app: an
 *      answer that came and went in a blink told the member nothing.
 *   2. Not signed in: the member is sent to sign in — with a password, a key
 *      or a login code — and the user home page sends them back here.
 *      (prompt=none: the app is told login_required instead.)
 *   3. The member sees which app asks, who registered it, what it asks for
 *      (the sensitive scopes in bold) and where the answer goes, and allows
 *      or denies (PRG + CSRF). The request waits in the session meanwhile,
 *      so nothing in the form can be tampered with. A confidential app the
 *      member already allowed all of it is answered at once.
 *   4. The answer goes back to the app's redirect URI. Not as an HTTP
 *      redirect: the site's Content-Security-Policy (form-action 'self')
 *      stops a form submission from being redirected to another origin, so
 *      the page says "go back to the app" and sends the browser on with a
 *      Refresh header (and a link, should that not work).
 *
 * @phpstan-import-type Client from OAuthRepository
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
                $this->ctx->set('oauth_error', [['message' => $this->t->t('oauth.consent.expired'), 'hint' => '', 'back' => '']]);
                return $this->ok();
            }
            return $this->sendBack($back['url'], $back['app'], $back['allowed']);
        }

        $req = $this->oauth->checkAuthorize($this->request->query()->all());
        if (!$req['ok']) {
            return $this->refuse($req);
        }
        $client = $req['client'];
        $silent = in_array('none', $req['prompt'], true);

        if (!$this->session->isLoggedIn()) {
            if ($silent) {
                $this->redirectAway($this->oauth->answer($req['redirect_uri'], ['error' => 'login_required', 'state' => $req['state']]));
            }
            SignInResume::remember($this->request->uri()->path() . '?' . $this->request->uri()->query());
            $this->flash->set('info', $this->t->t('oauth.consent.sign_in_first', ['app' => $client['name']]));
            $this->redirectAway($this->urlGen->toPage($this->t->t('WORDING_LOGIN')));
        }

        $uid = $this->session->userId();
        $askAgain = array_intersect(['consent', 'login', 'select_account'], $req['prompt']) !== [];
        if (!$askAgain && $this->oauth->alreadyAllowed($client, $uid, $req['redirect_uri'], $req['scope'])) {
            $code = $this->oauth->issueCode($client['client_id'], $uid, $req['redirect_uri'], $req['scope'],
                $req['code_challenge'], $req['nonce'])->drainTo($this->collector);
            $this->redirectAway($this->oauth->answer($req['redirect_uri'], $code->isOk()
                ? ['code' => $code->unwrap(), 'state' => $req['state']]
                : ['error' => 'server_error', 'state' => $req['state']]));
        }
        if ($silent) {
            $this->redirectAway($this->oauth->answer($req['redirect_uri'], ['error' => 'consent_required', 'state' => $req['state']]));
        }

        $mailbox  = $this->oauth->mailboxOf($uid);
        $address  = $mailbox === null ? '' : $mailbox . '@' . $this->oauth->config()->mailDomain();
        $wantMail = OAuthScopes::has($req['scope'], OAuthScopes::MAIL);

        $id = bin2hex(random_bytes(12));
        $pending = is_array($_SESSION[self::PENDING] ?? null) ? $_SESSION[self::PENDING] : [];
        $pending = array_slice($pending, -4, null, true); // a handful at most
        $pending[$id] = [
            'client_id'      => $client['client_id'],
            'name'           => $client['name'],
            'redirect_uri'   => $req['redirect_uri'],
            'scope'          => $req['scope'],
            'state'          => $req['state'],
            'code_challenge' => $req['code_challenge'],
            'nonce'          => $req['nonce'],
            'user'           => $uid,
            'at'             => time(),
        ];
        $_SESSION[self::PENDING] = $pending;

        $scopes = [];
        foreach (OAuthScopes::shown($req['scope']) as $s) {
            $scopes[] = [
                'text'      => $this->t->t('oauth.scope.' . $s, ['address' => $address !== '' ? $address : '—']),
                'sensitive' => OAuthScopes::isSensitive($s),
            ];
        }
        $this->ctx->set('consent', [[
            'app'          => $client['name'],
            'client_id'    => $client['client_id'],
            'heading'      => $this->t->t('oauth.consent.heading', ['app' => $client['name']]),
            'made_by'      => $this->madeBy($client),
            'verified'     => $client['verified'],
            'unverified'   => $this->t->t('oauth.consent.unverified'),
            'homepage'     => $client['homepage'],
            'has_homepage' => $client['homepage'] !== '',
            'scopes'       => $scopes,
            'asks'         => $this->t->t('oauth.consent.asks', ['app' => $client['name']]),
            'can_allow'    => !$wantMail || $mailbox !== null,
            'no_mailbox'   => $this->t->t('oauth.consent.no_mailbox'),
            'goes_to'      => $this->t->t('oauth.consent.goes_to', ['where' => self::destination($req['redirect_uri'])]),
            'signed_in_as' => $this->t->t('oauth.consent.signed_in_as', ['user' => $this->session->username()]),
            'pending_id'   => $id,
        ]]);
        $this->ctx->set('form_action', $selfUrl);
        $this->ctx->set('prg_id',      $this->prg->createId($selfUrl));
        $this->ctx->set('csrf_token',  $this->csrf->generate(self::FORM));
        return $this->ok();
    }

    /**
     * A request that can't be answered: said here, in words. When the app may
     * be told (its redirect URI checked out), a link hands it the error.
     *
     * @param array{ok:false, error:string, description:string, redirect:bool, redirect_uri:string, state:string, client:?Client} $req
     * @return Result<mixed>
     */
    private function refuse(array $req): Result
    {
        $app  = $req['client']['name'] ?? '';
        $hint = match (true) {
            str_contains($req['description'], 'PKCE')          => 'oauth.hint.pkce',
            $req['error'] === 'invalid_scope'                  => 'oauth.hint.scope',
            $req['error'] === 'invalid_client'                 => 'oauth.hint.client',
            str_contains($req['description'], 'redirect_uri')  => 'oauth.hint.redirect',
            default                                            => '',
        };
        $back = $req['redirect']
            ? $this->oauth->answer($req['redirect_uri'], [
                'error' => $req['error'], 'error_description' => $req['description'], 'state' => $req['state'],
              ])
            : '';
        if (!$req['redirect']) {
            http_response_code(400);
        }
        $this->ctx->set('oauth_error', [[
            'message' => $this->t->t('oauth.consent.bad_request', ['why' => $req['description']]),
            'hint'    => $hint === '' ? '' : $this->t->t($hint, ['app' => $app !== '' ? $app : $this->t->t('oauth.the_app')]),
            'back'    => $back,
            'back_label' => $this->t->t('oauth.consent.tell_app', ['app' => $app !== '' ? $app : $this->t->t('oauth.the_app')]),
        ]]);
        return $this->ok();
    }

    /** @param Client $client */
    private function madeBy(array $client): string
    {
        return match (true) {
            $client['verified']           => $this->t->t('oauth.consent.by_site'),
            $client['origin'] === 'member' => $this->t->t('oauth.consent.by_member', ['user' => $client['owner_name']]),
            $client['origin'] === 'dynamic' => $this->t->t('oauth.consent.by_itself'),
            default                        => $this->t->t('oauth.consent.by_admin'),
        };
    }

    private function redirectAway(string $url): never
    {
        Response::redirect($url)->send()->drainTo($this->collector);
        exit;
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
            return ['url' => $this->oauth->answer($s('redirect_uri'), ['error' => 'access_denied', 'state' => $state]),
                    'app' => $s('name'), 'allowed' => false];
        }
        $challenge = is_string($req['code_challenge'] ?? null) ? $req['code_challenge'] : null;
        $nonce     = is_string($req['nonce'] ?? null) ? $req['nonce'] : null;
        $code = $this->oauth->issueCode($s('client_id'), $s('user'), $s('redirect_uri'), $s('scope'), $challenge, $nonce)
            ->drainTo($this->collector);
        if (!$code->isOk()) {
            return ['url' => $this->oauth->answer($s('redirect_uri'), ['error' => 'server_error', 'state' => $state]),
                    'app' => $s('name'), 'allowed' => false];
        }
        return ['url' => $this->oauth->answer($s('redirect_uri'), ['code' => $code->unwrap(), 'state' => $state]),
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
        if (!is_array($p) || !isset($p['scheme'])) {
            return $uri;
        }
        if (!isset($p['host'])) {
            return $p['scheme'] . ':'; // a private-use scheme: an app on this device
        }
        return $p['scheme'] . '://' . $p['host'] . (isset($p['port']) ? ':' . $p['port'] : '');
    }

    private function labels(): void
    {
        foreach ([
            'lbl_allow'        => 'oauth.consent.allow',
            'lbl_deny'         => 'oauth.consent.deny',
            'lbl_heading'      => 'oauth.consent.title',
            'lbl_revoke_later' => 'oauth.consent.revoke_later',
            'lbl_homepage'     => 'oauth.consent.homepage',
        ] as $k => $key) {
            $this->ctx->set($k, $this->t->t($key));
        }
        $this->ctx->set('apps_url', $this->urlGen->toPage($this->t->t('WORDING_MAIL_APPS')));
    }
}
