<?php
declare(strict_types=1);

namespace AstrX\User\Controller;

use AstrX\User\Ban\BanlistRepository;
use AstrX\User\Ban\SiteBans;
use AstrX\User\LoginNotifier;
use AstrX\Captcha\CaptchaService;
use AstrX\Csrf\CsrfHandler;
use AstrX\Http\Request;
use AstrX\Http\Response;
use AstrX\I18n\Translator;
use AstrX\Result\DiagnosticsCollector;
use AstrX\Result\Result;
use AstrX\Routing\UrlGenerator;
use AstrX\Session\PrgHandler;
use AstrX\Template\TemplateVars;
use AstrX\User\UserService;
use AstrX\User\UserSession;
use AstrX\User\Zkp\ZkpService;
use AstrX\Kernel\AbstractController;

/**
 * Login form controller.
 *
 * GET  — generate CSRF, check if captcha needed, render form.
 * POST — ContentManager intercepts, stores data in PRG, redirects back.
 * GET with ?_prg=token — pull PRG data, verify CSRF + captcha, attempt login.
 */
final class LoginController extends AbstractController
{
    private const FORM = 'login';

    public function __construct(
        DiagnosticsCollector                   $collector,
        private readonly TemplateVars $ctx,
        private readonly Request               $request,
        private readonly UserSession           $session,
        private readonly UserService           $userService,
        private readonly CaptchaService        $captchaService,
        private readonly CsrfHandler           $csrf,
        private readonly PrgHandler            $prg,
        private readonly UrlGenerator          $urlGen,
        private readonly Translator            $t,
        private readonly LoginNotifier         $logins,
        private readonly ZkpService            $zkp,
        private readonly SiteBans              $bans,
    ) {
        parent::__construct($collector);
    }

    /** @return Result<mixed> */
    public function handle(): Result
    {
        // Already logged in → redirect to home
        if ($this->session->isLoggedIn()) {
            Response::redirect($this->urlGen->toPage($this->t->t('WORDING_USER_HOME')))
                ->send()->drainTo($this->collector);
            exit;
        }

        $prgToken = $this->request->query()->get($this->prg->tokenQueryKey());

        if (is_string($prgToken) && $prgToken !== '') {
            return $this->processSubmission($prgToken);
        }

        return $this->renderForm();
    }

    // -------------------------------------------------------------------------

    /** @return Result<mixed> */
    private function processSubmission(string $prgToken): Result
    {
        $posted = $this->prg->pull($prgToken) ?? [];

        $username   = is_string($posted['username']   ?? null) ? (string) $posted['username']   : '';
        $password   = is_string($posted['password']   ?? null) ? (string) $posted['password']   : '';
        $rememberMe = self::mBool($posted, 'remember_me');
        $csrfToken  = is_string($posted['_csrf']      ?? null) ? (string) $posted['_csrf']      : '';
        $captchaId  = is_string($posted['captcha_id'] ?? null) ? (string) $posted['captcha_id'] : '';
        $captchaText= is_string($posted['captcha_text']?? null) ? (string) $posted['captcha_text'] : '';

        // CSRF check
        $csrfResult = $this->csrf->verify(self::FORM, $csrfToken);
        if (!$csrfResult->isOk()) {
            $csrfResult->drainTo($this->collector);
            return $this->renderForm($username);
        }

        // A banned address may not log in at all.
        $ip = $this->request->ip();
        if ($this->bans->report($this->bans->forAddress($ip), $this->collector)) {
            return $this->renderForm($username);
        }

        // Captcha check (before login attempt). Driven by a per-session failure
        // counter rather than a DB lookup on the username, so the captcha
        // requirement is identical whether or not the account exists — closing
        // the enumeration oracle that shouldShowCaptcha('login', $username) had
        // (real users showed a captcha after N fails, unknown ones never did).
        $showCaptchaResult = $this->userService->shouldShowLoginCaptcha($this->loginFailCount());
        $showCaptcha = $showCaptchaResult->isOk() && (bool) $showCaptchaResult->unwrap();

        if ($showCaptcha) {
            $captchaResult = $this->captchaService->verify($captchaId, $captchaText);
            if (!$captchaResult->isOk()) {
                $captchaResult->drainTo($this->collector);
                return $this->renderForm($username, true);
            }
        }

        // Login
        // A filled-in proof box means "log in with a key"; otherwise, the password.
        $zkpProof = trim(self::mStr($posted, 'zkp_proof', ''));
        $keyLogin = $zkpProof !== '';
        if ($keyLogin) {
            $proof = $this->zkp->verify('login', $username, $zkpProof);
            $loginResult = $proof->isOk()
                ? $this->userService->loginWithPublicKey($username, $proof->unwrap(), $rememberMe)
                : Result::err(null, $proof->diagnostics());
        } else {
            $loginResult = $this->userService->login($username, $password, $rememberMe);
        }
        if (!$loginResult->isOk()) {
            $loginResult->drainTo($this->collector);
            // Escalation: an address that keeps failing is banned for a while
            // (route failed_login; a shared address such as Tor's is exempt).
            $this->bans->report($this->bans->offence(BanlistRepository::ROUTE_FAILED_LOGIN, $ip), $this->collector);
            // Count EVERY failed attempt (independent of whether the username
            // exists), then decide whether a captcha is now required.
            $failCount = $this->bumpLoginFailCount();
            $showAfterResult = $this->userService->shouldShowLoginCaptcha($failCount);
            $showAfter = $showAfterResult->isOk() && (bool) $showAfterResult->unwrap();
            return $this->renderForm($username, $showAfter);
        }

        // Success — clear the failure counter so the next visitor to this
        // session starts clean.
        $this->resetLoginFailCount();

        /** @var array{id:string,username:string,display_name:string,type:int,verified:bool|int,avatar:bool|int,mailbox?:string,password?:string} $userData */
        $userData = $loginResult->unwrap();
        if ($keyLogin) { $this->session->forgetSecrets(); }

        // ── Second factor gate ────────────────────────────────────────────────
        // Password verified. If this account has TOTP on, DO NOT grant the session
        // yet — the session only becomes authenticated at session->login(), which
        // we defer to the /login-2fa challenge. Remember-me (a session-lifetime
        // cookie set inside userService->login) is harmless meanwhile: it just
        // extends an as-yet-UNauthenticated session. API-key logins never reach
        // here, so they are unaffected.
        $uid = is_scalar($userData['id'] ?? null) ? (string) $userData['id'] : '';
        // The right credentials, but a banned account: no session.
        if ($this->bans->report($this->bans->forUser($uid), $this->collector)) {
            $this->session->forgetSecrets();
            return $this->renderForm($username);
        }
        $factor = $this->userService->isTotpEnabled($uid)->drainTo($this->collector);
        if (!$factor->isOk()) {
            unset($_SESSION['astrx_pending_2fa'], $_SESSION['astrx_pending_2fa_data'], $_SESSION['astrx_pending_2fa_ts']);
            $this->session->forgetSecrets();
            return $this->renderForm($username);
        }
        if ($factor->unwrap()) {
            unset($userData['password']); // never stash the hash in the session
            if (!$keyLogin) { $this->logins->passwordAccepted($password, secondFactorPending: true); }
            $_SESSION['astrx_pending_2fa']      = $uid;
            $_SESSION['astrx_pending_2fa_data'] = $userData;
            $_SESSION['astrx_pending_2fa_ts']   = time();
            Response::redirect($this->urlGen->toPage($this->t->t('WORDING_TWOFA')))
                ->send()->drainTo($this->collector);
            exit;
        }

        $this->session->login($userData);
        // Modules that need the password (webmail, for a local IMAP server)
        // keep what they need — in the AES-encrypted session.
        if (!$keyLogin) { $this->logins->passwordAccepted($password, secondFactorPending: false); }

        Response::redirect($this->urlGen->toPage($this->t->t('WORDING_USER_HOME')))
            ->send()->drainTo($this->collector);
        exit;
    }

    /** @return Result<mixed> */
    private function renderForm(string $usernameValue = '', bool $showCaptcha = false): Result
    {
        $this->zkp->present($this->ctx, $this->t, 'login', $this->urlGen->toPage($this->t->t('WORDING_ZKP_CLIENT')));
        $csrfToken    = $this->csrf->generate(self::FORM);
        $pageUrl      = $this->urlGen->toPage($this->t->t('WORDING_LOGIN'));
        $prgId        = $this->prg->createId($pageUrl);

        // Captcha for initial render (ALWAYS policy or passed explicitly).
        // Driven by the session failure counter, independent of the username.
        if (!$showCaptcha) {
            $captchaResult = $this->userService->shouldShowLoginCaptcha($this->loginFailCount());
            $showCaptcha = $captchaResult->isOk() && (bool) $captchaResult->unwrap();
        }

        $captchaId  = '';
        $captchaB64 = '';
        if ($showCaptcha) {
            $gen = $this->captchaService->generateFor(self::FORM);
            $gen->drainTo($this->collector);
            if ($gen->isOk()) {
                $captchaId  = $gen->unwrap()['id'];
                $captchaB64 = $gen->unwrap()['image_b64'];
            }
        }

        // The form posts back to the page's generated URL, which carries the
        // session id when the site runs without cookies. A form with no action
        // posts to the address bar instead: opened from a bookmark, that address
        // has no session id, the POST starts a new session, and the form's CSRF
        // token (stored in the old one) no longer matches.
        $this->ctx->set('form_action',       $pageUrl);
        $this->ctx->set('prg_id',            $prgId);
        $this->ctx->set('csrf_token',         $csrfToken);
        $this->ctx->set('username_value',     $usernameValue);
        $this->ctx->set('show_captcha',       $showCaptcha);
        $this->ctx->set('captcha_id',         $captchaId);
        $this->ctx->set('captcha_image',      $captchaB64);
        // Iframe URL for reload-without-page-refresh captcha.
        // Templates may use {{captcha_frame_url}} inside <iframe src=...>.
        // Iframe-reloadable captcha. Two paired keys:
        //   captcha_frame_url  — the iframe src (empty when no captcha needed)
        //   has_captcha_frame  — boolean used by the partial's section guard.
        // The partial CAN'T guard on captcha_frame_url directly because Mustache
        // changes the current context inside `{{#string_var}}...{{/string_var}}`,
        // making nested `{{captcha_frame_url}}` lookups ambiguous and emitting
        // empty in this implementation. The boolean dodge keeps the lookup at
        // the parent context where the URL actually lives.
        $captchaFrameUrl = $captchaId !== ''
            ? $this->urlGen->toPage($this->t->t('WORDING_CAPTCHA_FRAME'), ['cid' => $captchaId])
            : '';
        $this->ctx->set('captcha_frame_url', $captchaFrameUrl);
        // Reload button (iframe) is opt-in; off = a plain single-image captcha.
        $this->ctx->set('has_captcha_frame', $captchaFrameUrl !== '' && $this->captchaService->reloadEnabled());
        // Label used by the parent-side reload link (external to the iframe
        // so it can't be clipped by overflow:hidden — fix113).
        // Captcha translation domain holds 'captcha.reload'. Without
        // this loadDomain call, t() emits a Missing-translation diagnostic
        // (the fallback still displays correctly, just noise in logs).
        $this->t->load('Captcha');
        $this->ctx->set('captcha_reload_label', $this->t->t('captcha.reload', fallback: 'New captcha'));
        $this->ctx->set('register_url',       $this->urlGen->toPage($this->t->t('WORDING_REGISTER')));
        $this->ctx->set('recover_url',        $this->urlGen->toPage($this->t->t('WORDING_RECOVER')));
        $this->ctx->set('show_recover',       $this->userService->requireRecoveryEmail());

        $this->setI18n();

        return $this->ok();
    }

    // ── Login failure counter (session) ─────────────────────────────────────
    // Kept in the session, not the database, so it says nothing about whether the
    // username exists. (The `login_attempts` column is separate; UserService uses
    // it for the brute-force lockout.)
    //
    // It doesn't decide whether the login captcha appears, and mustn't: the
    // visitor owns the session, so an attacker who drops the cookie always counts
    // 0. UserService::shouldShowLoginCaptcha() only uses it to honour an explicit
    // "never" policy. The counter stays as an honest signal for real users and a
    // hook for proof-of-work later.

    private function loginFailCount(): int
    {
        $v = $_SESSION['astrx_login_fail'] ?? 0;
        return is_int($v) ? $v : (is_numeric($v) ? (int) $v : 0);
    }

    private function bumpLoginFailCount(): int
    {
        $n = $this->loginFailCount() + 1;
        $_SESSION['astrx_login_fail'] = $n;
        return $n;
    }

    private function resetLoginFailCount(): void
    {
        $_SESSION['astrx_login_fail'] = 0;
    }

    private function setI18n(): void
    {
        $this->ctx->set('login_heading',      $this->t->t('user.login.heading'));
        $this->ctx->set('login_username',     $this->t->t('user.field.username'));
        $this->ctx->set('login_password',     $this->t->t('user.field.password'));
        $this->ctx->set('login_remember_me',  $this->t->t('user.login.remember_me'));
        $this->ctx->set('login_submit',       $this->t->t('user.login.submit'));
        $this->ctx->set('login_lost_password',$this->t->t('user.login.lost_password'));
        $this->ctx->set('login_need_account', $this->t->t('user.login.need_account'));
        $this->ctx->set('login_register',     $this->t->t('user.login.register'));
        $this->ctx->set('captcha_label',      $this->t->t('user.captcha.label'));
    }
}
