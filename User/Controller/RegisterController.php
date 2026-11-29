<?php
declare(strict_types=1);

namespace AstrX\User\Controller;

use AstrX\Captcha\CaptchaService;
use AstrX\User\EmailService;
use AstrX\Csrf\CsrfHandler;
use AstrX\Http\Request;
use AstrX\Http\Response;
use AstrX\I18n\Translator;
use AstrX\Result\DiagnosticsCollector;
use AstrX\Result\Result;
use AstrX\Routing\UrlGenerator;
use AstrX\Session\FlashBag;
use AstrX\Session\PrgHandler;
use AstrX\Template\TemplateVars;
use AstrX\Config\Config;
use AstrX\Invite\InviteRepository;
use AstrX\Invite\InviteService;
use AstrX\User\UserService;
use AstrX\User\UserSession;
use AstrX\User\Zkp\ZkpService;
use AstrX\Kernel\AbstractController;
use AstrX\User\Ban\SiteBans;

/**
 * Registration form controller. After the account is created it mails the
 * verification link (when UserService.send_verification_email is on).
 */
final class RegisterController extends AbstractController
{
    private const FORM = 'register';

    /** Asked once per request (see mailboxIsUsername()), so the submission
     *  and the form it re-renders always agree. */
    private ?bool $mailboxIsUsername = null;

    public function __construct(
        DiagnosticsCollector                   $collector,
        private readonly TemplateVars $ctx,
        private readonly Request               $request,
        private readonly UserSession           $session,
        private readonly UserService           $userService,
        private readonly CaptchaService        $captchaService,
        private readonly CsrfHandler           $csrf,
        private readonly PrgHandler            $prg,
        private readonly FlashBag              $flash,
        private readonly UrlGenerator          $urlGen,
        private readonly Translator            $t,
        private readonly Config                $config,
        private readonly EmailService          $emailService,
        private readonly InviteService         $inviteService,
        private readonly InviteRepository      $inviteRepo,
        private readonly ZkpService            $zkp,
        private readonly SiteBans              $bans,
    ) {
        parent::__construct($collector);
    }

    /**
     * Whether a new account's mailbox is its username (UserService
     * .mailbox_is_username, Admin > Users; the webmail reads the same setting).
     * The form asks for a separate mailbox only when it is off.
     */
    private function mailboxIsUsername(): bool
    {
        return $this->mailboxIsUsername ??= $this->userService->mailboxIsUsername();
    }

    /** @return Result<mixed> */
    public function handle(): Result
    {
        if ($this->session->isLoggedIn()) {
            Response::redirect($this->urlGen->toPage($this->t->t('WORDING_USER_HOME')))
                ->send()->drainTo($this->collector);
            exit;
        }

        $prgToken = $this->request->query()->get($this->prg->tokenQueryKey());
        if (is_string($prgToken) && $prgToken !== '') {
            return $this->processSubmission($prgToken);
        }

        // An invitation link (…/register?invite=CODE) fills the code in.
        return $this->renderForm(inviteCode: InviteService::cleanCode(self::queryStr($this->request, 'invite')));
    }

    // -------------------------------------------------------------------------

    /** @return Result<mixed> */
    private function processSubmission(string $prgToken): Result
    {
        $posted = $this->prg->pull($prgToken) ?? [];

        $username    = self::mStr($posted, 'username', '');
        $password    = self::mStr($posted, 'password', '');
        $repeat      = self::mStr($posted, 'repeat', '');
        $mailbox     = $this->mailboxIsUsername()
            ? $username
            : self::mStr($posted, 'mailbox', '');
        $email       = $this->userService->requireRecoveryEmail() ? self::mStr($posted, 'email', '') : '';
        $displayName = self::mStr($posted, 'display_name', '');
        $month       = is_numeric($posted['month'] ?? null) ? (int) $posted['month'] : null;
        $day         = is_numeric($posted['day']   ?? null) ? (int) $posted['day']   : null;
        $year        = is_numeric($posted['year']  ?? null) ? (int) $posted['year']  : null;
        $csrfToken   = self::mStr($posted, '_csrf', '');
        $captchaId   = self::mStr($posted, 'captcha_id', '');
        $captchaText = self::mStr($posted, 'captcha_text', '');
        $inviteCode  = trim(self::mStr($posted, 'invite_code', ''));
        $termsChecked     = self::mBool($posted, 'terms_accepted');
        $dataUsageChecked = self::mBool($posted, 'data_usage_accepted');

        $csrfResult = $this->csrf->verify(self::FORM, $csrfToken);
        if (!$csrfResult->isOk()) {
            $csrfResult->drainTo($this->collector);
            return $this->renderForm($username, $mailbox, $email, $displayName, $inviteCode);
        }

        // A banned address, or a banned recovery email address, may not sign up.
        if ($this->bans->report($this->bans->find(ip: $this->request->ip(), email: $email), $this->collector)) {
            return $this->renderForm($username, $mailbox, $email, $displayName, $inviteCode);
        }

        // Invite-only gate. Validate (read-only) BEFORE the one-shot captcha and
        // before creating the account: a missing/invalid/used code fails here
        // with no account created and without burning the captcha. This is only a
        // UX early-out — the code is ATOMICALLY claimed just before register
        // (below), which is the real enforcement point.
        $requireInvite = $this->inviteService->requireInvite();
        // With open sign-up a code is optional, and records who invited whom
        // when given; it is checked and spent exactly like a required one.
        $useInvite = $requireInvite || ($inviteCode !== '' && $this->inviteService->optionalInvite());
        if ($useInvite) {
            if ($inviteCode === '') {
                $this->flash->set('error', $this->t->t('user.register.invite_required'));
                return $this->renderForm($username, $mailbox, $email, $displayName, $inviteCode);
            }
            $validResult = $this->inviteRepo->isValid($inviteCode)->drainTo($this->collector);
            if (!$validResult->isOk() || $validResult->unwrap() !== true) {
                $this->flash->set('error', $this->t->t('user.register.invite_invalid'));
                return $this->renderForm($username, $mailbox, $email, $displayName, $inviteCode);
            }
        }

        // Captcha check moved BEFORE consent — captchas are one-shot
        // (deleted on verify), so a consent failure must not consume the
        // captcha and leave the user stuck with "already used" on retry.
        $captchaSubmitted = $captchaId !== '';
        $captchaResult    = $this->userService->shouldShowCaptcha(self::FORM);
        $policyRequires   = $captchaResult->isOk() && (bool) $captchaResult->unwrap();
        if ($captchaSubmitted || $policyRequires) {
            $verifyResult = $this->captchaService->verify($captchaId, $captchaText);
            if (!$verifyResult->isOk()) {
                $verifyResult->drainTo($this->collector);
                return $this->renderForm($username, $mailbox, $email, $displayName, $inviteCode);
            }
        }

        // Validate consent checkboxes if they are required.
        if ($this->config->getConfigBool('RegisterConsent', 'require_terms', false)
            && !$termsChecked) {
            $this->flash->set('error', $this->t->t('user.register.terms_required'));
            return $this->renderForm($username, $mailbox, $email, $displayName, $inviteCode);
        }
        if ($this->config->getConfigBool('RegisterConsent', 'require_data_usage', false)
            && !$dataUsageChecked) {
            $this->flash->set('error', $this->t->t('user.register.data_usage_required'));
            return $this->renderForm($username, $mailbox, $email, $displayName, $inviteCode);
        }

        // A filled-in proof box means "sign up with a key". The proof is checked
        // inside register(), after every other field, so a typo elsewhere doesn't
        // spend it; a refused invite or failed check gives the invite back below.
        $zkpProof = trim(self::mStr($posted, 'zkp_proof', ''));
        $verifiedPublicKey = $zkpProof === '' ? null
            : fn(): Result => $this->zkp->verify('register', $username, $zkpProof);

        // Invite-only: CLAIM the code atomically right before creating the
        // account — the SINGLE enforcement point. Only one concurrent sign-up can
        // win the flip (UPDATE … WHERE used_at IS NULL), so a valid code yields
        // exactly one account even under a race. (Fixes an R8 TOCTOU where the
        // post-register consume()'s result was discarded, so N concurrent requests
        // could all pass the read-only pre-check and share one code.)
        if ($useInvite && $inviteCode !== '') {
            $claim = $this->inviteRepo->claim($inviteCode)->drainTo($this->collector);
            if (!$claim->isOk() || $claim->unwrap() !== true) {
                $this->flash->set('error', $this->t->t('user.register.invite_invalid'));
                return $this->renderForm($username, $mailbox, $email, $displayName, $inviteCode);
            }
        }

        // --- Email verification ---
        //
        //   (a) A verification email will be sent: the user gave an address AND
        //       the admin enabled send_verification_email. The account starts
        //       unverified and is verified when the link is followed.
        //   (b) No email will be sent (no address, or verification switched
        //       off): the account starts verified. Otherwise it would be created
        //       in a state the user can never leave and, with
        //       allow_login_non_verified_users=false, never log in from.
        //
        // The state goes into the account's first row (see UserRepository::
        // create). If the EMAIL SEND fails, the account stays created and a
        // diagnostic says so; the user can ask for another email, or an admin
        // can resend it or mark them verified.
        $emailWillBeSent = $email !== ''
            && $this->userService->sendVerificationEmail();

        $registerResult = $this->userService->register(
            $username, $password, $repeat,
            $mailbox !== '' ? $mailbox : null, $email !== '' ? $email : null, $displayName !== '' ? $displayName : null,
            $month, $day, $year,
            $verifiedPublicKey,
            verified: !$emailWillBeSent,
        );

        if (!$registerResult->isOk()) {
            $registerResult->drainTo($this->collector);
            // Give the claimed code back so a transient register failure doesn't
            // burn it (release only un-claims a still-unattributed code).
            if ($useInvite && $inviteCode !== '') {
                $this->inviteRepo->release($inviteCode)->drainTo($this->collector);
            }
            return $this->renderForm($username, $mailbox, $email, $displayName, $inviteCode);
        }
        $newHexId = $registerResult->unwrap();

        // Record which user the claimed code went to.
        if ($useInvite && $inviteCode !== '') {
            $this->inviteRepo->attributeTo($inviteCode, $newHexId)->drainTo($this->collector);
        }

        $emailSent = false;

        if ($emailWillBeSent) {
            $tokenResult = $this->userService->generateToken(
                $newHexId,
                \AstrX\User\UserService::TOKEN_EMAIL_VERIFY,
            );
            $tokenResult->drainTo($this->collector);

            if ($tokenResult->isOk()) {
                /** @var array{token:string,user_id:string,expires_at:int} $tok */
                $tok = $tokenResult->unwrap();
                $sendResult = $this->emailService->sendVerificationEmail(
                    toAddress: $email,
                    toName:    $displayName !== '' ? $displayName : $username,
                    username:  $username,
                    token:     $tok['token'],
                    userHexId: $newHexId,
                );
                $sendResult->drainTo($this->collector);
                $emailSent = $sendResult->isOk();
                // The account remains created whatever the send result.
            }
        }

        // Say what happens next. "You can now log in" was shown even when the
        // verification email never left and the site refuses unverified logins,
        // which left the new user locked out without a word.
        $canLogIn = $this->userService->allowLoginNonVerifiedUsers();
        if (!$emailWillBeSent) {
            $this->flash->set('success', $this->t->t('user.register.success'));
        } elseif ($emailSent) {
            $this->flash->set('success', $this->t->t($canLogIn ? 'user.register.success_verify' : 'user.register.success_verify_first'));
        } else {
            $this->flash->set('warning', $this->t->t($canLogIn ? 'user.register.unsent' : 'user.register.unsent_locked'));
        }

        // Redirect to login with success message via PRG
        Response::redirect($this->urlGen->toPage($this->t->t('WORDING_LOGIN')))
            ->send()->drainTo($this->collector);
        exit;
    }

    /** @return Result<mixed> */
    private function renderForm(
        string $username    = '',
        string $mailbox     = '',
        string $email       = '',
        string $displayName = '',
        string $inviteCode  = '',
    ): Result {
        if (!$this->userService->allowRegister()) {
            $this->ctx->set('registrations_closed', true);
            $this->setI18n();
            return $this->ok();
        }

        $this->zkp->present($this->ctx, $this->t, 'register', $this->urlGen->toPage($this->t->t('WORDING_ZKP_CLIENT')), $username);
        $csrfToken = $this->csrf->generate(self::FORM);
        $pageUrl   = $this->urlGen->toPage($this->t->t('WORDING_REGISTER'));
        $prgId     = $this->prg->createId($pageUrl);

        $captchaResult = $this->userService->shouldShowCaptcha(self::FORM);
        $showCaptcha   = $captchaResult->isOk() && (bool) $captchaResult->unwrap();

        $captchaId = ''; $captchaB64 = '';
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
        $this->ctx->set('username_value',     $username);
        $this->ctx->set('mailbox_value',      $mailbox);
        $this->ctx->set('email_value',        $email);
        $this->ctx->set('display_name_value', $displayName);
        $this->ctx->set('show_captcha',       $showCaptcha);
        $this->ctx->set('captcha_id',         $captchaId);
        // Iframe-reloadable captcha — see LoginController for the rationale.
        $captchaFrameUrl = $captchaId !== ''
            ? $this->urlGen->toPage($this->t->t('WORDING_CAPTCHA_FRAME'), ['cid' => $captchaId])
            : '';
        $this->ctx->set('captcha_frame_url', $captchaFrameUrl);
        // Reload button (iframe) is opt-in; off = a plain single-image captcha.
        $this->ctx->set('has_captcha_frame', $captchaFrameUrl !== '' && $this->captchaService->reloadEnabled());
        // Captcha translation domain holds 'captcha.reload'. Without
        // this loadDomain call, t() emits a Missing-translation diagnostic
        // (the fallback still displays correctly, just noise in logs).
        $this->t->load('Captcha');
        $this->ctx->set('captcha_reload_label', $this->t->t('captcha.reload', fallback: 'New captcha'));
        $this->ctx->set('captcha_image',      $captchaB64);
        // Invite-only registration: show the code field when the gate is on.
        // Open sign-up shows it too (optional), unless the admin switched that off.
        $this->ctx->set('show_invite',        $this->inviteService->requireInvite() || $this->inviteService->optionalInvite());
        $this->ctx->set('invite_code_value',  $inviteCode);
        $this->ctx->set('show_mailbox', $this->userService->requireEmail() && !$this->mailboxIsUsername());
        $this->ctx->set('show_email',         $this->userService->requireRecoveryEmail());
        $this->ctx->set('show_display_name',  $this->userService->requireDisplayName());
        $this->ctx->set('show_birth_date',    $this->userService->requireBirthDate());
        $this->ctx->set('registrations_closed', false);
        $this->ctx->set('login_url',          $this->urlGen->toPage($this->t->t('WORDING_LOGIN')));

        // Consent checkboxes
        $showTerms     = $this->config->getConfigBool('RegisterConsent', 'require_terms',      false);
        $showDataUsage = $this->config->getConfigBool('RegisterConsent', 'require_data_usage', false);
        $termsUrl      = $this->config->getConfigString('RegisterConsent', 'terms_url',        '');
        $dataUsageUrl  = $this->config->getConfigString('RegisterConsent', 'data_usage_url',   '');
        $this->ctx->set('show_terms',         $showTerms);
        $this->ctx->set('show_data_usage',    $showDataUsage);
        $this->ctx->set('terms_url',          $termsUrl);
        $this->ctx->set('data_usage_url',     $dataUsageUrl);

        $this->setI18n();
        return $this->ok();
    }

    private function setI18n(): void
    {
        $this->ctx->set('reg_heading',      $this->t->t('user.register.heading'));
        $this->ctx->set('reg_description',  $this->t->t('user.register.description'));
        $this->ctx->set('reg_invite',       $this->t->t('user.field.invite_code'));
        $this->ctx->set('reg_invite_hint',  $this->t->t($this->inviteService->requireInvite()
            ? 'user.field.invite_code_hint' : 'user.field.invite_code_optional_hint'));
        $this->ctx->set('reg_username',     $this->t->t('user.field.username'));
        $this->ctx->set('reg_password',     $this->t->t('user.field.password'));
        $this->ctx->set('reg_repeat',       $this->t->t('user.field.repeat'));
        $this->ctx->set('reg_mailbox',      $this->t->t('user.field.mailbox'));
        $this->ctx->set('reg_mailbox_hint', $this->t->t('user.field.mailbox_hint'));
        $this->ctx->set('reg_email',        $this->t->t('user.field.email'));
        $this->ctx->set('reg_display_name', $this->t->t('user.field.display_name'));
        $this->ctx->set('reg_birth_date',   $this->t->t('user.field.birth_date'));
        $this->ctx->set('reg_submit',       $this->t->t('user.register.submit'));
        $this->ctx->set('reg_back',         $this->t->t('user.register.back_to_login'));
        $this->ctx->set('reg_closed_msg',     $this->t->t('user.register.closed'));
        $this->ctx->set('captcha_label',      $this->t->t('user.captcha.label'));
        $this->ctx->set('reg_terms_label',    $this->t->t('user.register.terms_label'));
        $this->ctx->set('reg_data_usage_label', $this->t->t('user.register.data_usage_label'));
    }
}
