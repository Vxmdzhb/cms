<?php
declare(strict_types=1);

namespace AstrX\OAuth\Controller;

use AstrX\Csrf\CsrfHandler;
use AstrX\Http\Request;
use AstrX\Http\Response;
use AstrX\I18n\Translator;
use AstrX\Kernel\AbstractController;
use AstrX\OAuth\OAuthService;
use AstrX\Page\SiteAddress;
use AstrX\Result\DiagnosticsCollector;
use AstrX\Result\Result;
use AstrX\Routing\UrlGenerator;
use AstrX\Session\FlashBag;
use AstrX\Session\PrgHandler;
use AstrX\Template\TemplateVars;
use AstrX\User\UserSession;

/**
 * A member's mail apps (/mail-apps): how to set one up to sign in through
 * the site (OAuth, so with a key-only account too), and the apps they have
 * let in, each with a Revoke button. No JavaScript, PRG + CSRF.
 */
final class MailAppsController extends AbstractController
{
    private const string FORM = 'mail_apps';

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
        private readonly SiteAddress   $site,
    ) {
        parent::__construct($collector);
    }

    /** @return Result<mixed> */
    public function handle(): Result
    {
        $this->t->load('OAuth');
        if (!$this->session->isLoggedIn()) {
            Response::redirect($this->urlGen->toPage($this->t->t('WORDING_LOGIN')))
                ->send()->drainTo($this->collector);
            exit;
        }
        $uid     = $this->session->userId();
        $selfUrl = $this->urlGen->toPage($this->t->t('WORDING_MAIL_APPS'));

        $prgToken = $this->request->query()->get($this->prg->tokenQueryKey());
        if (is_string($prgToken) && $prgToken !== '') {
            $posted = $this->prg->pull($prgToken) ?? [];
            if ($this->csrf->verify(self::FORM, self::mStr($posted, '_csrf', ''))->drainTo($this->collector)->isOk()
                && self::mStr($posted, 'action', '') === 'revoke') {
                $gone = $this->oauth->revokeForUser(self::mStr($posted, 'grant', ''), $uid);
                $this->flash->set($gone ? 'success' : 'error', $this->t->t($gone ? 'oauth.apps.revoked' : 'oauth.apps.revoke_failed'));
            }
            Response::redirect($selfUrl)->send()->drainTo($this->collector);
            exit;
        }

        $config  = $this->oauth->config();
        $mailbox = $this->oauth->mailboxOf($uid);
        $address = $mailbox === null ? '' : $mailbox . '@' . $config->mailDomain();
        $base    = $this->site->base();
        $url     = fn (string $page): string => $base . $this->urlGen->toPage($this->t->t($page), [], false);

        $apps = [];
        foreach ($this->oauth->grantsOf($uid) as $g) {
            $apps[] = [
                'grant'     => $g['grant_id'],
                'name'      => $g['client_name'],
                'since'     => $g['created_at'],
                'last_used' => $g['last_used_at'],
            ];
        }

        $this->ctx->set('has_mailbox', $mailbox !== null);
        $this->ctx->set('apps',        $apps);
        $this->ctx->set('has_apps',    $apps !== []);
        $this->ctx->set('setup', [
            ['label' => $this->t->t('oauth.apps.setup.username'),     'value' => $address],
            ['label' => $this->t->t('oauth.apps.setup.imap'),         'value' => $config->mailServer() . ':' . $config->imapPort() . ' (SSL/TLS)'],
            ['label' => $this->t->t('oauth.apps.setup.smtp'),         'value' => $config->mailServer() . ':' . $config->smtpPort() . ' (SSL/TLS)'],
            ['label' => $this->t->t('oauth.apps.setup.auth'),         'value' => 'OAuth2'],
            ['label' => $this->t->t('oauth.apps.setup.authorize'),    'value' => $url('WORDING_OAUTH_AUTHORIZE')],
            ['label' => $this->t->t('oauth.apps.setup.token'),        'value' => $url('WORDING_OAUTH_TOKEN')],
            ['label' => $this->t->t('oauth.apps.setup.client_id'),    'value' => 'thunderbird'],
            ['label' => $this->t->t('oauth.apps.setup.scope'),        'value' => OAuthService::SCOPE],
            ['label' => $this->t->t('oauth.apps.setup.metadata'),     'value' => $url('WORDING_OAUTH_METADATA')],
        ]);
        $this->ctx->set('form_action', $selfUrl);
        $this->ctx->set('prg_id',      $this->prg->createId($selfUrl));
        $this->ctx->set('csrf_token',  $this->csrf->generate(self::FORM));
        foreach ([
            'lbl_heading'      => 'oauth.apps.heading',
            'lbl_intro'        => 'oauth.apps.intro',
            'lbl_no_mailbox'   => 'oauth.apps.no_mailbox',
            'lbl_setup'        => 'oauth.apps.setup.heading',
            'lbl_setup_intro'  => 'oauth.apps.setup.intro',
            'lbl_setup_steps'  => 'oauth.apps.setup.steps',
            'lbl_tor'          => 'oauth.apps.setup.tor',
            'lbl_other_apps'   => 'oauth.apps.setup.other_apps',
            'lbl_connected'    => 'oauth.apps.connected',
            'lbl_none'         => 'oauth.apps.none',
            'lbl_app'          => 'oauth.apps.app',
            'lbl_since'        => 'oauth.apps.since',
            'lbl_last_used'    => 'oauth.apps.last_used',
            'lbl_revoke'       => 'oauth.apps.revoke',
        ] as $k => $key) {
            $this->ctx->set($k, $this->t->t($key));
        }
        return $this->ok();
    }
}
