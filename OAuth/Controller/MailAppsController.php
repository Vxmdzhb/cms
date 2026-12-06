<?php
declare(strict_types=1);

namespace AstrX\OAuth\Controller;

use AstrX\Csrf\CsrfHandler;
use AstrX\Http\Request;
use AstrX\Http\Response;
use AstrX\I18n\Translator;
use AstrX\Kernel\AbstractController;
use AstrX\OAuth\OAuthRepository;
use AstrX\OAuth\OAuthScopes;
use AstrX\OAuth\OAuthService;
use AstrX\OAuth\OAuthSettings;
use AstrX\Page\SiteAddress;
use AstrX\Result\DiagnosticsCollector;
use AstrX\Result\Result;
use AstrX\Routing\UrlGenerator;
use AstrX\Session\FlashBag;
use AstrX\Session\PrgHandler;
use AstrX\Template\TemplateVars;
use AstrX\User\UserSession;

/**
 * A member's apps (/apps, under the user area):
 *
 *   - the apps they let in — what each may do, since when, last used — each
 *     with a Revoke button;
 *   - how to set up a mail app (when they have a mailbox);
 *   - the apps they registered themselves, for "Sign in with" this site or
 *     to use their mail, the chat or the API: register one, change its
 *     name, homepage and redirect URIs, give it a new secret, delete it
 *     (when Admin → Apps lets members register apps);
 *   - the addresses a developer needs: the discovery document and the
 *     endpoints.
 *
 * No JavaScript: PRG + CSRF, an app's settings in a <details>.
 *
 * @phpstan-import-type Client from OAuthRepository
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
            if ($this->csrf->verify(self::FORM, self::mStr($posted, '_csrf', ''))->drainTo($this->collector)->isOk()) {
                $this->processPost($posted, $uid);
            }
            Response::redirect($selfUrl)->send()->drainTo($this->collector);
            exit;
        }

        $config  = $this->oauth->config();
        $mailbox = $this->oauth->mailboxOf($uid);
        $address = $mailbox === null ? '' : $mailbox . '@' . $config->mailDomain();
        $base    = $this->site->base();
        $url     = fn (string $page): string => $base . $this->urlGen->toPage($this->t->t($page), [], false);

        $allowed = [];
        foreach ($this->oauth->grantsOf($uid) as $g) {
            $allowed[] = [
                'grant'     => $g['grant_id'],
                'name'      => $g['client_name'],
                'what'      => $this->scopeWords($g['scope']),
                'since'     => self::day($g['created_at']),
                'last_used' => self::day($g['last_used_at']),
            ];
        }

        $mine = [];
        foreach ($this->oauth->clientsOf($uid) as $c) {
            $mine[] = [
                'client_id'    => $c['client_id'],
                'name'         => $c['name'],
                'homepage'     => $c['homepage'],
                'kind'         => $this->t->t($c['secret_hash'] === null ? 'oauth.admin.public' : 'oauth.admin.confidential'),
                'confidential' => $c['secret_hash'] !== null,
                'redirects'    => implode("\n", $c['redirect_uris']),
                'loopback'     => $c['allow_loopback'],
                'grants'       => (string) $c['grants'],
                'disabled'     => $c['disabled'],
                'verified'     => $c['verified'],
                'created'      => self::day($c['created_at']),
            ];
        }
        $canRegister = $this->canRegister();

        $this->ctx->set('has_mailbox', $mailbox !== null);
        $this->ctx->set('apps',        $allowed);
        $this->ctx->set('has_apps',    $allowed !== []);
        $this->ctx->set('mine',        $mine);
        $this->ctx->set('has_mine',    $mine !== []);
        $this->ctx->set('can_register', $canRegister);
        $this->ctx->set('show_mine',   $canRegister || $mine !== []);
        $this->ctx->set('setup', [
            ['label' => $this->t->t('oauth.apps.setup.username'),     'value' => $address],
            ['label' => $this->t->t('oauth.apps.setup.imap'),         'value' => $config->mailServer() . ':' . $config->imapPort() . ' (SSL/TLS)'],
            ['label' => $this->t->t('oauth.apps.setup.smtp'),         'value' => $config->mailServer() . ':' . $config->smtpPort() . ' (SSL/TLS)'],
            ['label' => $this->t->t('oauth.apps.setup.auth'),         'value' => 'OAuth2'],
            ['label' => $this->t->t('oauth.apps.setup.authorize'),    'value' => $url('WORDING_OAUTH_AUTHORIZE')],
            ['label' => $this->t->t('oauth.apps.setup.token'),        'value' => $url('WORDING_OAUTH_TOKEN')],
            ['label' => $this->t->t('oauth.apps.setup.client_id'),    'value' => 'thunderbird'],
            ['label' => $this->t->t('oauth.apps.setup.scope'),        'value' => OAuthService::SCOPE],
            ['label' => $this->t->t('oauth.apps.setup.pkce'),         'value' => $this->t->t('oauth.apps.setup.pkce_on')],
        ]);
        $dev = [
            ['label' => $this->t->t('oauth.dev.discovery'), 'value' => $base . '/.well-known/openid-configuration'],
            ['label' => $this->t->t('oauth.dev.issuer'),    'value' => $base],
            ['label' => $this->t->t('oauth.apps.setup.authorize'), 'value' => $url('WORDING_OAUTH_AUTHORIZE')],
            ['label' => $this->t->t('oauth.apps.setup.token'),     'value' => $url('WORDING_OAUTH_TOKEN')],
            ['label' => $this->t->t('oauth.dev.userinfo'),  'value' => $url('WORDING_OAUTH_USERINFO')],
            ['label' => $this->t->t('oauth.dev.jwks'),      'value' => $url('WORDING_OAUTH_JWKS')],
            ['label' => $this->t->t('oauth.dev.scopes'),    'value' => implode(' ', OAuthScopes::ALL)],
        ];
        if ($this->oauth->settings()->dynamic()) {
            $dev[] = ['label' => $this->t->t('oauth.dev.register'), 'value' => $url('WORDING_OAUTH_REGISTER')];
        }
        $this->ctx->set('dev', $dev);
        $this->ctx->set('dev_dynamic', $this->oauth->settings()->dynamic());
        $this->ctx->set('form_action', $selfUrl);
        $this->ctx->set('prg_id',      $this->prg->createId($selfUrl));
        $this->ctx->set('csrf_token',  $this->csrf->generate(self::FORM));
        foreach ([
            'lbl_heading'       => 'oauth.apps.heading',
            'lbl_intro'         => 'oauth.apps.intro',
            'lbl_no_mailbox'    => 'oauth.apps.no_mailbox',
            'lbl_setup'         => 'oauth.apps.setup.heading',
            'lbl_setup_intro'   => 'oauth.apps.setup.intro',
            'lbl_setup_steps'   => 'oauth.apps.setup.steps',
            'lbl_tor'           => 'oauth.apps.setup.tor',
            'lbl_other_apps'    => 'oauth.apps.setup.other_apps',
            'lbl_connected'     => 'oauth.apps.connected',
            'lbl_none'          => 'oauth.apps.none',
            'lbl_app'           => 'oauth.apps.app',
            'lbl_what'          => 'oauth.apps.what',
            'lbl_since'         => 'oauth.apps.since',
            'lbl_last_used'     => 'oauth.apps.last_used',
            'lbl_revoke'        => 'oauth.apps.revoke',
            'lbl_mine'          => 'oauth.mine.heading',
            'lbl_mine_intro'    => 'oauth.mine.intro',
            'lbl_mine_none'     => 'oauth.mine.none',
            'lbl_mine_off'      => 'oauth.mine.off',
            'lbl_new'           => 'oauth.mine.new',
            'lbl_register'      => 'oauth.mine.register',
            'lbl_settings'      => 'oauth.mine.settings',
            'lbl_save'          => 'oauth.mine.save',
            'lbl_new_secret'    => 'oauth.mine.new_secret',
            'lbl_delete'        => 'oauth.admin.delete',
            'lbl_switched_off'  => 'oauth.mine.switched_off',
            'lbl_verified'      => 'oauth.admin.verified',
            'lbl_client_id'     => 'oauth.admin.client_id',
            'lbl_name'          => 'oauth.admin.name',
            'lbl_homepage'      => 'oauth.admin.homepage',
            'lbl_kind'          => 'oauth.admin.kind',
            'lbl_redirects'     => 'oauth.admin.redirects',
            'lbl_redirects_hint'=> 'oauth.mine.redirects_hint',
            'lbl_loopback'      => 'oauth.admin.loopback',
            'lbl_loopback_hint' => 'oauth.admin.loopback_hint',
            'lbl_confidential'  => 'oauth.mine.make_confidential',
            'lbl_grants'        => 'oauth.admin.grants',
            'lbl_created'       => 'oauth.mine.created',
            'lbl_dev'           => 'oauth.dev.heading',
            'lbl_dev_intro'     => 'oauth.dev.intro',
            'lbl_dev_dynamic'   => 'oauth.dev.dynamic',
        ] as $k => $key) {
            $this->ctx->set($k, $this->t->t($key));
        }
        return $this->ok();
    }

    /** @param array<string,mixed> $posted */
    private function processPost(array $posted, string $uid): void
    {
        $action = self::mStr($posted, 'action', '');
        if ($action === 'revoke') {
            $gone = $this->oauth->revokeForUser(self::mStr($posted, 'grant', ''), $uid);
            $this->flash->set($gone ? 'success' : 'error', $this->t->t($gone ? 'oauth.apps.revoked' : 'oauth.apps.revoke_failed'));
            return;
        }
        $repo = $this->oauth->repository();
        if ($action === 'register') {
            if (!$this->canRegister()) {
                $this->flash->set('error', $this->t->t('oauth.mine.off'));
                return;
            }
            if (count($this->oauth->clientsOf($uid)) >= OAuthSettings::MEMBER_APPS) {
                $this->flash->set('error', $this->t->t('oauth.mine.too_many', ['max' => OAuthSettings::MEMBER_APPS]));
                return;
            }
            $form = $this->appForm($posted);
            if ($form === null) {
                return;
            }
            $clientId = 'app-' . bin2hex(random_bytes(10));
            $secret   = self::mStr($posted, 'confidential', '') === '1' ? OAuthService::randomToken() : null;
            $made = $repo->createClient($clientId, $form['name'], $secret === null ? null : password_hash($secret, PASSWORD_DEFAULT),
                $form['uris'], $form['loopback'], $uid, 'member', $form['homepage'], OAuthScopes::OPENID)->drainTo($this->collector);
            if (!$made->isOk() || !$made->unwrap()) {
                $this->flash->set('error', $this->t->t('oauth.mine.failed'));
                return;
            }
            $this->flash->set('success', $secret === null
                ? $this->t->t('oauth.mine.registered', ['id' => $clientId])
                : $this->t->t('oauth.mine.registered_secret', ['id' => $clientId, 'secret' => $secret]));
            return;
        }

        // The rest act on one of the member's own apps.
        $client = $this->oauth->client(self::mStr($posted, 'client_id', ''));
        if ($client === null || $client['owner_id'] !== $uid) {
            $this->flash->set('error', $this->t->t('oauth.mine.not_yours'));
            return;
        }
        switch ($action) {
            case 'update':
                $form = $this->appForm($posted);
                if ($form !== null) {
                    $repo->updateClient($client['client_id'], $form['name'], $form['uris'], $form['loopback'], $form['homepage'])
                        ->drainTo($this->collector);
                    $this->flash->set('success', $this->t->t('oauth.mine.saved', ['name' => $form['name']]));
                }
                return;
            case 'secret':
                $secret = OAuthService::randomToken();
                $repo->setSecret($client['client_id'], password_hash($secret, PASSWORD_DEFAULT))->drainTo($this->collector);
                $this->flash->set('success', $this->t->t('oauth.mine.secret', ['id' => $client['client_id'], 'secret' => $secret]));
                return;
            case 'delete':
                $repo->deleteClient($client['client_id'])->drainTo($this->collector);
                $this->flash->set('success', $this->t->t('oauth.admin.deleted', ['id' => $client['client_id']]));
                return;
        }
    }

    /**
     * The fields of the register / settings form, checked; null (with the
     * reason flashed) when something is wrong.
     *
     * @param array<string,mixed> $posted
     * @return array{name:string, homepage:string, uris:list<string>, loopback:bool}|null
     */
    private function appForm(array $posted): ?array
    {
        $name = trim(self::mStr($posted, 'name', ''));
        if ($name === '' || mb_strlen($name) > 100) {
            $this->flash->set('error', $this->t->t('oauth.admin.bad_name'));
            return null;
        }
        $homepage = trim(self::mStr($posted, 'homepage', ''));
        if ($homepage !== '' && !OAuthService::isHttpsUrl($homepage)) {
            $this->flash->set('error', $this->t->t('oauth.mine.bad_homepage'));
            return null;
        }
        $raw = preg_split('/\s+/', self::mStr($posted, 'redirect_uris', ''), -1, PREG_SPLIT_NO_EMPTY) ?: [];
        if (count($raw) > 10) {
            $this->flash->set('error', $this->t->t('oauth.mine.too_many_redirects'));
            return null;
        }
        $checked = OAuthService::checkRedirects($raw, true);
        if (!$checked['ok']) {
            $this->flash->set('error', $this->t->t('oauth.admin.bad_redirect', ['uri' => $checked['bad']]));
            return null;
        }
        $loopback = self::mStr($posted, 'allow_loopback', '') === '1' || $checked['loopback'];
        if ($checked['uris'] === [] && !$loopback) {
            $this->flash->set('error', $this->t->t('oauth.admin.no_redirect'));
            return null;
        }
        return ['name' => $name, 'homepage' => $homepage, 'uris' => $checked['uris'], 'loopback' => $loopback];
    }

    private function canRegister(): bool
    {
        return match ($this->oauth->settings()->registration()) {
            'members' => true,
            'staff'   => $this->session->isAdmin() || $this->session->isMod(),
            default   => false,
        };
    }

    /** What a grant lets an app do, in words. */
    private function scopeWords(string $scope): string
    {
        $words = [];
        foreach (OAuthScopes::shown($scope) as $s) {
            $words[] = $this->t->t('oauth.scope_short.' . $s);
        }
        return implode(', ', $words);
    }

    /** A timestamp's day, YYYY-MM-DD. */
    private static function day(string $ts): string
    {
        return strlen($ts) >= 10 ? substr($ts, 0, 10) : $ts;
    }
}
