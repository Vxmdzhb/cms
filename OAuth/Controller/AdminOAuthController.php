<?php
declare(strict_types=1);

namespace AstrX\OAuth\Controller;

use AstrX\Admin\AdminPermission;
use AstrX\Admin\AuditLogger;
use AstrX\Auth\Gate;
use AstrX\Csrf\CsrfHandler;
use AstrX\Http\Request;
use AstrX\Http\Response;
use AstrX\I18n\Translator;
use AstrX\Kernel\AbstractController;
use AstrX\OAuth\OAuthScopes;
use AstrX\OAuth\OAuthService;
use AstrX\OAuth\OAuthSettings;
use AstrX\Page\Page;
use AstrX\Result\DiagnosticsCollector;
use AstrX\Result\Result;
use AstrX\Routing\UrlGenerator;
use AstrX\Session\FlashBag;
use AstrX\Session\PrgHandler;
use AstrX\Template\TemplateVars;

/**
 * Admin → Apps: every OAuth app — the site's, those members registered, and
 * those that registered themselves — and the switches that decide who may
 * register one (OAuthSettings).
 *
 *   - Verify an app: the consent page then says the site vouches for it,
 *     and it may ask for mail and api even when unverified apps may not.
 *   - Switch one off: its tokens stop working and nobody can allow it again
 *     until it is switched back on.
 *   - Add one of the site's own (verified from the start).
 *
 * Whether the introspection secret is set — without it the mail server can
 * check no token — is shown at the top.
 *
 * Entry gated on ADMIN_ACCESS; changes on ADMIN_CONFIG_ACCESS.
 */
final class AdminOAuthController extends AbstractController
{
    private const string FORM = 'admin_oauth';

    public function __construct(
        DiagnosticsCollector           $collector,
        private readonly TemplateVars  $ctx,
        private readonly Page          $page,
        private readonly Request       $request,
        private readonly Gate          $gate,
        private readonly OAuthService  $oauth,
        private readonly CsrfHandler   $csrf,
        private readonly PrgHandler    $prg,
        private readonly UrlGenerator  $urlGen,
        private readonly Translator    $t,
        private readonly FlashBag      $flash,
        private readonly AuditLogger   $audit,
    ) {
        parent::__construct($collector);
    }

    /** @return Result<mixed> */
    public function handle(): Result
    {
        $this->t->load('OAuth');
        if ($this->gate->cannot(AdminPermission::ACCESS)) {
            http_response_code(403);
            $this->ctx->set('admin_forbidden', true);
            $this->ctx->set('forbidden_message', $this->t->t('admin.forbidden'));
            return $this->ok();
        }
        $selfUrl  = $this->urlGen->toPage($this->page->resolvedUrlId($this->t));
        $prgToken = $this->request->query()->get($this->prg->tokenQueryKey());
        if (is_string($prgToken) && $prgToken !== '') {
            $this->processPost($this->prg->pull($prgToken) ?? []);
            Response::redirect($selfUrl)->send()->drainTo($this->collector);
            exit;
        }

        $clients = [];
        foreach ($this->oauth->clients() as $c) {
            if ($c['client_id'] === OAuthService::WEBMAIL_CLIENT) {
                continue;
            }
            $clients[] = [
                'client_id' => $c['client_id'],
                'name'      => $c['name'],
                'origin'    => match ($c['origin']) {
                    'member'  => $this->t->t('oauth.admin.origin_member', ['user' => $c['owner_name']]),
                    'dynamic' => $this->t->t('oauth.admin.origin_dynamic'),
                    default   => $this->t->t('oauth.admin.origin_site'),
                },
                'homepage'  => $c['homepage'],
                'kind'      => $this->t->t($c['secret_hash'] === null ? 'oauth.admin.public' : 'oauth.admin.confidential'),
                'redirects' => implode(' ', $c['redirect_uris']),
                'loopback'  => $c['allow_loopback'] ? $this->t->t('oauth.admin.yes') : $this->t->t('oauth.admin.no'),
                'scope'     => $c['default_scope'],
                'grants'    => (string) $c['grants'],
                'verified'  => $c['verified'],
                'disabled'  => $c['disabled'],
                'created'   => substr($c['created_at'], 0, 10),
            ];
        }
        $settings = $this->oauth->settings();
        /**
         * @param list<string> $values
         * @param callable(string):string $label
         * @return list<array{value:string,label:string,selected:bool}>
         */
        $choices = static function (string $current, array $values, callable $label): array {
            $out = [];
            foreach ($values as $v) {
                $out[] = ['value' => $v, 'label' => $label($v), 'selected' => $v === $current];
            }
            return $out;
        };
        $this->ctx->set('opt_registration', $choices($settings->registration(), OAuthSettings::REGISTRATION,
            fn (string $v): string => $this->t->t('oauth.admin.registration.' . $v)));
        $this->ctx->set('opt_dynamic', $choices($settings->dynamic() ? 'on' : 'off', OAuthSettings::DYNAMIC,
            fn (string $v): string => $this->t->t('oauth.admin.dynamic.' . $v)));
        $this->ctx->set('opt_sensitive', $choices($settings->sensitiveForUnverified() ? 'allow' : 'verified', OAuthSettings::SENSITIVE,
            fn (string $v): string => $this->t->t('oauth.admin.sensitive.' . $v)));
        $this->ctx->set('opt_scope', $choices('openid', ['openid', 'mail', 'openid profile email'],
            fn (string $v): string => $v));
        $secretSet = $this->oauth->config()->introspectSecret() !== '';
        $this->ctx->set('secret_set',      $secretSet);
        $this->ctx->set('secret_status',   $this->t->t($secretSet ? 'oauth.admin.secret_set' : 'oauth.admin.secret_missing'));
        $this->ctx->set('clients',         $clients);
        $this->ctx->set('has_clients',     $clients !== []);
        $this->ctx->set('can_edit',        $this->gate->can(AdminPermission::CONFIG_ACCESS));
        $this->ctx->set('prg_id',          $this->prg->createId($selfUrl));
        $this->ctx->set('csrf_token',      $this->csrf->generate(self::FORM));
        foreach ([
            'lbl_heading'    => 'oauth.admin.heading',
            'lbl_intro'      => 'oauth.admin.intro',
            'lbl_client_id'  => 'oauth.admin.client_id',
            'lbl_name'       => 'oauth.admin.name',
            'lbl_kind'       => 'oauth.admin.kind',
            'lbl_redirects'  => 'oauth.admin.redirects',
            'lbl_redirects_hint' => 'oauth.admin.redirects_hint',
            'lbl_loopback'   => 'oauth.admin.loopback',
            'lbl_loopback_hint' => 'oauth.admin.loopback_hint',
            'lbl_confidential' => 'oauth.admin.make_confidential',
            'lbl_grants'     => 'oauth.admin.grants',
            'lbl_add'        => 'oauth.admin.add',
            'lbl_add_heading'=> 'oauth.admin.add_heading',
            'lbl_delete'     => 'oauth.admin.delete',
            'lbl_none'       => 'oauth.admin.none',
            'lbl_origin'     => 'oauth.admin.origin',
            'lbl_homepage'   => 'oauth.admin.homepage',
            'lbl_scope'      => 'oauth.admin.default_scope',
            'lbl_scope_hint' => 'oauth.admin.default_scope_hint',
            'lbl_created'    => 'oauth.mine.created',
            'lbl_verified'   => 'oauth.admin.verified',
            'lbl_verify'     => 'oauth.admin.verify',
            'lbl_unverify'   => 'oauth.admin.unverify',
            'lbl_switch_off' => 'oauth.admin.switch_off',
            'lbl_switch_on'  => 'oauth.admin.switch_on',
            'lbl_switched_off' => 'oauth.mine.switched_off',
            'lbl_settings'   => 'oauth.admin.settings',
            'lbl_registration' => 'oauth.admin.registration',
            'lbl_dynamic'    => 'oauth.admin.dynamic',
            'lbl_sensitive'  => 'oauth.admin.sensitive',
            'lbl_save'       => 'oauth.mine.save',
        ] as $k => $key) {
            $this->ctx->set($k, $this->t->t($key));
        }
        return $this->ok();
    }

    /** @param array<string,mixed> $posted */
    private function processPost(array $posted): void
    {
        if (!$this->csrf->verify(self::FORM, self::mStr($posted, '_csrf', ''))->drainTo($this->collector)->isOk()) {
            return;
        }
        if ($this->gate->cannot(AdminPermission::CONFIG_ACCESS)) {
            $this->flash->set('error', $this->t->t('admin.forbidden'));
            return;
        }
        $repo = $this->oauth->repository();
        $id   = strtolower(trim(self::mStr($posted, 'client_id', '')));
        switch (self::mStr($posted, 'action', '')) {
            case 'settings':
                $settings = $this->oauth->settings();
                $okReg = $settings->set('registration', self::mStr($posted, 'registration', ''));
                $okDyn = $settings->set('dynamic', self::mStr($posted, 'dynamic', ''));
                $okSen = $settings->set('sensitive', self::mStr($posted, 'sensitive', ''));
                $ok    = $okReg && $okDyn && $okSen;
                if ($ok) {
                    $this->audit->log('oauth.settings', '', self::mStr($posted, 'registration', '') . '/'
                        . self::mStr($posted, 'dynamic', '') . '/' . self::mStr($posted, 'sensitive', ''))->drainTo($this->collector);
                }
                $this->flash->set($ok ? 'success' : 'error', $this->t->t($ok ? 'oauth.admin.settings_saved' : 'oauth.admin.settings_failed'));
                return;
            case 'verify':
            case 'unverify':
            case 'off':
            case 'on':
                $client = $this->oauth->client($id);
                if ($client === null || $id === OAuthService::WEBMAIL_CLIENT) {
                    return;
                }
                $action   = self::mStr($posted, 'action', '');
                $verified = match ($action) { 'verify' => true, 'unverify' => false, default => $client['verified'] };
                $disabled = match ($action) { 'off' => true, 'on' => false, default => $client['disabled'] };
                $repo->setFlags($id, $verified, $disabled)->drainTo($this->collector);
                $this->audit->log('oauth.client_' . $action, $id, '')->drainTo($this->collector);
                $this->flash->set('success', $this->t->t('oauth.admin.flag_' . $action, ['id' => $id]));
                return;
            case 'add':
                $name = trim(self::mStr($posted, 'name', ''));
                if (preg_match('/^[a-z0-9][a-z0-9._-]{1,63}$/', $id) !== 1 || $id === OAuthService::WEBMAIL_CLIENT) {
                    $this->flash->set('error', $this->t->t('oauth.admin.bad_id'));
                    return;
                }
                if ($name === '' || mb_strlen($name) > 100) {
                    $this->flash->set('error', $this->t->t('oauth.admin.bad_name'));
                    return;
                }
                $homepage = trim(self::mStr($posted, 'homepage', ''));
                if ($homepage !== '' && !OAuthService::isHttpsUrl($homepage)) {
                    $this->flash->set('error', $this->t->t('oauth.mine.bad_homepage'));
                    return;
                }
                // The site's own may also redirect to plain http (an intranet
                // service): it is the admin who vouches for it.
                $uris = [];
                foreach (preg_split('/\s+/', self::mStr($posted, 'redirect_uris', ''), -1, PREG_SPLIT_NO_EMPTY) ?: [] as $u) {
                    $p = parse_url($u);
                    $nativeOk = OAuthService::checkRedirects([$u], true)['ok'];
                    if (!$nativeOk && (!is_array($p) || !in_array($p['scheme'] ?? '', ['https', 'http'], true) || !isset($p['host'])
                        || str_contains($u, '#') || strlen($u) > 500 || isset($p['user']))) {
                        $this->flash->set('error', $this->t->t('oauth.admin.bad_redirect', ['uri' => $u]));
                        return;
                    }
                    $uris[] = $u;
                }
                $loopback = self::mStr($posted, 'allow_loopback', '') === '1';
                $scope = OAuthScopes::join(OAuthScopes::parse(self::mStr($posted, 'default_scope', 'openid')));
                $scope = $scope === '' ? OAuthScopes::OPENID : $scope;
                if ($uris === [] && !$loopback) {
                    $this->flash->set('error', $this->t->t('oauth.admin.no_redirect'));
                    return;
                }
                $secret = self::mStr($posted, 'confidential', '') === '1' ? OAuthService::randomToken() : null;
                $made = $repo->createClient($id, $name, $secret === null ? null : password_hash($secret, PASSWORD_DEFAULT), $uris, $loopback,
                    null, 'site', $homepage, $scope, true)->drainTo($this->collector);
                if (!$made->isOk() || !$made->unwrap()) {
                    $this->flash->set('error', $this->t->t('oauth.admin.taken'));
                    return;
                }
                $this->audit->log('oauth.client_add', $id, $secret === null ? 'public' : 'confidential')->drainTo($this->collector);
                $this->flash->set('success', $secret === null
                    ? $this->t->t('oauth.admin.added', ['id' => $id])
                    : $this->t->t('oauth.admin.added_secret', ['id' => $id, 'secret' => $secret]));
                return;
            case 'delete':
                if ($id === OAuthService::WEBMAIL_CLIENT) {
                    return;
                }
                $del  = $repo->deleteClient($id)->drainTo($this->collector);
                $gone = $del->isOk() && $del->unwrap();
                if ($gone) {
                    $this->audit->log('oauth.client_delete', $id, '')->drainTo($this->collector);
                }
                $this->flash->set($gone ? 'success' : 'error', $this->t->t($gone ? 'oauth.admin.deleted' : 'oauth.admin.delete_failed', ['id' => $id]));
                return;
        }
    }
}
