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
use AstrX\OAuth\OAuthService;
use AstrX\Page\Page;
use AstrX\Result\DiagnosticsCollector;
use AstrX\Result\Result;
use AstrX\Routing\UrlGenerator;
use AstrX\Session\FlashBag;
use AstrX\Session\PrgHandler;
use AstrX\Template\TemplateVars;

/**
 * Admin → Mail apps: the OAuth clients that may ask members for access to
 * their mail. A public client (an app on a member's computer) has no secret
 * and must use PKCE; a confidential one (a service of yours) gets a secret,
 * shown once. Whether the introspection secret is set — without it no token
 * can be checked, so no app can sign in — is shown at the top.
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
                'kind'      => $this->t->t($c['secret_hash'] === null ? 'oauth.admin.public' : 'oauth.admin.confidential'),
                'redirects' => implode(' ', $c['redirect_uris']),
                'loopback'  => $c['allow_loopback'] ? $this->t->t('oauth.admin.yes') : $this->t->t('oauth.admin.no'),
                'grants'    => (string) $c['grants'],
            ];
        }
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
                $uris = [];
                foreach (preg_split('/\s+/', self::mStr($posted, 'redirect_uris', ''), -1, PREG_SPLIT_NO_EMPTY) ?: [] as $u) {
                    $p = parse_url($u);
                    if (!is_array($p) || !in_array($p['scheme'] ?? '', ['https', 'http'], true) || !isset($p['host'])
                        || str_contains($u, '#') || strlen($u) > 500) {
                        $this->flash->set('error', $this->t->t('oauth.admin.bad_redirect', ['uri' => $u]));
                        return;
                    }
                    $uris[] = $u;
                }
                $loopback = self::mStr($posted, 'allow_loopback', '') === '1';
                if ($uris === [] && !$loopback) {
                    $this->flash->set('error', $this->t->t('oauth.admin.no_redirect'));
                    return;
                }
                $secret = self::mStr($posted, 'confidential', '') === '1' ? OAuthService::randomToken() : null;
                $made = $repo->createClient($id, $name, $secret === null ? null : password_hash($secret, PASSWORD_DEFAULT), $uris, $loopback)
                    ->drainTo($this->collector);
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
