<?php
declare(strict_types=1);

namespace AstrX\Admin\Controller;

use AstrX\Admin\AuditLogger;
use AstrX\User\Ban\BanlistRepository;
use AstrX\Auth\Gate;
use AstrX\Config\Config;
use AstrX\Config\ConfigWriter;
use AstrX\Csrf\CsrfHandler;
use AstrX\Http\Request;
use AstrX\Routing\UrlGenerator;
use AstrX\Page\Page;
use AstrX\Http\Response;
use AstrX\I18n\Translator;
use AstrX\Result\DiagnosticsCollector;
use AstrX\Result\Result;
use AstrX\Session\FlashBag;
use AstrX\Session\PrgHandler;
use AstrX\Template\TemplateVars;
use AstrX\Kernel\AbstractController;
use AstrX\Admin\AdminPermission;
use AstrX\User\UserRepository;

/**
 * Admin banlist management.
 *
 * Two sections:
 *   1. Bans    — add / edit (/edit/N) / activate / deactivate / delete
 *   2. Routes  — add route / delete route / add round / edit round / delete round
 *
 * Permissions: the page needs admin.banlist; adding, editing and activating a
 * ban need ban.create; deactivating and deleting one need ban.revoke; the
 * routes are access configuration (admin.config.access).
 *
 * Route schedules live in BanlistRepository.config.php and are written via ConfigWriter.
 * BanlistRepository provides listRoutes() from the injected config, no DB involved.
 */
final class AdminBanlistController extends AbstractController
{
    private const FORM = 'admin_banlist';

    public function __construct(
        DiagnosticsCollector                   $collector,
        private readonly TemplateVars $ctx,
        private readonly Page                  $page,
        private readonly UrlGenerator          $urlGen,
        private readonly Request               $request,
        private readonly BanlistRepository     $banlist,
        private readonly Config                $config,
        private readonly ConfigWriter          $writer,
        private readonly Gate                  $gate,
        private readonly CsrfHandler           $csrf,
        private readonly PrgHandler            $prg,
        private readonly FlashBag              $flash,
        private readonly Translator            $t,
        private readonly AuditLogger           $audit,
        private readonly UserRepository        $users,
    ) {
        parent::__construct($collector);
    }

    /** @return Result<mixed> */
    public function handle(): Result
    {
        if ($this->gate->cannot(AdminPermission::BANLIST)) {
            http_response_code(403);
            $this->ctx->set('admin_forbidden', true);
            $this->ctx->set('forbidden_message', $this->t->t('admin.forbidden'));
            return $this->ok();
        }

        $slug = $this->page->resolvedUrlId($this->t);
        $prgToken = $this->request->query()->get($this->prg->tokenQueryKey());
        if (is_string($prgToken) && $prgToken !== '') {
            $route = $this->processForm($prgToken);
            Response::redirect($this->urlGen->toPage($slug, $route === '' ? [] : ['route_edit' => $route]))
                ->send()->drainTo($this->collector);
            exit;
        }

        $this->buildContext($slug);
        return $this->ok();
    }

    // =========================================================================

    private function processForm(string $prgToken): string
    {
        $posted     = $this->prg->pull($prgToken) ?? [];
        $csrfResult = $this->csrf->verify(self::FORM, self::mStr($posted, '_csrf', ''));
        if (!$csrfResult->isOk()) {
            $csrfResult->drainTo($this->collector);
            return '';
        }

        $action = self::mStr($posted, 'action', '');

        // The page is gated on ADMIN_BANLIST; each change needs its own grant.
        // Route and round changes are access configuration (the schedule written
        // to BanlistRepository.config.php), so they need ADMIN_CONFIG_ACCESS.
        $needed = match ($action) {
            'ban', 'update_ban', 'activate' => AdminPermission::BAN_CREATE,
            'deactivate', 'delete_ban'      => AdminPermission::BAN_REVOKE,
            'add_route', 'delete_route', 'add_round', 'update_round', 'delete_round'
                                            => AdminPermission::CONFIG_ACCESS,
            default                         => null,
        };
        if ($needed !== null && $this->gate->cannot($needed)) {
            $this->flash->set('error', $this->t->t('admin.forbidden'));
            return '';
        }

        switch ($action) {
            // ── Bans ──────────────────────────────────────────────────────────
            case 'ban':
                $type   = self::mStr($posted, 'type', '');
                $value  = trim(self::mStr($posted, 'value', ''));
                $reason = trim(self::mStr($posted, 'reason', ''));
                $route  = trim(self::mStr($posted, 'route', ''));
                $end    = self::parseEnd(self::mNullableTrimmed($posted, 'end'));
                if ($value === '' || $reason === '' || $route === '') {
                    $this->flash->set('error', $this->t->t('admin.banlist.required_fields'));
                    break;
                }
                if ($end === false) {
                    $this->flash->set('error', $this->t->t('admin.banlist.invalid_end'));
                    break;
                }
                if ($type === 'user') {
                    $value = $this->userIdFor($value);
                    if ($value === '') {
                        $this->flash->set('error', $this->t->t('admin.banlist.no_such_user'));
                        break;
                    }
                }
                $r = match ($type) {
                    'ip'    => $this->banlist->banCidr($value, $reason, $route, $end),
                    'email' => $this->banlist->banEmail($value, $reason, $route, $end),
                    'user'  => $this->banlist->banUser($value, $reason, $route, $end),
                    'nick'  => $this->banlist->banNick($value, $reason, $route, $end),
                    default => null,
                };
                if ($r !== null) {
                    $r->drainTo($this->collector);
                    if ($r->isOk()) {
                        $this->flash->set('success', $this->t->t('admin.banlist.banned'));
                        $this->audit->log('banlist.add', "ban:{$value}", $type)->drainTo($this->collector);
                    }
                }
                break;

            case 'update_ban':
                // Validate ban_id > 0 before all operations.
                $banId  = self::mInt($posted, 'ban_id', 0);
                if ($banId <= 0) {
                    $this->flash->set('error', $this->t->t('admin.banlist.invalid_id'));
                    break;
                }
                $reason = trim(self::mStr($posted, 'reason', ''));
                $route  = trim(self::mStr($posted, 'route', ''));
                $end    = self::parseEnd(self::mNullableTrimmed($posted, 'end'));
                $active = self::mBool($posted, 'active');
                if ($reason === '' || $route === '') {
                    $this->flash->set('error', $this->t->t('admin.banlist.required_fields'));
                    break;
                }
                if ($end === false) {
                    $this->flash->set('error', $this->t->t('admin.banlist.invalid_end'));
                    break;
                }
                $r = $this->banlist->updateBan($banId, $reason, $route, $end, $active);
                $r->drainTo($this->collector);
                if ($r->isOk()) {
                    $this->flash->set('success', $this->t->t('admin.banlist.updated'));
                    $this->audit->log('banlist.update', "ban:{$banId}")->drainTo($this->collector);
                }
                break;

            case 'activate':
                // Fix 3.1 + 3.2: guard id + emit flash on success.
                $banId = self::mInt($posted, 'ban_id', 0);
                if ($banId <= 0) {
                    $this->flash->set('error', $this->t->t('admin.banlist.invalid_id'));
                    break;
                }
                $r = $this->banlist->setActive($banId, true);
                $r->drainTo($this->collector);
                if ($r->isOk()) {
                    $this->flash->set('success', $this->t->t('admin.banlist.activated'));
                    $this->audit->log('banlist.activate', "ban:{$banId}")->drainTo($this->collector);
                }
                break;

            case 'deactivate':
                $banId = self::mInt($posted, 'ban_id', 0);
                if ($banId <= 0) {
                    $this->flash->set('error', $this->t->t('admin.banlist.invalid_id'));
                    break;
                }
                $r = $this->banlist->setActive($banId, false);
                $r->drainTo($this->collector);
                if ($r->isOk()) {
                    $this->flash->set('success', $this->t->t('admin.banlist.deactivated'));
                    $this->audit->log('banlist.deactivate', "ban:{$banId}")->drainTo($this->collector);
                }
                break;

            case 'delete_ban':
                $banId = self::mInt($posted, 'ban_id', 0);
                if ($banId <= 0) {
                    $this->flash->set('error', $this->t->t('admin.banlist.invalid_id'));
                    break;
                }
                $r = $this->banlist->delete($banId);
                $r->drainTo($this->collector);
                if ($r->isOk()) {
                    $this->flash->set('success', $this->t->t('admin.banlist.deleted'));
                    $this->audit->log('banlist.remove', "ban:{$banId}")->drainTo($this->collector);
                }
                break;

            // ── Routes ────────────────────────────────────────────────────────
            case 'add_route':
                $key = trim(self::mStr($posted, 'route_key', ''));
                if ($key === '') {
                    $this->flash->set('error', $this->t->t('admin.banlist.route_key_required'));
                    break;
                }
                if (preg_match('/\A[a-z0-9_]{1,64}\z/', $key) !== 1) {
                    $this->flash->set('error', $this->t->t('admin.banlist.route_key_invalid'));
                    break;
                }
                $routes = $this->loadRoutes();
                if (isset($routes[$key])) {
                    // Explicit feedback on duplicate.
                    $this->flash->set('error', $this->t->t('admin.banlist.route_exists'));
                    break;
                }
                $routes[$key] = [];
                $saveResult = $this->saveRoutes($routes);
                $saveResult->drainTo($this->collector);
                if ($saveResult->isOk()) { $this->audit->log('banlist.route_add', "route:{$key}")->drainTo($this->collector); }
                $this->flash->set('success', $this->t->t('admin.banlist.route_added'));
                break;

            case 'delete_route':
                $key    = trim(self::mStr($posted, 'route_key', ''));
                if ($key === '') {
                    $this->flash->set('error', $this->t->t('admin.banlist.route_key_required'));
                    break;
                }
                // Refuse delete if any active bans reference this route.
                $usage = $this->banlist->countBansForRoute($key);
                $usage->drainTo($this->collector);
                // A FAILED count must not read as "0 in use" and fall
                // through to the delete — fail closed and keep the route.
                if (!$usage->isOk()) {
                    $this->flash->set('error', $this->t->t('admin.banlist.route_in_use'));
                    break;
                }
                $count = (int) $usage->unwrap();
                if ($count > 0) {
                    $this->flash->set('error',
                        $this->t->t('admin.banlist.route_in_use'));
                    break;
                }
                $routes = $this->loadRoutes();
                unset($routes[$key]);
                $saveResult = $this->saveRoutes($routes);
                $saveResult->drainTo($this->collector);
                if ($saveResult->isOk()) { $this->audit->log('banlist.route_remove', "route:{$key}")->drainTo($this->collector); }
                $this->flash->set('success', $this->t->t('admin.banlist.route_deleted'));
                break;

            case 'add_round':
                $key    = trim(self::mStr($posted, 'route_key', ''));
                $routes = $this->loadRoutes();
                if ($key !== '' && isset($routes[$key])) {
                    $next = $routes[$key] !== [] ? max(array_keys($routes[$key])) + 1 : 0;
                    $routes[$key][$next] = [
                        'penalty'    => max(0, self::mInt($posted, 'penalty', 0)),
                        'max_tries'  => max(0, self::mInt($posted, 'max_tries', 0)),
                        'check_time' => max(0, self::mInt($posted, 'check_time', 0)),
                        'enabled'    => self::mBool($posted, 'enabled'),
                    ];
                    $saveResult = $this->saveRoutes($routes);
                    $saveResult->drainTo($this->collector);
                    if ($saveResult->isOk()) { $this->audit->log('banlist.round_add', "route:{$key}")->drainTo($this->collector); }
                    $this->flash->set('success', $this->t->t('admin.banlist.round_added'));
                    return $key;
                }
                break;

            case 'update_round':
                $key      = trim(self::mStr($posted, 'route_key', ''));
                $roundIdxRaw = $posted['round_idx'] ?? -1;
                $roundIdx = is_int($roundIdxRaw) ? $roundIdxRaw : (is_numeric($roundIdxRaw) ? (int)$roundIdxRaw : -1);
                $routes   = $this->loadRoutes();
                if ($key !== '' && isset($routes[$key][$roundIdx])) {
                    $routes[$key][$roundIdx] = [
                        'penalty'    => max(0, self::mInt($posted, 'penalty', 0)),
                        'max_tries'  => max(0, self::mInt($posted, 'max_tries', 0)),
                        'check_time' => max(0, self::mInt($posted, 'check_time', 0)),
                        'enabled'    => self::mBool($posted, 'enabled'),
                    ];
                    $saveResult = $this->saveRoutes($routes);
                    $saveResult->drainTo($this->collector);
                    if ($saveResult->isOk()) { $this->audit->log('banlist.round_update', "route:{$key}")->drainTo($this->collector); }
                    $this->flash->set('success', $this->t->t('admin.banlist.round_updated'));
                    return $key;
                }
                break;

            case 'delete_round':
                $key      = trim(self::mStr($posted, 'route_key', ''));
                $roundIdxRaw = $posted['round_idx'] ?? -1;
                $roundIdx = is_int($roundIdxRaw) ? $roundIdxRaw : (is_numeric($roundIdxRaw) ? (int)$roundIdxRaw : -1);
                $routes   = $this->loadRoutes();
                if ($key !== '' && isset($routes[$key][$roundIdx])) {
                    unset($routes[$key][$roundIdx]);
                    $routes[$key] = array_values($routes[$key]);
                    $saveResult = $this->saveRoutes($routes);
                    $saveResult->drainTo($this->collector);
                    if ($saveResult->isOk()) { $this->audit->log('banlist.round_delete', "route:{$key}")->drainTo($this->collector); }
                    $this->flash->set('success', $this->t->t('admin.banlist.round_deleted'));
                    return $key;
                }
                break;
        }

        return '';
    }

    // ── Context builder ───────────────────────────────────────────────────────

    private function buildContext(string $slug): void
    {
        $banEditId   = self::queryInt($this->request, 'edit', 0);
        $routeEditId = trim((is_scalar($vroute_edit = $this->request->query()->get('route_edit') ?? '') ? (string)$vroute_edit : ''));

        $listResult = $this->banlist->listAll();
        $listResult->drainTo($this->collector);
        $rawBans   = $listResult->isOk() ? $listResult->unwrap() : [];
        $rawRoutes = $this->banlist->listRoutes();

        $routeOptions = $this->buildRouteOptions($rawRoutes);

        // Decorate bans.
        $canCreate = $this->gate->can(AdminPermission::BAN_CREATE);
        $canRevoke = $this->gate->can(AdminPermission::BAN_REVOKE);
        $banList = [];
        foreach ($rawBans as $ban) {
            $banRoute = self::mStr($ban, 'ban_route', '');
            $active   = (bool) self::mInt($ban, 'active', 0);
            $round    = self::mInt($ban, 'penalty_round', 0);
            $tries    = self::mInt($ban, 'tries', 0);
            $ban['route_name']  = $banRoute;
            $ban['active']      = $active;
            $ban['type_label']  = $this->t->t('admin.banlist.type_' . self::mStr($ban, 'type', 'ip'));
            // An entry the escalation created to count offences, which has not
            // banned anyone yet: no reason, never active, no end.
            $counting = !$active && self::mStr($ban, 'reason', '') === '' && self::mStr($ban, 'end', '') === '';
            $ban['status']      = $this->t->t(match (true) {
                (bool) self::mInt($ban, 'in_force', 0) => 'admin.banlist.status_in_force',
                $active                               => 'admin.banlist.status_expired',
                $counting                             => 'admin.banlist.status_counting',
                default                               => 'admin.banlist.status_inactive',
            });
            // An offence route's escalation: the round the subject is in and
            // the offences counted in its current window.
            $ban['escalation']  = ($round > 0 || $tries > 0)
                ? $this->t->t('admin.banlist.escalation', ['round' => $round, 'tries' => $tries])
                : '';
            $ban['end_display'] = match (true) {
                self::mStr($ban, 'end', '') !== '' => self::mStr($ban, 'end', '') . ' UTC',
                $counting                          => '—',
                default                            => $this->t->t('admin.banlist.permanent'),
            };
            $ban['dimmed']      = !(bool) self::mInt($ban, 'in_force', 0);
            $ban['can_create']  = $canCreate;
            $ban['can_revoke']  = $canRevoke;
            $isEditing         = $canCreate && $banEditId > 0 && self::mInt($ban, 'id', 0) === $banEditId;
            if ($isEditing) {
                $editCtx = $ban;
                // A module's route (the chat's) is not in the list: keep it selectable.
                $options = array_column($routeOptions, 'key') === [] || in_array($banRoute, array_column($routeOptions, 'key'), true)
                    ? $routeOptions
                    : [...$routeOptions, ['key' => $banRoute, 'name' => $banRoute]];
                $editCtx['route_options'] = array_map(
                    /** @param array{key:string,name:string} $o */
                    fn(array $o): array => array_merge($o, ['selected' => $o['key'] === $banRoute]),
                    $options
                );
                $editCtx['end_value'] = self::mStr($ban, 'end', '');
                $ban['editing'] = [$editCtx];
            } else {
                $ban['editing'] = false;
            }
            $banList[] = $ban;
        }

        // Decorate routes + rounds.
        $canConfigure = $this->gate->can(AdminPermission::CONFIG_ACCESS);
        $routeList = [];
        foreach ($rawRoutes as $route) {
            $key       = (string) $route['key'];
            $isEditing = ($routeEditId !== '' && $routeEditId === $key);
            $rounds    = [];
            foreach ($route['rounds'] as $idx => $rd) {
                $penalty   = self::mInt($rd, 'penalty', 0);
                $maxTries  = self::mInt($rd, 'max_tries', 0);
                $checkTime = self::mInt($rd, 'check_time', 0);
                $enabled   = (bool) ($rd['enabled']    ?? true);
                $rounds[] = [
                    'index'          => $idx,
                    'penalty'        => $penalty,
                    'max_tries'      => $maxTries,
                    'check_time'     => $checkTime,
                    'enabled'        => $enabled,
                    'penalty_fmt'    => $penalty   === 0 ? $this->t->t('admin.banlist.permanent') : $this->fmt($penalty),
                    // 0 offences: the first one is enough.
                    'max_tries_fmt'  => (string) max(1, $maxTries),
                    'check_time_fmt' => $checkTime === 0 ? $this->t->t('admin.banlist.no_window') : $this->fmt($checkTime),
                    'route_key_val'  => $key,
                    'can_configure'  => $canConfigure,
                    'editing'        => $isEditing
                        ? [['index' => $idx, 'route_key_val' => $key,
                            'penalty' => $penalty, 'max_tries' => $maxTries,
                            'check_time' => $checkTime, 'enabled' => $enabled]]
                        : false,
                ];
            }
            $routeList[] = [
                'key'        => $key,
                'name'       => (string) $route['name'],
                'rounds'     => $rounds,
                'is_editing' => $isEditing && $canConfigure,
                'can_configure' => $canConfigure,
                'edit_url'   => $this->urlGen->toPage($slug, ['route_edit' => $key]),
                'cancel_url' => $this->urlGen->toPage($slug),
            ];
        }

        $csrfToken = $this->csrf->generate(self::FORM);
        $prgId     = $this->prg->createId($this->urlGen->toPage($slug));

        $this->ctx->set('csrf_token',     $csrfToken);
        $this->ctx->set('prg_id',         $prgId);
        $this->ctx->set('ban_list',       $banList);
        $this->ctx->set('ban_routes',     $routeList);
        $this->ctx->set('has_routes',     $routeList !== []);
        $this->ctx->set('add_ban_routes', $routeOptions);
        $this->ctx->set('can_create',     $canCreate);
        $this->ctx->set('can_revoke',     $canRevoke);
        $this->ctx->set('can_configure',  $canConfigure);
        $this->ctx->set('has_bans',       $banList !== []);
        $selfUrl = $this->urlGen->toPage($slug);
        $this->ctx->set('base_url',       $selfUrl);
        $this->ctx->set('edit_url_prefix', $this->urlGen->paramPrefix($selfUrl, 'edit'));
        $this->setI18n();
    }

    // ── Helpers ───────────────────────────────────────────────────────────────

    /**
     * A ban's end as typed (UTC: "YYYY-MM-DD HH:MM", with or without seconds,
     * a "T" as the date picker sends it, or just a date), as the database
     * stores it. Null for none (permanent), false when it cannot be read.
     */
    private static function parseEnd(?string $raw): string|false|null
    {
        if ($raw === null || $raw === '') {
            return null;
        }
        $raw = str_replace('T', ' ', $raw);
        foreach (['!Y-m-d H:i:s', '!Y-m-d H:i', '!Y-m-d'] as $format) {
            $at = \DateTimeImmutable::createFromFormat($format, $raw, new \DateTimeZone('UTC'));
            $errors = \DateTimeImmutable::getLastErrors();
            if ($at !== false && ($errors === false || ($errors['warning_count'] === 0 && $errors['error_count'] === 0))) {
                return $at->format('Y-m-d H:i:s');
            }
        }
        return false;
    }

    /** The hex id of the account with this username (or this hex id), or ''. */
    private function userIdFor(string $usernameOrId): string
    {
        $found = $this->users->findByUsername($usernameOrId)->drainTo($this->collector)->valueOr(null);
        if (is_array($found) && is_string($found['id'] ?? null)) {
            return $found['id'];
        }
        if (preg_match('/\A[0-9a-f]{32}\z/i', $usernameOrId) === 1) {
            $byId = $this->users->findById(strtolower($usernameOrId))->drainTo($this->collector)->valueOr(null);
            return is_array($byId) ? strtolower($usernameOrId) : '';
        }
        return '';
    }

    /** @return array<string, list<array<string,mixed>>> */
    private function loadRoutes(): array
    {
        $raw = $this->config->getConfigArray('BanlistRepository', 'routes');
        /** @var array<string, list<array<string,mixed>>> $typed */
        $typed = $raw;
        return $typed;
    }

    /** @param array<string, mixed> $routes
     * @return Result<mixed>
     */
    private function saveRoutes(array $routes): Result
    {
        return $this->writer->write('BanlistRepository', [
            'BanlistRepository' => ['routes' => $routes],
        ]);
    }

    /** @param list<array<string,mixed>> $routes
     * @return list<array{key:string,name:string}>
     */
    private function buildRouteOptions(array $routes): array
    {
        $options = [];
        foreach ($routes as $r) {
            $options[] = ['key' => is_scalar($r['key'] ?? null) ? (string)$r['key'] : '', 'name' => is_scalar($r['name'] ?? null) ? (string)$r['name'] : ''];
        }
        return $options;
    }

    private function fmt(int $s): string
    {
        if ($s === 0) { return '0s'; }
        $out = []; $r = $s;
        foreach ([['y',31536000],['mo',2592000],['w',604800],['d',86400],
                  ['h',3600],['m',60],['s',1]] as [$u, $d]) {
            if ($r >= $d) { $v = intdiv($r, $d); $out[] = $v . $u; $r -= $v * $d; }
        }
        return implode(' ', array_slice($out, 0, 2));
    }

    private function setI18n(): void
    {
        $labels = [
            'admin_banlist_heading' => 'admin.nav.banlist',
            'label_id'              => 'admin.field.id',
            'label_type'            => 'admin.field.type',
            'label_value'           => 'admin.banlist.value',
            'label_value_hint'      => 'admin.banlist.value_hint',
            'label_reason'          => 'admin.field.reason',
            'label_route'           => 'admin.banlist.route',
            'label_end'             => 'admin.banlist.end',
            'label_end_hint'        => 'admin.banlist.end_hint',
            'label_status'          => 'admin.banlist.status',
            'label_active'          => 'admin.field.active',
            'label_actions'         => 'admin.field.actions',
            'label_new_ban'         => 'admin.banlist.new_ban',
            'label_no_bans'         => 'admin.banlist.no_bans',
            'label_routes'          => 'admin.banlist.routes',
            'label_routes_intro'    => 'admin.banlist.routes_intro',
            'label_no_routes'       => 'admin.banlist.no_routes',
            'label_round'           => 'admin.banlist.round',
            'label_new_round'       => 'admin.banlist.new_round',
            'label_penalty'         => 'admin.banlist.penalty',
            'label_penalty_hint'    => 'admin.banlist.penalty_hint',
            'label_max_tries'       => 'admin.banlist.max_tries',
            'label_max_tries_hint'  => 'admin.banlist.max_tries_hint',
            'label_check_win'       => 'admin.banlist.check_win',
            'label_check_win_hint'  => 'admin.banlist.check_win_hint',
            'label_enabled'         => 'admin.banlist.enabled',
            'label_new_route'       => 'admin.config.access.new_route_key',
            'label_new_route_hint'  => 'admin.banlist.new_route_hint',
            'type_ip'               => 'admin.banlist.type_ip',
            'type_email'            => 'admin.banlist.type_email',
            'type_user'             => 'admin.banlist.type_user',
            'type_nick'             => 'admin.banlist.type_nick',
            'btn_ban'               => 'admin.btn.ban',
            'btn_mercy'             => 'admin.btn.mercy',
            'btn_update'            => 'admin.btn.update',
            'btn_edit'              => 'admin.btn.edit',
            'btn_add'               => 'admin.btn.add',
            'btn_add_route'         => 'admin.banlist.add_route',
            'btn_delete'            => 'admin.btn.delete',
            'btn_cancel'            => 'admin.btn.cancel',
            'btn_activate'          => 'admin.btn.activate',
            'btn_deactivate'        => 'admin.btn.deactivate',
        ];
        foreach ($labels as $var => $key) {
            $this->ctx->set($var, $this->t->t($key));
        }
    }
}
