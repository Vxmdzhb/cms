<?php
declare(strict_types=1);

namespace AstrX\Admin\Controller;

use AstrX\User\Community\TrustService;
use AstrX\Admin\AuditLogger;
use AstrX\Auth\Gate;
use AstrX\Config\Config;
use AstrX\Config\ConfigWriter;
use AstrX\Csrf\CsrfHandler;
use AstrX\Http\Request;
use AstrX\Http\Response;
use AstrX\I18n\Translator;
use AstrX\Page\Page;
use AstrX\Result\DiagnosticsCollector;
use AstrX\Result\Result;
use AstrX\Routing\UrlGenerator;
use AstrX\Session\FlashBag;
use AstrX\Session\PrgHandler;
use AstrX\Template\TemplateVars;
use AstrX\User\UserGroup;
use AstrX\User\DeletionMode;
use AstrX\User\UserRepository;
use AstrX\User\UserResource;
use AstrX\User\UserService;
use AstrX\User\UserSession;
use AstrX\User\Zkp\ZkpService;
use AstrX\Kernel\AbstractController;
use AstrX\Admin\AdminPermission;
use AstrX\User\UserPermission;

/**
 * Admin users — user account management + user service configuration on one page.
 *
 * Moderation section (requires ADMIN_USERS):
 *   List all users. Inline edit: all fields, password hash, role, flags.
 *   Soft delete.
 *
 * Config section (requires ADMIN_CONFIG_USERS):
 *   UserService settings (registration, required fields, age limits,
 *   captcha policy, remember-me, username/password validation regexes).
 *   AvatarService settings (directory, max size, identicons toggle).
 *   IdenticonRenderer settings (size, tiles, colors, high_quality).
 *   Writes User.config.php and Identicon.config.php atomically.
 *
 * Each section only renders when the current user has the required permission.
 */
final class AdminUsersController extends AbstractController
{
    private const FORM = 'admin_users';

    public function __construct(
        DiagnosticsCollector                   $collector,
        private readonly TemplateVars $ctx,
        private readonly Request               $request,
        private readonly UserRepository        $userRepo,
        private readonly Config                $config,
        private readonly ConfigWriter          $writer,
        private readonly Gate                  $gate,
        private readonly CsrfHandler           $csrf,
        private readonly PrgHandler            $prg,
        private readonly FlashBag              $flash,
        private readonly Page                  $page,
        private readonly UrlGenerator          $urlGen,
        private readonly Translator            $t,
        private readonly UserService           $userService,
        private readonly UserSession           $session,
        private readonly AuditLogger           $audit,
        private readonly ZkpService            $zkp,
        private readonly TrustService          $trust,
    ) {
        parent::__construct($collector);
    }

    /** @return Result<mixed> */
    public function handle(): Result
    {
        $canManage = $this->gate->can(AdminPermission::USERS);
        $canConfig = $this->gate->can(AdminPermission::CONFIG_USERS);

        if (!$canManage && !$canConfig) {
            http_response_code(403);
            $this->ctx->set('admin_forbidden', true);
            $this->ctx->set('forbidden_message', $this->t->t('admin.forbidden'));
            return $this->ok();
        }

        $resolvedUrlId = $this->page->i18n
            ? $this->t->t($this->page->urlId, fallback: $this->page->urlId)
            : $this->page->urlId;
        $selfUrl = $this->urlGen->toPage($resolvedUrlId);

        $prgToken = $this->request->query()->get($this->prg->tokenQueryKey());
        if (is_string($prgToken) && $prgToken !== '') {
            $this->processForm($prgToken, $selfUrl, $canManage, $canConfig);
            Response::redirect($selfUrl)->send()->drainTo($this->collector);
            exit;
        }

        $this->buildContext($selfUrl, $canManage, $canConfig);
        return $this->ok();
    }

    // =========================================================================

    private function processForm(
        string $prgToken,
        string $selfUrl,
        bool   $canManage,
        bool   $canConfig,
    ): void {
        $posted     = $this->prg->pull($prgToken) ?? [];
        $csrfResult = $this->csrf->verify(self::FORM, self::mStr($posted, '_csrf', ''));
        if (!$csrfResult->isOk()) {
            $csrfResult->drainTo($this->collector);
            return;
        }

        $section = self::mStr($posted, 'section', 'manage');

        if ($section === 'manage' && $canManage) {
            $this->processManagement($posted);
            return;
        }

        if ($section === 'zkp' && $canConfig && $this->gate->can(AdminPermission::CONFIG_SYSTEM)) {
            $this->saveZkp($posted);
            return;
        }

        if (in_array($section, ['userservice', 'avatar', 'identicon'], true) && $canConfig) {
            $r = match ($section) {
                'userservice' => $this->saveUserService($posted),
                'avatar'      => $this->saveAvatar($posted),
                'identicon'   => $this->saveIdenticon($posted),
            };
            $r->drainTo($this->collector);
            if ($r->isOk()) {
                $this->flash->set('success', $this->t->t('admin.config.saved'));
                $this->audit->log('config.save', $section === 'identicon' ? 'Identicon.config.php' : 'User.config.php')->drainTo($this->collector);
            }
        }
    }

    /** @param array<string,mixed> $posted */
    private function saveZkp(array $posted): void
    {
        $enabled = self::mBool($posted, 'zkp_enabled');
        $lines = explode("\n", self::mStr($posted, 'zkp_origins', ''));
        $origins = [];
        foreach ($lines as $line) {
            $origin = trim($line);
            if ($origin === '') { continue; }
            if (!ZkpService::validOrigin($origin)) {
                $this->flash->set('error', $this->t->t('admin.zkp.bad_origin'));
                return;
            }
            if (!in_array($origin, $origins, true)) { $origins[] = $origin; }
        }
        $ttl = filter_var($posted['zkp_ttl'] ?? null, FILTER_VALIDATE_INT);
        $help = trim(self::mStr($posted, 'zkp_help', ''));
        if ($enabled && $origins === []) {
            $this->flash->set('error', $this->t->t('admin.zkp.need_origin'));
            return;
        }
        if ($ttl === false || $ttl < ZkpService::MIN_TTL || $ttl > ZkpService::MAX_TTL) {
            $this->flash->set('error', $this->t->t('admin.zkp.bad_ttl'));
            return;
        }
        if (!ZkpService::validHelpUrl($help)) {
            $this->flash->set('error', $this->t->t('admin.zkp.bad_help'));
            return;
        }
        $saved = $this->writer->write('User', ['ZkpService' => [
            'enabled' => $enabled, 'origins' => $origins, 'challenge_ttl' => $ttl, 'help_url' => $help,
        ]])->drainTo($this->collector);
        if (!$saved->isOk()) {
            $this->flash->set('error', $this->t->t('admin.zkp.save_failed'));
            return;
        }
        $this->flash->set('success', $this->t->t('admin.config.saved'));
        $this->audit->log('config.save', 'User.config.php / ZkpService')->drainTo($this->collector);
    }

    // ── User management ───────────────────────────────────────────────────────

    /** @param array<string, mixed> $posted */
    private function processManagement(array $posted): void
    {
        $action = self::mStr($posted, 'action', '');
        $hexId  = self::mStr($posted, 'user_id', '');
        if ($hexId === '') {
            $this->flash->set('error', $this->t->t('admin.users.invalid_id'));
            return;
        }

        // Explicit user-not-found handling.
        $targetResult = $this->userRepo->findById($hexId);
        if (!$targetResult->isOk()) {
            $targetResult->drainTo($this->collector);
            $this->flash->set('error', $this->t->t('admin.users.lookup_failed'));
            return;
        }
        $targetData = $targetResult->unwrap();
        if (!is_array($targetData)) {
            $this->flash->set('error', $this->t->t('admin.users.not_found'));
            return;
        }
        // A TYPED resource, not `(object) $targetData`. The \stdClass a cast
        // produces is registered to CommentPolicy, which has no arm for any
        // user.* permission, so USER_EDIT_ANY / USER_DELETE_ANY / USER_PROMOTE
        // were all decided by the role grant alone and UserPolicy never ran.
        $target = UserResource::fromRow($targetData);
        if ($this->gate->cannot(UserPermission::EDIT_ANY, $target)) {
            $this->flash->set('error', $this->t->t('admin.users.permission_denied'));
            return;
        }

        switch ($action) {
            case 'update':
                // Password hashing delegated to UserService. The "hash it" box
                // is ticked by default, so a typed password is hashed; unticked,
                // the value must already be a password_hash() hash and is stored
                // as is. Not trimmed: spaces can be part of a password.
                $rawPassword = self::mStr($posted, 'password', '');
                $hashIt      = self::mBool($posted, 'hash_password');

                // FIX H6: role (`type`) privilege-escalation guard. USER_EDIT_ANY
                // (checked above) is NOT enough to change a user's group. A role
                // change is only allowed when the acting user holds USER_PROMOTE,
                // the new group value is <= the acting user's own group value, and
                // it is not a self-promotion to a higher group. Without this, any
                // editor could raise `type` straight from POST.
                $postedType  = self::mInt($posted, 'type', 0);
                $currentType = $target->type->value;
                if ($postedType !== $currentType) {
                    // Compare by PRIVILEGE RANK, not the raw enum value: UserGroup
                    // values are not privilege-ordered (USER=0, ADMIN=1, MOD=2,
                    // GUEST=3), so a numeric `<=` would let a MOD mint an ADMIN.
                    $newGroup    = UserGroup::tryFrom($postedType);
                    $actingRank  = $this->session->userType()->rank();
                    $currentRank = $target->type->rank();
                    $isSelf      = strtolower($hexId) === strtolower($this->session->userId());
                    $promotionAllowed =
                        $newGroup !== null                                    // must be a real group
                        && $this->gate->can(UserPermission::PROMOTE, $target) // must hold USER_PROMOTE
                        && $newGroup->rank() <= $actingRank                    // never above the actor's own rank
                        && !($isSelf && $newGroup->rank() > $currentRank);     // no self-promotion to a higher rank
                    if (!$promotionAllowed) {
                        $this->flash->set('error', $this->t->t('admin.users.promote_denied'));
                        return;
                    }
                }

                // The password is checked before anything is written, then
                // saved in the same statement as the rest of the account: a
                // password the policy refuses leaves the whole account as it
                // was, rather than the profile changed and the password not.
                $passwordHash = null;
                if ($rawPassword !== '') {
                    $hashed = $this->userService->adminPasswordHash($rawPassword, $hashIt);
                    if (!$hashed->isOk()) {
                        $hashed->drainTo($this->collector);
                        $this->flash->set('error', $this->t->t(
                            $hashIt ? 'admin.users.password_failed' : 'admin.users.hash_failed'
                        ));
                        return;
                    }
                    $passwordHash = $hashed->unwrap();
                }
                // A typed password signs the account's sessions out; an imported
                // hash (a restore) does not. See UserService::adminSetPassword.
                $evict = $passwordHash !== null && $hashIt;

                $r = $this->userRepo->adminUpdate(
                    $hexId,
                    trim(self::mStr($posted, 'username', '')),
                    $passwordHash,
                    self::mNullableTrimmed($posted, 'mailbox'),
                    self::mNullableTrimmed($posted, 'email'),
                    self::mNullableTrimmed($posted, 'display_name'),
                    $postedType,
                    self::mNullableTrimmed($posted, 'birth'),
                    self::mInt($posted, 'login_attempts', 0),
                    self::mBool($posted, 'verified'),
                    self::mBool($posted, 'deleted'),
                    self::mNullableTrimmed($posted, 'created_at'),
                    self::mNullableTrimmed($posted, 'last_access'),
                    $evict,
                );
                $r->drainTo($this->collector);

                if ($r->isOk() && $passwordHash !== null) {
                    if ($evict) {
                        $this->userService->keepOwnSession($hexId);
                    }
                    $this->audit->log('user.password', "user:{$hexId}")->drainTo($this->collector);
                }
                if ($r->isOk()) {
                    $this->flash->set('success', $this->t->t('admin.users.updated'));
                    $this->audit->log('user.update', "user:{$hexId}")->drainTo($this->collector);
                }
                break;

            case 'delete':
                if ($this->gate->cannot(UserPermission::DELETE_ANY, $target)) {
                    $this->flash->set('error', $this->t->t('admin.users.permission_denied'));
                    return;
                }
                $modeRaw  = self::mStr($posted, 'deletion_mode', DeletionMode::SOFT_REDACT->value);
                $delMode  = DeletionMode::tryFrom($modeRaw) ?? DeletionMode::SOFT_REDACT;
                $r = $this->userService->delete(
                    hexId:         $hexId,
                    mode:          $delMode,
                    adminBypass:   true,
                );
                $r->drainTo($this->collector);
                if ($r->isOk()) {
                    $this->flash->set('success', $this->t->t('admin.users.deleted'));
                    $this->audit->log('user.delete', "user:{$hexId}")->drainTo($this->collector);
                }
                break;

            case 'trust':
                // An admin's fixed trust level, or '' to work it out again
                // from the account's age, comments and upheld reports.
                $raw   = self::mStr($posted, 'trust_override', '');
                $level = ctype_digit($raw) ? TrustService::clamp((int) $raw) : null;
                if ($this->trust->setOverride($hexId, $level)) {
                    $this->flash->set('success', $this->t->t('admin.users.trust_saved'));
                    $this->audit->log('user.trust', "user:{$hexId}", $level === null ? 'auto' : (string) $level)
                        ->drainTo($this->collector);
                } else {
                    $this->flash->set('error', $this->t->t('admin.users.trust_failed'));
                }
                break;

            case 'force_logout':
                // Evict ALL of the target's live sessions immediately by
                // bumping their session epoch — the per-request re-validation then
                // drops each session on its next request. USER_EDIT_ANY (required
                // above) gates this; it does not delete or alter the account.
                $r = $this->userRepo->bumpSessionEpoch($hexId);
                $r->drainTo($this->collector);
                if ($r->isOk()) {
                    $this->flash->set('success', $this->t->t('admin.users.force_logout_done'));
                    $this->audit->log('user.force_logout', "user:{$hexId}")->drainTo($this->collector);
                }
                break;
        }
    }

    // ── Config savers ─────────────────────────────────────────────────────────

    /** @param array<string, mixed> $p
     * @return Result<mixed>
     */
    private function saveUserService(array $p): Result
    {
        // R10 RBAC-F2 (MED): captcha enforcement (login/register/recover), the
        // unverified-login bypass, and the username/password strength regexes are
        // SECURITY policy, not routine user management. admin.config.users (a MOD
        // may hold it) scopes user management; weakening these anti-abuse controls
        // is a system decision. For a non-system actor, PRESERVE the current
        // on-disk values so a MOD's save can neither disable a captcha (which would
        // open login brute-force / registration spam), permit unverified logins,
        // nor relax the password policy. Same fail-safe-preserve pattern the
        // login_lockout_* keys already use, and the site_url gate.
        $maySetAuthPolicy = $this->gate->can(AdminPermission::CONFIG_SYSTEM);
        $sections = [
            'UserService' => [
                'token_expiration_time'          => max(60, self::mInt($p, 'token_expiration_time', 21600)),
                'allow_register'                 => self::mBool($p, 'allow_register'),
                'allow_login_non_verified_users' => $maySetAuthPolicy
                    ? self::mBool($p, 'allow_login_non_verified_users')
                    : $this->config->getConfigBool('UserService', 'allow_login_non_verified_users', false),
                'require_email'                  => self::mBool($p, 'require_email'),
                'mailbox_is_username'            => self::mBool($p, 'mailbox_is_username'),
                'require_recovery_email'         => self::mBool($p, 'require_recovery_email'),
                'send_verification_email'        => self::mBool($p, 'send_verification_email'),
                'send_password_reset_email'      => self::mBool($p, 'send_password_reset_email'),
                'require_display_name'           => self::mBool($p, 'require_display_name'),
                'require_birth_date'             => self::mBool($p, 'require_birth_date'),
                'case_sensitive_usernames'       => self::mBool($p, 'case_sensitive_usernames'),
                'minimum_age'                    => max(0, self::mInt($p, 'minimum_age', 0)),
                'maximum_age'                    => max(0, self::mInt($p, 'maximum_age', 0)),
                // Fall back to ALWAYS, not ON_X_FAILED: a missing field or key must never
                // pick the mode whose threshold the attacker controls (their own session
                // counter).
                'login_captcha_type'             => $maySetAuthPolicy
                    ? self::mInt($p, 'login_captcha_type', UserService::CAPTCHA_SHOW_ALWAYS)
                    : $this->config->getConfigInt('UserService', 'login_captcha_type', UserService::CAPTCHA_SHOW_ALWAYS),
                'login_captcha_attempts'         => max(1, self::mInt($p, 'login_captcha_attempts', 3)),
                // The brute-force lockout has no form field yet; keep the values on disk so
                // saving this page doesn't drop them.
                'login_lockout_threshold'        => max(0, $this->config->getConfigInt('UserService', 'login_lockout_threshold', 10)),
                'login_lockout_cooldown'         => max(1, $this->config->getConfigInt('UserService', 'login_lockout_cooldown', 900)),
                'register_captcha_type'          => $maySetAuthPolicy
                    ? self::mInt($p, 'register_captcha_type', UserService::CAPTCHA_SHOW_ALWAYS)
                    : $this->config->getConfigInt('UserService', 'register_captcha_type', UserService::CAPTCHA_SHOW_ALWAYS),
                'recover_captcha_type'           => $maySetAuthPolicy
                    ? self::mInt($p, 'recover_captcha_type', UserService::CAPTCHA_SHOW_ALWAYS)
                    : $this->config->getConfigInt('UserService', 'recover_captcha_type', UserService::CAPTCHA_SHOW_ALWAYS),
                'remember_me_time'               => max(0, self::mInt($p, 'remember_me_time', 2592000)),
                'username_regex'                 => $maySetAuthPolicy
                    ? $this->parseRegexTable($p, 'username')
                    : $this->config->getConfigArray('UserService', 'username_regex', []),
                'password_regex'                 => $maySetAuthPolicy
                    ? $this->parseRegexTable($p, 'password')
                    : $this->config->getConfigArray('UserService', 'password_regex', []),
            ],
        ];
        // The site's address and name, the base of every emailed link, are in
        // Admin > System (ADMIN_CONFIG_SYSTEM): a MOD, who may edit this page,
        // cannot repoint auth links to another host.
        return $this->writer->write('User', array_merge($this->loadUserConfig(), $sections));
    }

    /** @param array<string, mixed> $p
     * @return Result<mixed>
     */
    private function saveAvatar(array $p): Result
    {
        return $this->writer->write('User', array_merge(
            $this->loadUserConfig(),
            ['AvatarService' => [
                // avatar_dir is system-level (repoints where avatars are
                // written/served); a MOD (admin.config.users) must not relocate it,
                // so preserve the on-disk value for a non-system actor.
                'avatar_dir'       => $this->gate->can(AdminPermission::CONFIG_SYSTEM)
                    ? trim(self::mStr($p, 'avatar_dir', ''))
                    : $this->config->getConfigString('AvatarService', 'avatar_dir', ''),
                'avatar_file_size' => max(1024, self::mInt($p, 'avatar_file_size', 1048576)),
                'use_identicons'   => self::mBool($p, 'use_identicons'),
            ]]
        ));
    }

    /** @param array<string, mixed> $p
     * @return Result<mixed>
     */
    private function saveIdenticon(array $p): Result
    {
        return $this->writer->write('Identicon', [
            'IdenticonRenderer' => [
                'size'         => max(16, self::mInt($p, 'size', 256)),
                'tiles'        => max(2,  self::mInt($p, 'tiles', 6)),
                'colors'       => max(1,  self::mInt($p, 'colors', 1)),
                'high_quality' => self::mBool($p, 'high_quality'),
            ],
        ]);
    }

    // ── Context builder ───────────────────────────────────────────────────────

    private function buildContext(string $selfUrl, bool $canManage, bool $canConfig): void
    {
        $csrfToken = $this->csrf->generate(self::FORM);
        $prgId     = $this->prg->createId($selfUrl);

        $this->ctx->set('can_manage',  $canManage);
        $this->ctx->set('can_config',  $canConfig);
        $this->ctx->set('base_url',    $selfUrl);
        $this->ctx->set('edit_url_prefix', $this->urlGen->paramPrefix($selfUrl, 'edit'));
        $this->ctx->set('csrf_token',  $csrfToken);
        $this->ctx->set('prg_id',      $prgId);

        if ($canManage) {
            $editId     = (is_scalar($vedit = $this->request->query()->get('edit') ?? '') ? (string)$vedit : '');
            $listResult = $this->userRepo->listAll();
            $listResult->drainTo($this->collector);
            /** @var list<array<string,mixed>> $rawList */
            $rawList  = $listResult->isOk() ? $listResult->unwrap() : [];

            $userList = [];
            foreach ($rawList as $row) {
                // A locked account refuses even the right password with the
                // generic "Incorrect username or password"; say so here.
                $lockedUntil = is_string($row['locked_until'] ?? null) ? $row['locked_until'] : '';
                $row['locked_note'] = $lockedUntil !== ''
                    ? $this->t->t('admin.users.locked_until', ['time' => $lockedUntil])
                    : '';
                $isEditing = ($editId !== '' && $row['id'] === $editId);
                if ($isEditing) {
                    $full = $this->userRepo->adminFindById($editId);
                    $full->drainTo($this->collector);
                    /** @var array<string,mixed> $fd */
                    $fd = ($full->isOk() && $full->unwrap() !== null) ? $full->unwrap() : $row;
                    $typeV = $fd['type'] ?? 0;
                    $fd['type_options'] = $this->buildTypeOptions(is_int($typeV) ? $typeV : (is_numeric($typeV) ? (int)$typeV : 0));
                    $fd['locked_note']  = $row['locked_note'];
                    $facts    = $this->trust->facts($editId);
                    $override = $facts['override'] ?? null;
                    $fd['trust_now'] = $this->t->t(TrustService::NAME_KEYS[$this->trust->levelOf($editId)]);
                    $opts = [['value' => '', 'name' => $this->t->t('admin.users.trust_auto'), 'selected' => $override === null]];
                    foreach (TrustService::NAME_KEYS as $lv => $key) {
                        $opts[] = ['value' => (string) $lv, 'name' => $lv . ' · ' . $this->t->t($key), 'selected' => $override === $lv];
                    }
                    $fd['trust_options'] = $opts;
                    $row['editing'] = [$fd];
                } else {
                    $row['editing'] = false;
                }
                $userList[] = $row;
            }
            $this->ctx->set('user_list', $userList);
        }

        if ($canConfig) {
            $canSetZkp = $this->gate->can(AdminPermission::CONFIG_SYSTEM);
            $this->ctx->set('can_set_zkp', $canSetZkp);
            if ($canSetZkp) {
                foreach (['heading', 'enable', 'origins', 'hint', 'help', 'ttl', 'observed'] as $label) {
                    $this->ctx->set('zkp_label_' . $label, $this->t->t('admin.zkp.' . $label));
                }
                $this->ctx->set('zkp_status', $this->t->t('admin.zkp.status.' . $this->zkp->configurationStatus()));
                $this->ctx->set('zkp_request_origin', $this->zkp->requestOrigin());
                $this->ctx->set('cfg_zkp_enabled', $this->config->getConfigBool('ZkpService', 'enabled', false));
                $origins = array_filter($this->config->getConfigArray('ZkpService', 'origins', []), 'is_string');
                $this->ctx->set('cfg_zkp_origins', implode("\n", $origins));
                $this->ctx->set('cfg_zkp_help', $this->config->getConfigString('ZkpService', 'help_url', ''));
                $this->ctx->set('cfg_zkp_ttl', $this->config->getConfigInt('ZkpService', 'challenge_ttl', ZkpService::DEFAULT_TTL));
            }
            $captchaOpts = [
                ['value' => UserService::CAPTCHA_SHOW_ALWAYS,      'label' => $this->t->t('admin.config.users.captcha_always')],
                ['value' => UserService::CAPTCHA_SHOW_NEVER,       'label' => $this->t->t('admin.config.users.captcha_never')],
                ['value' => UserService::CAPTCHA_SHOW_ON_X_FAILED, 'label' => $this->t->t('admin.config.users.captcha_on_fail')],
            ];
            $loginType    = $this->config->getConfigInt('UserService', 'login_captcha_type',    UserService::CAPTCHA_SHOW_ON_X_FAILED);
            $registerType = $this->config->getConfigInt('UserService', 'register_captcha_type', UserService::CAPTCHA_SHOW_ALWAYS);
            $recoverType  = $this->config->getConfigInt('UserService', 'recover_captcha_type',  UserService::CAPTCHA_SHOW_ALWAYS);
            /** @param array<string,mixed>[] $o */
            $sel = function (mixed $v, array $o): array {
                return array_map(function (mixed $x) use ($v): mixed {
                    if (!is_array($x)) { return $x; }
                    /** @var array<string,mixed> $x */
                    return array_merge($x, ['selected' => $x['value'] === $v]);
                }, $o);
            };

            $this->ctx->set('cfg_token_expiration_time',          $this->config->getConfigInt('UserService', 'token_expiration_time',          21600));
            $this->ctx->set('cfg_allow_register',                 $this->config->getConfigBool('UserService', 'allow_register',                 true));
            $this->ctx->set('cfg_allow_login_non_verified_users', $this->config->getConfigBool('UserService', 'allow_login_non_verified_users', true));
            $this->ctx->set('cfg_require_email',                  $this->config->getConfigBool('UserService', 'require_email',                  true));
            $this->ctx->set('cfg_mailbox_is_username',            $this->config->getConfigBool('UserService', 'mailbox_is_username',            true));
            $this->ctx->set('cfg_require_recovery_email',         $this->config->getConfigBool('UserService', 'require_recovery_email',         false));
            // Email transactional flags
            $this->ctx->set('cfg_send_verification_email',        $this->config->getConfigBool('UserService', 'send_verification_email',        true));
            $this->ctx->set('cfg_send_password_reset_email',      $this->config->getConfigBool('UserService', 'send_password_reset_email',      true));
            $this->ctx->set('cfg_require_display_name',           $this->config->getConfigBool('UserService', 'require_display_name',           false));
            $this->ctx->set('cfg_require_birth_date',             $this->config->getConfigBool('UserService', 'require_birth_date',             false));
            $this->ctx->set('cfg_case_sensitive_usernames',       $this->config->getConfigBool('UserService', 'case_sensitive_usernames',       false));
            $this->ctx->set('cfg_minimum_age',                    $this->config->getConfigInt('UserService', 'minimum_age',                    0));
            $this->ctx->set('cfg_maximum_age',                    $this->config->getConfigInt('UserService', 'maximum_age',                    0));
            $this->ctx->set('cfg_login_captcha_attempts',         $this->config->getConfigInt('UserService', 'login_captcha_attempts',         3));
            $this->ctx->set('cfg_remember_me_time',               $this->config->getConfigInt('UserService', 'remember_me_time',               2592000));
            $this->ctx->set('login_captcha_options',    $sel($loginType,    $captchaOpts));
            $this->ctx->set('register_captcha_options', $sel($registerType, $captchaOpts));
            $this->ctx->set('recover_captcha_options',  $sel($recoverType,  $captchaOpts));

            $usernameRulesRaw = $this->config->getConfigArray('UserService', 'username_regex');
            $passwordRulesRaw = $this->config->getConfigArray('UserService', 'password_regex');
            /** @phpstan-var array<int,array<string,mixed>> $usernameRulesTyped */
            $usernameRulesTyped = $usernameRulesRaw;
            /** @phpstan-var array<int,array<string,mixed>> $passwordRulesTyped */
            $passwordRulesTyped = $passwordRulesRaw;
            $this->ctx->set('username_regex_list', $this->flattenRegex($usernameRulesTyped));
            $this->ctx->set('password_regex_list', $this->flattenRegex($passwordRulesTyped));
            $this->ctx->set('has_username_regex',  $usernameRulesRaw !== []);
            $this->ctx->set('has_password_regex',  $passwordRulesRaw !== []);

            $this->ctx->set('cfg_avatar_dir',            $this->config->getConfigString('AvatarService',      'avatar_dir',       ''));
            $this->ctx->set('cfg_avatar_file_size',      $this->config->getConfigInt('AvatarService',      'avatar_file_size',  1048576));
            $this->ctx->set('cfg_use_identicons',        $this->config->getConfigBool('AvatarService',      'use_identicons',    true));
            $this->ctx->set('cfg_identicon_size',        $this->config->getConfigInt('IdenticonRenderer',  'size',              256));
            $this->ctx->set('cfg_identicon_tiles',       $this->config->getConfigInt('IdenticonRenderer',  'tiles',             6));
            $this->ctx->set('cfg_identicon_colors',      $this->config->getConfigInt('IdenticonRenderer',  'colors',            1));
            $this->ctx->set('cfg_identicon_high_quality',$this->config->getConfigBool('IdenticonRenderer',  'high_quality',      true));
        }

        $this->setI18n($canManage, $canConfig);
    }

    // ── Helpers ───────────────────────────────────────────────────────────────

    /** @return list<array{value:int,name:string,selected:bool}> */
    private function buildTypeOptions(int $current): array
    {
        return array_map(
            fn(UserGroup $g) => ['value' => $g->value, 'name' => $g->name, 'selected' => $g->value === $current],
            UserGroup::cases()
        );
    }

    /**
     * @param array<string, mixed> $p
     * @return array<int, array{regex:string,enabled:bool,checking_for:bool,message:string}>
     */
    private function parseRegexTable(array $p, string $prefix): array
    {
        $keys        = (array) ($p[$prefix . '_regex_key']          ?? []);
        $patterns    = (array) ($p[$prefix . '_regex_pattern']      ?? []);
        $checkingFor = (array) ($p[$prefix . '_regex_checking_for'] ?? []);
        $enabled     = (array) ($p[$prefix . '_regex_enabled']      ?? []);
        $messages    = (array) ($p[$prefix . '_regex_message']      ?? []);

        $result = [];
        foreach ($keys as $i => $key) {
            $k = is_int($key) ? $key : (is_numeric($key) ? (int)$key : 0);
            if ($k <= 0) { continue; }
            $patRaw = $patterns[$i] ?? '';
            $pattern = trim(is_scalar($patRaw) ? (string)$patRaw : '');
            // Reject an uncompilable pattern at save: storing a malformed
            // regex would 500 every subsequent registration / password change when
            // checkRegex runs it. Skip it here so it never reaches disk.
            if ($pattern === '' || @preg_match($pattern, '') === false) { continue; }
            $msgRaw = $messages[$i] ?? '';
            $result[$k] = [
                'regex'        => $pattern,
                'enabled'      => isset($enabled[$i]),
                'checking_for' => isset($checkingFor[$i]),
                'message'      => trim(is_scalar($msgRaw) ? (string)$msgRaw : ''),
            ];
        }
        return $result;
    }

    /** @return array<string, array<string, mixed>> */
    private function loadUserConfig(): array
    {
        return $this->writer->readSiteFile('User');
    }

    /**
     * @param array<int,array<string,mixed>> $rules
     * @return list<array<string,mixed>>
     */
    private function flattenRegex(array $rules): array
    {
        $list = [];
        foreach ($rules as $key => $rule) {
            $list[] = [
                'key'          => $key,
                'regex'        => self::mStr($rule, 'regex', ''),
                'enabled'      => (bool)   ($rule['enabled']      ?? true),
                'checking_for' => self::mBool($rule, 'checking_for'),
                'message'      => self::mStr($rule, 'message', ''),
            ];
        }
        return $list;
    }

    private function setI18n(bool $canManage, bool $canConfig): void
    {
        $this->ctx->set('admin_users_heading', $this->t->t('admin.nav.users'));

        if ($canManage) {
            $this->ctx->set('label_id',             $this->t->t('admin.field.id'));
            $this->ctx->set('label_username',       $this->t->t('admin.field.username'));
            $this->ctx->set('label_display_name',   $this->t->t('admin.users.display_name'));
            $this->ctx->set('label_mailbox',        $this->t->t('admin.users.mailbox'));
            $this->ctx->set('label_email',          $this->t->t('admin.users.email'));
            $this->ctx->set('label_password',       $this->t->t('admin.users.password'));
            $this->ctx->set('label_hash_password',  $this->t->t('admin.users.hash_password'));
            $this->ctx->set('label_password_hint',  $this->t->t('admin.users.password_hint'));
            $this->ctx->set('label_birth',          $this->t->t('admin.users.birth'));
            $this->ctx->set('label_type',           $this->t->t('admin.field.type'));
            $this->ctx->set('label_verified',       $this->t->t('admin.field.verified'));
            $this->ctx->set('label_deleted',        $this->t->t('admin.field.deleted'));
            $this->ctx->set('label_login_attempts', $this->t->t('admin.users.login_attempts'));
            $this->ctx->set('label_last_access',    $this->t->t('admin.users.last_access'));
            $this->ctx->set('label_created_at',     $this->t->t('admin.field.date'));
            $this->ctx->set('label_token_hash',     $this->t->t('admin.users.token_hash'));
            $this->ctx->set('label_token_type',     $this->t->t('admin.users.token_type'));
            $this->ctx->set('label_token_used',     $this->t->t('admin.users.token_used'));
            $this->ctx->set('label_token_expires',  $this->t->t('admin.users.token_expires'));
            // The token fields are shown, not edited: Save never wrote them.
            $this->ctx->set('label_token',          $this->t->t('admin.users.token'));
            $this->ctx->set('label_yes',            $this->t->t('admin.users.yes'));
            $this->ctx->set('label_no',             $this->t->t('admin.users.no'));
            $this->ctx->set('label_actions',        $this->t->t('admin.field.actions'));
            $this->ctx->set('btn_update',           $this->t->t('admin.btn.update'));
            $this->t->load('User');
            $this->ctx->set('label_trust',          $this->t->t('admin.users.trust'));
            $this->ctx->set('label_trust_hint',     $this->t->t('admin.users.trust_hint'));
            $this->ctx->set('btn_trust_save',       $this->t->t('admin.users.trust_save'));
            $this->ctx->set('btn_delete',           $this->t->t('admin.btn.delete'));
            $this->ctx->set('btn_edit',             $this->t->t('admin.btn.edit'));
            $this->ctx->set('btn_force_logout',     $this->t->t('admin.users.force_logout'));
            $this->ctx->set('force_logout_help',    $this->t->t('admin.users.force_logout_help'));
            $this->ctx->set('btn_cancel',           $this->t->t('admin.btn.cancel'));
            // The delete form's mode picker and the legend under the table.
            $this->ctx->set('deletion_mode_help',           $this->t->t('deletion_mode_help'));
            $this->ctx->set('label_deletion_mode',          $this->t->t('admin.users.deletion_mode'));
            $this->ctx->set('deletion_mode_legend_heading', $this->t->t('deletion_mode_legend_heading'));
            // A missing or empty translation falls back to the mode's own name,
            // so no choice is ever blank, and one warning says what is missing.
            $missing = false;
            foreach (['soft_redact', 'hard_redact', 'keep_visible', 'keep_suspended', 'full_delete'] as $mode) {
                foreach (['deletion_mode_' . $mode, 'deletion_mode_' . $mode . '_desc'] as $entry) {
                    $text = $this->t->t($entry, fallback: '');
                    if (trim($text) === '') {
                        $missing = true;
                        $text = str_replace('_', ' ', $mode);
                    }
                    $this->ctx->set($entry, $text);
                }
            }
            if ($missing) {
                $this->flash->set('warning', $this->t->t('admin.users.missing_deletion_labels',
                    fallback: 'Some account deletion labels are missing in this language.'));
            }
        }

        if ($canConfig) {
            $this->ctx->set('section_config_heading',              $this->t->t('admin.config.users.heading'));
            $this->ctx->set('section_userservice',                 $this->t->t('admin.config.users.userservice'));
            $this->ctx->set('section_avatar',                      $this->t->t('admin.config.users.avatar'));
            $this->ctx->set('section_identicon',                   $this->t->t('admin.config.users.identicon'));
            $this->ctx->set('label_token_expiration_time',         $this->t->t('admin.config.field.token_expiration_time'));
            $this->ctx->set('label_allow_register',                $this->t->t('admin.config.field.allow_register'));
            $this->ctx->set('label_allow_login_non_verified_users',$this->t->t('admin.config.field.allow_login_non_verified_users'));
            $this->ctx->set('label_require_email',                 $this->t->t('admin.config.field.require_email_user'));
            $this->ctx->set('label_mailbox_is_username',           $this->t->t('admin.config.field.mailbox_is_username'));
            $this->ctx->set('label_require_recovery_email',        $this->t->t('admin.config.field.require_recovery_email'));
            // Email transactional flags
            $this->ctx->set('label_send_verification_email',       $this->t->t('admin.config.field.send_verification_email'));
            $this->ctx->set('label_send_password_reset_email',     $this->t->t('admin.config.field.send_password_reset_email'));
            $this->ctx->set('section_email_settings',              $this->t->t('admin.config.users.email_settings'));
            $this->ctx->set('label_require_display_name',          $this->t->t('admin.config.field.require_display_name'));
            $this->ctx->set('label_require_birth_date',            $this->t->t('admin.config.field.require_birth_date'));
            $this->ctx->set('label_case_sensitive_usernames',      $this->t->t('admin.config.field.case_sensitive_usernames'));
            $this->ctx->set('label_minimum_age',                   $this->t->t('admin.config.field.minimum_age'));
            $this->ctx->set('label_maximum_age',                   $this->t->t('admin.config.field.maximum_age'));
            $this->ctx->set('label_login_captcha_type',            $this->t->t('admin.config.field.login_captcha_type'));
            $this->ctx->set('label_login_captcha_attempts',        $this->t->t('admin.config.field.login_captcha_attempts'));
            $this->ctx->set('label_register_captcha_type',         $this->t->t('admin.config.field.register_captcha_type'));
            $this->ctx->set('label_recover_captcha_type',          $this->t->t('admin.config.field.recover_captcha_type'));
            $this->ctx->set('label_remember_me_time',              $this->t->t('admin.config.field.remember_me_time'));
            $this->ctx->set('label_username_regex',                $this->t->t('admin.config.field.username_regex'));
            $this->ctx->set('label_password_regex',                $this->t->t('admin.config.field.password_regex'));
            $this->ctx->set('label_regex_key',                     $this->t->t('admin.config.field.regex_key'));
            $this->ctx->set('label_regex_pattern',                 $this->t->t('admin.config.field.regex_pattern'));
            $this->ctx->set('label_regex_checking_for',            $this->t->t('admin.config.field.regex_checking_for'));
            $this->ctx->set('label_regex_enabled',                 $this->t->t('admin.config.field.regex_enabled'));
            $this->ctx->set('label_regex_message',                 $this->t->t('admin.config.field.regex_message'));
            $this->ctx->set('label_avatar_dir',                    $this->t->t('admin.config.field.avatar_dir'));
            $this->ctx->set('label_avatar_file_size',              $this->t->t('admin.config.field.avatar_file_size'));
            $this->ctx->set('label_use_identicons',                $this->t->t('admin.config.field.use_identicons'));
            $this->ctx->set('label_identicon_size',                $this->t->t('admin.config.field.identicon_size'));
            $this->ctx->set('label_identicon_tiles',               $this->t->t('admin.config.field.identicon_tiles'));
            $this->ctx->set('label_identicon_colors',              $this->t->t('admin.config.field.identicon_colors'));
            $this->ctx->set('label_identicon_high_quality',        $this->t->t('admin.config.field.identicon_high_quality'));
            $this->ctx->set('btn_save',                            $this->t->t('admin.btn.save'));
            $this->ctx->set('btn_add_regex',                       $this->t->t('admin.config.comments.add_regex'));
            $this->ctx->set('btn_delete',                          $this->t->t('admin.btn.delete'));
        }
    }
}
