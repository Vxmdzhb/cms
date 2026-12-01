<?php
declare(strict_types=1);

namespace AstrX\Admin\Controller;

use AstrX\Admin\AuditLogger;
use AstrX\Auth\Gate;
use AstrX\Config\ConfigWriter;
use AstrX\Csrf\CsrfHandler;
use AstrX\Http\Request;
use AstrX\I18n\Translator;
use AstrX\Invite\InviteService;
use AstrX\Page\Page;
use AstrX\Result\DiagnosticsCollector;
use AstrX\Result\Result;
use AstrX\Routing\UrlGenerator;
use AstrX\Session\FlashBag;
use AstrX\Session\PrgHandler;
use AstrX\Template\TemplateVars;
use AstrX\User\Ban\BanlistRepository;
use AstrX\User\Community\TrustService;
use AstrX\User\UserGroup;
use AstrX\User\UserRepository;
use AstrX\User\UserSession;
use AstrX\Kernel\AbstractController;
use AstrX\Admin\AdminPermission;

/**
 * Admin — invitations: a no-JavaScript page to mint one-time invite codes for
 * invite-only registration and to revoke unused ones. PRG + CSRF like the other
 * admin editors.
 *
 * Entry is gated on ADMIN_ACCESS (a MOD may view), but minting/revoking codes is
 * re-gated on ADMIN_CONFIG_ACCESS — issuing an invite grants site access, so a
 * view-only moderator must not be able to mint them. Mirrors AdminContent
 * controller's ADMIN_PAGES re-gate under a weaker entry gate.
 *
 * The page also holds the invitation settings (sign-up by invite only, and
 * whether and how members may invite), and the invitation tree: who invited
 * whom. The tree opens at the accounts nobody invited, a few levels deep; a
 * name opens the tree at that account, with the chain of inviters above it
 * (?who=<id>), and the search box finds an account by username.
 *
 * Opened at an account, the tree can be moderated: a note on the account
 * (shown beside it wherever the tree shows it, and above its branch), and a
 * ban of the account, of it and the accounts it invited, or of its whole
 * branch, in one step. A ban here is a permanent site-wide account ban, as
 * Admin → Banlist makes them; the banned accounts' unused codes are deleted
 * and their sessions ended. Admins, moderators and your own account are
 * skipped. Banning needs ADMIN_BAN_CREATE as well.
 *
 * @phpstan-import-type TreeNode from InviteService
 */
final class AdminInvitesController extends AbstractController
{
    private const string FORM = 'admin_invites';

    /** Upper bound on codes minted per request; also drives the number input. */
    private const int MAX_BATCH = 50;

    /** Levels of the tree shown below the accounts it opens at. */
    private const int TREE_DEPTH = 3;

    /** The most rows of the tree shown at once; past this, names link on. */
    private const int TREE_ROWS = 500;

    public function __construct(
        DiagnosticsCollector                    $collector,
        private readonly TemplateVars $ctx,
        private readonly Request                $request,
        private readonly Gate                   $gate,
        private readonly Translator             $t,
        private readonly UrlGenerator           $urlGen,
        private readonly InviteService          $service,
        private readonly \PDO                   $pdo,
        private readonly CsrfHandler            $csrf,
        private readonly PrgHandler             $prg,
        private readonly FlashBag               $flash,
        private readonly UserSession            $session,
        private readonly Page                   $page,
        private readonly ConfigWriter           $writer,
        private readonly AuditLogger            $audit,
        private readonly UserRepository         $users,
        private readonly BanlistRepository      $bans,
        private readonly TrustService           $trust,
    ) {
        parent::__construct($collector);
    }

    /** @return Result<mixed> */
    public function handle(): Result
    {
        $this->t->load('Invite');

        // Invite codes ARE the registration access-control on an invite-only
        // deployment, so the whole page (not just mint/revoke) requires
        // ADMIN_CONFIG_ACCESS — a view-only MOD must not be able to read and
        // redistribute unused codes (R8 review MEDIUM-2).
        if ($this->gate->cannot(AdminPermission::CONFIG_ACCESS)) {
            http_response_code(403);
            $this->ctx->set('admin_forbidden', true);
            $this->ctx->set('forbidden_message', $this->t->t('admin.forbidden'));
            return $this->ok();
        }

        $resolvedUrlId = $this->page->i18n
            ? $this->t->t($this->page->urlId, fallback: $this->page->urlId)
            : $this->page->urlId;
        $selfUrl = $this->urlGen->toPage($resolvedUrlId);

        $this->handlePrgPost($this->request, $this->prg, $selfUrl, fn(string $tok): string => $this->processForm($tok));
        $this->buildContext($selfUrl);
        return $this->ok();
    }

    private function processForm(string $prgToken): string
    {
        $posted     = $this->prg->pull($prgToken) ?? [];
        $csrfResult = $this->csrf->verify(self::FORM, self::mStr($posted, '_csrf', ''));
        if (!$csrfResult->isOk()) {
            $csrfResult->drainTo($this->collector);
            return '';
        }

        return match (self::mStr($posted, 'action', '')) {
            'create'   => $this->create($posted),
            'revoke'   => $this->revoke($posted),
            'settings' => $this->saveSettings($posted),
            'note'     => $this->saveNote($posted),
            'ban'      => $this->banBranch($posted),
            default    => '',
        };
    }

    /** @param array<string,mixed> $posted */
    private function create(array $posted): string
    {
        // Re-gate: minting an invite hands out site access. Entry is ADMIN_ACCESS
        // (a MOD may see the list), but only ADMIN_CONFIG_ACCESS may issue codes.
        if ($this->gate->cannot(AdminPermission::CONFIG_ACCESS)) {
            $this->flash->set('error', $this->t->t('admin.forbidden'));
            return '';
        }

        $count = self::mInt($posted, 'count', 1);
        $count = max(1, min(self::MAX_BATCH, $count));
        $note  = trim(self::mStr($posted, 'note', ''));
        $admin = $this->session->userId();

        $r = $this->service->generateCodes($count, $note, $admin !== '' ? $admin : null)
            ->drainTo($this->collector);
        if (!$r->isOk()) {
            $this->flash->set('error', $this->t->t('invite.admin.create_failed'));
            return '';
        }
        $this->flash->set('success', $this->t->t('invite.admin.created'));
        return '';
    }

    /** @param array<string,mixed> $posted */
    private function revoke(array $posted): string
    {
        if ($this->gate->cannot(AdminPermission::CONFIG_ACCESS)) {
            $this->flash->set('error', $this->t->t('admin.forbidden'));
            return '';
        }

        $id = self::mInt($posted, 'id', 0);
        if ($id > 0) {
            $r = $this->service->revoke($id)->drainTo($this->collector);
            if ($r->isOk() && $r->unwrap() === true) {
                $this->flash->set('success', $this->t->t('invite.admin.revoked'));
            } else {
                $this->flash->set('error', $this->t->t('invite.admin.revoke_failed'));
            }
        }
        return '';
    }

    /** @param array<string,mixed> $posted */
    private function saveSettings(array $posted): string
    {
        $num = static fn (string $key, int $max): ?int =>
            ($v = filter_var(self::mStr($posted, $key, ''), FILTER_VALIDATE_INT)) !== false && $v >= 0 && $v <= $max ? $v : null;
        $age      = $num('user_invite_min_age_days', 3650);
        $limit    = $num('user_invite_limit', 10000);
        $cooldown = $num('user_invite_cooldown_hours', 87600);
        $expiry   = $num('invite_expiry_days', 3650);
        $uExpiry  = $num('user_invite_expiry_days', 3650);
        $minTrust = $num('user_invite_min_trust', TrustService::REGULAR);
        if ($age === null || $limit === null || $cooldown === null || $expiry === null || $uExpiry === null || $minTrust === null) {
            $this->flash->set('error', $this->t->t('invite.settings.bad_number'));
            return '';
        }
        $saved = $this->writer->write('User', ['Invite' => [
            'require_invite'             => self::mBool($posted, 'require_invite'),
            'users_can_invite'           => self::mBool($posted, 'users_can_invite'),
            'user_invite_min_age_days'   => $age,
            'user_invite_limit'          => $limit,
            'user_invite_cooldown_hours' => $cooldown,
            'optional_invite'            => self::mBool($posted, 'optional_invite'),
            'invite_expiry_days'         => $expiry,
            'user_invite_expiry_days'    => $uExpiry,
            'user_invite_min_trust'      => $minTrust,
        ]])->drainTo($this->collector);
        if (!$saved->isOk()) {
            $this->flash->set('error', $this->t->t('invite.settings.save_failed'));
            return '';
        }
        $this->flash->set('success', $this->t->t('invite.settings.saved'));
        $this->audit->log('config.save', 'User.config.php / Invite')->drainTo($this->collector);
        return '';
    }

    /**
     * Set or clear the note on an account in the tree.
     *
     * @param array<string,mixed> $posted
     */
    private function saveNote(array $posted): string
    {
        $who = strtolower(self::mStr($posted, 'who', ''));
        if (strlen($who) !== 32 || !ctype_xdigit($who)) {
            return '';
        }
        $admin = $this->session->userId();
        $saved = $this->service->setBranchNote($who, self::mStr($posted, 'note', ''), $admin !== '' ? $admin : null)
            ->drainTo($this->collector);
        if ($saved->isOk() && $saved->unwrap()) {
            $this->flash->set('success', $this->t->t('invite.tree.note_saved'));
            $this->audit->log('invite.branch_note', $who, mb_substr(trim(self::mStr($posted, 'note', '')), 0, 200))
                ->drainTo($this->collector);
        } else {
            $this->flash->set('error', $this->t->t('invite.tree.note_failed'));
        }
        return '?who=' . $who;
    }

    /**
     * Ban an account, it and the accounts it invited, or its whole branch.
     *
     * @param array<string,mixed> $posted
     */
    private function banBranch(array $posted): string
    {
        $who   = strtolower(self::mStr($posted, 'who', ''));
        $scope = self::mStr($posted, 'scope', 'self');
        if (strlen($who) !== 32 || !ctype_xdigit($who) || !in_array($scope, ['self', 'direct', 'branch'], true)) {
            return '';
        }
        $back = '?who=' . $who;
        if ($this->gate->cannot(AdminPermission::BAN_CREATE)) {
            $this->flash->set('error', $this->t->t('admin.forbidden'));
            return $back;
        }
        if (!self::mBool($posted, 'confirm')) {
            $this->flash->set('error', $this->t->t('invite.tree.ban_unconfirmed'));
            return $back;
        }
        $reason = trim(self::mStr($posted, 'reason', ''));
        if ($reason === '') {
            $reason = $this->t->t('invite.tree.ban_default_reason');
        }

        $me = $this->session->userId();
        $banned = 0;
        $skipped = 0;
        try {
            $this->pdo->beginTransaction();
            $tree = $this->service->tree()->drainTo($this->collector);
            if (!$tree->isOk()) {
                throw new \RuntimeException('Cannot read invitation tree');
            }
            $reach = InviteService::reachOf($tree->unwrap()['nodes'], $who, $scope);
            $groups = $this->service->groupsOf($reach)->drainTo($this->collector);
            if (!$groups->isOk()) {
                throw new \RuntimeException('Cannot read account groups');
            }
            foreach ($reach as $id) {
                $group = $groups->unwrap()[$id] ?? null;
                if ($group === null || $id === $me || $group === UserGroup::ADMIN->value || $group === UserGroup::MOD->value) {
                    $skipped++;
                    continue;
                }
                if (!$this->bans->banUser($id, $reason, BanlistRepository::ROUTE_PERMANENT)->drainTo($this->collector)->isOk()
                    || !$this->service->revokeUnusedBy($id)->drainTo($this->collector)->isOk()
                    || !$this->users->bumpSessionEpoch($id)->drainTo($this->collector)->isOk()) {
                    throw new \RuntimeException('Cannot complete account ban');
                }
                $banned++;
            }
            $this->pdo->commit();
        } catch (\RuntimeException) {
            if ($this->pdo->inTransaction()) {
                $this->pdo->rollBack();
            }
            $this->flash->set('error', $this->t->t('invite.tree.ban_failed'));
            return $back;
        }
        $this->audit->log('invite.ban_' . $scope, $who, "{$banned} banned, {$skipped} skipped: {$reason}")
            ->drainTo($this->collector);
        $this->flash->set($banned > 0 ? 'success' : 'error', $this->t->t('invite.tree.banned', [
            'count' => $banned, 'skipped' => $skipped,
        ]));
        return $back;
    }

    /**
     * The invitation tree, as rows for the template: each account with the
     * tree lines before it ("├─", "│"…), a link that opens the tree at it,
     * and how many it invited. Opened at ?who=<id>, or at an account found by
     * ?find=<username>, it starts with the chain of inviters above it.
     */
    private function buildTree(string $selfUrl, string $slug): void
    {
        $tree = $this->service->tree()->drainTo($this->collector);
        $data = $tree->isOk() ? $tree->unwrap() : ['nodes' => [], 'roots' => []];
        $nodes = $data['nodes'];

        $q    = $this->request->query();
        $who  = strtolower(is_scalar($v = $q->get('who')) ? (string) $v : '');
        $find = trim(is_scalar($v = $q->get('find')) ? (string) $v : '');
        $note = '';
        if ($find !== '') {
            $user = $this->users->findByUsername($find)->drainTo($this->collector);
            $row  = $user->isOk() ? $user->unwrap() : null;
            $who  = is_array($row) && is_string($row['id'] ?? null) ? $row['id'] : '';
            if ($who === '') {
                $note = $this->t->t('invite.tree.no_such_user');
            }
        }
        if ($who !== '' && !isset($nodes[$who])) {
            $note = $note !== '' ? $note : $this->t->t('invite.tree.not_in_tree');
            $who  = '';
        }

        $notesR = $this->service->branchNotes()->drainTo($this->collector);
        $notes  = $notesR->isOk() ? $notesR->unwrap() : [];
        $link = fn (string $id): string => $this->urlGen->toPage($slug, ['who' => $id]);
        $name = fn (string $id): string => ($nodes[$id]['name'] ?? '') !== '' ? $nodes[$id]['name'] : $this->t->t('invite.deleted_account');

        $chain = [];
        if ($who !== '') {
            foreach (InviteService::chainOf($nodes, $who) as $id) {
                $chain[] = ['name' => $name($id), 'url' => $link($id), 'current' => $id === $who, 'note' => $notes[$id] ?? ''];
            }
        }

        $rows  = [];
        $starts = $who !== '' ? [$who] : $data['roots'];
        $count = count($starts);
        foreach ($starts as $i => $id) {
            $this->treeRows($nodes, $id, '', $i === $count - 1, 0, $rows, $link, $name, $notes);
        }

        // The account the tree is opened at: its note, its trust level, and
        // what a ban of each scope would reach.
        if ($who !== '') {
            $this->t->load('User');
            $level = $this->trust->levelOf($who);
            $this->ctx->set('who_id',         $who);
            $this->ctx->set('who_name',       $name($who));
            $this->ctx->set('who_note',       $notes[$who] ?? '');
            $this->ctx->set('who_trust',      $this->t->t(TrustService::NAME_KEYS[$level]));
            $ban = $this->bans->activeBanFor('user', $who)->drainTo($this->collector);
            $this->ctx->set('who_banned',     $ban->isOk() && $ban->unwrap() !== null);
            $this->ctx->set('ban_direct_text', $this->t->t('invite.tree.ban_direct',
                ['count' => count(InviteService::reachOf($nodes, $who, 'direct')) - 1]));
            $this->ctx->set('ban_branch_text', $this->t->t('invite.tree.ban_branch',
                ['count' => count(InviteService::reachOf($nodes, $who, 'branch')) - 1]));
            $this->ctx->set('can_ban',        $this->gate->can(AdminPermission::BAN_CREATE));
        }

        $this->ctx->set('tree_rows',     $rows);
        $this->ctx->set('has_tree',      $rows !== []);
        $this->ctx->set('tree_chain',    $chain);
        $this->ctx->set('has_chain',     count($chain) > 0);
        $this->ctx->set('tree_note',     $note);
        $this->ctx->set('tree_find',     $find);
        $this->ctx->set('tree_focused',  $who !== '');
        $this->ctx->set('tree_all_url',  $selfUrl);
        $this->ctx->set('tree_edit_url', $who !== ''
            ? $this->urlGen->toPage($this->t->t('WORDING_ADMIN_USERS'), ['edit' => $who]) : '');
        $this->ctx->set('tree_truncated', count($rows) >= self::TREE_ROWS);
    }

    /**
     * One account's rows, then its invitees', depth-first.
     *
     * @param array<string,TreeNode>       $nodes
     * @param list<array<string,mixed>>    $rows
     * @param \Closure(string): string     $link
     * @param \Closure(string): string     $name
     * @param array<string,string>         $notes
     */
    private function treeRows(
        array $nodes, string $id, string $indent, bool $last, int $depth,
        array &$rows, \Closure $link, \Closure $name, array $notes,
    ): void {
        if (count($rows) >= self::TREE_ROWS) {
            return;
        }
        $children = $nodes[$id]['children'] ?? [];
        // The accounts the tree opens at stand at the margin; below them each
        // row hangs from the one above.
        // Non-breaking spaces, so HTML keeps the indentation as it is.
        $lead = ($depth === 0) ? '' : ($last ? "└─\u{a0}" : "├─\u{a0}");
        $hidden = $depth >= self::TREE_DEPTH && $children !== [];
        $rows[] = [
            'prefix'  => $indent . $lead,
            'name'    => $name($id),
            'url'     => $link($id),
            'count'   => count($children),
            'invited' => $children !== [],
            'more'    => $hidden,
            'note'    => $notes[$id] ?? '',
        ];
        if ($hidden) {
            return;
        }
        $next  = $depth === 0 ? '' : $indent . ($last ? "\u{a0}\u{a0}\u{a0}" : "│\u{a0}\u{a0}");
        $n     = count($children);
        foreach ($children as $i => $child) {
            $this->treeRows($nodes, $child, $next, $i === $n - 1, $depth + 1, $rows, $link, $name, $notes);
        }
    }

    private function buildContext(string $selfUrl): void
    {
        $r    = $this->service->list()->drainTo($this->collector);
        $rows = $r->isOk() ? $r->unwrap() : [];
        $list = [];
        $register = $this->t->t('WORDING_REGISTER');
        foreach ($rows as $row) {
            $used   = $row['status'] === 'used';
            $list[] = [
                'expires_at'   => $row['expires_at'] ?? '',
                'link'         => $row['status'] === 'available' ? $this->urlGen->toPage($register, ['invite' => $row['code']]) : '',
                'id'           => $row['id'],
                'code'         => $row['code'],
                'note'         => $row['note'],
                'created_at'   => $row['created_at'],
                'used_at'      => $row['used_at'] ?? '',
                'is_used'      => $used,
                'created_by'   => $row['created_by_name'],
                'created_by_url' => $row['created_by'] !== '' ? $this->urlGen->toPage($this->slug(), ['who' => $row['created_by']]) : '',
                'used_by'      => $used ? ($row['used_by_name'] !== '' ? $row['used_by_name'] : $this->t->t('invite.deleted_account')) : '',
                'used_by_url'  => $row['used_by'] !== '' ? $this->urlGen->toPage($this->slug(), ['who' => $row['used_by']]) : '',
                'status_label' => $this->t->t('invite.status.' . $row['status']),
            ];
        }
        $this->ctx->set('invites',     $list);
        $this->ctx->set('has_invites', $list !== []);
        $this->ctx->set('count_default', 5);
        $this->ctx->set('count_max',     self::MAX_BATCH);

        $policy = $this->service->policy();
        $this->ctx->set('cfg_require_invite',   $this->service->requireInvite());
        $this->ctx->set('cfg_users_can_invite', $policy['enabled']);
        $this->ctx->set('cfg_min_age_days',     $policy['min_age_days']);
        $this->ctx->set('cfg_limit',            $policy['limit']);
        $this->ctx->set('cfg_cooldown_hours',   $policy['cooldown_hours']);
        $this->ctx->set('cfg_optional_invite',  $this->service->optionalInviteSetting());
        $this->ctx->set('cfg_expiry_days',      $this->service->expiryDays(false));
        $this->ctx->set('cfg_user_expiry_days', $this->service->expiryDays(true));
        $this->ctx->set('cfg_min_trust',        $policy['min_trust']);
        $this->t->load('User');
        $levels = [];
        foreach (TrustService::NAME_KEYS as $lv => $key) {
            $levels[] = ['value' => $lv, 'label' => $lv . ' · ' . $this->t->t($key), 'selected' => $lv === $policy['min_trust']];
        }
        $this->ctx->set('trust_levels', $levels);

        $this->buildTree($selfUrl, $this->slug());

        $this->ctx->set('form_action', $selfUrl);
        $this->ctx->set('csrf_token',  $this->csrf->generate(self::FORM));
        $this->ctx->set('prg_id',      $this->prg->createId($selfUrl));

        $this->setLabels();
    }

    private function slug(): string
    {
        return $this->page->i18n
            ? $this->t->t($this->page->urlId, fallback: $this->page->urlId)
            : $this->page->urlId;
    }

    private function setLabels(): void
    {
        foreach ([
            'lbl_heading'       => 'invite.admin.heading',
            'lbl_intro'         => 'invite.admin.intro',
            'lbl_generate'      => 'invite.admin.generate',
            'lbl_count'         => 'invite.admin.count',
            'lbl_count_hint'    => 'invite.admin.count_hint',
            'lbl_note'          => 'invite.admin.note',
            'lbl_note_hint'     => 'invite.admin.note_hint',
            'lbl_create'        => 'invite.admin.create',
            'lbl_existing'      => 'invite.admin.existing',
            'lbl_none'          => 'invite.admin.none',
            'lbl_code'          => 'invite.admin.code',
            'lbl_status'        => 'invite.admin.status',
            'lbl_created'       => 'invite.admin.created_at',
            'lbl_revoke'        => 'invite.admin.revoke',
            'lbl_created_by'    => 'invite.admin.created_by',
            'lbl_used_by'       => 'invite.admin.used_by',
            'lbl_settings'      => 'invite.settings.heading',
            'lbl_require'       => 'invite.settings.require_invite',
            'lbl_users_can'     => 'invite.settings.users_can_invite',
            'lbl_min_age'       => 'invite.settings.min_age_days',
            'lbl_min_age_hint'  => 'invite.settings.min_age_hint',
            'lbl_limit'         => 'invite.settings.limit',
            'lbl_limit_hint'    => 'invite.settings.limit_hint',
            'lbl_cooldown'      => 'invite.settings.cooldown_hours',
            'lbl_cooldown_hint' => 'invite.settings.cooldown_hint',
            'lbl_save'          => 'invite.settings.save',
            'lbl_tree'          => 'invite.tree.heading',
            'lbl_tree_intro'    => 'invite.tree.intro',
            'lbl_tree_find'     => 'invite.tree.find',
            'lbl_tree_go'       => 'invite.tree.go',
            'lbl_tree_all'      => 'invite.tree.all',
            'lbl_tree_chain'    => 'invite.tree.chain',
            'lbl_tree_edit'     => 'invite.tree.edit',
            'lbl_tree_empty'    => 'invite.tree.empty',
            'lbl_tree_more'     => 'invite.tree.more',
            'lbl_tree_truncated'=> 'invite.tree.truncated',
            'lbl_optional'      => 'invite.settings.optional_invite',
            'lbl_expiry'        => 'invite.settings.expiry_days',
            'lbl_user_expiry'   => 'invite.settings.user_expiry_days',
            'lbl_expiry_hint'   => 'invite.settings.expiry_hint',
            'lbl_min_trust'     => 'invite.settings.min_trust',
            'lbl_min_trust_hint'=> 'invite.settings.min_trust_hint',
            'lbl_expires'       => 'invite.admin.expires',
            'lbl_never'         => 'invite.admin.never',
            'lbl_link'          => 'invite.admin.link',
            'lbl_moderate'      => 'invite.tree.moderate',
            'lbl_trust'         => 'invite.tree.trust',
            'lbl_banned'        => 'invite.tree.is_banned',
            'lbl_note_label'    => 'invite.tree.note',
            'lbl_note_save'     => 'invite.tree.note_save',
            'lbl_note_hint2'    => 'invite.tree.note_hint',
            'lbl_ban'           => 'invite.tree.ban',
            'lbl_ban_scope'     => 'invite.tree.ban_scope',
            'lbl_ban_self'      => 'invite.tree.ban_self',
            'lbl_ban_reason'    => 'invite.tree.ban_reason',
            'lbl_ban_confirm'   => 'invite.tree.ban_confirm',
            'lbl_ban_go'        => 'invite.tree.ban_go',
            'lbl_ban_hint'      => 'invite.tree.ban_hint',
        ] as $ctxKey => $tKey) {
            $this->ctx->set($ctxKey, $this->t->t($tKey));
        }
    }
}
