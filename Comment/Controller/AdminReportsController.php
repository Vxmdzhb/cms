<?php
declare(strict_types=1);

namespace AstrX\Comment\Controller;

use AstrX\Admin\AdminPermission;
use AstrX\Admin\AuditLogger;
use AstrX\Auth\Gate;
use AstrX\Comment\CommentService;
use AstrX\Csrf\CsrfHandler;
use AstrX\Http\Request;
use AstrX\I18n\Translator;
use AstrX\Kernel\AbstractController;
use AstrX\Page\Page;
use AstrX\Result\DiagnosticsCollector;
use AstrX\Result\Result;
use AstrX\Routing\UrlGenerator;
use AstrX\Session\FlashBag;
use AstrX\Session\PrgHandler;
use AstrX\Template\TemplateVars;
use AstrX\User\Ban\BanlistRepository;
use AstrX\Comment\Report\ReportService;
use AstrX\User\Community\TrustService;
use AstrX\User\UserGroup;
use AstrX\User\UserRepository;
use AstrX\User\UserSession;

/**
 * Admin — reports: one queue for everything members report (comments,
 * profiles, search results). Each row is one target, with how many members
 * reported it, their reasons and notes; the decision covers every report on
 * it. No JavaScript, PRG + CSRF.
 *
 *   Dismiss          nothing wrong; the reports close
 *   Uphold           the report was right; it counts against the owner's
 *                    trust level for Trust → report_window_days
 *   Hide / Delete    uphold, and hide or delete the comment (comment rules
 *                    apply: a moderator can't touch an admin's comment)
 *   Ban the owner    uphold, and ban the account permanently, site-wide, as
 *                    Admin → Banlist does (needs ADMIN_BAN_CREATE; never an
 *                    admin, a moderator or yourself)
 *
 * Entry needs ADMIN_ACCESS: moderators work the queue too.
 */
final class AdminReportsController extends AbstractController
{
    private const string FORM = 'admin_reports';

    public function __construct(
        DiagnosticsCollector            $collector,
        private readonly TemplateVars   $ctx,
        private readonly Request        $request,
        private readonly Gate           $gate,
        private readonly Translator     $t,
        private readonly UrlGenerator   $urlGen,
        private readonly ReportService  $reports,
        private readonly TrustService   $trust,
        private readonly CommentService $comments,
        private readonly BanlistRepository $bans,
        private readonly UserRepository $users,
        private readonly CsrfHandler    $csrf,
        private readonly PrgHandler     $prg,
        private readonly FlashBag       $flash,
        private readonly UserSession    $session,
        private readonly Page           $page,
        private readonly AuditLogger    $audit,
    ) {
        parent::__construct($collector);
    }

    /** @return Result<mixed> */
    public function handle(): Result
    {
        $this->t->load('User');
        if ($this->gate->cannot(AdminPermission::ACCESS)) {
            http_response_code(403);
            $this->ctx->set('admin_forbidden', true);
            $this->ctx->set('forbidden_message', $this->t->t('admin.forbidden'));
            return $this->ok();
        }
        $slug    = $this->page->i18n ? $this->t->t($this->page->urlId, fallback: $this->page->urlId) : $this->page->urlId;
        $selfUrl = $this->urlGen->toPage($slug);
        $this->handlePrgPost($this->request, $this->prg, $selfUrl, fn (string $tok): string => $this->process($tok));

        $status = self::queryStr($this->request, 'status', 'open');
        $status = in_array($status, ['open', 'upheld', 'dismissed'], true) ? $status : 'open';
        $this->build($slug, $selfUrl, $status);
        return $this->ok();
    }

    private function process(string $token): string
    {
        $posted = $this->prg->pull($token) ?? [];
        $csrf   = $this->csrf->verify(self::FORM, self::mStr($posted, '_csrf', ''));
        if (!$csrf->isOk()) {
            $csrf->drainTo($this->collector);
            return '';
        }
        $type = self::mStr($posted, 'type', '');
        $id   = self::mStr($posted, 'id', '');
        $do   = self::mStr($posted, 'do', '');
        if (!in_array($type, ReportService::TYPES, true) || $id === '' || strlen($id) > 64) {
            return '';
        }
        $admin = $this->session->userId();
        $admin = $admin !== '' ? $admin : null;

        switch ($do) {
            case 'dismiss':
                $this->decide($type, $id, 'dismissed', $admin, 'report.admin.dismissed');
                return '';
            case 'uphold':
                $this->decide($type, $id, 'upheld', $admin, 'report.admin.upheld');
                return '';
            case 'hide':
            case 'delete':
                if ($type !== 'comment' || !ctype_digit($id)) {
                    return '';
                }
                $r = $do === 'hide'
                    ? $this->comments->hide((int) $id)->drainTo($this->collector)
                    : $this->comments->delete((int) $id)->drainTo($this->collector);
                if (!$r->isOk()) {
                    $this->flash->set('error', $this->t->t('report.admin.action_failed'));
                    return '';
                }
                $this->decide($type, $id, 'upheld', $admin, $do === 'hide' ? 'report.admin.hidden' : 'report.admin.deleted');
                return '';
            case 'ban':
                $this->banOwner($type, $id, $admin, trim(self::mStr($posted, 'reason', '')));
                return '';
        }
        return '';
    }

    private function decide(string $type, string $id, string $status, ?string $admin, string $doneKey): void
    {
        $r = $this->reports->decide($type, $id, $status, $admin)->drainTo($this->collector);
        if ($r->isOk()) {
            $this->flash->set('success', $this->t->t($doneKey));
            $this->audit->log('report.' . $status, "{$type}:{$id}", (string) $r->unwrap())->drainTo($this->collector);
        } else {
            $this->flash->set('error', $this->t->t('report.admin.action_failed'));
        }
    }

    private function banOwner(string $type, string $id, ?string $admin, string $reason): void
    {
        if ($this->gate->cannot(AdminPermission::BAN_CREATE)) {
            $this->flash->set('error', $this->t->t('admin.forbidden'));
            return;
        }
        $owner = $this->reports->ownerOf($type, $id)->drainTo($this->collector);
        $hex   = $owner->isOk() ? $owner->unwrap() : '';
        $row   = $hex !== '' ? $this->users->findById($hex)->drainTo($this->collector)->valueOr(null) : null;
        $group = is_array($row) && is_numeric($row['type'] ?? null) ? (int) $row['type'] : null;
        if ($group === null || $hex === $admin || $group === UserGroup::ADMIN->value || $group === UserGroup::MOD->value) {
            $this->flash->set('error', $this->t->t('report.admin.cannot_ban'));
            return;
        }
        $ban = $this->bans->banUser($hex, $reason !== '' ? $reason : $this->t->t('report.admin.ban_reason'), BanlistRepository::ROUTE_PERMANENT)
            ->drainTo($this->collector);
        if (!$ban->isOk()) {
            $this->flash->set('error', $this->t->t('report.admin.action_failed'));
            return;
        }
        $this->users->bumpSessionEpoch($hex)->drainTo($this->collector);
        $this->audit->log('report.ban', "{$type}:{$id}", $hex)->drainTo($this->collector);
        $this->decide($type, $id, 'upheld', $admin, 'report.admin.banned');
    }

    private function build(string $slug, string $selfUrl, string $status): void
    {
        $q    = $this->reports->queue($status)->drainTo($this->collector);
        $rows = $q->isOk() ? $q->unwrap() : [];
        $canBan  = $this->gate->can(AdminPermission::BAN_CREATE);
        $usersPage   = $this->t->t('WORDING_ADMIN_USERS');
        $invitesPage = $this->t->t('WORDING_ADMIN_INVITES');
        $list = [];
        foreach ($rows as $r) {
            $owner = $r['owner'];
            $isLocal = $r['target_type'] !== 'result';
            if ($r['target_type'] === 'comment' && $r['page_slug'] !== '') {
                $page = $r['page_i18n'] ? $this->t->t($r['page_slug'], fallback: $r['page_slug']) : $r['page_slug'];
                $r['url'] = $this->urlGen->toPage($page) . '#comment-' . $r['target_id'];
            }
            if ($r['target_type'] === 'user' && $r['url'] === '' && $owner !== '') {
                // A profile reported without a page to go back to: its own.
                $r['url'] = $this->urlGen->toPage($this->t->t('WORDING_PROFILE', fallback: 'WORDING_PROFILE'), ['uid' => $owner]);
                $isLocal = true;
            }
            $list[] = [
                'type'        => $r['target_type'],
                'id'          => $r['target_id'],
                'kind'        => $this->t->t('report.type.' . $r['target_type']),
                'excerpt'     => $r['excerpt'],
                'local_url'   => $isLocal ? $r['url'] : '',
                'remote_url'  => !$isLocal ? $r['url'] : '',
                'count'       => $r['reports'],
                'reasons'     => implode(', ', array_map(fn (string $x): string => $this->t->t('report.reason.' . $x), $r['reasons'])),
                'notes'       => array_map(static fn (string $n): array => ['text' => $n], $r['notes']),
                'reporters'   => implode(', ', $r['reporters']),
                'first_at'    => $r['first_at'],
                'last_at'     => $r['last_at'],
                'resolved'    => $r['resolved_at'] !== '' ? trim($r['resolved_at'] . ' · ' . $r['resolved_by_name']) : '',
                'owner_name'  => $owner !== '' ? ($r['owner_name'] !== '' ? $r['owner_name'] : $this->t->t('report.admin.deleted_account')) : '',
                'owner_trust' => $owner !== '' ? $this->t->t(TrustService::NAME_KEYS[$this->trust->levelOf($owner)]) : '',
                'owner_edit'  => $owner !== '' ? $this->urlGen->toPage($usersPage, ['edit' => $owner]) : '',
                'owner_tree'  => $owner !== '' ? $this->urlGen->toPage($invitesPage, ['who' => $owner]) : '',
                'is_open'     => $status === 'open',
                'is_comment'  => $r['target_type'] === 'comment',
                'can_ban'     => $status === 'open' && $canBan && $owner !== '',
            ];
        }
        $tabs = [];
        foreach (['open', 'upheld', 'dismissed'] as $s) {
            $tabs[] = [
                'label'   => $this->t->t('report.admin.tab_' . $s),
                'url'     => $s === 'open' ? $selfUrl : $this->urlGen->toPage($slug, ['status' => $s]),
                'current' => $s === $status,
            ];
        }
        $this->ctx->set('tabs',        $tabs);
        $this->ctx->set('reports',     $list);
        $this->ctx->set('has_reports', $list !== []);
        $this->ctx->set('form_action', $selfUrl);
        $this->ctx->set('csrf_token',  $this->csrf->generate(self::FORM));
        $this->ctx->set('prg_id',      $this->prg->createId($selfUrl));
        foreach ([
            'lbl_heading'   => 'report.admin.heading',
            'lbl_intro'     => 'report.admin.intro',
            'lbl_none'      => 'report.admin.none',
            'lbl_what'      => 'report.admin.what',
            'lbl_owner'     => 'report.admin.owner',
            'lbl_trust'     => 'report.admin.trust',
            'lbl_reports'   => 'report.admin.reports',
            'lbl_reasons'   => 'report.admin.reasons',
            'lbl_reporters' => 'report.admin.reporters',
            'lbl_when'      => 'report.admin.when',
            'lbl_resolved'  => 'report.admin.resolved',
            'lbl_open_page' => 'report.admin.open_page',
            'lbl_edit_user' => 'report.admin.edit_user',
            'lbl_tree'      => 'report.admin.tree',
            'lbl_dismiss'   => 'report.admin.dismiss',
            'lbl_uphold'    => 'report.admin.uphold',
            'lbl_hide'      => 'report.admin.hide',
            'lbl_delete'    => 'report.admin.delete',
            'lbl_ban'       => 'report.admin.ban',
            'lbl_ban_reason'=> 'report.admin.ban_reason_label',
        ] as $k => $key) {
            $this->ctx->set($k, $this->t->t($key));
        }
    }
}
