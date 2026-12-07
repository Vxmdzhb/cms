<?php
declare(strict_types=1);

namespace AstrX\Admin\Controller;

use AstrX\Admin\AuditAlert;
use AstrX\Admin\AuditLogger;
use AstrX\Csrf\CsrfHandler;
use AstrX\Http\Response;
use AstrX\Session\FlashBag;
use AstrX\Session\PrgHandler;
use AstrX\User\UserSession;
use AstrX\Auth\Gate;
use AstrX\Http\Request;
use AstrX\Routing\UrlGenerator;
use AstrX\Page\Page;
use AstrX\I18n\Translator;
use AstrX\Result\DiagnosticsCollector;
use AstrX\Result\Result;
use AstrX\Template\TemplateVars;
use PDO;
use AstrX\Kernel\AbstractController;
use AstrX\Admin\AdminPermission;

/**
 * Admin: audit log viewer.
 *
 * Read-only, newest first, with simple filters. Requires ADMIN_ACCESS.
 *
 * GET parameters:
 *   pn=N          pagination
 *   user=<name>   filter by username
 *   action=<slug> filter by action prefix
 */
final class AdminAuditLogController extends AbstractController
{
    private const PER_PAGE = 50;

    public function __construct(
        DiagnosticsCollector                   $collector,
        private readonly TemplateVars $ctx,
        private readonly Page                  $page,
        private readonly UrlGenerator          $urlGen,
        private readonly Request               $request,
        private readonly Gate                  $gate,
        private readonly PDO                   $pdo,
        private readonly Translator            $t,
        private readonly AuditLogger           $audit,
        private readonly AuditAlert            $alert,
        private readonly CsrfHandler           $csrf,
        private readonly PrgHandler            $prg,
        private readonly FlashBag              $flash,
        private readonly UserSession           $session,
    ) {
        parent::__construct($collector);
    }

    public function handle(): Result
    {
        if ($this->gate->cannot(AdminPermission::AUDIT_LOG)) {
            http_response_code(403);
            $this->ctx->set('admin_forbidden', true);
            $this->ctx->set('forbidden_message', $this->t->t('admin.forbidden'));
            return $this->ok();
        }

        // Verify the tamper-evident hash chain on every load and surface a
        // banner. A deleted/edited past entry breaks the chain and is flagged here.
        $chain = $this->audit->verifyChain();
        $this->ctx->set('chain_intact',    $chain['status'] === 'intact');
        $this->ctx->set('chain_broken',    $chain['status'] === 'broken');
        $this->ctx->set('chain_checked',   $chain['checked']);
        $this->ctx->set('chain_broken_id', $chain['broken_id']);

        $slug = $this->page->resolvedUrlId($this->t);
        $selfUrl = $this->urlGen->toPage($slug);
        $prgToken = $this->request->query()->get($this->prg->tokenQueryKey());
        if (is_string($prgToken) && $prgToken !== '') {
            $this->saveAlerts($this->prg->pull($prgToken) ?? []);
            Response::redirect($selfUrl)->send()->drainTo($this->collector);
            exit;
        }
        $alert = $this->alert->settings();
        $this->ctx->set('alert_to',      $alert['to']);
        $this->ctx->set('alert_actions', $alert['actions']);
        $this->ctx->set('alert_on',      $alert['to'] !== '');
        $this->ctx->set('prg_id',        $this->prg->createId($selfUrl));
        $this->ctx->set('csrf_token',    $this->csrf->generate('audit_alert'));
        $page       = max(1, self::queryInt($this->request, 'pn', self::queryInt($this->request, 'page', 1)));
        $filterUser = trim((is_scalar($vuser = $this->request->query()->get('user') ?? '') ? (string)$vuser : ''));
        $filterAct  = trim((is_scalar($vaction = $this->request->query()->get('action') ?? '') ? (string)$vaction : ''));

        [$rows, $total] = $this->fetchRows($page, $filterUser, $filterAct);

        $pages = max(1, (int) ceil($total / self::PER_PAGE));
        if ($page > $pages) {
            $page = $pages;
            [$rows] = $this->fetchRows($page, $filterUser, $filterAct);
        }

        $filters = array_filter(['user' => $filterUser, 'action' => $filterAct], static fn(string $v): bool => $v !== '');

        $this->ctx->set('audit_rows',    $rows);
        $this->ctx->set('has_audit',     $rows !== []);
        $this->ctx->set('audit_total',   $total);
        $this->ctx->set('audit_page',    $page);
        $this->ctx->set('audit_pages',   $pages);
        $this->ctx->set('audit_per_page',self::PER_PAGE);
        $this->ctx->set('filter_user',   $filterUser);
        $this->ctx->set('filter_action', $filterAct);
        $this->ctx->set('has_prev',      $page > 1);
        $this->ctx->set('has_next',      $page < $pages);
        $this->ctx->set('prev_url',      $this->urlGen->toPage($slug, ['pn' => $page - 1] + $filters));
        $this->ctx->set('next_url',      $this->urlGen->toPage($slug, ['pn' => $page + 1] + $filters));
        $this->ctx->set('filter_url',    $this->urlGen->toPage($slug));
        $this->setI18n();

        return $this->ok();
    }

    /** @return array{0: list<array<string,string>>, 1: int} */
    private function fetchRows(int $page, string $filterUser, string $filterAct): array
    {
        $where  = [];
        $params = [];

        if ($filterUser !== '') {
            $where[]          = '`username` = :username';
            $params[':username'] = $filterUser;
        }
        if ($filterAct !== '') {
            $where[]         = '`action` LIKE :action';
            $params[':action'] = $filterAct . '%';
        }

        $whereClause = $where !== [] ? 'WHERE ' . implode(' AND ', $where) : '';
        $offset      = ($page - 1) * self::PER_PAGE;

        try {
            $countStmt = $this->pdo->prepare(
                "SELECT COUNT(*) FROM `admin_audit_log` {$whereClause}"
            );
            $countStmt->execute($params);
            $total = (int) $countStmt->fetchColumn();

            $rowStmt = $this->pdo->prepare(
                "SELECT `id`, LOWER(HEX(`user_id`)) AS `user_id`,
                        `username`, `action`, `resource`, `detail`, `ip`,
                        `created_at`
                 FROM `admin_audit_log` {$whereClause}
                 ORDER BY `id` DESC
                 LIMIT " . self::PER_PAGE . " OFFSET {$offset}"
            );
            $rowStmt->execute($params);
            /** @var list<array<string,string>> $rows */
            $rows = $rowStmt->fetchAll(\PDO::FETCH_ASSOC);
            return [$rows, $total];
        } catch (\Throwable) {
            return [[], 0];
        }
    }

    /** @param array<array-key,mixed> $posted */
    private function saveAlerts(array $posted): void
    {
        $str = static fn (string $k): string => is_string($posted[$k] ?? null) ? $posted[$k] : '';
        $csrf = $this->csrf->verify('audit_alert', $str('_csrf'));
        if (!$csrf->isOk()) {
            $csrf->drainTo($this->collector);
            return;
        }
        $before = $this->alert->settings();
        if (!$this->alert->save($str('alert_to'), $str('alert_actions'))) {
            $this->flash->set('error', $this->t->t('admin.audit.alert_bad'));
            return;
        }
        $after = $this->alert->settings();
        // The change is logged (and mailed to the new address when it is
        // watched); the old address hears of it too, so a session that turns
        // alerts off or sends them elsewhere can't do so quietly.
        $what = $before['to'] . ' -> ' . $after['to'];
        $this->audit->log('audit.alerts', $what, $after['actions'])->drainTo($this->collector);
        if ($before['to'] !== '' && $before['to'] !== $after['to']) {
            $this->alert->send($before['to'], 'audit.alerts', $what, $after['actions'], $this->session->username(), $this->request->ip());
        }
        $this->flash->set('success', $this->t->t('admin.audit.alert_saved'));
    }

    private function setI18n(): void
    {
        foreach (['alert_heading', 'alert_intro', 'alert_to_label', 'alert_actions_label', 'alert_actions_hint', 'alert_status_on', 'alert_status_off'] as $k) {
            $this->ctx->set('lbl_' . $k, $this->t->t('admin.audit.' . $k));
        }
        $this->ctx->set('btn_save', $this->t->t('admin.btn.save'));
        $this->ctx->set('heading',          $this->t->t('admin.audit.heading'));
        $this->ctx->set('label_user',       $this->t->t('admin.field.username'));
        $this->ctx->set('label_action',     $this->t->t('admin.audit.action'));
        $this->ctx->set('label_resource',   $this->t->t('admin.audit.resource'));
        $this->ctx->set('label_detail',     $this->t->t('admin.audit.detail'));
        $this->ctx->set('label_ip',         $this->t->t('admin.audit.ip'));
        $this->ctx->set('label_time',       $this->t->t('admin.audit.time'));
        $this->ctx->set('label_filter',     $this->t->t('admin.btn.filter'));
        $this->ctx->set('label_clear',      $this->t->t('admin.btn.cancel'));
        $this->ctx->set('label_total',      $this->t->t('admin.audit.total'));
        $this->ctx->set('label_prev',       $this->t->t('admin.btn.prev'));
        $this->ctx->set('label_next',       $this->t->t('admin.btn.next'));
        $this->ctx->set('label_no_entries', $this->t->t('admin.audit.no_entries'));
        $this->ctx->set('chain_label_intact', $this->t->t('admin.audit.chain_intact'));
        $this->ctx->set('chain_label_broken', $this->t->t('admin.audit.chain_broken'));
    }
}
