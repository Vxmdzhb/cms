<?php
declare(strict_types=1);

namespace AstrX\Comment\Controller;

use AstrX\Csrf\CsrfHandler;
use AstrX\Http\Request;
use AstrX\Http\Response;
use AstrX\I18n\Translator;
use AstrX\Kernel\AbstractController;
use AstrX\Result\DiagnosticsCollector;
use AstrX\Result\Result;
use AstrX\Routing\UrlGenerator;
use AstrX\Session\FlashBag;
use AstrX\Session\PrgHandler;
use AstrX\Template\TemplateVars;
use AstrX\Comment\Report\ReportService;
use AstrX\User\UserSession;

/**
 * Report something to the moderators (/report): a comment, a profile or a
 * search result, with a reason and an optional note. Members only; no
 * JavaScript, PRG + CSRF.
 *
 *   ?type=comment&id=42&back=/en/news       a comment, then back to its page
 *   ?type=user&id=<hex id>                  a profile
 *   ?type=result&id=<address>&title=…&back=…  a search result
 *
 * `back` is followed only when it is a path on this site.
 */
final class ReportController extends AbstractController
{
    private const string FORM = 'report';

    public function __construct(
        DiagnosticsCollector           $collector,
        private readonly TemplateVars  $ctx,
        private readonly Request       $request,
        private readonly UserSession   $session,
        private readonly ReportService $reports,
        private readonly CsrfHandler   $csrf,
        private readonly PrgHandler    $prg,
        private readonly UrlGenerator  $urlGen,
        private readonly Translator    $t,
        private readonly FlashBag      $flash,
    ) {
        parent::__construct($collector);
    }

    /** @return Result<mixed> */
    public function handle(): Result
    {
        $this->t->load('User');
        if (!$this->session->isLoggedIn()) {
            Response::redirect($this->urlGen->toPage($this->t->t('WORDING_LOGIN')))
                ->send()->drainTo($this->collector);
            exit;
        }

        $type  = self::queryStr($this->request, 'type');
        $id    = self::queryStr($this->request, 'id');
        $back  = ReportService::localPath(self::queryStr($this->request, 'back'));
        $title = mb_substr(self::queryStr($this->request, 'title'), 0, 200);
        $params = array_filter(['type' => $type, 'id' => $id, 'back' => $back, 'title' => $title], static fn (string $v): bool => $v !== '');
        $selfUrl = $this->urlGen->toPage($this->t->t('WORDING_REPORT'), $params);

        $prgToken = $this->request->query()->get($this->prg->tokenQueryKey());
        if (is_string($prgToken) && $prgToken !== '') {
            $done = $this->process($this->prg->pull($prgToken) ?? []);
            Response::redirect($done && $back !== '' ? $back : $selfUrl)->send()->drainTo($this->collector);
            exit;
        }

        $target = $this->reports->target($type, $id, $title);
        $this->ctx->set('has_target', $target !== null);
        if ($target === null) {
            http_response_code(404);
        } else {
            $this->ctx->set('target_kind',    $this->t->t('report.type.' . $target['type']));
            $this->ctx->set('target_excerpt', $target['excerpt']);
            $this->ctx->set('target_url',     $target['type'] === 'result' ? $target['url'] : '');
        }
        $reasons = [];
        foreach (ReportService::REASONS as $i => $reason) {
            $reasons[] = ['value' => $reason, 'label' => $this->t->t('report.reason.' . $reason), 'checked' => $i === 0];
        }
        $this->ctx->set('reasons',     $reasons);
        $this->ctx->set('f_type',      $type);
        $this->ctx->set('f_id',        $id);
        $this->ctx->set('f_back',      $back);
        $this->ctx->set('f_title',     $title);
        $this->ctx->set('back_url',    $back);
        $this->ctx->set('form_action', $selfUrl);
        $this->ctx->set('prg_id',      $this->prg->createId($selfUrl));
        $this->ctx->set('csrf_token',  $this->csrf->generate(self::FORM));
        foreach ([
            'lbl_heading'  => 'report.heading',
            'lbl_intro'    => 'report.intro',
            'lbl_target'   => 'report.target',
            'lbl_reason'   => 'report.reason',
            'lbl_note'     => 'report.note',
            'lbl_note_hint'=> 'report.note_hint',
            'lbl_send'     => 'report.send',
            'lbl_back'     => 'report.back',
            'lbl_nothing'  => 'report.nothing',
        ] as $k => $key) {
            $this->ctx->set($k, $this->t->t($key));
        }
        return $this->ok();
    }

    /**
     * File the posted report. True when it was filed.
     *
     * @param array<string,mixed> $posted
     */
    private function process(array $posted): bool
    {
        $csrf = $this->csrf->verify(self::FORM, self::mStr($posted, '_csrf', ''));
        if (!$csrf->isOk()) {
            $csrf->drainTo($this->collector);
            $this->flash->set('error', $this->t->t('report.error.csrf'));
            return false;
        }
        $filed = $this->reports->file(
            $this->session->userId(),
            self::mStr($posted, 'type', ''),
            self::mStr($posted, 'id', ''),
            self::mStr($posted, 'reason', ''),
            self::mStr($posted, 'note', ''),
            self::mStr($posted, 'back', ''),
            self::mStr($posted, 'title', ''),
        );
        if ($filed->isOk()) {
            $this->flash->set('success', $this->t->t('report.sent'));
            return true;
        }
        $filed->drainTo($this->collector);
        $why = $filed->error();
        $this->flash->set('error', $this->t->t('report.error.' . (is_string($why) ? $why : 'error')));
        return false;
    }
}
