<?php
declare(strict_types=1);

namespace AstrX\User\Controller;

use AstrX\Http\Response;
use AstrX\I18n\Translator;
use AstrX\Kernel\AbstractController;
use AstrX\Result\DiagnosticsCollector;
use AstrX\Result\Result;
use AstrX\Routing\UrlGenerator;
use AstrX\Template\TemplateVars;
use AstrX\User\Notifications;
use AstrX\User\UserSession;

/**
 * A member's notifications (/notifications): replies, mentions and invite
 * codes used, newest first; what came since the last visit is marked new,
 * and opening the page counts as reading it. No JavaScript, nothing to post.
 */
final class NotificationsController extends AbstractController
{
    public function __construct(
        DiagnosticsCollector           $collector,
        private readonly TemplateVars  $ctx,
        private readonly UserSession   $session,
        private readonly Notifications $notes,
        private readonly UrlGenerator  $urlGen,
        private readonly Translator    $t,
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
        $uid  = $this->session->userId();
        $seen = $this->notes->seenAt($uid);
        $rows = [];
        foreach ($this->notes->list($uid, $this->session->username()) as $n) {
            $url = '';
            if ($n['page_url_id'] !== '') {
                $url = $this->urlGen->toPage($n['page_i18n'] ? $this->t->t($n['page_url_id']) : $n['page_url_id']);
                if ($n['item_id'] === 0) {
                    $url .= '#comment-' . $n['comment_id'];
                }
            }
            $who = $n['who'] !== '' ? $n['who'] : $this->t->t('user.notifications.someone');
            $rows[] = [
                'is_new' => $seen === '' || strcmp($n['at'], $seen) > 0,
                'at'     => $n['at'],
                'what'   => $this->t->t('user.notifications.' . $n['kind'], ['who' => $who]),
                'text'   => $n['text'],
                'url'    => $url,
            ];
        }
        $this->notes->markSeen($uid);

        $this->ctx->set('notifications',     $rows);
        $this->ctx->set('has_notifications', $rows !== []);
        foreach ([
            'lbl_heading' => 'user.notifications.heading',
            'lbl_intro'   => 'user.notifications.intro',
            'lbl_none'    => 'user.notifications.none',
            'lbl_new'     => 'user.notifications.new',
            'lbl_open'    => 'user.notifications.open',
        ] as $k => $key) {
            $this->ctx->set($k, $this->t->t($key));
        }
        return $this->ok();
    }
}
