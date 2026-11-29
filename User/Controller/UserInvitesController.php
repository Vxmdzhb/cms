<?php
declare(strict_types=1);

namespace AstrX\User\Controller;

use AstrX\User\Community\TrustService;
use AstrX\Csrf\CsrfHandler;
use AstrX\Http\Request;
use AstrX\Http\Response;
use AstrX\I18n\Translator;
use AstrX\Invite\InviteService;
use AstrX\Kernel\AbstractController;
use AstrX\Result\DiagnosticsCollector;
use AstrX\Result\Result;
use AstrX\Routing\UrlGenerator;
use AstrX\Session\FlashBag;
use AstrX\Session\PrgHandler;
use AstrX\Template\TemplateVars;
use AstrX\User\UserSession;

/**
 * A member's own invitations (/invites): mint a code, see who signed up with
 * each one, revoke one nobody has used. No JavaScript, PRG + CSRF.
 *
 * The page exists only while the site lets members invite (Invite →
 * users_can_invite); otherwise it is a 404 and the user menu leaves it out
 * (NavbarHandler). How many codes a member may hold, how old the account must
 * be and how long to wait between two codes come from InviteService::policy(),
 * and InviteService::createForUser() checks them again, under a lock, when the
 * code is minted.
 */
final class UserInvitesController extends AbstractController
{
    private const string FORM = 'user_invites';

    public function __construct(
        DiagnosticsCollector          $collector,
        private readonly TemplateVars $ctx,
        private readonly Request      $request,
        private readonly UserSession  $session,
        private readonly InviteService $invites,
        private readonly CsrfHandler  $csrf,
        private readonly PrgHandler   $prg,
        private readonly UrlGenerator $urlGen,
        private readonly Translator   $t,
        private readonly FlashBag     $flash,
        private readonly TrustService $trust,
    ) {
        parent::__construct($collector);
    }

    /** @return Result<mixed> */
    public function handle(): Result
    {
        $this->t->load('Invite');
        if (!$this->invites->policy()['enabled']) {
            return $this->notFound();
        }
        if (!$this->session->isLoggedIn()) {
            Response::redirect($this->urlGen->toPage($this->t->t('WORDING_LOGIN')))
                ->send()->drainTo($this->collector);
            exit;
        }

        $uid     = $this->session->userId();
        $selfUrl = $this->urlGen->toPage($this->t->t('WORDING_USER_INVITES'));

        $prgToken = $this->request->query()->get($this->prg->tokenQueryKey());
        if (is_string($prgToken) && $prgToken !== '') {
            $this->processPost($this->prg->pull($prgToken) ?? [], $uid);
            Response::redirect($selfUrl)->send()->drainTo($this->collector);
            exit;
        }

        $standing = $this->invites->standingOf($uid, $this->trust->levelOf($uid))->drainTo($this->collector);
        $rows     = $this->invites->listForUser($uid)->drainTo($this->collector);
        if (!$standing->isOk() || !$rows->isOk()) {
            http_response_code(503);
            return $standing->isOk() ? $rows : $standing;
        }
        $s = $standing->unwrap();

        $register = $this->t->t('WORDING_REGISTER');
        $list = [];
        foreach ($rows->unwrap() as $row) {
            $used = $row['status'] === 'used';
            $open = $row['status'] === 'available';
            $list[] = [
                'id'         => $row['id'],
                'code'       => $row['code'],
                'note'       => $row['note'],
                'created_at' => $row['created_at'],
                'expires_at' => $row['expires_at'] ?? '',
                'is_used'    => $used,
                'link'       => $open ? $this->urlGen->toPage($register, ['invite' => $row['code']]) : '',
                'status'     => match ($row['status']) {
                    'used'    => $this->t->t('invite.user.used_by', [
                        'name' => $row['used_by_name'] !== '' ? $row['used_by_name'] : $this->t->t('invite.deleted_account'),
                        'when' => (string) $row['used_at'],
                    ]),
                    'expired' => $this->t->t('invite.status.expired'),
                    default   => $this->t->t('invite.status.available'),
                },
            ];
        }

        $policy = $this->invites->policy();
        $this->ctx->set('can_invite',   $s['allowed']);
        $this->ctx->set('standing',     $this->standingText($s));
        $this->ctx->set('rules',        $this->rulesText($policy));
        $this->ctx->set('invites',      $list);
        $this->ctx->set('has_invites',  $list !== []);
        $this->ctx->set('form_action',  $selfUrl);
        $this->ctx->set('prg_id',       $this->prg->createId($selfUrl));
        $this->ctx->set('csrf_token',   $this->csrf->generate(self::FORM));
        foreach ([
            'lbl_heading'  => 'invite.user.heading',
            'lbl_intro'    => 'invite.user.intro',
            'lbl_create'   => 'invite.user.create',
            'lbl_note'     => 'invite.admin.note',
            'lbl_note_hint'=> 'invite.user.note_hint',
            'lbl_existing' => 'invite.user.existing',
            'lbl_none'     => 'invite.user.none',
            'lbl_code'     => 'invite.admin.code',
            'lbl_status'   => 'invite.admin.status',
            'lbl_created'  => 'invite.admin.created_at',
            'lbl_revoke'   => 'invite.admin.revoke',
            'lbl_expires'  => 'invite.admin.expires',
            'lbl_never'    => 'invite.admin.never',
            'lbl_link'     => 'invite.admin.link',
            'lbl_link_hint'=> 'invite.user.link_hint',
        ] as $ctxKey => $tKey) {
            $this->ctx->set($ctxKey, $this->t->t($tKey));
        }
        return $this->ok();
    }

    /** @param array<string,mixed> $posted */
    private function processPost(array $posted, string $uid): void
    {
        $csrf = $this->csrf->verify(self::FORM, self::mStr($posted, '_csrf', ''));
        if (!$csrf->isOk()) {
            $csrf->drainTo($this->collector);
            return;
        }
        switch (self::mStr($posted, 'action', '')) {
            case 'create':
                $made = $this->invites->createForUser($uid, trim(self::mStr($posted, 'note', '')), $this->trust->levelOf($uid));
                if ($made->isOk()) {
                    $this->flash->set('success', $this->t->t('invite.user.created'));
                    return;
                }
                $made->drainTo($this->collector);
                $reason = $made->error();
                $this->flash->set('error', $this->t->t(match ($reason) {
                    'too_new'  => 'invite.user.refused_too_new',
                    'low_trust'=> 'invite.user.refused_low_trust',
                    'limit'    => 'invite.user.refused_limit',
                    'cooldown' => 'invite.user.refused_cooldown',
                    'off'      => 'invite.user.refused_off',
                    default    => 'invite.admin.create_failed',
                }));
                return;
            case 'revoke':
                $gone = $this->invites->revokeForUser(self::mInt($posted, 'id', 0), $uid)->drainTo($this->collector);
                $this->flash->set(
                    $gone->isOk() && $gone->unwrap() ? 'success' : 'error',
                    $this->t->t($gone->isOk() && $gone->unwrap() ? 'invite.admin.revoked' : 'invite.admin.revoke_failed'),
                );
                return;
        }
    }

    /**
     * Where the member stands, in a sentence.
     *
     * @param array{allowed:bool,reason:string,count:int,remaining:?int,available_at:?int} $s
     */
    private function standingText(array $s): string
    {
        $when = $s['available_at'] !== null ? gmdate('Y-m-d H:i', $s['available_at']) . ' UTC' : '';
        return match ($s['reason']) {
            ''         => $s['remaining'] === null
                ? $this->t->t('invite.user.can_unlimited')
                : $this->t->t('invite.user.can_remaining', ['count' => $s['remaining']]),
            'too_new'  => $this->t->t('invite.user.wait_age', ['when' => $when]),
            'low_trust'=> $this->t->t('invite.user.wait_trust'),
            'cooldown' => $this->t->t('invite.user.wait_cooldown', ['when' => $when]),
            'limit'    => $this->t->t('invite.user.at_limit'),
            default    => $this->t->t('invite.user.refused_off'),
        };
    }

    /**
     * The site's rules for members' invites, in a sentence.
     *
     * @param array{enabled:bool,min_age_days:int,limit:int,cooldown_hours:int,min_trust:int} $p
     */
    private function rulesText(array $p): string
    {
        $rules = [];
        if ($p['min_trust'] > 0) {
            $this->t->load('User');
            $rules[] = $this->t->t('invite.user.rule_trust', [
                'level' => $this->t->t(TrustService::NAME_KEYS[$p['min_trust']] ?? ''),
            ]);
        }
        $days = $this->invites->expiryDays(true);
        if ($days > 0) {
            $rules[] = $this->t->t('invite.user.rule_expiry', ['count' => $days]);
        }
        if ($p['limit'] > 0) {
            $rules[] = $this->t->t('invite.user.rule_limit', ['count' => $p['limit']]);
        }
        if ($p['min_age_days'] > 0) {
            $rules[] = $this->t->t('invite.user.rule_age', ['count' => $p['min_age_days']]);
        }
        if ($p['cooldown_hours'] > 0) {
            $rules[] = $this->t->t('invite.user.rule_cooldown', ['count' => $p['cooldown_hours']]);
        }
        return $rules === []
            ? $this->t->t('invite.user.rules_none')
            : $this->t->t('invite.user.rules', ['rules' => implode('; ', $rules)]);
    }
}
