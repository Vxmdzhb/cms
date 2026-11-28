<?php
declare(strict_types=1);

namespace AstrX\User\Ban;

use AstrX\I18n\Translator;

/** A ban in force: its banlist entry, route, reason and end (null = permanent). */
final readonly class Ban
{
    public function __construct(
        public int     $id,
        public string  $route,
        public string  $reason,
        public ?int    $end,
    ) {}

    /**
     * What the banned visitor reads: until when, and why. An entry without a
     * reason (an automatic one) gives its route's reason.
     */
    public function message(Translator $t): string
    {
        $text = $this->end === null
            ? $t->t('ban.notice.permanent')
            : $t->t('ban.notice.until', ['end' => gmdate('Y-m-d H:i', $this->end) . ' UTC']);
        $reason = $this->reason !== '' ? $this->reason : $this->routeReason($t);
        return $reason !== '' ? $text . ' ' . $t->t('ban.notice.reason', ['reason' => $reason]) : $text;
    }

    private function routeReason(Translator $t): string
    {
        $key = 'ban.route.' . $this->route;
        return $t->has($key) ? $t->t($key) : '';
    }
}
