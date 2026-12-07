<?php
declare(strict_types=1);

namespace AstrX\Admin;

use AstrX\Mail\Mailer;
use PDO;

/**
 * Mails an admin mailbox when a chosen kind of audit entry is written (panic
 * mode, bans, deleted accounts, forced password changes, …), so an action
 * taken by a stolen admin session is noticed the same day rather than at the
 * next look at the log.
 *
 * Both settings live in `site_config`: `audit_alert_to` (one address; empty
 * switches alerts off) and `audit_alert_actions` (action prefixes separated
 * by spaces or commas, e.g. "panic. user.delete report.ban"). A failed send
 * never blocks the action; the entry is in the log either way.
 */
final class AuditAlert
{
    public const string KEY_TO      = 'audit_alert_to';
    public const string KEY_ACTIONS = 'audit_alert_actions';
    public const string DEFAULT_ACTIONS = 'audit. panic. user.delete user.password user.force_logout user.trust report.ban invite.ban_ retention.shred';

    public function __construct(
        private readonly PDO    $pdo,
        private readonly Mailer $mailer,
    ) {}

    /** @return array{to:string, actions:string} */
    public function settings(): array
    {
        $out = ['to' => '', 'actions' => self::DEFAULT_ACTIONS];
        try {
            $q = $this->pdo->prepare('SELECT `key`, `value` FROM `site_config` WHERE `key` IN (:a, :b)');
            $q->execute([':a' => self::KEY_TO, ':b' => self::KEY_ACTIONS]);
            foreach ($q->fetchAll(PDO::FETCH_KEY_PAIR) as $k => $v) {
                $out[$k === self::KEY_TO ? 'to' : 'actions'] = is_string($v) ? $v : '';
            }
        } catch (\Throwable) {
        }
        return $out;
    }

    /** False when the address isn't one. */
    public function save(string $to, string $actions): bool
    {
        $to = trim($to);
        if ($to !== '' && filter_var($to, FILTER_VALIDATE_EMAIL) === false) {
            return false;
        }
        $actions = implode(' ', self::prefixes($actions));
        try {
            $q = $this->pdo->prepare('INSERT INTO `site_config` (`key`, `value`) VALUES (:k, :v)
                                      ON DUPLICATE KEY UPDATE `value` = VALUES(`value`)');
            $q->execute([':k' => self::KEY_TO, ':v' => $to]);
            $q->execute([':k' => self::KEY_ACTIONS, ':v' => $actions]);
            return true;
        } catch (\Throwable) {
            return false;
        }
    }

    /** Whether `action` is one the settings alert on. */
    public static function matches(string $action, string $actions): bool
    {
        foreach (self::prefixes($actions) as $p) {
            if (str_starts_with($action, $p)) {
                return true;
            }
        }
        return false;
    }

    public function notify(string $action, string $resource, string $detail, string $username, string $ip): void
    {
        $s = $this->settings();
        if ($s['to'] === '' || !self::matches($action, $s['actions'])) {
            return;
        }
        $this->send($s['to'], $action, $resource, $detail, $username, $ip);
    }

    /** Mail one entry to `to`, whatever the settings say. */
    public function send(string $to, string $action, string $resource, string $detail, string $username, string $ip): void
    {
        $body = "An admin action you asked to be told about was just logged.\n\n"
            . 'Action:   ' . $action . "\n"
            . 'Resource: ' . $resource . "\n"
            . 'Detail:   ' . mb_substr($detail, 0, 500) . "\n"
            . 'By:       ' . ($username !== '' ? $username : '(no account)') . "\n"
            . 'Address:  ' . ($ip !== '' ? $ip : '-') . "\n"
            . 'At (UTC): ' . gmdate('Y-m-d H:i:s') . "\n\n"
            . "If this wasn't you or another admin, turn on panic mode and change the admin passwords.\n";
        try {
            $this->mailer->send($to, '', '[audit] ' . $action, $body);
        } catch (\Throwable) {
        }
    }

    /** @return list<string> */
    private static function prefixes(string $actions): array
    {
        $parts = preg_split('/[\s,]+/', $actions, -1, PREG_SPLIT_NO_EMPTY) ?: [];
        return array_values(array_unique(array_filter($parts, static fn (string $p): bool => preg_match('/^[a-z0-9_.\-]{1,64}$/', $p) === 1)));
    }
}
