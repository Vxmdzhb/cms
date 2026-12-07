<?php
declare(strict_types=1);

namespace AstrX\User;

use PDO;
use PDOException;

/**
 * A member's notifications, read from what is already stored: replies to
 * their comments, comments that mention @username, and sign-ups with their
 * invite codes. Only "when did they last look" is kept
 * (user.notifications_seen_at), so nothing needs writing when a comment is
 * posted, and a hidden or deleted comment simply drops out.
 */
final class Notifications
{
    public const int LIMIT = 50;

    public function __construct(private readonly PDO $pdo) {}

    /**
     * Newest first, at most LIMIT; a reply that also mentions the member is
     * listed once, as a reply.
     *
     * @return list<array{kind:string, at:string, who:string, text:string, comment_id:int, page_url_id:string, page_i18n:bool, item_id:int}>
     */
    public function list(string $hexId, string $username): array
    {
        if (preg_match('/^[0-9a-f]{32}$/', $hexId) !== 1) {
            return [];
        }
        $cols = "c.id, c.item_id, c.content, c.created_at, p.url_id, p.i18n,
                 COALESCE(NULLIF(u.display_name, ''), u.username, c.name, '') AS who
            FROM comment c
            JOIN page p ON p.id = c.page_id
            LEFT JOIN user u ON u.id = c.user_id";
        $notMine = '(c.user_id IS NULL OR c.user_id <> UNHEX(:me)) AND c.hidden = 0';
        $out = [];
        $seen = [];
        try {
            $q = $this->pdo->prepare("SELECT $cols JOIN comment pc ON pc.id = c.reply_to
                WHERE pc.user_id = UNHEX(:u) AND $notMine ORDER BY c.created_at DESC LIMIT " . self::LIMIT);
            $q->execute([':u' => $hexId, ':me' => $hexId]);
            foreach (self::rows($q) as $r) {
                $c = $this->comment('reply', $r);
                $out[] = $c;
                $seen[$c['comment_id']] = true;
            }
            if (preg_match('/^[\p{L}\p{N}_.\-]{1,64}$/u', $username) === 1) {
                $q = $this->pdo->prepare("SELECT $cols WHERE c.content REGEXP :re AND $notMine
                    ORDER BY c.created_at DESC LIMIT " . self::LIMIT);
                $q->execute([':me' => $hexId, ':re' => '(?i)(?<![\w@])@' . preg_quote($username) . '(?![\w])']);
                foreach (self::rows($q) as $r) {
                    $c = $this->comment('mention', $r);
                    if (!isset($seen[$c['comment_id']])) {
                        $out[] = $c;
                    }
                }
            }
            $q = $this->pdo->prepare("SELECT i.code, i.used_at, COALESCE(NULLIF(u.display_name, ''), u.username, '') AS who
                FROM invite i LEFT JOIN user u ON u.id = i.used_by
                WHERE i.created_by = UNHEX(:u) AND i.used_at IS NOT NULL ORDER BY i.used_at DESC LIMIT " . self::LIMIT);
            $q->execute([':u' => $hexId]);
            foreach (self::rows($q) as $r) {
                $s = static fn (string $k): string => is_scalar($r[$k] ?? null) ? (string) $r[$k] : '';
                $out[] = ['kind' => 'invite', 'at' => $s('used_at'), 'who' => $s('who'),
                    'text' => $s('code'), 'comment_id' => 0, 'page_url_id' => '', 'page_i18n' => false, 'item_id' => 0];
            }
        } catch (PDOException) {
            return [];
        }
        usort($out, static fn (array $a, array $b): int => strcmp($b['at'], $a['at']));
        return array_slice($out, 0, self::LIMIT);
    }

    /** When the member last opened the page ('' for never). */
    public function seenAt(string $hexId): string
    {
        try {
            $q = $this->pdo->prepare('SELECT notifications_seen_at FROM user WHERE id = UNHEX(:u)');
            $q->execute([':u' => $hexId]);
            $v = $q->fetchColumn();
            return is_string($v) ? $v : '';
        } catch (PDOException) {
            return '';
        }
    }

    public function markSeen(string $hexId): void
    {
        try {
            $this->pdo->prepare('UPDATE user SET notifications_seen_at = CURRENT_TIMESTAMP WHERE id = UNHEX(:u)')
                ->execute([':u' => $hexId]);
        } catch (PDOException) {
            // the page still shows; only the "new" marks repeat next time
        }
    }

    /** @return list<array<array-key,mixed>> */
    private static function rows(\PDOStatement $q): array
    {
        return array_values(array_filter($q->fetchAll(PDO::FETCH_ASSOC), 'is_array'));
    }

    /**
     * @param array<array-key,mixed> $r
     * @return array{kind:string, at:string, who:string, text:string, comment_id:int, page_url_id:string, page_i18n:bool, item_id:int}
     */
    private function comment(string $kind, array $r): array
    {
        $text = preg_replace('/\s+/u', ' ', trim(is_string($r['content'] ?? null) ? $r['content'] : '')) ?? '';
        return [
            'kind'        => $kind,
            'at'          => is_string($r['created_at'] ?? null) ? $r['created_at'] : '',
            'who'         => is_string($r['who'] ?? null) ? $r['who'] : '',
            'text'        => mb_strlen($text) > 200 ? mb_substr($text, 0, 199) . '…' : $text,
            'comment_id'  => is_numeric($r['id'] ?? null) ? (int) $r['id'] : 0,
            'page_url_id' => is_string($r['url_id'] ?? null) ? $r['url_id'] : '',
            'page_i18n'   => (bool) ($r['i18n'] ?? false),
            'item_id'     => is_numeric($r['item_id'] ?? null) ? (int) $r['item_id'] : 0,
        ];
    }
}
