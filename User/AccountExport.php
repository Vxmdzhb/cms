<?php
declare(strict_types=1);

namespace AstrX\User;

use PDO;

/**
 * A member's own data, as one JSON document they can download from Settings:
 * the account (no secrets: no password hash, no keys, no tokens), their
 * comments, and what they wrote with the modules that are installed (blog
 * posts, chat messages, board posts). A table that isn't there is skipped.
 */
final class AccountExport
{
    public function __construct(private readonly PDO $pdo) {}

    /** The document for the account `$hexId` (32 hex characters). */
    public function json(string $hexId): string
    {
        $id = hex2bin($hexId);
        $doc = ['exported_at' => gmdate('c'), 'format' => 'astrx-account-export/1'];
        $doc['account'] = $this->one(
            'SELECT username, display_name, email, mailbox, created_at, last_access FROM `user` WHERE id = :id', $id);
        $doc['comments'] = $this->all(
            'SELECT c.id, c.page_id, c.content, c.created_at FROM `comment` c WHERE c.user_id = :id ORDER BY c.id', $id);
        $doc['blog_posts'] = $this->all(
            'SELECT slug, title, summary, body, visibility, post_date, updated_at FROM `content_page` WHERE author_id = :id ORDER BY id', $id);
        $doc['chat_messages'] = $this->all(
            'SELECT * FROM `chat_message` WHERE user_id = :id ORDER BY 1', $id);
        $doc['board_posts'] = $this->all(
            'SELECT * FROM `board_post` WHERE user_id = :id ORDER BY 1', $id);
        return (string) json_encode($doc, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE | JSON_INVALID_UTF8_SUBSTITUTE);
    }

    /** @return array<string,mixed>|null */
    private function one(string $sql, string|false $id): ?array
    {
        $rows = $this->all($sql, $id);
        return $rows[0] ?? null;
    }

    /** @return list<array<string,mixed>> */
    private function all(string $sql, string|false $id): array
    {
        if ($id === false) {
            return [];
        }
        try {
            $st = $this->pdo->prepare($sql);
            $st->execute([':id' => $id]);
            $out = [];
            foreach ($st->fetchAll(PDO::FETCH_ASSOC) as $row) {
                if (!is_array($row)) {
                    continue;
                }
                $clean = [];
                foreach ($row as $k => $v) {
                    $k = is_string($k) ? $k : (string) (int) $k;
                    // Binary ids and hashes are dropped or shown as hex; no secret column is selected above.
                    if (in_array($k, ['password', 'secret', 'token', 'key_hash', 'pubkey', 'delete_pw_hash', 'poster_key', 'body_html'], true)) {
                        continue;
                    }
                    $clean[$k] = is_string($v) && !mb_check_encoding($v, 'UTF-8') ? bin2hex($v) : $v;
                }
                $out[] = $clean;
            }
            return $out;
        } catch (\PDOException) {
            return []; // the module that owns the table isn't installed
        }
    }
}
