<?php
declare(strict_types=1);

namespace AstrX\Comment\Report;

use AstrX\Comment\CommentRepository;
use AstrX\Config\Config;
use AstrX\Result\Result;
use AstrX\User\UserRepository;

/**
 * Reports: members flag a comment, a profile or a search result; the
 * moderators work through one queue (Admin → Reports).
 *
 * Targets:
 *   comment  id = the comment's number; its author owns it
 *   user     id = the account's id; the account owns it
 *   result   id = the result's address (http or https); nobody owns it, and
 *            it is stored under the address's SHA-256
 *
 * A member reports a target once, and files at most `daily_limit` reports a
 * day ('Report' section of User.config.php, default 20). Reporting a comment
 * also flags it, so Admin → Comments' "flagged" filter still finds it.
 *
 * @phpstan-type Target array{type:string,id:string,owner:?string,excerpt:string,url:string}
 * @phpstan-import-type QueueRow from ReportRepository
 */
final class ReportService
{
    public const array TYPES   = ['comment', 'user', 'result'];
    public const array REASONS = ['spam', 'abuse', 'illegal', 'other'];

    public function __construct(
        private readonly ReportRepository  $repo,
        private readonly CommentRepository $comments,
        private readonly UserRepository    $users,
        private readonly Config            $config,
    ) {}

    public function dailyLimit(): int
    {
        return max(0, $this->config->getConfigInt('Report', 'daily_limit', 20));
    }

    /**
     * What a report would be about, or null when there is no such target.
     * $title names a search result (the page's title, as the result showed it).
     *
     * @return Target|null
     */
    public function target(string $type, string $rawId, string $title = ''): ?array
    {
        switch ($type) {
            case 'comment':
                $id = ctype_digit($rawId) ? (int) $rawId : 0;
                if ($id <= 0) {
                    return null;
                }
                $row = $this->comments->findById($id)->valueOr(null);
                if (!is_array($row)) {
                    return null;
                }
                $owner = is_string($row['user_id'] ?? null) && strlen($row['user_id']) === 32 ? $row['user_id'] : null;
                $text  = is_string($row['content'] ?? null) ? $row['content'] : '';
                return ['type' => 'comment', 'id' => (string) $id, 'owner' => $owner, 'excerpt' => self::cut($text, 300), 'url' => ''];

            case 'user':
                $hex = strtolower($rawId);
                if (strlen($hex) !== 32 || !ctype_xdigit($hex)) {
                    return null;
                }
                $row = $this->users->findPublicById($hex)->valueOr(null);
                if (!is_array($row)) {
                    return null;
                }
                $name    = is_string($row['username'] ?? null) ? $row['username'] : '';
                $display = is_string($row['display_name'] ?? null) ? $row['display_name'] : '';
                $label   = $display !== '' && $display !== $name ? "{$name} ({$display})" : $name;
                return ['type' => 'user', 'id' => $hex, 'owner' => $hex, 'excerpt' => self::cut($label, 300), 'url' => ''];

            case 'result':
                $url = trim($rawId);
                if (!self::isWebAddress($url)) {
                    return null;
                }
                $label = self::cut(trim($title), 200);
                return ['type' => 'result', 'id' => hash('sha256', $url), 'owner' => null,
                        'excerpt' => $label !== '' ? $label : self::cut($url, 300), 'url' => $url];
        }
        return null;
    }

    /**
     * File a report. The error value says why it was refused: 'bad_target',
     * 'bad_reason', 'own' (one's own comment or profile), 'duplicate' (this
     * member already reported it), 'too_many' (the daily limit), or 'error'.
     *
     * @return Result<bool> true
     */
    public function file(
        string $reporterHex, string $type, string $rawId, string $reason,
        string $note, string $back = '', string $title = '',
    ): Result {
        if (!in_array($reason, self::REASONS, true)) {
            return Result::err('bad_reason');
        }
        $target = $this->target($type, $rawId, $title);
        if ($target === null) {
            return Result::err('bad_target');
        }
        if ($target['owner'] !== null && $target['owner'] === strtolower($reporterHex)) {
            return Result::err('own');
        }
        $limit = $this->dailyLimit();
        if ($limit > 0) {
            $filed = $this->repo->filedToday($reporterHex);
            if (!$filed->isOk()) {
                return Result::err('error', $filed->diagnostics());
            }
            if ($filed->unwrap() >= $limit) {
                return Result::err('too_many');
            }
        }
        // Local targets are resolved from their IDs when a moderator opens the queue.
        $url = $target['url'];
        $added = $this->repo->add(
            $target['type'], $target['id'], $target['owner'], $url, $target['excerpt'],
            strtolower($reporterHex), $reason, self::cut(trim($note), 500),
        );
        if (!$added->isOk()) {
            return Result::err('error', $added->diagnostics());
        }
        if ($added->unwrap() !== true) {
            return Result::err('duplicate');
        }
        if ($target['type'] === 'comment') {
            $this->comments->setFlagged((int) $target['id'], true);
        }
        return Result::ok(true);
    }

    /** @return Result<list<QueueRow>> */
    public function queue(string $status): Result
    {
        return $this->repo->queue($status);
    }

    /**
     * Decide a target's open reports: 'upheld' or 'dismissed'. A decided
     * comment is no longer flagged. How many reports were decided.
     *
     * @return Result<int>
     */
    public function decide(string $type, string $id, string $status, ?string $adminHex): Result
    {
        $done = $this->repo->resolve($type, $id, $status, $adminHex);
        if ($done->isOk() && $type === 'comment' && ctype_digit($id)) {
            $this->comments->setFlagged((int) $id, false);
        }
        return $done;
    }

    /** @return Result<string> */
    public function ownerOf(string $type, string $id): Result
    {
        return $this->repo->ownerOf($type, $id);
    }

    /** @return Result<int> */
    public function openCount(): Result
    {
        return $this->repo->openCount();
    }

    /** An http(s) address with a host, short enough to store. */
    public static function isWebAddress(string $url): bool
    {
        if ($url === '' || strlen($url) > 512 || preg_match('/[\x00-\x20\x7f]/', $url) === 1) {
            return false;
        }
        $scheme = strtolower((string) parse_url($url, PHP_URL_SCHEME));
        $host   = (string) parse_url($url, PHP_URL_HOST);
        return in_array($scheme, ['http', 'https'], true) && $host !== '';
    }

    /**
     * A path on this site ('/a/b?c'), or '' for anything else: an address
     * elsewhere, a scheme, a protocol-relative '//host', a backslash.
     */
    public static function localPath(string $path): string
    {
        if ($path === '' || strlen($path) > 512 || ($path[0] !== '/' && !preg_match('~^[a-zA-Z0-9_-]+\.php\?~', $path)) || str_starts_with($path, '//')
            || str_contains($path, '\\') || preg_match('/[\x00-\x1f\x7f]/', $path) === 1) {
            return '';
        }
        return $path;
    }

    private static function cut(string $s, int $n): string
    {
        $s = trim(preg_replace('/\s+/u', ' ', $s) ?? $s);
        return mb_strlen($s) > $n ? mb_substr($s, 0, $n - 1) . '…' : $s;
    }
}
