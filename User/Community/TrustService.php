<?php
declare(strict_types=1);

namespace AstrX\User\Community;

use AstrX\Config\Config;
use AstrX\User\UserGroup;
use PDO;
use PDOException;

/**
 * Trust levels, in the manner of Discourse: a new account starts limited and
 * earns room as it ages and takes part; upheld reports take it away again.
 *
 *   0  New      can't post links in comments, few comments an hour,
 *               can't invite (unless the invite setting allows level 0)
 *   1  Basic    an account at least `l1_days` old
 *   2  Trusted  `l2_days` old with `l2_comments` visible comments
 *   3  Regular  `l3_days` old with `l3_comments` visible comments
 *
 * Every report against the account that the moderators upheld in the last
 * `report_window_days` takes one level off (never below 0). Admins and
 * moderators are always 3. An admin can fix an account's level by hand
 * (user.trust_override, set in Admin → Users), which wins over all of this.
 *
 * Read from the 'Trust' section of User.config.php (getConfig*, no setters):
 *
 *   l1_days, l2_days, l2_comments, l3_days, l3_comments, report_window_days
 *   link_level             the level a member needs to post links (0 = anyone,
 *                          guests included)
 *   new_comments_per_hour  comments a level-0 account may post in an hour
 *                          (0 = no limit)
 *
 * @phpstan-type Facts array{group:int,created:int,comments:int,upheld:int,override:?int}
 * @phpstan-type Rules array{l1_days:int,l2_days:int,l2_comments:int,l3_days:int,l3_comments:int}
 */
final class TrustService
{
    public const int NEW     = 0;
    public const int BASIC   = 1;
    public const int TRUSTED = 2;
    public const int REGULAR = 3;

    /** Lang keys of the level names, by level. */
    public const array NAME_KEYS = [
        self::NEW     => 'user.trust.level_0',
        self::BASIC   => 'user.trust.level_1',
        self::TRUSTED => 'user.trust.level_2',
        self::REGULAR => 'user.trust.level_3',
    ];

    /** @var array<string,int> levels already worked out in this request, by account */
    private array $memo = [];

    public function __construct(
        private readonly PDO    $pdo,
        private readonly Config $config,
    ) {}

    /** @return Rules */
    public function rules(): array
    {
        $n = fn (string $k, int $d): int => max(0, $this->config->getConfigInt('Trust', $k, $d));
        return [
            'l1_days'     => $n('l1_days', 1),
            'l2_days'     => $n('l2_days', 14),
            'l2_comments' => $n('l2_comments', 3),
            'l3_days'     => $n('l3_days', 60),
            'l3_comments' => $n('l3_comments', 20),
        ];
    }

    public function reportWindowDays(): int
    {
        return max(1, $this->config->getConfigInt('Trust', 'report_window_days', 90));
    }

    public function linkLevel(): int
    {
        return self::clamp($this->config->getConfigInt('Trust', 'link_level', self::BASIC));
    }

    public function newCommentsPerHour(): int
    {
        return max(0, $this->config->getConfigInt('Trust', 'new_comments_per_hour', 5));
    }

    /**
     * An account's level from what is known about it.
     *
     * @param Facts $facts
     * @param Rules $rules
     */
    public static function compute(array $facts, array $rules, int $now): int
    {
        if ($facts['override'] !== null) {
            return self::clamp($facts['override']);
        }
        if ($facts['group'] === UserGroup::ADMIN->value || $facts['group'] === UserGroup::MOD->value) {
            return self::REGULAR;
        }
        $days  = intdiv(max(0, $now - $facts['created']), 86400);
        $level = self::NEW;
        if ($days >= $rules['l1_days']) {
            $level = self::BASIC;
        }
        if ($level === self::BASIC && $days >= $rules['l2_days'] && $facts['comments'] >= $rules['l2_comments']) {
            $level = self::TRUSTED;
        }
        if ($level === self::TRUSTED && $days >= $rules['l3_days'] && $facts['comments'] >= $rules['l3_comments']) {
            $level = self::REGULAR;
        }
        return max(self::NEW, $level - $facts['upheld']);
    }

    public static function clamp(int $level): int
    {
        return max(self::NEW, min(self::REGULAR, $level));
    }

    /**
     * What the level is worked out from, or null for an account that does not
     * exist (or a database error).
     *
     * @return Facts|null
     */
    public function facts(string $userHexId): ?array
    {
        if (strlen($userHexId) !== 32 || !ctype_xdigit($userHexId)) {
            return null;
        }
        try {
            $stmt = $this->pdo->prepare(
                "SELECT u.`type`, UNIX_TIMESTAMP(u.`created_at`) AS created, u.`trust_override`,
                        (SELECT COUNT(*) FROM `comment` c WHERE c.`user_id` = u.`id` AND c.`hidden` = 0) AS comments,
                        (SELECT COUNT(DISTINCT r.`target_type`, r.`target_id`) FROM `report` r
                          WHERE r.`target_owner` = u.`id` AND r.`status` = 'upheld'
                            AND r.`resolved_at` > NOW() - INTERVAL :w DAY) AS upheld
                   FROM `user` u WHERE u.`id` = UNHEX(:u)"
            );
            $stmt->execute([':w' => $this->reportWindowDays(), ':u' => $userHexId]);
            $row = $stmt->fetch(PDO::FETCH_ASSOC);
        } catch (PDOException) {
            return null;
        }
        if (!is_array($row)) {
            return null;
        }
        $i = static fn (mixed $v): int => is_numeric($v) ? (int) $v : 0;
        return [
            'group'    => $i($row['type'] ?? 0),
            'created'  => $i($row['created'] ?? 0),
            'comments' => $i($row['comments'] ?? 0),
            'upheld'   => $i($row['upheld'] ?? 0),
            'override' => is_numeric($row['trust_override'] ?? null) ? (int) $row['trust_override'] : null,
        ];
    }

    /**
     * An account's level. An unknown account, or one whose facts can't be
     * read, is level 0: the limits fail closed.
     */
    public function levelOf(string $userHexId, ?int $now = null): int
    {
        $key = strtolower($userHexId);
        if (!isset($this->memo[$key])) {
            $facts = $this->facts($key);
            $this->memo[$key] = $facts === null ? self::NEW : self::compute($facts, $this->rules(), $now ?? time());
        }
        return $this->memo[$key];
    }

    /** Fix an account's level by hand (null: work it out again). */
    public function setOverride(string $userHexId, ?int $level): bool
    {
        if (strlen($userHexId) !== 32 || !ctype_xdigit($userHexId)) {
            return false;
        }
        try {
            $this->pdo->prepare('UPDATE `user` SET `trust_override` = :l WHERE `id` = UNHEX(:u)')
                ->execute([':l' => $level === null ? null : self::clamp($level), ':u' => $userHexId]);
        } catch (PDOException) {
            return false;
        }
        unset($this->memo[strtolower($userHexId)]);
        return true;
    }

    /** How many comments an account posted in the last $seconds. */
    public function recentComments(string $userHexId, int $seconds): int
    {
        try {
            $stmt = $this->pdo->prepare(
                'SELECT COUNT(*) FROM `comment` WHERE `user_id` = UNHEX(:u) AND `created_at` > NOW() - INTERVAL :s SECOND'
            );
            $stmt->execute([':u' => $userHexId, ':s' => max(1, $seconds)]);
            $n = $stmt->fetchColumn();
            return is_numeric($n) ? (int) $n : 0;
        } catch (PDOException) {
            return PHP_INT_MAX;
        }
    }

    /** Does the text hold a link: an http(s) address, a www. host or an onion address? */
    public static function hasLink(string $text): bool
    {
        return preg_match('~(?:\bhttps?://|\bwww\.[a-z0-9-]|\b[a-z2-7]{56}\.onion\b|\bftp://)~i', $text) === 1;
    }
}
