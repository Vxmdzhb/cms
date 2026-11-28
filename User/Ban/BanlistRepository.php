<?php
declare(strict_types=1);

namespace AstrX\User\Ban;

use AstrX\User\Diagnostic\UserDbDiagnostic;
use AstrX\Config\Config;
use AstrX\Config\InjectConfig;
use AstrX\Result\Diagnostics;
use AstrX\Result\Result;
use PDO;
use PDOException;
use AstrX\Result\DiagnosticLevel;

/**
 * Banlist data-access.
 *
 * Route/round definitions (penalty schedules) are stored in Banlist.config.php
 * and edited via the admin config UI. They are compile-time configuration, not
 * runtime data — keeping them in PHP gives full git history and zero DB coupling.
 *
 * Active ban records (who is banned, until when) are stored in the DB:
 *   banlist          — one row per ban (route name, reason, start/end, active flag)
 *   banlist_user     — FK → user
 *   banlist_email    — email address bans
 *   banlist_ip       — CIDR bans
 *
 * ban_route is now a VARCHAR(64) route key (e.g. 'permanent', 'bad_comment')
 * that matches the keys in Banlist.config.php → BanlistRepository.routes.
 * This removes the FK dependency on the now-dropped banlist_route/banlist_round
 * tables and makes ban records self-descriptive.
 *
 * Route key constants are defined here as the single source of truth.
 */
final class BanlistRepository
{
    // ---- Route key constants ------------------------------------------------
    // These match the array keys in Banlist.config.php.
    // Add new constants here when adding new routes to the config.

    public const string ROUTE_PERMANENT    = 'permanent';
    public const string ROUTE_BAD_COMMENT  = 'bad_comment';
    public const string ROUTE_FAILED_LOGIN = 'failed_login';
    // A module may ban under a route of its own (the chat's kicks use 'chat',
    // ChatKickPenalty::BANLIST_ROUTE); the key is just stored with the entry.

    /**
     * A banlist_ip row (alias bi) as it was entered: an IPv4 address without its
     * IPv4-mapped prefix, and no "/len" for a single address.
     */
    private const string CIDR_SQL = "IF(IS_IPV4_MAPPED(bi.network),
            CONCAT(INET6_NTOA(SUBSTRING(bi.network, 13, 4)), IF(bi.prefix_len = 128, '', CONCAT('/', bi.prefix_len - 96))),
            CONCAT(INET6_NTOA(bi.network), IF(bi.prefix_len = 128, '', CONCAT('/', bi.prefix_len))))";

    // -------------------------------------------------------------------------

    /**
     * Route configuration loaded from Banlist.config.php.
     * Shape: array<string, list<array{penalty:int, max_tries:int, check_time:int, enabled:bool}>>
     * @var array<string, list<array<string, mixed>>>
     */
    private array $routes = [];

    public function __construct(
        private readonly PDO    $pdo,
    ) {}

    /**
     * @param array<string, list<array<string,mixed>>> $routes
     */
    #[InjectConfig('routes')]
    public function setRoutes(array $routes): void
    {
        $this->routes = $routes;
    }

    // =========================================================================
    // Routes & rounds — read from PHP config
    // =========================================================================

    /**
     * All route definitions from config, each with its rounds.
     *
     * @return list<array{key:string, name:string, rounds:list<array<string,mixed>>}>
     */
    public function listRoutes(): array
    {
        $result = [];
        foreach ($this->routes as $key => $rounds) {
            $result[] = [
                'key'    => $key,
                'name'   => $key,   // display name = key; can be i18n'd in template
                'rounds' => $rounds,
            ];
        }
        return $result;
    }

    /**
     * Look up a single route's round schedule by key.
     *
     * @return list<array<string,mixed>>|null
     */
    public function routeRounds(string $routeKey): ?array
    {
        if (!isset($this->routes[$routeKey])) {
            return null;
        }
        return $this->routes[$routeKey];
    }

    // =========================================================================
    // Bans — listing & lookup
    // =========================================================================

    /**
     * Every entry, newest first: its subject (type and value; an account by its
     * username), its escalation state (round, tries) and whether it is in force.
     *
     * @return Result<list<array<string,mixed>>>
     */
    public function listAll(): Result
    {
        $columns = "b.id, b.ban_route, b.reason, b.start, b.end, b.active, b.penalty_round, b.tries,
                    (b.active = 1 AND (b.end IS NULL OR b.end > NOW())) AS in_force";
        try {
            $stmt = $this->pdo->query(
                "SELECT {$columns}, 'user' AS type,
                        COALESCE(u.username, LOWER(HEX(bu.user_id))) AS value
                   FROM banlist b
                   JOIN banlist_user bu ON bu.ban_id = b.id
                   LEFT JOIN user u ON u.id = bu.user_id
                 UNION ALL
                 SELECT {$columns}, 'email', be.email
                   FROM banlist b
                   JOIN banlist_email be ON be.ban_id = b.id
                 UNION ALL
                 SELECT {$columns}, 'ip', " . self::CIDR_SQL . "
                   FROM banlist b
                   JOIN banlist_ip bi ON bi.ban_id = b.id
                 UNION ALL
                 SELECT {$columns}, 'nick', bn.nick
                   FROM banlist b
                   JOIN banlist_nick bn ON bn.ban_id = b.id
                 ORDER BY id DESC"
            );
            assert($stmt !== false);
            /** @var list<array<string,mixed>> $rows */
            $rows = $stmt->fetchAll(PDO::FETCH_ASSOC);
            return Result::ok($rows);
        } catch (PDOException $e) {
            return $this->err($e);
        }
    }

    /**
     * The ban in force for an address, or null. With $routes, only bans under
     * one of those routes count (the site's own routes, leaving out a module's,
     * such as the chat's kicks).
     *
     * @param list<string>|null $routes
     * @return Result<array{id:int, ban_route:string, reason:string, end:int|null}|null>
     */
    public function activeBanForIp(string $ip, ?array $routes = null): Result
    {
        $parsed = self::parseCidr($ip);
        if ($parsed === null || $routes === []) { return Result::ok(null); }
        [$routeSql, $params] = self::routeFilter($routes);
        try {
            $stmt = $this->pdo->prepare(
                'SELECT b.id, b.ban_route, b.reason, UNIX_TIMESTAMP(b.end) AS end_ts, bi.network, bi.prefix_len
                   FROM banlist b JOIN banlist_ip bi ON bi.ban_id = b.id
                  WHERE b.active = 1 AND (b.end IS NULL OR b.end > NOW())' . $routeSql . '
                  ORDER BY b.end IS NULL DESC, b.end DESC'
            );
            $stmt->execute($params);
            /** @var list<array<string,mixed>> $rows */
            $rows = $stmt->fetchAll(PDO::FETCH_ASSOC);
            foreach ($rows as $row) {
                // Fail closed. A fetched integer isn't always an int (STRINGIFY_FETCHES,
                // other drivers, BIGINT), and a prefix of 0 would make the ban match
                // nothing: accept numeric strings and fall back to /128, an exact match.
                $prefixLen = is_numeric($row['prefix_len']) ? (int) $row['prefix_len'] : 128;
                if (self::ipMatchesCidr($parsed['network'], is_scalar($row['network']) ? (string) $row['network'] : '', $prefixLen)) {
                    return Result::ok(self::banRow($row));
                }
            }
            return Result::ok(null);
        } catch (PDOException $e) {
            return $this->err($e);
        }
    }

    /**
     * The ban in force for an account, an email address or a chat nick, or null.
     *
     * @param 'user'|'email'|'nick' $kind  a user is given as its hex id
     * @param list<string>|null     $routes as for activeBanForIp()
     * @return Result<array{id:int, ban_route:string, reason:string, end:int|null}|null>
     */
    public function activeBanFor(string $kind, string $value, ?array $routes = null): Result
    {
        if ($value === '' || $routes === []) { return Result::ok(null); }
        $join = match ($kind) {
            'user'  => 'JOIN banlist_user s ON s.ban_id = b.id AND s.user_id = UNHEX(:v)',
            'email' => 'JOIN banlist_email s ON s.ban_id = b.id AND LOWER(s.email) = LOWER(:v)',
            'nick'  => 'JOIN banlist_nick s ON s.ban_id = b.id AND LOWER(s.nick) = LOWER(:v)',
        };
        [$routeSql, $params] = self::routeFilter($routes);
        try {
            $stmt = $this->pdo->prepare(
                'SELECT b.id, b.ban_route, b.reason, UNIX_TIMESTAMP(b.end) AS end_ts
                   FROM banlist b ' . $join . '
                  WHERE b.active = 1 AND (b.end IS NULL OR b.end > NOW())' . $routeSql . '
                  ORDER BY b.end IS NULL DESC, b.end DESC LIMIT 1'
            );
            $stmt->execute([':v' => $value] + $params);
            $row = $stmt->fetch(PDO::FETCH_ASSOC);
            /** @var array<string,mixed>|false $row */
            return Result::ok($row === false ? null : self::banRow($row));
        } catch (PDOException $e) {
            return $this->err($e);
        }
    }

    /**
     * @param list<string>|null $routes
     * @return array{0: string, 1: array<string, string>} SQL to append, and its parameters
     */
    private static function routeFilter(?array $routes): array
    {
        if ($routes === null) { return ['', []]; }
        $params = [];
        foreach (array_values($routes) as $i => $route) {
            $params[':route' . $i] = $route;
        }
        return [' AND b.ban_route IN (' . implode(', ', array_keys($params)) . ')', $params];
    }

    /**
     * @param array<string,mixed> $row
     * @return array{id:int, ban_route:string, reason:string, end:int|null}
     */
    private static function banRow(array $row): array
    {
        return [
            'id'        => is_numeric($row['id'] ?? null) ? (int) $row['id'] : 0,
            'ban_route' => is_string($row['ban_route'] ?? null) ? $row['ban_route'] : '',
            'reason'    => is_string($row['reason'] ?? null) ? $row['reason'] : '',
            'end'       => is_numeric($row['end_ts'] ?? null) ? (int) $row['end_ts'] : null,
        ];
    }

    // =========================================================================
    // Offence records — the escalation state of one subject on one route
    // =========================================================================

    /**
     * The newest entry of a route for one address or account: it carries the
     * subject's current round, the offences counted in the current window
     * (tries) and when that window opened (check_time).
     *
     * @param 'ip'|'user' $kind
     * @return Result<array{id:int, round:int, tries:int, window:int|null}|null>
     */
    public function offenceRecord(string $route, string $kind, string $value): Result
    {
        $subject = $this->subjectJoin($kind, $value);
        if ($subject === null) { return Result::ok(null); }
        [$join, $params] = $subject;
        try {
            $stmt = $this->pdo->prepare(
                'SELECT b.id, b.penalty_round, b.tries, UNIX_TIMESTAMP(b.check_time) AS window_ts
                   FROM banlist b ' . $join . '
                  WHERE b.ban_route = :route
                  ORDER BY b.id DESC LIMIT 1'
            );
            $stmt->execute([':route' => $route] + $params);
            $row = $stmt->fetch(PDO::FETCH_ASSOC);
            if (!is_array($row)) { return Result::ok(null); }
            return Result::ok([
                'id'     => is_numeric($row['id']) ? (int) $row['id'] : 0,
                'round'  => is_numeric($row['penalty_round']) ? (int) $row['penalty_round'] : 0,
                'tries'  => is_numeric($row['tries']) ? (int) $row['tries'] : 0,
                'window' => is_numeric($row['window_ts']) ? (int) $row['window_ts'] : null,
            ]);
        } catch (PDOException $e) {
            return $this->err($e);
        }
    }

    /**
     * Start an offence record. It is inactive (enforces nothing) until a round's
     * offences run out and saveOffence() imposes the penalty.
     *
     * @param 'ip'|'user' $kind
     * @return Result<int>
     */
    public function createOffenceRecord(string $route, string $kind, string $value, int $round, int $tries, int $window): Result
    {
        try {
            $this->pdo->prepare(
                'INSERT INTO banlist (ban_route, penalty_round, tries, check_time, active)
                 VALUES (:route, :round, :tries, FROM_UNIXTIME(:window), 0)'
            )->execute([':route' => $route, ':round' => $round, ':tries' => $tries, ':window' => $window]);
            $id = (int) $this->pdo->lastInsertId();
            if ($kind === 'ip') {
                $parsed = self::parseCidr($value);
                if ($parsed === null) { return Result::ok($id); }
                $this->pdo->prepare('INSERT INTO banlist_ip (ban_id, network, prefix_len) VALUES (:id, :net, :prefix)')
                    ->execute([':id' => $id, ':net' => $parsed['network'], ':prefix' => $parsed['prefix']]);
            } else {
                $this->pdo->prepare('INSERT INTO banlist_user (ban_id, user_id) VALUES (:id, UNHEX(:uid))')
                    ->execute([':id' => $id, ':uid' => $value]);
            }
            return Result::ok($id);
        } catch (PDOException $e) {
            return $this->err($e);
        }
    }

    /**
     * Update an offence record's round, count and window. With $penaltySeconds
     * the record also becomes a ban in force: for that many seconds from now, or
     * for good when it is 0.
     *
     * @return Result<bool>
     */
    public function saveOffence(int $id, int $round, int $tries, int $window, ?int $penaltySeconds = null): Result
    {
        try {
            $params = [':round' => $round, ':tries' => $tries, ':window' => $window, ':id' => $id];
            $ban = '';
            if ($penaltySeconds !== null) {
                $ban = $penaltySeconds > 0
                    ? ', active = 1, start = NOW(), end = NOW() + INTERVAL :secs SECOND'
                    : ', active = 1, start = NOW(), end = NULL';
                if ($penaltySeconds > 0) { $params[':secs'] = $penaltySeconds; }
            }
            $this->pdo->prepare(
                'UPDATE banlist SET penalty_round = :round, tries = :tries, check_time = FROM_UNIXTIME(:window)' . $ban . ' WHERE id = :id'
            )->execute($params);
            return Result::ok(true);
        } catch (PDOException $e) {
            return $this->err($e);
        }
    }

    /**
     * @param 'ip'|'user' $kind
     * @return array{0: string, 1: array<string, string>}|null
     */
    private function subjectJoin(string $kind, string $value): ?array
    {
        if ($kind === 'user') {
            return ['JOIN banlist_user s ON s.ban_id = b.id AND s.user_id = UNHEX(:v)', [':v' => $value]];
        }
        $parsed = self::parseCidr($value);
        if ($parsed === null) { return null; }
        return [
            'JOIN banlist_ip s ON s.ban_id = b.id AND s.network = :v AND s.prefix_len = :p',
            [':v' => $parsed['network'], ':p' => (string) $parsed['prefix']],
        ];
    }

    // =========================================================================
    // Bans — write
    // =========================================================================

    /** @return Result<int> */
    public function banCidr(string $cidr, string $reason, string $route, ?string $end = null): Result
    {
        $parsed = self::parseCidr($cidr);
        if ($parsed === null) {
            return Result::err(null, Diagnostics::of(new UserDbDiagnostic(
                                                         'astrx.user/db_error', DiagnosticLevel::ERROR, "Invalid IP/CIDR: {$cidr}"
                                                     )));
        }
        $coreResult = $this->insertCore($reason, $route, $end);
        if (!$coreResult->isOk()) { return $coreResult; }
        $banId = $coreResult->unwrap();
        try {
            $this->pdo->prepare(
                'INSERT INTO banlist_ip (ban_id, network, prefix_len) VALUES (:id, :net, :prefix)'
            )->execute([':id' => $banId, ':net' => $parsed['network'], ':prefix' => $parsed['prefix']]);
            return Result::ok($banId);
        } catch (PDOException $e) {
            return $this->err($e);
        }
    }

    /** @return Result<int> */
    public function banEmail(string $email, string $reason, string $route, ?string $end = null): Result
    {
        $coreResult = $this->insertCore($reason, $route, $end);
        if (!$coreResult->isOk()) { return $coreResult; }
        $banId = $coreResult->unwrap();
        try {
            $this->pdo->prepare(
                'INSERT INTO banlist_email (ban_id, email) VALUES (:id, :email)'
            )->execute([':id' => $banId, ':email' => $email]);
            return Result::ok($banId);
        } catch (PDOException $e) {
            return $this->err($e);
        }
    }

    /** @return Result<int> */
    public function banUser(string $hexUserId, string $reason, string $route, ?string $end = null): Result
    {
        $coreResult = $this->insertCore($reason, $route, $end);
        if (!$coreResult->isOk()) { return $coreResult; }
        $banId = $coreResult->unwrap();
        try {
            $this->pdo->prepare(
                'INSERT INTO banlist_user (ban_id, user_id) VALUES (:id, UNHEX(:uid))'
            )->execute([':id' => $banId, ':uid' => $hexUserId]);
            return Result::ok($banId);
        } catch (PDOException $e) {
            return $this->err($e);
        }
    }

    /** @return Result<int> */
    public function banNick(string $nick, string $reason, string $route, ?string $end = null): Result
    {
        $coreResult = $this->insertCore($reason, $route, $end);
        if (!$coreResult->isOk()) { return $coreResult; }
        $banId = $coreResult->unwrap();
        try {
            $this->pdo->prepare(
                'INSERT INTO banlist_nick (ban_id, nick) VALUES (:id, :nick)'
            )->execute([':id' => $banId, ':nick' => $nick]);
            return Result::ok($banId);
        } catch (PDOException $e) {
            return $this->err($e);
        }
    }

    /** @return Result<bool> */
    public function updateBan(int $id, string $reason, string $route, ?string $end, bool $active): Result
    {
        try {
            $this->pdo->prepare(
                'UPDATE banlist SET reason = :reason, ban_route = :route, end = :end, active = :active
                  WHERE id = :id'
            )->execute([':reason' => $reason, ':route' => $route,
                        ':end' => $end, ':active' => (int) $active, ':id' => $id]);
            return Result::ok(true);
        } catch (PDOException $e) {
            return $this->err($e);
        }
    }

    /** @return Result<bool> */
    public function setActive(int $id, bool $active): Result
    {
        try {
            $this->pdo->prepare('UPDATE banlist SET active = :a WHERE id = :id')
                ->execute([':a' => (int) $active, ':id' => $id]);
            return Result::ok(true);
        } catch (PDOException $e) {
            return $this->err($e);
        }
    }

    /** @return Result<bool> */
    public function delete(int $id): Result
    {
        try {
            $this->pdo->prepare('DELETE FROM banlist WHERE id = :id')
                ->execute([':id' => $id]);
            return Result::ok(true);
        } catch (PDOException $e) {
            return $this->err($e);
        }
    }

    // =========================================================================
    // CIDR helpers
    // =========================================================================

    /** @return array{network:string,prefix:int}|null */
    public static function parseCidr(string $cidr): ?array
    {
        $cidr = trim($cidr);
        if (str_contains($cidr, '/')) {
            [$addr, $prefixStr] = explode('/', $cidr, 2);
            // Reject empty, negative or non-numeric prefixes before the IPv4 +96 offset,
            // so "1.2.3.4/" or "1.2.3.4/-10" can't become a mask matching every
            // IPv4-mapped address.
            if (!ctype_digit($prefixStr)) { return null; }
            $prefix = (int) $prefixStr;
        } else {
            $addr   = $cidr;
            $prefix = str_contains($cidr, ':') ? 128 : 32;
        }
        if (filter_var($addr, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4)) {
            if ($prefix > 32) { return null; }   // IPv4 prefix length is 0..32
            $packed = inet_pton('::ffff:' . $addr);
            $prefix += 96;
        } elseif (filter_var($addr, FILTER_VALIDATE_IP, FILTER_FLAG_IPV6)) {
            if ($prefix > 128) { return null; }  // IPv6 prefix length is 0..128
            $packed = inet_pton($addr);
        } else {
            return null;
        }
        if ($packed === false) { return null; }
        return ['network' => self::applyMask($packed, $prefix), 'prefix' => $prefix];
    }

    private static function applyMask(string $packed, int $prefix): string
    {
        $result = str_repeat("\x00", 16);
        for ($i = 0; $i < 16; $i++) {
            $bits      = max(0, min(8, $prefix - $i * 8));
            $mask      = $bits === 0 ? 0x00 : (0xFF & (0xFF << (8 - $bits)));
            $result[$i] = chr(ord($packed[$i]) & $mask);
        }
        return $result;
    }

    public static function ipMatchesCidr(string $packedIp, string $packedNetwork, int $prefix): bool
    {
        return self::applyMask($packedIp, $prefix) === $packedNetwork;
    }

    // =========================================================================

    /** @return Result<int> */
    private function insertCore(string $reason, string $route, ?string $end): Result
    {
        try {
            $this->pdo->prepare(
                'INSERT INTO banlist (ban_route, reason, end) VALUES (:route, :reason, :end)'
            )->execute([':route' => $route, ':reason' => $reason, ':end' => $end]);
            return Result::ok((int) $this->pdo->lastInsertId());
        } catch (PDOException $e) {
            return $this->err($e);
        }
    }

    /** @return Result<never> */
    private function err(PDOException $e): Result
    {
        return Result::err(null, Diagnostics::of(new UserDbDiagnostic(
                                                     'astrx.user/db_error', DiagnosticLevel::ERROR, $e->getMessage()
                                                 )));
    }

    /**
     * Count active bans referencing the given route key.
     * Used by AdminBanlistController to prevent deleting in-use routes.
     *
     * @return Result<int>
     */
    public function countBansForRoute(string $routeKey): Result
    {
        try {
            $stmt = $this->pdo->prepare(
                'SELECT COUNT(*) FROM `banlist` WHERE `ban_route` = :route'
            );
            $stmt->execute([':route' => $routeKey]);
            return Result::ok((int) $stmt->fetchColumn());
        } catch (\PDOException $e) {
            return $this->err($e);
        }
    }

}
