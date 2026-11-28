<?php
declare(strict_types=1);

namespace AstrX\User\Ban;

use AstrX\Config\InjectConfig;
use AstrX\Result\DiagnosticLevel;
use AstrX\Result\DiagnosticSinkInterface;
use AstrX\Result\Diagnostics;
use AstrX\Result\Result;

/**
 * The site's bans (Admin > Banlist): who may not log in, register, recover an
 * account or comment, and the escalation of repeated offences.
 *
 * Which bans count. Only entries under the site's routes (the keys of
 * BanlistRepository.routes) apply here. A module that bans under a route of
 * its own keeps that ban to itself: a chat kick ('chat') keeps someone out of
 * the chat, not off the site.
 *
 * Shared addresses. Behind a Tor hidden service, or any proxy on the same
 * machine, every visitor arrives from the same address (127.0.0.1, ::1, or no
 * IP at all through a Unix socket). Banning or counting offences against that
 * address would lock everyone out, so a shared address is never matched
 * against IP bans and never collects offences. More can be listed in
 * shared_addresses (e.g. a separate Tor host's address). Accounts and email
 * addresses are still checked.
 *
 * Escalation. Each offence route (failed_login, bad_comment, …) is a list of
 * rounds: {penalty, max_tries, check_time, enabled}. An offender's state is one
 * banlist entry per route (penalty_round, tries, check_time = the window's
 * start). An offence opens a new window when the round's check_time has passed,
 * then counts; when the count reaches max_tries (or at once, when max_tries is
 * 0) the entry becomes a ban for `penalty` seconds (0 = permanent) and the
 * offender moves to the next enabled round.
 */
final class SiteBans
{
    /** @var list<string> */
    private array $sharedAddresses = [];

    public function __construct(private readonly BanlistRepository $banlist) {}

    /** @param list<string> $cidrs addresses or CIDR ranges every visitor may share */
    #[InjectConfig('shared_addresses')]
    public function setSharedAddresses(array $cidrs): void
    {
        $this->sharedAddresses = array_values(array_filter($cidrs, 'is_string'));
    }

    /**
     * True when an address cannot stand for one visitor: not an IP at all (a
     * Unix socket), unspecified, loopback, or listed in shared_addresses.
     */
    public function isSharedAddress(string $ip): bool
    {
        $parsed = BanlistRepository::parseCidr($ip);
        if ($parsed === null || str_contains($ip, '/')) {
            return true;
        }
        foreach (['127.0.0.0/8', '::1/128', '0.0.0.0/32', '::/128', ...$this->sharedAddresses] as $cidr) {
            $range = BanlistRepository::parseCidr($cidr);
            if ($range !== null && BanlistRepository::ipMatchesCidr($parsed['network'], $range['network'], $range['prefix'])) {
                return true;
            }
        }
        return false;
    }

    /** @return Result<Ban|null> the ban in force for this visitor's address */
    public function forAddress(string $ip): Result
    {
        if ($this->isSharedAddress($ip)) {
            return Result::ok(null);
        }
        return $this->banlist->activeBanForIp($ip, $this->routes())->map(self::toBan(...));
    }

    /** @return Result<Ban|null> */
    public function forUser(string $hexUserId): Result
    {
        return $this->banlist->activeBanFor('user', $hexUserId, $this->routes())->map(self::toBan(...));
    }

    /** @return Result<Ban|null> */
    public function forEmail(string $email): Result
    {
        $email = trim($email);
        return $email === ''
            ? Result::ok(null)
            : $this->banlist->activeBanFor('email', $email, $this->routes())->map(self::toBan(...));
    }

    /**
     * The first ban in force among an address, an account and an email address;
     * pass '' for what does not apply.
     *
     * @return Result<Ban|null>
     */
    public function find(string $ip = '', string $hexUserId = '', string $email = ''): Result
    {
        $checks = [];
        if ($ip !== '') { $checks[] = fn (): Result => $this->forAddress($ip); }
        if ($hexUserId !== '') { $checks[] = fn (): Result => $this->forUser($hexUserId); }
        if ($email !== '') { $checks[] = fn (): Result => $this->forEmail($email); }
        foreach ($checks as $check) {
            /** @var Result<Ban|null> $found */
            $found = $check();
            if (!$found->isOk() || $found->unwrap() !== null) {
                return $found;
            }
        }
        return Result::ok(null);
    }

    /**
     * Report a lookup to $sink: the refusal when it found a ban, the lookup's
     * own diagnostics when it failed (a failed lookup refuses nothing).
     *
     * @param Result<Ban|null> $found
     * @return bool true when banned
     */
    public function report(Result $found, DiagnosticSinkInterface $sink): bool
    {
        $found->drainTo($sink);
        $ban = $found->valueOr(null);
        if (!$ban instanceof Ban) {
            return false;
        }
        $this->refusal($ban)->drainTo($sink);
        return true;
    }

    /**
     * The refusal shown to a banned visitor: when the ban ends and why.
     *
     * @return Result<never>
     */
    public function refusal(Ban $ban): Result
    {
        return Result::err(null, Diagnostics::of(
            new BannedDiagnostic('astrx.user/banned', DiagnosticLevel::WARNING, $ban)
        ));
    }

    /**
     * Count one offence on a route against an account, or else an address.
     * A shared address, an unknown route or one with no enabled round counts
     * nothing.
     *
     * @return Result<Ban|null> the ban this offence imposed, if it imposed one
     */
    public function offence(string $route, string $ip, ?string $hexUserId = null): Result
    {
        $rounds = $this->enabledRounds($route);
        if ($rounds === []) {
            return Result::ok(null);
        }
        if ($hexUserId !== null && $hexUserId !== '') {
            [$kind, $subject] = ['user', $hexUserId];
        } elseif (!$this->isSharedAddress($ip)) {
            [$kind, $subject] = ['ip', $ip];
        } else {
            return Result::ok(null);
        }

        $found = $this->banlist->offenceRecord($route, $kind, $subject);
        if (!$found->isOk()) {
            return Result::err(null, $found->diagnostics());
        }
        $record = $found->unwrap();
        $now    = time();
        $round  = self::currentRound($rounds, $record['round'] ?? array_key_first($rounds));
        $tries  = $record['tries'] ?? 0;
        $window = $record['window'] ?? $now;

        $rule = $rounds[$round];
        if ($rule['check_time'] > 0 && $now - $window > $rule['check_time']) {
            $tries  = 0;
            $window = $now;
        }
        $tries++;

        $penalty = null;
        if ($rule['max_tries'] <= 0 || $tries >= $rule['max_tries']) {
            $penalty = $rule['penalty'];
            $round   = self::nextRound($rounds, $round);
            $tries   = 0;
            $window  = $now;
        }

        if ($record === null) {
            $created = $this->banlist->createOffenceRecord($route, $kind, $subject, $round, $tries, $window);
            if (!$created->isOk()) {
                return Result::err(null, $created->diagnostics());
            }
            $id = $created->unwrap();
            $saved = $penalty !== null ? $this->banlist->saveOffence($id, $round, $tries, $window, $penalty) : Result::ok(true);
        } else {
            $id    = $record['id'];
            $saved = $this->banlist->saveOffence($id, $round, $tries, $window, $penalty);
        }
        if (!$saved->isOk()) {
            return Result::err(null, $saved->diagnostics());
        }
        return Result::ok($penalty === null ? null : new Ban($id, $route, '', $penalty > 0 ? $now + $penalty : null));
    }

    /** @return list<string> the site's routes */
    private function routes(): array
    {
        return array_map('strval', array_column($this->banlist->listRoutes(), 'key'));
    }

    /**
     * The route's enabled rounds by their index, in order.
     *
     * @return array<int, array{penalty:int, max_tries:int, check_time:int}>
     */
    private function enabledRounds(string $route): array
    {
        $rounds = [];
        foreach ($this->banlist->routeRounds($route) ?? [] as $index => $round) {
            if (!is_array($round) || ($round['enabled'] ?? true) !== true) {
                continue;
            }
            $rounds[(int) $index] = [
                'penalty'    => max(0, is_numeric($round['penalty'] ?? null) ? (int) $round['penalty'] : 0),
                'max_tries'  => max(0, is_numeric($round['max_tries'] ?? null) ? (int) $round['max_tries'] : 0),
                'check_time' => max(0, is_numeric($round['check_time'] ?? null) ? (int) $round['check_time'] : 0),
            ];
        }
        ksort($rounds);
        return $rounds;
    }

    /**
     * The stored round, or the next enabled one when it has been disabled (the
     * last enabled one past the end).
     *
     * @param non-empty-array<int, mixed> $rounds
     */
    private static function currentRound(array $rounds, ?int $stored): int
    {
        foreach (array_keys($rounds) as $index) {
            if ($stored === null || $index >= $stored) {
                return $index;
            }
        }
        return (int) array_key_last($rounds);
    }

    /** @param non-empty-array<int, mixed> $rounds */
    private static function nextRound(array $rounds, int $round): int
    {
        foreach (array_keys($rounds) as $index) {
            if ($index > $round) {
                return $index;
            }
        }
        return $round;
    }

    /** @param array{id:int, ban_route:string, reason:string, end:int|null}|null $row */
    private static function toBan(?array $row): ?Ban
    {
        return $row === null ? null : new Ban($row['id'], $row['ban_route'], $row['reason'], $row['end']);
    }
}
