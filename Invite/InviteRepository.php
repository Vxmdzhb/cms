<?php
declare(strict_types=1);

namespace AstrX\Invite;

use AstrX\Invite\Diagnostic\InviteDbDiagnostic;
use AstrX\Result\Diagnostics;
use AstrX\Result\DiagnosticLevel;
use AstrX\Result\Result;
use PDO;
use PDOException;

/**
 * Data access for invite-only registration (the `invite` table).
 *
 * Each invite is a single-use, admin-issued token. `claim()` is the ONLY
 * enforcement point: it atomically flips unused → used (UPDATE … WHERE code = :c
 * AND used_at IS NULL) so a race or a replay can never double-use a code — the
 * losing request sees rowCount() === 0. `attributeTo()` records the consuming
 * user afterwards, and `release()` un-claims a code if the account creation it
 * was claimed for then fails. `isValid()` is a read-only UX early-out only.
 *
 * All queries are bound; native prepares mean integer columns come back as ints.
 * User ids are 32-char lowercase hex (bin2hex(random_bytes(16))); they are stored
 * as BINARY(16) via UNHEX() and never interpolated into SQL.
 *
 * The table also records who invited whom: `created_by` minted the code and
 * `used_by` signed up with it. Followed from user to user, those two columns
 * are the invitation tree (edges(), inviterOf()).
 *
 * @phpstan-type InviteRow array{id:int,code:string,note:string,created_at:string,used_at:?string,expires_at:?string,status:string,created_by:string,created_by_name:string,used_by:string,used_by_name:string}
 * @phpstan-type InviteEdge array{inviter:string,inviter_name:string,invitee:string,invitee_name:string,used_at:string}
 */
final class InviteRepository
{
    public function __construct(private readonly PDO $pdo) {}

    /**
     * Create a new, unused invite. $adminHexId is the issuing admin's 32-char hex
     * id, kept for the audit trail; null (or a non-hex value) records no issuer.
     *
     * @return Result<bool>
     */
    public function create(string $code, string $note, ?string $adminHexId, int $expiresInDays = 0): Result
    {
        try {
            // 0 days: the code never expires.
            $stmt = $this->pdo->prepare(
                'INSERT INTO `invite` (`code`, `note`, `created_by`, `expires_at`)
                 VALUES (:c, :n, UNHEX(:b), IF(:d > 0, NOW() + INTERVAL :d2 DAY, NULL))'
            );
            $stmt->bindValue(':c', $code);
            $stmt->bindValue(':n', $note);
            $stmt->bindValue(':d', max(0, $expiresInDays), PDO::PARAM_INT);
            $stmt->bindValue(':d2', max(0, $expiresInDays), PDO::PARAM_INT);
            // UNHEX(NULL) = NULL, so a missing/invalid issuer stores a NULL created_by.
            if ($adminHexId !== null && $this->isHex32($adminHexId)) {
                $stmt->bindValue(':b', $adminHexId);
            } else {
                $stmt->bindValue(':b', null, PDO::PARAM_NULL);
            }
            $stmt->execute();
            return Result::ok(true);
        } catch (PDOException $e) {
            return Result::err(false, $this->diag($e));
        }
    }

    /**
     * Every invite, newest first, for the admin list.
     *
     * @return Result<list<InviteRow>>
     */
    public function all(): Result
    {
        try {
            $stmt = $this->pdo->query(self::ROWS . ' ORDER BY i.`created_at` DESC, i.`id` DESC');
            return Result::ok($this->rows($stmt === false ? [] : $stmt->fetchAll(PDO::FETCH_ASSOC)));
        } catch (PDOException $e) {
            return Result::err([], $this->diag($e));
        }
    }

    /**
     * Delete an unused invite. True only when a row was removed; a used or
     * unknown id gives false (a used invite can't be revoked).
     *
     * @return Result<bool>
     */
    public function revoke(int $id): Result
    {
        try {
            $stmt = $this->pdo->prepare('DELETE FROM `invite` WHERE `id` = :i AND `used_at` IS NULL');
            $stmt->bindValue(':i', $id, PDO::PARAM_INT);
            $stmt->execute();
            return Result::ok($stmt->rowCount() === 1);
        } catch (PDOException $e) {
            return Result::err(false, $this->diag($e));
        }
    }

    /**
     * Whether $code names an invite that exists, has not been used yet and
     * has not expired.
     * Read-only: this does NOT spend the code (see claim()).
     *
     * @return Result<bool>
     */
    public function isValid(string $code): Result
    {
        try {
            $stmt = $this->pdo->prepare(
                'SELECT 1 FROM `invite` WHERE `code` = :c AND `used_at` IS NULL
                    AND (`expires_at` IS NULL OR `expires_at` > NOW()) LIMIT 1'
            );
            $stmt->bindValue(':c', $code);
            $stmt->execute();
            return Result::ok($stmt->fetchColumn() !== false);
        } catch (PDOException $e) {
            return Result::err(false, $this->diag($e));
        }
    }

    /**
     * Atomically CLAIM an invite: flip unused → used (no user recorded yet). Only
     * the request that wins the flip gets rowCount() === 1; a concurrent claim, a
     * replay, or an already-used/unknown code yields false. This is the single
     * enforcement point — pair it with attributeTo() after the account is created,
     * or release() if creation then fails. Claiming BEFORE register (rather than a
     * read-then-consume after) is what closes the double-use race.
     *
     * @return Result<bool>
     */
    public function claim(string $code): Result
    {
        try {
            $stmt = $this->pdo->prepare(
                'UPDATE `invite` SET `used_at` = NOW() WHERE `code` = :c AND `used_at` IS NULL
                    AND (`expires_at` IS NULL OR `expires_at` > NOW())'
            );
            $stmt->bindValue(':c', $code);
            $stmt->execute();
            return Result::ok($stmt->rowCount() === 1);
        } catch (PDOException $e) {
            return Result::err(false, $this->diag($e));
        }
    }

    /**
     * After a successful registration, record which user a claimed code went to.
     * Only fills in a code nobody is recorded for yet.
     *
     * @return Result<bool>
     */
    public function attributeTo(string $code, string $userHexId): Result
    {
        try {
            $stmt = $this->pdo->prepare(
                'UPDATE `invite` SET `used_by` = UNHEX(:u) WHERE `code` = :c AND `used_by` IS NULL'
            );
            if ($this->isHex32($userHexId)) {
                $stmt->bindValue(':u', $userHexId);
            } else {
                $stmt->bindValue(':u', null, PDO::PARAM_NULL);
            }
            $stmt->bindValue(':c', $code);
            $stmt->execute();
            return Result::ok($stmt->rowCount() === 1);
        } catch (PDOException $e) {
            return Result::err(false, $this->diag($e));
        }
    }

    /**
     * Release a claimed code back to unused — called when the account creation a
     * claim() was made for then fails, so a transient error doesn't burn the code.
     * Only un-claims a still-unattributed code (used_by IS NULL), so it can never
     * resurrect a genuinely-consumed one.
     *
     * @return Result<bool>
     */
    public function release(string $code): Result
    {
        try {
            $stmt = $this->pdo->prepare(
                'UPDATE `invite` SET `used_at` = NULL WHERE `code` = :c AND `used_by` IS NULL'
            );
            $stmt->bindValue(':c', $code);
            $stmt->execute();
            return Result::ok($stmt->rowCount() === 1);
        } catch (PDOException $e) {
            return Result::err(false, $this->diag($e));
        }
    }

    /** Invites with their issuer's and user's ids and usernames. */
    private const string ROWS =
        'SELECT i.`id`, i.`code`, i.`note`, i.`created_at`, i.`used_at`, i.`expires_at`,
                (i.`used_at` IS NULL AND i.`expires_at` IS NOT NULL AND i.`expires_at` <= NOW()) AS expired,
                LOWER(HEX(i.`created_by`)) AS created_by, cb.`username` AS created_by_name,
                LOWER(HEX(i.`used_by`))    AS used_by,    ub.`username` AS used_by_name
           FROM `invite` i
           LEFT JOIN `user` cb ON cb.`id` = i.`created_by`
           LEFT JOIN `user` ub ON ub.`id` = i.`used_by`';

    /**
     * The invites one user minted, newest first.
     *
     * @return Result<list<InviteRow>>
     */
    public function byCreator(string $userHexId): Result
    {
        if (!$this->isHex32($userHexId)) {
            return Result::ok([]);
        }
        try {
            $stmt = $this->pdo->prepare(self::ROWS . ' WHERE i.`created_by` = UNHEX(:u) ORDER BY i.`created_at` DESC, i.`id` DESC');
            $stmt->execute([':u' => $userHexId]);
            return Result::ok($this->rows($stmt->fetchAll(PDO::FETCH_ASSOC)));
        } catch (PDOException $e) {
            return Result::err([], $this->diag($e));
        }
    }

    /**
     * How many invites a user has minted and still has (used, or unused and
     * not expired: an expired code frees its place), and when the newest was
     * minted (unix seconds, null for none). Run inside
     * createForUser()'s transaction, after the user's row is locked.
     *
     * @return Result<array{count:int,last:?int}>
     */
    public function creatorStats(string $userHexId): Result
    {
        try {
            $stmt = $this->pdo->prepare(
                'SELECT COUNT(*) AS n, UNIX_TIMESTAMP(MAX(`created_at`)) AS last
                   FROM `invite` WHERE `created_by` = UNHEX(:u)
                    AND (`used_at` IS NOT NULL OR `expires_at` IS NULL OR `expires_at` > NOW())'
            );
            $stmt->execute([':u' => $userHexId]);
            $row  = $stmt->fetch(PDO::FETCH_ASSOC);
            $row  = is_array($row) ? $row : [];
            $last = $row['last'] ?? null;
            return Result::ok([
                'count' => $this->i($row['n'] ?? null),
                'last'  => is_numeric($last) ? (int) $last : null,
            ]);
        } catch (PDOException $e) {
            return Result::err(['count' => 0, 'last' => null], $this->diag($e));
        }
    }

    /**
     * Revoke an unused invite the user minted themselves. True only when a row
     * was removed.
     *
     * @return Result<bool>
     */
    public function revokeOwn(int $id, string $userHexId): Result
    {
        if (!$this->isHex32($userHexId)) {
            return Result::ok(false);
        }
        try {
            $stmt = $this->pdo->prepare(
                'DELETE FROM `invite` WHERE `id` = :i AND `created_by` = UNHEX(:u) AND `used_at` IS NULL'
            );
            $stmt->execute([':i' => $id, ':u' => $userHexId]);
            return Result::ok($stmt->rowCount() > 0);
        } catch (PDOException $e) {
            return Result::err(false, $this->diag($e));
        }
    }

    /**
     * Every "X invited Y": the used invites with both ends known, oldest
     * first. A deleted account keeps its edges with an empty name.
     *
     * @return Result<list<InviteEdge>>
     */
    public function edges(): Result
    {
        try {
            $stmt = $this->pdo->query(
                'SELECT LOWER(HEX(i.`created_by`)) AS inviter, cb.`username` AS inviter_name,
                        LOWER(HEX(i.`used_by`))    AS invitee, ub.`username` AS invitee_name,
                        i.`used_at`
                   FROM `invite` i
                   LEFT JOIN `user` cb ON cb.`id` = i.`created_by`
                   LEFT JOIN `user` ub ON ub.`id` = i.`used_by`
                  WHERE i.`created_by` IS NOT NULL AND i.`used_by` IS NOT NULL
                  ORDER BY i.`used_at` ASC, i.`id` ASC'
            );
            $out = [];
            /** @var array<string,mixed> $r */
            foreach (($stmt === false ? [] : $stmt->fetchAll(PDO::FETCH_ASSOC)) as $r) {
                $out[] = [
                    'inviter'      => $this->s($r['inviter'] ?? null),
                    'inviter_name' => $this->s($r['inviter_name'] ?? null),
                    'invitee'      => $this->s($r['invitee'] ?? null),
                    'invitee_name' => $this->s($r['invitee_name'] ?? null),
                    'used_at'      => $this->s($r['used_at'] ?? null),
                ];
            }
            return Result::ok($out);
        } catch (PDOException $e) {
            return Result::err([], $this->diag($e));
        }
    }

    /**
     * Lock a user's row for the rest of the transaction, so that two invite
     * requests of the same user are counted one after the other. Gives the
     * account's creation time, or null when there is no such (live) account.
     *
     * @return Result<array{created:int}|null>
     */
    public function lockUser(string $userHexId): Result
    {
        try {
            $stmt = $this->pdo->prepare(
                'SELECT UNIX_TIMESTAMP(`created_at`) AS created FROM `user`
                  WHERE `id` = UNHEX(:u) AND `deleted` = 0 FOR UPDATE'
            );
            $stmt->execute([':u' => $userHexId]);
            $row = $stmt->fetch(PDO::FETCH_ASSOC);
            return Result::ok(is_array($row) ? ['created' => $this->i($row['created'] ?? null)] : null);
        } catch (PDOException $e) {
            return Result::err(null, $this->diag($e));
        }
    }

    public function pdo(): PDO
    {
        return $this->pdo;
    }

    // -------------------------------------------------------------------------
    // Moderating the tree
    // -------------------------------------------------------------------------

    /**
     * The admins' notes on accounts in the tree, by account id.
     *
     * @return Result<array<string,string>>
     */
    public function branchNotes(): Result
    {
        try {
            $stmt = $this->pdo->query('SELECT LOWER(HEX(`user_id`)) AS u, `note` FROM `invite_branch_note`');
            $out  = [];
            /** @var array<string,mixed> $r */
            foreach (($stmt === false ? [] : $stmt->fetchAll(PDO::FETCH_ASSOC)) as $r) {
                $out[$this->s($r['u'] ?? null)] = $this->s($r['note'] ?? null);
            }
            return Result::ok($out);
        } catch (PDOException $e) {
            return Result::err([], $this->diag($e));
        }
    }

    /**
     * Set the note on an account; an empty note removes it.
     *
     * @return Result<bool>
     */
    public function setBranchNote(string $userHexId, string $note, ?string $adminHexId): Result
    {
        if (!$this->isHex32($userHexId)) {
            return Result::ok(false);
        }
        $admin = ($adminHexId !== null && $this->isHex32($adminHexId)) ? $adminHexId : null;
        try {
            if ($note === '') {
                $this->pdo->prepare('DELETE FROM `invite_branch_note` WHERE `user_id` = UNHEX(:u)')
                    ->execute([':u' => $userHexId]);
                return Result::ok(true);
            }
            $this->pdo->prepare(
                'INSERT INTO `invite_branch_note` (`user_id`, `note`, `updated_by`)
                 VALUES (UNHEX(:u), :n, UNHEX(:b))
                 ON DUPLICATE KEY UPDATE `note` = VALUES(`note`), `updated_by` = VALUES(`updated_by`)'
            )->execute([':u' => $userHexId, ':n' => $note, ':b' => $admin]);
            return Result::ok(true);
        } catch (PDOException $e) {
            return Result::err(false, $this->diag($e));
        }
    }

    /**
     * Delete every unused code an account holds, so a suspended account's
     * codes stop working. How many went.
     *
     * @return Result<int>
     */
    public function revokeUnusedBy(string $userHexId): Result
    {
        if (!$this->isHex32($userHexId)) {
            return Result::ok(0);
        }
        try {
            $stmt = $this->pdo->prepare(
                'DELETE FROM `invite` WHERE `created_by` = UNHEX(:u) AND `used_at` IS NULL'
            );
            $stmt->execute([':u' => $userHexId]);
            return Result::ok($stmt->rowCount());
        } catch (PDOException $e) {
            return Result::err(0, $this->diag($e));
        }
    }

    /**
     * The group (UserGroup value) of each of these accounts that still exists.
     *
     * @param list<string> $userHexIds
     * @return Result<array<string,int>>
     */
    public function groupsOf(array $userHexIds): Result
    {
        $ids = array_values(array_filter($userHexIds, fn (string $h): bool => $this->isHex32($h)));
        if ($ids === []) {
            return Result::ok([]);
        }
        try {
            $marks = implode(',', array_fill(0, count($ids), 'UNHEX(?)'));
            $stmt  = $this->pdo->prepare(
                "SELECT LOWER(HEX(`id`)) AS u, `type` FROM `user` WHERE `id` IN ({$marks}) ORDER BY `id` FOR UPDATE"
            );
            $stmt->execute($ids);
            $out = [];
            /** @var array<string,mixed> $r */
            foreach ($stmt->fetchAll(PDO::FETCH_ASSOC) as $r) {
                $out[$this->s($r['u'] ?? null)] = $this->i($r['type'] ?? null);
            }
            return Result::ok($out);
        } catch (PDOException $e) {
            return Result::err([], $this->diag($e));
        }
    }

    /**
     * @param array<mixed> $rows
     * @return list<InviteRow>
     */
    private function rows(array $rows): array
    {
        $out = [];
        foreach ($rows as $r) {
            if (!is_array($r)) {
                continue;
            }
            $usedAt = (isset($r['used_at']) && is_scalar($r['used_at'])) ? (string) $r['used_at'] : null;
            $used   = $usedAt !== null && $usedAt !== '';
            $expiresAt = (isset($r['expires_at']) && is_scalar($r['expires_at']) && $r['expires_at'] !== '') ? (string) $r['expires_at'] : null;
            $expired = !$used && $this->i($r['expired'] ?? null) === 1;
            $out[]  = [
                'id'              => $this->i($r['id'] ?? null),
                'code'            => $this->s($r['code'] ?? null),
                'note'            => $this->s($r['note'] ?? null),
                'created_at'      => $this->s($r['created_at'] ?? null),
                'used_at'         => $used ? $usedAt : null,
                'expires_at'      => $expiresAt,
                'status'          => $used ? 'used' : ($expired ? 'expired' : 'available'),
                'created_by'      => $this->s($r['created_by'] ?? null),
                'created_by_name' => $this->s($r['created_by_name'] ?? null),
                'used_by'         => $this->s($r['used_by'] ?? null),
                'used_by_name'    => $this->s($r['used_by_name'] ?? null),
            ];
        }
        return $out;
    }

    // -------------------------------------------------------------------------

    private function isHex32(string $s): bool
    {
        return strlen($s) === 32 && ctype_xdigit($s);
    }

    private function diag(PDOException $e): Diagnostics
    {
        return Diagnostics::of(new InviteDbDiagnostic('astrx.invite/db_error', DiagnosticLevel::ERROR, $e->getMessage()));
    }

    private function s(mixed $v): string
    {
        return is_scalar($v) ? (string) $v : '';
    }

    private function i(mixed $v): int
    {
        return is_int($v) ? $v : (is_numeric($v) ? (int) $v : 0);
    }
}
