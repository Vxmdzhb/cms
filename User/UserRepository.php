<?php
declare(strict_types=1);

namespace AstrX\User;

use AstrX\Result\Diagnostics;
use AstrX\Result\Result;
use AstrX\User\Diagnostic\UserDbDiagnostic;
use AstrX\User\DeletionMode;
use PDO;
use PDOException;
use AstrX\Result\DiagnosticLevel;

/**
 * Pure data-access layer for the `user` table.
 *
 * All IDs are 32-char lowercase hex strings. SQL uses UNHEX(:id) for writes
 * and LOWER(HEX(id)) AS id for reads.
 *
 * Passwords are stored as password_hash(PASSWORD_ARGON2ID) strings.
 * Tokens are stored as password_hash() of the raw token.
 */
final class UserRepository
{
    /**
     * Fixed hex ID of the ghost account.
     * All-zeros binary(16), seeded by the core base schema.
     */
    public const GHOST_HEX_ID = '00000000000000000000000000000000';

    public function __construct(private readonly PDO $pdo) {}

    // -------------------------------------------------------------------------
    // Queries
    // -------------------------------------------------------------------------

    /**
     * Find an active (not deleted) user by username (case-insensitive).
     *
     * @return Result<array<string,mixed>|null>
     */
    public function findByUsername(string $username): Result
    {
        return $this->fetchOne(
            'SELECT LOWER(HEX(`id`)) AS id, `username`, `password`, `mailbox`,
                    `email`, `display_name`, `type`, `verified`, `avatar`,
                    `login_attempts`, `login_locked_until`, `deleted`, `deletion_mode`, `theme`
               FROM `user`
              WHERE LOWER(`username`) = LOWER(:u) AND `deleted` = 0',
            [':u' => $username],
        );
    }

    /**
     * Find an active user by username OR recovery email (for password recovery).
     *
     * @return Result<array<string,mixed>|null>
     */
    public function findByUsernameOrEmail(string $usernameOrEmail): Result
    {
        return $this->fetchOne(
            'SELECT LOWER(HEX(`id`)) AS id, `username`, `email`, `display_name`,
                    `type`, `verified`, `avatar`
               FROM `user`
              WHERE (`deleted` = 0)
                AND (LOWER(`username`) = LOWER(:a) OR LOWER(`email`) = LOWER(:b))',
            [':a' => $usernameOrEmail, ':b' => $usernameOrEmail],
        );
    }

    /**
     * List all users for admin panel (excludes password hash for safety).
     *
     * @return Result<list<array<string,mixed>>>
     */
    public function listAll(): Result
    {
        return $this->fetchAll(
            "SELECT LOWER(HEX(`id`)) AS id, `username`, `mailbox`, `email`,
                    `display_name`, `type`, `verified`, `avatar`, `deleted`,
                    `login_attempts`,
                    IF(`login_locked_until` > UNIX_TIMESTAMP(),
                       DATE_FORMAT(FROM_UNIXTIME(`login_locked_until`), '%Y-%m-%d %H:%i'), '') AS locked_until,
                    DATE_FORMAT(`created_at`, '%Y-%m-%d %H:%i:%s') AS created_at,
                    DATE_FORMAT(`last_access`, '%Y-%m-%d %H:%i:%s') AS last_access
               FROM `user`
              ORDER BY `created_at` DESC"
        );
    }

    /**
     * Fetch public profile data for a given hex user ID.
     * Returns only columns safe to display publicly.
     * Returns null if user does not exist or is deleted.
     *
     * @return Result<array<string,mixed>|null>
     */
    public function findPublicById(string $hexId): Result
    {
        return $this->fetchOne(
            "SELECT LOWER(HEX(`id`)) AS id, `username`, `display_name`,
                    `type`, `verified`, `avatar`,
                    DATE_FORMAT(`created_at`, '%Y-%m-%d') AS created_at
               FROM `user`
              WHERE `id` = UNHEX(:id) AND `deleted` = 0",
            [':id' => $hexId],
        );
    }

    /**
     * Fetch public profile data by username (case-insensitive).
     *
     * @return Result<array<string,mixed>|null>
     */
    public function findPublicByUsername(string $username): Result
    {
        return $this->fetchOne(
            "SELECT LOWER(HEX(`id`)) AS id, `username`, `display_name`,
                    `type`, `verified`, `avatar`,
                    DATE_FORMAT(`created_at`, '%Y-%m-%d') AS created_at
               FROM `user`
              WHERE LOWER(`username`) = LOWER(:u) AND `deleted` = 0",
            [':u' => $username],
        );
    }

    /**
     * The user's stored recovery email (or null if none), for resending a
     * verification link from settings.
     *
     * @return Result<string|null>
     */
    public function emailFor(string $hexId): Result
    {
        $r = $this->fetchOne(
            'SELECT `email` FROM `user` WHERE `id` = UNHEX(:id) AND `deleted` = 0',
            [':id' => $hexId],
        );
        if (!$r->isOk()) {
            return Result::err(null, $r->diagnostics());
        }
        /** @var array<string,mixed>|null $row */
        $row   = $r->unwrap();
        $email = ($row !== null && is_scalar($row['email'] ?? null)) ? (string) $row['email'] : '';
        return Result::ok($email === '' ? null : $email);
    }

    /**
     * Find any user (including deleted) by ID.
     *
     * @return Result<array<string,mixed>|null>
     */
    public function findById(string $hexId): Result
    {
        return $this->fetchOne(
            'SELECT LOWER(HEX(`id`)) AS id, `username`, `mailbox`, `display_name`, `type`,
                    `verified`, `avatar`, `deleted`, `deletion_mode`, `theme`, `session_epoch`,
                    `token_hash`, `token_type`, `token_used`,
                    UNIX_TIMESTAMP(`token_expires_at`) AS token_expires_at
               FROM `user`
              WHERE `id` = UNHEX(:id)',
            [':id' => $hexId],
        );
    }

    /**
     * Invalidate every live session of a user ("log out everywhere"): bumping the
     * epoch makes the per-request check drop every session that adopted the old
     * value.
     *
     * @return Result<bool>
     */
    public function bumpSessionEpoch(string $hexId): Result
    {
        return $this->exec(
            'UPDATE `user` SET `session_epoch` = `session_epoch` + 1 WHERE `id` = UNHEX(:id)',
            [':id' => $hexId],
        );
    }

    /**
     * @return Result<array<string,mixed>|null>
     */
    public function findTokenData(string $hexId): Result
    {
        return $this->fetchOne(
            'SELECT `token_hash`, `token_type`, `token_used`,
                    UNIX_TIMESTAMP(`token_expires_at`) AS token_expires_at
               FROM `user` WHERE `id` = UNHEX(:id)',
            [':id' => $hexId],
        );
    }

    // -------------------------------------------------------------------------
    // Availability checks
    // -------------------------------------------------------------------------

    /** @return Result<bool> true = username available */
    public function isUsernameAvailable(string $username): Result
    {
        return $this->checkAvailability(
            'SELECT 1 FROM `user` WHERE LOWER(`username`) = LOWER(:v)',
            [':v' => $username],
        );
    }

    /** @return Result<bool> true = mailbox available */
    public function isMailboxAvailable(string $mailbox): Result
    {
        return $this->checkAvailability(
            'SELECT 1 FROM `user` WHERE LOWER(`mailbox`) = LOWER(:v)',
            [':v' => $mailbox],
        );
    }

    /** @return Result<bool> true = email available */
    public function isEmailAvailable(string $email): Result
    {
        return $this->checkAvailability(
            'SELECT 1 FROM `user` WHERE LOWER(`email`) = LOWER(:v)',
            [':v' => $email],
        );
    }

    // -------------------------------------------------------------------------
    // Writes
    // -------------------------------------------------------------------------

    /**
     * Insert a new account, verified or not, in the one statement: a second
     * write to verify it could fail after the first and leave an account that
     * a site requiring verified accounts never lets in.
     *
     * @return Result<bool>
     */
    public function create(
        string  $hexId,
        string  $username,
        string  $passwordHash,
        ?string $mailbox,
        ?string $email,
        ?string $displayName,
        ?string $birth,
        ?string $verifiedPublicKey = null,
        bool    $verified = false,
    ): Result {
        $ownsTransaction = false;
        try {
            if ($verifiedPublicKey !== null) {
                if ($this->pdo->inTransaction() || !$this->pdo->beginTransaction()) {
                    throw new PDOException('Key registration requires its own transaction');
                }
                $ownsTransaction = true;
            }
            $stmt = $this->pdo->prepare(
                'INSERT INTO `user`
                    (`id`, `username`, `password`, `mailbox`, `email`,
                     `display_name`, `type`, `birth`, `verified`, `deleted`)
                 VALUES
                    (UNHEX(:id), :username, :password, :mailbox, :email,
                     :display_name, 0, :birth, :verified, 0)',
            );
            $stmt->execute([
                               ':id'           => $hexId,
                               ':username'     => $username,
                               ':password'     => $passwordHash,
                               ':mailbox'      => $mailbox,
                               ':email'        => $email,
                               ':display_name' => $displayName,
                               ':birth'        => $birth,
                               ':verified'     => $verified ? 1 : 0,
                           ]);
            if ($verifiedPublicKey !== null) {
                $key = $this->pdo->prepare('INSERT INTO user_zkp_key (user_id, public_key) VALUES (UNHEX(:id), :key)');
                $key->execute([':id' => $hexId, ':key' => $verifiedPublicKey]);
                $this->pdo->commit();
            }
            return Result::ok(true);
        } catch (PDOException $e) {
            if ($ownsTransaction && $this->pdo->inTransaction()) { $this->pdo->rollBack(); }
            if (($e->errorInfo[1] ?? null) === 1062) {
                return Result::err(null, Diagnostics::of(new \AstrX\User\Diagnostic\UserIdentifierUnavailableDiagnostic(
                    'astrx.user/identifier_unavailable', DiagnosticLevel::NOTICE
                )));
            }
            return $this->dbErr($e);
        }
    }

    /** @return Result<string|null> */
    public function findZkpKey(string $hexId): Result
    {
        $row = $this->findZkpCredential($hexId);
        if (!$row->isOk()) { return Result::err(null, $row->diagnostics()); }
        $data = $row->unwrap();
        return Result::ok(is_array($data) && is_string($data['public_key'] ?? null) ? $data['public_key'] : null);
    }

    /** Read key and revocation epoch together, so a pending login cannot adopt
     * a newer epoch after that very key was revoked.
     * @return Result<array<string,mixed>|null>
     */
    public function findZkpCredential(string $hexId): Result
    {
        return $this->fetchOne('SELECT k.public_key, u.session_epoch FROM user_zkp_key k
            JOIN user u ON u.id = k.user_id WHERE k.user_id = UNHEX(:id)', [':id' => $hexId]);
    }

    /** Replace/revoke a credential and revoke sessions in the same transaction.
     * @return Result<bool>
     */
    public function replaceZkpKey(string $hexId, ?string $publicKey): Result
    {
        $ownsTransaction = false;
        try {
            if ($this->pdo->inTransaction() || !$this->pdo->beginTransaction()) {
                throw new PDOException('Key update requires its own transaction');
            }
            $ownsTransaction = true;
            $epoch = $this->pdo->prepare("UPDATE user SET session_epoch = session_epoch + 1
                WHERE id = UNHEX(:id) AND deleted = 0 AND (deletion_mode IS NULL OR deletion_mode IN ('none', ''))");
            $epoch->execute([':id' => $hexId]);
            if ($epoch->rowCount() !== 1) { throw new PDOException('Account is not active'); }
            $remove = $this->pdo->prepare('DELETE FROM user_zkp_key WHERE user_id = UNHEX(:id)');
            $remove->execute([':id' => $hexId]);
            if ($publicKey !== null) {
                $insert = $this->pdo->prepare('INSERT INTO user_zkp_key (user_id, public_key) VALUES (UNHEX(:id), :key)');
                $insert->execute([':id' => $hexId, ':key' => $publicKey]);
            }
            $this->pdo->commit();
            return Result::ok(true);
        } catch (PDOException $error) {
            if ($ownsTransaction && $this->pdo->inTransaction()) { $this->pdo->rollBack(); }
            return $this->dbErr($error);
        }
    }

    /**
     * Set a new password. The failed sign-ins counted against the old one, and
     * a lockout they caused, go with it: they were guesses at a password that
     * no longer exists.
     *
     * @return Result<bool>
     */
    public function updatePassword(string $hexId, string $hash): Result
    {
        return $this->exec(
            'UPDATE `user` SET `password` = :h, `login_attempts` = 0, `login_locked_until` = NULL WHERE `id` = UNHEX(:id)',
            [':h' => $hash, ':id' => $hexId],
        );
    }

    /** @return Result<bool> */
    public function updateUsername(string $hexId, string $username): Result
    {
        return $this->exec(
            'UPDATE `user` SET `username` = :u WHERE `id` = UNHEX(:id)',
            [':u' => $username, ':id' => $hexId],
        );
    }

    /**
     * The user's TOTP row (secret / enabled / recovery), or null if not found.
     *
     * @return Result<array<string,mixed>|null>
     */
    public function getTotp(string $hexId): Result
    {
        return $this->fetchOne(
            'SELECT `totp_secret`, `totp_enabled`, `totp_recovery`, `totp_last_step`
               FROM `user` WHERE `id` = UNHEX(:id)',
            [':id' => $hexId],
        );
    }

    /**
     * Record the highest TOTP step accepted for this account (replay prevention).
     *
     * @return Result<bool>
     */
    public function setTotpLastStep(string $hexId, int $step): Result
    {
        // Atomic monotonic advance: succeeds (rowCount === 1) ONLY when :step is
        // strictly greater than the stored last_step. Two concurrent submissions of
        // the SAME code race here — the first advances last_step, the second's
        // `< :s2` guard then matches 0 rows and is refused. Closes the RFC-6238
        // §5.2 single-use race that a blind SET + the caller's stale read left open.
        // (:s and :s2 are distinct placeholders bound to the same value; native
        // prepares forbid reusing one name twice.)
        try {
            $stmt = $this->pdo->prepare(
                'UPDATE `user` SET `totp_last_step` = :s
                  WHERE `id` = UNHEX(:id) AND `totp_last_step` < :s2'
            );
            $stmt->execute([':s' => $step, ':id' => $hexId, ':s2' => $step]);
            return Result::ok($stmt->rowCount() === 1);
        } catch (PDOException $e) {
            return $this->dbErr($e);
        }
    }

    /** @return Result<bool> */
    public function setTotp(string $hexId, ?string $secret, bool $enabled, ?string $recoveryJson): Result
    {
        return $this->exec(
            'UPDATE `user`
                SET `totp_last_step` = CASE WHEN `totp_enabled` = 0 THEN 0 ELSE `totp_last_step` END,
                    `totp_secret` = :s, `totp_enabled` = :e, `totp_recovery` = :r
              WHERE `id` = UNHEX(:id)',
            [':s' => $secret, ':e' => $enabled ? 1 : 0, ':r' => $recoveryJson, ':id' => $hexId],
        );
    }

    /**
     * Consume one TOTP recovery code, atomically: rewrite the stored recovery
     * JSON from :old to :new only if it still equals :old, and report whether
     * this call won (rowCount === 1).
     *
     * The 2FA challenge reads the list, removes the matched code in PHP, then
     * calls this. Two concurrent challenges that matched a code race here: the
     * first wins, the second no longer matches :old and is refused. So a code
     * can't be used twice, and a removed one can't come back through a lost
     * update. Same idiom as markTokenUsed() and setTotpLastStep().
     * (`totp_recovery` is TEXT written only by json_encode, here and in setTotp(),
     * so comparing the strings is exact.)
     *
     * @return Result<bool>
     */
    public function consumeRecoveryCode(string $hexId, string $oldJson, string $newJson): Result
    {
        try {
            $stmt = $this->pdo->prepare(
                'UPDATE `user` SET `totp_recovery` = :new
                  WHERE `id` = UNHEX(:id) AND `totp_recovery` = :old'
            );
            $stmt->execute([':new' => $newJson, ':id' => $hexId, ':old' => $oldJson]);
            return Result::ok($stmt->rowCount() === 1);
        } catch (PDOException $e) {
            return $this->dbErr($e);
        }
    }

    /** @return Result<bool> */
    public function bumpTotpFail(string $hexId): Result
    {
        return $this->exec(
            'UPDATE `user` SET `totp_fail_count` = `totp_fail_count` + 1 WHERE `id` = UNHEX(:id)',
            [':id' => $hexId],
        );
    }

    /** @return Result<bool> */
    public function resetTotpFail(string $hexId): Result
    {
        return $this->exec(
            'UPDATE `user` SET `totp_fail_count` = 0 WHERE `id` = UNHEX(:id)',
            [':id' => $hexId],
        );
    }

    /** @return Result<bool> */
    public function updateDisplayName(string $hexId, string $name): Result
    {
        return $this->exec(
            'UPDATE `user` SET `display_name` = :n WHERE `id` = UNHEX(:id)',
            [':n' => $name, ':id' => $hexId],
        );
    }

    /** @return Result<bool> */
    public function updateRecoveryEmail(string $hexId, string $email): Result
    {
        // Changing recovery email resets verification status
        return $this->exec(
            'UPDATE `user` SET `email` = :e, `verified` = 0 WHERE `id` = UNHEX(:id)',
            [':e' => $email, ':id' => $hexId],
        );
    }

    /** @return Result<bool> */
    public function updateLoginAttempts(string $hexId, int $delta): Result
    {
        $sql = $delta >= 0
            ? 'UPDATE `user` SET `login_attempts` = `login_attempts` + :d WHERE `id` = UNHEX(:id)'
            : 'UPDATE `user` SET `login_attempts` = 0 WHERE `id` = UNHEX(:id)';

        // The reset branch has no :d placeholder, and binding it anyway fails with
        // HY093 under native prepares, so the reset would never happen and lockouts
        // would only ever grow. Bind :d only when the SQL uses it.
        $params = $delta >= 0 ? [':d' => abs($delta), ':id' => $hexId] : [':id' => $hexId];
        return $this->exec($sql, $params);
    }

    /**
     * Set or clear the brute-force lockout expiry for a user.
     * Pass a unix timestamp to lock the account until that moment, or null to
     * clear the lock. Stored in the `login_locked_until` INT UNSIGNED column.
     *
     * @return Result<bool>
     */
    public function setLockout(string $hexId, ?int $until): Result
    {
        return $this->exec(
            'UPDATE `user` SET `login_locked_until` = :u WHERE `id` = UNHEX(:id)',
            [':u' => $until, ':id' => $hexId],
        );
    }

    /**
     * Arm the brute-force lockout IFF the (already-incremented) `login_attempts`
     * counter has reached the threshold — decided atomically against the COMMITTED
     * counter. This replaces a check-then-act that read the counter BEFORE the
     * (~50-100ms argon2) password verify: a concurrent burst of failures all read
     * the same stale pre-increment value and none tripped the lock. The
     * `login_locked_until IS NULL OR < :now` guard stops piled-up requests from
     * pushing an already-armed window further out. (:th/:now are distinct from the
     * value bindings; native prepares forbid placeholder reuse.)
     *
     * Arming the lock also restarts the count. Otherwise the counter stayed at
     * the threshold (only a successful login clears it, and none is possible
     * while locked), so after the cooldown a single typo, or one guess by a
     * bot, locked the account again: its owner, typing the right password,
     * was told "Incorrect username or password" indefinitely.
     *
     * @return Result<bool>
     */
    public function armLockoutIfReached(string $hexId, int $threshold, int $until, int $now): Result
    {
        return $this->exec(
            'UPDATE `user` SET `login_locked_until` = :u, `login_attempts` = 0
              WHERE `id` = UNHEX(:id) AND `login_attempts` >= :th
                AND (`login_locked_until` IS NULL OR `login_locked_until` < :now)',
            [':u' => $until, ':id' => $hexId, ':th' => $threshold, ':now' => $now],
        );
    }

    /**
     * The 2FA-challenge twin of armLockoutIfReached, gated on the committed
     * `totp_fail_count`. Returns Result<bool> that is true only when THIS call
     * armed the lock (rowCount === 1) — the `login_locked_until` guard makes exactly
     * one concurrent caller win, so exactly one reports the lockout to the user.
     *
     * @return Result<bool>
     */
    public function armTotpLockoutIfReached(string $hexId, int $threshold, int $until, int $now): Result
    {
        try {
            $stmt = $this->pdo->prepare(
                'UPDATE `user` SET `login_locked_until` = :u
                  WHERE `id` = UNHEX(:id) AND `totp_fail_count` >= :th
                    AND (`login_locked_until` IS NULL OR `login_locked_until` < :now)'
            );
            $stmt->execute([':u' => $until, ':id' => $hexId, ':th' => $threshold, ':now' => $now]);
            return Result::ok($stmt->rowCount() === 1);
        } catch (PDOException $e) {
            return $this->dbErr($e);
        }
    }

    /** The account's brute-force lockout expiry (unix ts), or 0 if not locked / unreadable. */
    public function lockedUntilFor(string $hexId): int
    {
        $r = $this->fetchOne(
            'SELECT `login_locked_until` FROM `user` WHERE `id` = UNHEX(:id)',
            [':id' => $hexId],
        );
        if (!$r->isOk()) {
            return 0;
        }
        $row = $r->unwrap();
        if (!is_array($row)) {
            return 0;
        }
        $v = $row['login_locked_until'] ?? null;
        return is_int($v) ? $v : (is_numeric($v) ? (int) $v : 0);
    }

    /** @return Result<bool> */
    public function updateLastAccess(string $hexId): Result
    {
        return $this->exec(
            'UPDATE `user` SET `last_access` = NOW() WHERE `id` = UNHEX(:id)',
            [':id' => $hexId],
        );
    }

    /** @return Result<bool> */
    public function setVerified(string $hexId): Result
    {
        return $this->exec(
            'UPDATE `user` SET `verified` = 1 WHERE `id` = UNHEX(:id)',
            [':id' => $hexId],
        );
    }

    /** @return Result<bool> */
    public function setAvatar(string $hexId, bool $has): Result
    {
        return $this->exec(
            'UPDATE `user` SET `avatar` = :a WHERE `id` = UNHEX(:id)',
            [':a' => (int) $has, ':id' => $hexId],
        );
    }

    /**
     * Store a token hash for an email action.
     *
     * @return Result<bool>
     */
    public function setToken(
        string $hexId,
        string $tokenHash,
        int    $tokenType,
        int    $expiresAt,
    ): Result {
        return $this->exec(
            'UPDATE `user`
                SET `token_hash` = :h, `token_type` = :t,
                    `token_used` = 0,
                    `token_expires_at` = FROM_UNIXTIME(:e)
              WHERE `id` = UNHEX(:id)',
            [':h' => $tokenHash, ':t' => $tokenType, ':e' => $expiresAt, ':id' => $hexId],
        );
    }

    /**
     * Consume a single-use token, atomically: flip `token_used` from 0 to 1 and
     * report whether this call won (rowCount === 1). A double click, a replayed
     * token or a failed UPDATE gives ok(false) or an error, so verifyToken() can
     * reject it. No gap between reading and writing.
     *
     * @return Result<bool>
     */
    public function markTokenUsed(string $hexId): Result
    {
        try {
            $stmt = $this->pdo->prepare(
                'UPDATE `user` SET `token_used` = 1 WHERE `id` = UNHEX(:id) AND `token_used` = 0'
            );
            $stmt->execute([':id' => $hexId]);
            return Result::ok($stmt->rowCount() === 1);
        } catch (PDOException $e) {
            return $this->dbErr($e);
        }
    }

    /** @return Result<bool> */
    /**
     * Full admin view — every column including sensitive fields.
     * @return Result<array<string,mixed>|null>
     */
    /**
     * Set the user's personal theme preference.
     * Pass an empty string or null to clear the override (revert to global theme).
     *
     * @return Result<bool>
     */
    public function updateTheme(string $hexId, ?string $theme): Result
    {
        $value = ($theme === null || $theme === '') ? null : $theme;
        return $this->exec(
            'UPDATE `user` SET `theme` = :theme WHERE `id` = UNHEX(:id)',
            [':theme' => $value, ':id' => $hexId],
        );
    }

    /** @return Result<array<string,mixed>|null> */
    public function adminFindById(string $hexId): Result
    {
        return $this->fetchOne(
            'SELECT LOWER(HEX(`id`)) AS id,
                    `username`, `password`, `mailbox`, `email`,
                    `display_name`, `type`, `birth`,
                    DATE_FORMAT(`created_at`, \'%Y-%m-%d %H:%i:%s\') AS created_at,
                    DATE_FORMAT(`last_access`, \'%Y-%m-%d %H:%i:%s\') AS last_access,
                    `login_attempts`, `verified`, `avatar`, `deleted`,
                    `token_hash`, `token_type`, `token_used`,
                    DATE_FORMAT(`token_expires_at`, \'%Y-%m-%d %H:%i:%s\') AS token_expires_at
               FROM `user` WHERE `id` = UNHEX(:id)',
            [':id' => $hexId]
        );
    }

    /**
     * Admin full update — every editable column in one statement, so that a
     * rejected edit changes nothing. The password is a hash, stored as is
     * (UserService::adminPasswordHash() makes and checks it); null leaves it
     * unchanged, as it does created_at and last_access.
     * @return Result<bool>
     */
    public function adminUpdate(
        string  $hexId,
        string  $username,
        ?string $password,
        ?string $mailbox,
        ?string $email,
        ?string $displayName,
        int     $type,
        ?string $birth,
        int     $loginAttempts,
        bool    $verified,
        bool    $deleted,
        ?string $createdAt  = null,
        ?string $lastAccess = null,
        bool    $evictSessions = false,
    ): Result {
        try {
            $sets  = [];
            $params = [':id' => $hexId];

            $fields = [
                'username'       => $username,
                'mailbox'        => $mailbox,
                'email'          => $email,
                'display_name'   => $displayName,
                'type'           => $type,
                'birth'          => $birth,
                'login_attempts' => $loginAttempts,
                'verified'       => (int) $verified,
                'deleted'        => (int) $deleted,
            ];
            if ($password !== null && $password !== '') {
                $fields['password'] = $password;
            }
            if ($createdAt !== null)  { $fields['created_at']  = $createdAt; }
            if ($lastAccess !== null) { $fields['last_access'] = $lastAccess; }
            foreach ($fields as $col => $val) {
                $sets[]           = "`{$col}` = :{$col}";
                $params[":{$col}"] = $val;
            }
            // Zero failed attempts also lifts a running lockout: that is how an
            // admin unlocks an account before its cooldown ends.
            if ($loginAttempts === 0) {
                $sets[] = '`login_locked_until` = NULL';
            }
            // A new password signs the account's sessions out (see
            // UserService::adminSetPassword), in the same statement as the rest.
            if ($evictSessions) {
                $sets[] = '`session_epoch` = `session_epoch` + 1';
            }

            $this->pdo->prepare(
                'UPDATE `user` SET ' . implode(', ', $sets) . ' WHERE `id` = UNHEX(:id)'
            )->execute($params);
            return Result::ok(true);
        } catch (\PDOException $e) {
            return $this->dbErr($e);
        }
    }

    /**
     * Fetch just the password hash for auth purposes.
     * Kept separate so we never accidentally expose the hash in broader queries.
     *
     * @return Result<string|null>
     */
    public function findPasswordHash(string $hexId): Result
    {
        $result = $this->fetchOne(
            'SELECT `password` FROM `user` WHERE `id` = UNHEX(:id) AND `deleted` = 0',
            [':id' => $hexId],
        );
        if (!$result->isOk()) {
            return Result::err(null, $result->diagnostics());
        }
        $row = $result->unwrap();
        return Result::ok($row !== null ? (is_scalar($row['password']) ? (string)$row['password'] : '') : null);
    }

    // -------------------------------------------------------------------------
    // Deletion
    // -------------------------------------------------------------------------

    /**
     * Full delete: remove the user row.
     *
     * `comment.user_id` is ON DELETE SET NULL, so the user's comments lose their
     * author but threads stay intact. For hard_redact, call
     * reassignCommentsToGhost() first.
     *
     * @return Result<bool>
     */
    public function fullDelete(string $hexId): Result
    {
        return $this->exec(
            'DELETE FROM `user` WHERE `id` = UNHEX(:id)',
            [':id' => $hexId],
        );
    }

    /**
     * Hard redact: wipe all personal data and leave a tombstone row.
     *
     * The username is replaced with a unique placeholder, which frees the
     * original name for someone else. Call reassignCommentsToGhost() first to
     * keep threads intact.
     *
     * @return Result<bool>
     */
    public function hardRedact(string $hexId): Result
    {
        // The tombstone name must be unique and impossible to register. The NUL
        // prefix is illegal in usernames, so nobody can claim or impersonate it,
        // while the original username is freed.
        $tombstone = "\x00deleted_" . $hexId;
        return $this->exec(
            'UPDATE `user`
                SET `deletion_mode` = :mode,
                    `deleted`        = 1,
                    `username`       = :tomb,
                    `password`       = NULL,
                    `mailbox`        = NULL,
                    `email`          = NULL,
                    `display_name`   = NULL,
                    `birth`          = NULL,
                    `avatar`         = 0,
                    `verified`       = 0,
                    `login_attempts` = 0,
                    `token_hash`     = NULL,
                    `token_type`     = NULL,
                    `token_used`     = 0,
                    `token_expires_at` = NULL,
                    `last_access`    = NULL
              WHERE `id` = UNHEX(:id)',
            [':mode' => DeletionMode::HARD_REDACT->value, ':tomb' => $tombstone, ':id' => $hexId],
        );
    }

    /**
     * Soft redact — set deletion_mode + deleted flag only.
     * All data stays intact; the rendering layer shows [deleted].
     * Reversible by calling setDeletionMode(NONE).
     *
     * @return Result<bool>
     */
    public function softRedact(string $hexId): Result
    {
        return $this->exec(
            'UPDATE `user` SET `deletion_mode` = :mode, `deleted` = 1
              WHERE `id` = UNHEX(:id)',
            [':mode' => DeletionMode::SOFT_REDACT->value, ':id' => $hexId],
        );
    }

    /**
     * Keep visible — mark account as voluntarily closed.
     * Content and profile remain visible; login is blocked by the non-'none'
     * deletion_mode gate at login (this deliberately keeps deleted=0, so the
     * deleted flag alone does NOT block it — see UserService::login, R3-15).
     *
     * @return Result<bool>
     */
    public function keepVisible(string $hexId): Result
    {
        return $this->exec(
            'UPDATE `user` SET `deletion_mode` = :mode, `deleted` = 0
              WHERE `id` = UNHEX(:id)',
            [':mode' => DeletionMode::KEEP_VISIBLE->value, ':id' => $hexId],
        );
    }

    /**
     * Keep suspended — admin-disabled; content hidden from public.
     *
     * @return Result<bool>
     */
    public function keepSuspended(string $hexId): Result
    {
        return $this->exec(
            'UPDATE `user` SET `deletion_mode` = :mode, `deleted` = 1
              WHERE `id` = UNHEX(:id)',
            [':mode' => DeletionMode::KEEP_SUSPENDED->value, ':id' => $hexId],
        );
    }

    /**
     * Change deletion_mode directly (e.g. to restore a soft_redact).
     *
     * @return Result<bool>
     */
    public function setDeletionMode(string $hexId, DeletionMode $mode): Result
    {
        $deleted = match ($mode) {
            DeletionMode::NONE, DeletionMode::KEEP_VISIBLE => 0,
            default => 1,
        };
        return $this->exec(
            'UPDATE `user` SET `deletion_mode` = :mode, `deleted` = :d
              WHERE `id` = UNHEX(:id)',
            [':mode' => $mode->value, ':d' => $deleted, ':id' => $hexId],
        );
    }

    /**
     * Reassign all comments authored by $hexId to the ghost account.
     * Called before hard_redact to preserve thread structure.
     *
     * @return Result<bool>
     */
    public function reassignCommentsToGhost(string $hexId): Result
    {
        return $this->exec(
            'UPDATE `comment` SET `user_id` = UNHEX(:ghost)
              WHERE `user_id` = UNHEX(:id)',
            [':ghost' => self::GHOST_HEX_ID, ':id' => $hexId],
        );
    }

    /**
     * Fetch only the email for a given user ID (used for avatar seed).
     * Returns null if user not found or deleted.
     *
     * @return Result<string|null>
     */
    public function findEmailById(string $hexId): Result
    {
        $result = $this->fetchOne(
            'SELECT `email` FROM `user` WHERE `id` = UNHEX(:id) AND `deleted` = 0',
            [':id' => $hexId],
        );
        if (!$result->isOk()) {
            return Result::err(null, $result->diagnostics());
        }
        $row = $result->unwrap();
        if (!is_array($row)) {
            return Result::ok(null);
        }
        /** @var array<string,mixed> $row */
        $email = $row['email'] ?? null;
        return Result::ok(is_string($email) ? $email : null);
    }

    // -------------------------------------------------------------------------
    // Helpers
    // -------------------------------------------------------------------------

    /**
     * @param array<string,mixed> $params
     * @return Result<list<array<string,mixed>>>
     */
    private function fetchAll(string $sql, array $params = []): Result
    {
        try {
            $stmt = $this->pdo->prepare($sql);
            $stmt->execute($params);
            /** @var list<array<string,mixed>> $rows */
            $rows = $stmt->fetchAll(PDO::FETCH_ASSOC);
            return Result::ok($rows);
        } catch (PDOException $e) {
            return $this->dbErr($e);
        }
    }

    /**
     * @param array<string,mixed> $params
     * @return Result<array<string,mixed>|null>
     */
    private function fetchOne(string $sql, array $params): Result
    {
        try {
            $stmt = $this->pdo->prepare($sql);
            $stmt->execute($params);
            $fetched = $stmt->fetch(PDO::FETCH_ASSOC);
            if ($fetched === false) { return Result::ok(null); }
            /** @var array<string,mixed> $fetched */
            return Result::ok($fetched);
        } catch (PDOException $e) {
            return $this->dbErr($e);
        }
    }

    /**
     * @param array<string,mixed> $params
     * @return Result<bool>
     */
    private function checkAvailability(string $sql, array $params): Result
    {
        try {
            $stmt = $this->pdo->prepare($sql);
            $stmt->execute($params);
            return Result::ok($stmt->fetch() === false);
        } catch (PDOException $e) {
            return $this->dbErr($e);
        }
    }

    /**
     * @param array<string,mixed> $params
     * @return Result<bool>
     */
    private function exec(string $sql, array $params): Result
    {
        try {
            $stmt = $this->pdo->prepare($sql);
            $stmt->execute($params);
            return Result::ok(true);
        } catch (PDOException $e) {
            return $this->dbErr($e);
        }
    }

    /** @return Result<never> */
    private function dbErr(PDOException $e): Result
    {
        return Result::err(null, Diagnostics::of(new UserDbDiagnostic(
                                                      'astrx.user/db_error', DiagnosticLevel::ERROR,
                                                      $e->getMessage(),
                                                  )));
    }
}
