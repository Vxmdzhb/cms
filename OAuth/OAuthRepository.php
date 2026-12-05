<?php
declare(strict_types=1);

namespace AstrX\OAuth;

use AstrX\OAuth\Diagnostic\OAuthDbDiagnostic;
use AstrX\Result\DiagnosticLevel;
use AstrX\Result\Diagnostics;
use AstrX\Result\Result;
use PDO;
use PDOException;

/**
 * The OAuth tables (migrate_zzzzzzzzzzz_oauth.sql). Codes and tokens are
 * looked up by their SHA-256 only; nothing here ever holds one in the clear.
 * User ids go in and out as 32-character hex.
 */
final class OAuthRepository
{
    public function __construct(private readonly PDO $pdo) {}

    // ── Clients ──────────────────────────────────────────────────────────────

    /**
     * @return Result<array{client_id:string,name:string,secret_hash:?string,redirect_uris:list<string>,allow_loopback:bool}|null>
     */
    public function client(string $clientId): Result
    {
        try {
            $stmt = $this->pdo->prepare('SELECT * FROM `oauth_client` WHERE `client_id` = :c');
            $stmt->execute([':c' => $clientId]);
            $row = $stmt->fetch(PDO::FETCH_ASSOC);
            return Result::ok(is_array($row) ? $this->clientRow($row) : null);
        } catch (PDOException $e) {
            return Result::err(null, $this->diag($e));
        }
    }

    /** @return Result<list<array{client_id:string,name:string,secret_hash:?string,redirect_uris:list<string>,allow_loopback:bool,grants:int}>> */
    public function clients(): Result
    {
        try {
            $stmt = $this->pdo->query(
                'SELECT c.*, (SELECT COUNT(*) FROM `oauth_grant` g
                               WHERE g.`client_id` = c.`client_id` AND g.`revoked_at` IS NULL) AS grants
                   FROM `oauth_client` c ORDER BY c.`name`, c.`client_id`'
            );
            $out = [];
            foreach ($stmt === false ? [] : $stmt->fetchAll(PDO::FETCH_ASSOC) as $row) {
                if (is_array($row)) {
                    $out[] = $this->clientRow($row) + ['grants' => $this->i($row['grants'] ?? 0)];
                }
            }
            return Result::ok($out);
        } catch (PDOException $e) {
            return Result::err([], $this->diag($e));
        }
    }

    /**
     * @param list<string> $redirectUris
     * @return Result<bool> false when the client id is taken
     */
    public function createClient(string $clientId, string $name, ?string $secretHash, array $redirectUris, bool $allowLoopback): Result
    {
        try {
            $stmt = $this->pdo->prepare(
                'INSERT IGNORE INTO `oauth_client` (`client_id`, `name`, `secret_hash`, `redirect_uris`, `allow_loopback`)
                 VALUES (:c, :n, :s, :r, :l)'
            );
            $stmt->execute([
                ':c' => $clientId,
                ':n' => $name,
                ':s' => $secretHash,
                ':r' => implode("\n", $redirectUris),
                ':l' => $allowLoopback ? 1 : 0,
            ]);
            return Result::ok($stmt->rowCount() > 0);
        } catch (PDOException $e) {
            return Result::err(false, $this->diag($e));
        }
    }

    /** @return Result<bool> */
    public function deleteClient(string $clientId): Result
    {
        try {
            $stmt = $this->pdo->prepare('DELETE FROM `oauth_client` WHERE `client_id` = :c');
            $stmt->execute([':c' => $clientId]);
            return Result::ok($stmt->rowCount() > 0);
        } catch (PDOException $e) {
            return Result::err(false, $this->diag($e));
        }
    }

    // ── Codes ────────────────────────────────────────────────────────────────

    /** @return Result<bool> */
    public function storeCode(string $codeHash, string $clientId, string $userHex, string $redirectUri, string $scope, ?string $challenge, int $ttl): Result
    {
        try {
            $this->pdo->exec('DELETE FROM `oauth_code` WHERE `expires_at` < NOW()');
            $stmt = $this->pdo->prepare(
                'INSERT INTO `oauth_code` (`code_hash`, `client_id`, `user_id`, `redirect_uri`, `scope`, `code_challenge`, `expires_at`)
                 VALUES (:h, :c, UNHEX(:u), :r, :s, :p, NOW() + INTERVAL :t SECOND)'
            );
            $stmt->bindValue(':h', $codeHash);
            $stmt->bindValue(':c', $clientId);
            $stmt->bindValue(':u', $userHex);
            $stmt->bindValue(':r', $redirectUri);
            $stmt->bindValue(':s', $scope);
            $stmt->bindValue(':p', $challenge, $challenge === null ? PDO::PARAM_NULL : PDO::PARAM_STR);
            $stmt->bindValue(':t', $ttl, PDO::PARAM_INT);
            $stmt->execute();
            return Result::ok(true);
        } catch (PDOException $e) {
            return Result::err(false, $this->diag($e));
        }
    }

    /**
     * Take a code: it is deleted as it is read, so it works once.
     *
     * @return Result<array{client_id:string,user_id:string,redirect_uri:string,scope:string,code_challenge:?string}|null>
     */
    public function takeCode(string $codeHash): Result
    {
        try {
            $this->pdo->beginTransaction();
            $stmt = $this->pdo->prepare(
                'SELECT `client_id`, LOWER(HEX(`user_id`)) AS user_id, `redirect_uri`, `scope`, `code_challenge`
                   FROM `oauth_code` WHERE `code_hash` = :h AND `expires_at` > NOW() FOR UPDATE'
            );
            $stmt->execute([':h' => $codeHash]);
            $row = $stmt->fetch(PDO::FETCH_ASSOC);
            $this->pdo->prepare('DELETE FROM `oauth_code` WHERE `code_hash` = :h')->execute([':h' => $codeHash]);
            $this->pdo->commit();
            if (!is_array($row)) {
                return Result::ok(null);
            }
            $challenge = $row['code_challenge'] ?? null;
            return Result::ok([
                'client_id'      => $this->s($row['client_id'] ?? ''),
                'user_id'        => $this->s($row['user_id'] ?? ''),
                'redirect_uri'   => $this->s($row['redirect_uri'] ?? ''),
                'scope'          => $this->s($row['scope'] ?? ''),
                'code_challenge' => is_string($challenge) ? $challenge : null,
            ]);
        } catch (PDOException $e) {
            if ($this->pdo->inTransaction()) {
                $this->pdo->rollBack();
            }
            return Result::err(null, $this->diag($e));
        }
    }

    // ── Grants and tokens ────────────────────────────────────────────────────

    /** @return Result<bool> */
    public function createGrant(string $grantId, string $clientId, string $userHex, string $scope): Result
    {
        try {
            $stmt = $this->pdo->prepare(
                'INSERT INTO `oauth_grant` (`grant_id`, `client_id`, `user_id`, `scope`, `last_used_at`)
                 VALUES (:g, :c, UNHEX(:u), :s, NOW())'
            );
            $stmt->execute([':g' => $grantId, ':c' => $clientId, ':u' => $userHex, ':s' => $scope]);
            return Result::ok(true);
        } catch (PDOException $e) {
            return Result::err(false, $this->diag($e));
        }
    }

    /**
     * The live grant `$clientId` holds for a member, if any (the webmail's).
     *
     * @return Result<?string>
     */
    public function liveGrant(string $clientId, string $userHex): Result
    {
        try {
            $stmt = $this->pdo->prepare(
                'SELECT `grant_id` FROM `oauth_grant`
                  WHERE `client_id` = :c AND `user_id` = UNHEX(:u) AND `revoked_at` IS NULL
                  ORDER BY `created_at` DESC LIMIT 1'
            );
            $stmt->execute([':c' => $clientId, ':u' => $userHex]);
            $id = $stmt->fetchColumn();
            return Result::ok(is_string($id) && $id !== '' ? $id : null);
        } catch (PDOException $e) {
            return Result::err(null, $this->diag($e));
        }
    }

    /** @return Result<bool> */
    public function storeToken(string $tokenHash, string $grantId, string $kind, int $ttlSeconds): Result
    {
        try {
            $stmt = $this->pdo->prepare(
                'INSERT INTO `oauth_token` (`token_hash`, `grant_id`, `kind`, `expires_at`)
                 VALUES (:h, :g, :k, NOW() + INTERVAL :t SECOND)'
            );
            $stmt->bindValue(':h', $tokenHash);
            $stmt->bindValue(':g', $grantId);
            $stmt->bindValue(':k', $kind);
            $stmt->bindValue(':t', $ttlSeconds, PDO::PARAM_INT);
            $stmt->execute();
            return Result::ok(true);
        } catch (PDOException $e) {
            return Result::err(false, $this->diag($e));
        }
    }

    /**
     * A token with its grant, whatever its state: the caller decides what an
     * expired, used or revoked one means.
     *
     * @return Result<array{grant_id:string,kind:string,expires_ts:int,used:bool,client_id:string,user_id:string,scope:string,revoked:bool}|null>
     */
    public function token(string $tokenHash): Result
    {
        try {
            $stmt = $this->pdo->prepare(
                'SELECT t.`grant_id`, t.`kind`, UNIX_TIMESTAMP(t.`expires_at`) AS expires_ts,
                        t.`used_at` IS NOT NULL AS used, g.`client_id`, LOWER(HEX(g.`user_id`)) AS user_id,
                        g.`scope`, g.`revoked_at` IS NOT NULL AS revoked
                   FROM `oauth_token` t JOIN `oauth_grant` g ON g.`grant_id` = t.`grant_id`
                  WHERE t.`token_hash` = :h'
            );
            $stmt->execute([':h' => $tokenHash]);
            $row = $stmt->fetch(PDO::FETCH_ASSOC);
            if (!is_array($row)) {
                return Result::ok(null);
            }
            return Result::ok([
                'grant_id'   => $this->s($row['grant_id'] ?? ''),
                'kind'       => $this->s($row['kind'] ?? ''),
                'expires_ts' => $this->i($row['expires_ts'] ?? 0),
                'used'       => $this->i($row['used'] ?? 0) === 1,
                'client_id'  => $this->s($row['client_id'] ?? ''),
                'user_id'    => $this->s($row['user_id'] ?? ''),
                'scope'      => $this->s($row['scope'] ?? ''),
                'revoked'    => $this->i($row['revoked'] ?? 0) === 1,
            ]);
        } catch (PDOException $e) {
            return Result::err(null, $this->diag($e));
        }
    }

    /**
     * Mark a refresh token used, once: false when another request already did
     * (the token was replayed).
     *
     * @return Result<bool>
     */
    public function useRefresh(string $tokenHash): Result
    {
        try {
            $stmt = $this->pdo->prepare(
                "UPDATE `oauth_token` SET `used_at` = NOW()
                  WHERE `token_hash` = :h AND `kind` = 'refresh' AND `used_at` IS NULL"
            );
            $stmt->execute([':h' => $tokenHash]);
            return Result::ok($stmt->rowCount() === 1);
        } catch (PDOException $e) {
            return Result::err(false, $this->diag($e));
        }
    }

    /** @return Result<bool> */
    public function touchGrant(string $grantId): Result
    {
        try {
            $this->pdo->prepare(
                'UPDATE `oauth_grant` SET `last_used_at` = NOW()
                  WHERE `grant_id` = :g AND (`last_used_at` IS NULL OR `last_used_at` < NOW() - INTERVAL 5 MINUTE)'
            )->execute([':g' => $grantId]);
            return Result::ok(true);
        } catch (PDOException $e) {
            return Result::err(false, $this->diag($e));
        }
    }

    /**
     * Revoke a grant and drop its tokens. With $userHex, only that member's.
     *
     * @return Result<bool> whether a live grant was revoked
     */
    public function revokeGrant(string $grantId, ?string $userHex = null): Result
    {
        try {
            $sql = 'UPDATE `oauth_grant` SET `revoked_at` = NOW() WHERE `grant_id` = :g AND `revoked_at` IS NULL';
            $params = [':g' => $grantId];
            if ($userHex !== null) {
                $sql .= ' AND `user_id` = UNHEX(:u)';
                $params[':u'] = $userHex;
            }
            $stmt = $this->pdo->prepare($sql);
            $stmt->execute($params);
            $revoked = $stmt->rowCount() > 0;
            if ($revoked) {
                $this->pdo->prepare('DELETE FROM `oauth_token` WHERE `grant_id` = :g')->execute([':g' => $grantId]);
            }
            return Result::ok($revoked);
        } catch (PDOException $e) {
            return Result::err(false, $this->diag($e));
        }
    }

    /**
     * A member's live grants, newest use first.
     *
     * @return Result<list<array{grant_id:string,client_id:string,client_name:string,scope:string,created_at:string,last_used_at:string}>>
     */
    public function grantsOf(string $userHex): Result
    {
        try {
            $stmt = $this->pdo->prepare(
                'SELECT g.`grant_id`, g.`client_id`, COALESCE(c.`name`, g.`client_id`) AS client_name, g.`scope`,
                        g.`created_at`, COALESCE(g.`last_used_at`, g.`created_at`) AS last_used_at
                   FROM `oauth_grant` g LEFT JOIN `oauth_client` c ON c.`client_id` = g.`client_id`
                  WHERE g.`user_id` = UNHEX(:u) AND g.`revoked_at` IS NULL
                    AND EXISTS (SELECT 1 FROM `oauth_token` t WHERE t.`grant_id` = g.`grant_id` AND t.`expires_at` > NOW())
                  ORDER BY last_used_at DESC'
            );
            $stmt->execute([':u' => $userHex]);
            $out = [];
            foreach ($stmt->fetchAll(PDO::FETCH_ASSOC) as $row) {
                if (!is_array($row)) {
                    continue;
                }
                $out[] = [
                    'grant_id'     => $this->s($row['grant_id'] ?? ''),
                    'client_id'    => $this->s($row['client_id'] ?? ''),
                    'client_name'  => $this->s($row['client_name'] ?? ''),
                    'scope'        => $this->s($row['scope'] ?? ''),
                    'created_at'   => $this->s($row['created_at'] ?? ''),
                    'last_used_at' => $this->s($row['last_used_at'] ?? ''),
                ];
            }
            return Result::ok($out);
        } catch (PDOException $e) {
            return Result::err([], $this->diag($e));
        }
    }

    /**
     * Drop expired tokens and grants left without any.
     *
     * @return Result<int>
     */
    public function gc(): Result
    {
        try {
            $n = (int) $this->pdo->exec('DELETE FROM `oauth_token` WHERE `expires_at` < NOW() - INTERVAL 1 DAY');
            $this->pdo->exec(
                'DELETE g FROM `oauth_grant` g
                  WHERE NOT EXISTS (SELECT 1 FROM `oauth_token` t WHERE t.`grant_id` = g.`grant_id`)
                    AND g.`created_at` < NOW() - INTERVAL 1 DAY'
            );
            return Result::ok($n);
        } catch (PDOException $e) {
            return Result::err(0, $this->diag($e));
        }
    }

    // ── The account behind a token ───────────────────────────────────────────

    /**
     * The mailbox of an account that may use mail now, or null: as the mail
     * server's own password check, a closed or banned account (a ban other
     * than the chat's), or one without a mailbox, has none.
     *
     * @return Result<?string>
     */
    public function mailboxOf(string $userHex): Result
    {
        try {
            $stmt = $this->pdo->prepare(
                "SELECT u.`mailbox` FROM `user` u
                  WHERE u.`id` = UNHEX(:u) AND u.`deleted` = 0
                    AND (u.`deletion_mode` IS NULL OR u.`deletion_mode` = 'none')
                    AND u.`mailbox` IS NOT NULL
                    AND NOT EXISTS (
                        SELECT 1 FROM `banlist_user` bu JOIN `banlist` b ON b.`id` = bu.`ban_id`
                         WHERE bu.`user_id` = u.`id` AND b.`active` = 1 AND b.`ban_route` <> 'chat'
                           AND (b.`end` IS NULL OR b.`end` > NOW()))"
            );
            $stmt->execute([':u' => $userHex]);
            $mailbox = $stmt->fetchColumn();
            return Result::ok(is_string($mailbox) && $mailbox !== '' ? $mailbox : null);
        } catch (PDOException $e) {
            return Result::err(null, $this->diag($e));
        }
    }

    // ── Helpers ──────────────────────────────────────────────────────────────

    /**
     * @param array<array-key,mixed> $row
     * @return array{client_id:string,name:string,secret_hash:?string,redirect_uris:list<string>,allow_loopback:bool}
     */
    private function clientRow(array $row): array
    {
        $secret = $row['secret_hash'] ?? null;
        $uris   = [];
        foreach (preg_split('/\R/', $this->s($row['redirect_uris'] ?? '')) ?: [] as $u) {
            $u = trim($u);
            if ($u !== '') {
                $uris[] = $u;
            }
        }
        return [
            'client_id'      => $this->s($row['client_id'] ?? ''),
            'name'           => $this->s($row['name'] ?? ''),
            'secret_hash'    => is_string($secret) && $secret !== '' ? $secret : null,
            'redirect_uris'  => $uris,
            'allow_loopback' => $this->i($row['allow_loopback'] ?? 0) === 1,
        ];
    }

    private function diag(PDOException $e): Diagnostics
    {
        return Diagnostics::of(new OAuthDbDiagnostic('astrx.oauth/db_error', DiagnosticLevel::ERROR, $e->getMessage()));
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
