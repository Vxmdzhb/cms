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
 *
 * @phpstan-type Client array{client_id:string,name:string,secret_hash:?string,redirect_uris:list<string>,allow_loopback:bool,owner_id:?string,owner_name:string,origin:string,homepage:string,default_scope:string,verified:bool,disabled:bool,created_at:string}
 * @phpstan-type ClientWithGrants array{client_id:string,name:string,secret_hash:?string,redirect_uris:list<string>,allow_loopback:bool,owner_id:?string,owner_name:string,origin:string,homepage:string,default_scope:string,verified:bool,disabled:bool,created_at:string,grants:int}
 * @phpstan-type Account array{username:string,display_name:string,avatar:bool,mailbox:?string}
 */
final class OAuthRepository
{
    public function __construct(private readonly PDO $pdo) {}

    // ── Clients ──────────────────────────────────────────────────────────────

    /**
     * @return Result<Client|null>
     */
    public function client(string $clientId): Result
    {
        try {
            $stmt = $this->pdo->prepare(self::CLIENT_SELECT . ' WHERE c.`client_id` = :c');
            $stmt->execute([':c' => $clientId]);
            $row = $stmt->fetch(PDO::FETCH_ASSOC);
            return Result::ok(is_array($row) ? $this->clientRow($row) : null);
        } catch (PDOException $e) {
            return Result::err(null, $this->diag($e));
        }
    }

    /** @return Result<list<ClientWithGrants>> */
    public function clients(): Result
    {
        try {
            $stmt = $this->pdo->query(self::CLIENT_SELECT . ' ORDER BY c.`name`, c.`client_id`');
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
    public function createClient(
        string $clientId, string $name, ?string $secretHash, array $redirectUris, bool $allowLoopback,
        ?string $ownerHex = null, string $origin = 'site', string $homepage = '', string $defaultScope = 'openid',
        bool $verified = false,
    ): Result {
        try {
            $stmt = $this->pdo->prepare(
                'INSERT IGNORE INTO `oauth_client`
                        (`client_id`, `name`, `secret_hash`, `redirect_uris`, `allow_loopback`,
                         `owner_id`, `origin`, `homepage`, `default_scope`, `verified`)
                 VALUES (:c, :n, :s, :r, :l, IF(:o = \'\', NULL, UNHEX(:o2)), :g, :h, :d, :v)'
            );
            $stmt->execute([
                ':c'  => $clientId,
                ':n'  => $name,
                ':s'  => $secretHash,
                ':r'  => implode("\n", $redirectUris),
                ':l'  => $allowLoopback ? 1 : 0,
                ':o'  => $ownerHex ?? '',
                ':o2' => $ownerHex ?? '',
                ':g'  => $origin,
                ':h'  => $homepage,
                ':d'  => $defaultScope,
                ':v'  => $verified ? 1 : 0,
            ]);
            return Result::ok($stmt->rowCount() > 0);
        } catch (PDOException $e) {
            return Result::err(false, $this->diag($e));
        }
    }

    /**
     * Change what a member (or the admin) may change of an app.
     *
     * @param list<string> $redirectUris
     * @return Result<bool>
     */
    public function updateClient(string $clientId, string $name, array $redirectUris, bool $allowLoopback, string $homepage): Result
    {
        try {
            $stmt = $this->pdo->prepare(
                'UPDATE `oauth_client` SET `name` = :n, `redirect_uris` = :r, `allow_loopback` = :l, `homepage` = :h
                  WHERE `client_id` = :c'
            );
            $stmt->execute([':n' => $name, ':r' => implode("\n", $redirectUris), ':l' => $allowLoopback ? 1 : 0,
                            ':h' => $homepage, ':c' => $clientId]);
            return Result::ok(true);
        } catch (PDOException $e) {
            return Result::err(false, $this->diag($e));
        }
    }

    /** @return Result<bool> */
    public function setSecret(string $clientId, ?string $secretHash): Result
    {
        try {
            $stmt = $this->pdo->prepare('UPDATE `oauth_client` SET `secret_hash` = :s WHERE `client_id` = :c');
            $stmt->execute([':s' => $secretHash, ':c' => $clientId]);
            return Result::ok($stmt->rowCount() > 0);
        } catch (PDOException $e) {
            return Result::err(false, $this->diag($e));
        }
    }

    /** @return Result<bool> */
    public function setFlags(string $clientId, bool $verified, bool $disabled): Result
    {
        try {
            $stmt = $this->pdo->prepare('UPDATE `oauth_client` SET `verified` = :v, `disabled` = :d WHERE `client_id` = :c');
            $stmt->execute([':v' => $verified ? 1 : 0, ':d' => $disabled ? 1 : 0, ':c' => $clientId]);
            if ($disabled) {
                // Switched off: nothing it was given goes on working.
                $this->pdo->prepare(
                    'DELETE t FROM `oauth_token` t JOIN `oauth_grant` g ON g.`grant_id` = t.`grant_id` WHERE g.`client_id` = :c'
                )->execute([':c' => $clientId]);
            }
            return Result::ok(true);
        } catch (PDOException $e) {
            return Result::err(false, $this->diag($e));
        }
    }

    /**
     * The apps a member registered.
     *
     * @return Result<list<ClientWithGrants>>
     */
    public function clientsOf(string $ownerHex): Result
    {
        try {
            $stmt = $this->pdo->prepare(self::CLIENT_SELECT . ' WHERE c.`owner_id` = UNHEX(:o) ORDER BY c.`created_at` DESC');
            $stmt->execute([':o' => $ownerHex]);
            $out = [];
            foreach ($stmt->fetchAll(PDO::FETCH_ASSOC) as $row) {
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
     * How many apps were registered with `$origin` in the last `$seconds`.
     *
     * @return Result<int>
     */
    public function countRecent(string $origin, int $seconds): Result
    {
        try {
            $stmt = $this->pdo->prepare(
                'SELECT COUNT(*) FROM `oauth_client` WHERE `origin` = :g AND `created_at` > NOW() - INTERVAL :t SECOND'
            );
            $stmt->bindValue(':g', $origin);
            $stmt->bindValue(':t', $seconds, PDO::PARAM_INT);
            $stmt->execute();
            return Result::ok($this->i($stmt->fetchColumn()));
        } catch (PDOException $e) {
            return Result::err(PHP_INT_MAX, $this->diag($e));
        }
    }

    /**
     * Drop apps that registered themselves and were never used, or not for
     * a long time: what nobody holds a grant of after `$days` days.
     *
     * @return Result<int>
     */
    public function gcDynamic(int $days): Result
    {
        try {
            $stmt = $this->pdo->prepare(
                "DELETE c FROM `oauth_client` c
                  WHERE c.`origin` = 'dynamic' AND c.`created_at` < NOW() - INTERVAL :d DAY
                    AND NOT EXISTS (SELECT 1 FROM `oauth_grant` g
                                     WHERE g.`client_id` = c.`client_id` AND g.`revoked_at` IS NULL
                                       AND COALESCE(g.`last_used_at`, g.`created_at`) > NOW() - INTERVAL :d2 DAY)"
            );
            $stmt->bindValue(':d', $days, PDO::PARAM_INT);
            $stmt->bindValue(':d2', $days, PDO::PARAM_INT);
            $stmt->execute();
            return Result::ok($stmt->rowCount());
        } catch (PDOException $e) {
            return Result::err(0, $this->diag($e));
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
    public function storeCode(
        string $codeHash, string $clientId, string $userHex, string $redirectUri, string $scope, ?string $challenge, int $ttl,
        ?string $nonce = null, ?int $authTime = null,
    ): Result
    {
        try {
            $this->pdo->exec('DELETE FROM `oauth_code` WHERE `expires_at` < NOW()');
            $stmt = $this->pdo->prepare(
                'INSERT INTO `oauth_code`
                        (`code_hash`, `client_id`, `user_id`, `redirect_uri`, `scope`, `code_challenge`, `nonce`, `auth_time`, `expires_at`)
                 VALUES (:h, :c, UNHEX(:u), :r, :s, :p, :n, :a, NOW() + INTERVAL :t SECOND)'
            );
            $stmt->bindValue(':h', $codeHash);
            $stmt->bindValue(':c', $clientId);
            $stmt->bindValue(':u', $userHex);
            $stmt->bindValue(':r', $redirectUri);
            $stmt->bindValue(':s', $scope);
            $stmt->bindValue(':p', $challenge, $challenge === null ? PDO::PARAM_NULL : PDO::PARAM_STR);
            $stmt->bindValue(':n', $nonce, $nonce === null ? PDO::PARAM_NULL : PDO::PARAM_STR);
            $stmt->bindValue(':a', $authTime, $authTime === null ? PDO::PARAM_NULL : PDO::PARAM_INT);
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
     * @return Result<array{client_id:string,user_id:string,redirect_uri:string,scope:string,code_challenge:?string,nonce:?string,auth_time:?int}|null>
     */
    public function takeCode(string $codeHash): Result
    {
        try {
            $this->pdo->beginTransaction();
            $stmt = $this->pdo->prepare(
                'SELECT `client_id`, LOWER(HEX(`user_id`)) AS user_id, `redirect_uri`, `scope`, `code_challenge`, `nonce`, `auth_time`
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
            $nonce     = $row['nonce'] ?? null;
            $authTime  = $row['auth_time'] ?? null;
            return Result::ok([
                'client_id'      => $this->s($row['client_id'] ?? ''),
                'user_id'        => $this->s($row['user_id'] ?? ''),
                'redirect_uri'   => $this->s($row['redirect_uri'] ?? ''),
                'scope'          => $this->s($row['scope'] ?? ''),
                'code_challenge' => is_string($challenge) ? $challenge : null,
                'nonce'          => is_string($nonce) ? $nonce : null,
                'auth_time'      => is_numeric($authTime) ? (int) $authTime : null,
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

    /**
     * The scopes of every live grant a member gave an app, joined: what they
     * already allowed it.
     *
     * @return Result<string>
     */
    public function allowedScope(string $clientId, string $userHex): Result
    {
        try {
            $stmt = $this->pdo->prepare(
                'SELECT `scope` FROM `oauth_grant`
                  WHERE `client_id` = :c AND `user_id` = UNHEX(:u) AND `revoked_at` IS NULL'
            );
            $stmt->execute([':c' => $clientId, ':u' => $userHex]);
            $all = [];
            foreach ($stmt->fetchAll(PDO::FETCH_COLUMN) as $scope) {
                $all[] = $this->s($scope);
            }
            return Result::ok(implode(' ', $all));
        } catch (PDOException $e) {
            return Result::err('', $this->diag($e));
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

    /**
     * What an app may learn of an account that may still sign in, or null
     * (closed, deleted or banned from the site).
     *
     * @return Result<Account|null>
     */
    public function accountOf(string $userHex): Result
    {
        try {
            $stmt = $this->pdo->prepare(
                "SELECT u.`username`, u.`display_name`, u.`avatar`, u.`mailbox` FROM `user` u
                  WHERE u.`id` = UNHEX(:u) AND u.`deleted` = 0
                    AND (u.`deletion_mode` IS NULL OR u.`deletion_mode` = 'none')
                    AND NOT EXISTS (
                        SELECT 1 FROM `banlist_user` bu JOIN `banlist` b ON b.`id` = bu.`ban_id`
                         WHERE bu.`user_id` = u.`id` AND b.`active` = 1 AND b.`ban_route` <> 'chat'
                           AND (b.`end` IS NULL OR b.`end` > NOW()))"
            );
            $stmt->execute([':u' => $userHex]);
            $row = $stmt->fetch(PDO::FETCH_ASSOC);
            if (!is_array($row)) {
                return Result::ok(null);
            }
            $mailbox = $row['mailbox'] ?? null;
            return Result::ok([
                'username'     => $this->s($row['username'] ?? ''),
                'display_name' => $this->s($row['display_name'] ?? ''),
                'avatar'       => $this->i($row['avatar'] ?? 0) === 1,
                'mailbox'      => is_string($mailbox) && $mailbox !== '' ? $mailbox : null,
            ]);
        } catch (PDOException $e) {
            return Result::err(null, $this->diag($e));
        }
    }

    // ── Signing keys and settings ────────────────────────────────────────────

    /**
     * The newest key not retired.
     *
     * @return Result<array{kid:string,private_pem:string,public_pem:string}|null>
     */
    public function currentKey(): Result
    {
        try {
            $stmt = $this->pdo->query(
                'SELECT `kid`, `private_pem`, `public_pem` FROM `oauth_key`
                  WHERE `retired_at` IS NULL ORDER BY `created_at` DESC, `kid` LIMIT 1'
            );
            $row = $stmt === false ? false : $stmt->fetch(PDO::FETCH_ASSOC);
            if (!is_array($row)) {
                return Result::ok(null);
            }
            return Result::ok([
                'kid'         => $this->s($row['kid'] ?? ''),
                'private_pem' => $this->s($row['private_pem'] ?? ''),
                'public_pem'  => $this->s($row['public_pem'] ?? ''),
            ]);
        } catch (PDOException $e) {
            return Result::err(null, $this->diag($e));
        }
    }

    /**
     * Every key not retired: what /oauth-jwks publishes.
     *
     * @return Result<list<array{kid:string,public_pem:string}>>
     */
    public function keys(): Result
    {
        try {
            $stmt = $this->pdo->query('SELECT `kid`, `public_pem` FROM `oauth_key` WHERE `retired_at` IS NULL ORDER BY `created_at` DESC');
            $out = [];
            foreach ($stmt === false ? [] : $stmt->fetchAll(PDO::FETCH_ASSOC) as $row) {
                if (is_array($row)) {
                    $out[] = ['kid' => $this->s($row['kid'] ?? ''), 'public_pem' => $this->s($row['public_pem'] ?? '')];
                }
            }
            return Result::ok($out);
        } catch (PDOException $e) {
            return Result::err([], $this->diag($e));
        }
    }

    /** @return Result<bool> */
    public function addKey(string $kid, string $privatePem, string $publicPem): Result
    {
        try {
            $this->pdo->prepare('INSERT INTO `oauth_key` (`kid`, `private_pem`, `public_pem`) VALUES (:k, :p, :q)')
                ->execute([':k' => $kid, ':p' => $privatePem, ':q' => $publicPem]);
            return Result::ok(true);
        } catch (PDOException $e) {
            return Result::err(false, $this->diag($e));
        }
    }

    /** @return Result<?string> */
    public function setting(string $name): Result
    {
        try {
            $stmt = $this->pdo->prepare('SELECT `value` FROM `oauth_setting` WHERE `name` = :n');
            $stmt->execute([':n' => $name]);
            $v = $stmt->fetchColumn();
            return Result::ok(is_string($v) ? $v : null);
        } catch (PDOException $e) {
            return Result::err(null, $this->diag($e));
        }
    }

    /**
     * Set a setting. With `$onlyIfMissing`, a value already there wins (so
     * two requests making the salt at once agree on one).
     *
     * @return Result<bool>
     */
    public function setSetting(string $name, string $value, bool $onlyIfMissing = false): Result
    {
        try {
            $sql = $onlyIfMissing
                ? 'INSERT IGNORE INTO `oauth_setting` (`name`, `value`) VALUES (:n, :v)'
                : 'INSERT INTO `oauth_setting` (`name`, `value`) VALUES (:n, :v) ON DUPLICATE KEY UPDATE `value` = VALUES(`value`)';
            $this->pdo->prepare($sql)->execute([':n' => $name, ':v' => $value]);
            return Result::ok(true);
        } catch (PDOException $e) {
            return Result::err(false, $this->diag($e));
        }
    }

    // ── Helpers ──────────────────────────────────────────────────────────────

    private const string CLIENT_SELECT =
        'SELECT c.*, LOWER(HEX(c.`owner_id`)) AS owner_hex, COALESCE(u.`username`, \'\') AS owner_name,
                (SELECT COUNT(*) FROM `oauth_grant` g
                  WHERE g.`client_id` = c.`client_id` AND g.`revoked_at` IS NULL) AS grants
           FROM `oauth_client` c LEFT JOIN `user` u ON u.`id` = c.`owner_id`';

    /**
     * @param array<array-key,mixed> $row
     * @return Client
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
            'owner_id'       => is_string($row['owner_hex'] ?? null) && $row['owner_hex'] !== '' ? $row['owner_hex'] : null,
            'owner_name'     => $this->s($row['owner_name'] ?? ''),
            'origin'         => $this->s($row['origin'] ?? 'site'),
            'homepage'       => $this->s($row['homepage'] ?? ''),
            'default_scope'  => $this->s($row['default_scope'] ?? 'openid'),
            'verified'       => $this->i($row['verified'] ?? 0) === 1,
            'disabled'       => $this->i($row['disabled'] ?? 0) === 1,
            'created_at'     => $this->s($row['created_at'] ?? ''),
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
