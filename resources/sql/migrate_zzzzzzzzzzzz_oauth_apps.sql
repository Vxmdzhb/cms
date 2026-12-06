-- ============================================================
-- AstrX migration: OAuth for any app, and "Sign in with" this site (core)
-- ============================================================
-- The OAuth server of migrate_zzzzzzzzzzz_oauth.sql answered mail apps only.
-- Now:
--   - members register their own apps (User → Apps), and software may
--     register itself (RFC 7591, /oauth-register), with no admin involved;
--   - scopes beyond "mail": openid, profile and email (OpenID Connect: a
--     signed ID token and /oauth-userinfo), chat (the chat's bot API) and
--     api (the site's API, as an API key would);
--   - Admin → Apps marks an app "verified", switches one off, and sets who
--     may register apps.
--
--   oauth_client   + owner_id (the member who registered it; NULL: the site),
--                    origin (site, member, dynamic), homepage, default_scope,
--                    verified, disabled
--   oauth_code     + nonce (OpenID Connect), auth_time
--   oauth_key      the keys ID tokens are signed with (RS256); the private
--                    key never leaves the database, the public one is at
--                    /oauth-jwks
--   oauth_setting  the switches of Admin → Apps, and the salt that makes each
--                    app see a different, stable member id ("sub")
--
-- Pages: oauth-userinfo, oauth-jwks and oauth-register (no template). The
-- member page mail-apps is now Apps; Admin → Mail apps is Admin → Apps.
-- Safe to re-run.
-- ============================================================

ALTER TABLE `oauth_client`
    ADD COLUMN IF NOT EXISTS `owner_id`      BINARY(16)   NULL AFTER `allow_loopback`,
    ADD COLUMN IF NOT EXISTS `origin`        VARCHAR(16)  NOT NULL DEFAULT 'site' AFTER `owner_id`,
    ADD COLUMN IF NOT EXISTS `homepage`      VARCHAR(255) NOT NULL DEFAULT '' AFTER `origin`,
    ADD COLUMN IF NOT EXISTS `default_scope` VARCHAR(255) NOT NULL DEFAULT 'openid' AFTER `homepage`,
    ADD COLUMN IF NOT EXISTS `verified`      TINYINT(1)   NOT NULL DEFAULT 0 AFTER `default_scope`,
    ADD COLUMN IF NOT EXISTS `disabled`      TINYINT(1)   NOT NULL DEFAULT 0 AFTER `verified`;

-- A member's apps go with the member.
SET @fk := (SELECT COUNT(*) FROM information_schema.TABLE_CONSTRAINTS
             WHERE CONSTRAINT_SCHEMA = DATABASE() AND TABLE_NAME = 'oauth_client'
               AND CONSTRAINT_NAME = 'oauth_client_owner');
SET @sql := IF(@fk = 0,
    'ALTER TABLE `oauth_client` ADD CONSTRAINT `oauth_client_owner` FOREIGN KEY (`owner_id`) REFERENCES `user` (`id`) ON DELETE CASCADE',
    'DO 0');
PREPARE stmt FROM @sql;
EXECUTE stmt;
DEALLOCATE PREPARE stmt;

-- The apps the site started with are its own, verified, and mail apps.
UPDATE `oauth_client` SET `default_scope` = 'mail', `verified` = 1
 WHERE `client_id` IN ('thunderbird', 'mail-app', 'site-webmail') AND `origin` = 'site' AND `default_scope` = 'openid';

ALTER TABLE `oauth_code`
    ADD COLUMN IF NOT EXISTS `nonce`     VARCHAR(255) NULL AFTER `code_challenge`,
    ADD COLUMN IF NOT EXISTS `auth_time` INT UNSIGNED NULL AFTER `nonce`;

ALTER TABLE `oauth_grant` MODIFY `scope` VARCHAR(255) NOT NULL;

CREATE TABLE IF NOT EXISTS `oauth_key`
(
    `kid`         CHAR(16)    NOT NULL PRIMARY KEY,
    `alg`         VARCHAR(10) NOT NULL DEFAULT 'RS256',
    `private_pem` TEXT        NOT NULL,
    `public_pem`  TEXT        NOT NULL,
    `created_at`  TIMESTAMP   NOT NULL DEFAULT CURRENT_TIMESTAMP,
    `retired_at`  DATETIME    NULL
) ENGINE = InnoDB DEFAULT CHARSET = utf8mb4 COLLATE = utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS `oauth_setting`
(
    `name`  VARCHAR(64) NOT NULL PRIMARY KEY,
    `value` TEXT        NOT NULL
) ENGINE = InnoDB DEFAULT CHARSET = utf8mb4 COLLATE = utf8mb4_unicode_ci;

-- ── Pages ────────────────────────────────────────────────────────────────────
INSERT IGNORE INTO `page` (url_id, i18n, file_name, template, controller, hidden, comments)
VALUES ('WORDING_OAUTH_USERINFO', 1, 'oauth_userinfo', 0, 1, 0, 0),
       ('WORDING_OAUTH_JWKS', 1, 'oauth_jwks', 0, 1, 0, 0),
       ('WORDING_OAUTH_REGISTER', 1, 'oauth_register', 0, 1, 0, 0);

INSERT IGNORE INTO `page_closure` (ancestor, descendant)
SELECT id, id FROM `page` WHERE url_id IN ('WORDING_OAUTH_USERINFO', 'WORDING_OAUTH_JWKS', 'WORDING_OAUTH_REGISTER');

INSERT IGNORE INTO `page_meta` (page_id, title, description)
SELECT id, '', '' FROM `page` WHERE url_id IN ('WORDING_OAUTH_USERINFO', 'WORDING_OAUTH_JWKS', 'WORDING_OAUTH_REGISTER');

INSERT IGNORE INTO `page_robots` (page_id, `index`, follow)
SELECT id, 0, 0 FROM `page` WHERE url_id IN ('WORDING_OAUTH_USERINFO', 'WORDING_OAUTH_JWKS', 'WORDING_OAUTH_REGISTER');
