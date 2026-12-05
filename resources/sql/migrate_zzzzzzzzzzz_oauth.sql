-- ============================================================
-- AstrX migration: OAuth 2.0 for mail apps (core — module = '')
-- ============================================================
-- The site becomes an OAuth 2.0 authorization server for its own mail: a mail
-- app (Thunderbird, aerc, mutt…) sends the member to the site to log in — with
-- a password, or with their key (ZKP) — and gets a token it signs in to IMAP
-- and SMTP with (SASL XOAUTH2 / OAUTHBEARER). Dovecot checks each token with
-- the site (oauth-introspect).
--
--   oauth_client  the apps allowed to ask. Public ones (no secret) must use
--                 PKCE; any loopback redirect (http://127.0.0.1:<port>/…,
--                 http://localhost…) is accepted for them, as RFC 8252 says.
--   oauth_code    authorization codes: one use, a minute, bound to the app,
--                 the redirect and the PKCE challenge. Only their hash is kept.
--   oauth_grant   one per authorization: what a member sees and revokes on
--                 their Mail apps page.
--   oauth_token   access (an hour) and refresh (rotating) tokens of a grant.
--                 Only their hash is kept. A refresh token used twice revokes
--                 its whole grant (it was copied).
--
-- Pages: oauth-authorize (the consent page), oauth-token, oauth-introspect,
-- oauth-revoke and oauth-metadata (no template), mail-apps (the member's list)
-- and admin-oauth (the apps). Safe to re-run.
-- ============================================================

CREATE TABLE IF NOT EXISTS `oauth_client`
(
    `client_id`      VARCHAR(64)  NOT NULL PRIMARY KEY,
    `name`           VARCHAR(100) NOT NULL,
    `secret_hash`    VARCHAR(255) NULL,
    `redirect_uris`  TEXT         NOT NULL,
    `allow_loopback` TINYINT(1)   NOT NULL DEFAULT 1,
    `created_at`     TIMESTAMP    NOT NULL DEFAULT CURRENT_TIMESTAMP
) ENGINE = InnoDB DEFAULT CHARSET = utf8mb4 COLLATE = utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS `oauth_code`
(
    `code_hash`      CHAR(64)     NOT NULL PRIMARY KEY,
    `client_id`      VARCHAR(64)  NOT NULL,
    `user_id`        BINARY(16)   NOT NULL,
    `redirect_uri`   VARCHAR(512) NOT NULL,
    `scope`          VARCHAR(255) NOT NULL,
    `code_challenge` VARCHAR(128) NULL,
    `expires_at`     DATETIME     NOT NULL,
    KEY `oauth_code_expires` (`expires_at`),
    CONSTRAINT `oauth_code_user` FOREIGN KEY (`user_id`) REFERENCES `user` (`id`) ON DELETE CASCADE,
    CONSTRAINT `oauth_code_client` FOREIGN KEY (`client_id`) REFERENCES `oauth_client` (`client_id`) ON DELETE CASCADE
) ENGINE = InnoDB DEFAULT CHARSET = utf8mb4 COLLATE = utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS `oauth_grant`
(
    `grant_id`     CHAR(32)     NOT NULL PRIMARY KEY,
    `client_id`    VARCHAR(64)  NOT NULL,
    `user_id`      BINARY(16)   NOT NULL,
    `scope`        VARCHAR(255) NOT NULL,
    `created_at`   TIMESTAMP    NOT NULL DEFAULT CURRENT_TIMESTAMP,
    `last_used_at` DATETIME     NULL,
    `revoked_at`   DATETIME     NULL,
    KEY `oauth_grant_user` (`user_id`),
    CONSTRAINT `oauth_grant_user` FOREIGN KEY (`user_id`) REFERENCES `user` (`id`) ON DELETE CASCADE,
    CONSTRAINT `oauth_grant_client` FOREIGN KEY (`client_id`) REFERENCES `oauth_client` (`client_id`) ON DELETE CASCADE
) ENGINE = InnoDB DEFAULT CHARSET = utf8mb4 COLLATE = utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS `oauth_token`
(
    `token_hash` CHAR(64)                  NOT NULL PRIMARY KEY,
    `grant_id`   CHAR(32)                  NOT NULL,
    `kind`       ENUM ('access','refresh') NOT NULL,
    `expires_at` DATETIME                  NOT NULL,
    `used_at`    DATETIME                  NULL,
    KEY `oauth_token_grant` (`grant_id`),
    KEY `oauth_token_expires` (`expires_at`),
    CONSTRAINT `oauth_token_grant` FOREIGN KEY (`grant_id`) REFERENCES `oauth_grant` (`grant_id`) ON DELETE CASCADE
) ENGINE = InnoDB DEFAULT CHARSET = utf8mb4 COLLATE = utf8mb4_unicode_ci;

-- The apps every site starts with: public clients, PKCE, loopback redirects.
-- Thunderbird's in-app browser also lands on https://localhost. The site's
-- own webmail holds a client too, for the short tokens it signs in to IMAP
-- with for a member without a password; it never redirects anywhere.
INSERT IGNORE INTO `oauth_client` (client_id, name, secret_hash, redirect_uris, allow_loopback)
VALUES ('thunderbird', 'Thunderbird', NULL, 'https://localhost', 1),
       ('mail-app', 'Mail app', NULL, '', 1),
       ('site-webmail', 'Webmail', NULL, '', 0);

-- ── Pages ────────────────────────────────────────────────────────────────────
-- The OAuth endpoints: not indexed, in no menu, children of nothing. hidden = 0:
-- a hidden page is a 404 for everyone but admins (see 0070_core_captcha_unhide).
INSERT IGNORE INTO `page` (url_id, i18n, file_name, template, controller, hidden, comments)
VALUES ('WORDING_OAUTH_AUTHORIZE', 1, 'oauth_authorize', 1, 1, 0, 0),
       ('WORDING_OAUTH_TOKEN', 1, 'oauth_token', 0, 1, 0, 0),
       ('WORDING_OAUTH_INTROSPECT', 1, 'oauth_introspect', 0, 1, 0, 0),
       ('WORDING_OAUTH_REVOKE', 1, 'oauth_revoke', 0, 1, 0, 0),
       ('WORDING_OAUTH_METADATA', 1, 'oauth_metadata', 0, 1, 0, 0);

-- The member's Mail apps page, under the user area like Invitations.
INSERT IGNORE INTO `page` (url_id, i18n, file_name, template, controller, hidden, comments)
VALUES ('WORDING_MAIL_APPS', 1, 'mail_apps', 1, 1, 0, 0);

-- The admin's list of apps, under the admin root.
INSERT IGNORE INTO `page` (url_id, i18n, file_name, template, controller, hidden, comments)
VALUES ('WORDING_ADMIN_OAUTH', 1, 'admin_oauth', 1, 1, 0, 0);

INSERT IGNORE INTO `page_closure` (ancestor, descendant)
SELECT id, id FROM `page`
 WHERE url_id IN ('WORDING_OAUTH_AUTHORIZE', 'WORDING_OAUTH_TOKEN', 'WORDING_OAUTH_INTROSPECT',
                  'WORDING_OAUTH_REVOKE', 'WORDING_OAUTH_METADATA', 'WORDING_MAIL_APPS', 'WORDING_ADMIN_OAUTH');
INSERT IGNORE INTO `page_closure` (ancestor, descendant)
SELECT a.id, d.id FROM `page` a JOIN `page` d ON d.url_id = 'WORDING_MAIL_APPS'
 WHERE a.url_id = 'WORDING_USER';
INSERT IGNORE INTO `page_closure` (ancestor, descendant)
SELECT a.id, d.id FROM `page` a JOIN `page` d ON d.url_id = 'WORDING_ADMIN_OAUTH'
 WHERE a.url_id = 'WORDING_ADMIN';

INSERT IGNORE INTO `page_meta` (page_id, title, description)
SELECT id, '', '' FROM `page`
 WHERE url_id IN ('WORDING_OAUTH_AUTHORIZE', 'WORDING_OAUTH_TOKEN', 'WORDING_OAUTH_INTROSPECT',
                  'WORDING_OAUTH_REVOKE', 'WORDING_OAUTH_METADATA', 'WORDING_MAIL_APPS', 'WORDING_ADMIN_OAUTH');

INSERT IGNORE INTO `page_robots` (page_id, `index`, follow)
SELECT id, 0, 0 FROM `page`
 WHERE url_id IN ('WORDING_OAUTH_AUTHORIZE', 'WORDING_OAUTH_TOKEN', 'WORDING_OAUTH_INTROSPECT',
                  'WORDING_OAUTH_REVOKE', 'WORDING_OAUTH_METADATA', 'WORDING_MAIL_APPS', 'WORDING_ADMIN_OAUTH');

-- ── User navbar entry ("Mail apps") ──────────────────────────────────────────
SET @ma_page_id     := (SELECT id FROM `page` WHERE url_id = 'WORDING_MAIL_APPS' LIMIT 1);
SET @user_navbar_id := (SELECT id FROM `navbar` WHERE name = 'user' LIMIT 1);
SET @user_pin_id    := (
    SELECT id FROM `navbar_pin` WHERE navbar_id = @user_navbar_id AND sort_mode = 0
     ORDER BY sort_order ASC, id ASC LIMIT 1
);
SET @user_pin_id    := COALESCE(@user_pin_id, (
    SELECT id FROM `navbar_pin` WHERE navbar_id = @user_navbar_id ORDER BY sort_order ASC, id ASC LIMIT 1
));
SET @existing_ma_nav := (
    SELECT ni.id FROM `navbar_internal` ni
      JOIN `navbar_entry` e  ON e.id = ni.id
      JOIN `navbar_pin`   np ON np.id = e.pin_id
     WHERE ni.page_id = @ma_page_id AND np.navbar_id = @user_navbar_id LIMIT 1
);
INSERT INTO `navbar_entry_ids` (id)
SELECT NULL WHERE @ma_page_id IS NOT NULL AND @user_pin_id IS NOT NULL AND @existing_ma_nav IS NULL;
SET @ma_nav_id := COALESCE(@existing_ma_nav, LAST_INSERT_ID());
INSERT IGNORE INTO `navbar_entry` (id, pin_id, internal, name, i18n, active, sort_order)
SELECT @ma_nav_id, @user_pin_id, 1, 'WORDING_MAIL_APPS', 1, 1, 16
 WHERE @ma_page_id IS NOT NULL AND @user_pin_id IS NOT NULL AND @ma_nav_id IS NOT NULL;
INSERT IGNORE INTO `navbar_internal` (id, page_id)
SELECT @ma_nav_id, @ma_page_id
 WHERE @ma_page_id IS NOT NULL AND @ma_nav_id IS NOT NULL;

-- ── Admin navbar entry ("Mail apps") ─────────────────────────────────────────
SET @ao_page   := (SELECT id FROM `page` WHERE url_id = 'WORDING_ADMIN_OAUTH' LIMIT 1);
SET @ao_navbar := (SELECT id FROM `navbar` WHERE name = 'admin' LIMIT 1);
SET @ao_pin := COALESCE(
    (SELECT e.pin_id FROM `navbar_entry` e
       JOIN `navbar_pin` np ON np.id = e.pin_id
      WHERE np.navbar_id = @ao_navbar AND e.name = 'WORDING_ADMIN_USERS' LIMIT 1),
    (SELECT id FROM `navbar_pin` WHERE navbar_id = @ao_navbar AND sort_mode = 0 ORDER BY sort_order ASC, id ASC LIMIT 1),
    (SELECT id FROM `navbar_pin` WHERE navbar_id = @ao_navbar ORDER BY sort_order DESC, id DESC LIMIT 1)
);
SET @ao_existing := (
    SELECT ni.id FROM `navbar_internal` ni
      JOIN `navbar_entry` e  ON e.id = ni.id
      JOIN `navbar_pin`   np ON np.id = e.pin_id
     WHERE ni.page_id = @ao_page AND np.navbar_id = @ao_navbar LIMIT 1
);
INSERT INTO `navbar_entry_ids` (id)
SELECT NULL WHERE @ao_page IS NOT NULL AND @ao_pin IS NOT NULL AND @ao_existing IS NULL;
SET @ao_nav := COALESCE(@ao_existing, LAST_INSERT_ID());
INSERT IGNORE INTO `navbar_entry` (id, pin_id, internal, name, i18n, active, sort_order)
SELECT @ao_nav, @ao_pin, 1, 'WORDING_ADMIN_OAUTH', 1, 1, 0
 WHERE @ao_page IS NOT NULL AND @ao_pin IS NOT NULL AND @ao_nav IS NOT NULL;
INSERT IGNORE INTO `navbar_internal` (id, page_id)
SELECT @ao_nav, @ao_page
 WHERE @ao_page IS NOT NULL AND @ao_nav IS NOT NULL;
