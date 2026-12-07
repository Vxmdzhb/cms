-- ============================================================
-- AstrX migration: a member's notifications (core — module = '')
-- ============================================================
--   WORDING_NOTIFICATIONS ('notifications', NotificationsController) —
--       replies to the member's comments, comments that mention @them, and
--       sign-ups with their invite codes, newest first. Child of the user
--       root, in the user navbar.
--
--   user + notifications_seen_at: when the member last opened the page, so
--       what came after is marked new. The notifications themselves are read
--       from the comment and invite tables; nothing else is stored.
-- Safe to re-run.
-- ============================================================

ALTER TABLE `user` ADD COLUMN IF NOT EXISTS `notifications_seen_at` TIMESTAMP NULL DEFAULT NULL;

INSERT IGNORE INTO `page` (url_id, i18n, file_name, template, controller, hidden, comments)
VALUES ('WORDING_NOTIFICATIONS', 1, 'notifications', 1, 1, 0, 0);
INSERT IGNORE INTO `page_closure` (ancestor, descendant)
SELECT id, id FROM `page` WHERE url_id = 'WORDING_NOTIFICATIONS';
INSERT IGNORE INTO `page_closure` (ancestor, descendant)
SELECT a.id, d.id
  FROM `page` a
  JOIN `page` d ON d.url_id = 'WORDING_NOTIFICATIONS'
 WHERE a.url_id = 'WORDING_USER';

INSERT IGNORE INTO `page_meta` (page_id, title, description)
SELECT id, '', '' FROM `page` WHERE url_id = 'WORDING_NOTIFICATIONS';

INSERT IGNORE INTO `page_robots` (page_id, `index`, follow)
SELECT id, 0, 0 FROM `page` WHERE url_id = 'WORDING_NOTIFICATIONS';

-- ── User navbar entry ("Notifications") ────────────────────────────────────────
-- The alpha pin with the other account pages, as migrate_zz_totp.sql does.
SET @nt_page_id     := (SELECT id FROM `page` WHERE url_id = 'WORDING_NOTIFICATIONS' LIMIT 1);
SET @user_navbar_id := (SELECT id FROM `navbar` WHERE name = 'user' LIMIT 1);
SET @user_pin_id    := (
    SELECT id FROM `navbar_pin` WHERE navbar_id = @user_navbar_id AND sort_mode = 0
     ORDER BY sort_order ASC, id ASC LIMIT 1
);
SET @user_pin_id    := COALESCE(@user_pin_id, (
    SELECT id FROM `navbar_pin` WHERE navbar_id = @user_navbar_id ORDER BY sort_order ASC, id ASC LIMIT 1
));
SET @existing_nt_nav := (
    SELECT ni.id FROM `navbar_internal` ni
      JOIN `navbar_entry` e  ON e.id = ni.id
      JOIN `navbar_pin`   np ON np.id = e.pin_id
     WHERE ni.page_id = @nt_page_id AND np.navbar_id = @user_navbar_id LIMIT 1
);
INSERT INTO `navbar_entry_ids` (id)
SELECT NULL WHERE @nt_page_id IS NOT NULL AND @user_pin_id IS NOT NULL AND @existing_nt_nav IS NULL;
SET @nt_nav_id := COALESCE(@existing_nt_nav, LAST_INSERT_ID());
INSERT IGNORE INTO `navbar_entry` (id, pin_id, internal, name, i18n, active, sort_order)
SELECT @nt_nav_id, @user_pin_id, 1, 'WORDING_NOTIFICATIONS', 1, 1, 12
 WHERE @nt_page_id IS NOT NULL AND @user_pin_id IS NOT NULL AND @nt_nav_id IS NOT NULL;
INSERT IGNORE INTO `navbar_internal` (id, page_id)
SELECT @nt_nav_id, @nt_page_id
 WHERE @nt_page_id IS NOT NULL AND @nt_nav_id IS NOT NULL;
