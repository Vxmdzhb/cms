-- ============================================================
-- AstrX migration: members' invitations (core — module = '')
-- ============================================================
--   WORDING_USER_INVITES ('user_invites', UserInvitesController) — a member's
--       own invite codes: make one, see who used it, revoke an unused one.
--       Child of the user root, in the user navbar after Settings.
--
-- The page is there whatever the settings say; while members cannot invite
-- (Invite → users_can_invite, off by default) it answers 404 and the user
-- navbar leaves its entry out (NavbarHandler).
--
-- The invite table already records who made each code (created_by) and who
-- used it (used_by); the invitation tree is built from those, so no new
-- column is needed. Safe to re-run.
-- ============================================================

INSERT IGNORE INTO `page` (url_id, i18n, file_name, template, controller, hidden, comments)
VALUES ('WORDING_USER_INVITES', 1, 'user_invites', 1, 1, 0, 0);

INSERT IGNORE INTO `page_closure` (ancestor, descendant)
SELECT id, id FROM `page` WHERE url_id = 'WORDING_USER_INVITES';
INSERT IGNORE INTO `page_closure` (ancestor, descendant)
SELECT a.id, d.id
  FROM `page` a
  JOIN `page` d ON d.url_id = 'WORDING_USER_INVITES'
 WHERE a.url_id = 'WORDING_USER';

INSERT IGNORE INTO `page_meta` (page_id, title, description)
SELECT id, '', '' FROM `page` WHERE url_id = 'WORDING_USER_INVITES';

INSERT IGNORE INTO `page_robots` (page_id, `index`, follow)
SELECT id, 0, 0 FROM `page` WHERE url_id = 'WORDING_USER_INVITES';

-- ── User navbar entry ("Invitations") ────────────────────────────────────────
-- The alpha pin with the other account pages, as migrate_zz_totp.sql does.
SET @ui_page_id     := (SELECT id FROM `page` WHERE url_id = 'WORDING_USER_INVITES' LIMIT 1);
SET @user_navbar_id := (SELECT id FROM `navbar` WHERE name = 'user' LIMIT 1);
SET @user_pin_id    := (
    SELECT id FROM `navbar_pin` WHERE navbar_id = @user_navbar_id AND sort_mode = 0
     ORDER BY sort_order ASC, id ASC LIMIT 1
);
SET @user_pin_id    := COALESCE(@user_pin_id, (
    SELECT id FROM `navbar_pin` WHERE navbar_id = @user_navbar_id ORDER BY sort_order ASC, id ASC LIMIT 1
));
SET @existing_ui_nav := (
    SELECT ni.id FROM `navbar_internal` ni
      JOIN `navbar_entry` e  ON e.id = ni.id
      JOIN `navbar_pin`   np ON np.id = e.pin_id
     WHERE ni.page_id = @ui_page_id AND np.navbar_id = @user_navbar_id LIMIT 1
);
INSERT INTO `navbar_entry_ids` (id)
SELECT NULL WHERE @ui_page_id IS NOT NULL AND @user_pin_id IS NOT NULL AND @existing_ui_nav IS NULL;
SET @ui_nav_id := COALESCE(@existing_ui_nav, LAST_INSERT_ID());
INSERT IGNORE INTO `navbar_entry` (id, pin_id, internal, name, i18n, active, sort_order)
SELECT @ui_nav_id, @user_pin_id, 1, 'WORDING_USER_INVITES', 1, 1, 15
 WHERE @ui_page_id IS NOT NULL AND @user_pin_id IS NOT NULL AND @ui_nav_id IS NOT NULL;
INSERT IGNORE INTO `navbar_internal` (id, page_id)
SELECT @ui_nav_id, @ui_page_id
 WHERE @ui_page_id IS NOT NULL AND @ui_nav_id IS NOT NULL;
