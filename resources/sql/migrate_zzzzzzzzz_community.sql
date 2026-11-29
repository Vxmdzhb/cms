-- ============================================================
-- AstrX migration: community (core — module = '')
-- ============================================================
--   invite.expires_at       a code can expire (NULL = never)
--   invite_branch_note      an admin's note on an account in the invitation
--                           tree, shown beside it and its whole branch
--   user.trust_override     an admin's fixed trust level (NULL = worked out
--                           from the account's age, activity and reports)
--   report                  what members flag for the moderators
--
-- Pages:
--   WORDING_REPORT        ('report', ReportController): flag something;
--                         under the user root, in no menu
--   WORDING_ADMIN_REPORTS ('admin_reports', AdminReportsController): the queue,
--                         under the admin root, in the admin navbar
-- Safe to re-run.
-- ============================================================

ALTER TABLE `invite` ADD COLUMN IF NOT EXISTS `expires_at` TIMESTAMP NULL DEFAULT NULL AFTER `created_at`;

ALTER TABLE `user` ADD COLUMN IF NOT EXISTS `trust_override` TINYINT NULL DEFAULT NULL;

CREATE TABLE IF NOT EXISTS `invite_branch_note` (
    `user_id`    BINARY(16)   NOT NULL,
    `note`       VARCHAR(500) NOT NULL,
    `updated_by` BINARY(16)   NULL,
    `updated_at` TIMESTAMP    NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
    PRIMARY KEY (`user_id`),
    CONSTRAINT `fk_invite_branch_note_user` FOREIGN KEY (`user_id`) REFERENCES `user` (`id`) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS `report` (
    `id`           INT UNSIGNED NOT NULL AUTO_INCREMENT,
    `target_type`  VARCHAR(32)  NOT NULL,
    `target_id`    VARCHAR(64)  NOT NULL,
    `target_owner` BINARY(16)   NULL,
    `target_url`   VARCHAR(512) NOT NULL DEFAULT '',
    `excerpt`      VARCHAR(500) NOT NULL DEFAULT '',
    `reporter_id`  BINARY(16)   NULL,
    `reason`       VARCHAR(32)  NOT NULL,
    `note`         VARCHAR(500) NOT NULL DEFAULT '',
    `status`       ENUM('open','upheld','dismissed') NOT NULL DEFAULT 'open',
    `created_at`   TIMESTAMP    NOT NULL DEFAULT CURRENT_TIMESTAMP,
    `resolved_by`  BINARY(16)   NULL,
    `resolved_at`  TIMESTAMP    NULL DEFAULT NULL,
    PRIMARY KEY (`id`),
    UNIQUE KEY `uq_report_once` (`reporter_id`, `target_type`, `target_id`),
    KEY `idx_report_status` (`status`, `created_at`),
    KEY `idx_report_target` (`target_type`, `target_id`),
    KEY `idx_report_owner` (`target_owner`, `status`),
    CONSTRAINT `fk_report_owner` FOREIGN KEY (`target_owner`) REFERENCES `user` (`id`) ON DELETE SET NULL,
    CONSTRAINT `fk_report_reporter` FOREIGN KEY (`reporter_id`) REFERENCES `user` (`id`) ON DELETE SET NULL,
    CONSTRAINT `fk_report_resolver` FOREIGN KEY (`resolved_by`) REFERENCES `user` (`id`) ON DELETE SET NULL
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- ── Pages ────────────────────────────────────────────────────────────────────
INSERT IGNORE INTO `page` (url_id, i18n, file_name, template, controller, hidden, comments)
VALUES ('WORDING_REPORT',        1, 'report',        1, 1, 0, 0),
       ('WORDING_ADMIN_REPORTS', 1, 'admin_reports', 1, 1, 0, 0);

INSERT IGNORE INTO `page_closure` (ancestor, descendant)
SELECT id, id FROM `page` WHERE url_id IN ('WORDING_REPORT', 'WORDING_ADMIN_REPORTS');
INSERT IGNORE INTO `page_closure` (ancestor, descendant)
SELECT a.id, d.id FROM `page` a, `page` d
 WHERE a.url_id = 'WORDING_ADMIN' AND d.url_id = 'WORDING_ADMIN_REPORTS';
INSERT IGNORE INTO `page_closure` (ancestor, descendant)
SELECT a.id, d.id FROM `page` a, `page` d
 WHERE a.url_id = 'WORDING_USER' AND d.url_id = 'WORDING_REPORT';

INSERT IGNORE INTO `page_meta` (page_id, title, description)
SELECT id, '', '' FROM `page` WHERE url_id IN ('WORDING_REPORT', 'WORDING_ADMIN_REPORTS');

INSERT IGNORE INTO `page_robots` (page_id, `index`, follow)
SELECT id, 0, 0 FROM `page` WHERE url_id IN ('WORDING_REPORT', 'WORDING_ADMIN_REPORTS');

-- ── Admin navbar entry ("Reports"), in the main menu ────────────────────────
SET @rep_page := (SELECT id FROM `page` WHERE url_id = 'WORDING_ADMIN_REPORTS' LIMIT 1);
SET @rep_navbar := (SELECT id FROM `navbar` WHERE name = 'admin' LIMIT 1);
SET @rep_pin := COALESCE(
    (SELECT e.pin_id FROM `navbar_entry` e
       JOIN `navbar_pin` np ON np.id = e.pin_id
      WHERE np.navbar_id = @rep_navbar AND e.name = 'WORDING_ADMIN_USERS' LIMIT 1),
    (SELECT id FROM `navbar_pin` WHERE navbar_id = @rep_navbar AND sort_mode = 0 ORDER BY sort_order ASC, id ASC LIMIT 1),
    (SELECT id FROM `navbar_pin` WHERE navbar_id = @rep_navbar ORDER BY sort_order DESC, id DESC LIMIT 1)
);
SET @rep_existing := (
    SELECT ni.id FROM `navbar_internal` ni
      JOIN `navbar_entry` e  ON e.id = ni.id
      JOIN `navbar_pin`   np ON np.id = e.pin_id
     WHERE ni.page_id = @rep_page AND np.navbar_id = @rep_navbar LIMIT 1
);
INSERT INTO `navbar_entry_ids` (id)
SELECT NULL WHERE @rep_page IS NOT NULL AND @rep_pin IS NOT NULL AND @rep_existing IS NULL;
SET @rep_nav := COALESCE(@rep_existing, LAST_INSERT_ID());
INSERT IGNORE INTO `navbar_entry` (id, pin_id, internal, name, i18n, active, sort_order)
SELECT @rep_nav, @rep_pin, 1, 'WORDING_ADMIN_REPORTS', 1, 1, 0
 WHERE @rep_page IS NOT NULL AND @rep_pin IS NOT NULL AND @rep_nav IS NOT NULL;
INSERT IGNORE INTO `navbar_internal` (id, page_id)
SELECT @rep_nav, @rep_page
 WHERE @rep_page IS NOT NULL AND @rep_nav IS NOT NULL;
