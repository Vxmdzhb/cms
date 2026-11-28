-- Site bans (Admin → Banlist) are now enforced at login, registration, account
-- recovery and in the comments. The refusal says until when and why, so let
-- visitors and members see it.
--
-- A code that already has a row was set in Admin → Access and is left alone.
-- Re-running is harmless.
INSERT INTO `diagnostic_visibility` (`code`, `group_name`)
SELECT 'astrx.user/banned', g.group_name
  FROM (SELECT 'GUEST' AS group_name UNION ALL SELECT 'USER' UNION ALL SELECT 'MOD') g
 WHERE NOT EXISTS (SELECT 1 FROM `diagnostic_visibility` v WHERE v.`code` = 'astrx.user/banned');
