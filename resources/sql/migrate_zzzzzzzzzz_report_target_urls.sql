-- Local moderation targets are now resolved by id in the moderator's session.
UPDATE `report` SET `target_url` = '' WHERE `target_type` IN ('comment', 'user') AND `target_url` <> '';
