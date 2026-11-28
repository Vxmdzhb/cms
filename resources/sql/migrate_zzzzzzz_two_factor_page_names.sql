-- The two second-factor pages get names that say which is which: the code
-- asked at login (was 'twofa') and the user's two-factor setting (was
-- 'twofactor'). A page's file_name picks its controller and template, so the
-- code moved with them (LoginCodeController, TwoFactorController). Their
-- addresses (WORDING_TWOFA, WORDING_TWOFACTOR) stay as they are.
UPDATE `page` SET `file_name` = 'login_code' WHERE `file_name` = 'twofa';
UPDATE `page` SET `file_name` = 'two_factor' WHERE `file_name` = 'twofactor';
-- Re-running is harmless.
