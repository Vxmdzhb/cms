<?php
declare(strict_types=1);

/**
 * User section translations — en locale.
 *
 * Page URL slugs (WORDING_*) are intentionally excluded — they live in
 * pages.en.php which is loaded globally on every request.
 *
 * .title / .description keys must be present here so that
 * DefaultTemplateContext::buildBase() does not emit MissingTranslation notices.
 * Values match the page_meta DB fallbacks; override freely.
 */
return [
    'user.zkp.key_login' => 'Or log in with a key',
    'user.zkp.key_register' => 'Or sign up with a key',
    'user.zkp.instructions' => 'Run this with your key, paste the challenge, then paste the proof it prints.',
    'user.zkp.keygen_register' => 'No key yet? Create one first, putting the username you are signing up with in place of {placeholder}. It asks for a passphrase: keep astrx.key and the passphrase safe, as neither can be recovered.',
    'user.zkp.keygen_enroll' => 'No key yet? Create one first. It asks for a passphrase: keep astrx.key and the passphrase safe, as neither can be recovered.',
    'user.zkp.username_placeholder' => 'USERNAME',
    'user.zkp.challenge_label' => 'Challenge',
    'user.zkp.proof_label' => 'Proof',
    'user.zkp.help' => 'How do I get a key?',
    'user.zkp.settings' => 'Local login key',
    'user.zkp.settings_hint' => 'To add or replace a key, prove possession of the new key and enter your current password. Removing a key also requires a working password. Changes sign out all sessions. For a key-only account, keep a backup; if email recovery is configured, recover a password before replacing a lost key.',
    'user.zkp.current_password' => 'Current account password',
    'user.zkp.save' => 'Save key and sign out',
    'user.settings.saved' => 'Saved.',
    'user.zkp.saved' => 'Key saved. Every session was signed out: sign in again with the key or your password.',
    'user.zkp.removed' => 'Key removed. Every session was signed out: sign in again with your password.',
    'user.zkp.revoke' => 'Remove key and sign out',
    // -------------------------------------------------------------------------
    // Page meta — title and description for each user section page
    // -------------------------------------------------------------------------
    'WORDING_LOGIN.title'         => 'Login',
    'WORDING_LOGIN.description'   => 'Log in to your account.',

    'WORDING_REGISTER.title'      => 'Register',
    'WORDING_REGISTER.description'=> 'Create a new account.',

    'WORDING_RECOVER.title'       => 'Recover account',
    'WORDING_RECOVER.description' => 'Reset your password.',

    'WORDING_SETTINGS.title'      => 'Settings',
    'WORDING_SETTINGS.description'=> 'Manage your account settings.',

    'WORDING_USER_HOME.title'     => 'Your home',
    'WORDING_USER_HOME.description'=> 'Your personal home page.',

    'WORDING_LOGOUT.title'         => 'Logout',
    'WORDING_LOGOUT.description'   => 'Sign out of your account.',

    'WORDING_USER.title'          => 'User Area',
    'WORDING_USER.description'    => 'Log in or create your account.',

    // -------------------------------------------------------------------------
    // Shared field labels
    // -------------------------------------------------------------------------
    'user.field.username'        => 'Username',
    'user.field.password'        => 'Password',
    'user.field.old_password'    => 'Current password',
    'user.field.repeat'          => 'Repeat password',
    'user.field.mailbox'         => 'Login email',
    'user.field.mailbox_hint'    => 'Local part only (e.g. alice — without @domain)',
    'user.field.email'           => 'Recovery email',
    'user.field.display_name'    => 'Display name',
    'user.field.birth_date'      => 'Date of birth',
    'user.field.invite_code'     => 'Invite code',
    'user.field.invite_code_hint'=> 'Enter the invite code you were given.',
    'user.field.invite_code_optional_hint' => 'Optional: the code of whoever invited you.',

    // -------------------------------------------------------------------------
    // Captcha
    // -------------------------------------------------------------------------
    'user.captcha.label'         => 'Enter the captcha text',

    // -------------------------------------------------------------------------
    // Login
    // -------------------------------------------------------------------------
    'user.login.heading'         => 'User Area',
    'user.login.submit'          => 'Log in',
    'user.login.remember_me'     => 'Remember me',
    'user.login.lost_password'   => 'Forgot password?',
    'user.login.need_account'    => 'Need an account?',
    'user.login.register'        => 'Register',

    // -------------------------------------------------------------------------
    // Bans (Admin > Banlist): what a refused visitor reads
    // -------------------------------------------------------------------------
    'ban.notice.until'          => 'You are banned until {end}.',
    'ban.notice.permanent'      => 'You are banned permanently.',
    'ban.notice.reason'         => 'Reason: {reason}',
    'ban.route.failed_login'    => 'too many failed logins.',
    'ban.route.bad_comment'     => 'repeated spam or flooding in the comments.',

    // -------------------------------------------------------------------------
    // Register
    // -------------------------------------------------------------------------
    'user.register.heading'      => 'Register',
    'user.register.description'  => 'Create a new account.',
    'user.register.submit'       => 'Register',
    'user.register.back_to_login'=> 'Back to login',
    'user.register.closed'       => 'Registrations are currently closed.',

    // -------------------------------------------------------------------------
    // Recover
    // -------------------------------------------------------------------------
    'user.recover.heading'       => 'Recover account',
    'user.recover.description'   => 'Enter your username or recovery email and we will send you a reset link.',
    'user.recover.identifier'    => 'Username or email',
    'user.recover.submit'        => 'Send reset link',
    'user.recover.back_to_login' => 'Back to login',
    'user.recover.unavailable'   => 'Password recovery is not available.',
    'user.recover.reset_heading'     => 'Set a new password',
    'user.recover.reset_description' => 'Choose a new password for your account. After saving, sign in with your new password.',
    'user.recover.reset_new'         => 'New password',
    'user.recover.reset_repeat'      => 'Repeat new password',
    'user.recover.reset_submit'      => 'Set new password',
    'user.recover.reset_done'        => 'Your password has been updated. Please sign in with your new password.',
    'user.recover.reset_expired'     => 'The recovery link has expired. Please request a new one.',

    // -------------------------------------------------------------------------
    // User home
    // -------------------------------------------------------------------------
    'user.home.heading'          => 'Welcome',
    'user.home.body'             => 'You are logged in.',
    'user.home.profile_heading'  => 'Profile',
    'user.home.profile_text'     => 'View your public profile.',
    'user.home.settings_heading' => 'Settings',
    'user.home.settings_text'    => 'Manage your account.',
    'user.home.logout'           => 'Sign out',
    'user.home.profile_heading.desc'  => 'View and edit your public profile.',
    'user.home.settings_heading.desc' => 'Change your password, avatar, and preferences.',
    'user.home.mail_apps_heading' => 'Apps',
    'user.home.mail_apps_heading.desc' => 'The apps you let use your account — mail apps, "Sign in with" this site — and the ones you made.',
    'user.home.logout.desc'           => 'End your current session.',

    // -------------------------------------------------------------------------
    // Settings
    // -------------------------------------------------------------------------
    'user.settings.heading'           => 'Account settings',
    'user.settings.current_value'     => 'Current',
    'user.settings.submit'            => 'Save',
    'user.settings.avatar'            => 'Avatar',
    'user.settings.avatar_file'             => 'Image',
    'user.settings.set_avatar'        => 'Upload avatar',
    'user.settings.remove_avatar'     => 'Remove avatar',
    'user.settings.max_size'          => 'Maximum size',
    'user.settings.display_name'      => 'Display name',
    'user.settings.new_display_name'  => 'New display name',
    'user.settings.recovery_email'    => 'Recovery email',
    'user.settings.new_email'         => 'New recovery email',
    'user.settings.username'          => 'Username',
    'user.settings.new_username'      => 'New username',
    'user.settings.password'          => 'Change password',

    // -------------------------------------------------------------------------
    // Accounts without a password (they sign in with a key)
    // -------------------------------------------------------------------------
    'user.key_only.note' => 'Your account has no password: you sign in with your key. A password is also what opens your mailbox, in the webmail and in mail apps.',
    'user.key_only.set_heading' => 'Set a password',
    'user.key_only.set_hint' => 'To confirm it is you, sign this challenge with your current key and paste the proof below.',
    'user.key_only.needs_password' => 'Your account has no password yet. Set one (under Password) to replace or remove your key, or to delete the account.',
    'user.key_only.saved' => 'Password set. It also opens your mailbox.',
    'user.settings.verify_email'      => 'Verify email',
    'user.settings.verify_desc'       => 'Your recovery email is not yet verified. Send a verification link.',
    'user.settings.delete'            => 'Delete account',
    'user.settings.delete_confirm'    => 'This action is irreversible. Enter your password to confirm.',


    // -------------------------------------------------------------------------
    // Success / info messages
    // -------------------------------------------------------------------------
    'user.register.success'            => 'Registration successful! You can now log in.',
    'user.register.success_verify' => 'Registration successful! You can now log in. We sent a link to your email address to verify it.',
    'user.register.success_verify_first' => 'Registration successful! Open the link we sent to your email address to verify it, then log in.',
    'user.register.unsent' => 'Your account was created and you can log in, but the verification email could not be sent. You can ask for a new link from your settings.',
    'user.register.unsent_locked' => 'Your account was created, but the verification email could not be sent, and this site only lets verified accounts log in. Please contact the site\'s administrator to verify it.',
    'user.register.terms_label'        => 'I accept the Terms and Conditions',
    'user.register.data_usage_label'   => 'I accept the Data Usage Policy',
    'user.register.terms_required'     => 'You must accept the Terms and Conditions to register.',
    'user.register.data_usage_required'=> 'You must accept the Data Usage Policy to register.',
    'user.register.invite_required'    => 'An invite code is required to register.',
    'user.register.invite_invalid'     => 'That invite code is invalid, expired or already used.',
    'user.recover.sent'     => 'If an account with that username or email exists, a reset link has been sent.',

    // -------------------------------------------------------------------------
    // Profile page
    // -------------------------------------------------------------------------
    'user.profile.heading'      => 'Profile',
    'user.profile.not_found'    => 'User not found.',
    'user.profile.joined'       => 'Member since',
    'user.profile.group'        => 'Role',
    'user.profile.verified'     => 'Verified',
    'user.profile.settings_link'=> 'Edit your settings',

    // -------------------------------------------------------------------------
    // User group labels
    // -------------------------------------------------------------------------
    'user.group.admin'  => 'Administrator',
    'user.group.mod'    => 'Moderator',
    'user.group.user'   => 'Member',
    'user.group.guest'  => 'Guest',

    // -------------------------------------------------------------------------
    // Page meta
    // -------------------------------------------------------------------------
    'WORDING_PROFILE.title'        => 'Profile',
    'WORDING_PROFILE.description'  => 'View a user profile.',


    // ---- Theme picker -----------------------------------------------
    'user.settings.theme'                  => 'Theme',
    'user.settings.theme_desc'             => 'Choose how the site looks for you. "Default" means use the site\'s global theme.',
    'user.settings.theme_default'          => 'Default (use site-wide theme)',
    'user.settings.theme_saved'            => 'Theme preference saved.',

    // ---- API keys --------------------------------------------------
    'user.settings.api_keys'                => 'API Keys',
    'user.settings.api_keys_desc'           => 'Use API keys to access this site programmatically. Each key acts as your account — keep it secret. A key shown here ONCE on creation cannot be recovered, only revoked.',
    'user.settings.api_keys_label'          => 'Label',
    'user.settings.api_keys_created'        => 'Created',
    'user.settings.api_keys_last_used'      => 'Last used',
    'user.settings.api_keys_expires'        => 'Expires',
    'user.settings.api_keys_status'         => 'Status',
    'user.settings.api_keys_actions'        => 'Actions',
    'user.settings.api_keys_active'         => 'Active',
    'user.settings.api_keys_revoked'        => 'Revoked',
    'user.settings.api_keys_revoke'         => 'Revoke',
    'user.settings.api_keys_create'         => 'Create new key',
    'user.settings.api_keys_new_label_ph'   => 'e.g. "My CLI tool"',
    'user.settings.api_keys_none'           => 'You have no API keys yet.',
    'user.settings.api_keys_save_now'       => 'Save this key now',
    'user.settings.api_keys_save_warn'      => 'This is the only time it will be shown. If you lose it, revoke this entry and create a new one.',
    'user.settings.api_keys_no_permission'  => 'You do not have permission to create API keys. Ask an administrator if you need API access.',

    // -------------------------------------------------------------------------
    // Second factor: the code asked at login (login_code page)
    // -------------------------------------------------------------------------
    'login_code.heading'  => 'Two-factor verification',
    'login_code.intro'    => 'Enter the 6-digit code from your authenticator app to finish signing in.',
    'login_code.code'     => 'Authentication code',
    'login_code.hint'     => 'Lost your device? Enter one of your one-time recovery codes instead.',
    'login_code.verify'   => 'Verify',
    'login_code.bad_code' => 'That code was not valid. Please try again.',
    'login_code.locked'   => 'Too many incorrect codes. For your security, sign in again later.',

    // -------------------------------------------------------------------------
    // Second factor: the two-factor setting (two_factor page)
    // -------------------------------------------------------------------------
    'two_factor.heading'          => 'Two-factor authentication',
    'two_factor.intro'            => 'Add a time-based one-time code (TOTP) from an authenticator app as a second factor on login.',
    'two_factor.status_on'        => 'Two-factor authentication is ON.',
    'two_factor.status_off'       => 'Two-factor authentication is off.',
    'two_factor.confirm_password' => 'Confirm with your account password',
    'two_factor.wrong_password'   => 'That password was incorrect.',
    'two_factor.begin'            => 'Set up two-factor',
    'two_factor.confirm'          => 'Confirm and enable',
    'two_factor.cancel'           => 'Cancel setup',
    'two_factor.disable'          => 'Turn off two-factor',
    'two_factor.setup_intro'      => 'Add this secret to your authenticator app (Aegis, FreeOTP, Google Authenticator, …), then enter a current code below to confirm.',
    'two_factor.secret_label'     => 'Secret key',
    'two_factor.uri_label'        => 'Or import this otpauth URI:',
    'two_factor.confirm_label'    => 'Enter a code to confirm',
    'two_factor.disable_label'    => 'Enter a current or recovery code to turn it off',
    'two_factor.recovery_heading' => 'Your recovery codes',
    'two_factor.recovery_intro'   => 'Save these somewhere safe now — they are shown only once. Each code works a single time if you lose your authenticator.',
    'two_factor.enabled'          => 'Two-factor authentication enabled.',
    'two_factor.disabled'         => 'Two-factor authentication disabled.',
    'two_factor.bad_code'         => 'That code was not valid. Please try again.',
    // ── Trust levels ─────────────────────────────────────────────────────────
    'user.trust.level_0'      => 'New',
    'user.trust.level_1'      => 'Basic',
    'user.trust.level_2'      => 'Trusted',
    'user.trust.level_3'      => 'Regular',
    'user.profile.trust'      => 'Trust level',
    'user.profile.report'     => 'Report this profile',

    // ── Reports ──────────────────────────────────────────────────────────────
    'report.heading'          => 'Report',
    'report.intro'            => 'Tell the moderators what is wrong. They see your username, the reason and your note; the person you report does not.',
    'report.target'           => 'You are reporting:',
    'report.reason'           => 'Reason',
    'report.reason.spam'      => 'Spam or advertising',
    'report.reason.abuse'     => 'Abuse or harassment',
    'report.reason.illegal'   => 'Illegal content',
    'report.reason.other'     => 'Something else',
    'report.note'             => 'Note (optional)',
    'report.note_hint'        => 'Anything that helps the moderators decide, up to 500 characters.',
    'report.send'             => 'Send report',
    'report.back'             => 'Go back',
    'report.nothing'          => 'There is nothing here to report: it may have been removed.',
    'report.type.comment'     => 'a comment',
    'report.type.user'        => 'a profile',
    'report.type.result'      => 'a search result',
    'report.sent'             => 'Thank you. The moderators will look at it.',
    'report.error.csrf'       => 'Your session expired. Please try again.',
    'report.error.bad_target' => 'There is nothing to report there: it may have been removed.',
    'report.error.bad_reason' => 'Choose a reason.',
    'report.error.own'        => 'You cannot report your own comment or profile.',
    'report.error.duplicate'  => 'You already reported this. The moderators have it.',
    'report.error.too_many'   => 'You have sent as many reports as one member can in a day. Try again tomorrow.',
    'report.error.error'      => 'The report could not be sent. Please try again later.',

    // ── Admin → Reports ──────────────────────────────────────────────────────
    'report.admin.heading'    => 'Reports',
    'report.admin.intro'      => 'Everything members reported, one row per comment, profile or result. A decision covers every report on it. An upheld report lowers its owner\'s trust level for a while.',
    'report.admin.tab_open'      => 'Open',
    'report.admin.tab_upheld'    => 'Upheld',
    'report.admin.tab_dismissed' => 'Dismissed',
    'report.admin.none'       => 'Nothing here.',
    'report.admin.what'       => 'What',
    'report.admin.owner'      => 'Owner:',
    'report.admin.trust'      => 'trust level',
    'report.admin.reports'    => 'reports:',
    'report.admin.reasons'    => 'reasons:',
    'report.admin.reporters'  => 'Reported by:',
    'report.admin.when'       => 'Reported',
    'report.admin.resolved'   => 'decided',
    'report.admin.open_page'  => 'Open the page',
    'report.admin.edit_user'  => 'Edit the account',
    'report.admin.tree'       => 'Invitation tree',
    'report.admin.dismiss'    => 'Dismiss',
    'report.admin.uphold'     => 'Uphold',
    'report.admin.hide'       => 'Uphold and hide',
    'report.admin.delete'     => 'Uphold and delete',
    'report.admin.ban'        => 'Uphold and ban the owner',
    'report.admin.ban_reason_label' => 'Ban reason',
    'report.admin.ban_reason' => 'Banned after a report',
    'report.admin.dismissed'  => 'Reports dismissed.',
    'report.admin.upheld'     => 'Reports upheld.',
    'report.admin.hidden'     => 'Comment hidden; reports upheld.',
    'report.admin.deleted'    => 'Comment deleted; reports upheld.',
    'report.admin.banned'     => 'Owner banned; reports upheld.',
    'report.admin.cannot_ban' => 'That account cannot be banned from here (an admin, a moderator, yourself, or gone).',
    'report.admin.action_failed' => 'That did not work. Nothing was changed.',
    'report.admin.deleted_account' => '(deleted account)',
    'user.settings.export' => 'Your data',
    'user.settings.export_hint' => 'Download everything the site holds that you wrote or that describes your account, as one JSON file: your account details, comments, blog posts, chat messages and board posts. Passwords, keys and tokens are never included.',
    'user.settings.export_go' => 'Download my data',
    'user.notifications.heading' => 'Notifications',
    'user.notifications.intro' => 'Replies to your comments, comments that mention you, and sign-ups with your invite codes. Opening this page marks them read.',
    'user.notifications.none' => 'Nothing yet.',
    'user.notifications.new' => 'new',
    'user.notifications.open' => 'Open',
    'user.notifications.someone' => 'Someone',
    'user.notifications.reply' => '{who} replied to your comment',
    'user.notifications.mention' => '{who} mentioned you',
    'user.notifications.invite' => '{who} signed up with your invite code',
];
