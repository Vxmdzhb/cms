<?php
declare(strict_types=1);

return [
    'ZkpService' => [
        // Opt-in. Run migrations and use libsodium >= 1.0.18 before enabling.
        'enabled' => false,
        // Exact canonical origins, e.g. https://example.org and your v3 onion.
        // No trailing slash; never populate this dynamically from Host headers.
        'origins' => [],
        'challenge_ttl' => 300,
        // An optional "How do I get a key?" link under the key form: a page on
        // your site (a wiki page, say). Empty hides the link; the sign-up and
        // settings pages show the key-generation command either way.
        'help_url' => '',
    ],
    'UserService' => [
        'token_expiration_time' => 21600,
        'allow_register' => true,
        'allow_login_non_verified_users' => true,
        // Every account gets a mailbox (sign-up creates it; the key's name is
        // older than the setting's meaning). The recovery email address is
        // require_recovery_email below.
        'require_email' => true,
        // The account's mailbox is its username, so sign-up asks for neither a
        // mailbox nor anything else beyond username and password, and the
        // webmail opens that mailbox. Turn off to let people choose a mailbox
        // name.
        'mailbox_is_username' => true,
        'require_recovery_email' => false,
        // Verification email policy:
        //   true  → after registration, a verification email is sent. User
        //           starts with verified=0 and clicks the link to verify.
        //   false → no email is sent. User starts with verified=1 (auto-verified).
        //           Use this for closed-beta / invite-only sites where email
        //           verification adds friction without adding value.
        // Independent of require_email: if require_email=false and a user
        // registers without one, no email is sent regardless of this flag.
        'send_verification_email' => true,
        // Password recovery emails:
        //   true  → a recovery request sends an email with a reset link.
        //   false → the request appears to succeed but no email is sent, and an
        //           admin handles it (for sites that do recovery some other way).
        'send_password_reset_email' => true,
        // Off: a member is shown by username until they set a display name.
        'require_display_name' => false,
        'require_birth_date' => false,
        'case_sensitive_usernames' => false,
        'minimum_age' => 0,
        'maximum_age' => 0,
        // Login captcha policy. 0 = always, 1 = never, 2 = after N failures.
        //
        // Ships as 0 (always). Mode 2 counts failures in the visitor's OWN
        // session, which the visitor can reset by dropping a cookie, so a
        // scripted login attack arrives with a fail count of 0 every time and
        // the captcha never renders. AstrX has no IP to rate-limit (Tor) and no
        // JavaScript, so there is no second brake to fall back on;
        // UserService::shouldShowLoginCaptcha() therefore treats 2 as 0. Set 1
        // to turn the login captcha off deliberately.
        'login_captcha_type' => 0,
        'login_captcha_attempts' => 3,
        // Brute-force lockout (fix M4): after this many consecutive failed
        // logins the account is temporarily locked for `login_lockout_cooldown`
        // seconds. Set the threshold to 0 to disable the feature entirely.
        'login_lockout_threshold' => 10,
        'login_lockout_cooldown' => 900,
        'register_captcha_type' => 0,
        'recover_captcha_type' => 0,
        'remember_me_time' => 2592000,
        'username_regex' => [
            1 => [
                // 64, not 634: the `username` column is VARCHAR(64), so the old
                // upper bound accepted 570 characters the database then
                // truncated (strict mode: rejected outright).
                'regex' => '/^[a-zA-Z0-9]{1,64}$/',
                'enabled' => true,
                'checking_for' => false,
                'message' => 'Username must be 1-64 alphanumeric characters.',
            ],
        ],
        // Extra password rules, applied after the built-in floor.
        //
        // The floor is UserService::MIN_PASSWORD_LENGTH / MAX_PASSWORD_LENGTH and
        // can't be configured, so emptying this list is safe.
        //
        // Rules here can only add restrictions. No composition rules by default
        // (NIST SP 800-63B: length beats "must contain a symbol"). The one below
        // rejects passphrases made only of whitespace.
        //   checking_for = the match result that fails the rule.
        'password_regex' => [
            1 => [
                // Fails when the password is nothing but whitespace.
                'regex'        => '/^\s*$/',
                'enabled'      => true,
                'checking_for' => true,
                // Empty: the rendered text then comes from the TRANSLATED
                // astrx.user/invalid_password catalog entry rather than from a
                // hardcoded English string in a config file.
                'message'      => '',
            ],
        ],
    ],
    // ── Registration legal agreements ───────────────────────────────────────
    // enabled = true: checkbox is shown AND required.
    // enabled = false: checkbox is NOT shown (field is ignored on submission).
    // url: if non-empty, the label becomes a link to this URL.
    'RegisterConsent' => [
        'require_terms'      => false,
        'terms_url'          => '',
        'require_data_usage' => false,
        'data_usage_url'     => '',
    ],
    // ── Invite-only registration ────────────────────────────────────────────
    // require_invite = true: the register form shows an "Invite code" field and
    // registration is refused (no account created) unless a valid, unused,
    // admin-issued invite code is supplied. Codes are minted from the admin
    // "Invitations" page and are single-use. Read via getConfigBool('Invite', …)
    // by InviteService::requireInvite(); a getConfig-read section (like
    // RegisterConsent above) so it needs no #[InjectConfig] setter.
    'Invite' => [
        'require_invite' => false,
        // Members' invites (Admin → Invitations, Settings). Off by default.
        // When on, every member has an "Invitations" page in their user menu.
        'users_can_invite' => false,
        // How old an account must be before it can invite, in days; 0 = at once.
        'user_invite_min_age_days' => 7,
        // How many codes a member can hold, used or not; 0 = no limit.
        'user_invite_limit' => 5,
        // The wait between two codes of one member, in hours; 0 = none.
        'user_invite_cooldown_hours' => 24,
        // While sign-up is open, the form still takes a code (optional) and
        // records who invited whom.
        'optional_invite' => true,
        // Days a code stays valid, admins' and members'; 0 = until used.
        'invite_expiry_days' => 0,
        'user_invite_expiry_days' => 14,
        // The trust level (Trust below) a member needs to invite; 0 = any.
        'user_invite_min_trust' => 1,
    ],

    // ── Trust levels ────────────────────────────────────────────────────────
    // A new account starts at level 0 and rises with age and comments;
    // reports the moderators upheld take levels off (TrustService). Admins
    // and moderators are always 3; Admin → Users can fix an account's level.
    'Trust' => [
        'l1_days'     => 1,    // level 1 "Basic": this many days old
        'l2_days'     => 14,   // level 2 "Trusted": this old, and…
        'l2_comments' => 3,    // …this many visible comments
        'l3_days'     => 60,   // level 3 "Regular": this old, and…
        'l3_comments' => 20,   // …this many visible comments
        // Upheld reports count against an account for this many days.
        'report_window_days' => 90,
        // The level needed to post links in comments; guests count as 0.
        // 0 lets everyone post links.
        'link_level' => 1,
        // Comments a level-0 account may post in an hour; 0 = no limit.
        'new_comments_per_hour' => 5,
    ],

    // ── Reports (Admin → Reports) ───────────────────────────────────────────
    'Report' => [
        // Reports one member may file in a day; 0 = no limit.
        'daily_limit' => 20,
    ],

    'AvatarService' => [
        'avatar_dir' => '/app/resources/avatar',
        'avatar_file_size' => 1048576,
        'use_identicons' => true,
    ],
];
