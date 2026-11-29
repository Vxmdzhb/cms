<?php
declare(strict_types=1);

/**
 * Invite module (invite-only registration) — en locale.
 * Loaded via load('Invite') by AdminInvitesController.
 * Keys mirror the it counterpart 1:1.
 */
return [
    // ── Admin: generate / list / revoke invites ──────────────────────────────
    'invite.admin.heading'       => 'Invitations',
    'invite.admin.intro'         => 'Mint one-time invite codes for invite-only registration. Each code works for a single sign-up and cannot be reused. Give a code to the person you want to invite; revoke any code that has not been used yet.',
    'invite.admin.generate'      => 'Generate invites',
    'invite.admin.count'         => 'How many',
    'invite.admin.count_hint'    => 'Between 1 and 50 codes per batch.',
    'invite.admin.note'          => 'Note',
    'invite.admin.note_hint'     => 'Optional — a reminder of who this batch is for.',
    'invite.admin.create'        => 'Generate',
    'invite.admin.existing'      => 'Existing invites',
    'invite.admin.none'          => 'No invites yet.',
    'invite.admin.code'          => 'Code',
    'invite.admin.status'        => 'Status',
    'invite.admin.created_at'    => 'Created',
    'invite.admin.created'       => 'Invite codes generated.',
    'invite.admin.create_failed' => 'Could not generate the invite codes.',
    'invite.admin.revoke'        => 'Revoke',
    'invite.admin.revoked'       => 'Invite revoked.',
    'invite.admin.revoke_failed' => 'Could not revoke that invite — it may already have been used.',
    'invite.admin.created_by'    => 'Made by',
    'invite.admin.used_by'       => 'Used by',

    // ── Admin: settings ──────────────────────────────────────────────────────
    'invite.settings.heading'          => 'Settings',
    'invite.settings.require_invite'   => 'Sign-up needs an invite code',
    'invite.settings.users_can_invite' => 'Members can make invite codes (in their user menu, "Invitations"). The sign-up form asks for a code, and so records who invited whom, only while sign-up needs one.',
    'invite.settings.min_age_days'     => 'Account age before a member can invite, in days',
    'invite.settings.min_age_hint'     => '0: as soon as the account exists.',
    'invite.settings.limit'            => 'Codes a member can hold',
    'invite.settings.limit_hint'       => 'Used or not; revoking an unused code frees its place. 0: no limit.',
    'invite.settings.cooldown_hours'   => 'Wait between two codes, in hours',
    'invite.settings.cooldown_hint'    => '0: no wait.',
    'invite.settings.save'             => 'Save settings',
    'invite.settings.saved'            => 'Invitation settings saved.',
    'invite.settings.save_failed'      => 'Could not save the invitation settings.',
    'invite.settings.bad_number'       => 'Nothing was saved: the age, the number of codes and the wait must be whole numbers, 0 or more.',

    // ── Admin: the invitation tree ───────────────────────────────────────────
    'invite.tree.heading'      => 'Who invited whom',
    'invite.tree.intro'        => 'Every account that signed up with a code hangs under the account that made the code. The tree starts at the accounts nobody invited. Click a name to start the tree there, with the chain of inviters above it.',
    'invite.tree.find'         => 'Username',
    'invite.tree.go'           => 'Show',
    'invite.tree.all'          => 'Whole tree',
    'invite.tree.chain'        => 'Invited through:',
    'invite.tree.edit'         => 'Edit this account',
    'invite.tree.empty'        => 'Nobody has signed up with an invite code yet.',
    'invite.tree.more'         => '(show more)',
    'invite.tree.truncated'    => 'The tree is too large to show at once. Click a name to see its part.',
    'invite.tree.no_such_user' => 'There is no account with that username.',
    'invite.tree.not_in_tree'  => 'That account did not invite anyone and was not invited with a code.',

    // ── Members' invitations ─────────────────────────────────────────────────
    'invite.user.heading'          => 'Invitations',
    'invite.user.intro'            => 'Make an invite code and give it to someone you want on the site. Each code works for one sign-up. You can see who used your codes, and revoke one nobody has used yet.',
    'invite.user.rules'            => 'This site\'s rules: {rules}.',
    'invite.user.rules_none'       => 'This site sets no limit on invite codes.',
    'invite.user.rule_limit'       => 'you can hold up to {count} code(s), used or not',
    'invite.user.rule_age'         => 'your account must be at least {count} day(s) old',
    'invite.user.rule_cooldown'    => 'you wait {count} hour(s) between two codes',
    'invite.user.can_remaining'    => 'You can make {count} more code(s).',
    'invite.user.can_unlimited'    => 'You can make a code.',
    'invite.user.wait_age'         => 'Your account is too new to invite anyone. You can from {when}.',
    'invite.user.wait_cooldown'    => 'You made a code recently. You can make the next from {when}.',
    'invite.user.at_limit'         => 'You hold as many codes as this site allows. Revoke an unused one to make another.',
    'invite.user.create'           => 'Make an invite code',
    'invite.user.note_hint'        => 'Optional — a reminder of who it is for. Only you and the admins see it.',
    'invite.user.existing'         => 'Your codes',
    'invite.user.none'             => 'You have not made any codes yet.',
    'invite.user.used_by'          => 'Used by {name}, {when}',
    'invite.user.created'          => 'Invite code made. Copy it from the list below.',
    'invite.user.refused_off'      => 'Members cannot make invite codes on this site.',
    'invite.user.refused_too_new'  => 'Your account is too new to invite anyone yet.',
    'invite.user.refused_limit'    => 'You hold as many codes as this site allows.',
    'invite.user.refused_cooldown' => 'You made a code recently. Wait a little before the next.',
    'invite.deleted_account'       => '(deleted account)',

    // ── Status labels ────────────────────────────────────────────────────────
    'invite.status.available'    => 'Available',
    'invite.status.used'         => 'Used',
];
