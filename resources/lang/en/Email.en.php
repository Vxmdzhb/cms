<?php
declare(strict_types=1);

/**
 * The emails the site sends: subject and body text, with {{var}} placeholders
 * ({{username}}, {{site_name}}). The templates in resources/template/email/
 * only lay these out (an HTML part and a plain-text part), so a message reads
 * in the visitor's language and is edited here, like any other text.
 */
return [
    'email.verify_account.subject'   => 'Verify your {{site_name}} account',
    'email.verify_account.title'     => '{{site_name}}: verify your account',
    'email.verify_account.greeting'  => 'Welcome to {{site_name}}, {{username}}.',
    'email.verify_account.intro'     => 'Thanks for registering.',
    'email.verify_account.action'    => 'To finish setting up your account, open this link:',
    'email.verify_account.button'    => 'Verify my account',
    'email.verify_account.paste'     => 'Or paste this address into your browser:',
    'email.verify_account.ignore'    => 'If you did not create an account at {{site_name}}, you can ignore this message.',

    'email.password_reset.subject'   => 'Reset your {{site_name}} password',
    'email.password_reset.title'     => '{{site_name}}: reset your password',
    'email.password_reset.greeting'  => 'Password reset for {{username}}.',
    'email.password_reset.intro'     => 'You, or someone using your address, asked to reset the password of your {{site_name}} account.',
    'email.password_reset.action'    => 'To choose a new password, open this link:',
    'email.password_reset.button'    => 'Reset my password',
    'email.password_reset.paste'     => 'Or paste this address into your browser:',
    'email.password_reset.ignore'    => 'If you did not ask for this, you can ignore this message: your password stays as it is, and the link expires on its own.',
];
