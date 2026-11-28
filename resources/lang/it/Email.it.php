<?php
declare(strict_types=1);

/**
 * Le email inviate dal sito: oggetto e testo, con segnaposto {{var}}
 * ({{username}}, {{site_name}}). I template in resources/template/email/ si
 * limitano a impaginarli (una parte HTML e una di testo semplice), così il
 * messaggio è nella lingua del visitatore e si modifica qui, come ogni testo.
 */
return [
    'email.verify_account.subject'   => 'Verifica il tuo account su {{site_name}}',
    'email.verify_account.title'     => '{{site_name}}: verifica il tuo account',
    'email.verify_account.greeting'  => 'Benvenuto su {{site_name}}, {{username}}.',
    'email.verify_account.intro'     => 'Grazie per esserti registrato.',
    'email.verify_account.action'    => 'Per completare la configurazione dell\'account, apri questo link:',
    'email.verify_account.button'    => 'Verifica il mio account',
    'email.verify_account.paste'     => 'Oppure incolla questo indirizzo nel browser:',
    'email.verify_account.ignore'    => 'Se non hai creato un account su {{site_name}}, puoi ignorare questo messaggio.',

    'email.password_reset.subject'   => 'Reimposta la tua password su {{site_name}}',
    'email.password_reset.title'     => '{{site_name}}: reimposta la password',
    'email.password_reset.greeting'  => 'Reimpostazione della password per {{username}}.',
    'email.password_reset.intro'     => 'Tu, o qualcuno che usa il tuo indirizzo, hai chiesto di reimpostare la password del tuo account su {{site_name}}.',
    'email.password_reset.action'    => 'Per scegliere una nuova password, apri questo link:',
    'email.password_reset.button'    => 'Reimposta la mia password',
    'email.password_reset.paste'     => 'Oppure incolla questo indirizzo nel browser:',
    'email.password_reset.ignore'    => 'Se non l\'hai chiesto tu, puoi ignorare questo messaggio: la password resta invariata e il link scade da solo.',
];
