<?php
declare(strict_types=1);

/**
 * Traduzioni per la sezione utente — localizzazione italiana.
 *
 * Le chiavi WORDING_* (slug URL) sono in pages.it.php, caricato globalmente.
 * Le chiavi .title / .description evitano i notice MissingTranslation.
 */
return [
    'user.zkp.key_login' => 'Oppure accedi con una chiave',
    'user.zkp.key_register' => 'Oppure registrati con una chiave',
    'user.zkp.instructions' => 'Esegui questo comando con la tua chiave, incolla la richiesta, poi incolla la prova che stampa.',
    'user.zkp.keygen_register' => 'Non hai ancora una chiave? Creala prima, mettendo il nome utente con cui ti registri al posto di {placeholder}. Ti chiede una passphrase: conserva astrx.key e la passphrase, perché nessuna delle due si può recuperare.',
    'user.zkp.keygen_enroll' => 'Non hai ancora una chiave? Creala prima. Ti chiede una passphrase: conserva astrx.key e la passphrase, perché nessuna delle due si può recuperare.',
    'user.zkp.username_placeholder' => 'NOMEUTENTE',
    'user.zkp.challenge_label' => 'Richiesta',
    'user.zkp.proof_label' => 'Prova',
    'user.zkp.help' => 'Come ottengo una chiave?',
    'user.zkp.settings' => 'Chiave locale di accesso',
    'user.zkp.settings_hint' => 'Per aggiungere o sostituire una chiave, dimostra di possedere la nuova chiave e inserisci la password attuale. Anche la rimozione richiede una password valida. La modifica termina tutte le sessioni. Per un account con sola chiave, conserva una copia; se il recupero via email è configurato, recupera una password prima di sostituire una chiave persa.',
    'user.zkp.current_password' => 'Password attuale dell’account',
    'user.zkp.save' => 'Salva la chiave ed esci',
    'user.settings.saved' => 'Salvato.',
    'user.zkp.saved' => 'Chiave salvata. Tutte le sessioni sono state chiuse: accedi di nuovo con la chiave o con la password.',
    'user.zkp.removed' => 'Chiave rimossa. Tutte le sessioni sono state chiuse: accedi di nuovo con la password.',
    'user.zkp.revoke' => 'Rimuovi la chiave ed esci',
    // -------------------------------------------------------------------------
    // Meta pagina — titolo e descrizione
    // -------------------------------------------------------------------------
    'WORDING_LOGIN.title'          => 'Accedi',
    'WORDING_LOGIN.description'    => 'Accedi al tuo account.',

    'WORDING_REGISTER.title'       => 'Registrati',
    'WORDING_REGISTER.description' => 'Crea un nuovo account.',

    'WORDING_RECOVER.title'        => 'Recupero account',
    'WORDING_RECOVER.description'  => 'Reimposta la tua password.',

    'WORDING_SETTINGS.title'       => 'Impostazioni',
    'WORDING_SETTINGS.description' => 'Gestisci le impostazioni del tuo account.',

    'WORDING_USER_HOME.title'      => 'La tua home',
    'WORDING_USER_HOME.description'=> 'La tua pagina personale.',

    'WORDING_LOGOUT.title'         => 'Esci',
    'WORDING_LOGOUT.description'   => 'Disconnettiti dal tuo account.',

    'WORDING_USER.title'           => 'Area utente',
    'WORDING_USER.description'     => 'Accedi o crea il tuo account.',

    // -------------------------------------------------------------------------
    // Etichette campi comuni
    // -------------------------------------------------------------------------
    'user.field.username'        => 'Nome utente',
    'user.field.password'        => 'Password',
    'user.field.old_password'    => 'Password attuale',
    'user.field.repeat'          => 'Ripeti password',
    'user.field.mailbox'         => 'Email di accesso',
    'user.field.mailbox_hint'    => 'Solo la parte locale (es. alice — senza @dominio)',
    'user.field.email'           => 'Email di recupero',
    'user.field.display_name'    => 'Nome visualizzato',
    'user.field.birth_date'      => 'Data di nascita',
    'user.field.invite_code'     => 'Codice di invito',
    'user.field.invite_code_hint'=> 'Inserisci il codice di invito che hai ricevuto.',
    'user.field.invite_code_optional_hint' => 'Facoltativo: il codice di chi ti ha invitato.',

    // -------------------------------------------------------------------------
    // Captcha
    // -------------------------------------------------------------------------
    'user.captcha.label'         => 'Inserisci il testo del captcha',

    // -------------------------------------------------------------------------
    // Login
    // -------------------------------------------------------------------------
    'user.login.heading'         => 'Area utente',
    'user.login.submit'          => 'Accedi',
    'user.login.remember_me'     => 'Ricordami',
    'user.login.lost_password'   => 'Password dimenticata?',
    'user.login.need_account'    => 'Non hai un account?',
    'user.login.register'        => 'Registrati',

    // -------------------------------------------------------------------------
    // Ban (Amministrazione > Banlist): cosa legge un visitatore respinto
    // -------------------------------------------------------------------------
    'ban.notice.until'          => 'Sei bandito fino al {end}.',
    'ban.notice.permanent'      => 'Sei bandito in modo permanente.',
    'ban.notice.reason'         => 'Motivo: {reason}',
    'ban.route.failed_login'    => 'troppi accessi falliti.',
    'ban.route.bad_comment'     => 'spam o flood ripetuti nei commenti.',

    // -------------------------------------------------------------------------
    // Registrazione
    // -------------------------------------------------------------------------
    'user.register.heading'      => 'Registrazione',
    'user.register.description'  => 'Crea un nuovo account.',
    'user.register.submit'       => 'Registrati',
    'user.register.back_to_login'=> 'Torna al login',
    'user.register.closed'       => 'Le registrazioni sono attualmente chiuse.',

    // -------------------------------------------------------------------------
    // Recupero
    // -------------------------------------------------------------------------
    'user.recover.heading'       => 'Recupero account',
    'user.recover.description'   => 'Inserisci il tuo nome utente o email di recupero e ti invieremo un link.',
    'user.recover.identifier'    => 'Nome utente o email',
    'user.recover.submit'        => 'Invia link',
    'user.recover.back_to_login' => 'Torna al login',
    'user.recover.unavailable'   => 'Il recupero della password non è disponibile.',
    'user.recover.reset_heading'     => 'Imposta una nuova password',
    'user.recover.reset_description' => 'Scegli una nuova password per il tuo account. Dopo il salvataggio, accedi con la nuova password.',
    'user.recover.reset_new'         => 'Nuova password',
    'user.recover.reset_repeat'      => 'Ripeti la nuova password',
    'user.recover.reset_submit'      => 'Imposta nuova password',
    'user.recover.reset_done'        => 'La tua password è stata aggiornata. Accedi con la nuova password.',
    'user.recover.reset_expired'     => 'Il link di recupero è scaduto. Richiedine uno nuovo.',

    // -------------------------------------------------------------------------
    // Home utente
    // -------------------------------------------------------------------------
    'user.home.heading'          => 'Benvenuto',
    'user.home.body'             => 'Hai effettuato l\'accesso.',
    'user.home.profile_heading'  => 'Profilo',
    'user.home.profile_text'     => 'Visualizza il tuo profilo pubblico.',
    'user.home.settings_heading' => 'Impostazioni',
    'user.home.settings_text'    => 'Gestisci il tuo account.',
    'user.home.logout'           => 'Esci',
    'user.home.profile_heading.desc'  => 'Visualizza e modifica il tuo profilo pubblico.',
    'user.home.settings_heading.desc' => "Cambia la password, l'avatar e le preferenze.",
    'user.home.mail_apps_heading' => 'App',
    'user.home.mail_apps_heading.desc' => 'Le app a cui permetti di usare il tuo account — programmi di posta, "Accedi con" questo sito — e quelle che hai fatto.',
    'user.home.logout.desc'           => 'Termina la sessione corrente.',

    // -------------------------------------------------------------------------
    // Impostazioni
    // -------------------------------------------------------------------------
    'user.settings.heading'           => 'Impostazioni account',
    'user.settings.current_value'     => 'Attuale',
    'user.settings.submit'            => 'Salva',
    'user.settings.avatar'            => 'Avatar',
    'user.settings.avatar_file'             => 'Immagine',
    'user.settings.set_avatar'        => 'Carica avatar',
    'user.settings.remove_avatar'     => 'Rimuovi avatar',
    'user.settings.max_size'          => 'Dimensione massima',
    'user.settings.display_name'      => 'Nome visualizzato',
    'user.settings.new_display_name'  => 'Nuovo nome visualizzato',
    'user.settings.recovery_email'    => 'Email di recupero',
    'user.settings.new_email'         => 'Nuova email di recupero',
    'user.settings.username'          => 'Nome utente',
    'user.settings.new_username'      => 'Nuovo nome utente',
    'user.settings.password'          => 'Cambia password',

    // -------------------------------------------------------------------------
    // Account senza password (accedono con la chiave)
    // -------------------------------------------------------------------------
    'user.key_only.note' => 'Il tuo account non ha una password: accedi con la tua chiave. La password serve anche ad aprire la casella di posta, nella webmail e nei programmi di posta.',
    'user.key_only.set_heading' => 'Imposta una password',
    'user.key_only.set_hint' => 'Per confermare che sei tu, firma questa sfida con la tua chiave attuale e incolla qui sotto la prova.',
    'user.key_only.needs_password' => 'Il tuo account non ha ancora una password. Impostane una (sotto Password) per sostituire o rimuovere la chiave, o per eliminare l\'account.',
    'user.key_only.saved' => 'Password impostata. Apre anche la tua casella di posta.',
    'user.settings.verify_email'      => 'Verifica email',
    'user.settings.verify_desc'       => 'La tua email di recupero non è ancora verificata. Invia un link di verifica.',
    'user.settings.delete'            => 'Elimina account',
    'user.settings.delete_confirm'    => 'Questa azione è irreversibile. Inserisci la tua password per confermare.',


    // -------------------------------------------------------------------------
    // Messaggi di successo / info
    // -------------------------------------------------------------------------
    'user.register.terms_label'        => 'Accetto i Termini e Condizioni',
    'user.register.data_usage_label'   => 'Accetto l\'Informativa sul Trattamento dei Dati',
    'user.register.terms_required'     => 'Devi accettare i Termini e Condizioni per registrarti.',
    'user.register.data_usage_required'=> 'Devi accettare l\'Informativa sul Trattamento dei Dati per registrarti.',
    'user.register.invite_required'    => 'È necessario un codice di invito per registrarsi.',
    'user.register.invite_invalid'     => 'Il codice di invito non è valido, è scaduto o è già stato utilizzato.',
    'user.register.success' => 'Registrazione completata! Ora puoi accedere.',
    'user.register.success_verify' => 'Registrazione completata! Ora puoi accedere. Ti abbiamo inviato un link per verificare il tuo indirizzo email.',
    'user.register.success_verify_first' => 'Registrazione completata! Apri il link che ti abbiamo inviato per verificare il tuo indirizzo email, poi accedi.',
    'user.register.unsent' => 'Il tuo account è stato creato e puoi accedere, ma non è stato possibile inviare l\'email di verifica. Puoi richiedere un nuovo link dalle impostazioni.',
    'user.register.unsent_locked' => 'Il tuo account è stato creato, ma non è stato possibile inviare l\'email di verifica e questo sito consente l\'accesso solo agli account verificati. Contatta l\'amministratore del sito per verificarlo.',
    'user.recover.sent'     => 'Se esiste un account con quel nome utente o email, ti abbiamo inviato un link.',

    // -------------------------------------------------------------------------
    // Pagina profilo
    // -------------------------------------------------------------------------
    'user.profile.heading'      => 'Profilo',
    'user.profile.not_found'    => 'Utente non trovato.',
    'user.profile.joined'       => 'Membro dal',
    'user.profile.group'        => 'Ruolo',
    'user.profile.verified'     => 'Verificato',
    'user.profile.settings_link'=> 'Modifica le tue impostazioni',

    // -------------------------------------------------------------------------
    // Etichette gruppo
    // -------------------------------------------------------------------------
    'user.group.admin'  => 'Amministratore',
    'user.group.mod'    => 'Moderatore',
    'user.group.user'   => 'Membro',
    'user.group.guest'  => 'Ospite',

    // -------------------------------------------------------------------------
    // Meta pagina
    // -------------------------------------------------------------------------
    'WORDING_PROFILE.title'        => 'Profilo',
    'WORDING_PROFILE.description'  => 'Visualizza un profilo utente.',


    // ---- Selettore tema ---------------------------------------------
    'user.settings.theme'                  => 'Tema',
    'user.settings.theme_desc'             => 'Scegli come appare il sito per te. "Predefinito" significa usa il tema globale del sito.',
    'user.settings.theme_default'          => 'Predefinito (usa il tema del sito)',
    'user.settings.theme_saved'            => 'Preferenza tema salvata.',

    // ---- Chiavi API ------------------------------------------------
    'user.settings.api_keys'                => 'Chiavi API',
    'user.settings.api_keys_desc'           => 'Usa le chiavi API per accedere al sito in modo programmatico. Ogni chiave equivale al tuo account &mdash; tienila segreta. Una chiave mostrata UNA volta alla creazione non può essere recuperata, solo revocata.',
    'user.settings.api_keys_label'          => 'Etichetta',
    'user.settings.api_keys_created'        => 'Creata',
    'user.settings.api_keys_last_used'      => 'Ultimo uso',
    'user.settings.api_keys_expires'        => 'Scadenza',
    'user.settings.api_keys_status'         => 'Stato',
    'user.settings.api_keys_actions'        => 'Azioni',
    'user.settings.api_keys_active'         => 'Attiva',
    'user.settings.api_keys_revoked'        => 'Revocata',
    'user.settings.api_keys_revoke'         => 'Revoca',
    'user.settings.api_keys_create'         => 'Crea nuova chiave',
    'user.settings.api_keys_new_label_ph'   => 'es. "Mio script CLI"',
    'user.settings.api_keys_none'           => 'Non hai ancora chiavi API.',
    'user.settings.api_keys_save_now'       => 'Salva questa chiave ora',
    'user.settings.api_keys_save_warn'      => "È l'unica volta che verrà mostrata. Se la perdi, revoca questa voce e creane una nuova.",
    'user.settings.api_keys_no_permission'  => "Non hai il permesso di creare chiavi API. Chiedi a un amministratore se ti serve l'accesso API.",

    // -------------------------------------------------------------------------
    // Secondo fattore: il codice chiesto al login (pagina login_code)
    // -------------------------------------------------------------------------
    'login_code.heading'  => 'Verifica a due fattori',
    'login_code.intro'    => 'Inserisci il codice a 6 cifre della tua app di autenticazione per completare l accesso.',
    'login_code.code'     => 'Codice di autenticazione',
    'login_code.hint'     => 'Hai perso il dispositivo? Inserisci invece uno dei tuoi codici di recupero monouso.',
    'login_code.verify'   => 'Verifica',
    'login_code.bad_code' => 'Codice non valido. Riprova.',
    'login_code.locked'   => 'Troppi codici errati. Per la tua sicurezza, accedi di nuovo più tardi.',

    // -------------------------------------------------------------------------
    // Secondo fattore: l'impostazione (pagina two_factor)
    // -------------------------------------------------------------------------
    'two_factor.heading'          => 'Autenticazione a due fattori',
    'two_factor.intro'            => 'Aggiungi un codice monouso a tempo (TOTP) da un app di autenticazione come secondo fattore all accesso.',
    'two_factor.status_on'        => 'L autenticazione a due fattori è ATTIVA.',
    'two_factor.status_off'       => 'L autenticazione a due fattori è disattivata.',
    'two_factor.confirm_password' => 'Conferma con la password del tuo account',
    'two_factor.wrong_password'   => 'Password errata.',
    'two_factor.begin'            => 'Configura i due fattori',
    'two_factor.confirm'          => 'Conferma e attiva',
    'two_factor.cancel'           => 'Annulla configurazione',
    'two_factor.disable'          => 'Disattiva i due fattori',
    'two_factor.setup_intro'      => 'Aggiungi questo segreto alla tua app di autenticazione (Aegis, FreeOTP, Google Authenticator, …), poi inserisci un codice attuale qui sotto per confermare.',
    'two_factor.secret_label'     => 'Chiave segreta',
    'two_factor.uri_label'        => 'Oppure importa questo URI otpauth:',
    'two_factor.confirm_label'    => 'Inserisci un codice per confermare',
    'two_factor.disable_label'    => 'Inserisci un codice attuale o di recupero per disattivarla',
    'two_factor.recovery_heading' => 'I tuoi codici di recupero',
    'two_factor.recovery_intro'   => 'Salvali subito in un posto sicuro — sono mostrati una sola volta. Ogni codice funziona una volta sola se perdi l autenticatore.',
    'two_factor.enabled'          => 'Autenticazione a due fattori attivata.',
    'two_factor.disabled'         => 'Autenticazione a due fattori disattivata.',
    'two_factor.bad_code'         => 'Codice non valido. Riprova.',
    // ── Livelli di fiducia ───────────────────────────────────────────────────
    'user.trust.level_0'      => 'Nuovo',
    'user.trust.level_1'      => 'Base',
    'user.trust.level_2'      => 'Affidabile',
    'user.trust.level_3'      => 'Abituale',
    'user.profile.trust'      => 'Livello di fiducia',
    'user.profile.report'     => 'Segnala questo profilo',

    // ── Segnalazioni ─────────────────────────────────────────────────────────
    'report.heading'          => 'Segnala',
    'report.intro'            => 'Spiega ai moderatori cosa non va. Vedono il tuo nome utente, il motivo e la tua nota; la persona che segnali no.',
    'report.target'           => 'Stai segnalando:',
    'report.reason'           => 'Motivo',
    'report.reason.spam'      => 'Spam o pubblicità',
    'report.reason.abuse'     => 'Abuso o molestie',
    'report.reason.illegal'   => 'Contenuto illegale',
    'report.reason.other'     => 'Altro',
    'report.note'             => 'Nota (facoltativa)',
    'report.note_hint'        => 'Qualsiasi cosa aiuti i moderatori a decidere, fino a 500 caratteri.',
    'report.send'             => 'Invia segnalazione',
    'report.back'             => 'Torna indietro',
    'report.nothing'          => 'Non c\'è niente da segnalare qui: potrebbe essere stato rimosso.',
    'report.type.comment'     => 'un commento',
    'report.type.user'        => 'un profilo',
    'report.type.result'      => 'un risultato di ricerca',
    'report.sent'             => 'Grazie. I moderatori daranno un\'occhiata.',
    'report.error.csrf'       => 'La sessione è scaduta. Riprova.',
    'report.error.bad_target' => 'Non c\'è niente da segnalare lì: potrebbe essere stato rimosso.',
    'report.error.bad_reason' => 'Scegli un motivo.',
    'report.error.own'        => 'Non puoi segnalare un tuo commento o il tuo profilo.',
    'report.error.duplicate'  => 'L\'hai già segnalato. I moderatori ce l\'hanno.',
    'report.error.too_many'   => 'Hai inviato tutte le segnalazioni che un membro può inviare in un giorno. Riprova domani.',
    'report.error.error'      => 'Impossibile inviare la segnalazione. Riprova più tardi.',

    // ── Admin → Segnalazioni ─────────────────────────────────────────────────
    'report.admin.heading'    => 'Segnalazioni',
    'report.admin.intro'      => 'Tutto ciò che i membri hanno segnalato, una riga per commento, profilo o risultato. Una decisione vale per tutte le sue segnalazioni. Una segnalazione accolta abbassa per un po\' il livello di fiducia di chi ne è l\'autore.',
    'report.admin.tab_open'      => 'Aperte',
    'report.admin.tab_upheld'    => 'Accolte',
    'report.admin.tab_dismissed' => 'Respinte',
    'report.admin.none'       => 'Niente qui.',
    'report.admin.what'       => 'Cosa',
    'report.admin.owner'      => 'Autore:',
    'report.admin.trust'      => 'livello di fiducia',
    'report.admin.reports'    => 'segnalazioni:',
    'report.admin.reasons'    => 'motivi:',
    'report.admin.reporters'  => 'Segnalato da:',
    'report.admin.when'       => 'Segnalato',
    'report.admin.resolved'   => 'deciso',
    'report.admin.open_page'  => 'Apri la pagina',
    'report.admin.edit_user'  => 'Modifica l\'account',
    'report.admin.tree'       => 'Albero degli inviti',
    'report.admin.dismiss'    => 'Respingi',
    'report.admin.uphold'     => 'Accogli',
    'report.admin.hide'       => 'Accogli e nascondi',
    'report.admin.delete'     => 'Accogli ed elimina',
    'report.admin.ban'        => 'Accogli e banna l\'autore',
    'report.admin.ban_reason_label' => 'Motivo del ban',
    'report.admin.ban_reason' => 'Bannato dopo una segnalazione',
    'report.admin.dismissed'  => 'Segnalazioni respinte.',
    'report.admin.upheld'     => 'Segnalazioni accolte.',
    'report.admin.hidden'     => 'Commento nascosto; segnalazioni accolte.',
    'report.admin.deleted'    => 'Commento eliminato; segnalazioni accolte.',
    'report.admin.banned'     => 'Autore bannato; segnalazioni accolte.',
    'report.admin.cannot_ban' => 'Quell\'account non può essere bannato da qui (un amministratore, un moderatore, te stesso, o non esiste più).',
    'report.admin.action_failed' => 'Non ha funzionato. Non è cambiato niente.',
    'report.admin.deleted_account' => '(account eliminato)',
    'user.settings.export' => 'I tuoi dati',
    'user.settings.export_hint' => 'Scarica tutto ciò che il sito conserva di quanto hai scritto o che descrive il tuo account, in un unico file JSON: i dati dell\'account, i commenti, gli articoli, i messaggi in chat e i post nelle board. Password, chiavi e token non sono mai inclusi.',
    'user.settings.export_go' => 'Scarica i miei dati',
    'user.notifications.heading' => 'Notifiche',
    'user.notifications.intro' => 'Risposte ai tuoi commenti, commenti che ti menzionano e iscrizioni con i tuoi codici di invito. Aprire questa pagina le segna come lette.',
    'user.notifications.none' => 'Ancora niente.',
    'user.notifications.new' => 'nuova',
    'user.notifications.open' => 'Apri',
    'user.notifications.someone' => 'Qualcuno',
    'user.notifications.reply' => '{who} ha risposto al tuo commento',
    'user.notifications.mention' => '{who} ti ha menzionato',
    'user.notifications.invite' => '{who} si è iscritto con il tuo codice di invito',
];
