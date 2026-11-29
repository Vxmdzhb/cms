<?php
declare(strict_types=1);

/**
 * Modulo Invite (registrazione solo su invito) — locale it.
 * Le chiavi corrispondono 1:1 alla controparte en.
 */
return [
    // ── Admin: genera / elenca / revoca inviti ───────────────────────────────
    'invite.admin.heading'       => 'Inviti',
    'invite.admin.intro'         => 'Genera codici di invito monouso per la registrazione solo su invito. Ogni codice vale per una sola iscrizione e non può essere riutilizzato. Consegna un codice alla persona che vuoi invitare; revoca qualsiasi codice non ancora utilizzato.',
    'invite.admin.generate'      => 'Genera inviti',
    'invite.admin.count'         => 'Quanti',
    'invite.admin.count_hint'    => 'Da 1 a 50 codici per lotto.',
    'invite.admin.note'          => 'Nota',
    'invite.admin.note_hint'     => 'Facoltativa — un promemoria su chi è destinato questo lotto.',
    'invite.admin.create'        => 'Genera',
    'invite.admin.existing'      => 'Inviti esistenti',
    'invite.admin.none'          => 'Ancora nessun invito.',
    'invite.admin.code'          => 'Codice',
    'invite.admin.status'        => 'Stato',
    'invite.admin.created_at'    => 'Creato',
    'invite.admin.created'       => 'Codici di invito generati.',
    'invite.admin.create_failed' => 'Impossibile generare i codici di invito.',
    'invite.admin.revoke'        => 'Revoca',
    'invite.admin.revoked'       => 'Invito revocato.',
    'invite.admin.revoke_failed' => 'Impossibile revocare questo invito — potrebbe essere già stato utilizzato.',
    'invite.admin.created_by'    => 'Creato da',
    'invite.admin.used_by'       => 'Usato da',

    // ── Admin: impostazioni ──────────────────────────────────────────────────
    'invite.settings.heading'          => 'Impostazioni',
    'invite.settings.require_invite'   => 'Per iscriversi serve un codice di invito',
    'invite.settings.users_can_invite' => 'I membri possono creare codici di invito (nel menu utente, "Inviti"). Il modulo di iscrizione chiede un codice, e quindi registra chi ha invitato chi, solo finché per iscriversi ne serve uno.',
    'invite.settings.min_age_days'     => 'Età dell\'account prima di poter invitare, in giorni',
    'invite.settings.min_age_hint'     => '0: appena l\'account esiste.',
    'invite.settings.limit'            => 'Codici che un membro può avere',
    'invite.settings.limit_hint'       => 'Usati o no; revocare un codice non usato libera il suo posto. 0: nessun limite.',
    'invite.settings.cooldown_hours'   => 'Attesa tra due codici, in ore',
    'invite.settings.cooldown_hint'    => '0: nessuna attesa.',
    'invite.settings.save'             => 'Salva impostazioni',
    'invite.settings.saved'            => 'Impostazioni degli inviti salvate.',
    'invite.settings.save_failed'      => 'Impossibile salvare le impostazioni degli inviti.',
    'invite.settings.bad_number'       => 'Nessuna modifica salvata: età, numero di codici e attesa devono essere numeri interi, 0 o più.',

    // ── Admin: l'albero degli inviti ─────────────────────────────────────────
    'invite.tree.heading'      => 'Chi ha invitato chi',
    'invite.tree.intro'        => 'Ogni account iscritto con un codice sta sotto l\'account che ha creato il codice. L\'albero parte dagli account che nessuno ha invitato. Fai clic su un nome per far partire l\'albero da lì, con la catena di chi l\'ha invitato sopra.',
    'invite.tree.find'         => 'Nome utente',
    'invite.tree.go'           => 'Mostra',
    'invite.tree.all'          => 'Albero intero',
    'invite.tree.chain'        => 'Invitato tramite:',
    'invite.tree.edit'         => 'Modifica questo account',
    'invite.tree.empty'        => 'Nessuno si è ancora iscritto con un codice di invito.',
    'invite.tree.more'         => '(mostra altro)',
    'invite.tree.truncated'    => 'L\'albero è troppo grande da mostrare tutto insieme. Fai clic su un nome per vederne una parte.',
    'invite.tree.no_such_user' => 'Non esiste un account con quel nome utente.',
    'invite.tree.not_in_tree'  => 'Quell\'account non ha invitato nessuno e non è stato invitato con un codice.',

    // ── Inviti dei membri ────────────────────────────────────────────────────
    'invite.user.heading'          => 'Inviti',
    'invite.user.intro'            => 'Crea un codice di invito e dallo a chi vuoi sul sito. Ogni codice vale per una sola iscrizione. Puoi vedere chi ha usato i tuoi codici e revocare quelli che nessuno ha ancora usato.',
    'invite.user.rules'            => 'Le regole di questo sito: {rules}.',
    'invite.user.rules_none'       => 'Questo sito non pone limiti ai codici di invito.',
    'invite.user.rule_limit'       => 'puoi avere fino a {count} codice/i, usati o no',
    'invite.user.rule_age'         => 'il tuo account deve avere almeno {count} giorno/i',
    'invite.user.rule_cooldown'    => 'tra due codici aspetti {count} ora/e',
    'invite.user.can_remaining'    => 'Puoi creare ancora {count} codice/i.',
    'invite.user.can_unlimited'    => 'Puoi creare un codice.',
    'invite.user.wait_age'         => 'Il tuo account è troppo recente per invitare. Potrai dal {when}.',
    'invite.user.wait_cooldown'    => 'Hai creato un codice da poco. Potrai creare il prossimo dal {when}.',
    'invite.user.at_limit'         => 'Hai tanti codici quanti ne permette il sito. Revocane uno non usato per crearne un altro.',
    'invite.user.create'           => 'Crea un codice di invito',
    'invite.user.note_hint'        => 'Facoltativa — un promemoria su per chi è. La vedete solo tu e gli amministratori.',
    'invite.user.existing'         => 'I tuoi codici',
    'invite.user.none'             => 'Non hai ancora creato codici.',
    'invite.user.used_by'          => 'Usato da {name}, {when}',
    'invite.user.created'          => 'Codice di invito creato. Copialo dall\'elenco qui sotto.',
    'invite.user.refused_off'      => 'Su questo sito i membri non possono creare codici di invito.',
    'invite.user.refused_too_new'  => 'Il tuo account è ancora troppo recente per invitare.',
    'invite.user.refused_limit'    => 'Hai tanti codici quanti ne permette il sito.',
    'invite.user.refused_cooldown' => 'Hai creato un codice da poco. Aspetta un po\' prima del prossimo.',
    'invite.deleted_account'       => '(account eliminato)',

    // ── Etichette di stato ───────────────────────────────────────────────────
    'invite.status.available'    => 'Disponibile',
    'invite.status.used'         => 'Utilizzato',
];
