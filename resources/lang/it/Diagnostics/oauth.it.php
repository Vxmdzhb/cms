<?php
declare(strict_types=1);

use AstrX\I18n\Translator;
use AstrX\Result\DiagnosticInterface;

/**
 * Diagnostics — it: OAuth for mail apps.
 */
return [
    'astrx.oauth/db_error' =>
        fn(DiagnosticInterface $d, Translator $t): string =>
        'Si è verificato un errore del database durante l\'accesso dei programmi di posta. Riprova più tardi.',
];
