<?php
declare(strict_types=1);

use AstrX\I18n\Translator;
use AstrX\Result\DiagnosticInterface;

/**
 * Diagnostics — en: OAuth for mail apps.
 */
return [
    'astrx.oauth/db_error' =>
        fn(DiagnosticInterface $d, Translator $t): string =>
        'A database error occurred while handling mail app sign-ins. Please try again later.',
];
