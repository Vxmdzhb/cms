<?php
declare(strict_types=1);

use AstrX\User\Ban\BanlistRepository;

/**
 * Banlist route configuration.
 *
 * A "route" is a graduated penalty schedule for one kind of offence. Bans
 * under these routes apply to the whole site (login, registration, account
 * recovery, comments); a module may ban under a route of its own, which then
 * applies only there (the chat's kicks use 'chat').
 *
 * failed_login counts failed logins per address; bad_comment counts comments
 * refused as spam or flooding, per account (or per address for guests).
 * Offences from a shared address (see SiteBans.config.php) are not counted.
 *
 * Each route has penalty rounds (0, 1, 2, …). On each offence:
 *   - if the round's check_time has passed since its window opened, a new
 *     window opens and the count starts again;
 *   - the offence is counted; when the count reaches max_tries the offender
 *     is banned for the round's penalty and moves on to the next round.
 *
 * Fields per round:
 *   penalty    — ban duration in seconds (0 = permanent)
 *   max_tries  — offences in one window that trigger the ban (0 = the first one)
 *   check_time — the window, in seconds (0 = no window: offences add up forever)
 *   enabled    — whether this round is used (disabled rounds are skipped)
 */
return [
    'BanlistRepository' => [
        'routes' => [
            BanlistRepository::ROUTE_PERMANENT => [
                0 => [
                    'penalty'    => 0,
                    'max_tries'  => 0,
                    'check_time' => 0,
                    'enabled'    => true,
                ],
            ],

            BanlistRepository::ROUTE_BAD_COMMENT => [
                0 => [
                    'penalty'    => 3 * 3600,          // 3 hours
                    'max_tries'  => 3,
                    'check_time' => 3600,
                    'enabled'    => true,
                ],
                1 => [
                    'penalty'    => 6 * 3600,           // 6 hours
                    'max_tries'  => 2,
                    'check_time' => 86400,
                    'enabled'    => true,
                ],
                2 => [
                    'penalty'    => 7 * 86400,           // 1 week
                    'max_tries'  => 1,
                    'check_time' => 604800,
                    'enabled'    => true,
                ],
                3 => [
                    'penalty'    => 30 * 86400,           // 1 month
                    'max_tries'  => 1,
                    'check_time' => 2592000,
                    'enabled'    => true,
                ],
                4 => [
                    'penalty'    => 0,                    // permanent
                    'max_tries'  => 0,
                    'check_time' => 0,
                    'enabled'    => true,
                ],
            ],

            BanlistRepository::ROUTE_FAILED_LOGIN => [
                0 => [
                    'penalty'    => 300,                  // 5 minutes
                    'max_tries'  => 20,
                    'check_time' => 3600,
                    'enabled'    => true,
                ],
                1 => [
                    'penalty'    => 3600,                 // 1 hour
                    'max_tries'  => 15,
                    'check_time' => 86400,
                    'enabled'    => true,
                ],
                2 => [
                    'penalty'    => 86400,                // 1 day
                    'max_tries'  => 15,
                    'check_time' => 604800,
                    'enabled'    => true,
                ],
                3 => [
                    'penalty'    => 604800,               // 1 week
                    'max_tries'  => 15,
                    'check_time' => 2592000,
                    'enabled'    => true,
                ],
                4 => [
                    'penalty'    => 2592000,              // 1 month
                    'max_tries'  => 10,
                    'check_time' => 2592000,
                    'enabled'    => true,
                ],
            ],
        ],
    ],
];