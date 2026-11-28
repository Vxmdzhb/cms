<?php
declare(strict_types=1);

/**
 * Site bans (AstrX\User\Ban\SiteBans).
 *
 * shared_addresses — addresses or CIDR ranges that many visitors arrive from,
 * so they are never matched against IP bans and never collect offences.
 * Loopback (127.0.0.0/8, ::1) and connections without an IP (a Unix socket)
 * are always treated this way: that is how a Tor hidden service on the same
 * machine reaches the site. List here, e.g., the address of a Tor daemon or
 * reverse proxy running on another host.
 */
return [
    'SiteBans' => [
        'shared_addresses' => [],
    ],
];
