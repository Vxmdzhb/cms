<?php
declare(strict_types=1);

namespace AstrX\Page;

use AstrX\Auth\Permission;
use AstrX\Auth\PermissionId;

/**
 * Permissions owned by this feature. Pages: reading the site's public pages
 * that have no permission of their own (the wiki, the search pages, the git
 * browser).
 *
 * The string values are the stable identifiers granted to roles in
 * Auth.config.php (wildcards such as 'admin.*' match them by prefix); never
 * change one without migrating that config.
 */
enum PagePermission: string implements Permission
{
    use PermissionId;

    case VIEW = 'page.view';
}
