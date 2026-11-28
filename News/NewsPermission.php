<?php
declare(strict_types=1);

namespace AstrX\News;

use AstrX\Auth\Permission;
use AstrX\Auth\PermissionId;

/**
 * Permissions owned by this feature. News: reading, writing and administering news posts.
 * (The news settings, such as how many posts a page shows, are in Admin > System.)
 *
 * The string values are the stable identifiers granted to roles in
 * Auth.config.php (wildcards such as 'admin.*' match them by prefix); never
 * change one without migrating that config.
 */
enum NewsPermission: string implements Permission
{
    use PermissionId;

    case VIEW         = 'news.view';
    case CREATE       = 'news.create';
    case EDIT_ANY     = 'news.edit.any';
    case DELETE_ANY   = 'news.delete.any';
    case ADMIN        = 'admin.news';  // enter Admin > News (each change needs its own grant above)
}
