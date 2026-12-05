<?php
declare(strict_types=1);

namespace AstrX\Admin;

/**
 * The admin menu's groups. The menu itself is the admin navbar (Admin >
 * Navbar), which lists core's pages and every enabled module's; this sorts
 * its entries, by page file name, into four groups, so the bar and the
 * dashboard read as a handful of headed lists instead of forty links.
 *
 * A page this does not know (a module added later) goes under "Modules".
 */
final class AdminService
{
    /** Group key => label translation key, in display order. */
    public const array GROUPS = [
        'users'   => 'admin.group.users',
        'content' => 'admin.group.content',
        'modules' => 'admin.group.modules',
        'system'  => 'admin.group.system',
    ];

    /** Page file name => group key. */
    private const array PAGE_GROUPS = [
        // Users and access
        'admin_users'             => 'users',
        'admin_config_users'      => 'users',
        'admin_banlist'           => 'users',
        'admin_config_access'     => 'users',
        'admin_invites'           => 'users',
        'admin_oauth'             => 'users',
        'admin_reports'           => 'users',
        // Content
        'admin_news'              => 'content',
        'admin_config_content'    => 'content',
        'admin_comments'          => 'content',
        'admin_config_comments'   => 'content',
        'admin_content'           => 'content',
        'admin_media'             => 'content',
        'admin_downloads'         => 'content',
        'admin_pages'             => 'content',
        'admin_navbar'            => 'content',
        'admin_language'          => 'content',
        'admin_notes'             => 'content',
        // System
        'admin_config_system'     => 'system',
        'admin_config_mail'       => 'system',
        'admin_config_captcha'    => 'system',
        'admin_themes'            => 'system',
        'admin_audit_log'         => 'system',
        'admin_retention'         => 'system',
        'admin_panic'             => 'system',
        'admin_canary'            => 'system',
        'admin_mirrors'           => 'system',
        'admin_trap'              => 'system',
        'admin_blocklist'         => 'system',
        'admin_suite'             => 'system',
    ];

    /** The group of an admin page, by its file name. */
    public static function groupOf(string $fileName): string
    {
        return self::PAGE_GROUPS[$fileName] ?? 'modules';
    }

    /**
     * Admin navbar entries in their groups, in GROUPS order, each keeping the
     * navbar's own order. The dashboard (file name 'admin') stays out: it is
     * the first entry of the bar on its own.
     *
     * @param list<array<string,mixed>> $entries NavbarHandler entries (name, url, highlight, file_name)
     * @param callable(string): string   $label   translates a label key
     * @return list<array{key: string, label: string, items: list<array<string,mixed>>}>
     */
    public static function group(array $entries, callable $label): array
    {
        $byGroup = array_fill_keys(array_keys(self::GROUPS), []);
        foreach ($entries as $entry) {
            $file = is_string($entry['file_name'] ?? null) ? $entry['file_name'] : '';
            if ($file === 'admin') {
                continue;
            }
            $byGroup[self::groupOf($file)][] = $entry;
        }
        $groups = [];
        foreach (self::GROUPS as $key => $labelKey) {
            if ($byGroup[$key] !== []) {
                $groups[] = ['key' => $key, 'label' => $label($labelKey), 'items' => $byGroup[$key]];
            }
        }
        return $groups;
    }
}
