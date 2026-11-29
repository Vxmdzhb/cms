<?php
declare(strict_types=1);

namespace AstrX\Admin;

/**
 * Which code is running, for Admin → System.
 *
 * - The site: the commit its checkout is on (from .git, else the one Composer
 *   recorded at install), and the commit of every package Composer installed
 *   (vendor/composer/installed.json).
 * - The deployment: a JSON file the server's configuration writes (on NixOS,
 *   /etc/astrx/versions.json): the configuration's own commit, the engines'
 *   commits, nixpkgs. Its path can be changed with ASTRX_VERSIONS_FILE.
 *
 * Read-only and offline: nothing is fetched, so the page never says whether a
 * newer commit exists, only which one is here.
 */
final class DeployedVersions
{
    public const string DEPLOYMENT_FILE = '/etc/astrx/versions.json';

    /** The largest file read. */
    private const int MAX_BYTES = 1024 * 1024;

    public function __construct(
        private readonly string $root,
        private readonly string $deploymentFile = '',
    ) {}

    /** The deployment file this instance reads. */
    public function deploymentFile(): string
    {
        if ($this->deploymentFile !== '') {
            return $this->deploymentFile;
        }
        $env = getenv('ASTRX_VERSIONS_FILE');
        return is_string($env) && $env !== '' ? $env : self::DEPLOYMENT_FILE;
    }

    /**
     * The site's commit, and its packages' commits.
     *
     * @return array{commit:string, commit_url:string, packages:list<array{name:string, commit:string, url:string}>}
     */
    public function site(): array
    {
        $root = rtrim($this->root, '/\\');
        $packages = [];
        $installed = self::readJson($root . '/vendor/composer/installed.json');
        $list = is_array($installed['packages'] ?? null) ? $installed['packages'] : ($installed ?? []);
        foreach ($list as $p) {
            if (!is_array($p) || !is_string($p['name'] ?? null)) {
                continue;
            }
            $source = is_array($p['source'] ?? null) ? $p['source'] : [];
            $dist   = is_array($p['dist'] ?? null) ? $p['dist'] : [];
            $ref = self::sha($source['reference'] ?? null) ?: self::sha($dist['reference'] ?? null);
            $url = is_string($source['url'] ?? null) ? $source['url'] : '';
            $packages[] = ['name' => $p['name'], 'commit' => $ref, 'url' => self::commitUrl($url, $ref)];
        }
        usort($packages, static fn(array $a, array $b): int => strcmp($a['name'], $b['name']));

        $commit = self::gitHead($root . '/.git');
        if ($commit === '') {
            $commit = self::composerRootReference($root . '/vendor/composer/installed.php');
        }
        return ['commit' => $commit, 'commit_url' => '', 'packages' => $packages];
    }

    /**
     * The deployment record, or null when there is none (or it isn't JSON).
     * Values are flattened to label => text, one level of nesting deep.
     *
     * @return list<array{label:string, value:string}>|null
     */
    public function deployment(): ?array
    {
        $d = self::readJson($this->deploymentFile());
        if ($d === null) {
            return null;
        }
        $rows = [];
        foreach ($d as $key => $value) {
            if (!is_string($key)) {
                continue;
            }
            if (is_array($value)) {
                foreach ($value as $sub => $v) {
                    if (is_string($sub) && (is_scalar($v) || $v === null)) {
                        $rows[] = ['label' => $key . ' · ' . $sub, 'value' => self::text($v)];
                    }
                }
            } elseif (is_scalar($value) || $value === null) {
                $rows[] = ['label' => $key, 'value' => self::text($value)];
            }
        }
        return $rows;
    }

    /** The commit .git's HEAD points at, '' when there is no readable checkout. */
    public static function gitHead(string $gitDir): string
    {
        // A worktree or submodule has a .git file pointing at the real directory.
        if (is_file($gitDir)) {
            $line = (string) @file_get_contents($gitDir, false, null, 0, 4096);
            if (preg_match('/^gitdir:\s*(.+)$/m', $line, $m) !== 1) {
                return '';
            }
            $target = trim($m[1]);
            $gitDir = str_starts_with($target, '/') ? $target : dirname($gitDir) . '/' . $target;
        }
        $head = trim((string) @file_get_contents($gitDir . '/HEAD', false, null, 0, 4096));
        if (self::sha($head) !== '') {
            return $head;
        }
        if (preg_match('#^ref:\s*(refs/[A-Za-z0-9._/-]+)$#', $head, $m) !== 1 || str_contains($m[1], '..')) {
            return '';
        }
        $loose = trim((string) @file_get_contents($gitDir . '/' . $m[1], false, null, 0, 4096));
        if (self::sha($loose) !== '') {
            return $loose;
        }
        foreach (preg_split('/\R/', (string) @file_get_contents($gitDir . '/packed-refs', false, null, 0, self::MAX_BYTES)) ?: [] as $line) {
            $parts = explode(' ', trim($line), 2);
            if (count($parts) === 2 && $parts[1] === $m[1] && self::sha($parts[0]) !== '') {
                return $parts[0];
            }
        }
        return '';
    }

    /** A GitHub-style commit page for a repository URL, '' when unknown. */
    public static function commitUrl(string $repoUrl, string $sha): string
    {
        if ($sha === '' || preg_match('#^https://(github\.com|codeberg\.org|gitlab\.com)/([\w.-]+)/([\w.-]+?)(\.git)?/?$#', $repoUrl, $m) !== 1) {
            return '';
        }
        $path = $m[1] === 'gitlab.com' ? '/-/commit/' : '/commit/';
        return 'https://' . $m[1] . '/' . $m[2] . '/' . $m[3] . $path . $sha;
    }

    private static function composerRootReference(string $file): string
    {
        if (!is_file($file)) {
            return '';
        }
        try {
            /** @var mixed $data */
            $data = (static fn(string $f): mixed => include $f)($file);
        } catch (\Throwable) {
            return '';
        }
        $root = is_array($data) && is_array($data['root'] ?? null) ? $data['root'] : [];
        return self::sha($root['reference'] ?? null);
    }

    /** @return array<mixed>|null */
    private static function readJson(string $file): ?array
    {
        if ($file === '' || !is_file($file) || !is_readable($file) || (int) @filesize($file) > self::MAX_BYTES) {
            return null;
        }
        $d = json_decode((string) @file_get_contents($file), true);
        return is_array($d) ? $d : null;
    }

    private static function sha(mixed $v): string
    {
        return is_string($v) && preg_match('/^[0-9a-f]{40}([0-9a-f]{24})?$/', $v) === 1 ? $v : '';
    }

    private static function text(mixed $v): string
    {
        if (is_bool($v)) {
            return $v ? 'yes' : 'no';
        }
        $s = is_scalar($v) ? (string) $v : '';
        return mb_substr((string) preg_replace('/[\x00-\x1f\x7f]/', ' ', $s), 0, 200);
    }
}
