<?php
declare(strict_types=1);

namespace AstrX\Page;

use AstrX\Config\Config;
use AstrX\Http\Request;

/**
 * The site's public name and absolute address, for what leaves the page:
 * links in emails, feeds, the sitemap. All three are set in Admin > System
 * (ContentManager section).
 *
 * A site can have several addresses: its main URL (site_url) and others it is
 * also served on (alternate_urls), typically a Tor onion. A link goes to the
 * address the visitor is using, so whoever signs up over Tor gets an onion
 * link and is never sent to the clearnet. The request's own host is only
 * trusted when it is one of those addresses (a Host header is the visitor's
 * to set); otherwise the link uses site_url. With no site_url at all, the
 * request's address is the best guess left.
 */
final class SiteAddress
{
    public function __construct(
        private readonly Config  $config,
        private readonly Request $request,
    ) {}

    /** The site's name, as Admin > System sets it. */
    public function name(): string
    {
        $name = trim($this->config->getConfigString('ContentManager', 'website_name', ''));
        return $name !== '' ? $name : 'AstrX';
    }

    /** The absolute base URL (no trailing slash) for links leaving the site. */
    public function base(): string
    {
        $current = $this->requestOrigin();
        foreach ($this->addresses() as $address) {
            if (self::origin($address) === $current) {
                return $address;
            }
        }
        return $this->addresses()[0] ?? $current;
    }

    /**
     * Every configured address, the main one first.
     *
     * @return list<string>
     */
    public function addresses(): array
    {
        $main = $this->config->getConfigString('ContentManager', 'site_url', '');
        if ($main === '') {
            // Where it was set before Admin > System had it (Admin > Users).
            $main = $this->config->getConfigString('EmailService', 'site_url', '');
        }
        $all = [$main];
        foreach ($this->config->getConfigArray('ContentManager', 'alternate_urls', []) as $url) {
            if (is_string($url)) {
                $all[] = $url;
            }
        }
        $out = [];
        foreach ($all as $url) {
            $url = rtrim(trim($url), '/');
            if ($url !== '' && self::origin($url) !== '' && !in_array($url, $out, true)) {
                $out[] = $url;
            }
        }
        return $out;
    }

    /** scheme://host[:port] of the current request, lower-cased. */
    private function requestOrigin(): string
    {
        $uri  = $this->request->uri();
        $host = strtolower($uri->host());
        if ($host === '') {
            $host = 'localhost';
        }
        $scheme = $this->request->isSecure() ? 'https' : 'http';
        $port   = $uri->port();
        $default = $scheme === 'https' ? 443 : 80;
        return $scheme . '://' . $host . ($port !== null && $port !== $default ? ':' . $port : '');
    }

    /** scheme://host[:port] of a URL, lower-cased, default port left out; '' if it has none. */
    private static function origin(string $url): string
    {
        $parts = parse_url($url);
        if (!is_array($parts) || !isset($parts['scheme'], $parts['host'])) {
            return '';
        }
        $scheme = strtolower($parts['scheme']);
        $port   = $parts['port'] ?? null;
        $default = $scheme === 'https' ? 443 : 80;
        return $scheme . '://' . strtolower($parts['host']) . ($port !== null && $port !== $default ? ':' . $port : '');
    }
}
