<?php
declare(strict_types=1);

namespace AstrX\User\Zkp;

use AstrX\Config\InjectConfig;
use AstrX\Config\ConfigDomain;
use AstrX\Http\Request;
use AstrX\I18n\Translator;
use AstrX\Page\SiteAddress;
use AstrX\Result\DiagnosticLevel;
use AstrX\Result\Diagnostics;
use AstrX\Result\Result;
use AstrX\Template\TemplateVars;
use AstrX\User\Diagnostic\UserKeyProofRejectedDiagnostic;

/** Optional credential proof; account policy and session grants stay in UserService. */
#[ConfigDomain('ZkpService', file: 'User')]
final class ZkpService
{
    public const int DEFAULT_TTL = 300;
    public const int MIN_TTL = 60;
    public const int MAX_TTL = 600;
    private int $ttl = self::DEFAULT_TTL;
    private bool $enabled = false;
    /** @var list<string> */
    private array $origins = [];
    private string $helpUrl = '';

    public function __construct(
        private readonly ChallengeRepository $challenges,
        private readonly Request $request,
        private readonly SiteAddress $site,
    ) {}

    #[InjectConfig('challenge_ttl')]
    public function setChallengeTtl(int $seconds): void
    {
        $this->ttl = max(self::MIN_TTL, min(self::MAX_TTL, $seconds));
    }

    #[InjectConfig('enabled')]
    public function setEnabled(bool $value): void { $this->enabled = $value; }

    /** @param list<string> $origins */
    #[InjectConfig('origins')]
    public function setOrigins(array $origins): void { $this->origins = $origins; }

    #[InjectConfig('help_url')]
    public function setHelpUrl(string $value): void
    {
        // A link on the page: only http(s), or a path on this site.
        $this->helpUrl = self::validHelpUrl($value) ? $value : '';
    }

    public static function validHelpUrl(string $url): bool
    {
        if ($url === '') { return true; }
        if (str_contains($url, '\\') || preg_match('/[\x00-\x20\x7f"<>]/', $url)) { return false; }
        if (str_starts_with($url, '/')) { return !str_starts_with($url, '//'); }
        return preg_match('~\Ahttps?://~', $url) === 1 && filter_var($url, FILTER_VALIDATE_URL) !== false
            && parse_url($url, PHP_URL_USER) === null;
    }

    public static function validOrigin(string $origin): bool
    {
        if (strlen($origin) > 255 || !preg_match('~\A(https?)://([a-z0-9.-]+)(?::([1-9][0-9]{0,4}))?\z~D', $origin, $parts)) {
            return false;
        }
        $https = $parts[1] === 'https';
        $port = isset($parts[3]) ? (int) $parts[3] : null;
        if ($port !== null && ($port > 65535 || $port === ($https ? 443 : 80))) { return false; }
        return $https || in_array($parts[2], ['localhost', '127.0.0.1'], true)
            || preg_match('/\A[a-z2-7]{56}\.onion\z/D', $parts[2]) === 1;
    }

    public function requestOrigin(): string
    {
        $secure = $this->request->isSecure();
        $uri = $this->request->uri();
        $scheme = $secure ? 'https' : 'http';
        $origin = $scheme . '://' . strtolower($uri->host());
        $port = $uri->port();
        // A TLS terminator may correctly set HTTPS while FastCGI still reports
        // its own port 80. Retain an explicitly requested https://host:80.
        $host = $this->request->server()->get('HTTP_HOST');
        $implicitBackendPort = $secure && $port === 80 && is_string($host) && !str_contains($host, ':');
        if (!$implicitBackendPort && $port !== null && $port !== ($secure ? 443 : 80)) {
            $origin .= ':' . $port;
        }
        return $origin;
    }

    public function origin(): ?string
    {
        if (!$this->enabled || !Proof::available()) { return null; }
        $origin = $this->requestOrigin();
        return self::validOrigin($origin) && in_array($origin, $this->origins(), true) ? $origin : null;
    }

    /**
     * The origins keys work on: the configured list, or when it is empty the
     * site's addresses (Admin > System: its address and the others, such as
     * its onion). Both are set by an administrator, never taken from a Host
     * header.
     *
     * @return list<string>
     */
    public function origins(): array
    {
        if ($this->origins !== []) { return $this->origins; }
        $origins = [];
        foreach ($this->site->addresses() as $url) {
            $parts = parse_url($url);
            if (!is_array($parts) || !isset($parts['scheme'], $parts['host'])) { continue; }
            $origin = strtolower($parts['scheme']) . '://' . strtolower($parts['host'])
                . (isset($parts['port']) ? ':' . $parts['port'] : '');
            if (self::validOrigin($origin)) { $origins[] = $origin; }
        }
        return $origins;
    }

    /** Read-only checks for the system administrator on this origin. */
    public function configurationStatus(): string
    {
        if (!$this->enabled) { return 'disabled'; }
        if (!Proof::available()) { return 'sodium'; }
        if ($this->origin() === null) { return 'origin'; }
        return $this->challenges->schemaReadable() ? 'ready' : 'schema';
    }

    private function binding(): string
    {
        $key = $_SESSION['_zkp_binding'] ?? null;
        if (!is_string($key) || !preg_match('/\A[0-9a-f]{64}\z/D', $key)) {
            $key = bin2hex(random_bytes(32));
            $_SESSION['_zkp_binding'] = $key;
        }
        return hash('sha256', $key);
    }

    /** @return Result<string> Verified public key, after spending a bound challenge. */
    public function verify(string $action, string $username, string $token): Result
    {
        if (strlen($token) > 4096) { return $this->failure(); }
        $origin = $this->origin();
        $proof = Proof::decode(trim($token));
        if ($origin === null || !in_array($action, ['register', 'login', 'enroll'], true) || $proof === null
            || !is_string($proof['nonce'] ?? null) || !preg_match('/\A[0-9a-f]{64}\z/D', $proof['nonce'])) { return $this->failure(); }
        try {
            $binding = $this->binding();
            $now = time();
            $challenge = $this->challenges->find($proof['nonce'], $binding, $action, $origin, $now);
            // Even an invalid proof burns its own challenge. No second response
            // is accepted, even when the PHP session store has no locking.
            if ($challenge === null || !$this->challenges->consume($proof['nonce'], $binding, $action, $origin, $now)
                || !Proof::verify($challenge, $username, $proof)) { return $this->failure(); }
            $key = $proof['public_key'] ?? null;
            return is_string($key) ? Result::ok($key) : $this->failure();
        } catch (\PDOException | \RuntimeException) {
            return $this->failure();
        }
    }

    /** A generic error avoids disclosing whether a username has a key.
     * @return Result<never>
     */
    private function failure(): Result
    {
        return Result::err(null, Diagnostics::of(new UserKeyProofRejectedDiagnostic('astrx.user/key_proof_rejected', DiagnosticLevel::NOTICE)));
    }

    /**
     * The encoded challenge for an action on this origin, for a form that asks
     * for a key proof besides the one present() renders (Settings asks a
     * key-only account to prove its current key before it sets a password).
     * Null when keys are unavailable here.
     */
    public function challengeFor(string $action): ?string
    {
        $origin = $this->origin();
        if ($origin === null || !in_array($action, ['register', 'login', 'enroll'], true)) { return null; }
        try {
            return $this->challenge($action, $origin);
        } catch (\PDOException | \RuntimeException) {
            return null;
        }
    }

    /** The session's live challenge for $action, issuing a new one when there is none. */
    private function challenge(string $action, string $origin): string
    {
        if (!headers_sent()) { header('Cache-Control: private, no-store'); }
        $binding = $this->binding();
        $saved = $_SESSION['_zkp_challenge_' . $action] ?? '';
        $challenge = is_string($saved) ? $this->challenges->find($saved, $binding, $action, $origin, time()) : null;
        if ($challenge === null) { $challenge = $this->challenges->issue($binding, $action, $origin, time(), $this->ttl); }
        $_SESSION['_zkp_challenge_' . $action] = $challenge['nonce'];
        return Proof::encode($challenge);
    }

    /**
     * Use the existing form's PRG, CSRF and captcha; only add the alternative.
     *
     * @param string $clientUrl where zkp_client.py can be downloaded; empty
     *                          shows the command without a link
     * @param string $username  the account name for the key-generation command
     *                          (sign-up re-renders and settings); empty shows a
     *                          placeholder
     */
    public function present(TemplateVars $ctx, Translator $t, string $action, string $clientUrl = '', string $username = ''): void
    {
        // AstrX resolves partial tags through the context, not literal filenames.
        $ctx->set('zkp_auth', 'partials/zkp_auth');
        $ctx->set('zkp_available', false);
        $origin = $this->origin();
        if ($origin === null || !in_array($action, ['register', 'login', 'enroll'], true)) { return; }
        try {
            $challenge = $this->challenge($action, $origin);
            $t->load('User');
            $ctx->set('zkp_available', true);
            $ctx->set('zkp_challenge', $challenge);
            foreach (['instructions', 'challenge_label', 'proof_label', 'help'] as $label) {
                $ctx->set('zkp_' . $label, $t->t('user.zkp.' . $label));
            }
            $ctx->set('zkp_summary', $t->t($action === 'register' ? 'user.zkp.key_register' : 'user.zkp.key_login'));
            $ctx->set('zkp_action', $action);
            // Sign-up and settings also show how to make a key, so nobody has
            // to look for a guide elsewhere. The key is bound to every origin
            // the site answers on (clearnet and onion), current one first.
            $keygen = $action !== 'login';
            $ctx->set('zkp_show_keygen', $keygen);
            if ($keygen) {
                $origins = array_values(array_unique([$origin, ...array_filter($this->origins(), self::validOrigin(...))]));
                $ctx->set('zkp_keygen_origins', implode(' ', array_map(static fn (string $o): string => '--origin ' . $o, $origins)));
                $placeholder = $t->t('user.zkp.username_placeholder');
                $ctx->set('zkp_keygen_username', $username !== '' ? $username : $placeholder);
                $ctx->set('zkp_keygen_label', $action === 'register'
                    ? $t->t('user.zkp.keygen_register', ['placeholder' => $placeholder])
                    : $t->t('user.zkp.keygen_enroll'));
            }
            $ctx->set('zkp_has_client', $clientUrl !== '');
            $ctx->set('zkp_client_url', $clientUrl);
            $ctx->set('zkp_has_help', $this->helpUrl !== '');
            $ctx->set('zkp_help_url', $this->helpUrl);
        } catch (\PDOException | \RuntimeException) {
            // Password login remains usable if the optional feature is unavailable.
            $ctx->set('zkp_available', false);
        }
    }
}
