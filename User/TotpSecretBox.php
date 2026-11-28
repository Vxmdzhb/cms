<?php
declare(strict_types=1);

namespace AstrX\User;

use AstrX\Session\ServerSecret;

/**
 * The TOTP secret at rest.
 *
 * The recovery codes are password_hash()ed, but the secret cannot be hashed:
 * the server must reproduce it to compute the expected code. Stored as the
 * cleartext base32 string handed to the authenticator app, a stolen
 * `totp_secret` column would be a working second factor for every 2FA user,
 * for good, without the user being able to notice — and the project's threat
 * model includes database theft (it is why sessions are encrypted with the
 * server secret at all). So the secret is encrypted under a key derived from
 * the install's server secret, which does not live in the database.
 *
 * AES-256-CTR + HMAC-SHA256 (encrypt-then-MAC), keyed by HKDF from the server
 * secret. Layout, base64'd behind the prefix:
 *   [32-byte HMAC][16-byte IV][ciphertext]
 * It mirrors SecureSessionHandler's session envelope; the info strings differ,
 * so the two key spaces stay apart.
 */
final class TotpSecretBox
{
    /** Envelope marker and version, so older plaintext rows can be recognised. */
    public const string PREFIX = 'enc:v1:';

    public function __construct(private readonly ServerSecret $secret) {}

    /** The stored form of a secret ('' stays ''). */
    public function seal(string $plain): string
    {
        if ($plain === '') {
            return '';
        }

        $ikm        = $this->secret->bytes();
        $key        = hash_hkdf('sha256', $ikm, 32, 'astrx-totp-enc');
        $macKey     = hash_hkdf('sha256', $ikm, 32, 'astrx-totp-mac');
        $iv         = random_bytes(16);
        $ciphertext = (string) openssl_encrypt($plain, 'AES-256-CTR', $key, OPENSSL_RAW_DATA, $iv);
        $hmac       = hash_hmac('sha256', $iv . $ciphertext, $macKey, true);

        return self::PREFIX . base64_encode($hmac . $iv . $ciphertext);
    }

    /**
     * The secret from its stored form.
     *
     * A value without the envelope prefix is returned as it is: rows written
     * before encryption hold plaintext base32, and refusing them would lock
     * every existing 2FA user out on upgrade. Such a row is sealed the next
     * time the user enrols again. A value that HAS the prefix but fails its MAC
     * returns '': that row is unreadable, UserService::totpInfo() reports the
     * state as unavailable, and login does not continue.
     */
    public function open(string $stored): string
    {
        if ($stored === '' || !str_starts_with($stored, self::PREFIX)) {
            return $stored;
        }

        $blob = base64_decode(substr($stored, strlen(self::PREFIX)), strict: true);
        if ($blob === false || strlen($blob) <= 48) {
            return '';
        }

        $hmac       = substr($blob, 0, 32);
        $iv         = substr($blob, 32, 16);
        $ciphertext = substr($blob, 48);

        $ikm    = $this->secret->bytes();
        $macKey = hash_hkdf('sha256', $ikm, 32, 'astrx-totp-mac');
        if (!hash_equals(hash_hmac('sha256', $iv . $ciphertext, $macKey, true), $hmac)) {
            return '';
        }

        $key   = hash_hkdf('sha256', $ikm, 32, 'astrx-totp-enc');
        $plain = openssl_decrypt($ciphertext, 'AES-256-CTR', $key, OPENSSL_RAW_DATA, $iv);

        return $plain === false ? '' : $plain;
    }
}
