<?php
/**
 * Authenticated encryption for the few values this plugin must store at rest.
 *
 * There is exactly one caller left: `Two_Factor`, which encrypts each user's TOTP shared
 * secret before it goes into user meta. Before the licensing migration this class also held
 * Stripe credentials; it does not any more, because the plugin has no payment credential of
 * any kind (ADR-0004). The named-secret store went with them, and in 1.6.0 so did the code
 * that deleted the retired store on upgrade — the payment build was never released, so there
 * is no installation anywhere holding one to delete. What remains is the envelope itself,
 * which is still needed and still worth getting right.
 *
 * Values are envelope-encrypted with a key derived from the site's wp-config salts, using
 * libsodium's secretbox where available and AES-256-GCM otherwise. Both are platform
 * primitives — there is no bespoke crypto here (SSDLC §2, §3.6, A04).
 *
 * **The honest limit of this control**, stated plainly because pretending otherwise would be
 * worse than not encrypting: an attacker who can read the filesystem can read `wp-config.php`
 * and therefore derive the key. What this defends against is *database-only* disclosure — a
 * SQL injection dump, a leaked `.sql` backup, a shared-hosting database snapshot, or a
 * curious support technician with phpMyAdmin. That is a real and common exposure on cheap
 * shared hosting, which is why the control is worth having; it is not a substitute for a KMS.
 * See docs/ADR-0003-secret-storage.md.
 *
 * @package Kwistech\Secure
 */

declare( strict_types = 1 );

namespace Kwistech\Secure;

defined( 'ABSPATH' ) || exit;

/**
 * Encrypt/decrypt helpers for data stored at rest.
 */
final class Secrets {

	/**
	 * Mask a secret for display: last four characters only.
	 *
	 * @param string $value Plaintext secret.
	 * @return string
	 */
	public static function mask_value( string $value ): string {
		$tail = strlen( $value ) >= 4 ? substr( $value, -4 ) : '';

		return str_repeat( '•', 8 ) . $tail;
	}

	/**
	 * Non-reversible fingerprint, for correlating a value in the audit log without storing it.
	 *
	 * @param string $value Plaintext secret.
	 * @return string First 12 hex characters of a salted digest.
	 */
	public static function fingerprint( string $value ): string {
		return substr( hash_hmac( 'sha256', $value, self::derive_key() ), 0, 12 );
	}

	/*
	 * ---------------------------------------------------------------------
	 * Crypto
	 * ---------------------------------------------------------------------
	 */

	/**
	 * HKDF info string for the current key.
	 *
	 * This and the two constants below are *inputs to key derivation*, not names. They never
	 * appear in storage and cannot collide with anything, which is why the 1.6.0 prefix sweep
	 * left them alone at first — changing them changes the derived key.
	 */
	private const KEY_INFO = 'kwistech_secure:secrets:v1';

	/**
	 * Stand-in key material for a site with no salts defined at all.
	 *
	 * Such a site is already compromised; this exists so the failure is a predictable key
	 * rather than a zero-length one.
	 */
	private const KEY_FALLBACK_MATERIAL = 'kwistech-secure-no-salts-configured';

	/**
	 * The pre-1.6.0 pair, kept together so `derive_key( true )` reproduces the old key exactly.
	 *
	 * They exist for one reason: `decrypt()` retries with them when the current key fails, so
	 * a value encrypted before 1.6.0 still opens. Without that retry, renaming the info string
	 * is a silent lockout rather than a rename — `Two_Factor::user_has_totp()` tests only that
	 * the meta key is non-empty, so an enrolled administrator would go on being *prompted* for
	 * a code while every code and every recovery code was rejected, with no route back that
	 * does not involve editing the database by hand.
	 *
	 * This is ordinary key rotation, which SSDLC §3.6 requires support for and which this
	 * class did not previously have. Nothing writes under the legacy key any more.
	 *
	 * @var string
	 */
	private const KEY_INFO_LEGACY = 'kws:secrets:v1';

	/**
	 * The pre-1.6.0 no-salts material. See KEY_INFO_LEGACY.
	 */
	private const KEY_FALLBACK_MATERIAL_LEGACY = 'kws-no-salts-configured';

	/**
	 * Derive a 32-byte key from the site's wp-config salts.
	 *
	 * @param bool $legacy Derive the pre-1.6.0 key instead. Passed only by the decrypt retry.
	 * @return string Raw 32-byte key.
	 */
	private static function derive_key( bool $legacy = false ): string {
		$material = '';

		foreach ( array( 'AUTH_KEY', 'SECURE_AUTH_KEY', 'LOGGED_IN_KEY', 'NONCE_KEY', 'AUTH_SALT', 'SECURE_AUTH_SALT' ) as $constant ) {
			if ( defined( $constant ) && is_string( constant( $constant ) ) ) {
				$material .= constant( $constant );
			}
		}

		if ( '' === $material ) {
			$material = $legacy ? self::KEY_FALLBACK_MATERIAL_LEGACY : self::KEY_FALLBACK_MATERIAL;
		}

		$info = $legacy ? self::KEY_INFO_LEGACY : self::KEY_INFO;

		if ( function_exists( 'hash_hkdf' ) ) {
			return hash_hkdf( 'sha256', $material, 32, $info );
		}

		return hash_hmac( 'sha256', $info, $material, true );
	}

	/**
	 * Encrypt with the strongest available platform primitive.
	 *
	 * @param string $plaintext Value to protect.
	 * @return string|null Envelope string, or null when no backend is available.
	 */
	public static function encrypt( string $plaintext ): ?string {
		$key = self::derive_key();

		if ( function_exists( 'sodium_crypto_secretbox' ) && defined( 'SODIUM_CRYPTO_SECRETBOX_NONCEBYTES' ) ) {
			$nonce  = random_bytes( SODIUM_CRYPTO_SECRETBOX_NONCEBYTES );
			$cipher = sodium_crypto_secretbox( $plaintext, $nonce, $key );

			return 'v1.sodium.' . self::b64( $nonce ) . '.' . self::b64( $cipher );
		}

		if ( function_exists( 'openssl_encrypt' ) ) {
			$iv     = random_bytes( 12 );
			$tag    = '';
			$cipher = openssl_encrypt( $plaintext, 'aes-256-gcm', $key, OPENSSL_RAW_DATA, $iv, $tag, '', 16 );

			if ( false === $cipher ) {
				return null;
			}

			return 'v1.aesgcm.' . self::b64( $iv ) . '.' . self::b64( $tag ) . '.' . self::b64( $cipher );
		}

		return null;
	}

	/**
	 * Decrypt an envelope produced by encrypt().
	 *
	 * Fails closed: any malformed envelope, unknown version, or authentication failure
	 * returns null rather than a partial or guessed value (SSDLC §0.5, A10).
	 *
	 * @param string $envelope Stored value.
	 * @return string|null Plaintext, or null on any failure.
	 */
	public static function decrypt( string $envelope ): ?string {
		$plain = self::decrypt_with( $envelope, self::derive_key() );

		if ( null !== $plain ) {
			return $plain;
		}

		// Written before 1.6.0, under the previous info string. Authenticated encryption makes
		// this retry safe and cheap: a wrong key fails the tag check, it does not return
		// plausible rubbish.
		return self::decrypt_with( $envelope, self::derive_key( true ) );
	}

	/**
	 * Attempt to open an envelope with one specific key.
	 *
	 * @param string $envelope Stored value.
	 * @param string $key      Raw 32-byte key.
	 * @return string|null Plaintext, or null on any failure.
	 */
	private static function decrypt_with( string $envelope, string $key ): ?string {
		$parts = explode( '.', $envelope );

		if ( count( $parts ) < 3 || 'v1' !== $parts[0] ) {
			return null;
		}

		if ( 'sodium' === $parts[1] && 4 === count( $parts ) && function_exists( 'sodium_crypto_secretbox_open' ) ) {
			$nonce  = self::unb64( $parts[2] );
			$cipher = self::unb64( $parts[3] );

			if ( null === $nonce || null === $cipher || strlen( $nonce ) !== SODIUM_CRYPTO_SECRETBOX_NONCEBYTES ) {
				return null;
			}

			$plain = sodium_crypto_secretbox_open( $cipher, $nonce, $key );

			return false === $plain ? null : $plain;
		}

		if ( 'aesgcm' === $parts[1] && 5 === count( $parts ) && function_exists( 'openssl_decrypt' ) ) {
			$iv     = self::unb64( $parts[2] );
			$tag    = self::unb64( $parts[3] );
			$cipher = self::unb64( $parts[4] );

			if ( null === $iv || null === $tag || null === $cipher ) {
				return null;
			}

			$plain = openssl_decrypt( $cipher, 'aes-256-gcm', $key, OPENSSL_RAW_DATA, $iv, $tag );

			return false === $plain ? null : $plain;
		}

		return null;
	}

	/**
	 * Is a crypto backend available at all?
	 *
	 * @return bool
	 */
	public static function crypto_available(): bool {
		return function_exists( 'sodium_crypto_secretbox' ) || function_exists( 'openssl_encrypt' );
	}

	/**
	 * URL-safe base64 without padding.
	 *
	 * @param string $raw Raw bytes.
	 * @return string
	 */
	private static function b64( string $raw ): string {
		// phpcs:ignore WordPress.PHP.DiscouragedPHPFunctions.obfuscation_base64_encode -- URL-safe transport encoding for binary key material, not obfuscation of code.
		return rtrim( strtr( base64_encode( $raw ), '+/', '-_' ), '=' );
	}

	/**
	 * Reverse of b64().
	 *
	 * @param string $encoded Encoded string.
	 * @return string|null Raw bytes, or null when not valid base64.
	 */
	private static function unb64( string $encoded ): ?string {
		$padded = strtr( $encoded, '-_', '+/' );
		$padded = str_pad( $padded, (int) ( 4 * ceil( strlen( $padded ) / 4 ) ), '=', STR_PAD_RIGHT );
		// phpcs:ignore WordPress.PHP.DiscouragedPHPFunctions.obfuscation_base64_decode -- reverses b64() above; strict mode, and the caller handles false.
		$raw = base64_decode( $padded, true );

		return false === $raw ? null : $raw;
	}
}
