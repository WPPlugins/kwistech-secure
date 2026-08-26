<?php
/**
 * RFC 6238 time-based one-time passwords (and the RFC 4226 HOTP underneath).
 *
 * This is an implementation of a published standard on top of the platform's `hash_hmac`,
 * not home-made cryptography (SSDLC §3.6 forbids the latter, not the former). The class is
 * pure — no WordPress, no storage, no clock of its own — so it can be verified directly
 * against the RFC 6238 Appendix B test vectors, which tests/unit/TotpTest.php does.
 *
 * Design points that matter for security:
 *
 *  - Comparison is `hash_equals`, so a wrong code cannot be recovered a character at a time.
 *  - `verify()` returns the *matched counter*, not just true. The caller must persist it and
 *    refuse any counter less than or equal to the last accepted one, otherwise a code stays
 *    replayable for its whole 30-second step (and for the ±1 step drift window on top).
 *  - The drift window is ±1 step (90 seconds total). Wider windows are a common footgun:
 *    they multiply the online-guessing surface for no real usability gain.
 *
 * @package Kwistech\Secure
 */

declare( strict_types = 1 );

namespace Kwistech\Secure;

defined( 'ABSPATH' ) || exit;

/**
 * Time-based one-time password primitives.
 */
final class Totp {

	public const ALPHABET  = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
	public const PERIOD    = 30;
	public const DIGITS    = 6;
	public const ALGORITHM = 'sha1';

	/**
	 * Generate a new shared secret.
	 *
	 * 20 bytes (160 bits) is the RFC 4226 recommended length and what every authenticator
	 * app expects.
	 *
	 * @param int $bytes Secret length in bytes.
	 * @return string Base32 secret, unpadded.
	 * @throws \Exception When the platform CSPRNG is unavailable.
	 */
	public static function generate_secret( int $bytes = 20 ): string {
		return self::base32_encode( random_bytes( max( 16, $bytes ) ) );
	}

	/**
	 * The HOTP value for an explicit counter.
	 *
	 * @param string $secret_base32 Shared secret, base32.
	 * @param int    $counter       Moving factor.
	 * @param int    $digits        Output length.
	 * @return string Zero-padded numeric string, or '' when the secret is unusable.
	 */
	public static function hotp( string $secret_base32, int $counter, int $digits = self::DIGITS ): string {
		$key = self::base32_decode( $secret_base32 );

		if ( null === $key || '' === $key ) {
			return '';
		}

		// 8-byte big-endian counter. pack('J') needs 64-bit PHP; build it by hand so the
		// code behaves identically on a 32-bit host.
		$binary = '';
		$value  = $counter;

		for ( $i = 7; $i >= 0; $i-- ) {
			$binary = chr( $value & 0xFF ) . $binary;
			$value  = (int) ( $value >> 8 );
		}

		$hash = hash_hmac( self::ALGORITHM, $binary, $key, true );

		// Dynamic truncation (RFC 4226 §5.3).
		$offset = ord( $hash[ strlen( $hash ) - 1 ] ) & 0x0F;

		$truncated = ( ( ord( $hash[ $offset ] ) & 0x7F ) << 24 )
			| ( ( ord( $hash[ $offset + 1 ] ) & 0xFF ) << 16 )
			| ( ( ord( $hash[ $offset + 2 ] ) & 0xFF ) << 8 )
			| ( ord( $hash[ $offset + 3 ] ) & 0xFF );

		$modulo = (int) pow( 10, $digits );

		return str_pad( (string) ( $truncated % $modulo ), $digits, '0', STR_PAD_LEFT );
	}

	/**
	 * The TOTP value at a point in time.
	 *
	 * @param string $secret_base32 Shared secret, base32.
	 * @param int    $timestamp     Unix timestamp.
	 * @param int    $digits        Output length.
	 * @return string
	 */
	public static function at( string $secret_base32, int $timestamp, int $digits = self::DIGITS ): string {
		return self::hotp( $secret_base32, self::counter_for( $timestamp ), $digits );
	}

	/**
	 * Time step for a timestamp.
	 *
	 * @param int $timestamp Unix timestamp.
	 * @return int
	 */
	public static function counter_for( int $timestamp ): int {
		return (int) floor( $timestamp / self::PERIOD );
	}

	/**
	 * Verify a submitted code against a small drift window.
	 *
	 * @param string $secret_base32 Shared secret, base32.
	 * @param string $code          Submitted code; separators and spaces are tolerated.
	 * @param int    $timestamp     Current Unix timestamp.
	 * @param int    $window        Steps of drift accepted either side.
	 * @param int    $min_counter   Reject any counter <= this (replay protection). 0 disables.
	 * @return int|null The accepted counter, or null when the code is not valid.
	 */
	public static function verify( string $secret_base32, string $code, int $timestamp, int $window = 1, int $min_counter = 0 ): ?int {
		$code = preg_replace( '/[^0-9]/', '', $code ) ?? '';

		if ( strlen( $code ) !== self::DIGITS ) {
			return null;
		}

		$current = self::counter_for( $timestamp );
		$window  = max( 0, min( 4, $window ) );

		for ( $offset = -$window; $offset <= $window; $offset++ ) {
			$counter = $current + $offset;

			if ( $counter < 0 || $counter <= $min_counter ) {
				continue;
			}

			$expected = self::hotp( $secret_base32, $counter );

			if ( '' === $expected ) {
				return null;
			}

			if ( hash_equals( $expected, $code ) ) {
				return $counter;
			}
		}

		return null;
	}

	/**
	 * Build the `otpauth://` provisioning URI an authenticator app scans or accepts as text.
	 *
	 * @param string $secret_base32 Shared secret, base32.
	 * @param string $account       Account label, usually the user's login or email.
	 * @param string $issuer        Issuer label, usually the site name.
	 * @return string
	 */
	public static function provisioning_uri( string $secret_base32, string $account, string $issuer ): string {
		$account = self::sanitise_label( $account );
		$issuer  = self::sanitise_label( $issuer );

		$query = http_build_query(
			array(
				'secret'    => $secret_base32,
				'issuer'    => $issuer,
				'algorithm' => strtoupper( self::ALGORITHM ),
				'digits'    => self::DIGITS,
				'period'    => self::PERIOD,
			),
			'',
			'&',
			PHP_QUERY_RFC3986
		);

		return 'otpauth://totp/' . rawurlencode( $issuer ) . ':' . rawurlencode( $account ) . '?' . $query;
	}

	/**
	 * Group a base32 secret into readable four-character blocks for manual entry.
	 *
	 * @param string $secret_base32 Shared secret.
	 * @return string
	 */
	public static function format_for_display( string $secret_base32 ): string {
		return trim( (string) chunk_split( $secret_base32, 4, ' ' ) );
	}

	/**
	 * Strip characters that break an otpauth label.
	 *
	 * @param string $label Raw label.
	 * @return string
	 */
	private static function sanitise_label( string $label ): string {
		$label = str_replace( array( ':', '?', '#', '&', '/' ), ' ', $label );
		$label = preg_replace( '/\s+/', ' ', $label ) ?? '';

		return trim( substr( $label, 0, 64 ) );
	}

	/*
	 * ---------------------------------------------------------------------
	 * Base32 (RFC 4648)
	 * ---------------------------------------------------------------------
	 */

	/**
	 * Encode raw bytes as unpadded base32.
	 *
	 * @param string $raw Raw bytes.
	 * @return string
	 */
	public static function base32_encode( string $raw ): string {
		if ( '' === $raw ) {
			return '';
		}

		$bits = '';

		for ( $i = 0, $len = strlen( $raw ); $i < $len; $i++ ) {
			$bits .= str_pad( decbin( ord( $raw[ $i ] ) ), 8, '0', STR_PAD_LEFT );
		}

		$out = '';

		foreach ( str_split( $bits, 5 ) as $chunk ) {
			$chunk = str_pad( $chunk, 5, '0', STR_PAD_RIGHT );
			$out  .= self::ALPHABET[ (int) bindec( $chunk ) ];
		}

		return $out;
	}

	/**
	 * Decode base32 to raw bytes.
	 *
	 * @param string $encoded Base32 string; padding, spaces and case are tolerated.
	 * @return string|null Raw bytes, or null when the input contains invalid characters.
	 */
	public static function base32_decode( string $encoded ): ?string {
		$encoded = strtoupper( preg_replace( '/[\s=]/', '', $encoded ) ?? '' );

		if ( '' === $encoded ) {
			return null;
		}

		$bits = '';

		for ( $i = 0, $len = strlen( $encoded ); $i < $len; $i++ ) {
			$index = strpos( self::ALPHABET, $encoded[ $i ] );

			if ( false === $index ) {
				return null;
			}

			$bits .= str_pad( decbin( $index ), 5, '0', STR_PAD_LEFT );
		}

		$out = '';

		foreach ( str_split( $bits, 8 ) as $byte ) {
			// A trailing partial group is base32 padding, not data — drop it.
			if ( 8 !== strlen( $byte ) ) {
				break;
			}

			$out .= chr( (int) bindec( $byte ) );
		}

		return $out;
	}
}
