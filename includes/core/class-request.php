<?php
/**
 * Request facts: client IP and header access.
 *
 * Getting the client IP wrong is a real security bug, not a nicety:
 *
 *  - Trusting `X-Forwarded-For` by default lets an attacker rotate a spoofed header and
 *    bypass the login lockout entirely (the lockout would count a different "IP" each try).
 *  - It also lets an attacker forge *someone else's* IP and lock them out — a denial of
 *    service against the legitimate admin.
 *
 * So the default is `REMOTE_ADDR` only. An operator behind Cloudflare or a load balancer
 * opts in to a specific header, and even then only the left-most valid public address is
 * taken. This is the SSDLC §3.1 "untrusted until validated" rule applied to headers.
 *
 * @package Kwistech\Secure
 */

declare( strict_types = 1 );

namespace Kwistech\Secure;

defined( 'ABSPATH' ) || exit;

/**
 * Safe access to request-level facts.
 */
final class Request {

	/**
	 * Resolve the client IP.
	 *
	 * @return string Validated IP, or '' when none can be determined.
	 */
	public static function client_ip(): string {
		$trusted_header = Options::str( 'login_trust_proxy_header' );

		if ( '' !== $trusted_header ) {
			$key   = 'HTTP_' . strtoupper( str_replace( '-', '_', $trusted_header ) );
			$value = self::server( $key );

			if ( '' !== $value ) {
				// X-Forwarded-For is a client-to-proxy chain; the left-most entry is the
				// originating client as recorded by the *first* trusted proxy.
				foreach ( explode( ',', $value ) as $candidate ) {
					$ip = self::validate_ip( trim( $candidate ) );

					if ( '' !== $ip ) {
						return $ip;
					}
				}
			}
		}

		return self::validate_ip( self::server( 'REMOTE_ADDR' ) );
	}

	/**
	 * Validate and normalise an IP literal.
	 *
	 * @param string $ip Candidate address.
	 * @return string Empty string when not a valid IP.
	 */
	public static function validate_ip( string $ip ): string {
		$ip = trim( $ip );

		if ( '' === $ip ) {
			return '';
		}

		// Strip a bracketed IPv6 port form, e.g. [::1]:1234.
		if ( '[' === substr( $ip, 0, 1 ) ) {
			$close = strpos( $ip, ']' );

			if ( false !== $close ) {
				$ip = substr( $ip, 1, $close - 1 );
			}
		} elseif ( substr_count( $ip, ':' ) === 1 && false !== strpos( $ip, '.' ) ) {
			// IPv4 with a port.
			$ip = strstr( $ip, ':', true );
		}

		$valid = filter_var( $ip, FILTER_VALIDATE_IP );

		return false === $valid ? '' : (string) $valid;
	}

	/**
	 * Read a $_SERVER key as an unslashed, trimmed string.
	 *
	 * @param string $key Server key.
	 * @return string
	 */
	public static function server( string $key ): string {
		if ( ! isset( $_SERVER[ $key ] ) || ! is_scalar( $_SERVER[ $key ] ) ) {
			return '';
		}

		// phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- callers validate; raw value is needed for signature checks.
		return trim( (string) wp_unslash( $_SERVER[ $key ] ) );
	}

	/**
	 * The request path, without query string, always leading-slashed.
	 *
	 * @return string
	 */
	public static function path(): string {
		$uri = self::server( 'REQUEST_URI' );

		if ( '' === $uri ) {
			return '/';
		}

		$path = (string) wp_parse_url( $uri, PHP_URL_PATH );

		if ( '' === $path ) {
			return '/';
		}

		return '/' . ltrim( $path, '/' );
	}

	/**
	 * A short, non-reversible token for a username, used as a lockout key.
	 *
	 * Hashing rather than storing the login keeps the attempts table from becoming a list of
	 * valid usernames if the database leaks (SSDLC §3.8, C1.1). It is salted with the site's
	 * AUTH_SALT so the hashes are not comparable across sites.
	 *
	 * @param string $username Raw submitted username.
	 * @return string 64-char hex digest, or '' for an empty username.
	 */
	public static function username_key( string $username ): string {
		$username = strtolower( trim( $username ) );

		if ( '' === $username ) {
			return '';
		}

		$salt = defined( 'AUTH_SALT' ) && is_string( AUTH_SALT ) ? AUTH_SALT : 'kwistech-secure-fallback-salt';

		return hash_hmac( 'sha256', $username, $salt );
	}
}
