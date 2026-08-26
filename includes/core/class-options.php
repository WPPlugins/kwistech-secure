<?php
/**
 * Plugin settings: defaults, typed access, and allow-list sanitisation.
 *
 * Every value that reaches this class crosses a trust boundary (SSDLC §3.1), so nothing is
 * stored without being coerced to a known type and clamped to a known domain. Unknown keys
 * are dropped rather than passed through — allow-list, not deny-list.
 *
 * @package Kwistech\Secure
 */

declare( strict_types = 1 );

namespace Kwistech\Secure;

defined( 'ABSPATH' ) || exit;

/**
 * Typed, allow-listed settings store.
 */
final class Options {

	public const OPTION_SETTINGS = 'kwistech_secure_settings';

	/**
	 * Cached settings for the current request.
	 *
	 * @var array<string,mixed>|null
	 */
	private static $cache = null;

	/**
	 * Secure-by-default configuration (SSDLC §0.3).
	 *
	 * Two controls deliberately default to OFF; both are documented deviations, see
	 * docs/security/threat-model-kwistech-secure.md §Deviations:
	 *
	 *  - `login_slug_enabled`  — cannot be "on" without an operator-chosen slug, and turning
	 *    it on blind would risk the admin lockout the brief explicitly forbids.
	 *  - `totp_enabled`        — enabling TOTP for administrators before any of them has
	 *    enrolled an authenticator would lock every administrator out. The brief calls TOTP
	 *    "optional"; the 2FA *nudge* is what defaults on.
	 *
	 * @return array<string,mixed>
	 */
	public static function defaults(): array {
		return array(
			// 1. Disable the theme/plugin file editor.
			'disable_file_editor'          => true,

			// 2. Force SSL for admin — only applied when the site is already on HTTPS.
			'force_ssl_admin'              => true,

			// 3. Login lockout.
			'login_lockout_enabled'        => true,
			'login_lockout_max_attempts'   => 5,
			'login_lockout_window_minutes' => 15,
			'login_lockout_minutes'        => 15,
			'login_generic_errors'         => true,
			'login_trust_proxy_header'     => '', // '' | X-Forwarded-For | CF-Connecting-IP | True-Client-IP | X-Real-IP

			// 4. 2FA.
			'mfa_nudge_enabled'            => true,
			'totp_enabled'                 => false,

			// 5. Login slug.
			'login_slug_enabled'           => false,
			'login_slug'                   => '',

			// 6. Application passwords — count only, never values.
			'app_passwords_report'         => true,

			// 7. XML-RPC.
			'xmlrpc_disabled'              => true,

			// 8. Generator / version fingerprints.
			'hide_generator'               => true,

			// 9. unfiltered_html: 'non_admins' | 'everyone' | 'off'.
			'disallow_unfiltered_html'     => 'non_admins',

			// 10. Username discovery. On by default: it closes four anonymous read paths and
			// breaks nothing a signed-in editor uses.
			'block_user_enumeration'       => true,

			// 11. Response headers. On by default, and it never overwrites a header the
			// server or CDN already sends.
			'security_headers_enabled'     => true,

			// 12. Password policy. On by default because it only ever applies at the moment a
			// password is set -- it cannot lock anybody out of an account they already have.
			'password_policy_enabled'      => true,
			'password_min_length'          => 12,
		);
	}

	/**
	 * All settings, defaults merged under stored values.
	 *
	 * @return array<string,mixed>
	 */
	public static function all(): array {
		if ( null !== self::$cache ) {
			return self::$cache;
		}

		$stored = get_option( self::OPTION_SETTINGS, array() );

		if ( ! is_array( $stored ) ) {
			$stored = array();
		}

		self::$cache = self::sanitize( array_merge( self::defaults(), $stored ) );

		return self::$cache;
	}

	/**
	 * Read one setting.
	 *
	 * @param string $key     Setting key.
	 * @param mixed  $fallback Fallback when the key is unknown.
	 * @return mixed
	 */
	public static function get( string $key, $fallback = null ) {
		$all = self::all();

		return array_key_exists( $key, $all ) ? $all[ $key ] : $fallback;
	}

	/**
	 * Read one setting as a strict boolean.
	 *
	 * @param string $key Setting key.
	 * @return bool
	 */
	public static function bool( string $key ): bool {
		return true === self::get( $key, false );
	}

	/**
	 * Read one setting as an integer.
	 *
	 * @param string $key Setting key.
	 * @return int
	 */
	public static function int( string $key ): int {
		return (int) self::get( $key, 0 );
	}

	/**
	 * Read one setting as a string.
	 *
	 * @param string $key Setting key.
	 * @return string
	 */
	public static function str( string $key ): string {
		$value = self::get( $key, '' );

		return is_scalar( $value ) ? (string) $value : '';
	}

	/**
	 * Persist a sanitised settings array and write an audit entry per changed key.
	 *
	 * @param array<string,mixed> $changes Partial settings to merge in.
	 * @param string              $reason  Short operator-facing reason, recorded in the log.
	 * @return array<string,mixed> The settings as stored.
	 */
	public static function update( array $changes, string $reason = '' ): array {
		$before = self::all();
		$after  = self::sanitize( array_merge( $before, $changes ) );

		update_option( self::OPTION_SETTINGS, $after, false );
		self::$cache = $after;

		foreach ( $after as $key => $value ) {
			if ( self::stringify( $before[ $key ] ?? null ) === self::stringify( $value ) ) {
				continue;
			}

			Audit_Log::record(
				'setting.changed',
				$key,
				array(
					'old'     => self::stringify( $before[ $key ] ?? null ),
					'new'     => self::stringify( $value ),
					'context' => array( 'reason' => $reason ),
				)
			);
		}

		return $after;
	}

	/**
	 * Coerce every known key to its declared type and drop unknown keys.
	 *
	 * @param array<string,mixed> $input Raw settings.
	 * @return array<string,mixed>
	 */
	public static function sanitize( array $input ): array {
		$defaults = self::defaults();
		$out      = array();

		$booleans = array(
			'disable_file_editor',
			'force_ssl_admin',
			'login_lockout_enabled',
			'login_generic_errors',
			'mfa_nudge_enabled',
			'totp_enabled',
			'login_slug_enabled',
			'app_passwords_report',
			'xmlrpc_disabled',
			'hide_generator',
			'block_user_enumeration',
			'security_headers_enabled',
			'password_policy_enabled',
		);

		foreach ( $defaults as $key => $default ) {
			$value = array_key_exists( $key, $input ) ? $input[ $key ] : $default;

			if ( in_array( $key, $booleans, true ) ) {
				$out[ $key ] = self::to_bool( $value );
				continue;
			}

			switch ( $key ) {
				case 'login_lockout_max_attempts':
					$out[ $key ] = self::clamp_int( $value, 3, 20, (int) $default );
					break;

				case 'login_lockout_window_minutes':
					$out[ $key ] = self::clamp_int( $value, 1, 1440, (int) $default );
					break;

				case 'password_min_length':
					$out[ $key ] = self::clamp_int( $value, 8, 64, (int) $default );
					break;

				case 'login_lockout_minutes':
					$out[ $key ] = self::clamp_int( $value, 1, 10080, (int) $default );
					break;

				case 'login_trust_proxy_header':
					$out[ $key ] = self::allow_list(
						$value,
						array( '', 'X-Forwarded-For', 'CF-Connecting-IP', 'True-Client-IP', 'X-Real-IP' ),
						''
					);
					break;

				case 'disallow_unfiltered_html':
					$out[ $key ] = self::allow_list( $value, array( 'non_admins', 'everyone', 'off' ), 'non_admins' );
					break;

				case 'login_slug':
					$out[ $key ] = self::sanitize_login_slug( $value );
					break;

				default:
					$out[ $key ] = self::sanitize_text( $value, 191 );
					break;
			}
		}

		return $out;
	}

	/**
	 * Strict-ish boolean coercion that treats the usual HTML form values correctly.
	 *
	 * @param mixed $value Raw value.
	 * @return bool
	 */
	private static function to_bool( $value ): bool {
		if ( is_bool( $value ) ) {
			return $value;
		}

		if ( is_string( $value ) ) {
			return in_array( strtolower( trim( $value ) ), array( '1', 'true', 'yes', 'on' ), true );
		}

		return (bool) $value;
	}

	/**
	 * Integer clamped to an inclusive range, falling back when non-numeric.
	 *
	 * @param mixed $value    Raw value.
	 * @param int   $min      Lower bound.
	 * @param int   $max      Upper bound.
	 * @param int   $fallback Value used when input is not numeric.
	 * @return int
	 */
	private static function clamp_int( $value, int $min, int $max, int $fallback ): int {
		if ( ! is_numeric( $value ) ) {
			return $fallback;
		}

		return max( $min, min( $max, (int) $value ) );
	}

	/**
	 * Return the value only if it is in the allow-list.
	 *
	 * @param mixed         $value    Raw value.
	 * @param array<string> $allowed  Permitted values.
	 * @param string        $fallback Value used when not permitted.
	 * @return string
	 */
	private static function allow_list( $value, array $allowed, string $fallback ): string {
		$value = is_scalar( $value ) ? (string) $value : '';

		return in_array( $value, $allowed, true ) ? $value : $fallback;
	}

	/**
	 * Trim, strip tags, and cap a free-text field.
	 *
	 * Public because add-ons validate their own settings with it (ADR-0005). Sharing the
	 * helper rather than letting each plugin write its own is the point: duplicated
	 * validation drifts, and drifted validation is how a value ends up sanitised one way on
	 * save and another on read. Same reasoning for `sanitize_date()` and
	 * `sanitize_exceptions()` below.
	 *
	 * @param mixed $value  Raw value.
	 * @param int   $length Maximum characters retained.
	 * @return string
	 */
	public static function sanitize_text( $value, int $length ): string {
		if ( is_array( $value ) ) {
			return '';
		}

		$value = sanitize_text_field( (string) $value );

		if ( function_exists( 'mb_substr' ) ) {
			return mb_substr( $value, 0, $length );
		}

		return substr( $value, 0, $length );
	}

	/**
	 * A login slug must be a single safe path segment that cannot collide with core paths.
	 *
	 * @param mixed $value Raw value.
	 * @return string Empty string when invalid.
	 */
	public static function sanitize_login_slug( $value ): string {
		if ( ! is_scalar( $value ) ) {
			return '';
		}

		$slug = strtolower( trim( (string) $value ) );
		$slug = trim( $slug, "/ \t\n\r\0\x0B" );

		if ( '' === $slug ) {
			return '';
		}

		// Single segment, lowercase alphanumerics plus dash/underscore, 3-64 chars.
		if ( 1 !== preg_match( '/^[a-z0-9][a-z0-9_-]{2,63}$/', $slug ) ) {
			return '';
		}

		$reserved = array(
			'wp-admin',
			'wp-login',
			'wp-content',
			'wp-includes',
			'wp-json',
			'admin',
			'login',
			'feed',
			'rss',
			'sitemap',
			'robots',
			'index',
			'xmlrpc',
			'wp-cron',
			'wp-signup',
			'wp-activate',
			'wp-trackback',
			'wp-comments-post',
		);

		if ( in_array( $slug, $reserved, true ) ) {
			return '';
		}

		return $slug;
	}

	/**
	 * Accept only a real calendar date in YYYY-MM-DD form, not in the future.
	 *
	 * @param mixed $value Raw value.
	 * @return string Empty string when invalid.
	 */
	public static function sanitize_date( $value ): string {
		if ( ! is_scalar( $value ) ) {
			return '';
		}

		$date = trim( (string) $value );

		if ( '' === $date ) {
			return '';
		}

		if ( 1 !== preg_match( '/^(\d{4})-(\d{2})-(\d{2})$/', $date, $m ) ) {
			return '';
		}

		if ( ! checkdate( (int) $m[2], (int) $m[3], (int) $m[1] ) ) {
			return '';
		}

		// A restore test cannot have happened tomorrow (PI1.2 business-correctness).
		if ( $date > Clock::today() ) {
			return '';
		}

		return $date;
	}

	/**
	 * Normalise the operator-accepted exception list.
	 *
	 * @param mixed $value Raw value.
	 * @return array<int,array<string,string>>
	 */
	public static function sanitize_exceptions( $value ): array {
		if ( ! is_array( $value ) ) {
			return array();
		}

		$out = array();

		foreach ( array_values( $value ) as $row ) {
			if ( ! is_array( $row ) ) {
				continue;
			}

			$control = self::sanitize_text( $row['control'] ?? '', 120 );
			$reason  = self::sanitize_text( $row['reason'] ?? '', 500 );

			if ( '' === $control || '' === $reason ) {
				continue;
			}

			$out[] = array(
				'control'     => $control,
				'reason'      => $reason,
				'accepted_by' => self::sanitize_text( $row['accepted_by'] ?? '', 120 ),
				'accepted_on' => self::sanitize_date( $row['accepted_on'] ?? '' ),
				'review_by'   => self::sanitize_future_date( $row['review_by'] ?? '' ),
			);

			// Cap the list so a hostile or fat-fingered paste cannot bloat the option row.
			if ( count( $out ) >= 50 ) {
				break;
			}
		}

		return $out;
	}

	/**
	 * A date that may be in the future (used for exception review dates).
	 *
	 * @param mixed $value Raw value.
	 * @return string
	 */
	private static function sanitize_future_date( $value ): string {
		if ( ! is_scalar( $value ) ) {
			return '';
		}

		$date = trim( (string) $value );

		if ( 1 !== preg_match( '/^(\d{4})-(\d{2})-(\d{2})$/', $date, $m ) ) {
			return '';
		}

		return checkdate( (int) $m[2], (int) $m[3], (int) $m[1] ) ? $date : '';
	}

	/**
	 * Stable scalar rendering used for audit-log diffing.
	 *
	 * @param mixed $value Raw value.
	 * @return string
	 */
	private static function stringify( $value ): string {
		if ( is_bool( $value ) ) {
			return $value ? 'true' : 'false';
		}

		if ( is_array( $value ) ) {
			return (string) wp_json_encode( $value );
		}

		return is_scalar( $value ) ? (string) $value : '';
	}

	/**
	 * Drop the request-level cache. Test seam.
	 *
	 * @return void
	 */
	public static function flush_cache(): void {
		self::$cache = null;
	}
}
