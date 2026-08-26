<?php
/**
 * Last-login tracking.
 *
 * WordPress core does not record when a user last signed in, so "dormant accounts over 90
 * days" — section 3 of the evidence pack — is unanswerable without recording it. This class
 * records exactly one timestamp per user and nothing else.
 *
 * Because tracking only starts when this plugin is activated, the pack must not present an
 * absent timestamp as "never logged in". It reports **unknown** and says why. Overstating
 * what you know is the failure mode that makes an evidence document worthless.
 *
 * Other plugins already record this, so their values are read too rather than duplicated.
 *
 * @package Kwistech\Secure
 */

declare( strict_types = 1 );

namespace Kwistech\Secure;

use WP_User;

defined( 'ABSPATH' ) || exit;

/**
 * Records and reads user last-login times.
 */
final class User_Activity {

	public const META_LAST_LOGIN = 'kwistech_secure_last_login';

	/**
	 * Meta keys other plugins commonly use for the same fact.
	 *
	 * @var array<string,string> Meta key => format ('timestamp' or 'mysql').
	 */
	private const FOREIGN_META = array(
		'wfls-last-login' => 'timestamp', // Wordfence Login Security.
		'last_login'      => 'timestamp', // Several "last login" plugins.
		'wp_last_login'   => 'mysql',     // WP Last Login.
		'session_tokens'  => 'sessions',  // WordPress core session store.
	);

	/**
	 * Hook the login event.
	 *
	 * @return void
	 */
	public static function register(): void {
		add_action( 'wp_login', array( self::class, 'record_login' ), 10, 2 );
	}

	/**
	 * Store the login time.
	 *
	 * @param string       $user_login Login name (unused).
	 * @param WP_User|null $user       User object.
	 * @return void
	 */
	public static function record_login( $user_login = '', $user = null ): void {
		unset( $user_login );

		if ( ! $user instanceof WP_User ) {
			return;
		}

		update_user_meta( (int) $user->ID, self::META_LAST_LOGIN, (string) Clock::now() );
	}

	/**
	 * When did this user last sign in?
	 *
	 * @param int $user_id User id.
	 * @return array{timestamp:int,source:string} Timestamp 0 means unknown.
	 */
	public static function last_login( int $user_id ): array {
		$own = get_user_meta( $user_id, self::META_LAST_LOGIN, true );

		if ( is_numeric( $own ) && (int) $own > 0 ) {
			return array(
				'timestamp' => (int) $own,
				'source'    => 'kwistech-secure',
			);
		}

		foreach ( self::FOREIGN_META as $key => $format ) {
			$value = get_user_meta( $user_id, $key, true );

			if ( '' === $value || null === $value ) {
				continue;
			}

			$timestamp = self::interpret( $value, $format );

			if ( $timestamp > 0 ) {
				return array(
					'timestamp' => $timestamp,
					'source'    => $key,
				);
			}
		}

		return array(
			'timestamp' => 0,
			'source'    => '',
		);
	}

	/**
	 * Convert a foreign meta value into a Unix timestamp.
	 *
	 * @param mixed  $value  Stored value.
	 * @param string $format One of 'timestamp', 'mysql', 'sessions'.
	 * @return int Zero when the value cannot be interpreted.
	 */
	private static function interpret( $value, string $format ): int {
		if ( 'timestamp' === $format ) {
			return is_numeric( $value ) ? (int) $value : 0;
		}

		if ( 'mysql' === $format ) {
			if ( ! is_string( $value ) ) {
				return 0;
			}

			$parsed = strtotime( $value . ' UTC' );

			return false === $parsed ? 0 : (int) $parsed;
		}

		if ( 'sessions' === $format && is_array( $value ) ) {
			// Core session tokens carry a `login` timestamp. This only proves the session is
			// still live, so it is a lower-confidence source than a recorded login — but it
			// is better than "unknown" and the pack names its source.
			$latest = 0;

			foreach ( $value as $session ) {
				if ( is_array( $session ) && isset( $session['login'] ) && is_numeric( $session['login'] ) ) {
					$latest = max( $latest, (int) $session['login'] );
				}
			}

			return $latest;
		}

		return 0;
	}

	/**
	 * When did this plugin start tracking? Used to qualify "unknown" honestly.
	 *
	 * @return int Unix timestamp, or 0 when unknown.
	 */
	public static function tracking_since(): int {
		$installed = (string) get_option( Activator::OPTION_INSTALLED_AT, '' );

		if ( '' === $installed ) {
			return 0;
		}

		$parsed = strtotime( $installed . ' UTC' );

		return false === $parsed ? 0 : (int) $parsed;
	}
}
