<?php
/**
 * Control 6 — report application passwords by count only.
 *
 * Application passwords matter to this plugin for one reason: they are a **second credential
 * that bypasses interactive two-factor**, because there is no prompt to attach a code to.
 * An administrator with 2FA on and three forgotten application passwords lying around has
 * three ways in that skip the second factor entirely. A broker's questionnaire will ask
 * whether MFA is enforced; the honest answer depends on this number.
 *
 * This control never reads, displays, exports, or writes a password value — not even the
 * stored hash. It counts them, notes when each was last used, and stops.
 *
 * @package Kwistech\Secure
 */

declare( strict_types = 1 );

namespace Kwistech\Secure\Hardening;

use Kwistech\Secure\Options;
use WP_Application_Passwords;

defined( 'ABSPATH' ) || exit;

/**
 * Application-password inventory.
 */
final class Application_Passwords extends Control {

	/**
	 * {@inheritDoc}
	 */
	public function id(): string {
		return 'app_passwords';
	}

	/**
	 * {@inheritDoc}
	 */
	public function label(): string {
		return __( 'Application password inventory', 'kwistech-secure' );
	}

	/**
	 * {@inheritDoc}
	 */
	public function description(): string {
		return __( 'Counts application passwords per user. These sign in without a two-factor prompt, so stale ones weaken MFA. Values are never read or shown.', 'kwistech-secure' );
	}

	/**
	 * {@inheritDoc}
	 */
	public function is_enabled(): bool {
		return Options::bool( 'app_passwords_report' );
	}

	/**
	 * Read-only control: nothing to hook.
	 *
	 * @return void
	 */
	public function register(): void {
	}

	/**
	 * Are application passwords usable on this site at all?
	 *
	 * @return bool
	 */
	public static function feature_available(): bool {
		return class_exists( WP_Application_Passwords::class )
			&& function_exists( 'wp_is_application_passwords_available' )
			&& wp_is_application_passwords_available();
	}

	/**
	 * Per-user counts, with the most recent use.
	 *
	 * Returns metadata only — never `password`, which is the stored hash.
	 *
	 * @return array<int,array{user_id:int,login:string,count:int,last_used:string}>
	 */
	public static function inventory(): array {
		if ( ! class_exists( WP_Application_Passwords::class ) ) {
			return array();
		}

		$users = get_users(
			array(
				'fields'  => array( 'ID', 'user_login' ),
				'number'  => 500,
				'orderby' => 'ID',
			)
		);

		$out = array();

		foreach ( $users as $user ) {
			$passwords = WP_Application_Passwords::get_user_application_passwords( (int) $user->ID );

			if ( ! is_array( $passwords ) || array() === $passwords ) {
				continue;
			}

			$last_used = 0;

			foreach ( $passwords as $item ) {
				if ( isset( $item['last_used'] ) && is_numeric( $item['last_used'] ) ) {
					$last_used = max( $last_used, (int) $item['last_used'] );
				}
			}

			$out[] = array(
				'user_id'   => (int) $user->ID,
				'login'     => (string) $user->user_login,
				'count'     => count( $passwords ),
				'last_used' => $last_used > 0 ? gmdate( 'Y-m-d', $last_used ) : '',
			);
		}

		return $out;
	}

	/**
	 * Total application passwords across the site.
	 *
	 * @return int
	 */
	public static function total(): int {
		$total = 0;

		foreach ( self::inventory() as $row ) {
			$total += $row['count'];
		}

		return $total;
	}

	/**
	 * {@inheritDoc}
	 */
	public function status(): array {
		if ( ! $this->is_enabled() ) {
			return $this->result( self::OFF, __( 'Application passwords are not being reported.', 'kwistech-secure' ) );
		}

		if ( ! self::feature_available() ) {
			return $this->result( self::PASS, __( 'Application passwords are disabled on this site, so none can exist.', 'kwistech-secure' ) );
		}

		$inventory = self::inventory();
		$total     = 0;

		foreach ( $inventory as $row ) {
			$total += $row['count'];
		}

		if ( 0 === $total ) {
			return $this->result( self::PASS, __( 'No application passwords exist on this site.', 'kwistech-secure' ) );
		}

		return $this->result(
			self::UNKNOWN,
			sprintf(
				/* translators: 1: number of application passwords, 2: number of users */
				_n(
					'%1$d application password exists, held by %2$d user. Confirm each one is still needed — they sign in without a two-factor prompt.',
					'%1$d application passwords exist, held by %2$d users. Confirm each one is still needed — they sign in without a two-factor prompt.',
					$total,
					'kwistech-secure'
				),
				$total,
				count( $inventory )
			)
		);
	}
}
