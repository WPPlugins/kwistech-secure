<?php
/**
 * Hardening registry.
 *
 * Owns the list of controls and nothing else. Adding a control means adding one line
 * here and one class — no changes to the dashboard, the evidence pack, or the settings form.
 *
 * @package Kwistech\Secure
 */

declare( strict_types = 1 );

namespace Kwistech\Secure\Hardening;

defined( 'ABSPATH' ) || exit;

/**
 * Builds and registers every hardening control.
 */
final class Hardening_Manager {

	/**
	 * Instantiated controls, keyed by id.
	 *
	 * @var array<string,Control>|null
	 */
	private static $controls = null;

	/**
	 * All controls, in the order the brief lists them.
	 *
	 * @return array<string,Control>
	 */
	public static function controls(): array {
		if ( null !== self::$controls ) {
			return self::$controls;
		}

		$controls = array(
			new File_Editor(),          // 1
			new Force_Ssl_Admin(),      // 2
			new Login_Lockout(),        // 3
			new Two_Factor(),           // 4
			new Login_Slug(),           // 5
			new Application_Passwords(), // 6
			new Xmlrpc(),               // 7
			new Generator(),            // 8
			new Unfiltered_Html(),      // 9
			new User_Enumeration(),     // 10
			new Security_Headers(),     // 11
			new Password_Policy(),      // 12
		);

		self::$controls = array();

		foreach ( $controls as $control ) {
			self::$controls[ $control->id() ] = $control;
		}

		return self::$controls;
	}

	/**
	 * Fetch one control by id.
	 *
	 * @param string $id Control id.
	 * @return Control|null
	 */
	public static function get( string $id ): ?Control {
		$controls = self::controls();

		return $controls[ $id ] ?? null;
	}

	/**
	 * Register every control's hooks.
	 *
	 * @return void
	 */
	public function register(): void {
		foreach ( self::controls() as $control ) {
			$control->register();
		}
	}

	/**
	 * Status of every control, for the dashboard and the evidence pack.
	 *
	 * @return array<int,array{id:string,label:string,enabled:bool,state:string,detail:string}>
	 */
	public static function status_report(): array {
		$report = array();

		foreach ( self::controls() as $control ) {
			$status = $control->status();

			$report[] = array(
				'id'      => $control->id(),
				'label'   => $control->label(),
				'enabled' => $control->is_enabled(),
				'state'   => $status['state'],
				'detail'  => $status['detail'],
			);
		}

		return $report;
	}

	/**
	 * Drop the cached control list. Test seam.
	 *
	 * @return void
	 */
	public static function flush(): void {
		self::$controls = null;
	}
}
