<?php
/**
 * Composition root.
 *
 * Wires the three halves of the plugin — hardening, evidence, admin — and nothing else.
 * Kept thin on purpose: if you want to know what this plugin hooks into WordPress, this
 * file is the whole answer.
 *
 * Load-order note: hardening boots first and unconditionally, so the site stays hardened
 * whether or not it is licensed (an explicit requirement — a lapsed, missing or rejected
 * licence must never become a security outage).
 *
 * @package Kwistech\Secure
 */

declare( strict_types = 1 );

namespace Kwistech\Secure;

use Kwistech\Secure\Admin\Admin_Controller;
use Kwistech\Secure\Hardening\Hardening_Manager;

defined( 'ABSPATH' ) || exit;

/**
 * Singleton bootstrap.
 */
final class Plugin {

	public const CRON_DAILY = 'kwistech_secure_daily_maintenance';

	/**
	 * Timestamp of the last completed maintenance run.
	 */
	public const OPTION_LAST_RUN = 'kwistech_secure_last_maintenance_at';

	/**
	 * A "daily" job that has not run in this many hours is not running daily.
	 */
	public const MAINTENANCE_STALE_HOURS = 48;

	/**
	 * Singleton instance.
	 *
	 * @var Plugin|null
	 */
	private static $instance = null;

	/**
	 * Guard against double-booting.
	 *
	 * @var bool
	 */
	private $booted = false;

	/**
	 * Private constructor — use instance().
	 */
	private function __construct() {}

	/**
	 * Shared instance.
	 *
	 * @return Plugin
	 */
	public static function instance(): Plugin {
		if ( null === self::$instance ) {
			self::$instance = new self();
		}

		return self::$instance;
	}

	/**
	 * Register every hook.
	 *
	 * @return void
	 */
	public function boot(): void {
		if ( $this->booted ) {
			return;
		}

		$this->booted = true;

		// No load_plugin_textdomain() call. It has been discouraged since WordPress 4.6 and
		// is unnecessary for a directory-hosted plugin: core loads translations from
		// translate.wordpress.org automatically, keyed on the plugin slug. That only works
		// while Text Domain === slug === folder name, all three of which are `kwistech-secure`.

		// Schema drift is repaired on admin page loads, never on front-end requests — a
		// visitor should not be able to trigger DDL.
		add_action( 'admin_init', array( Schema::class, 'maybe_upgrade' ) );

		// 1. Hardening — always on, independent of licence state.
		( new Hardening_Manager() )->register();

		// Last-login tracking feeds the pack's dormant-account section; it is not a
		// hardening control, so it lives outside the toggle set and always runs.
		User_Activity::register();

		// 2. Admin UI.
		//
		// Note what is absent: no REST route, no outbound HTTP, no front-end hooks beyond
		// the hardening filters above. Since entitlement became an offline signature check
		// (ADR-0004) this plugin has no network surface of its own at all.
		if ( is_admin() ) {
			( new Admin_Controller() )->register();
		}

		// 3. Scheduled maintenance: retention sweeps.
		add_action( self::CRON_DAILY, array( $this, 'run_daily_maintenance' ) );
		add_action( 'init', array( $this, 'ensure_cron_scheduled' ) );
	}

	/**
	 * Make sure the daily job exists, including on sites where activation ran before an
	 * upgrade added it.
	 *
	 * @return void
	 */
	public function ensure_cron_scheduled(): void {
		if ( ! wp_next_scheduled( self::CRON_DAILY ) ) {
			wp_schedule_event( Clock::now() + HOUR_IN_SECONDS, 'daily', self::CRON_DAILY );
		}
	}

	/**
	 * Daily retention work.
	 *
	 * Deleting expired personal data is a control, so it logs what it did (P4 evidence).
	 *
	 * @return void
	 */
	public function run_daily_maintenance(): void {
		$attempts = Hardening\Login_Lockout::purge_expired();
		$audit    = Audit_Log::purge_expired();

		// Recorded whether or not anything was deleted: the useful signal is that the sweep
		// *ran*, not that it found work. See maintenance_health() for why that matters.
		update_option( self::OPTION_LAST_RUN, Clock::sql_utc(), false );

		Logger::info(
			'daily maintenance complete',
			array(
				'attempts_deleted' => $attempts,
				'audit_deleted'    => $audit,
			)
		);

		// Add-ons attach their own sweeps to CRON_DAILY directly rather than through this
		// method, so a fatal in one cannot prevent this plugin's own retention from running.
		// The evidence add-on deletes expired packs that way (ADR-0005).
	}

	/**
	 * Is the daily maintenance job actually running?
	 *
	 * This exists because WP-Cron is not a cron. It only fires when someone loads a page, so
	 * on a quiet brochure site — exactly the kind of site this plugin is sold to — it can go
	 * days or weeks without running, and it fails silently when it does.
	 *
	 * That is not a cosmetic problem here. The daily job is what deletes evidence packs after
	 * 90 days, and those packs contain staff names and email addresses. If it never runs, the
	 * personal data simply stays on disk while the pack itself, the settings screen and the
	 * privacy notice all continue to state that it is deleted. The product would be making a
	 * false statement about its own behaviour, which is worse than not having the control.
	 *
	 * So the state is measured rather than assumed, surfaced as an admin notice, and reported
	 * honestly in the evidence pack's configuration section.
	 *
	 * @return array{ran_at:string,age_hours:float|null,scheduled:bool,next_run:int,healthy:bool,never_run:bool}
	 */
	public static function maintenance_health(): array {
		$recorded  = (string) get_option( self::OPTION_LAST_RUN, '' );
		$timestamp = '' === $recorded ? false : strtotime( $recorded . ' UTC' );
		$next      = wp_next_scheduled( self::CRON_DAILY );
		$scheduled = false !== $next && null !== $next;

		if ( false === $timestamp ) {
			// Never run. Only a finding once the plugin has been installed long enough for
			// a daily job to have been due at all — otherwise every fresh install would
			// scold its owner on day one.
			$installed = (string) get_option( Activator::OPTION_INSTALLED_AT, '' );
			$since     = '' === $installed ? false : strtotime( $installed . ' UTC' );
			$grace     = false === $since || ( Clock::now() - (int) $since ) < ( 2 * DAY_IN_SECONDS );

			return array(
				'ran_at'    => '',
				'age_hours' => null,
				'scheduled' => $scheduled,
				'next_run'  => $scheduled ? (int) $next : 0,
				'healthy'   => $grace && $scheduled,
				'never_run' => true,
			);
		}

		$age = ( Clock::now() - (int) $timestamp ) / HOUR_IN_SECONDS;

		return array(
			'ran_at'    => $recorded,
			'age_hours' => round( $age, 1 ),
			'scheduled' => $scheduled,
			'next_run'  => $scheduled ? (int) $next : 0,
			// A daily job that last ran more than two days ago is not running daily. The
			// slack absorbs a quiet weekend without crying wolf.
			'healthy'   => $age <= self::MAINTENANCE_STALE_HOURS && $scheduled,
			'never_run' => false,
		);
	}
}
