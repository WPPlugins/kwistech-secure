<?php
/**
 * Activation and deactivation.
 *
 * Two deliberate choices here:
 *
 *  - **Hardening defaults are written once, on first activation only.** Re-activating after
 *    a deliberate opt-out must not silently re-enable a control the operator turned off.
 *    "Default on for new installs" means new installs.
 *  - **The uploads directory is not created here.** It is created lazily by the first
 *    successful fulfilment, so an install that never buys anything leaves no trace in
 *    uploads at all — which is what makes "abandoned checkout leaves no orphan files"
 *    verifiable by simply asserting the directory does not exist.
 *
 * @package Kwistech\Secure
 */

declare( strict_types = 1 );

namespace Kwistech\Secure;

defined( 'ABSPATH' ) || exit;

/**
 * Install / uninstall lifecycle for a single site.
 */
final class Activator {

	public const OPTION_INSTALLED_AT = 'kwistech_secure_installed_at';
	public const OPTION_VERSION      = 'kwistech_secure_version';

	/**
	 * Run on activation.
	 *
	 * @param bool $network_wide True when network-activated on multisite.
	 * @return void
	 */
	public static function activate( bool $network_wide = false ): void {
		if ( $network_wide && is_multisite() ) {
			$site_ids = get_sites(
				array(
					'fields' => 'ids',
					'number' => 0,
				)
			);

			foreach ( $site_ids as $site_id ) {
				switch_to_blog( (int) $site_id );
				self::activate_single_site();
				restore_current_blog();
			}

			return;
		}

		self::activate_single_site();
	}

	/**
	 * Per-site activation work.
	 *
	 * @return void
	 */
	private static function activate_single_site(): void {
		Schema::install();

		$first_install = ! get_option( self::OPTION_INSTALLED_AT );

		if ( $first_install ) {
			// Secure by default (SSDLC §0.3) — but only for a genuinely new install.
			update_option( Options::OPTION_SETTINGS, Options::defaults(), false );
			update_option( self::OPTION_INSTALLED_AT, Clock::sql_utc(), false );
			Options::flush_cache();
		}

		$previous = (string) get_option( self::OPTION_VERSION, '' );
		update_option( self::OPTION_VERSION, VERSION, false );

		if ( ! wp_next_scheduled( Plugin::CRON_DAILY ) ) {
			wp_schedule_event( Clock::now() + HOUR_IN_SECONDS, 'daily', Plugin::CRON_DAILY );
		}

		// Rewrite rules matter for the optional login slug.
		if ( function_exists( 'flush_rewrite_rules' ) ) {
			flush_rewrite_rules( false );
		}

		Audit_Log::record(
			'plugin.activated',
			'kwistech-secure',
			array(
				'old'     => '' === $previous ? null : $previous,
				'new'     => VERSION,
				'context' => array(
					'first_install' => $first_install,
					'php'           => PHP_VERSION,
					'wp'            => get_bloginfo( 'version' ),
				),
			)
		);
	}

	/**
	 * Run on deactivation.
	 *
	 * Deactivation must be reversible and must not destroy data — deletion happens only in
	 * uninstall.php, where the operator has explicitly chosen to remove the plugin.
	 *
	 * @return void
	 */
	public static function deactivate(): void {
		$timestamp = wp_next_scheduled( Plugin::CRON_DAILY );

		if ( $timestamp ) {
			wp_unschedule_event( (int) $timestamp, Plugin::CRON_DAILY );
		}

		if ( function_exists( 'flush_rewrite_rules' ) ) {
			flush_rewrite_rules( false );
		}

		Audit_Log::record( 'plugin.deactivated', 'kwistech-secure', array( 'old' => VERSION ) );
	}
}
