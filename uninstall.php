<?php
/**
 * Uninstall: remove everything this plugin created.
 *
 * "Everything" is meant literally, because the alternative is leaving staff names and email
 * addresses in `wp-content/uploads` on a site whose owner believes they have removed the
 * plugin. Deleting personal data on removal is the PIPEDA-correct behaviour (SSDLC §13.4 /
 * P4) as well as the polite one.
 *
 * Removed: this plugin's options, its two database tables, the scheduled job, and every user
 * meta key it set (including TOTP secrets and recovery codes). The retired Stripe tables and
 * credential store are in the lists too, so a site that once ran the pre-licensing version is
 * cleaned out as well.
 *
 * **Not removed: anything belonging to the evidence add-on.** Since the split (ADR-0005) that
 * plugin owns `kwistech_secure_packs`, `kwistech_secure_licence`, `kwistech_secure_evidence_settings` and the generated packs in
 * `uploads/kwistech-secure`, and removes them on its own uninstall. Someone deleting the free
 * hardening plugin while keeping the paid add-on must not lose the thing they paid for — and
 * deleting a licence key that cannot be reissued from Kwistech's side would be unrecoverable.
 *
 * Not removed: constants an operator added to `wp-config.php` by hand. This plugin does not
 * edit `wp-config.php`, so it does not presume to clean it either; the install guide lists
 * the lines to delete.
 *
 * This runs only on an explicit "Delete" from the Plugins screen. Deactivation leaves
 * everything intact.
 *
 * @package Kwistech\Secure
 */

declare( strict_types = 1 );

// WordPress defines this only for a genuine uninstall request.
if ( ! defined( 'WP_UNINSTALL_PLUGIN' ) ) {
	exit;
}

require_once __DIR__ . '/kwistech-secure.php';

/**
 * Remove every trace of the plugin from the current site.
 *
 * @return void
 */
function kwistech_secure_uninstall_single_site(): void {
	global $wpdb;

	// 1. Options. `kwistech_secure_licence` and `kwistech_secure_evidence_settings` are deliberately absent — the
	// evidence add-on owns those and removes them itself (ADR-0005).
	//
	// Both prefixes are listed throughout this function. Storage keys moved from `kws_` to
	// `kwistech_secure_` in 1.6.0, and the migration that moves them runs on an admin page
	// load — so a site upgraded and then deleted without one ever happening still has its
	// data under the old names. Uninstall is the last chance to remove it, and leaving a
	// TOTP secret behind because a migration had not got round to it yet would defeat the
	// point of deleting them at all (SSDLC §13.4 / P4).
	$options = array(
		'kwistech_secure_settings',
		'kwistech_secure_db_version',
		'kwistech_secure_installed_at',
		'kwistech_secure_version',
		'kwistech_secure_last_maintenance_at',

		// Pre-1.6.0 names.
		'kws_settings',
		'kws_db_version',
		'kws_installed_at',
		'kws_version',
		'kws_last_maintenance_at',
	);

	foreach ( $options as $option ) {
		delete_option( $option );
	}

	// 2. Transients this plugin may have left behind.
	delete_transient( 'kwistech_secure_login_slug_probe' );
	delete_transient( 'kwistech_secure_slug_probe_message' );
	delete_transient( 'kws_login_slug_probe' );
	delete_transient( 'kws_slug_probe_message' );

	// 3. User meta, including TOTP secrets and recovery codes.
	$meta_keys = array(
		'kwistech_secure_totp_secret',
		'kwistech_secure_totp_pending_secret',
		'kwistech_secure_totp_confirmed',
		'kwistech_secure_totp_last_counter',
		'kwistech_secure_totp_recovery',
		'kwistech_secure_mfa_nudge_until',
		'kwistech_secure_last_login',
		'kwistech_secure_addon_notice_dismissed',

		// Pre-1.6.0 names.
		'kws_totp_secret',
		'kws_totp_pending_secret',
		'kws_totp_confirmed',
		'kws_totp_last_counter',
		'kws_totp_recovery',
		'kws_mfa_nudge_until',
		'kws_last_login',
		'kws_addon_notice_dismissed',
	);

	foreach ( $meta_keys as $meta_key ) {
		// An inline annotation REPLACES the preceding-line one rather than adding to it, so
		// all three codes have to travel together on the same comment.
		$wpdb->delete( $wpdb->usermeta, array( 'meta_key' => $meta_key ) ); // phpcs:ignore WordPress.DB.SlowDBQuery.slow_db_query_meta_key, WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching
	}

	// 4. Recovery-code transients, which are per-user and short-lived but may still exist.
	foreach ( array( '_transient_kwistech_secure_', '_transient_timeout_kwistech_secure_', '_transient_kws_', '_transient_timeout_kws_' ) as $transient_prefix ) {
		// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching
		$wpdb->query(
			$wpdb->prepare(
				"DELETE FROM `{$wpdb->options}` WHERE option_name LIKE %s",
				$wpdb->esc_like( $transient_prefix ) . '%'
			)
		);
	}

	// 5. Scheduled job, current and pre-1.6.0.
	foreach ( array( \Kwistech\Secure\Plugin::CRON_DAILY, 'kws_daily_maintenance' ) as $cron_hook ) {
		$timestamp = wp_next_scheduled( $cron_hook );

		while ( false !== $timestamp && null !== $timestamp ) {
			wp_unschedule_event( (int) $timestamp, $cron_hook );
			$timestamp = wp_next_scheduled( $cron_hook );
		}
	}

	// 6. Tables last, so any failure above still leaves the audit trail behind to explain it.
	if ( class_exists( \Kwistech\Secure\Schema::class ) ) {
		\Kwistech\Secure\Schema::drop();
	}
}

if ( is_multisite() ) {
	$kwistech_secure_site_ids = get_sites(
		array(
			'fields' => 'ids',
			'number' => 0,
		)
	);

	foreach ( $kwistech_secure_site_ids as $kwistech_secure_site_id ) {
		switch_to_blog( (int) $kwistech_secure_site_id );
		kwistech_secure_uninstall_single_site();
		restore_current_blog();
	}

	unset( $kwistech_secure_site_ids, $kwistech_secure_site_id );
} else {
	kwistech_secure_uninstall_single_site();
}
