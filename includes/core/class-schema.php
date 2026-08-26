<?php
/**
 * Database schema.
 *
 * Three tables, all prefixed. Custom tables rather than options/transients because:
 *
 *  - the audit log must be append-only and survive object-cache flushes (SSDLC §8, CC7);
 *  - login attempts must be reliable under a flushed cache or lockout silently fails open;
 *  - pack records carry download tokens and checksums that must not evaporate.
 *
 * @package Kwistech\Secure
 */

declare( strict_types = 1 );

namespace Kwistech\Secure;

defined( 'ABSPATH' ) || exit;

/**
 * Creates and versions the plugin's tables.
 */
final class Schema {

	/**
	 * Bump when a table definition changes; drives dbDelta on upgrade.
	 *
	 * 2 — added refresh_count / last_refresh_at to the purchases table.
	 * 3 — licensing migration (ADR-0004). The Stripe purchases and webhook-event tables are
	 *     replaced by `kws_packs`: entitlement is now a signed licence, so nothing about a
	 *     Stripe session is stored on the customer's site any more. The code that dropped
	 *     those two tables on upgrade was removed in 1.6.0 — see that entry below.
	 * 4 — plugin split (ADR-0005). `kws_packs` moves to the evidence add-on, which owns and
	 *     versions it independently. This plugin now creates only the audit log and the
	 *     login-attempt table. The packs table is deliberately NOT dropped here: on a site
	 *     running both plugins it is live data belonging to the other one.
	 * 5 — storage prefix migration (1.6.0). Every option, user meta key, table and cron hook
	 *     moves from `kws_` to `kwistech_secure_`. Three characters is below the
	 *     four-character minimum in the directory's naming guideline, WPCS has always
	 *     rejected it, and the WordPress.org review flagged it. See migrate_legacy_prefix()
	 *     for how the audit log survives the move.
	 *
	 *     The same release removed the pre-1.1.0 Stripe cleanup that used to run here. It
	 *     dropped two tables and an encrypted credential option that no installation has ever
	 *     held: the payment build was never released to anybody. Code that deletes data which
	 *     cannot exist is not a safety net, it is a claim that a control ran when there was
	 *     nothing for it to run against.
	 */
	public const DB_VERSION = '5';

	public const OPTION_DB_VERSION = 'kwistech_secure_db_version';

	/**
	 * Old option name => new option name, for the 1.6.0 prefix migration.
	 *
	 * @var array<string,string>
	 */
	private const LEGACY_OPTIONS = array(
		'kws_settings'            => 'kwistech_secure_settings',
		'kws_installed_at'        => 'kwistech_secure_installed_at',
		'kws_version'             => 'kwistech_secure_version',
		'kws_last_maintenance_at' => 'kwistech_secure_last_maintenance_at',
	);

	/**
	 * Old user meta key => new user meta key.
	 *
	 * The TOTP entries are the ones that matter: lose them and every enrolled administrator
	 * faces a second factor they can no longer satisfy.
	 *
	 * @var array<string,string>
	 */
	private const LEGACY_USER_META = array(
		'kws_totp_secret'            => 'kwistech_secure_totp_secret',
		'kws_totp_pending_secret'    => 'kwistech_secure_totp_pending_secret',
		'kws_totp_confirmed'         => 'kwistech_secure_totp_confirmed',
		'kws_totp_last_counter'      => 'kwistech_secure_totp_last_counter',
		'kws_totp_recovery'          => 'kwistech_secure_totp_recovery',
		'kws_mfa_nudge_until'        => 'kwistech_secure_mfa_nudge_until',
		'kws_last_login'             => 'kwistech_secure_last_login',
		'kws_addon_notice_dismissed' => 'kwistech_secure_addon_notice_dismissed',
	);

	/**
	 * Old table suffix => new table suffix.
	 *
	 * @var array<string,string>
	 */
	private const LEGACY_TABLES = array(
		'kws_audit_log'      => 'kwistech_secure_audit_log',
		'kws_login_attempts' => 'kwistech_secure_login_attempts',
	);

	/**
	 * The pre-1.6.0 daily maintenance hook.
	 */
	private const LEGACY_CRON = 'kws_daily_maintenance';

	/**
	 * Fully-qualified name of the append-only audit log table.
	 *
	 * @return string
	 */
	public static function audit_table(): string {
		global $wpdb;

		return $wpdb->prefix . 'kwistech_secure_audit_log';
	}

	/**
	 * Fully-qualified name of the login attempt table.
	 *
	 * @return string
	 */
	public static function attempts_table(): string {
		global $wpdb;

		return $wpdb->prefix . 'kwistech_secure_login_attempts';
	}

	/**
	 * Create or upgrade every table. Safe to call repeatedly.
	 *
	 * @return void
	 */
	public static function install(): void {
		global $wpdb;

		require_once ABSPATH . 'wp-admin/includes/upgrade.php';

		// FIRST, before dbDelta. Order is load-bearing: dbDelta would otherwise create an
		// empty `kwistech_secure_audit_log`, the rename below would then refuse to overwrite
		// it, and the real audit log would be orphaned under its old name while the plugin
		// happily wrote to the empty one. Silent, and unrecoverable once retention runs.
		self::migrate_legacy_prefix();

		$charset = $wpdb->get_charset_collate();

		$audit    = self::audit_table();
		$attempts = self::attempts_table();

		$sql = array();

		// actor_ip is personal data under PIPEDA and is purged on the retention sweep.
		$sql[] = "CREATE TABLE {$audit} (
			id BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
			logged_at DATETIME NOT NULL,
			event VARCHAR(64) NOT NULL,
			object VARCHAR(191) NOT NULL DEFAULT '',
			actor_user_id BIGINT UNSIGNED NOT NULL DEFAULT 0,
			actor_login VARCHAR(60) NOT NULL DEFAULT '',
			actor_ip VARCHAR(45) NOT NULL DEFAULT '',
			old_value TEXT NULL,
			new_value TEXT NULL,
			context LONGTEXT NULL,
			PRIMARY KEY  (id),
			KEY logged_at (logged_at),
			KEY event (event)
		) {$charset};";

		$sql[] = "CREATE TABLE {$attempts} (
			id BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
			attempted_at DATETIME NOT NULL,
			ip VARCHAR(45) NOT NULL DEFAULT '',
			username_hash CHAR(64) NOT NULL DEFAULT '',
			outcome VARCHAR(20) NOT NULL DEFAULT 'failed',
			PRIMARY KEY  (id),
			KEY ip_time (ip(45), attempted_at),
			KEY user_time (username_hash, attempted_at),
			KEY attempted_at (attempted_at)
		) {$charset};";

		// The packs table moved to the evidence add-on in 1.2.0 (ADR-0005). It is created and
		// dropped there, because that plugin owns the data: a customer who removes the add-on
		// but keeps hardening should lose their packs and keep their audit log.

		foreach ( $sql as $statement ) {
			dbDelta( $statement );
		}

		update_option( self::OPTION_DB_VERSION, self::DB_VERSION, false );
	}

	/**
	 * Move every stored key from the `kws_` prefix to `kwistech_secure_`.
	 *
	 * Idempotent and safe to run repeatedly: each step checks whether it has already been
	 * done, so a half-finished migration (a PHP timeout mid-way, say) completes on the next
	 * admin page load rather than double-applying.
	 *
	 * **Why a rename rather than a copy.** `RENAME TABLE` is atomic and moves every row with
	 * the table, including the auto-increment counter. Copying rows would mean a window in
	 * which the log exists twice and a failure part-way through leaves it split across two
	 * names. The audit log is the one table here that must never lose a row (SSDLC §0.9), so
	 * it gets the operation that cannot half-succeed.
	 *
	 * **What is deliberately not migrated.** Transients — they are short-lived caches, so the
	 * old ones are deleted and the new ones regenerate on demand. Carrying them over would be
	 * work in service of nothing.
	 *
	 * @return void
	 */
	private static function migrate_legacy_prefix(): void {
		global $wpdb;

		self::migrate_legacy_tables();
		self::migrate_legacy_options();
		self::migrate_legacy_user_meta();
		self::migrate_legacy_cron();

		// Not carried over: `install()` writes the current schema version under the new name
		// as its last act, so copying the old value would only be overwritten. It still has to
		// be *deleted*, which is why it is here rather than in LEGACY_OPTIONS — it was the one
		// row a migrated site kept under the old prefix, and the test that asserts no `kws_`
		// option survives is what found it.
		delete_option( 'kws_db_version' );

		// Short-lived caches: drop rather than move.
		delete_transient( 'kws_login_slug_probe' );
		delete_transient( 'kws_slug_probe_message' );

		// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- one-time migration sweep over the options table; there is no API for "delete every transient matching a prefix".
		$wpdb->query(
			$wpdb->prepare(
				"DELETE FROM {$wpdb->options} WHERE option_name LIKE %s OR option_name LIKE %s",
				$wpdb->esc_like( '_transient_kws_' ) . '%',
				$wpdb->esc_like( '_transient_timeout_kws_' ) . '%'
			)
		);
	}

	/**
	 * Rename the audit log and login-attempt tables.
	 *
	 * @return void
	 */
	private static function migrate_legacy_tables(): void {
		global $wpdb;

		foreach ( self::LEGACY_TABLES as $old_suffix => $new_suffix ) {
			$old = $wpdb->prefix . $old_suffix;
			$new = $wpdb->prefix . $new_suffix;

			// Nothing to do when the old table is gone (fresh install, or already migrated),
			// and refuse to clobber a destination that somehow already exists.
			if ( ! self::table_exists( $old ) || self::table_exists( $new ) ) {
				continue;
			}

			// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching, WordPress.DB.DirectDatabaseQuery.SchemaChange -- renaming a table this plugin created is, unavoidably, a schema change.
			$wpdb->query( $wpdb->prepare( 'RENAME TABLE %i TO %i', $old, $new ) );
		}
	}

	/**
	 * Does a table exist?
	 *
	 * @param string $table Fully-qualified table name.
	 * @return bool
	 */
	private static function table_exists( string $table ): bool {
		global $wpdb;

		// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- schema introspection; there is no caching layer for "does this table exist".
		$found = $wpdb->get_var( $wpdb->prepare( 'SHOW TABLES LIKE %s', $wpdb->esc_like( $table ) ) );

		return is_string( $found ) && '' !== $found;
	}

	/**
	 * Copy options onto their new names.
	 *
	 * The old row is deleted only after the new one is written, so an interruption leaves the
	 * data readable under the old name rather than gone.
	 *
	 * @return void
	 */
	private static function migrate_legacy_options(): void {
		foreach ( self::LEGACY_OPTIONS as $old => $new ) {
			$sentinel = '__kwistech_secure_absent__';
			$value    = get_option( $old, $sentinel );

			if ( $sentinel === $value ) {
				continue;
			}

			// A value already under the new name wins: it is the current one.
			if ( get_option( $new, $sentinel ) === $sentinel ) {
				update_option( $new, $value, false );
			}

			delete_option( $old );
		}
	}

	/**
	 * Rename user meta keys in place.
	 *
	 * A single UPDATE per key rather than a per-user read/write loop: a site with several
	 * thousand users would otherwise issue tens of thousands of queries inside one admin
	 * page load and time out half-way through.
	 *
	 * @return void
	 */
	private static function migrate_legacy_user_meta(): void {
		global $wpdb;

		foreach ( self::LEGACY_USER_META as $old => $new ) {
			// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- bulk key rename; update_user_meta() has no equivalent and would need one query per user.
			$wpdb->query(
				$wpdb->prepare(
					"UPDATE {$wpdb->usermeta} SET meta_key = %s WHERE meta_key = %s",
					$new,
					$old
				)
			);
		}

		// Meta lives in the user cache, which still holds the old keys for this request.
		if ( function_exists( 'wp_cache_flush' ) ) {
			wp_cache_flush();
		}
	}

	/**
	 * Retire the old cron hook.
	 *
	 * Left alone it would stay scheduled forever, firing an event with no listener. The
	 * replacement is scheduled by `Plugin::ensure_cron_scheduled()` on the next `init`.
	 *
	 * @return void
	 */
	private static function migrate_legacy_cron(): void {
		if ( ! function_exists( 'wp_unschedule_hook' ) ) {
			return;
		}

		wp_unschedule_hook( self::LEGACY_CRON );
	}

	/**
	 * Run install() when the stored DB version lags the code.
	 *
	 * @return void
	 */
	public static function maybe_upgrade(): void {
		if ( (string) get_option( self::OPTION_DB_VERSION, '' ) === self::DB_VERSION ) {
			return;
		}

		self::install();
	}

	/**
	 * Drop every table. Called from uninstall.php only.
	 *
	 * @return void
	 */
	public static function drop(): void {
		global $wpdb;

		// Not the packs table under either prefix: the evidence add-on owns it and drops it on
		// its own uninstall (ADR-0005). Removing hardening must not destroy a customer's packs.
		$tables = array( self::audit_table(), self::attempts_table() );

		// Pre-1.6.0 names too. The migration runs on an admin page load, so a site that was
		// upgraded and then deleted without one ever happening still has its tables under the
		// old prefix, and uninstall is the last chance to remove them.
		foreach ( array_keys( self::LEGACY_TABLES ) as $suffix ) {
			$tables[] = $wpdb->prefix . $suffix;
		}

		foreach ( $tables as $table ) {
			// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching, WordPress.DB.DirectDatabaseQuery.SchemaChange -- dropping a table this plugin created is, unavoidably, a schema change.
			$wpdb->query( $wpdb->prepare( 'DROP TABLE IF EXISTS %i', $table ) );
		}

		delete_option( self::OPTION_DB_VERSION );
	}
}
