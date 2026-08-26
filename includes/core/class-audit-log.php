<?php
/**
 * Append-only audit log.
 *
 * SOC 2 Type 2 tests whether a control *operated over a period*, so every hardening toggle,
 * terms acceptance, checkout, fulfilment, lockout, and retention deletion has to leave a
 * durable, timestamped record (SSDLC §0.9, §8, CC7.2).
 *
 * "Append-only" is enforced by this class exposing no update or single-row delete method.
 * The only removal path is the retention sweep, which deletes whole rows past their
 * retention window and records that it did so. There is no UI that edits a row.
 *
 * @package Kwistech\Secure
 */

declare( strict_types = 1 );

namespace Kwistech\Secure;

defined( 'ABSPATH' ) || exit;

/**
 * Durable security-event log.
 */
final class Audit_Log {

	/**
	 * Audit rows are kept longer than evidence packs: a Type 2 audit period is commonly
	 * 12 months, and the log is the evidence that controls ran across it.
	 */
	public const RETENTION_DAYS = 400;

	/**
	 * Record one event.
	 *
	 * @param string                                                                       $event  Dotted event name, e.g. 'setting.changed'.
	 * @param string                                                                       $subject Subject of the event (setting key, session id, file name).
	 * @param array{old?:mixed,new?:mixed,context?:array<string,mixed>,actor_user_id?:int} $data    Optional detail.
	 * @return bool True when the row was written.
	 */
	public static function record( string $event, string $subject = '', array $data = array() ): bool {
		global $wpdb;

		$actor_id = isset( $data['actor_user_id'] ) ? (int) $data['actor_user_id'] : get_current_user_id();
		$login    = '';

		if ( $actor_id > 0 ) {
			$user  = get_userdata( $actor_id );
			$login = ( $user && isset( $user->user_login ) ) ? (string) $user->user_login : '';
		}

		$row = array(
			'logged_at'     => Clock::sql_utc(),
			'event'         => substr( $event, 0, 64 ),
			'object'        => substr( Logger::redact( $subject ), 0, 191 ),
			'actor_user_id' => max( 0, $actor_id ),
			'actor_login'   => substr( $login, 0, 60 ),
			'actor_ip'      => Request::client_ip(),
			'old_value'     => self::scalarise( $data['old'] ?? null ),
			'new_value'     => self::scalarise( $data['new'] ?? null ),
			'context'       => isset( $data['context'] ) && is_array( $data['context'] )
				? (string) wp_json_encode( Logger::redact_array( $data['context'] ) )
				: null,
		);

		// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- append-only audit table, must not be cached.
		$written = $wpdb->insert( Schema::audit_table(), $row );

		return false !== $written;
	}

	/**
	 * Read recent rows for the admin viewer.
	 *
	 * @param int $limit  Maximum rows (clamped 1-500).
	 * @param int $offset Row offset.
	 * @return array<int,array<string,mixed>>
	 */
	public static function recent( int $limit = 100, int $offset = 0 ): array {
		global $wpdb;

		$limit  = max( 1, min( 500, $limit ) );
		$offset = max( 0, $offset );
		$table  = Schema::audit_table();

		// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- append-only audit table, must not be cached.
		$rows = $wpdb->get_results(
			$wpdb->prepare( 'SELECT * FROM %i ORDER BY id DESC LIMIT %d OFFSET %d', $table, $limit, $offset ),
			ARRAY_A
		);

		return is_array( $rows ) ? $rows : array();
	}

	/**
	 * Total row count, for pagination.
	 *
	 * @return int
	 */
	public static function count(): int {
		global $wpdb;

		$table = Schema::audit_table();

		// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- append-only audit table, must not be cached.
		return (int) $wpdb->get_var( $wpdb->prepare( 'SELECT COUNT(*) FROM %i', $table ) );
	}

	/**
	 * Delete rows past the retention window and log the sweep.
	 *
	 * The IP column is personal data, so this is also the PIPEDA disposal control
	 * (SSDLC §13.4 / P4).
	 *
	 * @return int Rows deleted.
	 */
	public static function purge_expired(): int {
		global $wpdb;

		$table  = Schema::audit_table();
		$cutoff = Clock::sql_utc( Clock::now() - ( self::RETENTION_DAYS * DAY_IN_SECONDS ) );

		// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- append-only audit table, must not be cached.
		$deleted = (int) $wpdb->query( $wpdb->prepare( 'DELETE FROM %i WHERE logged_at < %s', $table, $cutoff ) );

		if ( $deleted > 0 ) {
			self::record(
				'audit.retention_purge',
				'audit_log',
				array(
					'new'     => (string) $deleted,
					'context' => array(
						'cutoff_utc'     => $cutoff,
						'retention_days' => self::RETENTION_DAYS,
					),
				)
			);
		}

		return $deleted;
	}

	/**
	 * Render a value for the old/new columns, redacted and length-capped.
	 *
	 * @param mixed $value Raw value.
	 * @return string|null
	 */
	private static function scalarise( $value ): ?string {
		if ( null === $value ) {
			return null;
		}

		if ( is_bool( $value ) ) {
			return $value ? 'true' : 'false';
		}

		if ( is_array( $value ) ) {
			$value = (string) wp_json_encode( Logger::redact_array( $value ) );
		}

		return substr( Logger::redact( (string) $value ), 0, 2000 );
	}
}
