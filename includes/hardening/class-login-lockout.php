<?php
/**
 * Control 3 — login lockout, counted by IP *and* by username.
 *
 * Two counters, not one, because they stop different attacks:
 *
 *  - **Per IP** stops one host brute-forcing many passwords against one account.
 *  - **Per username** stops a distributed/botnet spray where every attempt comes from a
 *    fresh address; the IP counter never trips but the account counter does.
 *
 * The username is stored as a salted HMAC, never in the clear, so a leaked attempts table is
 * not a list of valid logins (SSDLC §3.8, C1.1).
 *
 * Enumeration: when `login_generic_errors` is on, a wrong username and a wrong password return
 * the same message. WP
 * core otherwise distinguishes "unknown username" from "wrong password", which tells an
 * attacker exactly which half to keep guessing. The password-reset form gives the same answer
 * for every account name too. The time an answer takes can still differ (threat model, R-14).
 *
 * @package Kwistech\Secure
 */

declare( strict_types = 1 );

namespace Kwistech\Secure\Hardening;

use Kwistech\Secure\Audit_Log;
use Kwistech\Secure\Clock;
use Kwistech\Secure\Options;
use Kwistech\Secure\Request;
use Kwistech\Secure\Schema;
use WP_Error;
use WP_User;

defined( 'ABSPATH' ) || exit;

/**
 * Failed-login throttling.
 */
final class Login_Lockout extends Control {

	/**
	 * Attempt rows are personal data (they contain IPs); keep them only as long as they are
	 * operationally useful, then purge (SSDLC §13.4 / P4).
	 */
	public const RETENTION_DAYS = 30;

	/**
	 * {@inheritDoc}
	 */
	public function id(): string {
		return 'login_lockout';
	}

	/**
	 * {@inheritDoc}
	 */
	public function label(): string {
		return __( 'Lock out repeated failed logins', 'kwistech-secure' );
	}

	/**
	 * {@inheritDoc}
	 */
	public function description(): string {
		return __( 'Counts failures per IP address and per username, and refuses further attempts once the threshold is reached.', 'kwistech-secure' );
	}

	/**
	 * {@inheritDoc}
	 */
	public function is_enabled(): bool {
		return Options::bool( 'login_lockout_enabled' );
	}

	/**
	 * {@inheritDoc}
	 */
	public function register(): void {
		if ( Options::bool( 'login_generic_errors' ) ) {
			add_filter( 'login_errors', array( $this, 'genericise_login_error' ), 100 );
			add_filter( 'wp_login_errors', array( $this, 'genericise_wp_login_errors' ), 100 );
			// Password reset leaks the same fact by a different door.
			add_action( 'lost_password', array( $this, 'hide_reset_outcome' ), 100 );
			add_filter( 'allow_password_reset', array( $this, 'plain_reset_refusal' ), 100 );
		}

		if ( ! $this->is_enabled() ) {
			return;
		}

		// Priority 30: after core's username/password and application-password handlers.
		add_filter( 'authenticate', array( $this, 'block_when_locked' ), 30, 3 );
		add_action( 'wp_login_failed', array( $this, 'record_failure' ), 10, 2 );
		add_action( 'wp_login', array( $this, 'clear_on_success' ), 10, 2 );
	}

	/*
	 * ---------------------------------------------------------------------
	 * Pure decision logic (unit-tested without WordPress)
	 * ---------------------------------------------------------------------
	 */

	/**
	 * Is this many failures enough to lock?
	 *
	 * Split out from the storage so the threshold rule can be tested directly, including the
	 * off-by-one at the boundary.
	 *
	 * @param int $failures Failures inside the counting window.
	 * @param int $max      Configured maximum.
	 * @return bool
	 */
	public static function should_lock( int $failures, int $max ): bool {
		if ( $max < 1 ) {
			return false;
		}

		return $failures >= $max;
	}

	/**
	 * Seconds remaining on a lockout.
	 *
	 * @param int $last_failure_ts Unix timestamp of the most recent failure.
	 * @param int $lockout_seconds Configured lockout duration.
	 * @param int $now             Current timestamp.
	 * @return int Zero when the lockout has expired.
	 */
	public static function seconds_remaining( int $last_failure_ts, int $lockout_seconds, int $now ): int {
		$expires = $last_failure_ts + $lockout_seconds;

		return $expires > $now ? $expires - $now : 0;
	}

	/*
	 * ---------------------------------------------------------------------
	 * Storage-backed evaluation
	 * ---------------------------------------------------------------------
	 */

	/**
	 * Failure count for an IP inside the counting window.
	 *
	 * @param string $ip Client IP.
	 * @return int
	 */
	public static function failures_for_ip( string $ip ): int {
		if ( '' === $ip ) {
			return 0;
		}

		return self::count_since( 'ip', $ip );
	}

	/**
	 * Failure count for a username inside the counting window.
	 *
	 * @param string $username_key Salted username digest.
	 * @return int
	 */
	public static function failures_for_username( string $username_key ): int {
		if ( '' === $username_key ) {
			return 0;
		}

		return self::count_since( 'username_hash', $username_key );
	}

	/**
	 * Count failures for one column value inside the window.
	 *
	 * @param string $column 'ip' or 'username_hash'.
	 * @param string $value  Column value.
	 * @return int
	 */
	private static function count_since( string $column, string $value ): int {
		global $wpdb;

		// Hard allow-list: the column name is interpolated, so it may never come from input.
		if ( ! in_array( $column, array( 'ip', 'username_hash' ), true ) ) {
			return 0;
		}

		$table  = Schema::attempts_table();
		$window = Options::int( 'login_lockout_window_minutes' ) * MINUTE_IN_SECONDS;
		$since  = Clock::sql_utc( Clock::now() - $window );

		// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- append-only audit table, must not be cached.
		return (int) $wpdb->get_var(
			$wpdb->prepare(
				"SELECT COUNT(*) FROM %i WHERE %i = %s AND outcome = 'failed' AND attempted_at >= %s",
				$table,
				$column,
				$value,
				$since
			)
		);
	}

	/**
	 * Most recent failure timestamp for an IP or username.
	 *
	 * @param string $ip           Client IP.
	 * @param string $username_key Salted username digest.
	 * @return int Unix timestamp, or 0 when there is none.
	 */
	private static function last_failure_at( string $ip, string $username_key ): int {
		global $wpdb;

		$table = Schema::attempts_table();

		// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- append-only audit table, must not be cached.
		$value = $wpdb->get_var(
			$wpdb->prepare(
				"SELECT MAX(attempted_at) FROM %i WHERE outcome = 'failed' AND ( ( %s <> '' AND ip = %s ) OR ( %s <> '' AND username_hash = %s ) )",
				$table,
				$ip,
				$ip,
				$username_key,
				$username_key
			)
		);

		if ( ! is_string( $value ) || '' === $value ) {
			return 0;
		}

		$ts = strtotime( $value . ' UTC' );

		return false === $ts ? 0 : (int) $ts;
	}

	/**
	 * Is this IP / username pair currently locked out, and for how long?
	 *
	 * @param string $ip           Client IP.
	 * @param string $username_key Salted username digest.
	 * @return int Seconds remaining; 0 means not locked.
	 */
	public static function lock_seconds_remaining( string $ip, string $username_key ): int {
		$max = Options::int( 'login_lockout_max_attempts' );

		$locked = self::should_lock( self::failures_for_ip( $ip ), $max )
			|| self::should_lock( self::failures_for_username( $username_key ), $max );

		if ( ! $locked ) {
			return 0;
		}

		$last = self::last_failure_at( $ip, $username_key );

		if ( 0 === $last ) {
			return 0;
		}

		return self::seconds_remaining( $last, Options::int( 'login_lockout_minutes' ) * MINUTE_IN_SECONDS, Clock::now() );
	}

	/*
	 * ---------------------------------------------------------------------
	 * Hooks
	 * ---------------------------------------------------------------------
	 */

	/**
	 * Refuse authentication while a lockout is in force.
	 *
	 * @param null|WP_User|WP_Error $user     Result so far.
	 * @param string                $username Submitted username.
	 * @param string                $password Submitted password (unused; never logged).
	 * @return null|WP_User|WP_Error
	 */
	public function block_when_locked( $user, $username = '', $password = '' ) {
		unset( $password );

		if ( '' === (string) $username ) {
			return $user;
		}

		$ip        = Request::client_ip();
		$user_key  = Request::username_key( (string) $username );
		$remaining = self::lock_seconds_remaining( $ip, $user_key );

		if ( $remaining <= 0 ) {
			return $user;
		}

		Audit_Log::record(
			'login.blocked',
			'lockout',
			array(
				'context' => array(
					'seconds_remaining' => $remaining,
					// The username is never recorded in the clear here either.
					'username_key'      => substr( $user_key, 0, 12 ),
				),
			)
		);

		return new WP_Error(
			'kwistech_secure_locked_out',
			sprintf(
				/* translators: %d: number of minutes */
				esc_html__( 'Too many failed sign-in attempts. Try again in %d minute(s).', 'kwistech-secure' ),
				(int) ceil( $remaining / MINUTE_IN_SECONDS )
			)
		);
	}

	/**
	 * Record a failed attempt.
	 *
	 * @param string        $username Submitted username.
	 * @param WP_Error|null $error    Core's error object (unused).
	 * @return void
	 */
	public function record_failure( $username = '', $error = null ): void {
		unset( $error );

		global $wpdb;

		// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching
		$wpdb->insert(
			Schema::attempts_table(),
			array(
				'attempted_at'  => Clock::sql_utc(),
				'ip'            => Request::client_ip(),
				'username_hash' => Request::username_key( (string) $username ),
				'outcome'       => 'failed',
			)
		);

		Audit_Log::record(
			'login.failed',
			'',
			array( 'context' => array( 'username_key' => substr( Request::username_key( (string) $username ), 0, 12 ) ) )
		);
	}

	/**
	 * Clear the counters after a successful sign-in.
	 *
	 * @param string       $user_login Login name.
	 * @param WP_User|null $user       User object.
	 * @return void
	 */
	public function clear_on_success( $user_login = '', $user = null ): void {
		global $wpdb;

		$table    = Schema::attempts_table();
		$ip       = Request::client_ip();
		$user_key = Request::username_key( (string) $user_login );

		if ( '' !== $ip ) {
			// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- append-only audit table, must not be cached.
			$wpdb->query( $wpdb->prepare( 'DELETE FROM %i WHERE ip = %s', $table, $ip ) );
		}

		if ( '' !== $user_key ) {
			// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- append-only audit table, must not be cached.
			$wpdb->query( $wpdb->prepare( 'DELETE FROM %i WHERE username_hash = %s', $table, $user_key ) );
		}

		Audit_Log::record(
			'login.succeeded',
			'',
			array( 'actor_user_id' => ( $user instanceof WP_User ) ? (int) $user->ID : 0 )
		);
	}

	/**
	 * Replace any login error with one message that reveals nothing.
	 *
	 * @param string $error Rendered error HTML.
	 * @return string
	 */
	public function genericise_login_error( $error ): string {
		// A lockout message is not an enumeration leak — it is the same for any username —
		// and hiding it would leave the operator staring at a wrong-password message while
		// actually locked out.
		if ( is_string( $error ) && false !== strpos( $error, 'kwistech-secure-lockout' ) ) {
			return $error;
		}

		return esc_html__( 'The username or password you entered is not correct.', 'kwistech-secure' );
	}

	/**
	 * Genericise the structured error object used on some login screens.
	 *
	 * @param WP_Error|mixed $errors Error object.
	 * @return WP_Error|mixed
	 */
	public function genericise_wp_login_errors( $errors ) {
		if ( ! is_wp_error( $errors ) || ! $errors->has_errors() ) {
			return $errors;
		}

		$enumerating = array( 'invalid_username', 'invalid_email', 'incorrect_password', 'invalidcombo' );

		foreach ( $enumerating as $code ) {
			if ( in_array( $code, $errors->get_error_codes(), true ) ) {
				return new WP_Error( 'kwistech_secure_invalid_credentials', esc_html__( 'The username or password you entered is not correct.', 'kwistech-secure' ) );
			}
		}

		return $errors;
	}

	/**
	 * Answer a password-reset request the same way whether or not the account exists.
	 *
	 * Core sends a real account to the "check your email" page and shows the form again for an
	 * unknown one, so the page alone gives the answer away, whatever its message says. Core adds
	 * the "no account" error after its last filter on the errors, which is why this runs on the
	 * action just before the form is printed. Only wp-login.php is covered: resets started by
	 * an administrator or on another plugin's own page are untouched.
	 *
	 * @param WP_Error|mixed $errors Errors from core's reset attempt.
	 * @return void
	 */
	public function hide_reset_outcome( $errors = null ): void {
		$method = isset( $_SERVER['REQUEST_METHOD'] ) ? sanitize_text_field( wp_unslash( $_SERVER['REQUEST_METHOD'] ) ) : '';

		if ( 'POST' !== $method || ! is_wp_error( $errors ) || 'wp-login.php' !== ( $GLOBALS['pagenow'] ?? '' ) ) {
			return;
		}

		if ( in_array( 'retrieve_password_email_failure', $errors->get_error_codes(), true ) ) {
			// Only an existing account gets this far, so the visitor may not see it. The owner has to.
			Audit_Log::record( 'login.reset_email_failed' );
		}

		if ( ! self::strip_account_errors( $errors ) ) {
			return;
		}

		// The same target as core's own success path in wp-login.php, including `redirect_to`. Any
		// check that core lacks would make the two answers differ, for example for a list.
		// phpcs:ignore WordPress.Security.NonceVerification.Recommended, WordPress.Security.ValidatedSanitizedInput -- core's reset form has no nonce, and wp_safe_redirect() sanitises and keeps to this site.
		$target = ! empty( $_REQUEST['redirect_to'] ) ? $_REQUEST['redirect_to'] : 'wp-login.php?checkemail=confirm';

		wp_safe_redirect( $target );
		exit;
	}

	/**
	 * Remove the reset errors that depend on whether the account exists.
	 *
	 * @param WP_Error $errors Errors from core's reset attempt; changed in place.
	 * @return bool True when nothing else was wrong, so the visitor gets the normal confirmation.
	 */
	public static function strip_account_errors( WP_Error $errors ): bool {
		$account = array(
			'invalid_email',                   // No such address.
			'invalidcombo',                    // No such account.
			'no_password_reset',               // The account exists, but may not reset.
			'no_password_key_update',          // The account exists, but its key was not saved.
			'retrieve_password_email_failure', // The account exists, but the email was not sent.
		);

		if ( array() === array_intersect( $account, $errors->get_error_codes() ) ) {
			return false;
		}

		// The last two are added by core from `?error=` in the address, so a visitor could use
		// them to keep the form on screen for unknown accounts only.
		foreach ( array_merge( $account, array( 'invalidkey', 'expiredkey' ) ) as $code ) {
			$errors->remove( $code );
		}

		return ! $errors->has_errors();
	}

	/**
	 * Turn another plugin's refusal of a reset into core's plain "not allowed".
	 *
	 * A refusal may be a WP_Error with its own code, which would show that the account exists.
	 *
	 * @param bool|WP_Error $allow Whether reset is allowed.
	 * @return bool
	 */
	public function plain_reset_refusal( $allow ): bool {
		return ! is_wp_error( $allow ) && (bool) $allow;
	}

	/*
	 * ---------------------------------------------------------------------
	 * Maintenance & reporting
	 * ---------------------------------------------------------------------
	 */

	/**
	 * Delete attempt rows past the retention window.
	 *
	 * @return int Rows deleted.
	 */
	public static function purge_expired(): int {
		global $wpdb;

		$table  = Schema::attempts_table();
		$cutoff = Clock::sql_utc( Clock::now() - ( self::RETENTION_DAYS * DAY_IN_SECONDS ) );

		// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- append-only audit table, must not be cached.
		return (int) $wpdb->query( $wpdb->prepare( 'DELETE FROM %i WHERE attempted_at < %s', $table, $cutoff ) );
	}

	/**
	 * Failed attempts in the last 24 hours, for the dashboard and evidence pack.
	 *
	 * @return int
	 */
	public static function failures_last_24h(): int {
		global $wpdb;

		$table = Schema::attempts_table();
		$since = Clock::sql_utc( Clock::now() - DAY_IN_SECONDS );

		// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- append-only audit table, must not be cached.
		return (int) $wpdb->get_var( $wpdb->prepare( "SELECT COUNT(*) FROM %i WHERE outcome = 'failed' AND attempted_at >= %s", $table, $since ) );
	}

	/**
	 * {@inheritDoc}
	 */
	public function status(): array {
		if ( ! $this->is_enabled() ) {
			return $this->result( self::OFF, __( 'Failed sign-in attempts are not throttled.', 'kwistech-secure' ) );
		}

		return $this->result(
			self::PASS,
			sprintf(
				/* translators: 1: attempt count, 2: counting window in minutes, 3: lockout length in minutes, 4: failures in last 24h */
				__( 'Locks after %1$d failures within %2$d minutes, for %3$d minutes, counted by IP and by username. %4$d failed attempts in the last 24 hours.', 'kwistech-secure' ),
				Options::int( 'login_lockout_max_attempts' ),
				Options::int( 'login_lockout_window_minutes' ),
				Options::int( 'login_lockout_minutes' ),
				self::failures_last_24h()
			)
		);
	}
}
