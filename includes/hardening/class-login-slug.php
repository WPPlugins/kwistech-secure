<?php
/**
 * Control 5 — serve the login form from a custom path and 404 the default one.
 *
 * This is obscurity, not security, and it is labelled that way in the UI and the evidence
 * pack. What it actually buys on cheap shared hosting is real but narrow: the commodity
 * bots that hammer `/wp-login.php` all day stop generating load and log noise. It stops no
 * targeted attacker.
 *
 * The dangerous failure mode is locking the operator out of their own site, so there are
 * four independent protections:
 *
 *  1. **The candidate path is probed over a real HTTP loopback before the setting is saved.**
 *     A short-lived one-time token makes the probe answer at the candidate path *without*
 *     activating the slug for anyone else. That proves the host actually routes the path to
 *     WordPress — the usual cause of a self-inflicted lockout is a host or CDN rule that
 *     never lets the request reach PHP at all.
 *  2. If the loopback cannot run (many shared hosts block it), the save is **refused** unless
 *     the operator explicitly acknowledges the risk, and that acknowledgement is recorded as
 *     an accepted exception (SSDLC §10).
 *  3. `wp-login.php` is only blocked for **anonymous** requests. A signed-in administrator
 *     can always reach it, so the person changing the setting cannot lock themselves out of
 *     the session they are changing it from.
 *  4. `define( 'KWISTECH_SECURE_DISABLE_LOGIN_SLUG', true )` in `wp-config.php` disables the whole
 *     control without database access — the break-glass path.
 *
 * @package Kwistech\Secure
 */

declare( strict_types = 1 );

namespace Kwistech\Secure\Hardening;

use Kwistech\Secure\Audit_Log;
use Kwistech\Secure\Clock;
use Kwistech\Secure\Options;
use Kwistech\Secure\Request;

defined( 'ABSPATH' ) || exit;

/**
 * Custom login path.
 */
final class Login_Slug extends Control {

	public const EMERGENCY_CONSTANT = 'KWISTECH_SECURE_DISABLE_LOGIN_SLUG';
	public const PROBE_TRANSIENT    = 'kwistech_secure_login_slug_probe';
	public const PROBE_MARKER       = 'KWS_LOGIN_SLUG_PROBE_OK';
	public const PROBE_TTL          = 120;

	/**
	 * {@inheritDoc}
	 */
	public function id(): string {
		return 'login_slug';
	}

	/**
	 * {@inheritDoc}
	 */
	public function label(): string {
		return __( 'Move the login page to a custom address', 'kwistech-secure' );
	}

	/**
	 * {@inheritDoc}
	 */
	public function description(): string {
		return __( 'Serves the sign-in form from a path you choose and returns 404 for /wp-login.php to signed-out visitors. This reduces automated login noise; it is not a substitute for strong passwords or two-factor.', 'kwistech-secure' );
	}

	/**
	 * Has the break-glass constant been set?
	 *
	 * @return bool
	 */
	public static function emergency_disabled(): bool {
		return defined( self::EMERGENCY_CONSTANT ) && constant( self::EMERGENCY_CONSTANT );
	}

	/**
	 * {@inheritDoc}
	 */
	public function is_enabled(): bool {
		if ( self::emergency_disabled() ) {
			return false;
		}

		return Options::bool( 'login_slug_enabled' ) && '' !== self::slug();
	}

	/**
	 * The configured slug, re-validated on read.
	 *
	 * Re-validating rather than trusting the stored value means a slug written directly into
	 * the database (by a migration, a bad import, or an attacker with DB access) still has to
	 * satisfy the same rules before it can affect routing.
	 *
	 * @return string
	 */
	public static function slug(): string {
		return Options::sanitize_login_slug( Options::get( 'login_slug', '' ) );
	}

	/**
	 * The full login URL for the current configuration.
	 *
	 * @return string
	 */
	public static function login_url(): string {
		$slug = self::slug();

		if ( '' === $slug ) {
			return wp_login_url();
		}

		return home_url( '/' . $slug . '/' );
	}

	/**
	 * The path of an address, without a slash at the end: '/blog' for `https://example.com/blog/`.
	 *
	 * @param string $url Full address.
	 * @return string
	 */
	private static function path_of( string $url ): string {
		return untrailingslashit( (string) wp_parse_url( $url, PHP_URL_PATH ) );
	}

	/**
	 * Is this request for the given custom address?
	 *
	 * Compared with the whole address, because a site can live in a folder.
	 *
	 * @param string $slug Custom address, already sanitised.
	 * @return bool
	 */
	private static function is_request_for( string $slug ): bool {
		return '' !== $slug && untrailingslashit( Request::path() ) === self::path_of( home_url( '/' . $slug . '/' ) );
	}

	/**
	 * {@inheritDoc}
	 */
	public function register(): void {
		// The probe answers even when the control is off — that is the whole point, it runs
		// before the setting is saved. Not priority 1: the plugin starts there, and WordPress
		// skips what is added to the priority it is running, so the probe never got an answer.
		add_action( 'plugins_loaded', array( $this, 'maybe_answer_probe' ), 2 );

		if ( ! $this->is_enabled() ) {
			return;
		}

		add_action( 'plugins_loaded', array( $this, 'route_request' ), 2 );

		foreach ( array( 'site_url', 'network_site_url' ) as $filter ) {
			add_filter( $filter, array( $this, 'filter_site_url' ), 10, 3 );
		}

		add_filter( 'login_url', array( $this, 'filter_login_url' ), 10, 3 );
		add_filter( 'logout_url', array( $this, 'filter_simple_url' ), 10, 1 );
		add_filter( 'lostpassword_url', array( $this, 'filter_simple_url' ), 10, 1 );
		add_filter( 'register_url', array( $this, 'filter_simple_url' ), 10, 1 );
		add_filter( 'wp_redirect', array( $this, 'filter_redirect' ), 10, 1 );
	}

	/*
	 * ---------------------------------------------------------------------
	 * Routing
	 * ---------------------------------------------------------------------
	 */

	/**
	 * Serve the login form at the custom path, and hide the default one.
	 *
	 * @return void
	 */
	public function route_request(): void {
		if ( self::is_request_for( self::slug() ) ) {
			// wp-login.php, and much of core, branches on $pagenow, from the first hooks on.
			$GLOBALS['pagenow'] = 'wp-login.php'; // phpcs:ignore WordPress.WP.GlobalVariablesOverride.Prohibited

			// Last on `wp_loaded`, where a direct request for wp-login.php starts too. Any earlier
			// and constants, the theme and other plugins are missing: the sign-in form then
			// ended in a 500 error.
			add_action( 'wp_loaded', array( $this, 'serve_login_page' ), PHP_INT_MAX );

			return;
		}

		// Block the default entry point for signed-out visitors only.
		if ( untrailingslashit( Request::path() ) === self::path_of( site_url( '/wp-login.php' ) ) && ! is_user_logged_in() ) {
			$this->not_found();
		}
	}

	/**
	 * Include wp-login.php in place, as if it had been requested directly.
	 *
	 * `wp-login.php` begins with `require __DIR__ . '/wp-load.php'`, which is a no-op here
	 * because wp-config.php has already been required once — so this loads the login handler
	 * without re-bootstrapping WordPress.
	 *
	 * @return void
	 */
	public function serve_login_page(): void {
		// These must be declared global *and left bound*. wp-login.php is included inside
		// this method, so its top-level assignments land in this function's scope; core
		// helpers such as login_header() then read them via `global $error`. Without the
		// declaration below the two would be different variables and error messages would
		// silently vanish. Do not "tidy" this by unsetting them.
		global $pagenow, $error, $interim_login, $action, $user_login;

		// Not our constant to prefix: this is WordPress's own, and wp-login.php defines it
		// on every normal request. Serving the login form from a different URL means we have
		// to define it here instead, exactly as core would.
		if ( ! defined( 'WP_USE_THEMES' ) ) {
			// phpcs:ignore WordPress.NamingConventions.PrefixAllGlobals.NonPrefixedConstantFound -- core constant, defined here in core's stead.
			define( 'WP_USE_THEMES', false );
		}

		// Never allow the login form itself to be cached or indexed.
		nocache_headers();
		header( 'X-Robots-Tag: noindex, nofollow', true );

		require_once ABSPATH . 'wp-login.php';

		exit;
	}

	/**
	 * Emit a genuine 404 for the hidden default login path.
	 *
	 * A 404 rather than a redirect: a redirect confirms the plugin is installed and often
	 * leaks the real slug in the Location header.
	 *
	 * @return void
	 */
	private function not_found(): void {
		status_header( 404 );
		nocache_headers();
		header( 'Content-Type: text/html; charset=utf-8', true );
		header( 'X-Robots-Tag: noindex, nofollow', true );

		echo '<!doctype html><html lang="en"><head><meta charset="utf-8"><title>404</title></head><body><h1>404</h1><p>Not found.</p></body></html>';

		exit;
	}

	/*
	 * ---------------------------------------------------------------------
	 * URL rewriting
	 * ---------------------------------------------------------------------
	 */

	/**
	 * Rewrite core's wp-login.php URLs to the custom path.
	 *
	 * @param string      $url    Generated URL.
	 * @param string      $path   Requested path.
	 * @param string|null $scheme URL scheme.
	 * @return string
	 */
	public function filter_site_url( $url, $path = '', $scheme = null ): string {
		$url = (string) $url;

		if ( ! in_array( $scheme, array( 'login', 'login_post' ), true ) ) {
			return $url;
		}

		if ( false === strpos( (string) $path, 'wp-login.php' ) ) {
			return $url;
		}

		return $this->swap_login_path( $url );
	}

	/**
	 * Rewrite wp_login_url().
	 *
	 * @param string $login_url    Generated URL.
	 * @param string $redirect     Redirect target.
	 * @param bool   $force_reauth Whether reauthentication is forced.
	 * @return string
	 */
	public function filter_login_url( $login_url, $redirect = '', $force_reauth = false ): string {
		unset( $redirect, $force_reauth );

		return $this->swap_login_path( (string) $login_url );
	}

	/**
	 * Rewrite single-argument URL filters.
	 *
	 * @param string $url Generated URL.
	 * @return string
	 */
	public function filter_simple_url( $url ): string {
		return $this->swap_login_path( (string) $url );
	}

	/**
	 * Rewrite redirects that would send someone to the hidden default path.
	 *
	 * Core redirects to a bare `wp-login.php?checkemail=confirm` after a reset request, and
	 * wp_safe_redirect() completes it from the current address. On the custom address that gave
	 * `/my-door/my-door/`, so an address without a host is built anew.
	 *
	 * @param string $location Redirect target.
	 * @return string
	 */
	public function filter_redirect( $location ): string {
		$location = (string) $location;

		if ( '' !== self::slug() && 1 === preg_match( '#^(?:/(?:[^?\#]*/)?)?wp-login\.php(\?.*)?$#s', $location, $parts ) ) {
			return self::login_url() . ( $parts[1] ?? '' );
		}

		return $this->swap_login_path( $location );
	}

	/**
	 * Replace the `wp-login.php` segment of a URL with the custom slug.
	 *
	 * @param string $url Any URL.
	 * @return string
	 */
	private function swap_login_path( string $url ): string {
		if ( '' === $url || false === strpos( $url, 'wp-login.php' ) ) {
			return $url;
		}

		$slug = self::slug();

		if ( '' === $slug ) {
			return $url;
		}

		// WordPress can live in a folder of its own (`/wp/wp-login.php`), but the custom address
		// belongs to the site's address. What is left is an address inside another one's query.
		$url = str_replace( self::path_of( site_url( '/wp-login.php' ) ), self::path_of( home_url( '/' . $slug . '/' ) ) . '/', $url );

		return str_replace( 'wp-login.php', $slug . '/', $url );
	}

	/*
	 * ---------------------------------------------------------------------
	 * Pre-save probe
	 * ---------------------------------------------------------------------
	 */

	/**
	 * Arm a one-time probe for a candidate slug.
	 *
	 * @param string $slug Candidate slug (already sanitised).
	 * @return string The probe token.
	 * @throws \Exception When the platform CSPRNG is unavailable.
	 */
	public static function arm_probe( string $slug ): string {
		$token = bin2hex( random_bytes( 16 ) );

		set_transient(
			self::PROBE_TRANSIENT,
			array(
				'slug'  => $slug,
				'token' => $token,
			),
			self::PROBE_TTL
		);

		return $token;
	}

	/**
	 * Answer an armed probe.
	 *
	 * Deliberately dumb: it proves only that a request to the candidate path reached this
	 * plugin's PHP. That is the thing that actually varies between hosts.
	 *
	 * @return void
	 */
	public function maybe_answer_probe(): void {
		// phpcs:disable WordPress.Security.NonceVerification.Recommended -- the token below is
		// the authenticator: single-use, short-lived and compared in constant time. A nonce
		// cannot be used here because the caller is unauthenticated by definition.
		// Disable/enable rather than a single ignore line: the statement spans three lines and
		// a bare `phpcs:ignore` only covers the one directly after it.
		$token = isset( $_GET['kwistech_secure_probe'] ) && is_scalar( $_GET['kwistech_secure_probe'] )
			? sanitize_text_field( (string) wp_unslash( $_GET['kwistech_secure_probe'] ) )
			: '';
		// phpcs:enable WordPress.Security.NonceVerification.Recommended

		if ( '' === $token ) {
			return;
		}

		$probe = get_transient( self::PROBE_TRANSIENT );

		if ( ! is_array( $probe ) || ! isset( $probe['slug'], $probe['token'] ) ) {
			return;
		}

		if ( ! is_string( $probe['token'] ) || ! hash_equals( $probe['token'], $token ) ) {
			return;
		}

		if ( ! is_string( $probe['slug'] ) || ! self::is_request_for( $probe['slug'] ) ) {
			return;
		}

		status_header( 200 );
		nocache_headers();
		header( 'Content-Type: text/plain; charset=utf-8', true );
		header( 'X-Robots-Tag: noindex, nofollow', true );

		echo self::PROBE_MARKER; // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- fixed constant.

		exit;
	}

	/**
	 * Run the loopback probe for a candidate slug.
	 *
	 * @param string $slug Candidate slug (already sanitised).
	 * @return array{ok:bool,reason:string,detail:string}
	 */
	public static function probe( string $slug ): array {
		if ( '' === $slug ) {
			return array(
				'ok'     => false,
				'reason' => 'invalid_slug',
				'detail' => __( 'That address is not usable. Use 3-64 lowercase letters, numbers, dashes or underscores, and avoid names WordPress already uses.', 'kwistech-secure' ),
			);
		}

		try {
			$token = self::arm_probe( $slug );
		} catch ( \Exception $e ) {
			return array(
				'ok'     => false,
				'reason' => 'no_csprng',
				'detail' => __( 'This server could not generate a secure random token, so the address could not be tested.', 'kwistech-secure' ),
			);
		}

		// The URL is built from home_url() and a slug that already passed a strict
		// allow-list — no part of it comes from free-form input (SSRF, A01).
		$url = add_query_arg( 'kwistech_secure_probe', $token, home_url( '/' . $slug . '/' ) );

		$response = wp_remote_get(
			$url,
			array(
				'timeout'     => 10,
				'redirection' => 2,
				'sslverify'   => true,
				'headers'     => array( 'X-Kws-Probe' => '1' ),
			)
		);

		delete_transient( self::PROBE_TRANSIENT );

		if ( is_wp_error( $response ) ) {
			return array(
				'ok'     => false,
				'reason' => 'loopback_failed',
				'detail' => sprintf(
					/* translators: %s: error message from the HTTP request */
					__( 'This site could not make an HTTP request to itself, so the new address could not be verified (%s). Many shared hosts block these loopback requests. You can still save, but you must acknowledge that you have tested the address yourself.', 'kwistech-secure' ),
					$response->get_error_message()
				),
			);
		}

		$code = (int) wp_remote_retrieve_response_code( $response );
		$body = (string) wp_remote_retrieve_body( $response );

		if ( 200 === $code && false !== strpos( $body, self::PROBE_MARKER ) ) {
			return array(
				'ok'     => true,
				'reason' => 'ok',
				'detail' => __( 'The new address was reached successfully.', 'kwistech-secure' ),
			);
		}

		return array(
			'ok'     => false,
			'reason' => 'unexpected_response',
			'detail' => sprintf(
				/* translators: %d: HTTP status code */
				__( 'The new address did not respond as expected (HTTP %d). Something between the browser and WordPress — a host rule, a caching layer, or another plugin — is handling that path. Choose a different address.', 'kwistech-secure' ),
				$code
			),
		);
	}

	/**
	 * Record that an operator saved a slug despite an unverifiable loopback.
	 *
	 * @param string $slug   Slug saved.
	 * @param string $reason Probe failure reason.
	 * @return void
	 */
	public static function record_unverified_save( string $slug, string $reason ): void {
		Audit_Log::record(
			'login_slug.saved_unverified',
			$slug,
			array(
				'context' => array(
					'probe_reason'   => $reason,
					'acknowledged'   => true,
					'emergency_note' => 'define( KWISTECH_SECURE_DISABLE_LOGIN_SLUG, true ) in wp-config.php reverses this.',
					'recorded_at'    => Clock::sql_utc(),
				),
			)
		);
	}

	/**
	 * {@inheritDoc}
	 */
	public function status(): array {
		if ( self::emergency_disabled() ) {
			return $this->result(
				self::OFF,
				__( 'Disabled by the KWISTECH_SECURE_DISABLE_LOGIN_SLUG constant in wp-config.php (emergency override).', 'kwistech-secure' )
			);
		}

		if ( ! Options::bool( 'login_slug_enabled' ) ) {
			return $this->result( self::OFF, __( 'The login page is at the default /wp-login.php address.', 'kwistech-secure' ) );
		}

		if ( '' === self::slug() ) {
			return $this->result(
				self::FAIL,
				__( 'The control is switched on but no valid address is configured, so /wp-login.php is still in use.', 'kwistech-secure' )
			);
		}

		return $this->result(
			self::PASS,
			sprintf(
				/* translators: %s: login path */
				__( 'The sign-in form is served from /%s/ and /wp-login.php returns 404 to signed-out visitors.', 'kwistech-secure' ),
				self::slug()
			)
		);
	}
}
