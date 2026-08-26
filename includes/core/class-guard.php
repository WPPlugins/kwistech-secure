<?php
/**
 * The single authorisation choke point.
 *
 * SSDLC §2 says centralise security-sensitive logic instead of scattering ad-hoc checks, and
 * §3.5 says deny by default. Every state-changing entry point in this plugin calls
 * `Guard::authorize()` as its first statement — there is no second way in. That makes the
 * capability + nonce rule one testable assertion rather than N places to get wrong.
 *
 * There are no exceptions. Every entry point is a wp-admin request made by a signed-in
 * administrator: the plugin exposes no REST route, no `admin_post_nopriv` handler and no
 * webhook, so nothing reaches it that could not carry a nonce (ADR-0004).
 *
 * @package Kwistech\Secure
 */

declare( strict_types = 1 );

namespace Kwistech\Secure;

defined( 'ABSPATH' ) || exit;

/**
 * Capability and nonce enforcement.
 */
final class Guard {

	/**
	 * The only capability this plugin recognises. Nothing here is safe for editors.
	 */
	public const CAPABILITY = 'manage_options';

	/**
	 * Has authorize() passed during this request?
	 *
	 * The request helpers that read `$_POST` consult this before returning anything. Until
	 * 1.6.0 the rule "every handler calls Guard::authorize() first" was held by a comment on
	 * each helper, which is a convention rather than a control: a handler added later that
	 * forgot the call would read unauthenticated POST data and the comment would still claim
	 * it could not. Now the read itself fails closed (SSDLC §0.5, §2, A01).
	 *
	 * Request-scoped. PHP starts each request with this false, and nothing sets it but the
	 * successful path through authorize().
	 *
	 * @var bool
	 */
	private static $authorized = false;

	/**
	 * Does the current user hold the admin capability?
	 *
	 * @return bool
	 */
	public static function can_manage(): bool {
		return function_exists( 'current_user_can' ) && current_user_can( self::CAPABILITY );
	}

	/**
	 * Enforce capability + nonce, or stop the request.
	 *
	 * Fails closed: any missing or unverifiable element ends the request with a 403 rather
	 * than falling through (SSDLC §0.5, A01).
	 *
	 * @param string $action     Nonce action name.
	 * @param string $nonce_field Request key holding the nonce.
	 * @param string $method     Required HTTP method ('POST' or 'GET').
	 * @return void
	 */
	public static function authorize( string $action, string $nonce_field = '_wpnonce', string $method = 'POST' ): void {
		if ( strtoupper( Request::server( 'REQUEST_METHOD' ) ) !== strtoupper( $method ) ) {
			self::deny( 'method', $action );
		}

		if ( ! self::can_manage() ) {
			self::deny( 'capability', $action );
		}

		$nonce = self::read_nonce( $nonce_field, $method );

		if ( '' === $nonce || ! wp_verify_nonce( $nonce, $action ) ) {
			self::deny( 'nonce', $action );
		}

		// Reached only when the method, capability and nonce all passed.
		self::$authorized = true;
	}

	/**
	 * Has this request passed the capability + nonce check?
	 *
	 * Read by the helpers that pull fields out of `$_POST`, so an unguarded handler reads
	 * nothing rather than reading untrusted input.
	 *
	 * @return bool
	 */
	public static function is_authorized(): bool {
		return self::$authorized;
	}

	/**
	 * Clear the authorised flag.
	 *
	 * Test seam. Each test case starts from a request that has authorised nothing, which is
	 * what a real request does; without this the flag would leak between tests and a helper
	 * that should refuse to read would appear to work.
	 *
	 * @return void
	 */
	public static function forget_authorization(): void {
		self::$authorized = false;
	}

	/**
	 * Capability-only check for read-only screens.
	 *
	 * @return void
	 */
	public static function authorize_read(): void {
		if ( ! self::can_manage() ) {
			self::deny( 'capability', 'read' );
		}
	}

	/**
	 * Pull the nonce out of the request without trusting its shape.
	 *
	 * @param string $field  Request key.
	 * @param string $method HTTP method to read from.
	 * @return string
	 */
	private static function read_nonce( string $field, string $method ): string {
		// Both codes: the sniff reports .Recommended for $_GET and .Missing for $_POST, and
		// this line touches both superglobals.
		// phpcs:ignore WordPress.Security.NonceVerification.Recommended, WordPress.Security.NonceVerification.Missing -- this *is* the nonce read.
		$source = 'GET' === strtoupper( $method ) ? $_GET : $_POST;

		if ( ! isset( $source[ $field ] ) || ! is_scalar( $source[ $field ] ) ) {
			return '';
		}

		$nonce = sanitize_text_field( (string) wp_unslash( $source[ $field ] ) );

		return 1 === preg_match( '/^[A-Za-z0-9]{6,32}$/', $nonce ) ? $nonce : '';
	}

	/**
	 * Record the denial and end the request.
	 *
	 * The user-facing message is deliberately generic (SSDLC §3.8): the detail goes to the
	 * audit log, not to the person who just failed the check.
	 *
	 * @param string $reason Internal reason code.
	 * @param string $action Attempted action.
	 * @return void
	 */
	private static function deny( string $reason, string $action ): void {
		Audit_Log::record(
			'authz.denied',
			$action,
			array( 'context' => array( 'reason' => $reason ) )
		);

		wp_die(
			esc_html__( 'You are not allowed to do that.', 'kwistech-secure' ),
			esc_html__( 'Permission denied', 'kwistech-secure' ),
			array( 'response' => 403 )
		);
	}

	/**
	 * Build the canonical nonce action name for a plugin action.
	 *
	 * @param string $action Short action name.
	 * @param string $suffix Optional object discriminator (e.g. a purchase id).
	 * @return string
	 */
	public static function action( string $action, string $suffix = '' ): string {
		return 'kwistech_secure_' . $action . ( '' === $suffix ? '' : '_' . $suffix );
	}
}
