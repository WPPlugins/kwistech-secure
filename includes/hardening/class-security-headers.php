<?php
/**
 * Control 11 — security response headers.
 *
 * Four headers, chosen because each one closes a real attack and none of them can break a
 * working site:
 *
 *   - `X-Content-Type-Options: nosniff` — stops a browser second-guessing a Content-Type.
 *     Without it, an uploaded file served as text/plain can still be executed as script if
 *     the sniffer decides it looks like one.
 *   - `X-Frame-Options: SAMEORIGIN` — clickjacking. SAMEORIGIN rather than DENY, because DENY
 *     breaks the theme customiser, block-editor previews and any legitimate same-site embed,
 *     and the attack being prevented is a *cross*-origin frame either way.
 *   - `Referrer-Policy: strict-origin-when-cross-origin` — stops full URLs, including
 *     nonce-bearing admin URLs, leaking to third parties in the Referer header.
 *   - `X-Permitted-Cross-Domain-Policies: none` — refuses the legacy Adobe cross-domain
 *     policy mechanism, which can otherwise be abused to read same-origin content.
 *
 * Three headers are deliberately absent, and the reasons matter more than the list:
 *
 *   - **Content-Security-Policy.** wp-admin is built on inline script and inline style. Any
 *     CSP that leaves the admin usable has to allow `unsafe-inline`, and a CSP with
 *     `unsafe-inline` does not stop the attack CSP exists to stop. Shipping one would let
 *     this plugin claim a control it does not have, which is worse than not having it.
 *   - **Strict-Transport-Security.** Sending HSTS from a site that is not fully on HTTPS
 *     locks visitors out of it, and the header is not revocable inside its own max-age. This
 *     belongs in server configuration, where the operator can see the certificate. The
 *     "force SSL for admin" control already reports on HTTPS.
 *   - **Permissions-Policy.** Every useful value breaks something (autoplay, payment
 *     request, camera on a booking form), and the failure is silent.
 *
 * Existing headers are never overwritten. WordPress core sends `X-Frame-Options: SAMEORIGIN`
 * on admin and login screens itself, and hosts and CDNs commonly add several of these at the
 * edge. Two `X-Frame-Options` headers on one response is not twice as safe — browsers have
 * historically ignored the pair outright.
 *
 * @package Kwistech\Secure
 */

declare( strict_types = 1 );

namespace Kwistech\Secure\Hardening;

use Kwistech\Secure\Options;

defined( 'ABSPATH' ) || exit;

/**
 * Response header switch.
 */
final class Security_Headers extends Control {

	/**
	 * Header name => value.
	 *
	 * @var array<string,string>
	 */
	private const HEADERS = array(
		'X-Content-Type-Options'            => 'nosniff',
		'X-Frame-Options'                   => 'SAMEORIGIN',
		'Referrer-Policy'                   => 'strict-origin-when-cross-origin',
		'X-Permitted-Cross-Domain-Policies' => 'none',
	);

	/**
	 * {@inheritDoc}
	 */
	public function id(): string {
		return 'security_headers';
	}

	/**
	 * {@inheritDoc}
	 */
	public function label(): string {
		return __( 'Send security response headers', 'kwistech-secure' );
	}

	/**
	 * {@inheritDoc}
	 */
	public function description(): string {
		return __( 'Adds four browser-side protections to every response: no MIME sniffing, no cross-origin framing, no URL leakage in the Referer header, and no legacy cross-domain policy. Headers your server or CDN already sends are left alone.', 'kwistech-secure' );
	}

	/**
	 * {@inheritDoc}
	 */
	public function is_enabled(): bool {
		return Options::bool( 'security_headers_enabled' );
	}

	/**
	 * {@inheritDoc}
	 */
	public function register(): void {
		if ( ! $this->is_enabled() ) {
			return;
		}

		// Front end, feeds and REST all pass through send_headers. wp-admin and wp-login.php
		// do not, hence the other two hooks; all three land before output starts.
		add_action( 'send_headers', array( $this, 'send' ) );
		add_action( 'admin_init', array( $this, 'send' ) );
		add_action( 'login_init', array( $this, 'send' ) );
	}

	/**
	 * Emit the headers that are not already present.
	 *
	 * @return void
	 */
	public function send(): void {
		if ( headers_sent() ) {
			return;
		}

		foreach ( self::HEADERS as $name => $value ) {
			if ( self::already_sent( $name ) ) {
				continue;
			}

			// Third argument false: never replace. self::already_sent() has established
			// nothing set this one, and `false` means a later, better-informed caller can
			// still add its own rather than being silently clobbered by ours.
			header( $name . ': ' . $value, false );
		}
	}

	/**
	 * Is a header of this name already queued on the current response?
	 *
	 * @param string $name Header name.
	 * @return bool
	 */
	private static function already_sent( string $name ): bool {
		$needle = strtolower( $name ) . ':';

		foreach ( headers_list() as $header ) {
			if ( 0 === strpos( strtolower( $header ), $needle ) ) {
				return true;
			}
		}

		return false;
	}

	/**
	 * The headers this control manages, and whether each is on the current response.
	 *
	 * @return array<string,bool>
	 */
	public static function observed(): array {
		$seen = array();

		foreach ( array_keys( self::HEADERS ) as $name ) {
			$seen[ $name ] = self::already_sent( $name );
		}

		return $seen;
	}

	/**
	 * {@inheritDoc}
	 */
	public function status(): array {
		$observed = self::observed();
		$missing  = array_keys( array_filter( $observed, static fn( bool $present ): bool => ! $present ) );

		if ( ! $this->is_enabled() ) {
			return $this->result(
				array() === $missing ? self::UNKNOWN : self::FAIL,
				array() === $missing
					? __( 'This control is switched off, but all four headers are present anyway — your server or CDN is sending them. Nothing to fix; switching the control on would change nothing.', 'kwistech-secure' )
					: sprintf(
						/* translators: %s: comma-separated header names */
						__( 'These response headers are absent: %s.', 'kwistech-secure' ),
						implode( ', ', $missing )
					)
			);
		}

		// Measured on the admin response currently being generated, which is the only
		// response this code can observe. A CDN or reverse proxy can still add or strip
		// headers after WordPress is finished, and nothing here would see that.
		if ( array() !== $missing ) {
			return $this->result(
				self::UNKNOWN,
				sprintf(
					/* translators: %s: comma-separated header names */
					__( 'Enabled, but these headers were not on this page\'s response: %s. Something is removing them after WordPress sends them — check your server or CDN configuration.', 'kwistech-secure' ),
					implode( ', ', $missing )
				)
			);
		}

		return $this->result(
			self::PASS,
			sprintf(
				/* translators: %s: comma-separated header names */
				__( 'All four headers are present on this response: %s. Measured on the page you are reading; a CDN could still alter them further out.', 'kwistech-secure' ),
				implode( ', ', array_keys( $observed ) )
			)
		);
	}
}
