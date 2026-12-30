<?php
/**
 * Control 2 — force SSL for wp-admin, but only when HTTPS appears to work.
 *
 * The "only when HTTPS appears to work" qualifier is the entire safety story. Setting
 * `FORCE_SSL_ADMIN` on a site with no working certificate produces an infinite redirect and
 * an admin who cannot log in to undo it. So this control refuses to act unless it can see
 * evidence the site is genuinely reachable over HTTPS: the site address is https, or the
 * current request arrived over TLS. It does not test the certificate itself.
 *
 * @package Kwistech\Secure
 */

declare( strict_types = 1 );

namespace Kwistech\Secure\Hardening;

use Kwistech\Secure\Options;

defined( 'ABSPATH' ) || exit;

/**
 * Conditional FORCE_SSL_ADMIN.
 */
final class Force_Ssl_Admin extends Control {

	/**
	 * {@inheritDoc}
	 */
	public function id(): string {
		return 'force_ssl_admin';
	}

	/**
	 * {@inheritDoc}
	 */
	public function label(): string {
		return __( 'Force HTTPS for wp-admin and login', 'kwistech-secure' );
	}

	/**
	 * {@inheritDoc}
	 */
	public function description(): string {
		return __( 'Applied only when this site appears to work over HTTPS, to avoid a redirect loop on a site without a certificate.', 'kwistech-secure' );
	}

	/**
	 * {@inheritDoc}
	 */
	public function is_enabled(): bool {
		return Options::bool( 'force_ssl_admin' );
	}

	/**
	 * Does this site demonstrably serve HTTPS?
	 *
	 * @return bool
	 */
	public function https_available(): bool {
		if ( function_exists( 'is_ssl' ) && is_ssl() ) {
			return true;
		}

		$home = (string) get_option( 'home', '' );
		$site = (string) get_option( 'siteurl', '' );

		return 0 === strpos( $home, 'https://' ) || 0 === strpos( $site, 'https://' );
	}

	/**
	 * {@inheritDoc}
	 */
	public function register(): void {
		if ( ! $this->is_enabled() || ! $this->https_available() ) {
			return;
		}

		if ( ! defined( 'FORCE_SSL_ADMIN' ) ) {
			define( 'FORCE_SSL_ADMIN', true );
		}
	}

	/**
	 * {@inheritDoc}
	 */
	public function status(): array {
		$forced = defined( 'FORCE_SSL_ADMIN' ) && FORCE_SSL_ADMIN;

		if ( ! $this->is_enabled() ) {
			return $this->result(
				self::OFF,
				$forced
					? __( 'Control is switched off, but FORCE_SSL_ADMIN is already set elsewhere.', 'kwistech-secure' )
					: __( 'Control is switched off; wp-admin is reachable over plain HTTP.', 'kwistech-secure' )
			);
		}

		if ( ! $this->https_available() ) {
			return $this->result(
				self::FAIL,
				__( 'This site is not served over HTTPS, so forcing SSL for wp-admin was skipped to avoid a redirect loop. Install a TLS certificate and set the site address to https://.', 'kwistech-secure' )
			);
		}

		if ( $forced ) {
			return $this->result( self::PASS, __( 'FORCE_SSL_ADMIN is set and the site serves HTTPS.', 'kwistech-secure' ) );
		}

		return $this->result(
			self::FAIL,
			__( 'FORCE_SSL_ADMIN is defined as false elsewhere (most likely wp-config.php), which overrides this control.', 'kwistech-secure' )
		);
	}
}
