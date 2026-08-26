<?php
/**
 * Control 7 — disable XML-RPC.
 *
 * `xmlrpc.php` accepts `system.multicall`, which lets one HTTP request carry hundreds of
 * `wp.getUsersBlogs` password guesses. That is why it is a brute-force favourite: it turns
 * a rate-limited login form into a bulk oracle. It is also a pingback-driven SSRF/DDoS
 * amplifier.
 *
 * Most sites need none of it. The exception is a Jetpack-style remote service or the
 * official mobile apps, so the control detects those and *warns* rather than silently
 * breaking them (SSDLC §0.7 — surface, don't suppress).
 *
 * @package Kwistech\Secure
 */

declare( strict_types = 1 );

namespace Kwistech\Secure\Hardening;

use Kwistech\Secure\Options;
use Kwistech\Secure\Plugin_Registry;

defined( 'ABSPATH' ) || exit;

/**
 * XML-RPC switch.
 */
final class Xmlrpc extends Control {

	/**
	 * Plugins that genuinely depend on XML-RPC being reachable.
	 *
	 * Keyed by directory slug — see Plugin_Registry.
	 *
	 * @var array<string,string>
	 */
	private const XMLRPC_DEPENDENTS = array(
		'jetpack'         => 'Jetpack',
		'jetpack-protect' => 'Jetpack Protect',
		'jetpack-boost'   => 'Jetpack Boost',
		'jetpack-backup'  => 'Jetpack VaultPress Backup',
		'vaultpress'      => 'VaultPress',
	);

	/**
	 * {@inheritDoc}
	 */
	public function id(): string {
		return 'xmlrpc';
	}

	/**
	 * {@inheritDoc}
	 */
	public function label(): string {
		return __( 'Disable XML-RPC', 'kwistech-secure' );
	}

	/**
	 * {@inheritDoc}
	 */
	public function description(): string {
		return __( 'Turns off the legacy xmlrpc.php endpoint, which lets attackers bundle many password guesses into one request. Leave it on unless you use Jetpack or the WordPress mobile apps.', 'kwistech-secure' );
	}

	/**
	 * {@inheritDoc}
	 */
	public function is_enabled(): bool {
		return Options::bool( 'xmlrpc_disabled' );
	}

	/**
	 * Active plugins that need XML-RPC.
	 *
	 * @return array<int,string>
	 */
	public static function dependents(): array {
		return Plugin_Registry::active_from( self::XMLRPC_DEPENDENTS );
	}

	/**
	 * {@inheritDoc}
	 */
	public function register(): void {
		if ( ! $this->is_enabled() ) {
			return;
		}

		add_filter( 'xmlrpc_enabled', '__return_false' );

		// xmlrpc_enabled only gates authenticated methods. Refusing the whole endpoint stops
		// unauthenticated pingback abuse as well.
		add_filter( 'xmlrpc_methods', '__return_empty_array', 100 );

		// Stop advertising an endpoint that no longer answers.
		remove_action( 'wp_head', 'rsd_link' );
		add_filter( 'pings_open', '__return_false', 100 );

		add_action( 'xmlrpc_call', array( $this, 'refuse' ), 1 );
	}

	/**
	 * Refuse any XML-RPC call outright.
	 *
	 * @return void
	 */
	public function refuse(): void {
		status_header( 403 );

		wp_die(
			esc_html__( 'XML-RPC services are disabled on this site.', 'kwistech-secure' ),
			esc_html__( 'Forbidden', 'kwistech-secure' ),
			array( 'response' => 403 )
		);
	}

	/**
	 * {@inheritDoc}
	 */
	public function status(): array {
		$dependents = self::dependents();

		if ( ! $this->is_enabled() ) {
			return $this->result(
				self::FAIL,
				array() === $dependents
					? __( 'XML-RPC is reachable and no plugin on this site appears to need it.', 'kwistech-secure' )
					: sprintf(
						/* translators: %s: comma-separated plugin names */
						__( 'XML-RPC is reachable, which is required by: %s.', 'kwistech-secure' ),
						implode( ', ', $dependents )
					)
			);
		}

		if ( array() !== $dependents ) {
			return $this->result(
				self::UNKNOWN,
				sprintf(
					/* translators: %s: comma-separated plugin names */
					__( 'XML-RPC is disabled, but these active plugins normally need it and may now be broken: %s. Re-enable it or remove them.', 'kwistech-secure' ),
					implode( ', ', $dependents )
				)
			);
		}

		return $this->result( self::PASS, __( 'XML-RPC is disabled and no plugin on this site appears to need it.', 'kwistech-secure' ) );
	}
}
