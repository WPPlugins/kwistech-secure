<?php
/**
 * Control 9 — take `unfiltered_html` away from non-administrators.
 *
 * `unfiltered_html` lets a role save raw `<script>` into post content. On a single site
 * WordPress grants it to administrators *and editors*; on multisite only to super admins.
 * An editor account is a much softer target than an administrator account, and the
 * capability turns "compromised editor" into stored XSS against every administrator who
 * later opens that post — which is privilege escalation by another name (A01/A05).
 *
 * **Why a capability filter rather than the `DISALLOW_UNFILTERED_HTML` constant.** The
 * constant is all-or-nothing: it also strips the capability from administrators, which
 * breaks legitimate embed and custom-HTML workflows and tends to get switched straight back
 * off. Filtering `map_meta_cap` expresses the actual requirement — "non-admins only" — so
 * the control survives contact with real use. The `everyone` mode is offered for operators
 * who do want the stricter setting, and the constant is reported either way.
 *
 * @package Kwistech\Secure
 */

declare( strict_types = 1 );

namespace Kwistech\Secure\Hardening;

use Kwistech\Secure\Guard;
use Kwistech\Secure\Options;

defined( 'ABSPATH' ) || exit;

/**
 * Restriction of the unfiltered_html capability.
 */
final class Unfiltered_Html extends Control {

	/**
	 * {@inheritDoc}
	 */
	public function id(): string {
		return 'unfiltered_html';
	}

	/**
	 * {@inheritDoc}
	 */
	public function label(): string {
		return __( 'Restrict raw HTML and script posting', 'kwistech-secure' );
	}

	/**
	 * {@inheritDoc}
	 */
	public function description(): string {
		return __( 'Stops editors and other non-administrators saving unfiltered HTML, which would let a compromised editor account plant a script that runs in your browser.', 'kwistech-secure' );
	}

	/**
	 * Configured mode: non_admins, everyone, or off.
	 *
	 * @return string
	 */
	public function mode(): string {
		return Options::str( 'disallow_unfiltered_html' );
	}

	/**
	 * {@inheritDoc}
	 */
	public function is_enabled(): bool {
		return 'off' !== $this->mode();
	}

	/**
	 * {@inheritDoc}
	 */
	public function register(): void {
		if ( ! $this->is_enabled() ) {
			return;
		}

		// Late priority so this is the last word after any role plugin has had its say.
		add_filter( 'map_meta_cap', array( $this, 'filter_cap' ), 99, 4 );
	}

	/**
	 * Deny `unfiltered_html` according to the configured mode.
	 *
	 * @param array<int,string> $caps    Required primitive capabilities.
	 * @param string            $cap     Capability being checked.
	 * @param int               $user_id User being checked.
	 * @param array<int,mixed>  $args    Extra arguments.
	 * @return array<int,string>
	 */
	public function filter_cap( $caps, $cap = '', $user_id = 0, $args = array() ): array {
		unset( $args );

		if ( 'unfiltered_html' !== $cap ) {
			return (array) $caps;
		}

		if ( 'everyone' === $this->mode() ) {
			return array( 'do_not_allow' );
		}

		// non_admins: keep it for anyone who can already change site configuration, since
		// they can reach the same outcome through other doors anyway.
		if ( user_can( (int) $user_id, Guard::CAPABILITY ) ) {
			return (array) $caps;
		}

		return array( 'do_not_allow' );
	}

	/**
	 * Roles other than administrator that still hold the capability.
	 *
	 * Read from the stored role definitions, so it reflects what a role plugin has done.
	 *
	 * @return array<int,string>
	 */
	public static function roles_with_capability(): array {
		$found = array();

		if ( ! function_exists( 'wp_roles' ) ) {
			return $found;
		}

		foreach ( wp_roles()->roles as $slug => $role ) {
			if ( 'administrator' === $slug ) {
				continue;
			}

			if ( ! empty( $role['capabilities']['unfiltered_html'] ) ) {
				$found[] = isset( $role['name'] ) ? (string) $role['name'] : (string) $slug;
			}
		}

		return $found;
	}

	/**
	 * {@inheritDoc}
	 */
	public function status(): array {
		$constant_set = defined( 'DISALLOW_UNFILTERED_HTML' ) && DISALLOW_UNFILTERED_HTML;
		$roles        = self::roles_with_capability();

		if ( ! $this->is_enabled() ) {
			if ( $constant_set ) {
				return $this->result(
					self::PASS,
					__( 'This control is switched off, but DISALLOW_UNFILTERED_HTML is already defined in wp-config.php, which blocks unfiltered HTML for everyone.', 'kwistech-secure' )
				);
			}

			return $this->result(
				self::FAIL,
				array() === $roles
					? __( 'Unfiltered HTML is unrestricted, though no non-administrator role currently holds the capability.', 'kwistech-secure' )
					: sprintf(
						/* translators: %s: comma-separated role names */
						__( 'Unfiltered HTML is unrestricted and these non-administrator roles can post raw scripts: %s.', 'kwistech-secure' ),
						implode( ', ', $roles )
					)
			);
		}

		if ( 'everyone' === $this->mode() ) {
			return $this->result( self::PASS, __( 'No role, including administrators, can save unfiltered HTML.', 'kwistech-secure' ) );
		}

		return $this->result(
			self::PASS,
			$constant_set
				? __( 'Only administrators can save unfiltered HTML — and DISALLOW_UNFILTERED_HTML in wp-config.php blocks even them.', 'kwistech-secure' )
				: __( 'Only administrators can save unfiltered HTML. Editors and all other roles are blocked.', 'kwistech-secure' )
		);
	}
}
