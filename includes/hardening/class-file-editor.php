<?php
/**
 * Control 1 — disable the built-in theme and plugin file editor.
 *
 * The editor turns "an attacker got one administrator session" into "an attacker has remote
 * code execution", because it writes arbitrary PHP into files the web server executes. It is
 * the single cheapest hardening win in WordPress.
 *
 * @package Kwistech\Secure
 */

declare( strict_types = 1 );

namespace Kwistech\Secure\Hardening;

use Kwistech\Secure\Options;

defined( 'ABSPATH' ) || exit;

/**
 * DISALLOW_FILE_EDIT / DISALLOW_FILE_MODS enforcement.
 */
final class File_Editor extends Control {

	/**
	 * {@inheritDoc}
	 */
	public function id(): string {
		return 'disable_file_editor';
	}

	/**
	 * {@inheritDoc}
	 */
	public function label(): string {
		return __( 'Disable the theme and plugin file editor', 'kwistech-secure' );
	}

	/**
	 * {@inheritDoc}
	 */
	public function description(): string {
		return __( 'Stops anyone editing PHP from inside wp-admin. A stolen administrator session can no longer be turned directly into code execution.', 'kwistech-secure' );
	}

	/**
	 * {@inheritDoc}
	 */
	public function is_enabled(): bool {
		return Options::bool( 'disable_file_editor' );
	}

	/**
	 * Define DISALLOW_FILE_EDIT if the site has not already.
	 *
	 * Runs at plugin load, which is before any `map_meta_cap()` check for `edit_plugins` or
	 * `edit_themes`, so defining it here is equivalent to defining it in wp-config.php.
	 *
	 * @return void
	 */
	public function register(): void {
		if ( ! $this->is_enabled() ) {
			return;
		}

		// Not ours to prefix, and prefixing it would disable the control: WordPress reads
		// this exact name to decide whether to show the theme and plugin editors. Defining
		// it here is the whole of what this control does.
		if ( ! defined( 'DISALLOW_FILE_EDIT' ) ) {
			// phpcs:ignore WordPress.NamingConventions.PrefixAllGlobals.NonPrefixedConstantFound -- core constant; see above.
			define( 'DISALLOW_FILE_EDIT', true );
		}
	}

	/**
	 * {@inheritDoc}
	 */
	public function status(): array {
		$defined_true = defined( 'DISALLOW_FILE_EDIT' ) && DISALLOW_FILE_EDIT;
		$file_mods    = defined( 'DISALLOW_FILE_MODS' ) && DISALLOW_FILE_MODS;

		if ( ! $this->is_enabled() && ! $defined_true ) {
			return $this->result( self::OFF, __( 'Control is switched off and the file editor is available.', 'kwistech-secure' ) );
		}

		if ( $defined_true ) {
			return $this->result(
				self::PASS,
				$file_mods
					? __( 'DISALLOW_FILE_EDIT is set. DISALLOW_FILE_MODS is also set, so plugin and theme installation is blocked too.', 'kwistech-secure' )
					: __( 'DISALLOW_FILE_EDIT is set; the theme and plugin editors are unavailable.', 'kwistech-secure' )
			);
		}

		// Enabled but the constant was already defined as false somewhere earlier — the
		// operator's wp-config wins, and saying so is more useful than silently disagreeing.
		return $this->result(
			self::FAIL,
			__( 'DISALLOW_FILE_EDIT is defined as false elsewhere (most likely wp-config.php). Remove that definition, or switch this control off to stop the disagreement.', 'kwistech-secure' )
		);
	}
}
