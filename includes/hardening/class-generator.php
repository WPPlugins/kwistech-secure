<?php
/**
 * Control 8 — remove version fingerprints from the front end, where that is cheap and safe.
 *
 * "Cheap and safe" is the operative constraint, and it rules things out as well as in:
 *
 *  - **`?ver=` on script and style URLs is deliberately left alone.** Those query strings are
 *    cache-busters. Stripping them means a browser or CDN keeps serving yesterday's
 *    JavaScript after an update — including after a *security* update. Trading a working
 *    patch-delivery mechanism for a version string an attacker can read six other ways is a
 *    bad deal.
 *  - **`readme.html` is reported, not deleted.** It sits in the web root and states the
 *    version, but this plugin does not delete files it did not create.
 *
 * This is fingerprint reduction, not a security control in its own right, and the evidence
 * pack labels it that way so nobody mistakes it for one. An attacker who wants the version
 * can still diff core asset hashes.
 *
 * @package Kwistech\Secure
 */

declare( strict_types = 1 );

namespace Kwistech\Secure\Hardening;

use Kwistech\Secure\Options;

defined( 'ABSPATH' ) || exit;

/**
 * Generator meta-tag and version-header suppression.
 */
final class Generator extends Control {

	/**
	 * Feed hooks that print `<generator>` independently of `wp_head`.
	 *
	 * @var array<int,string>
	 */
	private const FEED_HOOKS = array(
		'rss2_head',
		'commentsrss2_head',
		'rss_head',
		'rdf_header',
		'atom_head',
		'comments_atom_head',
		'opml_head',
		'app_head',
	);

	/**
	 * {@inheritDoc}
	 */
	public function id(): string {
		return 'hide_generator';
	}

	/**
	 * {@inheritDoc}
	 */
	public function label(): string {
		return __( 'Remove the WordPress version from public pages', 'kwistech-secure' );
	}

	/**
	 * {@inheritDoc}
	 */
	public function description(): string {
		return __( 'Removes the generator meta tag, the generator element in every feed, and the X-Powered-By header. Cache-busting version numbers on scripts and styles are deliberately left in place.', 'kwistech-secure' );
	}

	/**
	 * {@inheritDoc}
	 */
	public function is_enabled(): bool {
		return Options::bool( 'hide_generator' );
	}

	/**
	 * {@inheritDoc}
	 */
	public function register(): void {
		if ( ! $this->is_enabled() ) {
			return;
		}

		remove_action( 'wp_head', 'wp_generator' );

		add_filter( 'the_generator', '__return_empty_string' );

		foreach ( self::FEED_HOOKS as $hook ) {
			remove_action( $hook, 'the_generator' );
		}

		add_action( 'send_headers', array( $this, 'remove_powered_by' ) );
	}

	/**
	 * Drop the X-Powered-By header PHP adds by default.
	 *
	 * Only possible while headers are unsent; harmless when they already are.
	 *
	 * @return void
	 */
	public function remove_powered_by(): void {
		if ( ! headers_sent() ) {
			header_remove( 'X-Powered-By' );
		}
	}

	/**
	 * Does readme.html still sit in the web root advertising the version?
	 *
	 * @return bool
	 */
	public static function readme_present(): bool {
		return file_exists( ABSPATH . 'readme.html' );
	}

	/**
	 * {@inheritDoc}
	 */
	public function status(): array {
		if ( ! $this->is_enabled() ) {
			return $this->result( self::OFF, __( 'The WordPress version is published in the page source and in feeds.', 'kwistech-secure' ) );
		}

		if ( self::readme_present() ) {
			return $this->result(
				self::UNKNOWN,
				__( 'Version tags are removed from pages and feeds, but /readme.html still exists in the web root and states the WordPress version. Delete that file manually if you want the fingerprint gone; this plugin does not remove files it did not create.', 'kwistech-secure' )
			);
		}

		return $this->result(
			self::PASS,
			__( 'Version tags are removed from pages and feeds. This reduces fingerprinting only; it is not a security control on its own, and script cache-busting versions are intentionally still present.', 'kwistech-secure' )
		);
	}
}
