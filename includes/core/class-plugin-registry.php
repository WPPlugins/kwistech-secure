<?php
/**
 * Which other plugins are active, matched by directory slug.
 *
 * The obvious way to ask "is Two Factor active?" is
 * `is_plugin_active( 'two-factor/two-factor.php' )`. That needs the exact main-file name,
 * and main-file names are a guess: miniOrange's is `miniorange_2_factor_settings.php`,
 * All-In-One Security's is `wp-security.php`, and plugins rename theirs between releases.
 *
 * Getting one wrong fails **silently and in the wrong direction**. The evidence pack would
 * report "no two-factor authentication detected" for a site that has it, and the operator
 * would hand that to an insurer. A detection routine that produces a confident false
 * negative is worse than no detection.
 *
 * The directory slug, by contrast, is the plugin's identity on wordpress.org and is stable.
 * So this class matches on the directory and ignores the filename entirely.
 *
 * @package Kwistech\Secure
 */

declare( strict_types = 1 );

namespace Kwistech\Secure;

defined( 'ABSPATH' ) || exit;

/**
 * Active-plugin lookup by directory slug.
 */
final class Plugin_Registry {

	/**
	 * Cached slugs for this request.
	 *
	 * @var array<int,string>|null
	 */
	private static $slugs = null;

	/**
	 * Directory slugs of every active plugin.
	 *
	 * Includes network-activated plugins on multisite, because a plugin activated for the
	 * whole network is every bit as active on this site as a locally activated one.
	 *
	 * @return array<int,string>
	 */
	public static function active_slugs(): array {
		if ( null !== self::$slugs ) {
			return self::$slugs;
		}

		$paths = get_option( 'active_plugins', array() );
		$paths = is_array( $paths ) ? $paths : array();

		if ( is_multisite() ) {
			$network = get_site_option( 'active_sitewide_plugins', array() );

			if ( is_array( $network ) ) {
				// Network-activated plugins are stored as path => timestamp.
				$paths = array_merge( $paths, array_keys( $network ) );
			}
		}

		$slugs = array();

		foreach ( $paths as $path ) {
			$slug = self::slug_from_path( (string) $path );

			if ( '' !== $slug ) {
				$slugs[ $slug ] = true;
			}
		}

		self::$slugs = array_keys( $slugs );

		return self::$slugs;
	}

	/**
	 * Is a plugin with this directory slug active?
	 *
	 * @param string $slug Plugin directory slug, e.g. 'two-factor'.
	 * @return bool
	 */
	public static function is_active( string $slug ): bool {
		return in_array( strtolower( $slug ), self::active_slugs(), true );
	}

	/**
	 * Names of the entries whose slug is active.
	 *
	 * @param array<string,string> $catalogue Slug => human name.
	 * @return array<int,string> Human names, in catalogue order.
	 */
	public static function active_from( array $catalogue ): array {
		$found = array();

		foreach ( $catalogue as $slug => $name ) {
			if ( self::is_active( (string) $slug ) ) {
				$found[] = $name;
			}
		}

		return $found;
	}

	/**
	 * Extract the directory slug from an `active_plugins` entry.
	 *
	 * Entries look like `two-factor/two-factor.php`. A single-file plugin sitting directly
	 * in the plugins directory has no folder, so its filename stands in as the slug.
	 *
	 * @param string $path Plugin path relative to the plugins directory.
	 * @return string Lowercase slug, or '' when the path is unusable.
	 */
	public static function slug_from_path( string $path ): string {
		$path = trim( str_replace( '\\', '/', $path ), '/' );

		if ( '' === $path ) {
			return '';
		}

		$separator = strpos( $path, '/' );

		if ( false === $separator ) {
			// Single-file plugin: strip the extension.
			return strtolower( (string) preg_replace( '/\.php$/i', '', $path ) );
		}

		return strtolower( substr( $path, 0, $separator ) );
	}

	/**
	 * Drop the request cache. Test seam, and used after a plugin is activated mid-request.
	 *
	 * @return void
	 */
	public static function flush(): void {
		self::$slugs = null;
	}
}
