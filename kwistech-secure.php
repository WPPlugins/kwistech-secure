<?php
/**
 * Plugin Name:       Kwistech Secure
 * Plugin URI:        https://kwistech.ca/kwistech-secure
 * Description:       Twelve local hardening controls with an audit trail: two-factor sign-in, login rate limiting, a custom sign-in URL, username-discovery blocking, security response headers, an enforced password policy, XML-RPC off, file editor disabled, and version fingerprints removed. No account, no telemetry, no third-party requests.
 * Version:           1.7.0
 * Requires at least: 6.2
 * Requires PHP:      7.4
 * Author:            Kwistech
 * Author URI:        https://kwistech.ca
 * License:           GPL-2.0-or-later
 * License URI:       https://www.gnu.org/licenses/gpl-2.0.html
 * Text Domain:       kwistech-secure
 *
 * ---------------------------------------------------------------------------------------
 * The Plugin Name is load-bearing and must not be edited casually. WordPress.org derives the
 * plugin slug from this exact value, and the slug is PERMANENT once the plugin is approved.
 * This one yields `kwistech-secure`, which must keep matching:
 *
 *   - the plugin folder name,
 *   - the Text Domain (WordPress 6.7+ only auto-loads translations when the two are equal),
 *   - the add-on's `Requires Plugins: kwistech-secure` header,
 *   - the extension hook prefix, `kwistech_secure_`.
 *
 * It deliberately contains neither "WordPress" nor "WP". Both are restricted terms, and
 * Plugin Check rejects "wp" ANYWHERE in a name or slug -- not merely as the leading word,
 * which is all the written guideline says. The earlier name "Kwistech WP Secure" failed on
 * exactly that. Caught before release it cost a rename; after approval the slug would have
 * been frozen and unfixable.
 *
 * The *display* name can be changed freely after approval. The slug cannot be changed at all.
 *
 * Storage keys are a separate namespace and stay on the older `kwistech_secure_` prefix -- option names,
 * table names and the cron hook. Renaming those is a data migration against the audit log,
 * which is the one table here that must never lose a row, and nothing requires it.
 *
 * No `Domain Path` header: there is no bundled /languages folder, and for a directory-hosted
 * plugin WordPress fetches translations from translate.wordpress.org by slug instead.
 * ---------------------------------------------------------------------------------------
 *
 * @package Kwistech\Secure
 */

declare( strict_types = 1 );

namespace Kwistech\Secure;

// SSDLC §0.5 fail closed: never allow direct execution outside WordPress.
if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

const VERSION      = '1.7.0';
const MIN_PHP      = '7.4';
const MIN_WP       = '6.2';
const OPTION_GROUP = 'kwistech_secure';

define( __NAMESPACE__ . '\PLUGIN_FILE', __FILE__ );
define( __NAMESPACE__ . '\PLUGIN_DIR', plugin_dir_path( __FILE__ ) );
define( __NAMESPACE__ . '\PLUGIN_URL', plugin_dir_url( __FILE__ ) );
define( __NAMESPACE__ . '\PLUGIN_BASENAME', plugin_basename( __FILE__ ) );

/**
 * Map a fully-qualified class name to a file under includes/.
 *
 * `Kwistech\Secure\Hardening\Login_Lockout` -> `includes/hardening/class-login-lockout.php`
 *
 * Kept deliberately tiny: no Composer on shared hosting (see docs/ADR-0002).
 *
 * @param string $class_name Fully-qualified class name.
 * @return void
 */
function autoload( string $class_name ): void {
	$prefix = __NAMESPACE__ . '\\';

	if ( 0 !== strncmp( $prefix, $class_name, strlen( $prefix ) ) ) {
		return;
	}

	$relative = substr( $class_name, strlen( $prefix ) );
	$parts    = explode( '\\', $relative );
	$class_nm = array_pop( $parts );

	// Sub-namespaces become lowercase directories; the class becomes class-*.php.
	$dir = '';
	foreach ( $parts as $part ) {
		$dir .= strtolower( str_replace( '_', '-', $part ) ) . '/';
	}
	$file = 'class-' . strtolower( str_replace( '_', '-', $class_nm ) ) . '.php';

	// Files with no sub-namespace live in includes/core/.
	$path = PLUGIN_DIR . 'includes/' . ( '' === $dir ? 'core/' : $dir ) . $file;

	if ( is_readable( $path ) ) {
		require_once $path;
	}
}

spl_autoload_register( __NAMESPACE__ . '\autoload' );

/**
 * Verify the runtime meets the minimum PHP/WP versions.
 *
 * @return string Empty string when supported, otherwise a human-readable reason.
 */
function unsupported_environment_reason(): string {
	if ( version_compare( PHP_VERSION, MIN_PHP, '<' ) ) {
		return sprintf(
			/* translators: 1: required PHP version, 2: running PHP version */
			__( 'Kwistech Secure requires PHP %1$s or newer. This site runs PHP %2$s.', 'kwistech-secure' ),
			MIN_PHP,
			PHP_VERSION
		);
	}

	if ( version_compare( (string) get_bloginfo( 'version' ), MIN_WP, '<' ) ) {
		return sprintf(
			/* translators: 1: required WordPress version, 2: running WordPress version */
			__( 'Kwistech Secure requires WordPress %1$s or newer. This site runs WordPress %2$s.', 'kwistech-secure' ),
			MIN_WP,
			get_bloginfo( 'version' )
		);
	}

	return '';
}

/**
 * Bootstrap. Runs on plugins_loaded so hardening constants land before capability checks.
 *
 * @return void
 */
function bootstrap(): void {
	$reason = unsupported_environment_reason();

	if ( '' !== $reason ) {
		add_action(
			'admin_notices',
			static function () use ( $reason ): void {
				printf(
					'<div class="notice notice-error"><p role="alert">%s</p></div>',
					esc_html( $reason )
				);
			}
		);

		return;
	}

	Plugin::instance()->boot();
}

add_action( 'plugins_loaded', __NAMESPACE__ . '\bootstrap', 1 );

// Activation / deactivation. Registered outside bootstrap() so they fire even if the
// environment check would otherwise short-circuit — the handlers re-check themselves.
register_activation_hook(
	__FILE__,
	static function ( bool $network_wide = false ): void {
		$reason = unsupported_environment_reason();

		if ( '' !== $reason ) {
			deactivate_plugins( PLUGIN_BASENAME );
			wp_die( esc_html( $reason ), '', array( 'back_link' => true ) );
		}

		Activator::activate( $network_wide );
	}
);

register_deactivation_hook(
	__FILE__,
	static function (): void {
		Activator::deactivate();
	}
);
