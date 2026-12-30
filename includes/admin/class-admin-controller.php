<?php
/**
 * Admin menu, page routing, and asset loading.
 *
 * Every page callback re-checks the capability with `Guard::authorize_read()` even though
 * `add_menu_page()` already gated it. That is not redundant paranoia: a page callback is a
 * plain function that anything can call, and WordPress has shipped more than one advisory
 * about plugins that trusted the menu registration as their only authorisation check
 * (SSDLC §3.5, A01).
 *
 * @package Kwistech\Secure\Admin
 */

declare( strict_types = 1 );

namespace Kwistech\Secure\Admin;

use Kwistech\Secure\Guard;

use const Kwistech\Secure\PLUGIN_BASENAME;
use const Kwistech\Secure\PLUGIN_DIR;
use const Kwistech\Secure\PLUGIN_URL;
use const Kwistech\Secure\VERSION;

defined( 'ABSPATH' ) || exit;

/**
 * Wiring for the wp-admin side of the plugin.
 */
final class Admin_Controller {

	public const MENU_SLUG      = 'kwistech-secure-dashboard';
	public const HARDENING_SLUG = 'kwistech-secure-hardening';
	public const REPORT_SLUG    = 'kwistech-secure-report';
	public const QUESTIONS_SLUG = 'kwistech-secure-questions';
	public const ACTIVITY_SLUG  = 'kwistech-secure-activity';
	public const SETTINGS_SLUG  = 'kwistech-secure-settings';

	/**
	 * Register admin hooks.
	 *
	 * @return void
	 */
	public function register(): void {
		add_action( 'admin_menu', array( $this, 'register_menu' ) );
		add_action( 'admin_enqueue_scripts', array( $this, 'enqueue_assets' ) );
		add_filter( 'plugin_action_links_' . PLUGIN_BASENAME, array( $this, 'plugin_action_links' ) );

		( new Notices() )->register();
		( new Actions() )->register();
	}

	/**
	 * Build the menu.
	 *
	 * @return void
	 */
	public function register_menu(): void {
		add_menu_page(
			__( 'Kwistech Secure', 'kwistech-secure' ),
			__( 'Kwistech Secure', 'kwistech-secure' ),
			Guard::CAPABILITY,
			self::MENU_SLUG,
			array( $this, 'render_dashboard' ),
			'dashicons-shield-alt',
			76
		);

		$pages = array(
			self::MENU_SLUG      => array( __( 'Dashboard', 'kwistech-secure' ), 'render_dashboard' ),
			self::HARDENING_SLUG => array( __( 'Hardening', 'kwistech-secure' ), 'render_hardening' ),
			self::REPORT_SLUG    => array( __( 'Site Report', 'kwistech-secure' ), 'render_report' ),
			self::QUESTIONS_SLUG => array( __( 'Insurance Questions', 'kwistech-secure' ), 'render_questions' ),
			self::ACTIVITY_SLUG  => array( __( 'Activity Log', 'kwistech-secure' ), 'render_activity' ),
			self::SETTINGS_SLUG  => array( __( 'Settings', 'kwistech-secure' ), 'render_settings' ),
		);

		foreach ( $pages as $slug => $page ) {
			add_submenu_page(
				self::MENU_SLUG,
				$page[0],
				$page[0],
				Guard::CAPABILITY,
				$slug,
				array( $this, $page[1] )
			);
		}
	}

	/**
	 * Dashboard page.
	 *
	 * @return void
	 */
	public function render_dashboard(): void {
		Guard::authorize_read();
		Dashboard_Page::render();
	}

	/**
	 * Hardening settings page.
	 *
	 * @return void
	 */
	public function render_hardening(): void {
		Guard::authorize_read();
		Hardening_Page::render();
	}

	/**
	 * One-page report of this site, for a client.
	 *
	 * @return void
	 */
	public function render_report(): void {
		Guard::authorize_read();
		Report_Page::render();
	}

	/**
	 * Common insurance questions, answered from this site.
	 *
	 * @return void
	 */
	public function render_questions(): void {
		Guard::authorize_read();
		Questions_Page::render();
	}

	/**
	 * Audit log viewer.
	 *
	 * @return void
	 */
	public function render_activity(): void {
		Guard::authorize_read();
		Activity_Page::render();
	}

	/**
	 * Settings, plus whatever add-ons contribute via `kwistech_secure_settings_panels`.
	 *
	 * @return void
	 */
	public function render_settings(): void {
		Guard::authorize_read();
		Settings_Page::render();
	}

	/**
	 * Load styles on this plugin's screens only.
	 *
	 * No third-party assets, from any origin: the plugin ships its own CSS and JS and loads
	 * nothing else. Add-ons registering pages under this menu inherit these styles, since the
	 * hook suffix for every `kwistech-secure-` screen matches.
	 *
	 * @param string $hook_suffix Current admin page.
	 * @return void
	 */
	public function enqueue_assets( $hook_suffix ): void {
		if ( ! is_string( $hook_suffix ) || false === strpos( $hook_suffix, 'kwistech-secure-' ) ) {
			return;
		}

		wp_enqueue_style(
			'kwistech-secure-admin',
			PLUGIN_URL . 'assets/admin.css',
			array(),
			self::asset_version( 'assets/admin.css' )
		);

		wp_enqueue_script(
			'kwistech-secure-admin',
			PLUGIN_URL . 'assets/admin.js',
			array(),
			self::asset_version( 'assets/admin.js' ),
			true
		);
	}

	/**
	 * Cache-busting version for a bundled asset.
	 *
	 * Normally the plugin version, which is correct in production: assets only change when
	 * a release does.
	 *
	 * During development that is a trap. Edit `admin.css`, reload, and the browser serves
	 * the previous file because the URL is byte-identical — so the change appears not to
	 * work, and you go looking for a bug in CSS that was never loaded. (This cost real time
	 * once; a stale stylesheet made the exceptions table look broken long after it had been
	 * fixed.) With `SCRIPT_DEBUG` on, the file's modification time is used instead, so every
	 * save busts the cache.
	 *
	 * @param string $relative_path Path within the plugin directory.
	 * @return string Version string for wp_enqueue_*.
	 */
	private static function asset_version( string $relative_path ): string {
		if ( defined( 'SCRIPT_DEBUG' ) && SCRIPT_DEBUG ) {
			$file = PLUGIN_DIR . ltrim( $relative_path, '/' );

			if ( is_readable( $file ) ) {
				$modified = filemtime( $file );

				if ( false !== $modified ) {
					return VERSION . '.' . $modified;
				}
			}
		}

		return VERSION;
	}

	/**
	 * Add a settings shortcut on the Plugins screen.
	 *
	 * @param array<int,string>|mixed $links Existing links.
	 * @return array<int,string>
	 */
	public function plugin_action_links( $links ): array {
		$links = is_array( $links ) ? $links : array();

		array_unshift(
			$links,
			sprintf(
				'<a href="%s">%s</a>',
				esc_url( admin_url( 'admin.php?page=' . self::MENU_SLUG ) ),
				esc_html__( 'Dashboard', 'kwistech-secure' )
			)
		);

		return $links;
	}

	/**
	 * URL for one of this plugin's admin pages.
	 *
	 * @param string              $slug Page slug.
	 * @param array<string,mixed> $args Extra query arguments.
	 * @return string
	 */
	public static function page_url( string $slug, array $args = array() ): string {
		return add_query_arg(
			array_merge( array( 'page' => $slug ), $args ),
			admin_url( 'admin.php' )
		);
	}
}
