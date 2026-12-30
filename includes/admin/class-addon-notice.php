<?php
/**
 * The one notice this plugin shows about the paid add-on.
 *
 * Upselling from a directory-hosted plugin is permitted and routinely done badly, so the
 * constraints here are deliberate and each one is a rejection reason somewhere in the plugin
 * guidelines:
 *
 *   - **One screen.** This plugin's own dashboard, and nowhere else — not the WordPress
 *     dashboard, not the post editor, not the plugins list, and not the other three screens
 *     this plugin owns. Guideline 11 is explicit that a plugin must not hijack the admin
 *     area, and an advert on a screen the operator did not come to for this plugin is
 *     exactly that.
 *     Since 1.7.0 the insurance questions screen also ends with one plain sentence and a
 *     text link, where "can I have this in writing?" is the reader's own next question. It is
 *     page text, not a notice, and `is_wanted()` hides it in every case that hides the notice,
 *     including after "do not show this again".
 *     Since 1.8.0 the site report screen ends the same way, on screen only: it is never printed.
 *   - **Four lines.** A heading, one sentence, one call to action and a dismiss control. The
 *     1.5.0 version of this notice was scoped correctly but ran to a heading, two paragraphs,
 *     a four-item list and a price paragraph on all four of this plugin's screens.
 *     Guideline 11 asks for prompts that are "limited in scope **and used with moderation**",
 *     and the WordPress.org review flagged it. Scope was never the problem; size was. Detail
 *     belongs on the linked page, which is written for it.
 *
 *     The call to action is a `button-primary`. That is a presentation choice, not a
 *     guideline one: what Guideline 11 constrains is how much of the screen this occupies and
 *     how often, which the single screen and the four blocks settle. `AddonNoticeTest` pins
 *     the count of calls to action at exactly one rather than pinning their styling — one way
 *     out to the product page is a prompt, a row of them is a landing page.
 *   - **Dismissible, and it stays dismissed.** Permanently, per user, in user meta. Not for
 *     30 days, not until the next update. "Remind me later" on an advertisement is a nag.
 *   - **Never shown when the add-on is already installed.** Selling somebody something they
 *     have bought is the fastest way to teach them to ignore this plugin's notices, and the
 *     other notices carry warnings that matter.
 *   - **Styled as information, not as a problem.** `notice-info`, never `notice-warning` or
 *     `notice-error`. Dressing an advert as a security alert is dishonest, and this plugin's
 *     whole value rests on its warnings meaning something.
 *   - **No claim that the site is less secure without it.** It is not. The twelve hardening
 *     controls are the security; the add-on is documentation of them. The copy says so.
 *
 * @package Kwistech\Secure\Admin
 */

declare( strict_types = 1 );

namespace Kwistech\Secure\Admin;

use Kwistech\Secure\Guard;
use Kwistech\Secure\Plugin_Registry;

defined( 'ABSPATH' ) || exit;

/**
 * Add-on availability notice.
 */
final class Addon_Notice {

	/**
	 * Per-user dismissal flag.
	 */
	public const META_DISMISSED = 'kwistech_secure_addon_notice_dismissed';

	/**
	 * Where the notice sends people.
	 *
	 * Deep-linked to `#evidence-pack`, the section describing what a pack contains, with the
	 * price immediately below it. Someone clicking this from wp-admin is already running the
	 * hardening plugin; landing them at the top of a page that re-explains it wastes the one
	 * click they gave us.
	 *
	 * The `?from=plugin` is not tracking in the sense this plugin promises to avoid: nothing
	 * is sent anywhere, no request is made, and the parameter says which page the visitor
	 * came from rather than who they are. It is only ever appended to a link a human chooses
	 * to click.
	 *
	 * If this ever 404s, the cause is almost certainly that kwistech.ca has not been deployed
	 * since the 1.3.0 rename -- the page moved from /wordpress-secure to /kwistech-secure.
	 * AddonNoticeTest checks this URL still agrees with the Plugin URI header, which is the
	 * half of that pair a person is most likely to update alone.
	 */
	public const PRODUCT_URL = 'https://kwistech.ca/kwistech-secure#evidence-pack';

	/**
	 * Directory slug of the add-on.
	 */
	private const ADDON_SLUG = 'kwistech-secure-evidence';

	/**
	 * Should the notice appear on this request?
	 *
	 * @return bool
	 */
	public static function should_render(): bool {
		return self::on_own_screen() && self::is_wanted();
	}

	/**
	 * May the add-on be mentioned to this user at all, whatever the screen?
	 *
	 * @since 1.7.0
	 *
	 * @return bool
	 */
	public static function is_wanted(): bool {
		if ( ! Guard::can_manage() ) {
			return false;
		}

		if ( self::is_addon_active() || self::is_dismissed() ) {
			return false;
		}

		/**
		 * Suppress the add-on notice entirely.
		 *
		 * The evidence add-on returns false from this, and that is the primary way the notice
		 * knows not to advertise itself to somebody who has already paid. A filter rather than
		 * a folder-name lookup, because the folder name is not reliable: a customer who unzips
		 * by hand ends up with `kwistech-secure-evidence-1.1.1/`, and being sold a product you
		 * already own is a poor first impression.
		 *
		 * It is also the documented way for an agency to switch the notice off across an
		 * estate from a mu-plugin, without editing this plugin.
		 *
		 * @since 1.5.0
		 *
		 * @param bool $show Whether to render the notice.
		 */
		return (bool) apply_filters( 'kwistech_secure_show_addon_notice', true );
	}

	/**
	 * Is the evidence add-on installed under its published folder name?
	 *
	 * A backstop for the filter above, which an add-on older than 1.1.2 does not register.
	 * `class_exists()` is deliberately not used here: the add-on registers its own autoloader,
	 * so the answer depends on load order, and it is true in any context where both plugins
	 * have merely been included rather than activated -- which is exactly what the unit test
	 * bootstrap does.
	 *
	 * @return bool
	 */
	private static function is_addon_active(): bool {
		return Plugin_Registry::is_active( self::ADDON_SLUG );
	}

	/**
	 * Has this user dismissed it?
	 *
	 * @return bool
	 */
	private static function is_dismissed(): bool {
		return '1' === (string) get_user_meta( get_current_user_id(), self::META_DISMISSED, true );
	}

	/**
	 * Are we on this plugin's own dashboard?
	 *
	 * Narrowed in 1.6.0 from "any of this plugin's four screens" to the dashboard alone. The
	 * hardening, activity and settings screens are places an operator goes to do a specific
	 * job; an advert there interrupts it. The dashboard is the overview screen, which is the
	 * one place a note about an add-on is the kind of thing the reader came for.
	 *
	 * Matched exactly, not with `strpos`. WordPress builds a submenu's screen id as
	 * `{parent-slug}_page_{sub-slug}`, so every one of this plugin's submenu screens contains
	 * the parent slug as a substring — a `strpos` for it would match all four screens and
	 * quietly undo the narrowing while looking correct.
	 *
	 * @return bool
	 */
	private static function on_own_screen(): bool {
		$screen = function_exists( 'get_current_screen' ) ? get_current_screen() : null;

		if ( null === $screen ) {
			return false;
		}

		// Network admin appends `-network` to the hook name.
		$id = preg_replace( '/-network$/', '', (string) $screen->id );

		return 'toplevel_page_' . Admin_Controller::MENU_SLUG === $id;
	}

	/**
	 * Record the dismissal.
	 *
	 * @return void
	 */
	public static function dismiss(): void {
		update_user_meta( get_current_user_id(), self::META_DISMISSED, '1' );
	}

	/**
	 * Render the notice.
	 *
	 * @return void
	 */
	public static function render(): void {
		if ( ! self::should_render() ) {
			return;
		}

		?>
		<div class="notice notice-info kwistech-secure-notice kwistech-secure-addon-notice" role="status">
			<p>
				<strong><?php esc_html_e( 'Add-on available: Insurance Evidence Pack', 'kwistech-secure' ); ?></strong>
			</p>
			<p>
				<?php esc_html_e( 'Turns what this plugin already records into a dated PDF for clients, insurers and brokers. $149 CAD per site per year.', 'kwistech-secure' ); ?>
			</p>
			<?php // A form is flow content and cannot sit inside a <p>; a sibling keeps the markup valid and the control reachable by keyboard. ?>
			<p>
				<a class="button button-primary" href="<?php echo esc_url( self::PRODUCT_URL ); ?>" target="_blank" rel="noopener noreferrer">
					<?php esc_html_e( 'See what is in a pack', 'kwistech-secure' ); ?>
					<span class="screen-reader-text"><?php esc_html_e( '(opens in a new tab)', 'kwistech-secure' ); ?></span>
				</a>
			</p>
			<form method="post" action="<?php echo Ui::post_url(); // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- escaped inside post_url(). ?>" class="kwistech-secure-inline-form">
				<?php Ui::form_fields( 'kwistech_secure_dismiss_addon_notice', 'kwistech_secure_dismiss_addon_notice' ); ?>
				<button type="submit" class="button-link">
					<?php esc_html_e( 'No thanks, do not show this again', 'kwistech-secure' ); ?>
				</button>
			</form>
		</div>
		<?php
	}
}
