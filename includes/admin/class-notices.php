<?php
/**
 * Admin notices: the MFA nudge, configuration warnings, and post-action feedback.
 *
 * Notices are the plugin's main channel for saying "this is not doing what you think it is",
 * so they are kept few and specific. A plugin that nags on every screen gets its notices
 * dismissed reflexively, which is worse than saying nothing.
 *
 * @package Kwistech\Secure\Admin
 */

declare( strict_types = 1 );

namespace Kwistech\Secure\Admin;

use Kwistech\Secure\Guard;
use Kwistech\Secure\Hardening\Two_Factor;
use Kwistech\Secure\Options;
use Kwistech\Secure\Plugin;

defined( 'ABSPATH' ) || exit;

/**
 * Admin notice rendering.
 */
final class Notices {

	/**
	 * Register hooks.
	 *
	 * @return void
	 */
	public function register(): void {
		add_action( 'admin_notices', array( $this, 'render' ) );
	}

	/**
	 * Render whichever notices apply.
	 *
	 * @return void
	 */
	public function render(): void {
		if ( ! Guard::can_manage() ) {
			return;
		}

		$this->render_action_feedback();
		$this->render_stalled_maintenance_warning();
		$this->render_mfa_nudge();

		// Last, and after the warnings. Anything this plugin has to say about the site's
		// actual security outranks anything it has to say about its own product.
		Addon_Notice::render();

		/**
		 * Render additional admin notices.
		 *
		 * Fires after this plugin's own, so an add-on's warnings appear below rather than
		 * above the ones about the site's own security posture.
		 *
		 * @since 1.2.0
		 */
		do_action( 'kwistech_secure_admin_notices' );
	}

	/**
	 * Warn when the daily maintenance job has stopped running.
	 *
	 * Shown on this plugin's own screens only. It is a real problem — personal data is not
	 * being deleted on schedule — but it is not urgent enough to interrupt someone writing a
	 * post, and a plugin that nags site-wide gets its notices ignored.
	 *
	 * @return void
	 */
	private function render_stalled_maintenance_warning(): void {
		$screen = function_exists( 'get_current_screen' ) ? get_current_screen() : null;

		if ( null === $screen || false === strpos( (string) $screen->id, 'kwistech-secure-' ) ) {
			return;
		}

		$health = Plugin::maintenance_health();

		if ( $health['healthy'] ) {
			return;
		}

		$detail = $health['never_run']
			? __( 'It has never completed a run.', 'kwistech-secure' )
			: sprintf(
				/* translators: %s: number of hours */
				__( 'It last completed %s hours ago.', 'kwistech-secure' ),
				(string) $health['age_hours']
			);

		if ( ! $health['scheduled'] ) {
			$detail .= ' ' . __( 'The job is also not currently scheduled.', 'kwistech-secure' );
		}

		Ui::notice(
			'warning',
			$detail . ' ' . __( 'WordPress only runs scheduled jobs when someone visits the site, so on a quiet site they can stall. While it is stalled, evidence packs are NOT being deleted after their retention period, even though this plugin and your pack both say they are — and those packs contain staff names and email addresses. Fix this by pointing a real server cron at wp-cron.php; the install guide has the two lines you need.', 'kwistech-secure' ),
			__( 'Scheduled maintenance is not running', 'kwistech-secure' )
		);
	}

	/**
	 * Feedback for the action the operator just performed.
	 *
	 * @return void
	 */
	private function render_action_feedback(): void {
		// phpcs:ignore WordPress.Security.NonceVerification.Recommended -- read-only display of a status token; it changes nothing.
		$notice = isset( $_GET['kwistech_secure_notice'] ) ? sanitize_key( wp_unslash( $_GET['kwistech_secure_notice'] ) ) : '';

		if ( '' === $notice ) {
			return;
		}

		$messages = array(
			'saved'                   => array( 'success', __( 'Settings saved.', 'kwistech-secure' ) ),
			'slug_enabled'            => array( 'success', __( 'The new sign-in address was tested successfully and is now live. Bookmark it before signing out.', 'kwistech-secure' ) ),
			'slug_enabled_unverified' => array( 'warning', __( 'The new sign-in address is live, but this site could not test it. Open it in a private window and confirm it works BEFORE you sign out. If it does not, add define( \'KWISTECH_SECURE_DISABLE_LOGIN_SLUG\', true ); to wp-config.php.', 'kwistech-secure' ) ),
			'slug_disabled'           => array( 'success', __( 'The sign-in page is back at its default address.', 'kwistech-secure' ) ),
			'slug_invalid'            => array( 'error', __( 'That sign-in address cannot be used. Use 3 to 64 lowercase letters, numbers, dashes or underscores, and avoid names WordPress already uses.', 'kwistech-secure' ) ),
			'slug_probe_failed'       => array( 'error', __( 'The new sign-in address did not respond correctly, so it was not saved.', 'kwistech-secure' ) ),
			'slug_needs_ack'          => array( 'warning', __( 'This site could not make a request to itself to test the new address, which is common on shared hosting. Tick the acknowledgement box to save it anyway.', 'kwistech-secure' ) ),
			'totp_started'            => array( 'info', __( 'Scan or type the secret into your authenticator app, then enter a code to finish.', 'kwistech-secure' ) ),
			'totp_enabled'            => array( 'success', __( 'Authenticator codes are on for your account. Save your recovery codes now — they are shown only once.', 'kwistech-secure' ) ),
			'totp_bad_code'           => array( 'error', __( 'That code was not correct. Check your device clock, then enter the code showing right now.', 'kwistech-secure' ) ),
			'totp_disabled'           => array( 'success', __( 'Authenticator codes are off for your account.', 'kwistech-secure' ) ),
			'totp_disable_denied'     => array( 'error', __( 'A valid authenticator code or recovery code is required to turn two-factor off.', 'kwistech-secure' ) ),
			'totp_needs_enrolment'    => array( 'error', __( 'Set up an authenticator for your own account first. Requiring codes before anyone has enrolled would lock every administrator out.', 'kwistech-secure' ) ),
			'totp_no_csprng'          => array( 'error', __( 'This server could not generate a secure random secret, so two-factor could not be set up.', 'kwistech-secure' ) ),
			'nudge_snoozed'           => array( 'info', __( 'The two-factor reminder is hidden for 30 days.', 'kwistech-secure' ) ),
			'addon_notice_dismissed'  => array( 'info', __( 'Hidden. The Insurance Evidence Pack is still there if you want it later — kwistech.ca has the details.', 'kwistech-secure' ) ),
		);

		/**
		 * Contribute additional notice messages.
		 *
		 * Add-ons redirect through the same `kwistech_secure_notice` query argument and register their
		 * strings here, so there is one feedback channel rather than several competing ones
		 * (ADR-0005).
		 *
		 * Each entry is `token => array( severity, message )` where severity is one of
		 * success, error, warning, info. A listener must not overwrite an existing key; the
		 * merge below gives this plugin's own tokens precedence for exactly that reason.
		 *
		 * @since 1.2.0
		 *
		 * @param array<string,array{0:string,1:string}> $messages Existing messages.
		 */
		$messages = array_merge( (array) apply_filters( 'kwistech_secure_admin_notice_messages', array() ), $messages );

		if ( ! isset( $messages[ $notice ] ) ) {
			return;
		}

		Ui::notice( $messages[ $notice ][0], $messages[ $notice ][1] );

		$detail = get_transient( 'kwistech_secure_slug_probe_message' );

		if ( is_string( $detail ) && '' !== $detail && 0 === strpos( $notice, 'slug_' ) ) {
			Ui::notice( 'info', $detail );
			delete_transient( 'kwistech_secure_slug_probe_message' );
		}
	}

	/**
	 * Nudge toward two-factor when no MFA is detected.
	 *
	 * @return void
	 */
	private function render_mfa_nudge(): void {
		if ( ! Two_Factor::should_nudge() ) {
			return;
		}

		?>
		<div class="notice notice-warning kwistech-secure-notice" role="status">
			<p>
				<strong><?php esc_html_e( 'Kwistech Secure: no two-factor authentication detected', 'kwistech-secure' ); ?></strong>
			</p>
			<p>
				<?php esc_html_e( 'Administrator accounts on this site are protected by a password alone. A stolen or reused password is the single most common way a WordPress site is taken over, and it is the first question most insurers ask about.', 'kwistech-secure' ); ?>
			</p>
			<p>
				<a class="button button-primary" href="<?php echo esc_url( Admin_Controller::page_url( Admin_Controller::HARDENING_SLUG ) ); ?>">
					<?php esc_html_e( 'Set up two-factor', 'kwistech-secure' ); ?>
				</a>
			</p>
			<?php if ( Options::bool( 'mfa_nudge_enabled' ) ) : ?>
				<?php // A form is flow content and cannot live inside a <p>; keeping it as a sibling keeps the markup valid and the button reachable by keyboard. ?>
				<form method="post" action="<?php echo Ui::post_url(); // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- escaped inside post_url(). ?>" class="kwistech-secure-inline-form">
					<?php Ui::form_fields( 'kwistech_secure_dismiss_nudge', 'kwistech_secure_dismiss_nudge' ); ?>
					<button type="submit" class="button-link">
						<?php esc_html_e( 'Remind me in 30 days', 'kwistech-secure' ); ?>
					</button>
				</form>
			<?php endif; ?>
		</div>
		<?php
	}
}
