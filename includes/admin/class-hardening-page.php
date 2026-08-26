<?php
/**
 * Hardening settings screen.
 *
 * The two dangerous controls — the custom login address and built-in two-factor — are on
 * their own forms with their own safeguards, rather than mixed into the bulk save. A single
 * "Save all" that could silently lock the operator out of their own site would be a bad
 * design regardless of how carefully the rest of it was written.
 *
 * @package Kwistech\Secure\Admin
 */

declare( strict_types = 1 );

namespace Kwistech\Secure\Admin;

use Kwistech\Secure\Hardening\Hardening_Manager;
use Kwistech\Secure\Hardening\Login_Slug;
use Kwistech\Secure\Hardening\Two_Factor;
use Kwistech\Secure\Options;
use Kwistech\Secure\Totp;

defined( 'ABSPATH' ) || exit;

/**
 * Hardening configuration UI.
 */
final class Hardening_Page {

	/**
	 * Render the page.
	 *
	 * @return void
	 */
	public static function render(): void {
		$controls = Hardening_Manager::controls();

		?>
		<div class="wrap kwistech-secure-wrap">
			<h1><?php esc_html_e( 'Hardening', 'kwistech-secure' ); ?></h1>

			<p class="kwistech-secure-lede">
				<?php esc_html_e( 'Every change on this screen is written to the Activity Log with the date, the account that made it, and the old and new values.', 'kwistech-secure' ); ?>
			</p>

			<form method="post" action="<?php echo Ui::post_url(); // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- escaped inside post_url(). ?>">
				<?php Ui::form_fields( 'kwistech_secure_save_hardening', 'kwistech_secure_save_hardening' ); ?>

				<?php Ui::open_card( __( 'Core hardening', 'kwistech-secure' ) ); ?>
					<?php
					// Control id => settings field name. They differ where the control's
					// name and its boolean option read better differently.
					$core_toggles = array(
						'disable_file_editor' => 'disable_file_editor',
						'force_ssl_admin'     => 'force_ssl_admin',
						'xmlrpc'              => 'xmlrpc_disabled',
						'hide_generator'      => 'hide_generator',
						'app_passwords'       => 'app_passwords_report',
					);

					foreach ( $core_toggles as $control_id => $field ) {
						self::toggle_for( $control_id, $controls, $field );
					}
					?>

					<?php
					Ui::select(
						'disallow_unfiltered_html',
						Options::str( 'disallow_unfiltered_html' ),
						array(
							'non_admins' => __( 'Block for everyone except administrators (recommended)', 'kwistech-secure' ),
							'everyone'   => __( 'Block for everyone, including administrators', 'kwistech-secure' ),
							'off'        => __( 'Do not restrict', 'kwistech-secure' ),
						),
						__( 'Raw HTML and script posting', 'kwistech-secure' ),
						__( 'Editors can normally save raw <script> into posts. Blocking that stops a compromised editor account from planting code that runs in an administrator\'s browser.', 'kwistech-secure' )
					);
					?>
				<?php Ui::close_card(); ?>

				<?php Ui::open_card( __( 'Sign-in protection', 'kwistech-secure' ) ); ?>
					<?php
					self::toggle_for( 'login_lockout', $controls, 'login_lockout_enabled' );

					Ui::text_field(
						'login_lockout_max_attempts',
						(string) Options::int( 'login_lockout_max_attempts' ),
						__( 'Failed attempts before lockout', 'kwistech-secure' ),
						__( 'Counted separately per IP address and per username. Between 3 and 20.', 'kwistech-secure' ),
						array(
							'type'  => 'number',
							'min'   => '3',
							'max'   => '20',
							'class' => 'small-text',
						)
					);

					Ui::text_field(
						'login_lockout_window_minutes',
						(string) Options::int( 'login_lockout_window_minutes' ),
						__( 'Counting window (minutes)', 'kwistech-secure' ),
						__( 'Failures older than this are ignored.', 'kwistech-secure' ),
						array(
							'type'  => 'number',
							'min'   => '1',
							'max'   => '1440',
							'class' => 'small-text',
						)
					);

					Ui::text_field(
						'login_lockout_minutes',
						(string) Options::int( 'login_lockout_minutes' ),
						__( 'Lockout length (minutes)', 'kwistech-secure' ),
						__( 'How long sign-in is refused once the threshold is reached.', 'kwistech-secure' ),
						array(
							'type'  => 'number',
							'min'   => '1',
							'max'   => '10080',
							'class' => 'small-text',
						)
					);

					Ui::checkbox(
						'login_generic_errors',
						Options::bool( 'login_generic_errors' ),
						__( 'Use one identical message for every failed sign-in', 'kwistech-secure' ),
						__( 'WordPress normally says whether the username exists, which confirms valid accounts to an attacker. This also applies to the password reset form.', 'kwistech-secure' )
					);

					self::toggle_for( 'password_policy', $controls, 'password_policy_enabled' );

					Ui::text_field(
						'password_min_length',
						(string) Options::int( 'password_min_length' ),
						__( 'Minimum password length', 'kwistech-secure' ),
						__( 'Between 8 and 64. Twelve is the usual floor. Length is what makes a stolen hash expensive to crack; rules about symbols and digits mostly produce Password1! and are no longer recommended.', 'kwistech-secure' ),
						array(
							'type'  => 'number',
							'min'   => '8',
							'max'   => '64',
							'class' => 'small-text',
						)
					);

					Ui::select(
						'login_trust_proxy_header',
						Options::str( 'login_trust_proxy_header' ),
						array(
							''                 => __( 'None — use the direct connection address (recommended)', 'kwistech-secure' ),
							'CF-Connecting-IP' => 'CF-Connecting-IP (Cloudflare)',
							'X-Forwarded-For'  => 'X-Forwarded-For',
							'True-Client-IP'   => 'True-Client-IP',
							'X-Real-IP'        => 'X-Real-IP',
						),
						__( 'Read the visitor IP from a proxy header', 'kwistech-secure' ),
						__( 'Only set this if a proxy or CDN sits in front of the site AND it overwrites this header. If nothing trustworthy sets it, an attacker can forge it to dodge the lockout — or to lock you out.', 'kwistech-secure' )
					);
					?>
				<?php Ui::close_card(); ?>

				<?php Ui::open_card( __( 'Two-factor reminders', 'kwistech-secure' ) ); ?>
					<?php
					Ui::checkbox(
						'mfa_nudge_enabled',
						Options::bool( 'mfa_nudge_enabled' ),
						__( 'Show a reminder when no two-factor plugin is detected', 'kwistech-secure' ),
						__( 'The reminder disappears on its own once a two-factor plugin is active or you enrol below.', 'kwistech-secure' )
					);

					Ui::checkbox(
						'totp_enabled',
						Options::bool( 'totp_enabled' ),
						__( 'Require an authenticator code for administrator sign-in', 'kwistech-secure' ),
						__( 'Only available once you have enrolled your own account below. Application passwords are not affected: they have no prompt to attach a code to, so keep the number of them low.', 'kwistech-secure' )
					);
					?>
				<?php Ui::close_card(); ?>

				<?php Ui::open_card( __( 'Information leakage', 'kwistech-secure' ) ); ?>
					<?php
					self::toggle_for( 'user_enumeration', $controls, 'block_user_enumeration' );
					self::toggle_for( 'security_headers', $controls, 'security_headers_enabled' );
					?>
				<?php Ui::close_card(); ?>

				<p class="submit">
					<button type="submit" class="button button-primary"><?php esc_html_e( 'Save hardening settings', 'kwistech-secure' ); ?></button>
				</p>
			</form>

			<?php self::render_totp_card(); ?>
			<?php self::render_login_slug_card(); ?>
		</div>
		<?php
	}

	/**
	 * Render one control's toggle with its live status.
	 *
	 * @param string                                           $control_id Control id.
	 * @param array<string,\Kwistech\Secure\Hardening\Control> $controls   All controls.
	 * @param string|null                                      $field      Settings field name when it differs from the id.
	 * @return void
	 */
	private static function toggle_for( string $control_id, array $controls, ?string $field = null ): void {
		$control = $controls[ $control_id ] ?? null;

		if ( null === $control ) {
			return;
		}

		$status = $control->status();
		$name   = $field ?? $control_id;

		echo '<div class="kwistech-secure-control">';
		echo '<div class="kwistech-secure-control__status">';
		Ui::status_chip( $status['state'] );
		echo '</div>';

		Ui::checkbox( $name, Options::bool( $name ), $control->label(), $control->description() );

		printf( '<p class="kwistech-secure-control__detail">%s</p>', esc_html( $status['detail'] ) );
		echo '</div>';
	}

	/**
	 * Built-in authenticator enrolment.
	 *
	 * @return void
	 */
	private static function render_totp_card(): void {
		$user_id  = get_current_user_id();
		$enrolled = Two_Factor::user_has_totp( $user_id );
		$detected = Two_Factor::detect_mfa_plugins();

		Ui::open_card( __( 'Built-in authenticator (this account)', 'kwistech-secure' ) );

		if ( array() !== $detected['definite'] ) {
			printf(
				'<p>%s</p>',
				esc_html(
					sprintf(
						/* translators: %s: comma-separated plugin names */
						__( 'A dedicated two-factor plugin is already active on this site (%s). Use it rather than the built-in option below — running two is more likely to lock you out than to make you safer.', 'kwistech-secure' ),
						implode( ', ', $detected['definite'] )
					)
				)
			);
		}

		$codes = get_transient( Actions::RECOVERY_TRANSIENT . $user_id );

		if ( is_array( $codes ) && array() !== $codes ) {
			delete_transient( Actions::RECOVERY_TRANSIENT . $user_id );

			echo '<div class="kwistech-secure-recovery" role="alert">';
			printf( '<h3>%s</h3>', esc_html__( 'Recovery codes — save these now', 'kwistech-secure' ) );
			printf( '<p>%s</p>', esc_html__( 'Each code works once. They are the only way back in if you lose your phone. They are shown here once and cannot be shown again.', 'kwistech-secure' ) );
			echo '<ul class="kwistech-secure-recovery__list" role="list">';

			foreach ( $codes as $code ) {
				printf( '<li><code>%s</code></li>', esc_html( (string) $code ) );
			}

			echo '</ul></div>';
		}

		if ( $enrolled ) {
			printf(
				'<p>%s</p>',
				esc_html(
					sprintf(
						/* translators: %d: number of unused recovery codes */
						__( 'Authenticator codes are set up for your account. Unused recovery codes remaining: %d.', 'kwistech-secure' ),
						Two_Factor::recovery_codes_remaining( $user_id )
					)
				)
			);

			?>
			<form method="post" action="<?php echo Ui::post_url(); // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped ?>">
				<?php Ui::form_fields( 'kwistech_secure_totp_disable', 'kwistech_secure_totp_disable' ); ?>
				<?php
				Ui::text_field(
					'code',
					'',
					__( 'Current authenticator code or a recovery code', 'kwistech-secure' ),
					__( 'Required, so that someone using a stolen session cannot quietly remove your second factor.', 'kwistech-secure' ),
					array(
						'autocomplete' => 'one-time-code',
						'inputmode'    => 'numeric',
						'class'        => 'regular-text',
					)
				);
				?>
				<button type="submit" class="button"><?php esc_html_e( 'Turn off authenticator codes', 'kwistech-secure' ); ?></button>
			</form>
			<?php

			Ui::close_card();

			return;
		}

		$pending = get_user_meta( $user_id, Two_Factor::META_PENDING, true );

		if ( '' === $pending || ! is_string( $pending ) ) {
			?>
			<p><?php esc_html_e( 'Add a six-digit code from an authenticator app to your sign-in. You will be given recovery codes so a lost phone does not lock you out.', 'kwistech-secure' ); ?></p>
			<form method="post" action="<?php echo Ui::post_url(); // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped ?>">
				<?php Ui::form_fields( 'kwistech_secure_totp_begin', 'kwistech_secure_totp_begin' ); ?>
				<button type="submit" class="button button-secondary"><?php esc_html_e( 'Start authenticator setup', 'kwistech-secure' ); ?></button>
			</form>
			<?php

			Ui::close_card();

			return;
		}

		try {
			$enrolment = Two_Factor::begin_enrolment( $user_id );
		} catch ( \Exception $e ) {
			Ui::notice( 'error', __( 'This server could not generate a secure random secret.', 'kwistech-secure' ) );
			Ui::close_card();

			return;
		}

		?>
		<ol class="kwistech-secure-steps">
			<li><?php esc_html_e( 'Open your authenticator app and add a new account manually.', 'kwistech-secure' ); ?></li>
			<li>
				<?php esc_html_e( 'Enter this secret:', 'kwistech-secure' ); ?>
				<code class="kwistech-secure-secret"><?php echo esc_html( $enrolment['formatted'] ); ?></code>
			</li>
			<li>
				<?php esc_html_e( 'Or paste this setup link into an app that accepts one:', 'kwistech-secure' ); ?>
				<code class="kwistech-secure-secret kwistech-secure-secret--uri"><?php echo esc_html( $enrolment['uri'] ); ?></code>
			</li>
			<li><?php esc_html_e( 'Type the code your app is showing right now, then finish.', 'kwistech-secure' ); ?></li>
		</ol>

		<p class="description">
			<?php
			printf(
				/* translators: 1: algorithm, 2: digits, 3: period in seconds */
				esc_html__( 'Settings if your app asks: %1$s, %2$d digits, %3$d second period.', 'kwistech-secure' ),
				esc_html( strtoupper( Totp::ALGORITHM ) ),
				(int) Totp::DIGITS,
				(int) Totp::PERIOD
			);
			?>
		</p>

		<form method="post" action="<?php echo Ui::post_url(); // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped ?>">
			<?php Ui::form_fields( 'kwistech_secure_totp_confirm', 'kwistech_secure_totp_confirm' ); ?>
			<?php
			Ui::text_field(
				'code',
				'',
				__( 'Six-digit code from your app', 'kwistech-secure' ),
				'',
				array(
					'autocomplete' => 'one-time-code',
					'inputmode'    => 'numeric',
					'pattern'      => '[0-9]{6}',
					'maxlength'    => '6',
					'class'        => 'regular-text',
					'required'     => 'required',
				)
			);
			?>
			<button type="submit" class="button button-primary"><?php esc_html_e( 'Finish setup', 'kwistech-secure' ); ?></button>
		</form>
		<?php

		Ui::close_card();
	}

	/**
	 * Custom login address, with its pre-save probe.
	 *
	 * @return void
	 */
	private static function render_login_slug_card(): void {
		Ui::open_card( __( 'Custom sign-in address', 'kwistech-secure' ) );

		if ( Login_Slug::emergency_disabled() ) {
			Ui::notice(
				'warning',
				__( 'This control is currently disabled by the KWISTECH_SECURE_DISABLE_LOGIN_SLUG constant in wp-config.php. Remove that line to use it again.', 'kwistech-secure' )
			);

			Ui::close_card();

			return;
		}

		?>
		<p>
			<?php esc_html_e( 'Serves the sign-in form from an address you choose, and returns 404 for /wp-login.php to signed-out visitors. This mainly cuts automated login noise — it is not a substitute for strong passwords or two-factor, and this pack describes it that way.', 'kwistech-secure' ); ?>
		</p>

		<?php Ui::notice( 'info', __( 'The address is tested with a real request before it is saved. If the test cannot run, you will be asked to confirm you have checked it yourself. In an emergency, add define( \'KWISTECH_SECURE_DISABLE_LOGIN_SLUG\', true ); to wp-config.php to restore /wp-login.php.', 'kwistech-secure' ) ); ?>

		<?php if ( '' !== Login_Slug::slug() && Options::bool( 'login_slug_enabled' ) ) : ?>
			<p>
				<strong><?php esc_html_e( 'Current sign-in address:', 'kwistech-secure' ); ?></strong>
				<code><?php echo esc_html( Login_Slug::login_url() ); ?></code>
			</p>
		<?php endif; ?>

		<form method="post" action="<?php echo Ui::post_url(); // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped ?>">
			<?php Ui::form_fields( 'kwistech_secure_test_login_slug', 'kwistech_secure_test_login_slug' ); ?>

			<?php
			Ui::checkbox(
				'login_slug_enabled',
				Options::bool( 'login_slug_enabled' ),
				__( 'Use a custom sign-in address', 'kwistech-secure' ),
				__( 'Unticking this and saving puts the sign-in page back at /wp-login.php immediately.', 'kwistech-secure' )
			);

			Ui::text_field(
				'login_slug',
				Options::str( 'login_slug' ),
				__( 'Address', 'kwistech-secure' ),
				__( '3 to 64 lowercase letters, numbers, dashes or underscores. For example "office-door" gives you /office-door/.', 'kwistech-secure' ),
				array(
					'pattern'      => '[a-z0-9][a-z0-9_-]{2,63}',
					'autocomplete' => 'off',
					'spellcheck'   => 'false',
				)
			);

			Ui::checkbox(
				'login_slug_acknowledged',
				false,
				__( 'If the address cannot be tested automatically, save it anyway', 'kwistech-secure' ),
				__( 'Only tick this if you understand the risk. Open the new address in a private window and confirm it loads BEFORE you sign out. This choice is recorded in the Activity Log.', 'kwistech-secure' )
			);
			?>

			<button type="submit" class="button button-primary"><?php esc_html_e( 'Test and save sign-in address', 'kwistech-secure' ); ?></button>
		</form>
		<?php

		Ui::close_card();
	}
}
