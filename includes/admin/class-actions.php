<?php
/**
 * Every state-changing admin request.
 *
 * All of them are `admin_post_` handlers rather than Settings API callbacks, so the
 * capability and nonce check is a visible first line in each method instead of something
 * WordPress does implicitly somewhere else. On a security plugin, "you can see the check" is
 * worth more than the boilerplate the Settings API saves.
 *
 * No `admin_post_nopriv_` handler is registered for any action, so an anonymous POST never
 * reaches this class at all.
 *
 * @package Kwistech\Secure\Admin
 */

declare( strict_types = 1 );

namespace Kwistech\Secure\Admin;

use Kwistech\Secure\Audit_Log;
use Kwistech\Secure\Guard;
use Kwistech\Secure\Hardening\Login_Slug;
use Kwistech\Secure\Hardening\Two_Factor;
use Kwistech\Secure\Options;

defined( 'ABSPATH' ) || exit;

/**
 * Admin form handlers.
 */
final class Actions {

	/**
	 * Transient holding one-time recovery codes for display after the redirect.
	 */
	public const RECOVERY_TRANSIENT = 'kwistech_secure_recovery_codes_';

	/**
	 * Register every handler.
	 *
	 * @return void
	 */
	public function register(): void {
		$actions = array(
			'kwistech_secure_save_hardening'       => 'save_hardening',
			'kwistech_secure_test_login_slug'      => 'test_login_slug',
			'kwistech_secure_totp_begin'           => 'totp_begin',
			'kwistech_secure_totp_confirm'         => 'totp_confirm',
			'kwistech_secure_totp_disable'         => 'totp_disable',
			'kwistech_secure_dismiss_nudge'        => 'dismiss_nudge',

			'kwistech_secure_dismiss_addon_notice' => 'dismiss_addon_notice',
		);

		foreach ( $actions as $action => $method ) {
			add_action( 'admin_post_' . $action, array( $this, $method ) );
		}
	}

	/*
	 * ---------------------------------------------------------------------
	 * Hardening
	 * ---------------------------------------------------------------------
	 */

	/**
	 * Save the hardening toggles.
	 *
	 * The login slug is handled separately below, because it must be probed before it can
	 * be trusted; this handler will not silently enable it.
	 *
	 * @return void
	 */
	public function save_hardening(): void {
		Guard::authorize( 'kwistech_secure_save_hardening' );

		$changes = array(
			'disable_file_editor'          => $this->checkbox( 'disable_file_editor' ),
			'force_ssl_admin'              => $this->checkbox( 'force_ssl_admin' ),
			'login_lockout_enabled'        => $this->checkbox( 'login_lockout_enabled' ),
			'login_generic_errors'         => $this->checkbox( 'login_generic_errors' ),
			'mfa_nudge_enabled'            => $this->checkbox( 'mfa_nudge_enabled' ),
			'totp_enabled'                 => $this->checkbox( 'totp_enabled' ),
			'app_passwords_report'         => $this->checkbox( 'app_passwords_report' ),
			'xmlrpc_disabled'              => $this->checkbox( 'xmlrpc_disabled' ),
			'hide_generator'               => $this->checkbox( 'hide_generator' ),
			'login_lockout_max_attempts'   => $this->text( 'login_lockout_max_attempts' ),
			'login_lockout_window_minutes' => $this->text( 'login_lockout_window_minutes' ),
			'login_lockout_minutes'        => $this->text( 'login_lockout_minutes' ),
			'login_trust_proxy_header'     => $this->text( 'login_trust_proxy_header' ),
			'disallow_unfiltered_html'     => $this->text( 'disallow_unfiltered_html' ),
			'block_user_enumeration'       => $this->checkbox( 'block_user_enumeration' ),
			'security_headers_enabled'     => $this->checkbox( 'security_headers_enabled' ),
			'password_policy_enabled'      => $this->checkbox( 'password_policy_enabled' ),
			'password_min_length'          => $this->text( 'password_min_length' ),
		);

		// Every field rendered on the hardening form must appear above. An unchecked checkbox
		// submits nothing, so a field that is on the form but missing from this list is read
		// as "off" on every save and silently switches itself back off. SettingsFormTest
		// asserts the two lists agree, because that failure is invisible until a customer
		// reports a control that will not stay on.

		// Turning TOTP on with nobody enrolled would lock every administrator out at the
		// next sign-in. Refuse that one setting (SSDLC §0.5) — but still save the rest,
		// rather than silently discarding the operator's other edits.
		$refused_totp = false;

		if ( true === $changes['totp_enabled'] && ! Two_Factor::user_has_totp( get_current_user_id() ) ) {
			$changes['totp_enabled'] = false;
			$refused_totp            = true;
		}

		Options::update( $changes, 'Hardening settings saved from the admin screen.' );

		$this->redirect(
			Admin_Controller::HARDENING_SLUG,
			$refused_totp ? 'totp_needs_enrolment' : 'saved'
		);
	}

	/**
	 * Probe a candidate login slug, then save it only if it answered — or if the operator
	 * explicitly accepted the risk when the probe could not run.
	 *
	 * @return void
	 */
	public function test_login_slug(): void {
		Guard::authorize( 'kwistech_secure_test_login_slug' );

		$enable       = $this->checkbox( 'login_slug_enabled' );
		$slug         = Options::sanitize_login_slug( $this->text( 'login_slug' ) );
		$acknowledged = $this->checkbox( 'login_slug_acknowledged' );

		if ( ! $enable ) {
			Options::update(
				array( 'login_slug_enabled' => false ),
				'Custom login address disabled from the admin screen.'
			);

			$this->redirect( Admin_Controller::HARDENING_SLUG, 'slug_disabled' );
		}

		if ( '' === $slug ) {
			$this->redirect( Admin_Controller::HARDENING_SLUG, 'slug_invalid' );
		}

		$probe = Login_Slug::probe( $slug );

		if ( $probe['ok'] ) {
			Options::update(
				array(
					'login_slug'         => $slug,
					'login_slug_enabled' => true,
				),
				'Custom login address verified by loopback and enabled.'
			);

			Audit_Log::record( 'login_slug.enabled', $slug, array( 'context' => array( 'probe' => 'verified' ) ) );

			$this->redirect( Admin_Controller::HARDENING_SLUG, 'slug_enabled' );
		}

		if ( 'loopback_failed' === $probe['reason'] && $acknowledged ) {
			Options::update(
				array(
					'login_slug'         => $slug,
					'login_slug_enabled' => true,
				),
				'Custom login address enabled without loopback verification; operator acknowledged the risk.'
			);

			Login_Slug::record_unverified_save( $slug, $probe['reason'] );

			$this->redirect( Admin_Controller::HARDENING_SLUG, 'slug_enabled_unverified' );
		}

		// Everything else: refuse and keep the current configuration.
		set_transient( 'kwistech_secure_slug_probe_message', $probe['detail'], 120 );

		$this->redirect(
			Admin_Controller::HARDENING_SLUG,
			'loopback_failed' === $probe['reason'] ? 'slug_needs_ack' : 'slug_probe_failed'
		);
	}

	/*
	 * ---------------------------------------------------------------------
	 * TOTP enrolment
	 * ---------------------------------------------------------------------
	 */

	/**
	 * Begin enrolment: mint a pending secret.
	 *
	 * @return void
	 */
	public function totp_begin(): void {
		Guard::authorize( 'kwistech_secure_totp_begin' );

		try {
			Two_Factor::begin_enrolment( get_current_user_id() );
		} catch ( \Exception $e ) {
			$this->redirect( Admin_Controller::HARDENING_SLUG, 'totp_no_csprng' );
		}

		$this->redirect( Admin_Controller::HARDENING_SLUG, 'totp_started' );
	}

	/**
	 * Confirm enrolment with a code from the authenticator.
	 *
	 * @return void
	 */
	public function totp_confirm(): void {
		Guard::authorize( 'kwistech_secure_totp_confirm' );

		$user_id = get_current_user_id();
		$result  = Two_Factor::confirm_enrolment( $user_id, $this->text( 'code' ) );

		if ( ! $result['ok'] ) {
			$this->redirect( Admin_Controller::HARDENING_SLUG, 'totp_bad_code' );
		}

		// Held briefly in a transient so the codes survive the redirect and are shown once.
		set_transient( self::RECOVERY_TRANSIENT . $user_id, $result['recovery_codes'], 10 * MINUTE_IN_SECONDS );

		$this->redirect( Admin_Controller::HARDENING_SLUG, 'totp_enabled' );
	}

	/**
	 * Turn TOTP off for the current user, on proof of a live second factor.
	 *
	 * @return void
	 */
	public function totp_disable(): void {
		Guard::authorize( 'kwistech_secure_totp_disable' );

		$user_id = get_current_user_id();

		if ( ! Two_Factor::disable( $user_id, $this->text( 'code' ) ) ) {
			$this->redirect( Admin_Controller::HARDENING_SLUG, 'totp_disable_denied' );
		}

		// With nobody able to satisfy it, leaving the site-wide requirement on would lock
		// this administrator out at their next sign-in.
		if ( 0 === Two_Factor::admin_enrolment()['enrolled'] ) {
			Options::update( array( 'totp_enabled' => false ), 'Built-in TOTP requirement lifted: no administrator is enrolled.' );
		}

		$this->redirect( Admin_Controller::HARDENING_SLUG, 'totp_disabled' );
	}

	/**
	 * Snooze the MFA nudge for 30 days.
	 *
	 * @return void
	 */
	public function dismiss_nudge(): void {
		Guard::authorize( 'kwistech_secure_dismiss_nudge' );

		Two_Factor::snooze_nudge();

		$this->redirect( Admin_Controller::MENU_SLUG, 'nudge_snoozed' );
	}

	/**
	 * Hide the add-on notice for this user, permanently.
	 *
	 * Not snoozed. The two-factor nudge above comes back after 30 days because the thing it
	 * warns about is still true and still matters; an advertisement that comes back is a nag,
	 * and it is per-user because one administrator's disinterest is not another's.
	 *
	 * @return void
	 */
	public function dismiss_addon_notice(): void {
		Guard::authorize( 'kwistech_secure_dismiss_addon_notice' );

		Addon_Notice::dismiss();

		$this->redirect( Admin_Controller::MENU_SLUG, 'addon_notice_dismissed' );
	}

	/*
	 * ---------------------------------------------------------------------
	 * Request helpers
	 * ---------------------------------------------------------------------
	 */

	/**
	 * Read a checkbox.
	 *
	 * @param string $key Field name.
	 * @return bool
	 */
	private function checkbox( string $key ): bool {
		if ( ! Guard::is_authorized() ) {
			return false;
		}

		// phpcs:ignore WordPress.Security.NonceVerification.Missing -- unreachable until Guard::authorize() has verified the capability and the nonce; the guard clause above enforces that rather than assuming it.
		return isset( $_POST[ $key ] ) && '1' === sanitize_text_field( (string) wp_unslash( $_POST[ $key ] ) );
	}

	/**
	 * Read a sanitised text field.
	 *
	 * @param string $key Field name.
	 * @return string
	 */
	private function text( string $key ): string {
		if ( ! Guard::is_authorized() ) {
			return '';
		}

		// phpcs:ignore WordPress.Security.NonceVerification.Missing -- as above: the guard clause makes the nonce check a precondition of reaching this line.
		if ( ! isset( $_POST[ $key ] ) || ! is_scalar( $_POST[ $key ] ) ) {
			return '';
		}

		// phpcs:ignore WordPress.Security.NonceVerification.Missing -- as above.
		return sanitize_text_field( (string) wp_unslash( $_POST[ $key ] ) );
	}

	/**
	 * Redirect back to an admin page with a status token.
	 *
	 * @param string $page   Page slug.
	 * @param string $notice Status token the page renders.
	 * @return never
	 */
	private function redirect( string $page, string $notice ) {
		wp_safe_redirect( Admin_Controller::page_url( $page, array( 'kwistech_secure_notice' => $notice ) ) );

		exit;
	}
}
