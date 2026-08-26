<?php
/**
 * Housekeeping settings.
 *
 * Short, by design. Hardening needs no configuration beyond the Hardening screen itself, and
 * this plugin holds no credential of its own — the TOTP secrets it encrypts belong to
 * individual users, not to the plugin.
 *
 * Add-ons contribute their own panels through the `kwistech_secure_settings_panels` action. Anything the
 * evidence pack needs configured lives there, not here (ADR-0005).
 *
 * @package Kwistech\Secure\Admin
 */

declare( strict_types = 1 );

namespace Kwistech\Secure\Admin;

defined( 'ABSPATH' ) || exit;

/**
 * Settings UI.
 */
final class Settings_Page {

	/**
	 * Render the page.
	 *
	 * @return void
	 */
	public static function render(): void {
		?>
		<div class="wrap kwistech-secure-wrap">
			<h1><?php esc_html_e( 'Settings', 'kwistech-secure' ); ?></h1>

			<?php
			/**
			 * Render additional settings panels.
			 *
			 * Each listener is responsible for its own form, nonce and submit button — the
			 * shared page deliberately does not wrap them, so an add-on can post to its own
			 * handler and validate its own fields without this plugin knowing anything about
			 * them (ADR-0005).
			 *
			 * @since 1.2.0
			 */
			do_action( 'kwistech_secure_settings_panels' );

			self::render_housekeeping();
			?>
		</div>
		<?php
	}

	/**
	 * What this plugin stores, and for how long.
	 *
	 * Read-only: the retention windows below are fixed in code rather than exposed as
	 * settings. They govern security evidence, and a control an operator can quietly shorten
	 * to nothing is not much of a control (SSDLC §8).
	 *
	 * @return void
	 */
	private static function render_housekeeping(): void {
		Ui::open_card( __( 'Data this plugin stores', 'kwistech-secure' ) );

		?>
		<p>
			<?php esc_html_e( 'Hardening keeps three things, all on this server and none of them shared with anyone:', 'kwistech-secure' ); ?>
		</p>

		<table class="widefat striped kwistech-secure-table">
			<caption class="screen-reader-text"><?php esc_html_e( 'Stored data and retention periods', 'kwistech-secure' ); ?></caption>
			<thead>
				<tr>
					<th scope="col"><?php esc_html_e( 'What', 'kwistech-secure' ); ?></th>
					<th scope="col"><?php esc_html_e( 'Kept for', 'kwistech-secure' ); ?></th>
					<th scope="col"><?php esc_html_e( 'Why', 'kwistech-secure' ); ?></th>
				</tr>
			</thead>
			<tbody>
				<tr>
					<th scope="row"><?php esc_html_e( 'Activity log', 'kwistech-secure' ); ?></th>
					<td><?php esc_html_e( '400 days', 'kwistech-secure' ); ?></td>
					<td><?php esc_html_e( 'Who changed which setting, and when. Longer than a year so a full annual review can look back over the previous one.', 'kwistech-secure' ); ?></td>
				</tr>
				<tr>
					<th scope="row"><?php esc_html_e( 'Failed sign-in attempts', 'kwistech-secure' ); ?></th>
					<td><?php esc_html_e( '30 days', 'kwistech-secure' ); ?></td>
					<td><?php esc_html_e( 'Drives the lockout. Usernames are stored only as a one-way hash, never in readable form.', 'kwistech-secure' ); ?></td>
				</tr>
				<tr>
					<th scope="row"><?php esc_html_e( 'Two-factor secrets', 'kwistech-secure' ); ?></th>
					<td><?php esc_html_e( 'Until you turn it off', 'kwistech-secure' ); ?></td>
					<td><?php esc_html_e( 'Encrypted at rest. Deleting the plugin removes them.', 'kwistech-secure' ); ?></td>
				</tr>
			</tbody>
		</table>

		<p class="description">
			<?php esc_html_e( 'Nothing here is ever transmitted anywhere. This plugin makes no connection to any third party.', 'kwistech-secure' ); ?>
		</p>
		<?php

		Ui::close_card();
	}
}
