<?php
/**
 * Dashboard: one screen that answers "is this site hardened?"
 *
 * Add-ons append their own cards through `kwistech_secure_dashboard_cards` — the evidence pack's licence
 * and pack status arrive that way rather than being known here (ADR-0005).
 *
 * @package Kwistech\Secure\Admin
 */

declare( strict_types = 1 );

namespace Kwistech\Secure\Admin;

use Kwistech\Secure\Hardening\Control;
use Kwistech\Secure\Hardening\Hardening_Manager;

defined( 'ABSPATH' ) || exit;

/**
 * Status overview.
 */
final class Dashboard_Page {

	/**
	 * Render the page.
	 *
	 * @return void
	 */
	public static function render(): void {
		$report = Hardening_Manager::status_report();

		$counts = array(
			Control::PASS    => 0,
			Control::FAIL    => 0,
			Control::UNKNOWN => 0,
			Control::OFF     => 0,
		);

		foreach ( $report as $row ) {
			if ( isset( $counts[ $row['state'] ] ) ) {
				++$counts[ $row['state'] ];
			}
		}

		?>
		<div class="wrap kwistech-secure-wrap">
			<h1><?php esc_html_e( 'Kwistech Secure', 'kwistech-secure' ); ?></h1>

			<p class="kwistech-secure-lede">
				<?php
				/*
				 * Counted, not written down. This line read "Nine" from 1.0.0 until 1.6.0,
				 * having been missed when 1.4.0 added three controls — so the dashboard spent
				 * three releases stating a number the table directly beneath it contradicted.
				 * On a plugin whose entire pitch is that it reports your posture accurately,
				 * that is the worst possible place to be wrong. Deriving it from the registry
				 * means the next control to be added cannot reintroduce the bug.
				 */
				printf(
					esc_html(
						/* translators: %d: number of hardening controls this plugin provides. */
						_n(
							'%d local hardening control for this WordPress site. Free, with no licence and no account, and it sends nothing anywhere.',
							'%d local hardening controls for this WordPress site. Free, with no licence and no account, and it sends nothing anywhere.',
							count( $report ),
							'kwistech-secure'
						)
					),
					(int) count( $report )
				);
				?>
			</p>

			<?php Ui::open_card( __( 'Hardening at a glance', 'kwistech-secure' ) ); ?>
				<ul class="kwistech-secure-tally" role="list">
					<li><strong><?php echo esc_html( (string) $counts[ Control::PASS ] ); ?></strong> <?php esc_html_e( 'passing', 'kwistech-secure' ); ?></li>
					<li><strong><?php echo esc_html( (string) $counts[ Control::FAIL ] ); ?></strong> <?php esc_html_e( 'need attention', 'kwistech-secure' ); ?></li>
					<li><strong><?php echo esc_html( (string) $counts[ Control::UNKNOWN ] ); ?></strong> <?php esc_html_e( 'unknown', 'kwistech-secure' ); ?></li>
					<li><strong><?php echo esc_html( (string) $counts[ Control::OFF ] ); ?></strong> <?php esc_html_e( 'switched off', 'kwistech-secure' ); ?></li>
				</ul>

				<table class="widefat striped kwistech-secure-table">
					<caption class="screen-reader-text"><?php esc_html_e( 'Current state of each hardening control', 'kwistech-secure' ); ?></caption>
					<thead>
						<tr>
							<th scope="col"><?php esc_html_e( 'Status', 'kwistech-secure' ); ?></th>
							<th scope="col"><?php esc_html_e( 'Control', 'kwistech-secure' ); ?></th>
							<th scope="col"><?php esc_html_e( 'Detail', 'kwistech-secure' ); ?></th>
						</tr>
					</thead>
					<tbody>
						<?php foreach ( $report as $row ) : ?>
							<tr>
								<td><?php Ui::status_chip( $row['state'] ); ?></td>
								<th scope="row"><?php echo esc_html( $row['label'] ); ?></th>
								<td><?php echo esc_html( $row['detail'] ); ?></td>
							</tr>
						<?php endforeach; ?>
					</tbody>
				</table>

				<p>
					<a class="button button-primary" href="<?php echo esc_url( Admin_Controller::page_url( Admin_Controller::HARDENING_SLUG ) ); ?>">
						<?php esc_html_e( 'Change hardening settings', 'kwistech-secure' ); ?>
					</a>
				</p>
			<?php Ui::close_card(); ?>

			<?php
			/**
			 * Render additional dashboard cards.
			 *
			 * Each listener opens and closes its own card. This plugin knows nothing about
			 * what they contain — the evidence add-on uses it for licence and pack status
			 * (ADR-0005).
			 *
			 * @since 1.2.0
			 */
			do_action( 'kwistech_secure_dashboard_cards' );
			?>
		</div>
		<?php
	}
}
