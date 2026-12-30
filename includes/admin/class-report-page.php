<?php
/**
 * A one-page security report of this site, to print or save as a PDF.
 *
 * Written for the person who looks after a website for somebody else and wants to show, once
 * a month or once a quarter, that it is looked after. The rules follow from the reader being
 * a client rather than the operator:
 *
 *  - **It never says more than the site shows.** The site checks come from
 *    `Questions_Page::answers()`, which already refuses to turn "a plugin is active" into
 *    "yes", and the protections from `Hardening_Manager::status_report()`. Nothing is judged
 *    a second time here, so this page cannot disagree with the other two.
 *  - **It leaves out what a stranger should not read.** A printed page gets forwarded. A
 *    control's `detail` text can hold the custom sign-in address, so only its name and state
 *    are shown. No usernames, no email addresses, no version numbers.
 *  - **It is complete and free.** The paid add-on is a different document. Nothing here is
 *    shortened, watermarked or switched off to sell it.
 *
 * Read-only. Nothing is stored, logged or sent anywhere. The two name fields are not inside a
 * form and have no `name` attribute, so what is typed there exists only in the open page. The
 * browser does the printing, which is why there is no PDF library here.
 *
 * @package Kwistech\Secure\Admin
 */

declare( strict_types = 1 );

namespace Kwistech\Secure\Admin;

use Kwistech\Secure\Hardening\Control;
use Kwistech\Secure\Hardening\Hardening_Manager;

defined( 'ABSPATH' ) || exit;

/**
 * Site report UI.
 *
 * @since 1.8.0
 */
final class Report_Page {

	/**
	 * What was checked on the site itself, in words a client understands.
	 *
	 * The states are never changed. The questions screen shows advice beside each answer, and a
	 * client does not see that screen, so what a pass does not prove is added here.
	 *
	 * @return array<string,array{label:string,state:string,found:string}>
	 */
	public static function checks(): array {
		$answers = Questions_Page::answers();
		$labels  = array(
			'mfa'     => __( 'Sign-in codes for administrators', 'kwistech-secure' ),
			'updates' => __( 'Software updates', 'kwistech-secure' ),
			'access'  => __( 'Administrator accounts', 'kwistech-secure' ),
			'transit' => __( 'Encrypted connection', 'kwistech-secure' ),
		);
		$checks  = array();

		foreach ( $labels as $key => $label ) {
			$checks[ $key ] = array(
				'label' => $label,
				'state' => $answers[ $key ]['state'],
				'found' => $answers[ $key ]['found'],
			);
		}

		if ( Control::UNKNOWN === $checks['mfa']['state'] ) {
			// The original names the other sign-in plugins, which a forwarded page should not.
			$checks['mfa']['found'] = __( 'It could not be confirmed that every administrator needs a code each time.', 'kwistech-secure' );
		}

		if ( Control::PASS === $checks['updates']['state'] ) {
			$checks['updates']['found'] .= ' ' . __( 'Plugins bought elsewhere may not report theirs.', 'kwistech-secure' );
		}

		if ( Control::PASS === $checks['transit']['state'] ) {
			$checks['transit']['found'] .= ' ' . __( 'Whether an http address changes to https was not tested.', 'kwistech-secure' );
		}

		$checks['access']['found'] .= ' ' . __( 'The website cannot tell whether each person still needs access.', 'kwistech-secure' );

		return $checks;
	}

	/**
	 * Every protection with its state, and nothing else about it.
	 *
	 * The dashboard passes two-factor as soon as another plugin that offers it is active, and
	 * says so in the detail. This page has no detail, so it uses the stricter answer above.
	 *
	 * @return array<int,array{id:string,label:string,state:string}>
	 */
	public static function protections(): array {
		$rows = array();

		foreach ( Hardening_Manager::status_report() as $row ) {
			if ( 'two_factor' === $row['id'] ) {
				$row['state'] = self::checks()['mfa']['state'];
			}

			if ( 'app_passwords' === $row['id'] ) {
				$row['label'] = __( 'Review passwords made for connected apps', 'kwistech-secure' );
			}

			$rows[] = array(
				'id'    => $row['id'],
				'label' => $row['label'],
				'state' => $row['state'],
			);
		}

		return $rows;
	}

	/**
	 * Render the page.
	 *
	 * @return void
	 */
	public static function render(): void {
		$controls = self::protections();
		$passing  = count(
			array_filter(
				$controls,
				static function ( array $row ): bool {
					return Control::PASS === $row['state'];
				}
			)
		);

		?>
		<div class="wrap kwistech-secure-wrap kwistech-secure-report-wrap">
			<h1><?php esc_html_e( 'Site Report', 'kwistech-secure' ); ?></h1>

			<div>
				<p class="kwistech-secure-lede">
					<?php esc_html_e( 'One page that shows how this website is protected today. Print it or save it as a PDF for a client, a manager or your own records.', 'kwistech-secure' ); ?>
				</p>

				<div class="kwistech-secure-report-fields" data-kwistech-secure-needs-js hidden>
					<p>
						<label for="kwistech-secure-report-for"><?php esc_html_e( 'Prepared for (optional)', 'kwistech-secure' ); ?></label>
						<input type="text" id="kwistech-secure-report-for" class="regular-text" maxlength="80" autocomplete="off" data-kwistech-secure-report="for" />
					</p>
					<p>
						<label for="kwistech-secure-report-by"><?php esc_html_e( 'Prepared by (optional)', 'kwistech-secure' ); ?></label>
						<input type="text" id="kwistech-secure-report-by" class="regular-text" maxlength="80" autocomplete="off" data-kwistech-secure-report="by" />
					</p>
				</div>

				<p>
					<button type="button" class="button button-primary" data-kwistech-secure-print data-kwistech-secure-needs-js hidden><?php esc_html_e( 'Print or save as PDF', 'kwistech-secure' ); ?></button>
				</p>
				<p class="description">
					<?php esc_html_e( 'To get a PDF, print this page and choose "Save as PDF" as the printer. The names you type appear on the report only while this page is open. Nothing is saved or sent anywhere.', 'kwistech-secure' ); ?>
				</p>
			</div>

			<section class="kwistech-secure-card kwistech-secure-report" aria-labelledby="kwistech-secure-report-title">
				<h2 id="kwistech-secure-report-title" class="kwistech-secure-report__title"><?php esc_html_e( 'Website security report', 'kwistech-secure' ); ?></h2>

				<dl class="kwistech-secure-report__facts">
					<div>
						<dt><?php esc_html_e( 'Website', 'kwistech-secure' ); ?></dt>
						<dd><?php echo esc_html( wp_specialchars_decode( (string) get_bloginfo( 'name' ), ENT_QUOTES ) ); ?><br /><?php echo esc_html( home_url() ); ?></dd>
					</div>
					<div>
						<dt><?php esc_html_e( 'Checked on', 'kwistech-secure' ); ?></dt>
						<dd><?php echo esc_html( wp_date( 'Y-m-d H:i T' ) ); ?></dd>
					</div>
					<div data-kwistech-secure-report-row="for" hidden>
						<dt><?php esc_html_e( 'Prepared for', 'kwistech-secure' ); ?></dt>
						<dd></dd>
					</div>
					<div data-kwistech-secure-report-row="by" hidden>
						<dt><?php esc_html_e( 'Prepared by', 'kwistech-secure' ); ?></dt>
						<dd></dd>
					</div>
				</dl>

				<h3><?php esc_html_e( 'The website today', 'kwistech-secure' ); ?></h3>
				<table class="widefat striped kwistech-secure-table">
					<caption class="screen-reader-text"><?php esc_html_e( 'What was checked on this website, and what was found', 'kwistech-secure' ); ?></caption>
					<thead>
						<tr>
							<th scope="col"><?php esc_html_e( 'Status', 'kwistech-secure' ); ?></th>
							<th scope="col"><?php esc_html_e( 'Checked', 'kwistech-secure' ); ?></th>
							<th scope="col"><?php esc_html_e( 'Found', 'kwistech-secure' ); ?></th>
						</tr>
					</thead>
					<tbody>
						<?php foreach ( self::checks() as $row ) : ?>
							<tr>
								<td><?php Ui::status_chip( $row['state'] ); ?></td>
								<th scope="row"><?php echo esc_html( $row['label'] ); ?></th>
								<td><?php echo esc_html( $row['found'] ); ?></td>
							</tr>
						<?php endforeach; ?>
					</tbody>
				</table>

				<h3><?php esc_html_e( 'Protections', 'kwistech-secure' ); ?></h3>
				<p>
					<?php
					printf(
						/* translators: 1: number of protections that pass, 2: number of protections checked */
						esc_html__( '%1$d of %2$d protections pass.', 'kwistech-secure' ),
						(int) $passing,
						(int) count( $controls )
					);
					?>
				</p>
				<ul class="kwistech-secure-report__controls" role="list">
					<?php foreach ( $controls as $row ) : ?>
						<li><?php Ui::status_chip( $row['state'] ); ?> <span><?php echo esc_html( $row['label'] ); ?></span></li>
					<?php endforeach; ?>
				</ul>

				<h3><?php esc_html_e( 'What this report does not cover', 'kwistech-secure' ); ?></h3>
				<p>
					<?php esc_html_e( 'It describes this WordPress website at the time shown above. It is not a malware scan, a penetration test or a certification. Backups, hosting, email and computers were not checked. "Unknown" means it could not be confirmed, or a person should look at it. "Switched off" means the protection is there but not in use.', 'kwistech-secure' ); ?>
				</p>
			</section>

			<?php if ( Addon_Notice::is_wanted() ) : ?>
				<p class="description">
					<?php esc_html_e( 'This report is free and complete. A separate paid add-on makes a longer PDF that also lists accounts, backup details you enter and accepted exceptions, and keeps its reports for 90 days.', 'kwistech-secure' ); ?>
					<a href="<?php echo esc_url( Addon_Notice::PRODUCT_URL ); ?>" target="_blank" rel="noopener noreferrer"><?php esc_html_e( 'See what is in it', 'kwistech-secure' ); ?><span class="screen-reader-text"> <?php esc_html_e( '(opens in a new tab)', 'kwistech-secure' ); ?></span></a>
				</p>
			<?php endif; ?>
		</div>
		<?php
	}
}
