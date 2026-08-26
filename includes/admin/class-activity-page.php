<?php
/**
 * Audit log viewer.
 *
 * Read-only by design. There is no edit control and no delete button, because the log's
 * value as SOC 2 Type 2 evidence depends on nobody being able to tidy it up after the fact
 * (SSDLC §0.9). Rows leave only via the automatic retention sweep, which logs itself.
 *
 * @package Kwistech\Secure\Admin
 */

declare( strict_types = 1 );

namespace Kwistech\Secure\Admin;

use Kwistech\Secure\Audit_Log;

defined( 'ABSPATH' ) || exit;

/**
 * Audit log UI.
 */
final class Activity_Page {

	public const PER_PAGE = 50;

	/**
	 * Render the page.
	 *
	 * @return void
	 */
	public static function render(): void {
		// phpcs:ignore WordPress.Security.NonceVerification.Recommended -- pagination only; no state changes.
		$page  = isset( $_GET['paged'] ) ? max( 1, absint( wp_unslash( $_GET['paged'] ) ) ) : 1;
		$total = Audit_Log::count();
		$pages = max( 1, (int) ceil( $total / self::PER_PAGE ) );
		$page  = min( $page, $pages );
		$rows  = Audit_Log::recent( self::PER_PAGE, ( $page - 1 ) * self::PER_PAGE );

		?>
		<div class="wrap kwistech-secure-wrap">
			<h1><?php esc_html_e( 'Activity Log', 'kwistech-secure' ); ?></h1>

			<p class="kwistech-secure-lede">
				<?php
				printf(
					/* translators: %d: retention period in days */
					esc_html__( 'Every hardening change, sign-in event, checkout, and pack delivery. This log is append-only: it cannot be edited or deleted from here, and entries are removed automatically after %d days.', 'kwistech-secure' ),
					(int) Audit_Log::RETENTION_DAYS
				);
				?>
			</p>

			<?php if ( array() === $rows ) : ?>
				<p><?php esc_html_e( 'Nothing recorded yet.', 'kwistech-secure' ); ?></p>
			<?php else : ?>
				<table class="widefat striped kwistech-secure-table">
					<caption class="screen-reader-text"><?php esc_html_e( 'Recorded security events, newest first', 'kwistech-secure' ); ?></caption>
					<thead>
						<tr>
							<th scope="col"><?php esc_html_e( 'When (UTC)', 'kwistech-secure' ); ?></th>
							<th scope="col"><?php esc_html_e( 'Event', 'kwistech-secure' ); ?></th>
							<th scope="col"><?php esc_html_e( 'Subject', 'kwistech-secure' ); ?></th>
							<th scope="col"><?php esc_html_e( 'Who', 'kwistech-secure' ); ?></th>
							<th scope="col"><?php esc_html_e( 'From', 'kwistech-secure' ); ?></th>
							<th scope="col"><?php esc_html_e( 'Change', 'kwistech-secure' ); ?></th>
						</tr>
					</thead>
					<tbody>
						<?php foreach ( $rows as $row ) : ?>
							<tr>
								<th scope="row"><?php echo esc_html( (string) $row['logged_at'] ); ?></th>
								<td><code><?php echo esc_html( (string) $row['event'] ); ?></code></td>
								<td><?php echo esc_html( (string) $row['object'] ); ?></td>
								<td><?php echo esc_html( '' === (string) $row['actor_login'] ? __( 'system', 'kwistech-secure' ) : (string) $row['actor_login'] ); ?></td>
								<td><?php echo esc_html( (string) $row['actor_ip'] ); ?></td>
								<td>
									<?php if ( null !== $row['old_value'] || null !== $row['new_value'] ) : ?>
										<?php
										printf(
											/* translators: 1: previous value, 2: new value */
											esc_html__( '%1$s to %2$s', 'kwistech-secure' ),
											esc_html( null === $row['old_value'] ? '—' : (string) $row['old_value'] ),
											esc_html( null === $row['new_value'] ? '—' : (string) $row['new_value'] )
										);
										?>
									<?php endif; ?>
									<?php if ( ! empty( $row['context'] ) ) : ?>
										<details>
											<summary><?php esc_html_e( 'Details', 'kwistech-secure' ); ?></summary>
											<pre class="kwistech-secure-context"><?php echo esc_html( (string) $row['context'] ); ?></pre>
										</details>
									<?php endif; ?>
								</td>
							</tr>
						<?php endforeach; ?>
					</tbody>
				</table>

				<?php if ( $pages > 1 ) : ?>
					<nav class="kwistech-secure-pagination" aria-label="<?php esc_attr_e( 'Activity log pages', 'kwistech-secure' ); ?>">
						<?php
						echo wp_kses_post(
							paginate_links(
								array(
									'base'      => add_query_arg( 'paged', '%#%' ),
									'format'    => '',
									'current'   => $page,
									'total'     => $pages,
									'prev_text' => __( 'Previous', 'kwistech-secure' ),
									'next_text' => __( 'Next', 'kwistech-secure' ),
								)
							)
						);
						?>
					</nav>
				<?php endif; ?>
			<?php endif; ?>

			<p class="description">
				<?php esc_html_e( 'Usernames from failed sign-ins are stored only as a salted digest, so this log never becomes a list of valid accounts. IP addresses are personal information and are removed on the same schedule as the rest of the row.', 'kwistech-secure' ); ?>
			</p>
		</div>
		<?php
	}
}
