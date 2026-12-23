<?php
/**
 * Common cyber insurance questions, answered from this site where they can be.
 *
 * The rule for every answer here: **never say more than the site shows.** Somebody may copy
 * what this screen says onto an insurance application, where a wrong "yes" can cost them a
 * claim. So this screen is stricter than the dashboard in places. An MFA plugin being active
 * passes the dashboard's control, but it does not answer "do all administrators use MFA",
 * and this screen says so.
 *
 *  - PASS needs direct evidence on this site for the whole question.
 *  - FAIL needs direct evidence against it.
 *  - Everything else is UNKNOWN, with the reason and what to check.
 *
 * Read-only. Nothing is stored, logged or sent anywhere: the update figures come from the
 * result WordPress has already saved, and are not refreshed from here.
 *
 * @package Kwistech\Secure\Admin
 */

declare( strict_types = 1 );

namespace Kwistech\Secure\Admin;

use Kwistech\Secure\Clock;
use Kwistech\Secure\Hardening\Application_Passwords;
use Kwistech\Secure\Hardening\Control;
use Kwistech\Secure\Hardening\Two_Factor;
use Kwistech\Secure\Options;
use Kwistech\Secure\User_Activity;

defined( 'ABSPATH' ) || exit;

/**
 * Insurance questions UI.
 */
final class Questions_Page {

	/**
	 * An administrator who has not signed in for longer than this is worth asking about.
	 */
	public const DORMANT_DAYS = 90;

	/**
	 * Saved update results older than this cannot support "up to date".
	 */
	public const UPDATE_CACHE_MAX_HOURS = 48;

	/**
	 * Most administrators examined. Above this, no complete answer is claimed.
	 */
	private const MAX_ADMINS = 200;

	/**
	 * Every question, with what this site shows.
	 *
	 * @return array<string,array{question:string,state:string,found:string,next:string,url:string,link:string}>
	 */
	public static function answers(): array {
		return array(
			'mfa'      => self::mfa(),
			'updates'  => self::updates(),
			'backups'  => self::answer(
				__( 'Do you keep backups, and have you tested restoring one?', 'kwistech-secure' ),
				Control::UNKNOWN,
				__( 'This plugin cannot see your backups. Having a backup plugin installed would not prove that a backup exists or that it works.', 'kwistech-secure' ),
				__( 'Ask your host or whoever runs your backups for the date of the last one, where it is kept, and when somebody last restored from it.', 'kwistech-secure' )
			),
			'access'   => self::access(),
			'transit'  => self::transit(),
			'data'     => self::answer(
				__( 'Do you store card payments or health information?', 'kwistech-secure' ),
				Control::UNKNOWN,
				__( 'This plugin does not read your forms, orders or files, so it cannot tell what they contain.', 'kwistech-secure' ),
				__( 'List what your forms and shop collect, and which payment provider handles card numbers.', 'kwistech-secure' )
			),
			'standard' => self::answer(
				__( 'Do you follow a recognised security standard?', 'kwistech-secure' ),
				Control::UNKNOWN,
				__( 'This is about your whole organisation, not only this website. Using this plugin is not a certification.', 'kwistech-secure' ),
				__( 'Name a standard only if your organisation has actually been checked against it. Otherwise, answer no.', 'kwistech-secure' )
			),
		);
	}

	/**
	 * Do all administrators use multi-factor authentication?
	 *
	 * @return array{question:string,state:string,found:string,next:string,url:string,link:string}
	 */
	private static function mfa(): array {
		$question  = __( 'Do all administrators use multi-factor authentication (MFA)?', 'kwistech-secure' );
		$url       = Admin_Controller::page_url( Admin_Controller::HARDENING_SLUG );
		$link      = __( 'Two-factor settings', 'kwistech-secure' );
		$plugins   = Two_Factor::detect_mfa_plugins();
		$others    = array_merge( $plugins['definite'], $plugins['possible'] );
		$enrolment = Two_Factor::admin_enrolment();
		$built_in  = Options::bool( 'totp_enabled' );
		$complete  = $enrolment['admins'] > 0 && $enrolment['admins'] < self::MAX_ADMINS;

		if ( $built_in && $complete && $enrolment['enrolled'] >= $enrolment['admins'] ) {
			$passwords = Application_Passwords::feature_available() ? Application_Passwords::total() : 0;

			if ( $passwords > 0 ) {
				return self::answer(
					$question,
					Control::UNKNOWN,
					sprintf(
						/* translators: 1: number of administrators, 2: number of application passwords */
						__( 'Every administrator (%1$d) has set up authenticator codes. Application passwords also exist (%2$d), and those connect without a code.', 'kwistech-secure' ),
						$enrolment['admins'],
						$passwords
					),
					__( 'Remove any application password you no longer need, on the profile of the person who created it.', 'kwistech-secure' ),
					admin_url( 'users.php' ),
					__( 'Users', 'kwistech-secure' )
				);
			}

			return self::answer(
				$question,
				Control::PASS,
				sprintf(
					/* translators: %d: number of administrators */
					__( 'Every administrator (%d) has set up authenticator codes, and WordPress asks for one at sign-in.', 'kwistech-secure' ),
					$enrolment['admins']
				),
				__( 'This covers WordPress only. Insurers usually ask about email and remote access too.', 'kwistech-secure' )
			);
		}

		if ( array() !== $others ) {
			return self::answer(
				$question,
				Control::UNKNOWN,
				sprintf(
					/* translators: %s: comma-separated plugin names */
					__( 'Another plugin that can provide MFA is active (%s). This plugin cannot see which administrators have set it up.', 'kwistech-secure' ),
					implode( ', ', $others )
				),
				__( 'Check in that plugin that MFA is switched on and that every administrator has set it up.', 'kwistech-secure' )
			);
		}

		if ( $built_in && ! $complete ) {
			return self::answer(
				$question,
				Control::UNKNOWN,
				__( 'This plugin could not check every administrator account.', 'kwistech-secure' ),
				__( 'Check each administrator account yourself before answering.', 'kwistech-secure' ),
				admin_url( 'users.php' ),
				__( 'Users', 'kwistech-secure' )
			);
		}

		if ( $built_in ) {
			return self::answer(
				$question,
				Control::FAIL,
				sprintf(
					/* translators: 1: administrators enrolled, 2: total administrators */
					__( '%1$d of %2$d administrators have set up authenticator codes.', 'kwistech-secure' ),
					$enrolment['enrolled'],
					$enrolment['admins']
				),
				__( 'Ask the remaining administrators to set up a code before you answer yes.', 'kwistech-secure' ),
				$url,
				$link
			);
		}

		return self::answer(
			$question,
			Control::FAIL,
			__( 'No MFA was found for WordPress sign-in.', 'kwistech-secure' ),
			__( 'You can switch on authenticator codes in this plugin, free. If your host or a single sign-on service already asks for a code, say that instead.', 'kwistech-secure' ),
			$url,
			$link
		);
	}

	/**
	 * Is the software up to date?
	 *
	 * Read from the saved results directly rather than through `wp_get_update_data()`, which
	 * reports zero when the current user may not install updates. On a site with
	 * `DISALLOW_FILE_MODS` that would turn "not allowed to say" into "up to date".
	 *
	 * @return array{question:string,state:string,found:string,next:string,url:string,link:string}
	 */
	private static function updates(): array {
		$question = __( 'Is your website software up to date?', 'kwistech-secure' );
		$url      = admin_url( 'update-core.php' );
		$link     = __( 'WordPress updates', 'kwistech-secure' );
		$waiting  = 0;
		$oldest   = PHP_INT_MAX;

		foreach ( array( 'update_core', 'update_plugins', 'update_themes' ) as $name ) {
			$saved   = get_site_transient( $name );
			$checked = is_object( $saved ) && isset( $saved->last_checked ) && is_numeric( $saved->last_checked )
				? (int) $saved->last_checked
				: 0;
			$oldest  = min( $oldest, $checked );

			if ( ! is_object( $saved ) ) {
				continue;
			}

			if ( 'update_core' !== $name ) {
				$waiting += isset( $saved->response ) && is_array( $saved->response ) ? count( $saved->response ) : 0;
				continue;
			}

			foreach ( isset( $saved->updates ) && is_array( $saved->updates ) ? $saved->updates : array() as $update ) {
				if ( is_object( $update ) && isset( $update->response ) && 'upgrade' === $update->response ) {
					++$waiting;
					break;
				}
			}
		}

		if ( Clock::now() - $oldest > self::UPDATE_CACHE_MAX_HOURS * HOUR_IN_SECONDS ) {
			return self::answer(
				$question,
				Control::UNKNOWN,
				__( 'WordPress has not completed a check for updates in the last two days, so this plugin cannot say whether the site is up to date.', 'kwistech-secure' ),
				__( 'Open the updates screen, let WordPress check again, then come back here.', 'kwistech-secure' ),
				$url,
				$link
			);
		}

		if ( $waiting > 0 ) {
			return self::answer(
				$question,
				Control::FAIL,
				sprintf(
					/* translators: %d: number of updates waiting */
					_n( '%d update is waiting to be installed.', '%d updates are waiting to be installed.', $waiting, 'kwistech-secure' ),
					$waiting
				),
				__( 'Take a backup, then install what is waiting.', 'kwistech-secure' ),
				$url,
				$link
			);
		}

		return self::answer(
			$question,
			Control::PASS,
			__( 'WordPress reports no updates waiting for core, plugins or themes.', 'kwistech-secure' ),
			__( 'Insurers may also ask how many days you take to install updates, so decide on a number and keep to it. Plugins bought elsewhere may not report their updates here.', 'kwistech-secure' )
		);
	}

	/**
	 * Who has administrator access, and is it removed when they leave?
	 *
	 * Never PASS. WordPress knows who has an account, not who still works there.
	 *
	 * @return array{question:string,state:string,found:string,next:string,url:string,link:string}
	 */
	private static function access(): array {
		$question = __( 'Who has administrator access, and is it removed when people leave?', 'kwistech-secure' );
		$url      = admin_url( 'users.php?role=administrator' );
		$link     = __( 'Administrators', 'kwistech-secure' );

		// Same arguments as Two_Factor::admin_enrolment(), on purpose. WordPress 7.2 can hand a
		// cached result to a query that differs only in `fields`, in the wrong shape.
		$admins = get_users(
			array(
				'role'    => 'administrator',
				'fields'  => array( 'ID' ),
				'number'  => self::MAX_ADMINS,
				'orderby' => 'ID',
			)
		);

		$dormant = 0;
		$unseen  = 0;

		foreach ( $admins as $admin ) {
			$last = User_Activity::last_login( (int) $admin->ID )['timestamp'];

			if ( 0 === $last ) {
				++$unseen;
			} elseif ( Clock::now() - $last > self::DORMANT_DAYS * DAY_IN_SECONDS ) {
				++$dormant;
			}
		}

		$found = sprintf(
			/* translators: %d: number of administrator accounts */
			_n( '%d administrator account.', '%d administrator accounts.', count( $admins ), 'kwistech-secure' ),
			count( $admins )
		);

		if ( count( $admins ) >= self::MAX_ADMINS ) {
			$found = sprintf(
				/* translators: %d: most accounts examined */
				__( 'At least %d administrator accounts. Only that many were checked.', 'kwistech-secure' ),
				self::MAX_ADMINS
			);
		}

		if ( $dormant > 0 ) {
			$found .= ' ' . sprintf(
				/* translators: 1: number of accounts, 2: number of days */
				_n( '%1$d has not signed in for more than %2$d days.', '%1$d have not signed in for more than %2$d days.', $dormant, 'kwistech-secure' ),
				$dormant,
				self::DORMANT_DAYS
			);
		}

		if ( $unseen > 0 ) {
			$found .= ' ' . sprintf(
				/* translators: %d: number of accounts */
				_n( '%d has no recorded sign-in, because WordPress does not keep one.', '%d have no recorded sign-in, because WordPress does not keep one.', $unseen, 'kwistech-secure' ),
				$unseen
			);
		}

		return self::answer(
			$question,
			$dormant > 0 ? Control::FAIL : Control::UNKNOWN,
			$found,
			__( 'This plugin cannot tell who has left. Go through the list and remove or downgrade anyone who no longer needs access.', 'kwistech-secure' ),
			$url,
			$link
		);
	}

	/**
	 * Is data encrypted on its way to and from the site?
	 *
	 * @return array{question:string,state:string,found:string,next:string,url:string,link:string}
	 */
	private static function transit(): array {
		$question = __( 'Is information encrypted when it is sent to and from your website?', 'kwistech-secure' );

		foreach ( array( 'home', 'siteurl' ) as $option ) {
			if ( 0 !== stripos( (string) get_option( $option, '' ), 'https://' ) ) {
				return self::answer(
					$question,
					Control::FAIL,
					__( 'At least one of this site\'s two addresses does not start with https, so information can cross the internet unencrypted.', 'kwistech-secure' ),
					__( 'Ask your host to set up a certificate, then change both addresses to https.', 'kwistech-secure' ),
					admin_url( 'options-general.php' ),
					__( 'General settings', 'kwistech-secure' )
				);
			}
		}

		return self::answer(
			$question,
			Control::PASS,
			__( 'Both of this site\'s addresses use https.', 'kwistech-secure' ),
			__( 'Type your address with http:// and check that it changes to https://, because this plugin does not test that. Email and stored files are separate questions.', 'kwistech-secure' )
		);
	}

	/**
	 * Shape one answer.
	 *
	 * @param string $question The question, in plain words.
	 * @param string $state    Control::PASS, FAIL or UNKNOWN.
	 * @param string $found    What this site shows.
	 * @param string $next     What to do or check.
	 * @param string $url      Optional wp-admin screen that helps.
	 * @param string $link     Name of that screen.
	 * @return array{question:string,state:string,found:string,next:string,url:string,link:string}
	 */
	private static function answer( string $question, string $state, string $found, string $next, string $url = '', string $link = '' ): array {
		return array(
			'question' => $question,
			'state'    => $state,
			'found'    => $found,
			'next'     => $next,
			'url'      => $url,
			'link'     => $link,
		);
	}

	/**
	 * Render the page.
	 *
	 * @return void
	 */
	public static function render(): void {
		?>
		<div class="wrap kwistech-secure-wrap">
			<h1><?php esc_html_e( 'Insurance Questions', 'kwistech-secure' ); ?></h1>

			<p class="kwistech-secure-lede">
				<?php esc_html_e( 'Cyber insurance applications often ask questions like these. This page shows what your website can answer today, and what you need to find out yourself.', 'kwistech-secure' ); ?>
			</p>

			<table class="widefat striped kwistech-secure-table">
				<caption class="screen-reader-text"><?php esc_html_e( 'Common insurance questions and what this site shows for each', 'kwistech-secure' ); ?></caption>
				<thead>
					<tr>
						<th scope="col"><?php esc_html_e( 'Status', 'kwistech-secure' ); ?></th>
						<th scope="col"><?php esc_html_e( 'Question', 'kwistech-secure' ); ?></th>
						<th scope="col"><?php esc_html_e( 'What this site shows, and what to do', 'kwistech-secure' ); ?></th>
					</tr>
				</thead>
				<tbody>
					<?php foreach ( self::answers() as $row ) : ?>
						<tr>
							<td><?php Ui::status_chip( $row['state'] ); ?></td>
							<th scope="row"><?php echo esc_html( $row['question'] ); ?></th>
							<td>
								<strong><?php echo esc_html( $row['found'] ); ?></strong><br />
								<?php echo esc_html( $row['next'] ); ?>
								<?php if ( '' !== $row['url'] ) : ?>
									<a href="<?php echo esc_url( $row['url'] ); ?>"><?php echo esc_html( $row['link'] ); ?></a>
								<?php endif; ?>
							</td>
						</tr>
					<?php endforeach; ?>
				</tbody>
			</table>

			<p>
				<?php esc_html_e( 'Every insurer words its questions differently, and only yours can say what it accepts. This page covers this WordPress site, not your email, computers or staff. Nothing on it is saved or sent anywhere.', 'kwistech-secure' ); ?>
			</p>

			<?php if ( Addon_Notice::is_wanted() ) : ?>
				<p class="description">
					<?php esc_html_e( 'If someone asks for this in writing, a paid add-on makes a dated PDF report of this site.', 'kwistech-secure' ); ?>
					<a href="<?php echo esc_url( Addon_Notice::PRODUCT_URL ); ?>" target="_blank" rel="noopener noreferrer"><?php esc_html_e( 'See what is in it', 'kwistech-secure' ); ?><span class="screen-reader-text"> <?php esc_html_e( '(opens in a new tab)', 'kwistech-secure' ); ?></span></a>
				</p>
			<?php endif; ?>
		</div>
		<?php
	}
}
