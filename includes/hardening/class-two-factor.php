<?php
/**
 * Control 4 — 2FA: detect an existing MFA plugin, nudge if there is none, and offer a
 * lightweight built-in TOTP for administrators.
 *
 * Order of preference is deliberate. If the site already runs a real MFA plugin, this
 * control does nothing but *report* that — competing with an established 2FA implementation
 * would be worse than useless. The built-in TOTP exists for the site that has nothing.
 *
 * Two safety rules the enrolment flow enforces, because a half-built 2FA is worse than none:
 *
 *  1. **Verify before enable.** A secret is held in a pending slot until the operator proves
 *     they can produce a code from it. Only then does it become the live secret. You cannot
 *     lock yourself out by enrolling a device that was never actually configured.
 *  2. **Recovery codes are issued at enrolment**, hashed with WordPress's own password
 *     hasher, and single-use. Losing a phone must not mean losing the site.
 *
 * **Application passwords deliberately bypass TOTP.** They are a separate credential with no
 * interactive prompt to attach a code to, and WordPress's own Two Factor plugin behaves the
 * same way. That is precisely why control 6 reports how many exist — see the threat model.
 *
 * @package Kwistech\Secure
 */

declare( strict_types = 1 );

namespace Kwistech\Secure\Hardening;

use Kwistech\Secure\Audit_Log;
use Kwistech\Secure\Clock;
use Kwistech\Secure\Guard;
use Kwistech\Secure\Options;
use Kwistech\Secure\Plugin_Registry;
use Kwistech\Secure\Request;
use Kwistech\Secure\Secrets;
use Kwistech\Secure\Totp;
use WP_Error;
use WP_User;

defined( 'ABSPATH' ) || exit;

/**
 * MFA detection, nudge, and built-in TOTP.
 */
final class Two_Factor extends Control {

	public const META_SECRET       = 'kwistech_secure_totp_secret';
	public const META_PENDING      = 'kwistech_secure_totp_pending_secret';
	public const META_CONFIRMED    = 'kwistech_secure_totp_confirmed';
	public const META_LAST_COUNTER = 'kwistech_secure_totp_last_counter';
	public const META_RECOVERY     = 'kwistech_secure_totp_recovery';
	public const META_NUDGE_UNTIL  = 'kwistech_secure_mfa_nudge_until';

	public const RECOVERY_CODE_COUNT = 10;

	/**
	 * Plugins that unambiguously provide MFA for WordPress login.
	 *
	 * Keyed by **directory slug**, never by main-file path — see Plugin_Registry for why a
	 * guessed filename here would produce a false "no MFA detected" in the evidence pack.
	 *
	 * @var array<string,string>
	 */
	private const MFA_PLUGINS = array(
		'two-factor'                         => 'Two Factor',
		'wordfence-login-security'           => 'Wordfence Login Security',
		'wp-2fa'                             => 'WP 2FA',
		'miniorange-2-factor-authentication' => 'miniOrange 2-Factor Authentication',
		'google-authenticator'               => 'Google Authenticator',
		'duo-universal'                      => 'Duo Universal Prompt',
	);

	/**
	 * Security suites that *can* provide MFA depending on tier or configuration. Reported
	 * separately because their presence is not proof that 2FA is switched on.
	 *
	 * @var array<string,string>
	 */
	private const MFA_CAPABLE_SUITES = array(
		'better-wp-security'                  => 'Solid Security',
		'wordfence'                           => 'Wordfence Security',
		'all-in-one-wp-security-and-firewall' => 'All-In-One Security',
		'wp-cerber'                           => 'WP Cerber Security',
	);

	/**
	 * {@inheritDoc}
	 */
	public function id(): string {
		return 'two_factor';
	}

	/**
	 * {@inheritDoc}
	 */
	public function label(): string {
		return __( 'Two-factor authentication', 'kwistech-secure' );
	}

	/**
	 * {@inheritDoc}
	 */
	public function description(): string {
		return __( 'Detects an existing MFA plugin. If there is none, prompts you, and can enable a built-in authenticator-app code for administrators.', 'kwistech-secure' );
	}

	/**
	 * The nudge half is what defaults on; TOTP is opt-in.
	 *
	 * @return bool
	 */
	public function is_enabled(): bool {
		return Options::bool( 'mfa_nudge_enabled' ) || Options::bool( 'totp_enabled' );
	}

	/**
	 * {@inheritDoc}
	 */
	public function register(): void {
		if ( Options::bool( 'totp_enabled' ) ) {
			// Priority 35: after the lockout check at 30, so a locked-out attacker never
			// reaches the TOTP prompt and cannot use it as an oracle.
			add_filter( 'authenticate', array( $this, 'require_totp' ), 35, 3 );
			add_action( 'login_form', array( $this, 'render_login_field' ) );
		}
	}

	/*
	 * ---------------------------------------------------------------------
	 * Detection
	 * ---------------------------------------------------------------------
	 */

	/**
	 * Active MFA plugins, split by confidence.
	 *
	 * @return array{definite:array<int,string>,possible:array<int,string>}
	 */
	public static function detect_mfa_plugins(): array {
		return array(
			'definite' => Plugin_Registry::active_from( self::MFA_PLUGINS ),
			'possible' => Plugin_Registry::active_from( self::MFA_CAPABLE_SUITES ),
		);
	}

	/**
	 * How many administrators have finished built-in TOTP enrolment.
	 *
	 * @return array{admins:int,enrolled:int}
	 */
	public static function admin_enrolment(): array {
		$admins = get_users(
			array(
				'role'    => 'administrator',
				'fields'  => array( 'ID' ),
				'number'  => 200,
				'orderby' => 'ID',
			)
		);

		$enrolled = 0;

		foreach ( $admins as $admin ) {
			if ( self::user_has_totp( (int) $admin->ID ) ) {
				++$enrolled;
			}
		}

		return array(
			'admins'   => count( $admins ),
			'enrolled' => $enrolled,
		);
	}

	/**
	 * Has this user completed TOTP enrolment?
	 *
	 * @param int $user_id User id.
	 * @return bool
	 */
	public static function user_has_totp( int $user_id ): bool {
		return '1' === (string) get_user_meta( $user_id, self::META_CONFIRMED, true )
			&& '' !== (string) get_user_meta( $user_id, self::META_SECRET, true );
	}

	/*
	 * ---------------------------------------------------------------------
	 * Enrolment
	 * ---------------------------------------------------------------------
	 */

	/**
	 * Create (or reuse) a pending secret for a user and return its display form.
	 *
	 * @param int $user_id User id.
	 * @return array{secret:string,formatted:string,uri:string}
	 * @throws \Exception When the platform CSPRNG is unavailable.
	 */
	public static function begin_enrolment( int $user_id ): array {
		$pending = self::read_secret( $user_id, self::META_PENDING );

		if ( '' === $pending ) {
			$pending = Totp::generate_secret();
			self::write_secret( $user_id, self::META_PENDING, $pending );
			Audit_Log::record( 'totp.enrolment_started', 'user:' . $user_id, array( 'actor_user_id' => $user_id ) );
		}

		$user  = get_userdata( $user_id );
		$login = ( $user && isset( $user->user_login ) ) ? (string) $user->user_login : 'admin';

		return array(
			'secret'    => $pending,
			'formatted' => Totp::format_for_display( $pending ),
			'uri'       => Totp::provisioning_uri( $pending, $login, (string) get_bloginfo( 'name' ) ),
		);
	}

	/**
	 * Promote the pending secret to live once the operator proves they hold it.
	 *
	 * @param int    $user_id User id.
	 * @param string $code    Submitted six-digit code.
	 * @return array{ok:bool,error:string,recovery_codes:array<int,string>}
	 */
	public static function confirm_enrolment( int $user_id, string $code ): array {
		$pending = self::read_secret( $user_id, self::META_PENDING );

		if ( '' === $pending ) {
			return array(
				'ok'             => false,
				'error'          => __( 'Start the setup again — no pending authenticator secret was found.', 'kwistech-secure' ),
				'recovery_codes' => array(),
			);
		}

		$counter = Totp::verify( $pending, $code, Clock::now() );

		if ( null === $counter ) {
			Audit_Log::record( 'totp.enrolment_failed', 'user:' . $user_id, array( 'actor_user_id' => $user_id ) );

			return array(
				'ok'             => false,
				'error'          => __( 'That code was not correct. Check your device clock and try the current code.', 'kwistech-secure' ),
				'recovery_codes' => array(),
			);
		}

		self::write_secret( $user_id, self::META_SECRET, $pending );
		delete_user_meta( $user_id, self::META_PENDING );
		update_user_meta( $user_id, self::META_CONFIRMED, '1' );
		update_user_meta( $user_id, self::META_LAST_COUNTER, (string) $counter );

		$codes = self::issue_recovery_codes( $user_id );

		Audit_Log::record( 'totp.enabled', 'user:' . $user_id, array( 'actor_user_id' => $user_id ) );

		return array(
			'ok'             => true,
			'error'          => '',
			'recovery_codes' => $codes,
		);
	}

	/**
	 * Turn TOTP off for a user, but only for someone who can currently satisfy it.
	 *
	 * Requiring a live factor stops a hijacked admin session from quietly stripping 2FA.
	 *
	 * @param int    $user_id User id.
	 * @param string $code    A current TOTP code or an unused recovery code.
	 * @return bool True when disabled.
	 */
	public static function disable( int $user_id, string $code ): bool {
		if ( ! self::user_has_totp( $user_id ) ) {
			self::forget( $user_id );

			return true;
		}

		if ( ! self::check_second_factor( $user_id, $code ) ) {
			Audit_Log::record( 'totp.disable_denied', 'user:' . $user_id, array( 'actor_user_id' => $user_id ) );

			return false;
		}

		self::forget( $user_id );
		Audit_Log::record( 'totp.disabled', 'user:' . $user_id, array( 'actor_user_id' => $user_id ) );

		return true;
	}

	/**
	 * Remove every TOTP artefact for a user.
	 *
	 * @param int $user_id User id.
	 * @return void
	 */
	public static function forget( int $user_id ): void {
		foreach ( array( self::META_SECRET, self::META_PENDING, self::META_CONFIRMED, self::META_LAST_COUNTER, self::META_RECOVERY ) as $meta ) {
			delete_user_meta( $user_id, $meta );
		}
	}

	/**
	 * Generate and store a fresh set of single-use recovery codes.
	 *
	 * Only the hashes are stored; the plaintext is returned once and never again.
	 *
	 * @param int $user_id User id.
	 * @return array<int,string> Plaintext codes, for one-time display.
	 * @throws \Exception When the platform CSPRNG is unavailable.
	 */
	public static function issue_recovery_codes( int $user_id ): array {
		$plain  = array();
		$hashed = array();

		for ( $i = 0; $i < self::RECOVERY_CODE_COUNT; $i++ ) {
			$code = self::random_recovery_code();

			$plain[]  = $code;
			$hashed[] = wp_hash_password( $code );
		}

		update_user_meta( $user_id, self::META_RECOVERY, $hashed );

		return $plain;
	}

	/**
	 * How many recovery codes remain unused.
	 *
	 * @param int $user_id User id.
	 * @return int
	 */
	public static function recovery_codes_remaining( int $user_id ): int {
		$codes = get_user_meta( $user_id, self::META_RECOVERY, true );

		return is_array( $codes ) ? count( $codes ) : 0;
	}

	/**
	 * A recovery code: 12 CSPRNG characters from an unambiguous alphabet, dash-grouped.
	 *
	 * @return string
	 * @throws \Exception When the platform CSPRNG is unavailable.
	 */
	private static function random_recovery_code(): string {
		// No 0/O/1/I/L — these get transcribed wrongly off a printout under stress.
		$alphabet = '23456789ABCDEFGHJKMNPQRSTUVWXYZ';
		$max      = strlen( $alphabet ) - 1;
		$out      = '';

		for ( $i = 0; $i < 12; $i++ ) {
			$out .= $alphabet[ random_int( 0, $max ) ];
		}

		return implode( '-', str_split( $out, 4 ) );
	}

	/*
	 * ---------------------------------------------------------------------
	 * Verification
	 * ---------------------------------------------------------------------
	 */

	/**
	 * Accept either a current TOTP code or an unused recovery code.
	 *
	 * @param int    $user_id User id.
	 * @param string $input   Submitted value.
	 * @return bool
	 */
	public static function check_second_factor( int $user_id, string $input ): bool {
		$input = trim( $input );

		if ( '' === $input ) {
			return false;
		}

		$secret = self::read_secret( $user_id, self::META_SECRET );

		if ( '' !== $secret ) {
			$last    = (int) get_user_meta( $user_id, self::META_LAST_COUNTER, true );
			$counter = Totp::verify( $secret, $input, Clock::now(), 1, $last );

			if ( null !== $counter ) {
				// Burn the step so the same code cannot be replayed inside its window.
				update_user_meta( $user_id, self::META_LAST_COUNTER, (string) $counter );

				return true;
			}
		}

		return self::consume_recovery_code( $user_id, $input );
	}

	/**
	 * Check a recovery code and remove it on success.
	 *
	 * @param int    $user_id User id.
	 * @param string $input   Submitted value.
	 * @return bool
	 */
	private static function consume_recovery_code( int $user_id, string $input ): bool {
		$codes = get_user_meta( $user_id, self::META_RECOVERY, true );

		if ( ! is_array( $codes ) || array() === $codes ) {
			return false;
		}

		$candidate = strtoupper( preg_replace( '/[^0-9A-Za-z-]/', '', $input ) ?? '' );

		foreach ( $codes as $index => $hash ) {
			if ( ! is_string( $hash ) || ! wp_check_password( $candidate, $hash ) ) {
				continue;
			}

			unset( $codes[ $index ] );
			update_user_meta( $user_id, self::META_RECOVERY, array_values( $codes ) );

			Audit_Log::record(
				'totp.recovery_code_used',
				'user:' . $user_id,
				array(
					'actor_user_id' => $user_id,
					'context'       => array( 'remaining' => count( $codes ) ),
				)
			);

			return true;
		}

		return false;
	}

	/*
	 * ---------------------------------------------------------------------
	 * Login integration
	 * ---------------------------------------------------------------------
	 */

	/**
	 * Demand a second factor on interactive sign-in.
	 *
	 * @param null|WP_User|WP_Error $user     Result so far.
	 * @param string                $username Submitted username (unused).
	 * @param string                $password Submitted password (unused; never logged).
	 * @return null|WP_User|WP_Error
	 */
	public function require_totp( $user, $username = '', $password = '' ) {
		unset( $username, $password );

		if ( ! $user instanceof WP_User ) {
			return $user;
		}

		if ( ! self::is_interactive_login() ) {
			return $user;
		}

		if ( ! user_can( $user, Guard::CAPABILITY ) || ! self::user_has_totp( (int) $user->ID ) ) {
			return $user;
		}

		// phpcs:disable WordPress.Security.NonceVerification.Missing -- this is the login form.
		// WordPress does not nonce it, and could not: the request is unauthenticated, so there
		// is no session to bind a nonce to. The credential check *is* the authentication.
		$code = isset( $_POST['kwistech_secure_totp'] ) && is_scalar( $_POST['kwistech_secure_totp'] )
			? sanitize_text_field( (string) wp_unslash( $_POST['kwistech_secure_totp'] ) )
			: '';
		// phpcs:enable WordPress.Security.NonceVerification.Missing

		if ( '' === $code ) {
			return new WP_Error(
				'kwistech_secure_totp_required',
				esc_html__( 'Enter the six-digit code from your authenticator app, or one recovery code.', 'kwistech-secure' )
			);
		}

		if ( ! self::check_second_factor( (int) $user->ID, $code ) ) {
			// Feed the lockout counter so codes cannot be brute-forced faster than
			// passwords can.
			// phpcs:ignore WordPress.NamingConventions.PrefixAllGlobals.NonPrefixedHooknameFound -- firing core's hook on purpose; a prefixed one would be invisible to the lockout counter and to every other plugin watching for failed logins.
			do_action( 'wp_login_failed', $user->user_login, new WP_Error( 'kwistech_secure_totp_invalid', 'invalid second factor' ) );

			Audit_Log::record( 'totp.failed', 'user:' . $user->ID, array( 'actor_user_id' => (int) $user->ID ) );

			return new WP_Error(
				'kwistech_secure_totp_invalid',
				esc_html__( 'That authentication code was not correct.', 'kwistech-secure' )
			);
		}

		return $user;
	}

	/**
	 * Is this a human filling in the login form, rather than a token-based API call?
	 *
	 * Application-password and other header-based authentication has nowhere to put a code,
	 * so enforcing there would only break integrations.
	 *
	 * @return bool
	 */
	private static function is_interactive_login(): bool {
		if ( '' !== Request::server( 'PHP_AUTH_PW' ) || '' !== Request::server( 'HTTP_AUTHORIZATION' ) ) {
			return false;
		}

		if ( defined( 'XMLRPC_REQUEST' ) && XMLRPC_REQUEST ) {
			return false;
		}

		// phpcs:ignore WordPress.Security.NonceVerification.Missing -- presence check only.
		return isset( $_POST['pwd'] );
	}

	/**
	 * Add the code field to wp-login.php.
	 *
	 * Labelled and described for screen readers; `autocomplete="one-time-code"` lets phones
	 * offer the code (WCAG 2.2 AA, SSDLC §17.1).
	 *
	 * @return void
	 */
	public function render_login_field(): void {
		?>
		<p>
			<label for="kwistech_secure_totp"><?php esc_html_e( 'Authentication code', 'kwistech-secure' ); ?></label>
			<input type="text"
				name="kwistech_secure_totp"
				id="kwistech_secure_totp"
				class="input"
				value=""
				size="20"
				inputmode="numeric"
				autocomplete="one-time-code"
				aria-describedby="kwistech-secure-totp-hint" />
			<span id="kwistech-secure-totp-hint" class="description">
				<?php esc_html_e( 'Only needed if you have set up an authenticator app. A recovery code also works.', 'kwistech-secure' ); ?>
			</span>
		</p>
		<?php
	}

	/*
	 * ---------------------------------------------------------------------
	 * Secret storage
	 * ---------------------------------------------------------------------
	 */

	/**
	 * Store a TOTP secret encrypted at rest, using the shared secret envelope.
	 *
	 * @param int    $user_id User id.
	 * @param string $meta    Meta key.
	 * @param string $secret  Base32 secret.
	 * @return void
	 */
	private static function write_secret( int $user_id, string $meta, string $secret ): void {
		$envelope = Secrets::encrypt( $secret );

		// If no crypto backend exists the secret is stored as-is rather than lost; the
		// settings screen warns about this, and it is still no worse than every other
		// TOTP plugin that stores the secret in plaintext user meta.
		update_user_meta( $user_id, $meta, null === $envelope ? $secret : $envelope );
	}

	/**
	 * Read a TOTP secret, decrypting when it is an envelope.
	 *
	 * @param int    $user_id User id.
	 * @param string $meta    Meta key.
	 * @return string Empty string when absent or undecryptable.
	 */
	private static function read_secret( int $user_id, string $meta ): string {
		$stored = get_user_meta( $user_id, $meta, true );

		if ( ! is_string( $stored ) || '' === $stored ) {
			return '';
		}

		if ( 0 === strpos( $stored, 'v1.' ) ) {
			$plain = Secrets::decrypt( $stored );

			return null === $plain ? '' : $plain;
		}

		return $stored;
	}

	/*
	 * ---------------------------------------------------------------------
	 * Reporting
	 * ---------------------------------------------------------------------
	 */

	/**
	 * {@inheritDoc}
	 */
	public function status(): array {
		$detected  = self::detect_mfa_plugins();
		$enrolment = self::admin_enrolment();

		if ( array() !== $detected['definite'] ) {
			return $this->result(
				self::PASS,
				sprintf(
					/* translators: %s: comma-separated plugin names */
					__( 'A dedicated MFA plugin is active: %s.', 'kwistech-secure' ),
					implode( ', ', $detected['definite'] )
				)
			);
		}

		if ( Options::bool( 'totp_enabled' ) && $enrolment['enrolled'] > 0 ) {
			$state = $enrolment['enrolled'] >= $enrolment['admins'] ? self::PASS : self::FAIL;

			return $this->result(
				$state,
				sprintf(
					/* translators: 1: enrolled admin count, 2: total admin count */
					__( 'Built-in authenticator codes are on. %1$d of %2$d administrators have enrolled.', 'kwistech-secure' ),
					$enrolment['enrolled'],
					$enrolment['admins']
				)
			);
		}

		if ( array() !== $detected['possible'] ) {
			return $this->result(
				self::UNKNOWN,
				sprintf(
					/* translators: %s: comma-separated plugin names */
					__( 'A security suite that can provide MFA is active (%s), but this plugin cannot confirm whether two-factor sign-in is actually switched on. Check it and record the answer as an exception if needed.', 'kwistech-secure' ),
					implode( ', ', $detected['possible'] )
				)
			);
		}

		return $this->result(
			self::FAIL,
			__( 'No two-factor authentication was detected for administrator sign-in.', 'kwistech-secure' )
		);
	}

	/**
	 * Should the nudge notice be shown to the current user?
	 *
	 * @return bool
	 */
	public static function should_nudge(): bool {
		if ( ! Options::bool( 'mfa_nudge_enabled' ) || ! Guard::can_manage() ) {
			return false;
		}

		$user_id = get_current_user_id();
		$until   = (int) get_user_meta( $user_id, self::META_NUDGE_UNTIL, true );

		if ( $until > Clock::now() ) {
			return false;
		}

		$detected = self::detect_mfa_plugins();

		if ( array() !== $detected['definite'] ) {
			return false;
		}

		return ! self::user_has_totp( $user_id );
	}

	/**
	 * Snooze the nudge for 30 days for the current user.
	 *
	 * @return void
	 */
	public static function snooze_nudge(): void {
		update_user_meta( get_current_user_id(), self::META_NUDGE_UNTIL, (string) ( Clock::now() + ( 30 * DAY_IN_SECONDS ) ) );
		Audit_Log::record( 'mfa.nudge_snoozed' );
	}
}
