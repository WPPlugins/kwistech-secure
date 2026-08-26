<?php
/**
 * Control 12 — enforce a password policy server-side.
 *
 * WordPress ships a password strength meter, and it is advisory only. It runs in JavaScript,
 * it colours a bar, and next to it is a checkbox reading "Confirm use of weak password" that
 * lets anyone proceed regardless. Nothing on the server ever refuses a password. An operator
 * answering an insurance questionnaire honestly has to say they enforce no policy at all.
 *
 * This control refuses weak passwords at the two points where a password is actually set:
 * the profile screen (including Add New User) and the reset-password form. Both are checked,
 * because checking only one means the other is the way round it.
 *
 * **What it cannot do.** Existing passwords are not assessed, and cannot be — WordPress
 * stores a one-way hash, so there is nothing to measure. The policy applies from the next
 * time each password is set. `status()` says so rather than implying the whole site is
 * covered the moment the box is ticked.
 *
 * **What it deliberately does not do.** No composition rules — no "must contain a number and
 * a symbol". Those demonstrably push people towards `Password1!` and have been out of NIST
 * SP 800-63B since 2017, which recommends length plus a blocklist instead. No breached-
 * password list either: a useful one is tens of megabytes, this plugin ships no data files
 * and makes no outbound request, and a token list of a few hundred entries would be security
 * theatre. Length, and refusing the three strings an attacker guesses first on this specific
 * site, is what can be done honestly offline.
 *
 * @package Kwistech\Secure
 */

declare( strict_types = 1 );

namespace Kwistech\Secure\Hardening;

use Kwistech\Secure\Options;
use WP_Error;
use WP_User;

defined( 'ABSPATH' ) || exit;

/**
 * Password policy switch.
 */
final class Password_Policy extends Control {

	/**
	 * Shortest a site-specific term must be before it is worth blocking.
	 *
	 * Below this the term appears inside ordinary words by coincidence — a site called "Ace"
	 * would reject "peaceful" — and the rule stops being about guessability.
	 */
	private const MIN_TERM_LENGTH = 4;

	/**
	 * {@inheritDoc}
	 */
	public function id(): string {
		return 'password_policy';
	}

	/**
	 * {@inheritDoc}
	 */
	public function label(): string {
		return __( 'Enforce a minimum password strength', 'kwistech-secure' );
	}

	/**
	 * {@inheritDoc}
	 */
	public function description(): string {
		return __( 'Refuses passwords that are too short, or that contain the username or the site name, when a password is set or reset. WordPress only warns; this declines. Existing passwords are stored as hashes and cannot be checked.', 'kwistech-secure' );
	}

	/**
	 * {@inheritDoc}
	 */
	public function is_enabled(): bool {
		return Options::bool( 'password_policy_enabled' );
	}

	/**
	 * The configured minimum length.
	 *
	 * @return int
	 */
	public static function min_length(): int {
		return Options::int( 'password_min_length' );
	}

	/**
	 * {@inheritDoc}
	 */
	public function register(): void {
		if ( ! $this->is_enabled() ) {
			return;
		}

		add_action( 'user_profile_update_errors', array( $this, 'check_profile' ), 10, 3 );
		add_action( 'validate_password_reset', array( $this, 'check_reset' ), 10, 2 );
	}

	/**
	 * Profile screen and Add New User.
	 *
	 * @param WP_Error $errors Collected errors, added to in place.
	 * @param bool     $update Whether this is an existing user.
	 * @param object   $user   The user being saved. On Add New User most fields are unset.
	 * @return void
	 */
	public function check_profile( $errors, $update, $user ): void {
		unset( $update );

		if ( ! $errors instanceof WP_Error ) {
			return;
		}

		$password = self::submitted_password();

		// An empty pass1 on the profile screen means "leave the password alone", which is the
		// normal case for every other kind of profile edit.
		if ( '' === $password ) {
			return;
		}

		$problem = self::problem_with( $password, (string) ( $user->user_login ?? '' ) );

		if ( '' !== $problem ) {
			$errors->add( 'kwistech_secure_weak_password', $problem );
		}
	}

	/**
	 * The reset-password form.
	 *
	 * @param WP_Error         $errors Collected errors, added to in place.
	 * @param WP_User|WP_Error $user   The user resetting, or an error from earlier validation.
	 * @return void
	 */
	public function check_reset( $errors, $user ): void {
		if ( ! $errors instanceof WP_Error ) {
			return;
		}

		$password = self::submitted_password();

		if ( '' === $password ) {
			return;
		}

		$login = $user instanceof WP_User ? (string) $user->user_login : '';

		$problem = self::problem_with( $password, $login );

		if ( '' !== $problem ) {
			$errors->add( 'kwistech_secure_weak_password', $problem );
		}
	}

	/**
	 * The password being submitted, unmodified.
	 *
	 * Deliberately not sanitised. A password is an opaque byte string, and `sanitize_text_field()`
	 * would strip characters that are legitimately part of it — so the value checked here
	 * would not be the value WordPress goes on to hash, and a password could pass this check
	 * and be stored as something else. Core reads `pass1` raw for exactly this reason. The
	 * value is never echoed, never stored, and never used in a query.
	 *
	 * @return string
	 */
	private static function submitted_password(): string {
		// phpcs:disable WordPress.Security.NonceVerification.Missing -- this runs inside
		// WordPress's own password-save handlers, which have already verified their nonce and
		// the user's capability. Re-checking here would mean guessing which of several forms
		// submitted the request.
		if ( ! isset( $_POST['pass1'] ) || ! is_scalar( $_POST['pass1'] ) ) {
			return '';
		}

		// phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- see the docblock: sanitising a password would change what is being validated.
		return (string) wp_unslash( $_POST['pass1'] );
		// phpcs:enable WordPress.Security.NonceVerification.Missing
	}

	/**
	 * Why this password is unacceptable, or an empty string if it is fine.
	 *
	 * @param string $password Candidate password.
	 * @param string $login    The account's username, when known.
	 * @return string Operator-facing message, already translated.
	 */
	public static function problem_with( string $password, string $login = '' ): string {
		$minimum = self::min_length();

		// Multibyte-aware: a 12-character passphrase in a non-Latin script is 12 characters,
		// not 30-odd bytes, and strlen() would wave it through while rejecting the Latin
		// equivalent. mb_strlen is not guaranteed present, hence the fallback.
		$length = function_exists( 'mb_strlen' ) ? mb_strlen( $password, 'UTF-8' ) : strlen( $password );

		if ( $length < $minimum ) {
			return sprintf(
				/* translators: %d: minimum number of characters */
				_n(
					'<strong>Error</strong>: That password is too short. It must be at least %d character long.',
					'<strong>Error</strong>: That password is too short. It must be at least %d characters long.',
					$minimum,
					'kwistech-secure'
				),
				$minimum
			);
		}

		// Compared with separators and case removed from both sides. A site called "Test
		// Site" gets guessed as "testsite2026" or "Test-Site!", and a rule that only
		// catches the literal string with its space intact catches none of those.
		$haystack = self::normalise( $password );
		$username = self::normalise( $login );

		if ( strlen( $username ) >= self::MIN_TERM_LENGTH && false !== strpos( $haystack, $username ) ) {
			return __( '<strong>Error</strong>: That password contains your username, which is the first thing an attacker tries. Choose something that does not.', 'kwistech-secure' );
		}

		foreach ( self::site_terms() as $term ) {
			if ( false !== strpos( $haystack, $term ) ) {
				return __( '<strong>Error</strong>: That password contains this site\'s name or address, which is the second thing an attacker tries. Choose something that does not.', 'kwistech-secure' );
			}
		}

		return '';
	}

	/**
	 * Lowercase a string down to its letters and digits.
	 *
	 * Applied to both sides of every substring comparison, so that spaces, hyphens, case
	 * and punctuation cannot be used to smuggle a guessable word past the check.
	 *
	 * @param string $value Raw value.
	 * @return string
	 */
	private static function normalise( string $value ): string {
		return (string) preg_replace( '/[^a-z0-9]/', '', strtolower( $value ) );
	}

	/**
	 * Normalised site-specific words worth refusing.
	 *
	 * The site title and the registrable label of the domain. A password built out of the
	 * thing being protected is guessable by anyone who has read the address bar.
	 *
	 * @return array<int,string>
	 */
	private static function site_terms(): array {
		$terms = array();

		$title = self::normalise( (string) get_bloginfo( 'name' ) );

		if ( strlen( $title ) >= self::MIN_TERM_LENGTH ) {
			$terms[] = $title;
		}

		$host = strtolower( (string) wp_parse_url( (string) home_url(), PHP_URL_HOST ) );
		$host = (string) preg_replace( '/^www\./', '', $host );

		// Only the first label: "example" from "example.co.uk". Matching the whole host
		// would miss the common case, which is the bare brand word with a year after it.
		$label = self::normalise( (string) strtok( $host, '.' ) );

		if ( strlen( $label ) >= self::MIN_TERM_LENGTH ) {
			$terms[] = $label;
		}

		return array_values( array_unique( array_filter( $terms ) ) );
	}

	/**
	 * {@inheritDoc}
	 */
	public function status(): array {
		$minimum = self::min_length();

		if ( ! $this->is_enabled() ) {
			return $this->result(
				self::FAIL,
				__( 'No password policy is enforced. WordPress shows a strength meter and a "confirm use of weak password" checkbox, so any password at all can be set.', 'kwistech-secure' )
			);
		}

		// 12 is the point below which an offline crack of a stolen hash is cheap. Saying so
		// beats a green tick over a policy that permits six characters.
		if ( $minimum < 12 ) {
			return $this->result(
				self::UNKNOWN,
				sprintf(
					/* translators: %d: configured minimum length */
					__( 'Enforced, but the minimum is only %d characters. Twelve is the usual floor; below that, a stolen password hash is cheap to crack offline whatever else the policy says.', 'kwistech-secure' ),
					$minimum
				)
			);
		}

		return $this->result(
			self::PASS,
			sprintf(
				/* translators: %d: configured minimum length */
				__( 'Passwords set from now on must be at least %d characters and must not contain the username or the site name. Passwords already in use are stored as hashes and cannot be assessed.', 'kwistech-secure' ),
				$minimum
			)
		);
	}
}
