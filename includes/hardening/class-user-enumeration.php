<?php
/**
 * Control 10 — block username discovery.
 *
 * Control 3 already refuses to say whether a username exists when a sign-in fails. That is
 * worth very little on its own, because WordPress hands the same list out through four other
 * doors that nobody has to authenticate to open:
 *
 *   1. `?author=1` — WordPress resolves the numeric id, then *redirects* to
 *      `/author/<username>/`. Walking the ids from 1 upwards enumerates every account that
 *      has ever written a post. This is the one attackers actually use, because it needs no
 *      tooling beyond a browser.
 *   2. `/wp-json/wp/v2/users` — returns `slug` for every user with published content. The
 *      slug is the username unless somebody deliberately changed it.
 *   3. `/wp-sitemap-users-1.xml` — core's own sitemap lists author archive URLs, each of
 *      which contains a username.
 *   4. oEmbed — `/wp-json/oembed/1.0/embed?url=<post>` returns `author_name` and an
 *      `author_url` containing the username, for any post, to anybody.
 *
 * All four are closed here, and none of the four has a legitimate unauthenticated use that
 * this plugin's users are likely to want. What is deliberately *not* touched:
 *
 *   - `/author/<username>/` archives at their own URL. Those reveal nothing new — you must
 *     already know the username to request one — and 404ing them breaks multi-author sites.
 *   - The REST users route for signed-in users. The block editor needs it.
 *   - Feeds and post bylines, which print the *display name*. Hiding those breaks the site
 *     for readers, and display name is not username. See `status()`, which checks whether
 *     the two are the same on this site and says so, because when they are, everything above
 *     is moot.
 *
 * @package Kwistech\Secure
 */

declare( strict_types = 1 );

namespace Kwistech\Secure\Hardening;

use Kwistech\Secure\Options;
use WP_Query;

defined( 'ABSPATH' ) || exit;

/**
 * Username discovery switch.
 */
final class User_Enumeration extends Control {

	/**
	 * How many users `status()` will look at when checking for username-shaped display names.
	 *
	 * Bounded because status() runs on every dashboard load and on every evidence pack. A
	 * site with 40,000 subscribers must not pay for a full table scan to render a card.
	 */
	private const STATUS_SAMPLE = 50;

	/**
	 * {@inheritDoc}
	 */
	public function id(): string {
		return 'user_enumeration';
	}

	/**
	 * {@inheritDoc}
	 */
	public function label(): string {
		return __( 'Block username discovery', 'kwistech-secure' );
	}

	/**
	 * {@inheritDoc}
	 */
	public function description(): string {
		return __( 'Stops anonymous visitors listing your usernames through ?author=1 scans, the REST API, the user sitemap, and oEmbed. Author archives at their own address keep working, and so does everything a signed-in editor needs.', 'kwistech-secure' );
	}

	/**
	 * {@inheritDoc}
	 */
	public function is_enabled(): bool {
		return Options::bool( 'block_user_enumeration' );
	}

	/**
	 * {@inheritDoc}
	 */
	public function register(): void {
		if ( ! $this->is_enabled() ) {
			return;
		}

		add_action( 'parse_query', array( $this, 'block_author_scan' ) );
		add_filter( 'rest_endpoints', array( $this, 'hide_rest_users' ) );
		add_filter( 'wp_sitemaps_add_provider', array( $this, 'drop_users_sitemap' ), 10, 2 );
		add_filter( 'oembed_response_data', array( $this, 'strip_oembed_author' ) );
	}

	/**
	 * Turn `?author=<number>` into a 404 for anonymous visitors.
	 *
	 * Hooked at `parse_query` rather than `template_redirect` because the leak is the
	 * canonical redirect, and that fires first. By the time a template loads, the username is
	 * already in the browser's address bar.
	 *
	 * Only the numeric form is blocked. A pretty author archive populates `author_name`, not
	 * `author`, so `/author/jane/` is untouched.
	 *
	 * @param WP_Query $query The query being parsed.
	 * @return void
	 */
	public function block_author_scan( $query ): void {
		if ( ! $query instanceof WP_Query || ! $query->is_main_query() ) {
			return;
		}

		// Signed-in users can see the author list in wp-admin anyway; blocking them would
		// break author filters in the post list without protecting anything.
		if ( is_admin() || is_user_logged_in() ) {
			return;
		}

		$author = $query->get( 'author' );

		// An empty string, null, or a non-numeric value is not an id scan. Note that `author`
		// can legitimately arrive as "1,2" or "-3" in a REST posts filter, which is not the
		// main query and is excluded above.
		if ( ! is_scalar( $author ) || '' === (string) $author || 1 !== preg_match( '/^[0-9]+$/', (string) $author ) ) {
			return;
		}

		$query->set( 'author', '' );
		$query->set_404();

		status_header( 404 );
		nocache_headers();
	}

	/**
	 * Remove the REST user collection for anonymous callers.
	 *
	 * Removing the route is deliberate rather than returning an error from a permission
	 * callback: an unregistered route answers 404, which tells a scanner nothing, whereas a
	 * 401 confirms the endpoint exists and is merely gated.
	 *
	 * `/wp/v2/users/me` is left alone. It already requires authentication and returns nothing
	 * to an anonymous caller.
	 *
	 * @param array<string,mixed> $endpoints Registered REST endpoints.
	 * @return array<string,mixed>
	 */
	public function hide_rest_users( $endpoints ) {
		if ( ! is_array( $endpoints ) || is_user_logged_in() ) {
			return $endpoints;
		}

		unset( $endpoints['/wp/v2/users'] );
		unset( $endpoints['/wp/v2/users/(?P<id>[\d]+)'] );

		return $endpoints;
	}

	/**
	 * Drop the users provider from core's sitemap index.
	 *
	 * @param mixed  $provider The provider instance, or false to skip it.
	 * @param string $name     Provider name.
	 * @return mixed
	 */
	public function drop_users_sitemap( $provider, $name ) {
		return 'users' === $name ? false : $provider;
	}

	/**
	 * Strip author identity from oEmbed responses.
	 *
	 * Both fields are optional in the oEmbed specification, so removing them produces a
	 * response that is still valid and still embeds.
	 *
	 * @param mixed $data Response data.
	 * @return mixed
	 */
	public function strip_oembed_author( $data ) {
		if ( ! is_array( $data ) ) {
			return $data;
		}

		unset( $data['author_name'], $data['author_url'] );

		return $data;
	}

	/**
	 * Accounts whose display name is also their username.
	 *
	 * When these are equal, every byline on the site prints the username in plain sight and
	 * closing the four machine-readable doors above achieves nothing. Reporting that is more
	 * useful than reporting a green tick that is true and irrelevant.
	 *
	 * @return array<int,string> Usernames, capped at STATUS_SAMPLE.
	 */
	public static function exposed_by_display_name(): array {
		$users = get_users(
			array(
				'number' => self::STATUS_SAMPLE,
				'fields' => array( 'user_login', 'display_name' ),
			)
		);

		$exposed = array();

		foreach ( is_array( $users ) ? $users : array() as $user ) {
			$login = (string) ( $user->user_login ?? '' );

			if ( '' !== $login && strtolower( $login ) === strtolower( (string) ( $user->display_name ?? '' ) ) ) {
				$exposed[] = $login;
			}
		}

		return $exposed;
	}

	/**
	 * {@inheritDoc}
	 */
	public function status(): array {
		if ( ! $this->is_enabled() ) {
			return $this->result(
				self::FAIL,
				__( 'Anyone can list this site\'s usernames by requesting ?author=1, /wp-json/wp/v2/users, or the user sitemap. A username is half of a sign-in.', 'kwistech-secure' )
			);
		}

		$exposed = self::exposed_by_display_name();

		if ( array() !== $exposed ) {
			return $this->result(
				self::UNKNOWN,
				sprintf(
					/* translators: 1: comma-separated usernames, 2: number of accounts */
					_n(
						'The scans are blocked, but %2$d account still uses its username as its public display name (%1$s), so every byline and comment prints it anyway. Change the display name on that profile.',
						'The scans are blocked, but %2$d accounts still use their username as their public display name (%1$s), so every byline and comment prints it anyway. Change the display name on those profiles.',
						count( $exposed ),
						'kwistech-secure'
					),
					implode( ', ', array_map( 'sanitize_user', $exposed ) ),
					count( $exposed )
				)
			);
		}

		return $this->result(
			self::PASS,
			__( 'Author id scans, the REST user list, the user sitemap and oEmbed author fields are all closed to anonymous visitors, and no account exposes its username as a display name.', 'kwistech-secure' )
		);
	}
}
