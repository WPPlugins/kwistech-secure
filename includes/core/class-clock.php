<?php
/**
 * Time.
 *
 * The evidence pack is timestamped in America/Edmonton regardless of the site's own
 * timezone setting, because the pack is a Kwistech-issued document and a broker reading it
 * needs one unambiguous, stated zone. Storage is always UTC.
 *
 * The whole plugin reads "now" through this class so tests can freeze it (PI1.3 timeliness
 * assertions need a deterministic clock).
 *
 * @package Kwistech\Secure
 */

declare( strict_types = 1 );

namespace Kwistech\Secure;

use DateTimeImmutable;
use DateTimeZone;

defined( 'ABSPATH' ) || exit;

/**
 * Deterministic, injectable clock.
 */
final class Clock {

	public const PACK_TIMEZONE = 'America/Edmonton';

	/**
	 * Frozen timestamp for tests; null means "use the real clock".
	 *
	 * @var int|null
	 */
	private static $frozen = null;

	/**
	 * Current Unix timestamp.
	 *
	 * @return int
	 */
	public static function now(): int {
		return null !== self::$frozen ? self::$frozen : time();
	}

	/**
	 * Current moment as an immutable UTC DateTime.
	 *
	 * @return DateTimeImmutable
	 */
	public static function utc(): DateTimeImmutable {
		return ( new DateTimeImmutable( '@' . self::now() ) )->setTimezone( new DateTimeZone( 'UTC' ) );
	}

	/**
	 * Current moment in the pack's reporting timezone.
	 *
	 * @return DateTimeImmutable
	 */
	public static function pack_time(): DateTimeImmutable {
		return self::utc()->setTimezone( new DateTimeZone( self::PACK_TIMEZONE ) );
	}

	/**
	 * SQL DATETIME string in UTC, for database columns.
	 *
	 * Named `sql_utc` rather than the more obvious `mysql_utc` for one specific reason:
	 * PHPCompatibility's RemovedExtensions sniff matches on the `mysql_` prefix and cannot
	 * tell a static method call from the ext/mysql functions removed in PHP 7.0. The old name
	 * produced fifteen false-positive errors across the codebase and would have done so in
	 * every consumer's static analysis too, forever. A name is cheaper to change than a
	 * permanently suppressed sniff, and this one describes the format no less accurately.
	 *
	 * @param int|null $timestamp Optional explicit timestamp.
	 * @return string
	 */
	public static function sql_utc( ?int $timestamp = null ): string {
		$ts = null === $timestamp ? self::now() : $timestamp;

		return gmdate( 'Y-m-d H:i:s', $ts );
	}

	/**
	 * Today's date (YYYY-MM-DD) in the pack timezone — used in filenames and validation.
	 *
	 * @return string
	 */
	public static function today(): string {
		return self::pack_time()->format( 'Y-m-d' );
	}

	/**
	 * Human-readable pack timestamp, e.g. "2026-08-22 14:03:07 MDT (America/Edmonton)".
	 *
	 * @return string
	 */
	public static function pack_stamp(): string {
		$dt = self::pack_time();

		return sprintf( '%s %s (%s)', $dt->format( 'Y-m-d H:i:s' ), $dt->format( 'T' ), self::PACK_TIMEZONE );
	}

	/**
	 * The pack's next review date: now + 90 days, in the pack timezone.
	 *
	 * @return string YYYY-MM-DD
	 */
	public static function next_review_date(): string {
		return self::pack_time()->modify( '+90 days' )->format( 'Y-m-d' );
	}

	/**
	 * Whole days between a YYYY-MM-DD date and today; negative when the date is in the future.
	 *
	 * @param string $date Date in YYYY-MM-DD.
	 * @return int|null Null when the date cannot be parsed.
	 */
	public static function days_since( string $date ): ?int {
		if ( 1 !== preg_match( '/^\d{4}-\d{2}-\d{2}$/', $date ) ) {
			return null;
		}

		$then = DateTimeImmutable::createFromFormat( 'Y-m-d H:i:s', $date . ' 00:00:00', new DateTimeZone( self::PACK_TIMEZONE ) );

		if ( false === $then ) {
			return null;
		}

		$today = DateTimeImmutable::createFromFormat( 'Y-m-d H:i:s', self::today() . ' 00:00:00', new DateTimeZone( self::PACK_TIMEZONE ) );

		if ( false === $today ) {
			return null;
		}

		return (int) $then->diff( $today )->format( '%r%a' );
	}

	/**
	 * Freeze the clock. Tests only.
	 *
	 * @param int|null $timestamp Timestamp to freeze at, or null to unfreeze.
	 * @return void
	 */
	public static function freeze( ?int $timestamp ): void {
		self::$frozen = $timestamp;
	}
}
