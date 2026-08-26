<?php
/**
 * Structured, redacting logger.
 *
 * Two rules drive this class (SSDLC §3.8, §13, and the brief's hard do-nots):
 *
 *  1. Nothing sensitive is ever written. Values are passed through a redactor that masks
 *     anything shaped like a licence key, an application password, a bearer token, or a
 *     payment credential — belt and braces on top of never passing them in.
 *  2. Logging is off unless WP_DEBUG_LOG is on. A hardening plugin must not create a
 *     verbose log file on shared hosting that then becomes the disclosure vector.
 *
 * Security *events* go to Audit_Log (a durable table). This class is for diagnostics.
 *
 * @package Kwistech\Secure
 */

declare( strict_types = 1 );

namespace Kwistech\Secure;

defined( 'ABSPATH' ) || exit;

/**
 * Diagnostic logging with mandatory redaction.
 */
final class Logger {

	/**
	 * Patterns that must never reach a log file, matched case-sensitively where the
	 * upstream format is case-sensitive.
	 *
	 * The Stripe patterns are kept even though this plugin no longer holds a Stripe
	 * credential of any kind (ADR-0004). A redactor is cheap and the failure it prevents is
	 * not: an operator pasting a key into a field, or another plugin's value arriving in a
	 * context we log, would otherwise be written to disk in the clear. Removing a redaction
	 * rule only ever makes a log less safe.
	 *
	 * @var array<int,string>
	 */
	private const REDACT_PATTERNS = array(
		'/\b(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{4,}/',   // Stripe secret / restricted keys.
		'/\bpk_(?:live|test)_[A-Za-z0-9]{4,}/',          // Stripe publishable keys.
		'/\bwhsec_[A-Za-z0-9+\/=]{4,}/',                 // Stripe webhook signing secrets.
		'/\bBearer\s+[A-Za-z0-9._\-]{8,}/i',             // Authorization headers.
		'/\b[A-Za-z0-9]{4}(?:\s[A-Za-z0-9]{4}){5}\b/',   // WordPress application passwords.
		'/\bKWISTECH_SECURE1-[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}/', // Licence keys.
	);

	/**
	 * Log an informational line.
	 *
	 * @param string              $message Short message.
	 * @param array<string,mixed> $context Structured context; redacted before output.
	 * @return void
	 */
	public static function info( string $message, array $context = array() ): void {
		self::write( 'INFO', $message, $context );
	}

	/**
	 * Log a warning.
	 *
	 * @param string              $message Short message.
	 * @param array<string,mixed> $context Structured context; redacted before output.
	 * @return void
	 */
	public static function warning( string $message, array $context = array() ): void {
		self::write( 'WARNING', $message, $context );
	}

	/**
	 * Log an error.
	 *
	 * @param string              $message Short message.
	 * @param array<string,mixed> $context Structured context; redacted before output.
	 * @return void
	 */
	public static function error( string $message, array $context = array() ): void {
		self::write( 'ERROR', $message, $context );
	}

	/**
	 * Emit one structured line, if debug logging is enabled.
	 *
	 * @param string              $level   Severity label.
	 * @param string              $message Short message.
	 * @param array<string,mixed> $context Structured context.
	 * @return void
	 */
	private static function write( string $level, string $message, array $context ): void {
		if ( ! defined( 'WP_DEBUG_LOG' ) || ! WP_DEBUG_LOG ) {
			return;
		}

		$line = array(
			'ts'      => Clock::sql_utc(),
			'level'   => $level,
			'plugin'  => 'kwistech-secure',
			'version' => VERSION,
			'message' => self::redact( $message ),
			'context' => self::redact_array( $context ),
		);

		// phpcs:ignore WordPress.PHP.DevelopmentFunctions.error_log_error_log -- gated on WP_DEBUG_LOG by design.
		error_log( (string) wp_json_encode( $line ) );
	}

	/**
	 * Mask secret-shaped substrings.
	 *
	 * @param string $value Text to scrub.
	 * @return string
	 */
	public static function redact( string $value ): string {
		foreach ( self::REDACT_PATTERNS as $pattern ) {
			$value = (string) preg_replace( $pattern, '[redacted]', $value );
		}

		return $value;
	}

	/**
	 * Recursively redact an array, masking by key name as well as by value shape.
	 *
	 * @param array<mixed> $context Structured context.
	 * @param int          $depth   Current recursion depth.
	 * @return array<mixed>
	 */
	public static function redact_array( array $context, int $depth = 0 ): array {
		if ( $depth > 6 ) {
			return array( '_truncated' => true );
		}

		// Substring matches, so 'licence_key' and 'download_token' are already covered. Do NOT
		// add a bare 'licence': it would also swallow `licence_expires`, which is not a secret
		// and is exactly the kind of fact the audit log exists to retain. A licence value that
		// reaches a non-obvious key is caught by the KWISTECH_SECURE1- pattern in redact() instead.
		$sensitive_keys = array( 'secret', 'key', 'token', 'password', 'signature', 'authorization', 'payload', 'body', 'pass' );
		$out            = array();

		foreach ( $context as $key => $value ) {
			$key_lc = is_string( $key ) ? strtolower( $key ) : (string) $key;

			$is_sensitive = false;
			foreach ( $sensitive_keys as $needle ) {
				if ( false !== strpos( $key_lc, $needle ) ) {
					$is_sensitive = true;
					break;
				}
			}

			if ( $is_sensitive ) {
				$out[ $key ] = '[redacted]';
				continue;
			}

			if ( is_array( $value ) ) {
				$out[ $key ] = self::redact_array( $value, $depth + 1 );
				continue;
			}

			if ( is_string( $value ) ) {
				$out[ $key ] = self::redact( $value );
				continue;
			}

			$out[ $key ] = is_scalar( $value ) || null === $value ? $value : '[object]';
		}

		return $out;
	}
}
