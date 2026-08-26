<?php
/**
 * Base class for a hardening control.
 *
 * Every control answers the same three questions, which is what lets the dashboard, the
 * evidence pack, and the tests all treat them uniformly instead of special-casing nine
 * things nine times:
 *
 *   - Am I switched on?          is_enabled()
 *   - What do I hook?            register()
 *   - What is my current state?  status()
 *
 * `status()` is deliberately allowed to disagree with `is_enabled()`. A control can be
 * switched on and still report `fail` — for example "force SSL for admin" is enabled but the
 * site is not on HTTPS. Reporting that honestly is the whole point of the evidence pack;
 * an enabled checkbox is not evidence that a control is working.
 *
 * @package Kwistech\Secure
 */

declare( strict_types = 1 );

namespace Kwistech\Secure\Hardening;

defined( 'ABSPATH' ) || exit;

/**
 * Abstract hardening control.
 */
abstract class Control {

	public const PASS    = 'pass';
	public const FAIL    = 'fail';
	public const UNKNOWN = 'unknown';
	public const OFF     = 'off';

	/**
	 * Stable machine id, also the settings key prefix.
	 *
	 * @return string
	 */
	abstract public function id(): string;

	/**
	 * Operator-facing name.
	 *
	 * @return string
	 */
	abstract public function label(): string;

	/**
	 * One-sentence explanation shown next to the toggle.
	 *
	 * @return string
	 */
	abstract public function description(): string;

	/**
	 * Is the operator asking for this control?
	 *
	 * @return bool
	 */
	abstract public function is_enabled(): bool;

	/**
	 * Attach WordPress hooks. Called on every request; must be cheap and must no-op when
	 * the control is disabled.
	 *
	 * @return void
	 */
	abstract public function register(): void;

	/**
	 * Current observed state.
	 *
	 * @return array{state:string,detail:string}
	 */
	abstract public function status(): array;

	/**
	 * Convenience result builder.
	 *
	 * @param string $state  One of the PASS/FAIL/UNKNOWN/OFF constants.
	 * @param string $detail Short human-readable explanation.
	 * @return array{state:string,detail:string}
	 */
	final protected function result( string $state, string $detail ): array {
		return array(
			'state'  => $state,
			'detail' => $detail,
		);
	}
}
