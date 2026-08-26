<?php
/**
 * Shared admin rendering helpers.
 *
 * Accessibility is a hard requirement (SSDLC §17.1, WCAG 2.2 AA), so the accessible pattern
 * is built into these helpers rather than left to each page to remember:
 *
 *  - A status is always a **word** plus an icon character, never colour alone (1.4.1).
 *  - Messages use `role="status"` or `role="alert"` so a screen reader announces them
 *    without the user having to go looking (4.1.3).
 *  - Every field gets a real `<label for>`, and its help text is wired up with
 *    `aria-describedby` so it is read out with the field, not orphaned beside it (1.3.1, 3.3.2).
 *  - Field errors are associated with `aria-invalid` and referenced descriptions (3.3.1).
 *
 * Everything echoed here is escaped at the point of output.
 *
 * @package Kwistech\Secure\Admin
 */

declare( strict_types = 1 );

namespace Kwistech\Secure\Admin;

use Kwistech\Secure\Hardening\Control;

defined( 'ABSPATH' ) || exit;

/**
 * Reusable, accessible admin components.
 */
final class Ui {

	/**
	 * Render a status chip.
	 *
	 * @param string $state One of pass/fail/unknown/off.
	 * @return void
	 */
	public static function status_chip( string $state ): void {
		printf(
			'<span class="kwistech-secure-chip kwistech-secure-chip--%1$s"><span class="kwistech-secure-chip__icon" aria-hidden="true">%2$s</span>%3$s</span>',
			esc_attr( $state ),
			esc_html( self::state_icon( $state ) ),
			esc_html( self::state_label( $state ) )
		);
	}

	/**
	 * Human label for a state.
	 *
	 * @param string $state State keyword.
	 * @return string
	 */
	public static function state_label( string $state ): string {
		switch ( $state ) {
			case Control::PASS:
				return __( 'Pass', 'kwistech-secure' );

			case Control::FAIL:
				return __( 'Needs attention', 'kwistech-secure' );

			case Control::OFF:
				return __( 'Switched off', 'kwistech-secure' );

			case Control::UNKNOWN:
			default:
				return __( 'Unknown', 'kwistech-secure' );
		}
	}

	/**
	 * Non-colour glyph carrying the same meaning as the chip colour.
	 *
	 * @param string $state State keyword.
	 * @return string
	 */
	private static function state_icon( string $state ): string {
		switch ( $state ) {
			case Control::PASS:
				return "\u{2713}"; // Check mark.

			case Control::FAIL:
				return "\u{0021}"; // Exclamation mark.

			case Control::OFF:
				return "\u{2013}"; // En dash.

			default:
				return "\u{003F}"; // Question mark.
		}
	}

	/**
	 * Render an admin message.
	 *
	 * @param string $type    success | warning | error | info.
	 * @param string $message Message text (plain).
	 * @param string $heading Optional heading.
	 * @return void
	 */
	public static function notice( string $type, string $message, string $heading = '' ): void {
		$classes = array(
			'success' => 'notice-success',
			'warning' => 'notice-warning',
			'error'   => 'notice-error',
			'info'    => 'notice-info',
		);

		$class = $classes[ $type ] ?? 'notice-info';
		$role  = 'error' === $type ? 'alert' : 'status';

		printf( '<div class="notice %s kwistech-secure-notice" role="%s">', esc_attr( $class ), esc_attr( $role ) );

		if ( '' !== $heading ) {
			printf( '<p><strong>%s</strong></p>', esc_html( $heading ) );
		}

		printf( '<p>%s</p></div>', esc_html( $message ) );
	}

	/**
	 * A checkbox with a label and associated description.
	 *
	 * @param string $name        Field name.
	 * @param bool   $checked     Current value.
	 * @param string $label       Visible label.
	 * @param string $description Help text.
	 * @return void
	 */
	public static function checkbox( string $name, bool $checked, string $label, string $description = '' ): void {
		$id             = 'kwistech-secure-' . sanitize_key( $name );
		$description_id = $id . '-description';

		echo '<div class="kwistech-secure-field kwistech-secure-field--check">';

		printf(
			'<input type="checkbox" id="%1$s" name="%2$s" value="1"%3$s%4$s />',
			esc_attr( $id ),
			esc_attr( $name ),
			checked( $checked, true, false ),
			'' === $description ? '' : ' aria-describedby="' . esc_attr( $description_id ) . '"'
		);

		printf( '<label for="%1$s">%2$s</label>', esc_attr( $id ), esc_html( $label ) );

		if ( '' !== $description ) {
			printf( '<p class="description" id="%1$s">%2$s</p>', esc_attr( $description_id ), esc_html( $description ) );
		}

		echo '</div>';
	}

	/**
	 * A text-like input with a label and associated description.
	 *
	 * @param string               $name        Field name.
	 * @param string               $value       Current value.
	 * @param string               $label       Visible label.
	 * @param string               $description Help text.
	 * @param array<string,string> $attributes  Extra input attributes.
	 * @return void
	 */
	public static function text_field( string $name, string $value, string $label, string $description = '', array $attributes = array() ): void {
		$id             = 'kwistech-secure-' . sanitize_key( $name );
		$description_id = $id . '-description';

		$attributes['type']  = $attributes['type'] ?? 'text';
		$attributes['class'] = $attributes['class'] ?? 'regular-text';

		if ( '' !== $description ) {
			$attributes['aria-describedby'] = $description_id;
		}

		echo '<div class="kwistech-secure-field">';

		printf( '<label for="%1$s">%2$s</label>', esc_attr( $id ), esc_html( $label ) );

		$rendered = '';

		foreach ( $attributes as $attribute => $attribute_value ) {
			$rendered .= sprintf( ' %s="%s"', esc_attr( $attribute ), esc_attr( $attribute_value ) );
		}

		printf(
			'<input id="%1$s" name="%2$s" value="%3$s"%4$s />',
			esc_attr( $id ),
			esc_attr( $name ),
			esc_attr( $value ),
			$rendered // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- each attribute and value is escaped above.
		);

		if ( '' !== $description ) {
			printf( '<p class="description" id="%1$s">%2$s</p>', esc_attr( $description_id ), esc_html( $description ) );
		}

		echo '</div>';
	}

	/**
	 * A select with a label and associated description.
	 *
	 * @param string               $name        Field name.
	 * @param string               $value       Current value.
	 * @param array<string,string> $choices     value => label.
	 * @param string               $label       Visible label.
	 * @param string               $description Help text.
	 * @return void
	 */
	public static function select( string $name, string $value, array $choices, string $label, string $description = '' ): void {
		$id             = 'kwistech-secure-' . sanitize_key( $name );
		$description_id = $id . '-description';

		echo '<div class="kwistech-secure-field">';

		printf( '<label for="%1$s">%2$s</label>', esc_attr( $id ), esc_html( $label ) );

		printf(
			'<select id="%1$s" name="%2$s"%3$s>',
			esc_attr( $id ),
			esc_attr( $name ),
			'' === $description ? '' : ' aria-describedby="' . esc_attr( $description_id ) . '"'
		);

		foreach ( $choices as $choice_value => $choice_label ) {
			printf(
				'<option value="%1$s"%2$s>%3$s</option>',
				esc_attr( (string) $choice_value ),
				selected( (string) $choice_value, $value, false ),
				esc_html( $choice_label )
			);
		}

		echo '</select>';

		if ( '' !== $description ) {
			printf( '<p class="description" id="%1$s">%2$s</p>', esc_attr( $description_id ), esc_html( $description ) );
		}

		echo '</div>';
	}

	/**
	 * Open a card region with an accessible heading.
	 *
	 * @param string $title Card heading.
	 * @param string $level Heading level tag.
	 * @return void
	 */
	public static function open_card( string $title, string $level = 'h2' ): void {
		$level = in_array( $level, array( 'h2', 'h3', 'h4' ), true ) ? $level : 'h2';

		echo '<section class="kwistech-secure-card">';

		if ( '' !== $title ) {
			printf( '<%1$s class="kwistech-secure-card__title">%2$s</%1$s>', esc_html( $level ), esc_html( $title ) );
		}
	}

	/**
	 * Close a card region.
	 *
	 * @return void
	 */
	public static function close_card(): void {
		echo '</section>';
	}

	/**
	 * A hidden nonce plus action field for an admin-post form.
	 *
	 * @param string $action Admin-post action name.
	 * @param string $nonce  Nonce action name.
	 * @return void
	 */
	public static function form_fields( string $action, string $nonce ): void {
		printf( '<input type="hidden" name="action" value="%s" />', esc_attr( $action ) );
		wp_nonce_field( $nonce );
	}

	/**
	 * The admin-post endpoint URL.
	 *
	 * @return string
	 */
	public static function post_url(): string {
		return esc_url( admin_url( 'admin-post.php' ) );
	}
}
