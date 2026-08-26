/**
 * Kwistech Secure — admin behaviour.
 *
 * Progressive enhancement only. Every form on every screen works with JavaScript disabled;
 * this file adds a confirmation step to the two changes that can lock an administrator out
 * of their own site, and nothing else.
 *
 * No third-party libraries, no network requests, no analytics.
 */

( function () {
	'use strict';

	/**
	 * Ask before an action that could cost the operator access.
	 *
	 * @param {HTMLFormElement} form    Form to guard.
	 * @param {string}          message Confirmation text.
	 */
	function confirmBeforeSubmit( form, message ) {
		form.addEventListener( 'submit', function ( event ) {
			if ( ! window.confirm( message ) ) {
				event.preventDefault();
			}
		} );
	}

	document.addEventListener( 'DOMContentLoaded', function () {
		var forms = document.querySelectorAll( '.kwistech-secure-wrap form' );

		Array.prototype.forEach.call( forms, function ( form ) {
			var action = form.querySelector( 'input[name="action"]' );

			if ( ! action ) {
				return;
			}

			if ( 'kwistech_secure_test_login_slug' === action.value ) {
				var enabled = form.querySelector( 'input[name="login_slug_enabled"]' );

				confirmBeforeSubmit( form, ( enabled && enabled.checked )
					? 'This changes the address you sign in at. Open the new address in a private window and confirm it works BEFORE signing out. Continue?'
					: 'This puts the sign-in page back at /wp-login.php. Continue?' );
			}

			if ( 'kwistech_secure_totp_disable' === action.value ) {
				confirmBeforeSubmit( form, 'This removes two-factor authentication from your account. Continue?' );
			}
		} );

		// Trim whitespace pasted around a one-time code so a stray space is not a failure.
		var codeFields = document.querySelectorAll( 'input[name="code"], input[name="kwistech_secure_totp"]' );

		Array.prototype.forEach.call( codeFields, function ( field ) {
			field.addEventListener( 'blur', function () {
				field.value = field.value.trim();
			} );
		} );
	} );
}() );
