/**
 * Kwistech Secure — admin behaviour.
 *
 * Progressive enhancement only. Every form on every screen works with JavaScript disabled;
 * this file adds a confirmation step to the two changes that can lock an administrator out
 * of their own site, and prints the site report. That button and the two
 * name fields stay hidden without JavaScript; the browser's own print command still works.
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

		var printButton = document.querySelector( '[data-kwistech-secure-print]' );

		if ( printButton ) {
			Array.prototype.forEach.call( document.querySelectorAll( '[data-kwistech-secure-needs-js]' ), function ( element ) {
				element.hidden = false;
			} );
			printButton.addEventListener( 'click', function () {
				window.print();
			} );
		}

		// Names typed for the report are copied as text, never as HTML, and kept nowhere.
		Array.prototype.forEach.call( document.querySelectorAll( '[data-kwistech-secure-report]' ), function ( field ) {
			var row = document.querySelector( '[data-kwistech-secure-report-row="' + field.getAttribute( 'data-kwistech-secure-report' ) + '"]' );

			function copy() {
				var value = field.value.trim();

				row.querySelector( 'dd' ).textContent = value;
				row.hidden = '' === value;
			}

			field.addEventListener( 'input', copy );
			copy(); // A browser may refill the field after a reload.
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
