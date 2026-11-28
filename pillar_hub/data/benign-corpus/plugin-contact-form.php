<?php
/**
 * Plugin Name: Contoso Contact Form
 * Description: Minimal contact form with admin-ajax submission.
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

add_action( 'wp_ajax_contoso_contact', 'contoso_handle_contact' );
add_action( 'wp_ajax_nopriv_contoso_contact', 'contoso_handle_contact' );

/**
 * Handle the submitted contact form.
 */
function contoso_handle_contact() {
	check_ajax_referer( 'contoso_contact_nonce', 'nonce' );

	$name    = isset( $_POST['name'] ) ? sanitize_text_field( wp_unslash( $_POST['name'] ) ) : '';
	$email   = isset( $_POST['email'] ) ? sanitize_email( wp_unslash( $_POST['email'] ) ) : '';
	$message = isset( $_POST['message'] ) ? sanitize_textarea_field( wp_unslash( $_POST['message'] ) ) : '';

	if ( ! $name || ! is_email( $email ) || ! $message ) {
		wp_send_json_error( array( 'message' => 'Please fill in every field.' ), 400 );
	}

	$sent = wp_mail(
		get_option( 'admin_email' ),
		sprintf( 'Contact form: %s', $name ),
		$message,
		array( 'Reply-To: ' . $email )
	);

	if ( ! $sent ) {
		wp_send_json_error( array( 'message' => 'Could not send the message.' ), 500 );
	}

	wp_send_json_success( array( 'message' => 'Thanks, we will be in touch.' ) );
}
