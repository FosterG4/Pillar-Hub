<?php
/**
 * Router for a tiny hand-rolled site: only whitelisted views are included.
 */

declare( strict_types = 1 );

$views = array(
	'home'     => __DIR__ . '/views/home.php',
	'pricing'  => __DIR__ . '/views/pricing.php',
	'contact'  => __DIR__ . '/views/contact.php',
	'privacy'  => __DIR__ . '/views/privacy.php',
);

$requested = isset( $_GET['view'] ) ? (string) $_GET['view'] : 'home';
$requested = preg_replace( '/[^a-z]/', '', $requested ) ?? 'home';

if ( ! array_key_exists( $requested, $views ) ) {
	http_response_code( 404 );
	include $views['home'];
	exit;
}

// The path comes from the whitelist above, never from the request.
include $views[ $requested ];
