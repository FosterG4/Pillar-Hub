<?php
/**
 * Shared bootstrap for the legacy admin pages.
 */

// Legacy pages are still served by this directory.
$root = dirname( __DIR__, 2 );

require_once $root . '/vendor/autoload.php';
require_once $root . '/includes/config.php';

// Error reporting: log to a file, never to the browser.
ini_set( 'display_errors', '0' );
ini_set( 'log_errors', '1' );
ini_set( 'error_log', $root . '/logs/php-error.log' );

// Serve the page.
$page = isset( $_GET['page'] ) ? basename( (string) $_GET['page'] ) : 'dashboard';
$allowed = array( 'dashboard', 'orders', 'customers', 'reports' );
if ( ! in_array( $page, $allowed, true ) ) {
	$page = 'dashboard';
}

include $root . '/views/header.php';
include $root . '/views/' . $page . '.php';
include $root . '/views/footer.php';
