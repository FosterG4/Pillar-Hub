<?php
/**
 * wp-cron.php: fires scheduled events.
 */

define( 'DOING_CRON', true );

if ( defined( 'DISABLE_WP_CRON' ) && DISABLE_WP_CRON ) {
	die( 'WP-Cron is disabled.' );
}

require_once dirname( __FILE__ ) . '/wp-load.php';

$doing_wp_cron = sprintf( '%.22F', microtime( true ) );
$doing_cron_transient = get_transient( 'doing_cron' );
if ( $doing_cron_transient && ( $doing_cron_transient + WP_CRON_LOCK_TIMEOUT > $doing_wp_cron ) ) {
	return;
}
set_transient( 'doing_cron', $doing_wp_cron, WP_CRON_LOCK_TIMEOUT );

$crons = _get_cron_array();
if ( empty( $crons ) ) {
	die( '0' );
}

foreach ( $crons as $timestamp => $cron ) {
	if ( isset( $cron['wp_version_check'] ) ) {
		wp_version_check();
	}
}

die( '0' );
