<?php
/**
 * WordPress Ajax Process Execution
 */

define( 'DOING_AJAX', true );
define( 'WP_ADMIN', true );

require_once dirname( __DIR__ ) . '/wp-load.php';

header( 'Content-Type: text/html; charset=' . get_option( 'blog_charset' ) );

$action = isset( $_REQUEST['action'] ) ? $_REQUEST['action'] : '';

/** This action is documented in wp-admin/admin-ajax.php */
do_action( 'wp_ajax_' . $action );
do_action( 'wp_ajax_nopriv_' . $action );

wp_die( '0', '', array( 'response' => 200 ) );
