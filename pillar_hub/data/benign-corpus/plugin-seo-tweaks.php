<?php
/**
 * Plugin Name: Northwind SEO Tweaks
 * Description: Adds canonical URLs and Open Graph tags to the head.
 * Version: 1.4.2
 * Author: Northwind
 * License: GPL-2.0-or-later
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

/**
 * Print canonical and Open Graph metadata.
 */
function northwind_seo_head() {
	$post_id = get_queried_object_id();
	$canonical = get_permalink( $post_id );
	$title     = get_the_title( $post_id );
	$image     = get_the_post_thumbnail_url( $post_id, 'large' );

	if ( ! $canonical ) {
		return;
	}

	printf( '<link rel="canonical" href="%s">' . "\n", esc_url( $canonical ) );
	printf( '<meta property="og:title" content="%s">' . "\n", esc_attr( $title ) );
	printf( '<meta property="og:url" content="%s">' . "\n", esc_url( $canonical ) );
	if ( $image ) {
		printf( '<meta property="og:image" content="%s">' . "\n", esc_url( $image ) );
	}
}
add_action( 'wp_head', 'northwind_seo_head', 5 );

/**
 * Register the settings page.
 */
function northwind_seo_settings_init() {
	register_setting(
		'northwind_seo',
		'northwind_seo_enabled',
		array(
			'type'              => 'boolean',
			'default'           => true,
			'sanitize_callback' => 'rest_sanitize_boolean',
		)
	);
}
add_action( 'admin_init', 'northwind_seo_settings_init' );
