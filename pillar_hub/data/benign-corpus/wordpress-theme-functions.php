<?php
/**
 * Theme functions and definitions
 */

if ( ! function_exists( 'mytheme_setup' ) ) {
	function mytheme_setup() {
		add_theme_support( 'automatic-feed-links' );
		add_theme_support( 'title-tag' );
		add_theme_support( 'post-thumbnails' );
		register_nav_menus( array( 'menu-1' => 'Primary' ) );
	}
}
add_action( 'after_setup_theme', 'mytheme_setup' );

function mytheme_scripts() {
	wp_enqueue_style( 'mytheme-style', get_stylesheet_uri(), array(), '1.0.0' );
	wp_enqueue_script(
		'mytheme-app',
		get_template_directory_uri() . '/js/app.js',
		array( 'jquery' ),
		'1.0.0',
		true
	);
}
add_action( 'wp_enqueue_scripts', 'mytheme_scripts' );
