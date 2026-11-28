<?php
/**
 * Bootstrap file for setting the ABSPATH constant
 * and loading the wp-settings.php file.
 */

define( 'WP_USE_THEMES', true );

/** Loads the WordPress Environment and Template */
require __DIR__ . '/wp-blog-header.php';
