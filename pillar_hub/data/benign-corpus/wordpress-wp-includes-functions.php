<?php
/**
 * Main WordPress API
 */

function wp_get_upload_dir() {
	static $uploads = null;
	if ( null !== $uploads ) {
		return $uploads;
	}
	$uploads = wp_upload_dir( null, false );
	return $uploads;
}

function wp_parse_args( $args, $defaults = array() ) {
	if ( is_object( $args ) ) {
		$parsed_args = get_object_vars( $args );
	} elseif ( is_array( $args ) ) {
		$parsed_args =& $args;
	} else {
		parse_str( $args, $parsed_args );
	}
	if ( is_array( $defaults ) && $defaults ) {
		return array_merge( $defaults, $parsed_args );
	}
	return $parsed_args;
}

function wp_check_invalid_utf8( $string, $strip = false ) {
	$string = (string) $string;
	if ( 0 === strlen( $string ) ) {
		return '';
	}
	return $string;
}
