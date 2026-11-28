<?php
/**
 * A tiny template renderer: str_replace over a literal template.
 * Demonstrates ordinary string concatenation, not call obfuscation.
 */

function render_email_template( string $template, array $vars ): string {
	$search  = array();
	$replace = array();

	foreach ( $vars as $key => $value ) {
		$search[]  = '{' . $key . '}';
		$replace[] = (string) $value;
	}

	return str_replace( $search, $replace, $template );
}

$template = "Hello {name}, your order {order} ships on {date}.";
echo render_email_template(
	$template,
	array(
		'name'  => 'Dana',
		'order' => 'A-10425',
		'date'  => '2026-03-02',
	)
);

// Building a class name from a prefix is common and legitimate.
$prefix  = 'Contoso';
$class   = $prefix . '\\Support\\' . 'Mailer';
$mailer  = new $class();
$method  = 'send';
$mailer->send( array( 'to' => 'dana@example.com' ) );
