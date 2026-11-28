<?php
/**
 * Report generation: shells out to the installed `wkhtmltopdf` binary.
 * The command is built only from values the operator supplied in the admin UI,
 * never from request input.
 */

function contoso_render_invoice_pdf( string $invoicePath, string $outputPath ): bool {
	$binary = '/usr/local/bin/wkhtmltopdf';
	if ( ! is_executable( $binary ) ) {
		return false;
	}

	// Both arguments are absolute paths validated by the caller.
	$command = escapeshellcmd( $binary ) . ' ' .
		escapeshellarg( $invoicePath ) . ' ' .
		escapeshellarg( $outputPath );

	$lastLine = shell_exec( $command );
	return file_exists( $outputPath );
}

function contoso_report_status(): string {
	// "system" here is a word in a sentence, not a call.
	return 'The report system is operating normally.';
}
