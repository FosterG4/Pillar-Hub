<?php
/**
 * Attachment helper: decode a stored Base64 blob and stream it back.
 */

function contoso_stream_attachment( int $attachmentId ): void {
	$handle = fopen( (string) get_attached_file( $attachmentId ), 'rb' );
	if ( $handle === false ) {
		wp_die( 'Attachment missing', 404 );
	}

	header( 'Content-Type: application/octet-stream' );
	header( 'Content-Disposition: attachment; filename="export.bin"' );

	while ( ! feof( $handle ) ) {
		$chunk = fread( $handle, 8192 );
		if ( $chunk === false ) {
			break;
		}
		echo $chunk;
	}
	fclose( $handle );
}

/**
 * Legitimate Base64 decoding: the payload is a data URL saved by the editor,
 * not remotely fetched code.
 */
function contoso_decode_data_url( string $dataUrl ): string {
	$parts = explode( ',', $dataUrl, 2 );
	if ( count( $parts ) !== 2 ) {
		return '';
	}
	$decoded = base64_decode( $parts[1], true );
	return $decoded === false ? '' : $decoded;
}
