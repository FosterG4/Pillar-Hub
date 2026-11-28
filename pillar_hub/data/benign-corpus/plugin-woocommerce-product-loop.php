<?php
/**
 * WooCommerce-ish product loop used by a customised theme.
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

global $product;

if ( empty( $product ) || ! $product->is_visible() ) {
	return;
}

/**
 * Output one product card.
 */
function contoso_render_product_card( $product ) {
	$link        = get_permalink( $product->get_id() );
	$price_html  = $product->get_price_html();
	$image_id    = $product->get_image_id();
	$image_html  = $image_id
		? wp_get_attachment_image( $image_id, 'woocommerce_thumbnail' )
		: wc_placeholder_img( 'woocommerce_thumbnail' );
	$on_sale     = $product->is_on_sale();
	$in_stock    = $product->is_in_stock();

	printf(
		'<li class="product-card%s" data-product-id="%d">',
		$on_sale ? ' on-sale' : '',
		(int) $product->get_id()
	);
	printf( '<a href="%s" class="product-card__link">%s</a>', esc_url( $link ), $image_html );
	printf( '<h2 class="product-card__title"><a href="%s">%s</a></h2>', esc_url( $link ), esc_html( $product->get_name() ) );
	echo '<p class="product-card__price">' . wp_kses_post( $price_html ) . '</p>';
	if ( ! $in_stock ) {
		echo '<p class="product-card__stock">' . esc_html__( 'Out of stock', 'contoso' ) . '</p>';
	}
	echo '</li>';
}

contoso_render_product_card( $product );
