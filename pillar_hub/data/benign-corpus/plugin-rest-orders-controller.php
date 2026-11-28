<?php
/**
 * A REST controller for a small internal API.
 */

namespace Contoso\Api;

use WP_REST_Controller;
use WP_REST_Request;
use WP_REST_Response;
use WP_Error;

final class Orders_Controller extends WP_REST_Controller {

	protected $namespace = 'contoso/v1';
	protected $rest_base = 'orders';

	public function register_routes(): void {
		register_rest_route(
			$this->namespace,
			'/' . $this->rest_base,
			array(
				array(
					'methods'             => 'GET',
					'callback'            => array( $this, 'get_items' ),
					'permission_callback' => array( $this, 'can_read' ),
					'args'                => array(
						'status' => array( 'type' => 'string', 'enum' => array( 'open', 'closed' ) ),
					),
				),
				'schema' => array( $this, 'get_public_item_schema' ),
			)
		);
	}

	public function can_read(): bool {
		return current_user_can( 'edit_shop_orders' );
	}

	public function get_items( WP_REST_Request $request ) {
		$status = $request->get_param( 'status' );
		$query  = new \WP_Query(
			array(
				'post_type'      => 'shop_order',
				'posts_per_page' => 20,
				'meta_key'       => '_status',
				'meta_value'     => $status,
			)
		);
		$items = array_map(
			static function ( $post ) {
				return array( 'id' => $post->ID, 'title' => get_the_title( $post ) );
			},
			$query->posts
		);
		return new WP_REST_Response( $items, 200 );
	}
}
