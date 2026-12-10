<?php
add_action('rest_api_init', function () {
    // ruleid: bal-wp-rest-escritura-publica
    register_rest_route('mi-plugin/v1', '/pedidos', array(
        'methods'             => WP_REST_Server::CREATABLE,
        'callback'            => 'mp_crear_pedido',
        'permission_callback' => '__return_true',
    ));
    // ok: bal-wp-rest-escritura-publica
    register_rest_route('mi-plugin/v1', '/catalogo', array(
        'methods'             => 'GET',
        'callback'            => 'mp_catalogo',
        'permission_callback' => '__return_true',
    ));
    // ok: bal-wp-rest-escritura-publica
    register_rest_route('mi-plugin/v1', '/pedidos/(?P<id>\d+)', array(
        'methods'             => 'DELETE',
        'callback'            => 'mp_borrar_pedido',
        'permission_callback' => function () { return current_user_can('manage_options'); },
    ));
});
