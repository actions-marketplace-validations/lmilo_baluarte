<?php
global $wpdb;
// ruleid: bal-wp-wpdb-sin-prepare
$filas = $wpdb->get_results("SELECT * FROM {$wpdb->prefix}pedidos WHERE cliente = " . $_GET['c']);
// ruleid: bal-wp-wpdb-sin-prepare
$wpdb->query("DELETE FROM {$wpdb->prefix}notas WHERE id = $id");
// ok: bal-wp-wpdb-sin-prepare
$filas2 = $wpdb->get_results($wpdb->prepare("SELECT * FROM {$wpdb->prefix}pedidos WHERE cliente = %d", $c));
