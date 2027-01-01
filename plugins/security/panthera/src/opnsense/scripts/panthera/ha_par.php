<?php

/*
 * Copyright (C) 2026 marianabs
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Troca bloqueios e quarentenas com o outro firewall do par. Lê o JSON daqui na entrada e escreve o de lá na saída.
 */

require_once('config.inc');
require_once('util.inc');
require_once('XMLRPC_Client.inc');

$ha = $config['hasync'] ?? [];
$destino = trim((string)($ha['synchronizetoip'] ?? ''));
if ($destino === '') {
    exit;
}
if (strpos($destino, '://') === false) {
    $gui = $config['system']['webgui'] ?? [];
    $porta = !empty($gui['port']) ? ':' . $gui['port'] : '';
    $destino = ($gui['protocol'] ?? 'https') . '://' . (strpos($destino, ':') !== false ? "[{$destino}]" : $destino) . $porta;
}
$cliente = new SimpleXMLRPC_Client(rtrim($destino, '/') . '/xmlrpc.php', 20);
$cliente->setCredentials(empty($ha['username']) ? 'root' : $ha['username'], $ha['password'] ?? '');
if ($cliente->query('opnsense.panthera_acoes', stream_get_contents(STDIN))) {
    $resposta = $cliente->getResponse();
    echo is_string($resposta) && $resposta !== '' ? $resposta : json_encode(['mensagem' => 'o outro firewall respondeu algo inesperado']);
} else {
    echo json_encode(['mensagem' => (string)$cliente->error]);
}
