<?php

/*
 * Copyright (C) 2026 marianabs
 * SPDX-License-Identifier: BSD-2-Clause
 */

function xmlrpc_publishable_panthera()
{
    return ['panthera_acoes_xmlrpc'];
}

/**
 * Recebe os bloqueios e quarentenas do outro firewall do par e devolve os daqui.
 * O OPNsense já conferiu a conta e a permissão antes de chegar aqui.
 */
function panthera_acoes_xmlrpc($acoes)
{
    if (!is_string($acoes) || strlen($acoes) > 4 * 1024 * 1024) {
        return '';
    }
    $caminho = '/tmp/panthera_' . bin2hex(random_bytes(16));
    $arquivo = fopen($caminho, 'x');
    if ($arquivo === false) {
        return '';
    }
    try {
        chmod($caminho, 0600);
        fwrite($arquivo, $acoes);
        fclose($arquivo);
        return trim((string)(new \OPNsense\Core\Backend())->configdpRun('panthera ha_receber', [$caminho], false, 60));
    } finally {
        @unlink($caminho);
    }
}
