<?php

/*
 * Copyright (C) 2027 marianabs
 * SPDX-License-Identifier: BSD-2-Clause
 */

namespace OPNsense\Panthera\Api;

use OPNsense\Base\ApiControllerBase;
use OPNsense\Core\Backend;

/**
 * Recebe de quem autentica (o controlador de domínio, por exemplo) o nome de quem entrou em cada computador.
 */
class PresencaController extends ApiControllerBase
{
    public function registrarAction()
    {
        $eventos = $this->request->isPost() ? $this->request->getPost('eventos') : null;
        if (!is_array($eventos) || count($eventos) > 5000) {
            return ['ok' => false, 'mensagem' => 'Envie até 5000 eventos por vez.'];
        }
        $caminho = '/tmp/panthera_' . bin2hex(random_bytes(16));
        $arquivo = fopen($caminho, 'x');
        if ($arquivo === false) {
            return ['ok' => false, 'mensagem' => 'Não foi possível guardar o pedido.'];
        }
        try {
            chmod($caminho, 0600);
            fwrite($arquivo, json_encode($eventos, JSON_INVALID_UTF8_SUBSTITUTE));
            fclose($arquivo);
            $resposta = json_decode((new Backend())->configdpRun('panthera login_receber', [$caminho]) ?? '', true);
            return is_array($resposta) ? $resposta : ['ok' => false, 'mensagem' => 'O motor não respondeu.'];
        } finally {
            @unlink($caminho);
        }
    }
}
