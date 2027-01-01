<?php

/*
 * Copyright (C) 2027 marianabs
 * SPDX-License-Identifier: BSD-2-Clause
 */

namespace OPNsense\PantheraRemoto\Api;

use OPNsense\Base\ApiControllerBase;
use OPNsense\Core\Backend;

/**
 * Recebe a configuração de outro firewall. Fica fora de api/panthera para ter permissão própria:
 * a chave que só acompanha e bloqueia não pode trocar as regras daqui.
 */
class ConfiguracaoController extends ApiControllerBase
{
    private const MAXIMO = 64 * 1024 * 1024;

    private function motor($comando, array $parametros = [])
    {
        $resposta = json_decode((new Backend())->configdpRun('panthera ' . $comando, $parametros, false, 120) ?? '', true);
        return is_array($resposta) ? $resposta : ['ok' => false, 'mensagem' => 'O firewall não conseguiu tratar o pedido.'];
    }

    private function comArquivo($comando)
    {
        if (!$this->request->isPost()) {
            return ['ok' => false, 'mensagem' => 'Use POST.'];
        }
        $dados = base64_decode($this->request->getPost('dados', null, ''), true);
        $dados = $dados ? @gzuncompress($dados, self::MAXIMO) : false;
        if (!$dados) {
            return ['ok' => false, 'mensagem' => 'Pedido inválido.'];
        }
        $caminho = '/tmp/panthera_' . bin2hex(random_bytes(16));
        $arquivo = fopen($caminho, 'x');
        if ($arquivo === false) {
            return ['ok' => false, 'mensagem' => 'Não foi possível guardar o pedido.'];
        }
        try {
            chmod($caminho, 0600);
            fwrite($arquivo, $dados);
            fclose($arquivo);
            return $this->motor($comando, [$caminho]);
        } finally {
            @unlink($caminho);
        }
    }

    public function compararAction()
    {
        return $this->comArquivo('config_comparar');
    }

    public function aplicarAction()
    {
        return $this->comArquivo('config_aplicar');
    }

    public function situacaoAction($id = '')
    {
        return preg_match('/^[0-9a-f]{32}$/', $id) ? $this->motor('config_situacao', [$id]) : ['ok' => false, 'mensagem' => 'Pedido inválido.'];
    }

    public function confirmarAction($id = '')
    {
        if (!$this->request->isPost() || !preg_match('/^[0-9a-f]{32}$/', $id)) {
            return ['ok' => false, 'mensagem' => 'Pedido inválido.'];
        }
        return $this->motor('config_confirmar', [$id]);
    }
}
