<?php

/*
 * Copyright (C) 2026 marianabs
 * SPDX-License-Identifier: BSD-2-Clause
 */

namespace OPNsense\Panthera\Api;

use OPNsense\Base\ApiControllerBase;
use OPNsense\Core\Backend;
use OPNsense\Core\Config;

class CentralController extends ApiControllerBase
{
    private function motor($comando, array $parametros = [])
    {
        $resposta = json_decode((new Backend())->configdpRun('panthera ' . $comando, $parametros, false, 180) ?? '', true);
        return is_array($resposta) ? $resposta : ['ok' => false, 'mensagem' => 'O motor não respondeu. Veja o registro do Panthera.'];
    }

    private function mudanca($comando, array $parametros)
    {
        if (!$this->request->isPost()) {
            return ['ok' => false, 'mensagem' => 'Use POST.'];
        }
        return $this->motor($comando, $parametros);
    }

    private static function numero($valor)
    {
        return (string)max(0, (int)$valor);
    }

    /* A API oficial de usuários devolve também o resumo das senhas. A tela só precisa de nome e situação. */
    public function administradoresAction()
    {
        $lista = [];
        foreach (Config::getInstance()->object()->system->user as $u) {
            $lista[] = [
                'nome' => (string)$u->name,
                'descricao' => (string)$u->descr,
                'ativa' => !isset($u->disabled) || (string)$u->disabled === '0' || (string)$u->disabled === '',
                'segundo_fator' => (string)$u->otp_seed !== '',
                'chave_ssh' => (string)$u->authorizedkeys !== '',
                'chaves_api' => count(array_filter(preg_split('/[\s,]+/', trim((string)$u->apikeys)))),
            ];
        }
        return ['administradores' => $lista];
    }

    public function resumoAction()
    {
        return $this->motor('resumo');
    }

    public function incidentesAction($estado = 'aberto')
    {
        return $this->motor('incidentes', [in_array($estado, ['aberto', 'resolvido', 'falso', 'todos']) ? $estado : 'aberto']);
    }

    public function incidenteAction($numero)
    {
        return $this->motor('incidente', [self::numero($numero)]);
    }

    public function mudarIncidenteAction($numero, $estado)
    {
        return $this->mudanca('mudar_incidente', [self::numero($numero), $estado]);
    }

    public function silenciarAction($numero, $alcance = 'este')
    {
        return $this->mudanca('silenciar', [self::numero($numero), $alcance == 'todos' ? 'todos' : 'este']);
    }

    public function silenciosAction()
    {
        return $this->motor('silencios');
    }

    public function reativarAction($numero)
    {
        return $this->mudanca('reativar', [self::numero($numero)]);
    }

    public function dispositivosAction()
    {
        return $this->motor('dispositivos');
    }

    public function dispositivoAction()
    {
        $ip = $this->request->get('ip');
        return filter_var($ip, FILTER_VALIDATE_IP) ? $this->motor('dispositivo', [$ip]) : ['ok' => false, 'mensagem' => 'Endereço inválido.'];
    }

    public function arquivosAction()
    {
        return $this->motor('arquivos');
    }

    public function acoesAction()
    {
        return $this->motor('acoes');
    }

    public function agirAction()
    {
        $tipo = $this->request->getPost('tipo');
        $alvo = trim($this->request->getPost('alvo', null, ''));
        if (!in_array($tipo, ['quarentena', 'bloqueio']) || !filter_var($alvo, FILTER_VALIDATE_IP)) {
            return ['ok' => false, 'mensagem' => 'Informe um endereço IP válido.'];
        }
        $minutos = min(525600, (int)$this->request->getPost('minutos', null, 0));
        $motivo = mb_substr(trim($this->request->getPost('motivo', null, '')) ?: 'Ação manual', 0, 300);
        return $this->mudanca('agir', [$tipo, $alvo, self::numero($minutos), $this->getUserName() ?: 'administrador', $motivo]);
    }

    public function desfazerAction($numero)
    {
        return $this->mudanca('desfazer', [self::numero($numero)]);
    }

    public function catalogoAction()
    {
        return $this->motor('catalogo');
    }

    public function modulosAction()
    {
        return $this->motor('modulos');
    }

    public function fontesAction()
    {
        return $this->motor('fontes');
    }

    public function atualizarFontesAction()
    {
        return $this->mudanca('atualizar_fontes', []);
    }

    public function posturaAction()
    {
        return $this->motor('postura');
    }

    public function relatorioAction($dias = '7')
    {
        return $this->motor('relatorio', [self::numero($dias)]);
    }

    public function ensaioAction()
    {
        $tipo = $this->request->getPost('tipo');
        if (!in_array($tipo, ['aplicativo', 'dominio', 'endereco', 'porta'])) {
            return ['ok' => false, 'mensagem' => 'Escolha o que ensaiar.'];
        }
        return $this->mudanca('ensaio', [
            $tipo,
            mb_substr($this->request->getPost('valor', null, ''), 0, 4000),
            mb_substr($this->request->getPost('origens', null, ''), 0, 1000),
            self::numero($this->request->getPost('dias', null, 7)),
        ]);
    }
}
