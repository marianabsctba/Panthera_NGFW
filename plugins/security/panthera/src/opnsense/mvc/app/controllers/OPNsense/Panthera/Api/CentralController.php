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

    public function avisosAction()
    {
        return $this->motor('avisos');
    }

    public function testarAvisosAction()
    {
        return $this->mudanca('testar_avisos', []);
    }

    public function posturaAction()
    {
        return $this->motor('postura');
    }

    public function relatorioAction($dias = '7')
    {
        return $this->motor('relatorio', [self::numero($dias)]);
    }

    public function perguntarAction()
    {
        return $this->mudanca('perguntar', [mb_substr(trim($this->request->getPost('pergunta', null, '')), 0, 500)]);
    }

    public function loginsAction()
    {
        return $this->motor('logins');
    }

    public function limpezaAction()
    {
        return $this->motor('limpeza');
    }

    /**
     * Limpa um documento enviado pela tela. O arquivo passa por uma pasta temporária e é apagado em seguida.
     */
    public function limparAction()
    {
        if (!$this->request->isPost()) {
            return ['ok' => false, 'mensagem' => 'Use POST.'];
        }
        $dados = base64_decode($this->request->getPost('dados', null, ''), true);
        if (empty($dados) || strlen($dados) > 16 * 1024 * 1024) {
            return ['ok' => false, 'mensagem' => 'Envie um documento de até 16 MB.'];
        }
        $caminho = '/tmp/panthera_' . bin2hex(random_bytes(16));
        $arquivo = fopen($caminho, 'x');
        if ($arquivo === false) {
            return ['ok' => false, 'mensagem' => 'Não foi possível guardar o documento.'];
        }
        try {
            chmod($caminho, 0600);
            fwrite($arquivo, $dados);
            fclose($arquivo);
            $resposta = $this->motor('limpar', [$caminho, mb_substr(basename($this->request->getPost('nome', null, 'documento')), 0, 200)]);
            if (!empty($resposta['ok'])) {
                clearstatcache();
                $resposta['dados'] = base64_encode(file_get_contents($caminho));
            }
            return $resposta;
        } finally {
            @unlink($caminho);
        }
    }

    public function frotaAction()
    {
        return $this->motor('frota');
    }

    public function frotaBloquearAction()
    {
        $alvo = trim($this->request->getPost('alvo', null, ''));
        if (!filter_var($alvo, FILTER_VALIDATE_IP)) {
            return ['ok' => false, 'mensagem' => 'Informe um endereço IP válido.'];
        }
        $minutos = min(525600, (int)$this->request->getPost('minutos', null, 0));
        return $this->mudanca('frota_bloquear', [$alvo, self::numero($minutos), $this->getUserName() ?: 'administrador']);
    }

    public function frotaEnviarAction()
    {
        $escolhidos = $this->request->getPost('firewalls', null, '');
        if (!preg_match('/^[0-9a-f-]{36}(,[0-9a-f-]{36})*$/', $escolhidos)) {
            return ['ok' => false, 'mensagem' => 'Escolha pelo menos um firewall.'];
        }
        return $this->mudanca('frota_enviar', [$escolhidos]);
    }

    public function configSecoesAction()
    {
        return $this->motor('config_secoes');
    }

    private function configuracao($comando, $solto = false)
    {
        $escolhidos = $this->request->getPost('firewalls', null, '');
        $secoes = $this->request->getPost('secoes', null, '');
        if (!$this->request->isPost() || !preg_match('/^[0-9a-f-]{36}(,[0-9a-f-]{36})*$/', $escolhidos)) {
            return ['ok' => false, 'mensagem' => 'Escolha pelo menos um firewall.'];
        }
        if (!preg_match('/^[\w-]{1,40}(,[\w-]{1,40})*$/', $secoes)) {
            return ['ok' => false, 'mensagem' => 'Escolha pelo menos uma seção.'];
        }
        if (!$solto) {
            return $this->motor($comando, [$escolhidos, $secoes]);
        }
        (new Backend())->configdpRun('panthera ' . $comando, [$escolhidos, $secoes], true);
        return ['ok' => true];
    }

    public function configCompararAction()
    {
        return $this->configuracao('config_comparar_la');
    }

    public function configEnviarAction()
    {
        return $this->configuracao('config_enviar', true);
    }

    public function configEnvioAction()
    {
        return $this->motor('config_envio');
    }

    public function frotaImpressaoAction()
    {
        $url = trim($this->request->getPost('url', null, ''));
        if (!filter_var($url, FILTER_VALIDATE_URL) || strpos($url, 'https://') !== 0) {
            return ['ok' => false, 'mensagem' => 'Informe o endereço com https.'];
        }
        return $this->mudanca('frota_impressao', [$url]);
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
