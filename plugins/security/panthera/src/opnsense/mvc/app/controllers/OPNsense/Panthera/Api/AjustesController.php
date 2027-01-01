<?php

/*
 * Copyright (C) 2026 marianabs
 * SPDX-License-Identifier: BSD-2-Clause
 */

namespace OPNsense\Panthera\Api;

use OPNsense\Base\ApiMutableModelControllerBase;
use OPNsense\Base\UserException;
use OPNsense\Core\Backend;
use OPNsense\Core\Config;
use OPNsense\Cron\Cron;
use OPNsense\IDS\IDS;

class AjustesController extends ApiMutableModelControllerBase
{
    protected static $internalModelName = 'panthera';
    protected static $internalModelClass = '\OPNsense\Panthera\Panthera';

    private const FONTES = [
        ['Feodo Tracker', 'ip', 'https://feodotracker.abuse.ch/downloads/ipblocklist.txt'],
        ['Spamhaus DROP', 'ip', 'https://www.spamhaus.org/drop/drop.txt'],
        ['Blackbook', 'dominio', 'https://raw.githubusercontent.com/stamparm/blackbook/master/blackbook.txt'],
        ['CINS Army', 'ip', 'https://cinsscore.com/list/ci-badguys.txt'],
    ];

    /* bypass: se a limpeza parar, a navegação continua em vez de todas as páginas darem erro */
    public const ICAP = 'icap://127.0.0.1:1345/resposta bypass=on';
    public const ICAP_PEDIDO = 'icap://127.0.0.1:1345/pedido bypass=on';

    /**
     * Deixa o proxy chamando o Panthera só no que está ligado. Serviços de exame de outros ficam como estão.
     */
    public static function acertarProxy($proxy, $panthera, $trocar = false)
    {
        $icap = $proxy->forward->icap;
        $ligado = (string)$panthera->geral->ligado == '1';
        $quer = ['ResponseURL' => $ligado && (string)$panthera->limpeza->ligado == '1' ? self::ICAP : '', 'RequestURL' => $ligado && (string)$panthera->senha->ligado == '1' ? self::ICAP_PEDIDO : ''];
        $antes = [(string)$icap->enable, (string)$icap->ResponseURL, (string)$icap->RequestURL];
        foreach ($quer as $campo => $url) {
            if ($trocar || (string)$icap->$campo == '' || strpos((string)$icap->$campo, '127.0.0.1:1345') !== false) {
                $icap->$campo = $url;
            }
        }
        $icap->enable = (string)$icap->ResponseURL != '' || (string)$icap->RequestURL != '' ? '1' : '0';
        return $antes != [(string)$icap->enable, (string)$icap->ResponseURL, (string)$icap->RequestURL];
    }

    /* assinaturas que ficam de fora: antigas, informativas ou de uso comum, que só fariam barulho, e as repetidas pelo módulo et_open */
    private const SEM_USO = '/deleted|retired|activex|hunting|info|games|chat|inappropriate|icmp|voip|ta_abused|dyn_dns|user_agents|^opnsense|^et_open\.|urlhaus|threatfox/';
    /* assinaturas de alta confiança, que podem bloquear sozinhas */
    private const BLOQUEAR = '/malware|exploit_kit|coinminer|phishing|worm|botcc|compromised|^drop|threatview|feodotracker|sslblacklist/';

    public function searchPoliticaAction()
    {
        return $this->searchBase('aplicativos.politica', null, 'nome');
    }

    public function getPoliticaAction($uuid = null)
    {
        return $this->getBase('politica', 'aplicativos.politica', $uuid);
    }

    public function addPoliticaAction()
    {
        return $this->addBase('politica', 'aplicativos.politica');
    }

    public function setPoliticaAction($uuid)
    {
        return $this->setBase('politica', 'aplicativos.politica', $uuid);
    }

    public function delPoliticaAction($uuid)
    {
        return $this->delBase('aplicativos.politica', $uuid);
    }

    public function togglePoliticaAction($uuid, $enabled = null)
    {
        return $this->alternar('aplicativos.politica', $uuid);
    }

    public function searchFonteAction()
    {
        return $this->searchBase('inteligencia.fontes.fonte', null, 'nome');
    }

    public function getFonteAction($uuid = null)
    {
        return $this->getBase('fonte', 'inteligencia.fontes.fonte', $uuid);
    }

    public function addFonteAction()
    {
        return $this->addBase('fonte', 'inteligencia.fontes.fonte');
    }

    public function setFonteAction($uuid)
    {
        return $this->setBase('fonte', 'inteligencia.fontes.fonte', $uuid);
    }

    public function delFonteAction($uuid)
    {
        return $this->delBase('inteligencia.fontes.fonte', $uuid);
    }

    public function toggleFonteAction($uuid, $enabled = null)
    {
        return $this->alternar('inteligencia.fontes.fonte', $uuid);
    }

    public function searchDominioAction()
    {
        return $this->searchBase('dominios.dominio', null, 'nome');
    }

    public function getDominioAction($uuid = null)
    {
        return $this->getBase('dominio', 'dominios.dominio', $uuid);
    }

    public function addDominioAction()
    {
        return $this->addBase('dominio', 'dominios.dominio');
    }

    public function setDominioAction($uuid)
    {
        return $this->setBase('dominio', 'dominios.dominio', $uuid);
    }

    public function delDominioAction($uuid)
    {
        return $this->delBase('dominios.dominio', $uuid);
    }

    public function toggleDominioAction($uuid, $enabled = null)
    {
        return $this->alternar('dominios.dominio', $uuid, 'ligado');
    }

    public function searchFirewallAction()
    {
        $resposta = $this->searchBase('frota.firewall', ['ligado', 'nome', 'url'], 'nome');
        foreach ($resposta['rows'] as &$linha) {
            /* a chave de API do outro firewall nunca volta para o navegador */
            unset($linha['chave'], $linha['segredo'], $linha['%segredo']);
        }
        return $resposta;
    }

    public function getFirewallAction($uuid = null)
    {
        return $this->getBase('firewall', 'frota.firewall', $uuid);
    }

    public function addFirewallAction()
    {
        return $this->addBase('firewall', 'frota.firewall');
    }

    public function setFirewallAction($uuid)
    {
        return $this->setBase('firewall', 'frota.firewall', $uuid);
    }

    public function delFirewallAction($uuid)
    {
        return $this->delBase('frota.firewall', $uuid);
    }

    public function toggleFirewallAction($uuid, $enabled = null)
    {
        return $this->alternar('frota.firewall', $uuid, 'ligado');
    }

    /**
     * Liga o proxy na limpeza de documentos. Não troca um serviço ICAP que já esteja em uso sem avisar.
     */
    public function ligarProxyAction()
    {
        if (!$this->request->isPost()) {
            return ['ok' => false, 'mensagem' => 'Use POST.'];
        }
        if (!class_exists('\\OPNsense\\Proxy\\Proxy')) {
            return ['ok' => false, 'mensagem' => 'Instale o módulo Squid em Módulos.'];
        }
        Config::getInstance()->lock();
        $proxy = new \OPNsense\Proxy\Proxy();
        $icap = $proxy->forward->icap;
        $outros = [];
        foreach (['ResponseURL', 'RequestURL'] as $campo) {
            if ((string)$icap->enable == '1' && (string)$icap->$campo != '' && strpos((string)$icap->$campo, '127.0.0.1:1345') === false) {
                $outros[] = (string)$icap->$campo;
            }
        }
        $trocar = (string)$icap->enable != '1' || $this->request->getPost('trocar') == '1';
        if ($outros && !$trocar) {
            return ['ok' => false, 'trocar' => true, 'mensagem' => 'O proxy já usa outro serviço de exame: ' . implode(' e ', $outros) . '. O Panthera também usa o ClamAV, então pode ficar no lugar dele.'];
        }
        self::acertarProxy($proxy, $this->getModel(), $trocar);
        $icap->EnablePreview = '1';
        $falhas = $proxy->performValidation();
        foreach ($falhas as $falha) {
            if (strpos($falha->getField(), 'forward.icap') === 0) {
                return ['ok' => false, 'mensagem' => $falha->getMessage()];
            }
        }
        $proxy->serializeToConfig(false, true);
        Config::getInstance()->save();
        $backend = new Backend();
        $backend->configdRun('template reload OPNsense/Proxy');
        if ((string)$proxy->general->enabled == '1') {
            $backend->configdRun('proxy restart');
        }
        return ['ok' => true, 'proxy' => (string)$proxy->general->enabled == '1', 'https' => (string)$proxy->forward->sslbump == '1'];
    }

    private function alternar($caminho, $uuid, $campo = 'ligada')
    {
        if (!$this->request->isPost()) {
            return ['result' => 'failed'];
        }
        $no = $this->getModel()->getNodeByReference($caminho . '.' . $uuid);
        if ($no === null) {
            return ['result' => 'failed'];
        }
        $no->$campo = $no->$campo->isEqual('1') ? '0' : '1';
        $this->save();
        return ['result' => $no->$campo->isEqual('1') ? 'Enabled' : 'Disabled', 'changed' => true];
    }

    /**
     * Interfaces que podem ser vigiadas, com a sugestão de não vigiar a WAN.
     */
    public function interfacesAction()
    {
        $lista = [];
        foreach (Config::getInstance()->object()->interfaces->children() as $chave => $no) {
            if (empty((string)$no->enable) || !empty((string)$no->virtual) || empty((string)$no->if)) {
                continue;
            }
            $lista[] = [
                'id' => $chave,
                'nome' => (string)$no->descr ?: strtoupper($chave),
                'placa' => (string)$no->if,
                'sugerida' => $chave != 'wan' && empty((string)$no->gateway),
            ];
        }
        return ['interfaces' => $lista];
    }

    /**
     * Liga tudo de uma vez: inspeção de tráfego nas interfaces escolhidas, motor, iscas, antimalware e listas.
     */
    public function ativarAction()
    {
        if (!$this->request->isPost()) {
            return ['status' => 'failed'];
        }
        $validas = array_column($this->interfacesAction()['interfaces'], 'id');
        $pedidas = array_filter(explode(',', $this->request->getPost('interfaces', null, '')));
        $escolhidas = array_values(array_intersect($pedidas, $validas));
        if (empty($escolhidas)) {
            throw new UserException('Escolha pelo menos uma interface.', 'Panthera');
        }

        $backend = new Backend();
        $maquina = json_decode($backend->configdRun('panthera maquina') ?? '', true) ?: [];
        if (($maquina['memoria_mb'] ?? 4096) < 3500) {
            /* recarregar as assinaturas dobra o uso por alguns segundos; sem folga, o sistema inteiro trava */
            throw new UserException('A inspeção de tráfego precisa de pelo menos 4 GB de memória neste equipamento.', 'Panthera');
        }

        Config::getInstance()->lock();
        $panthera = $this->getModel();
        $panthera->geral->ligado = '1';
        $panthera->miragem->ligado = '1';
        $panthera->malware->ligado = '1';
        $panthera->dlp->ligado = '1';
        $panthera->inteligencia->ligado = '1';
        if (count(iterator_to_array($panthera->inteligencia->fontes->fonte->iterateItems())) == 0) {
            foreach (self::FONTES as [$nome, $tipo, $url]) {
                $fonte = $panthera->inteligencia->fontes->fonte->add();
                $fonte->nome = $nome;
                $fonte->tipo = $tipo;
                $fonte->url = $url;
            }
        }
        $this->validateAndSave();

        $ids = new IDS();
        $ids->general->enabled = '1';
        $ids->general->interfaces = implode(',', $escolhidas);
        if ($this->request->getPost('modo') == 'bloquear') {
            $ids->general->mode = 'netmap';
        }
        if (!empty($maquina['vetorial']) && $ids->general->MPMAlgo->isEmpty()) {
            /* 51 mil assinaturas: 582 MB com Vectorscan e 2661 MB com Aho-Corasick */
            $ids->general->MPMAlgo = 'hs';
        }
        $this->assinaturas($ids, $backend);
        $cron = new Cron();
        if ($ids->general->UpdateCron->isEmpty()) {
            $ids->general->UpdateCron = $cron->newDailyJob('IDS', 'ids update', 'Panthera: atualizar assinaturas');
        }
        /* o OPNsense cria a tarefa desligada; hora sorteada para não pesar no servidor das assinaturas */
        $tarefa = $cron->getNodeByReference('jobs.job.' . $ids->general->UpdateCron->getValue());
        if ($tarefa !== null && $tarefa->enabled->isEqual('0')) {
            $tarefa->enabled = '1';
            $tarefa->hours = (string)random_int(1, 5);
            $tarefa->minutes = (string)random_int(0, 59);
            $cron->serializeToConfig();
        }
        $falhas = $ids->performValidation();
        foreach ($falhas as $falha) {
            /* a tarefa diária acabou de ser criada e o modelo do IDS ainda não a enxerga */
            if ($falha->getField() != 'general.UpdateCron') {
                throw new UserException($falha->getMessage(), 'Detecção de intrusão');
            }
        }
        $ids->serializeToConfig(false, true);
        Config::getInstance()->save();

        $backend->configdRun('template reload OPNsense/IDS');
        $backend->configdRun('template reload OPNsense/Cron');
        $backend->configdRun('cron restart');
        /* modo de captura e algoritmo só mudam reiniciando */
        $backend->configdRun('ids restart');
        /* baixar e instalar as assinaturas leva minutos: segue em segundo plano */
        $backend->configdRun('ids update', true);
        return ['status' => 'ok'];
    }

    /**
     * Liga as assinaturas livres e faz as de alta confiança bloquearem. Só mexe em quem ainda não escolheu nenhuma.
     */
    private function assinaturas($ids, $backend)
    {
        foreach ($ids->files->file->iterateItems() as $arquivo) {
            if ($arquivo->enabled->isEqual('1')) {
                return;
            }
        }
        $disponiveis = json_decode($backend->configdRun('ids list installablerulesets'), true)['items'] ?? [];
        $fortes = [];
        foreach ($disponiveis as $nome => $dados) {
            if (!empty($dados['deprecated']) || !empty($dados['required']) || preg_match(self::SEM_USO, $nome)) {
                continue;
            }
            $no = $ids->getFileNode($nome);
            $no->enabled = '1';
            if (preg_match(self::BLOQUEAR, $nome)) {
                $fortes[] = $no->getAttribute('uuid');
            }
        }
        if (!empty($fortes)) {
            $politica = $ids->policies->policy->add();
            $politica->description = 'Panthera: bloquear ameaças conhecidas';
            $politica->rulesets = implode(',', $fortes);
            $politica->action = 'alert';
            $politica->new_action = 'drop';
        }
    }
}
