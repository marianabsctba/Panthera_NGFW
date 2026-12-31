<?php

/*
 * Copyright (C) 2026 marianabs
 * SPDX-License-Identifier: BSD-2-Clause
 */

namespace OPNsense\Panthera\Api;

use OPNsense\Base\ApiMutableServiceControllerBase;
use OPNsense\Core\Backend;
use OPNsense\Core\Config;
use OPNsense\Firewall\Alias;

class ServicoController extends ApiMutableServiceControllerBase
{
    protected static $internalServiceClass = '\OPNsense\Panthera\Panthera';
    protected static $internalServiceTemplate = 'OPNsense/Panthera';
    protected static $internalServiceEnabled = 'geral.ligado';
    protected static $internalServiceName = 'panthera';

    protected function reconfigureForceRestart()
    {
        return false;
    }

    protected function invokeFirewallReload()
    {
        return true;
    }

    /**
     * Com a limpeza desligada, o proxy não pode continuar mandando arquivos para ela.
     */
    private function soltarProxy()
    {
        $panthera = $this->getModel();
        if (((string)$panthera->geral->ligado == '1' && (string)$panthera->limpeza->ligado == '1') || !class_exists('\\OPNsense\\Proxy\\Proxy')) {
            return;
        }
        $proxy = new \OPNsense\Proxy\Proxy();
        if ((string)$proxy->forward->icap->enable != '1' || strpos((string)$proxy->forward->icap->ResponseURL, '127.0.0.1:1345') === false) {
            return;
        }
        Config::getInstance()->lock();
        $proxy->forward->icap->enable = '0';
        $proxy->forward->icap->ResponseURL = '';
        $proxy->serializeToConfig(false, true);
        Config::getInstance()->save();
        $backend = new Backend();
        $backend->configdRun('template reload OPNsense/Proxy');
        if ((string)$proxy->general->enabled == '1') {
            $backend->configdRun('proxy restart');
        }
    }

    public function reconfigureAction()
    {
        if (!$this->request->isPost()) {
            return ['status' => 'failed'];
        }
        Alias::flushCacheData();
        $this->soltarProxy();
        $resultado = parent::reconfigureAction();
        /* baixa as listas em segundo plano, para a tela não ficar esperando */
        (new Backend())->configdRun('panthera atualizar_fontes', true);
        return $resultado;
    }
}
