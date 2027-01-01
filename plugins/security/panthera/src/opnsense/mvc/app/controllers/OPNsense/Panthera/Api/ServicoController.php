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
     * O proxy só pode chamar o Panthera para o que está ligado. Se ele ainda não foi ligado pela tela, fica como está.
     */
    private function acertarProxy()
    {
        if (!class_exists('\\OPNsense\\Proxy\\Proxy')) {
            return;
        }
        $proxy = new \OPNsense\Proxy\Proxy();
        $icap = $proxy->forward->icap;
        if ((string)$icap->enable != '1' || strpos($icap->ResponseURL . ' ' . $icap->RequestURL, '127.0.0.1:1345') === false) {
            return;
        }
        Config::getInstance()->lock();
        if (!AjustesController::acertarProxy($proxy, $this->getModel())) {
            Config::getInstance()->unlock();
            return;
        }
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
        $this->acertarProxy();
        $resultado = parent::reconfigureAction();
        /* baixa as listas em segundo plano, para a tela não ficar esperando */
        (new Backend())->configdRun('panthera atualizar_fontes', true);
        return $resultado;
    }
}
