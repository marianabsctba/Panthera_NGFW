<?php

/*
 * Copyright (C) 2026 marianabs
 * SPDX-License-Identifier: BSD-2-Clause
 */

namespace OPNsense\Panthera\Api;

use OPNsense\Base\ApiMutableServiceControllerBase;
use OPNsense\Core\Backend;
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

    public function reconfigureAction()
    {
        if (!$this->request->isPost()) {
            return ['status' => 'failed'];
        }
        Alias::flushCacheData();
        $resultado = parent::reconfigureAction();
        /* baixa as listas em segundo plano, para a tela não ficar esperando */
        (new Backend())->configdRun('panthera atualizar_fontes', true);
        return $resultado;
    }
}
