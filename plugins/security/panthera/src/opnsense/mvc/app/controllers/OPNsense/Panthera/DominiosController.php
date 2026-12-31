<?php

/*
 * Copyright (C) 2026 marianabs
 * SPDX-License-Identifier: BSD-2-Clause
 */

namespace OPNsense\Panthera;

class DominiosController extends \OPNsense\Base\IndexController
{
    public function indexAction()
    {
        $this->view->formDominio = $this->getForm('dominio');
        $this->view->gradeDominio = $this->getFormGrid('dominio');
        $this->view->title = 'Panthera: Domínios virtuais';
        $this->view->pick('OPNsense/Panthera/dominios');
    }
}
