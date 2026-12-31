<?php

/*
 * Copyright (C) 2026 marianabs
 * SPDX-License-Identifier: BSD-2-Clause
 */

namespace OPNsense\Panthera;

class FrotaController extends \OPNsense\Base\IndexController
{
    public function indexAction()
    {
        $this->view->formFirewall = $this->getForm('firewall');
        $this->view->gradeFirewall = $this->getFormGrid('firewall');
        $this->view->title = 'Panthera: Gestão central';
        $this->view->pick('OPNsense/Panthera/frota');
    }
}
