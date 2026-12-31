<?php

/*
 * Copyright (C) 2026 marianabs
 * SPDX-License-Identifier: BSD-2-Clause
 */

namespace OPNsense\Panthera;

class AcoesController extends \OPNsense\Base\IndexController
{
    public function indexAction()
    {
        $this->view->title = 'Panthera: Bloqueios';
        $this->view->pick('OPNsense/Panthera/acoes');
    }
}
