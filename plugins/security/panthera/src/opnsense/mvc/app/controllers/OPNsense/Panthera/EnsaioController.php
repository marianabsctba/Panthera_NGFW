<?php

/*
 * Copyright (C) 2026 marianabs
 * SPDX-License-Identifier: BSD-2-Clause
 */

namespace OPNsense\Panthera;

class EnsaioController extends \OPNsense\Base\IndexController
{
    public function indexAction()
    {
        $this->view->title = 'Panthera: Ensaio';
        $this->view->pick('OPNsense/Panthera/ensaio');
    }
}
