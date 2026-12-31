<?php

/*
 * Copyright (C) 2026 marianabs
 * SPDX-License-Identifier: BSD-2-Clause
 */

namespace OPNsense\Panthera;

class PosturaController extends \OPNsense\Base\IndexController
{
    public function indexAction()
    {
        $this->view->title = 'Panthera: Nota de segurança';
        $this->view->pick('OPNsense/Panthera/postura');
    }
}
