<?php

/*
 * Copyright (C) 2026 marianabs
 * SPDX-License-Identifier: BSD-2-Clause
 */

namespace OPNsense\Panthera;

class AplicativosController extends \OPNsense\Base\IndexController
{
    public function indexAction()
    {
        $this->view->formPolitica = $this->getForm('politica');
        $this->view->gradePolitica = $this->getFormGrid('politica');
        $this->view->title = 'Panthera: Aplicativos';
        $this->view->pick('OPNsense/Panthera/aplicativos');
    }
}
