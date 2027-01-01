<?php

/*
 * Copyright (C) 2026 marianabs
 * SPDX-License-Identifier: BSD-2-Clause
 */

namespace OPNsense\Panthera;

class AjustesController extends \OPNsense\Base\IndexController
{
    public function indexAction()
    {
        foreach (['geral', 'miragem', 'malware', 'limpeza', 'senha', 'login', 'dlp', 'inteligencia', 'avisos', 'assistente'] as $nome) {
            $this->view->setVar('form_' . $nome, $this->getForm($nome));
        }
        $this->view->formFonte = $this->getForm('fonte');
        $this->view->gradeFonte = $this->getFormGrid('fonte');
        $this->view->title = 'Panthera: Ajustes';
        $this->view->pick('OPNsense/Panthera/ajustes');
    }
}
