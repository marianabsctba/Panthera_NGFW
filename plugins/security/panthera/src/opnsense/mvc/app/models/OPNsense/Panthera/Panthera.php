<?php

/*
 * Copyright (C) 2026 marianabs
 * SPDX-License-Identifier: BSD-2-Clause
 */

namespace OPNsense\Panthera;

use OPNsense\Base\BaseModel;
use OPNsense\Base\Messages\Message;

class Panthera extends BaseModel
{
    public function performValidation($validateFullModel = false)
    {
        $mensagens = parent::performValidation($validateFullModel);
        foreach (array_filter(explode(',', $this->miragem->portas->getValue())) as $porta) {
            if (!ctype_digit(trim($porta)) || (int)$porta < 1 || (int)$porta > 65535) {
                $mensagens->appendMessage(new Message('Informe portas de 1 a 65535, separadas por vírgula.', 'miragem.portas'));
                break;
            }
        }
        if ($this->senha->ligado->isEqual('1') && $this->senha->dominios->isEmpty() && $this->senha->redes_windows->isEmpty()) {
            $mensagens->appendMessage(new Message('Informe o domínio de e-mail da empresa.', 'senha.dominios'));
        }
        if ($this->login->radius->isEqual('1')) {
            foreach (['radius_segredo' => 'Informe o segredo.', 'radius_clientes' => 'Informe de onde os avisos chegam.'] as $campo => $texto) {
                if ($this->login->$campo->isEmpty()) {
                    $mensagens->appendMessage(new Message($texto, 'login.' . $campo));
                }
            }
        }
        $donos = [];
        foreach ($this->dominios->dominio->iterateItems() as $dominio) {
            foreach (array_filter(explode(',', $dominio->interfaces->getValue())) as $interface) {
                if ($interface == 'wan') {
                    $mensagens->appendMessage(new Message('A WAN é a saída de todos e não entra em um domínio.', $dominio->__reference . '.interfaces'));
                } elseif (isset($donos[$interface])) {
                    $mensagens->appendMessage(new Message(
                        sprintf('Esta interface já está no domínio %s.', $donos[$interface]),
                        $dominio->__reference . '.interfaces'
                    ));
                }
                $donos[$interface] = $dominio->nome->getValue();
            }
        }
        return $mensagens;
    }
}
