<?php

/*
 * Copyright (C) 2026 marianabs
 * SPDX-License-Identifier: BSD-2-Clause
 */

namespace OPNsense\Firewall\DynamicAliases;

class PantheraAliases
{
    public function collect()
    {
        $nomes = [
            'panthera_quarentena' => 'Dispositivos em quarentena',
            'panthera_bloqueio' => 'Endereços externos bloqueados',
            'panthera_indicadores' => 'Endereços das listas de ameaças',
            'panthera_risco' => 'Dispositivos com risco alto, para usar nas suas regras',
            'panthera_internas' => 'Redes internas, usada pelos domínios sem internet',
        ];
        $resultado = [];
        foreach ($nomes as $nome => $descricao) {
            $resultado[$nome] = [
                'enabled' => '1',
                'counters' => '1',
                'name' => $nome,
                'type' => 'external',
                'description' => 'Panthera: ' . $descricao,
                'content' => '',
            ];
        }
        return $resultado;
    }
}
