<?php

/*
 * Copyright (C) 2026 marianabs
 * SPDX-License-Identifier: BSD-2-Clause
 */

function panthera_ligado()
{
    global $config;

    return !empty($config['OPNsense']['Panthera']['geral']['ligado']);
}

function panthera_services()
{
    if (!panthera_ligado()) {
        return [];
    }

    return [[
        'description' => 'Panthera NGFW',
        'configd' => [
            'restart' => ['panthera restart'],
            'start' => ['panthera start'],
            'stop' => ['panthera stop'],
        ],
        'name' => 'pantherad',
        'pidfile' => '/var/run/pantherad.pid',
    ]];
}

function panthera_cron()
{
    return [
        ['autocron' => ['/usr/local/sbin/configctl -d panthera atualizar_fontes', '17', '*/4']],
    ];
}

function panthera_xmlrpc_sync()
{
    return [[
        'description' => 'Panthera NGFW',
        'section' => 'OPNsense.Panthera',
        'id' => 'panthera',
        'services' => ['pantherad'],
    ]];
}

/**
 * Domínios virtuais: nada cruza a fronteira de um domínio, nos dois sentidos, a não ser o que foi liberado.
 */
function panthera_dominios($fw)
{
    global $config;

    $internas = [];
    foreach ($config['interfaces'] ?? [] as $nome => $interface) {
        if (!empty($interface['enable']) && $nome != 'wan' && $nome != 'lo0' && empty($interface['gateway'])) {
            $internas[] = $nome;
        }
    }
    /* pela placa e não pelo nome: com o nome, o OPNsense inclui fe80::/10 e cortaria o IPv6 local do próprio domínio */
    $rede = function ($nomes) use ($config) {
        return implode(',', array_map(fn($nome) => '(' . $config['interfaces'][$nome]['if'] . ':network)', $nomes));
    };
    $bloquear = function ($regra, $prioridade = 2) use ($fw) {
        foreach (['inet', 'inet6'] as $protocolo) {
            $fw->registerFilterRule($prioridade, $regra + [
                'ipprotocol' => $protocolo,
                'direction' => 'in',
                'type' => 'block',
                'log' => true,
                'quick' => true,
            ]);
        }
    };
    $dominios = $config['OPNsense']['Panthera']['dominios']['dominio'] ?? [];
    $dominios = isset($dominios['nome']) ? [$dominios] : $dominios;
    foreach ($dominios as $dominio) {
        $dentro = array_values(array_intersect(array_filter(explode(',', $dominio['interfaces'] ?? '')), $internas));
        if (empty($dominio['ligado']) || empty($dentro)) {
            continue;
        }
        $nome = 'Panthera domínio ' . $dominio['nome'];
        foreach (array_filter(explode(',', $dominio['compartilhados'] ?? '')) as $destino) {
            $fw->registerFilterRule(1, [
                'ipprotocol' => strpos($destino, ':') === false ? 'inet' : 'inet6', 'direction' => 'in', 'type' => 'pass', 'quick' => true,
                'statetype' => 'keep', 'interface' => implode(',', $dentro), 'to' => $destino, 'descr' => $nome . ': liberado',
            ]);
        }
        $fora = array_values(array_diff($internas, $dentro));
        if (!empty($fora)) {
            $bloquear(['interface' => implode(',', $dentro), 'to' => $rede($fora), 'descr' => $nome . ': saída para outro domínio']);
            $bloquear(['interface' => implode(',', $fora), 'to' => $rede($dentro), 'descr' => $nome . ': entrada de outro domínio']);
        }
        if (empty($dominio['gerencia'])) {
            $portas = array_unique([
                $config['system']['webgui']['port'] ?? '' ?: (($config['system']['webgui']['protocol'] ?? 'https') == 'https' ? '443' : '80'),
                $config['system']['ssh']['port'] ?? '' ?: '22',
            ]);
            /* depois da regra anti-bloqueio do OPNsense, para ninguém se trancar do lado de fora */
            foreach ($portas as $porta) {
                $bloquear(['interface' => implode(',', $dentro), 'protocol' => 'tcp', 'to' => '(self)', 'to_port' => $porta, 'descr' => $nome . ': painel do firewall'], 6);
            }
        }
        if (empty($dominio['internet'])) {
            $bloquear(['interface' => implode(',', $dentro), 'to' => '<panthera_internas>', 'to_not' => true, 'descr' => $nome . ': sem internet']);
        }
    }
}

/**
 * As tabelas começam vazias e são preenchidas pelo motor. O bloqueio vale para o que passa pelo firewall:
 * conversa direta entre dois dispositivos do mesmo segmento não passa por aqui.
 */
function panthera_firewall($fw)
{
    global $config;

    if (!panthera_ligado()) {
        return;
    }

    panthera_dominios($fw);

    if (($config['OPNsense']['Panthera']['geral']['quic'] ?? '') == 'bloquear') {
        $internas = [];
        foreach ($config['interfaces'] ?? [] as $nome => $interface) {
            if (!empty($interface['enable']) && $nome != 'wan' && $nome != 'lo0' && empty($interface['gateway'])) {
                $internas[] = $nome;
            }
        }
        /* reject e não block: o navegador percebe na hora e tenta por TLS */
        foreach (empty($internas) ? [] : ['inet', 'inet6'] as $protocolo) {
            $fw->registerFilterRule(1, [
                'ipprotocol' => $protocolo, 'interface' => implode(',', $internas), 'direction' => 'in', 'type' => 'reject', 'quick' => true, 'log' => true,
                'protocol' => 'udp', 'to' => '<panthera_internas>', 'to_not' => true, 'to_port' => '443', 'descr' => 'Panthera: QUIC bloqueado',
            ]);
        }
    }

    $login = $config['OPNsense']['Panthera']['login'] ?? [];
    if (!empty($login['ligado']) && !empty($login['radius'])) {
        foreach (array_filter(explode(',', $login['radius_clientes'] ?? '')) as $cliente) {
            $fw->registerFilterRule(2, [
                'ipprotocol' => 'inet', 'direction' => 'in', 'type' => 'pass', 'quick' => true, 'protocol' => 'udp', 'from' => $cliente,
                'to' => '(self)', 'to_port' => '1813', 'descr' => 'Panthera: login por RADIUS',
            ]);
        }
    }

    $regras = [
        ['de' => 'panthera_quarentena', 'direcao' => 'in', 'nome' => 'Panthera: dispositivo em quarentena'],
        ['para' => 'panthera_quarentena', 'direcao' => 'out', 'nome' => 'Panthera: acesso a dispositivo em quarentena'],
        ['de' => 'panthera_bloqueio', 'direcao' => 'in', 'nome' => 'Panthera: endereço bloqueado'],
        ['para' => 'panthera_bloqueio', 'direcao' => 'any', 'nome' => 'Panthera: destino bloqueado'],
        ['de' => 'panthera_indicadores', 'direcao' => 'in', 'nome' => 'Panthera: origem em lista de ameaças'],
        ['para' => 'panthera_indicadores', 'direcao' => 'any', 'nome' => 'Panthera: destino em lista de ameaças'],
    ];
    foreach ($regras as $regra) {
        foreach (['inet', 'inet6'] as $protocolo) {
            $item = [
                'ipprotocol' => $protocolo,
                'descr' => $regra['nome'],
                'direction' => $regra['direcao'],
                'type' => 'block',
                'log' => true,
                'quick' => true,
            ];
            if (isset($regra['de'])) {
                $item['from'] = "<{$regra['de']}>";
            }
            if (isset($regra['para'])) {
                $item['to'] = "<{$regra['para']}>";
            }
            $fw->registerFilterRule(1, $item);
        }
    }
}
