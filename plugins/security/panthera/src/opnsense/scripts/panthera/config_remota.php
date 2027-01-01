<?php

/*
 * Copyright (C) 2027 marianabs
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Configuração levada de um firewall para outro. Usa a mesma lista de seções que o OPNsense usa na alta disponibilidade.
 * Quem recebe guarda o que tinha, aplica e espera a confirmação. Se ela não vier, volta sozinho ao que era.
 */

require_once('config.inc');
require_once('util.inc');
require_once('plugins.inc');
require_once('interfaces.inc');
require_once('filter.inc');
require_once('system.inc');

const PASTA = '/var/db/panthera_config';
const ESPERA = 90;
/* contas, certificados e acesso ao painel nunca viajam: quem manda a configuração não pode virar administrador aqui */
const NUNCA = ['users', 'authservers', 'certs', 'ssh', 'webgui', 'virtualip', 'sysctl'];
/* costumam ser diferentes em cada lugar, então a tela não marca sozinha */
const DE_CADA_UM = ['staticroutes', 'dhcrelay', 'dnsforwarder', 'kea', 'radvd', 'openvpn', 'wireguard', 'ipsec', 'quagga', 'postfix', 'opendns', 'zabbixagent', 'syslog'];
const NOMES = [
    'aliases' => 'Apelidos', 'rules' => 'Regras de firewall', 'nat' => 'NAT', 'schedules' => 'Agendas das regras', 'categories' => 'Categorias das regras',
    'ifgroups' => 'Grupos de interfaces', 'panthera' => 'Panthera: aplicativos, domínios, limpeza e avisos', 'suricata' => 'Detecção de intrusão', 'squid' => 'Proxy',
    'dnsresolver' => 'DNS (Unbound)', 'dnsforwarder' => 'DNS e DHCP (Dnsmasq)', 'kea' => 'DHCP (Kea)', 'dhcrelay' => 'Repasse de DHCP', 'radvd' => 'Anúncios IPv6',
    'staticroutes' => 'Rotas e gateways', 'shaper' => 'Controle de banda', 'captiveportal' => 'Portal de acesso', 'cron' => 'Tarefas agendadas', 'monit' => 'Vigilância de serviços (Monit)',
    'syslog-ng' => 'Envio de registros', 'syslog' => 'NetFlow', 'ntpd' => 'Hora da rede', 'openvpn' => 'OpenVPN', 'wireguard' => 'WireGuard', 'ipsec' => 'IPsec', 'quagga' => 'Roteamento dinâmico',
    'postfix' => 'E-mail (Postfix)', 'lvtemplate' => 'Modelos do registro', 'hostwatch' => 'Descoberta de dispositivos', 'freeradius' => 'FreeRADIUS', 'nginx' => 'Nginx', 'haproxy' => 'HAProxy',
];
const SEM_SERVICO = ['postfix' => 'postfix restart', 'captiveportal' => 'captiveportal restart'];

function responder($dados)
{
    echo json_encode($dados, JSON_UNESCAPED_UNICODE | JSON_INVALID_UTF8_SUBSTITUTE);
    exit;
}

function recusar($mensagem)
{
    responder(['ok' => false, 'mensagem' => $mensagem]);
}

function versao()
{
    return preg_match('/^\d+\.\d+/', trim(shell_safe('opnsense-version -v core')), $m) ? $m[0] : '';
}

function secoes()
{
    $lista = [];
    foreach (plugins_xmlrpc_sync() as $id => $s) {
        if (!in_array($id, NUNCA)) {
            $lista[$id] = ['caminhos' => explode(',', $s['section']), 'servicos' => $s['services'] ?? [], 'nome' => NOMES[$id] ?? $s['description']];
        }
    }
    return $lista;
}

function ler_caminho($caminho)
{
    global $config;
    $no = $config;
    foreach (explode('.', $caminho) as $parte) {
        if (!is_array($no) || !array_key_exists($parte, $no)) {
            return null;
        }
        $no = $no[$parte];
    }
    if ($caminho == 'OPNsense.Panthera' && is_array($no)) {
        unset($no['frota']); /* as chaves de API dos outros firewalls ficam onde estão */
    }
    return $no;
}

function gravar_caminho($caminho, $valor)
{
    global $config;
    if ($caminho == 'OPNsense.Panthera' && is_array($valor)) {
        unset($valor['frota']);
        if (isset($config['OPNsense']['Panthera']['frota'])) {
            $valor['frota'] = $config['OPNsense']['Panthera']['frota'];
        }
    }
    $partes = explode('.', $caminho);
    $fim = array_pop($partes);
    $no = &$config;
    foreach ($partes as $parte) {
        if (!isset($no[$parte]) || !is_array($no[$parte])) {
            if ($valor === null) {
                return;
            }
            $no[$parte] = [];
        }
        $no = &$no[$parte];
    }
    if ($valor === null) {
        unset($no[$fim]);
    } else {
        $no[$fim] = $valor;
    }
}

function interfaces_daqui()
{
    global $config;
    $lista = [];
    foreach ($config['interfaces'] ?? [] as $nome => $i) {
        $lista[$nome] = (string)($i['descr'] ?? '') ?: strtoupper($nome);
    }
    return $lista;
}

/* toda folha em que aparece o nome de uma interface de lá, como opt1 ou opt1ip */
function interfaces_usadas($valor, array $de_la, array &$achadas)
{
    if (is_array($valor)) {
        foreach ($valor as $v) {
            interfaces_usadas($v, $de_la, $achadas);
        }
    } elseif (is_string($valor) && strlen($valor) < 2000) {
        foreach (explode(',', $valor) as $v) {
            $v = preg_replace('/ip$/', '', trim($v));
            if (isset($de_la[$v])) {
                $achadas[$v] = true;
            }
        }
    }
}

/* achata uma seção em itens comparáveis: cada registro vira um, cada ajuste solto vira outro */
function itens($valor, $caminho, array &$saida, $pai = '')
{
    if (!is_array($valor)) {
        $saida[$caminho] = ['nome' => $pai, 'valor' => (string)$valor];
        return;
    }
    $uuid = $valor['@attributes']['uuid'] ?? null;
    if ($uuid !== null || preg_match('/#\d+$/', $caminho)) {
        $nome = '';
        foreach (['descr', 'description', 'name', 'nome', 'hostname', 'domain', 'filename', 'sid', 'destination', 'url'] as $c) {
            if (is_string($valor[$c] ?? null) && $valor[$c] !== '') {
                $nome = $valor[$c];
                break;
            }
        }
        unset($valor['created'], $valor['updated']);
        /* sem uuid, vale o nome: pela posição, uma regra que entra no lugar de outra pareceria só uma mudança */
        $chave = $uuid ?? preg_replace('/#\d+$/', '', $caminho) . ($nome !== '' ? ":{$nome}" : '');
        for ($n = 2, $base = $chave; isset($saida[$chave]); $n++) {
            $chave = "{$base}~{$n}";
        }
        $tipo = preg_replace('/^.* › /u', '', $pai);
        $tipo = ['rule' => 'regra', 'politica' => 'regra de aplicativo', 'alias' => 'apelido', 'fonte' => 'lista de ameaças'][$tipo] ?? $tipo;
        $saida[$chave] = ['nome' => $tipo . ($nome !== '' ? ': ' . mb_substr($nome, 0, 80) : ''), 'valor' => json_encode($valor)];
        return;
    }
    foreach ($valor as $k => $v) {
        if ($k !== '@attributes' && $k !== 'created' && $k !== 'updated') {
            itens($v, is_int($k) ? "{$caminho}#{$k}" : "{$caminho}.{$k}", $saida, is_int($k) ? $pai : ($pai === '' ? '' : "{$pai} › ") . $k);
        }
    }
}

/* nome do firewall sem nada que não seja de nome: o de lá vem de fora */
function nome_limpo($nome)
{
    return mb_substr(preg_replace('/[^\p{L}\p{N} ._-]/u', '', (string)$nome), 0, 60) ?: 'outro firewall';
}

function receber($arquivo)
{
    if (!preg_match('#^/tmp/panthera_[0-9a-f]{32}$#', $arquivo) || is_link($arquivo) || !is_file($arquivo)) {
        recusar('Pedido inválido.');
    }
    $dados = json_decode(file_get_contents($arquivo), true, 64);
    @unlink($arquivo);
    if (!is_array($dados) || !is_array($dados['secoes'] ?? null) || !is_array($dados['interfaces'] ?? null) || empty($dados['secoes'])) {
        recusar('Pedido inválido.');
    }
    return $dados;
}

/* o que impede a cópia e o que merece atenção */
function conferir(array $dados)
{
    global $config;
    $daqui = secoes();
    $aqui = interfaces_daqui();
    /* quem lê está no outro firewall, então cada um aparece pelo nome, e não por aqui e lá */
    $este = nome_limpo($config['system']['hostname'] ?? '');
    $outro = nome_limpo($dados['nome'] ?? '');
    $erros = $atencao = $usadas = [];
    if (($dados['versao'] ?? '') !== versao()) {
        $erros[] = sprintf('As versões do OPNsense são diferentes: %s em %s e %s em %s.', preg_replace('/[^\d.]/', '', (string)($dados['versao'] ?? '')) ?: 'desconhecida', $outro, versao(), $este);
    }
    foreach ($dados['secoes'] as $id => $caminhos) {
        if (!isset($daqui[$id])) {
            $erros[] = in_array($id, NUNCA) ? 'Contas, certificados e acesso ao painel não podem ser recebidos.' : sprintf('O módulo de "%s" não está instalado em %s.', NOMES[$id] ?? preg_replace('/[^\w-]/', '', $id), $este);
        } elseif (!is_array($caminhos) || array_diff(array_keys($caminhos), $daqui[$id]['caminhos'])) {
            $erros[] = 'Pedido inválido.';
        } else {
            interfaces_usadas($caminhos, $dados['interfaces'], $usadas);
        }
    }
    foreach (array_keys($usadas) as $i) {
        $de_la = mb_substr((string)$dados['interfaces'][$i], 0, 60);
        if (!isset($aqui[$i])) {
            $erros[] = sprintf('A interface %s (%s) não existe em %s.', $i, $de_la, $este);
        } elseif (mb_strtolower($aqui[$i]) != mb_strtolower($de_la)) {
            $atencao[] = sprintf('A interface %s se chama %s em %s e %s em %s. Confira se é a mesma rede.', $i, $de_la, $outro, $aqui[$i], $este);
        }
    }
    return [array_values(array_unique($erros)), $atencao];
}

function estado($novo = null)
{
    $arquivo = PASTA . '/estado.json';
    if ($novo !== null) {
        if (!is_dir(PASTA)) {
            mkdir(PASTA, 0700, true);
        }
        file_put_contents($arquivo . '.novo', json_encode($novo));
        rename($arquivo . '.novo', $arquivo);
        return $novo;
    }
    return is_file($arquivo) ? (json_decode(file_get_contents($arquivo), true) ?: []) : [];
}

/* grava os valores e reinicia o que depende deles, inclusive parando o que deixou de existir */
function aplicar_valores(array $valores, array $ids, $motivo)
{
    $nomes = $extras = [];
    foreach (array_intersect_key(secoes(), array_flip($ids)) as $id => $s) {
        $nomes = array_merge($nomes, $s['servicos']);
        if (isset(SEM_SERVICO[$id])) {
            $extras[] = SEM_SERVICO[$id];
        }
    }
    $escolher = fn() => array_filter(plugins_services(), fn($s) => in_array($s['name'], $nomes));
    $chave = fn($s) => $s['name'] . '/' . ($s['id'] ?? '');
    $velhos = [];
    foreach ($escolher() as $s) {
        $velhos[$chave($s)] = $s;
    }
    OPNsense\Core\Config::getInstance()->lock();
    foreach ($valores as $caminho => $valor) {
        gravar_caminho($caminho, $valor);
    }
    write_config($motivo);
    configd_run('template reload *');
    $novos = [];
    foreach ($escolher() as $s) {
        $novos[$chave($s)] = $s;
    }
    foreach (array_diff_key($velhos, $novos) as $s) {
        foreach ($s['configd']['stop'] ?? [] as $comando) {
            configd_run($comando);
        }
    }
    /* as regras do firewall entram por último: se cortarem o acesso, o resto já está pronto para voltar */
    uasort($novos, fn($a, $b) => ($a['name'] == 'pf') <=> ($b['name'] == 'pf'));
    foreach ($novos as $s) {
        service_control_restart($s['name'], isset($s['id']) ? ['id' => $s['id']] : []);
    }
    foreach ($extras as $comando) {
        configd_run($comando);
    }
    if (in_array('pf', $nomes) || in_array('pantherad', $nomes)) {
        configd_run('filter reload');
    }
}

function vivo($e)
{
    return !empty($e['pid']) && posix_kill((int)$e['pid'], 0);
}

$comando = $argv[1] ?? '';
$pendentes = ['aplicando', 'aguardando', 'desfazendo'];

switch ($comando) {
    case 'secoes':
        $lista = [];
        foreach (secoes() as $id => $s) {
            $tem = false;
            foreach ($s['caminhos'] as $c) {
                $tem = $tem || !empty(ler_caminho($c));
            }
            if ($tem) {
                $lista[] = ['id' => $id, 'nome' => $s['nome'], 'de_cada_um' => in_array($id, DE_CADA_UM)];
            }
        }
        usort($lista, fn($a, $b) => [$a['de_cada_um'], $a['nome']] <=> [$b['de_cada_um'], $b['nome']]);
        responder(['ok' => true, 'secoes' => $lista]);
        break;
    case 'exportar':
        $saida = [];
        $todas = secoes();
        foreach (explode(',', $argv[2] ?? '') as $id) {
            if (!isset($todas[$id])) {
                recusar('Seção desconhecida.');
            }
            foreach ($todas[$id]['caminhos'] as $c) {
                $saida[$id][$c] = ler_caminho($c);
            }
        }
        responder(['ok' => true, 'versao' => versao(), 'nome' => $config['system']['hostname'] ?? '', 'interfaces' => interfaces_daqui(), 'secoes' => $saida]);
        break;
    case 'comparar':
        $dados = receber($argv[2] ?? '');
        [$erros, $atencao] = conferir($dados);
        $saida = [];
        foreach ($erros ? [] : $dados['secoes'] as $id => $caminhos) {
            $la = $aqui = [];
            foreach ($caminhos as $c => $v) {
                itens($v ?? [], $c, $la);
                itens(ler_caminho($c) ?? [], $c, $aqui);
            }
            $mudancas = [];
            foreach ($la as $k => $v) {
                if (!isset($aqui[$k])) {
                    $mudancas[] = ['tipo' => 'entra', 'nome' => $v['nome']];
                } elseif ($aqui[$k]['valor'] !== $v['valor']) {
                    $mudancas[] = ['tipo' => 'muda', 'nome' => $v['nome']];
                }
            }
            foreach (array_diff_key($aqui, $la) as $v) {
                $mudancas[] = ['tipo' => 'sai', 'nome' => $v['nome']];
            }
            $saida[] = ['id' => $id, 'nome' => secoes()[$id]['nome'], 'total' => count($mudancas), 'mudancas' => array_slice($mudancas, 0, 60)];
        }
        responder(['ok' => !$erros, 'mensagem' => implode(' ', $erros), 'atencao' => $atencao, 'secoes' => $saida]);
        break;
    case 'aplicar':
        $dados = receber($argv[2] ?? '');
        [$erros] = conferir($dados);
        if ($erros) {
            recusar(implode(' ', $erros));
        }
        $trava = fopen('/var/run/panthera_config.lock', 'c');
        if (!flock($trava, LOCK_EX | LOCK_NB)) {
            recusar('Outra configuração está sendo aplicada. Tente de novo em alguns minutos.');
        }
        $e = estado();
        if (in_array($e['fase'] ?? '', $pendentes)) {
            recusar('Outra configuração está sendo aplicada. Tente de novo em alguns minutos.');
        }
        $id = bin2hex(random_bytes(16));
        estado(['id' => $id, 'fase' => 'aplicando', 'de' => nome_limpo($dados['nome'] ?? ''), 'secoes' => array_keys($dados['secoes']), 'inicio' => time()]);
        $novo = $antes = [];
        foreach ($dados['secoes'] as $caminhos) {
            foreach ($caminhos as $c => $v) {
                $novo[$c] = $v;
                $antes[$c] = ler_caminho($c);
            }
        }
        umask(0077);
        file_put_contents(PASTA . '/novo.json', json_encode($novo));
        file_put_contents(PASTA . '/antes.json', json_encode($antes));
        flock($trava, LOCK_UN);
        mwexecf('/usr/sbin/daemon -f /usr/local/bin/php %s executar %s', [__FILE__, $id]);
        responder(['ok' => true, 'id' => $id, 'espera' => ESPERA]);
        break;
    case 'executar':
        $e = estado();
        if (($e['id'] ?? '') !== ($argv[2] ?? '-') || $e['fase'] != 'aplicando') {
            exit(1);
        }
        estado(['pid' => getmypid()] + $e);
        mwexecf('/usr/local/bin/php %s gravar novo', [__FILE__]);
        estado(['pid' => getmypid(), 'fase' => 'aguardando', 'prazo' => time() + ESPERA] + $e);
        for ($i = 0; $i < ESPERA; $i++) {
            sleep(1);
            if (is_file(PASTA . '/confirmado') && trim(file_get_contents(PASTA . '/confirmado')) === $e['id']) {
                estado(['fase' => 'pronto', 'fim' => time()] + $e);
                array_map('unlink', glob(PASTA . '/{novo,antes}.json', GLOB_BRACE));
                @unlink(PASTA . '/confirmado');
                exit;
            }
        }
        /* segue para desfazer */
    case 'desfazer':
        $e = estado();
        if (!in_array($e['fase'] ?? '', $pendentes) || !is_file(PASTA . '/antes.json')) {
            exit;
        }
        estado(['pid' => getmypid(), 'fase' => 'desfazendo'] + $e);
        mwexecf('/usr/local/bin/php %s gravar antes', [__FILE__]);
        syslog(LOG_WARNING, 'panthera: a configuração recebida não foi confirmada e foi desfeita');
        estado(['pid' => 0, 'fase' => 'desfeito', 'fim' => time()] + $e);
        array_map('unlink', glob(PASTA . '/{novo,antes}.json', GLOB_BRACE));
        break;
    case 'gravar':
        /* um processo só para isso: ele lê o config.xml como está agora */
        $e = estado();
        $qual = $argv[2] == 'novo' ? 'novo' : 'antes';
        $valores = json_decode(file_get_contents(PASTA . "/{$qual}.json"), true, 64);
        if (is_array($valores)) {
            aplicar_valores($valores, $e['secoes'], $qual == 'novo' ? sprintf('Panthera: configuração recebida de %s', $e['de'] ?: 'outro firewall') : 'Panthera: configuração recebida desfeita por falta de confirmação');
        }
        break;
    case 'situacao':
        $e = estado();
        responder(($e['id'] ?? '') === ($argv[2] ?? '-') ? ['ok' => true, 'fase' => $e['fase']] : ['ok' => false, 'mensagem' => 'Não há configuração pendente com esse número.']);
        break;
    case 'confirmar':
        $e = estado();
        if (($e['id'] ?? '') !== ($argv[2] ?? '-') || $e['fase'] != 'aguardando') {
            recusar('Não há configuração esperando confirmação.');
        }
        file_put_contents(PASTA . '/confirmado', $e['id']);
        responder(['ok' => true]);
        break;
    case 'retomar':
        /* o firewall reiniciou no meio: sem confirmação, vale o que havia antes */
        $e = estado();
        if (in_array($e['fase'] ?? '', $pendentes) && !vivo($e) && time() - ($e['inicio'] ?? 0) > 15) {
            mwexecf('/usr/sbin/daemon -f /usr/local/bin/php %s desfazer', [__FILE__]);
        }
        break;
    default:
        recusar('Pedido inválido.');
}
