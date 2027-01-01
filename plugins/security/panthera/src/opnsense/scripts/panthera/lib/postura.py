"""Nota de segurança da configuração, com o que corrigir e onde. Só lê o config.xml e o estado dos serviços."""
import os
import re
import subprocess
import time

from . import util

VIRADAS = {'tudo', 'any', ''}


def _sim(raiz, caminho):
    return (raiz.findtext(caminho) or '').strip() == '1'


def _regras(raiz):
    """Regras de permissão das duas telas do OPNsense, no mesmo formato."""
    for r in raiz.findall('filter/rule'):
        if r.find('disabled') is not None or (r.findtext('type') or 'pass') != 'pass':
            continue

        def lado(nome):
            no = r.find(nome)
            if no is None or no.find('any') is not None:
                return 'any'
            return no.findtext('address') or no.findtext('network') or 'any'
        yield {'if': r.findtext('interface') or '', 'de': lado('source'), 'para': lado('destination'),
               'porta': r.findtext('destination/port') or '', 'log': r.find('log') is not None, 'descr': r.findtext('descr') or ''}
    for r in raiz.findall('OPNsense/Firewall/Filter/rules/rule'):
        if (r.findtext('enabled') or '1') != '1' or (r.findtext('action') or 'pass') != 'pass':
            continue
        yield {'if': r.findtext('interface') or '', 'de': r.findtext('source_net') or 'any', 'para': r.findtext('destination_net') or 'any',
               'porta': r.findtext('destination_port') or '', 'log': r.findtext('log') == '1', 'descr': r.findtext('description') or ''}


def _rodando(processo):
    return subprocess.run(['/bin/pgrep', '-q', '-x', processo], capture_output=True).returncode == 0


def _regras_carregadas():
    try:
        return subprocess.run(['/sbin/pfctl', '-sr'], capture_output=True, text=True, timeout=10).stdout or ''
    except (OSError, subprocess.TimeoutExpired):
        return ''


def vpn_sem_inspecao(x, regras):
    """VPNs ligadas cujo tráfego não passa pelo IPS. Devolve (todas, as que escapam).
    Em netmap, o Suricata recebe os pacotes do WireGuard, mas não os do OpenVPN. Em divert, vale o que a primeira regra que libera a VPN manda."""
    vpns = [('ovpns' + (i.findtext('vpnid') or ''), 'openvpn', 'OpenVPN ' + (i.findtext('description') or i.findtext('vpnid') or ''))
            for i in x.findall('OPNsense/OpenVPN/Instances/Instance') if i.findtext('enabled') == '1' and i.findtext('role') == 'server']
    if _sim(x, 'OPNsense/wireguard/general/enabled'):
        vpns += [('wg' + (s.findtext('instance') or ''), 'wireguard', 'WireGuard ' + (s.findtext('name') or ''))
                 for s in x.findall('OPNsense/wireguard/server/servers/server') if s.findtext('enabled') == '1']
    ligado, modo = _sim(x, 'OPNsense/IDS/general/enabled'), x.findtext('OPNsense/IDS/general/mode') or 'pcap'
    nomes = {(x.findtext('interfaces/%s/if' % n) or '') for n in (x.findtext('OPNsense/IDS/general/interfaces') or '').split(',') if re.fullmatch(r'\w+', n)}

    def inspecionada(aparelho, grupo):
        if modo != 'divert':
            return aparelho in nomes and grupo == 'wireguard'
        for r in regras.splitlines():
            if re.match(r'pass in (log )?(quick )?on (%s|%s) ' % (re.escape(aparelho), grupo), r) and ' inet6 ' not in r and ' port = ' not in r:
                return ' divert-to ' in r
        return False
    return [v[2].strip() for v in vpns], [nome.strip() for aparelho, grupo, nome in vpns if not (ligado and inspecionada(aparelho, grupo))]


def sem_uso(cfg, db, agora, dias=30):
    """Regras acompanhadas há pelo menos `dias` e sem nenhum tráfego nesse tempo."""
    if db is None:
        return []
    corte = agora - dias * 86400
    paradas = {l[0] for l in db.execute('SELECT regra FROM regra_uso WHERE desde < ? AND coalesce(ultimo, 0) < ?', (corte, corte))}
    return [r.findtext('description') or 'sem nome' for r in cfg.xml.findall('OPNsense/Firewall/Filter/rules/rule') if r.get('uuid') in paradas]


def avaliar(cfg, rodando=_rodando, agora=None, db=None):
    x, agora = cfg.xml, agora or time.time()
    itens = []

    def item(codigo, area, peso, certo, titulo, porque, corrigir, tela, normas):
        itens.append({'id': codigo, 'area': area, 'peso': peso, 'certo': bool(certo), 'titulo': titulo, 'porque': porque,
                      'corrigir': corrigir, 'tela': tela, 'normas': normas})

    regras = list(_regras(x))
    wan = [r for r in regras if 'wan' in r['if'].split(',')]
    abertas = [r for r in wan if r['de'] == 'any' and r['para'] == 'any']
    admin = [r for r in wan if r['de'] == 'any' and r['porta'] in ('22', '443', '80', 'ssh', 'https', 'http') and r['para'] in ('(self)', 'wanip', 'any')]
    # a regra que o OPNsense cria para a LAN tem a própria rede como origem, não "any"
    livres = [r for r in regras if r['de'] in ('any', *r['if'].split(',')) and r['para'] == 'any' and not r['porta'] and 'wan' not in r['if'].split(',')]

    item('painel_https', 'Administração', 8, x.findtext('system/webgui/protocol') == 'https', 'Painel com HTTPS',
         'Sem HTTPS, a senha do painel passa aberta pela rede.', 'Escolha HTTPS em Protocolo.', '/system_advanced_admin.php', 'CIS 3.10, ISO A.8.24')
    item('painel_exposto', 'Administração', 10, not admin, 'Painel fechado para a internet',
         'Painel e SSH abertos na WAN são o primeiro alvo de quem invade firewall.', 'Apague a regra e use VPN para administrar.',
         '/ui/firewall/filter', 'CIS 4.4, ISO A.8.20')
    item('ssh_senha', 'Administração', 6, x.find('system/ssh/enabled') is None or x.find('system/ssh/passwordauth') is None,
         'SSH só com chave', 'Senha no SSH pode ser descoberta por tentativa.', 'Desmarque o login por senha no SSH.',
         '/system_advanced_admin.php', 'CIS 5.2, ISO A.8.5')
    item('segundo_fator', 'Administração', 8, any((a.findtext('type') or '') in ('totp', 'ldap-totp') for a in x.findall('system/authserver')),
         'Segundo fator no login', 'Com segundo fator, uma senha vazada não basta para entrar.', 'Crie um servidor Local + TOTP e use no painel.',
         '/system_authservers.php', 'CIS 6.5, ISO A.8.5')
    item('conta_propria', 'Administração', 4, len([u for u in x.findall('system/user') if u.findtext('scope') != 'system']) > 0,
         'Conta de administrador nominal', 'Com todos usando root, o registro não diz quem mudou o quê.', 'Crie uma conta para cada administrador.',
         '/ui/auth/user', 'CIS 5.4, ISO A.5.16')
    item('wan_aberta', 'Regras', 12, not abertas, 'Nenhuma regra libera tudo na WAN',
         'Uma regra assim desliga o firewall para quem vem da internet.', 'Restrinja destino e porta: ' + ', '.join(r['descr'] or 'sem nome' for r in abertas[:3]) + '.',
         '/ui/firewall/filter', 'CIS 4.4, ISO A.8.20')
    item('saida_livre', 'Regras', 5, not livres, 'Saída da rede restrita',
         'Quando tudo pode sair, um programa malicioso fala com quem quiser.', 'Libere só as portas usadas e bloqueie o resto.',
         '/ui/firewall/filter', 'CIS 4.5, ISO A.8.22')
    item('regra_sem_nome', 'Regras', 2, not [r for r in regras if not r['descr']], 'Toda regra tem descrição',
         'Regra sem descrição ninguém tem coragem de apagar.', 'Preencha a descrição das regras.', '/ui/firewall/filter', 'ISO A.8.9')

    paradas = sem_uso(cfg, db, agora)
    item('regra_sem_uso', 'Regras', 3, not paradas, 'Nenhuma regra sem uso',
         'Regra que ninguém usa há 30 dias é porta aberta sem motivo.', 'Confira e apague: ' + ', '.join(paradas[:5]) + '.',
         '/ui/firewall/filter', 'CIS 4.4, ISO A.8.9')
    ids = _sim(x, 'OPNsense/IDS/general/enabled')
    item('ips', 'Proteção', 10, ids and rodando('suricata'), 'Inspeção de tráfego ligada',
         'Sem ela, o NDR, o controle de aplicativos e o antimalware ficam cegos.', 'Use Ativar proteção na Central.', '/ui/panthera/', 'CIS 13.3, ISO A.8.16')
    item('ips_bloqueia', 'Proteção', 6, ids and (x.findtext('OPNsense/IDS/general/mode') or 'pcap') in ('netmap', 'divert'), 'IPS em modo de bloqueio',
         'No modo de observação, as regras de bloqueio só avisam.', 'Troque o modo de captura em Detecção de intrusão.', '/ui/ids', 'CIS 13.8, ISO A.8.20')
    vpns, escapam = vpn_sem_inspecao(x, _regras_carregadas())
    if vpns:
        item('vpn_inspecao', 'Proteção', 5, not escapam, 'Tráfego das VPNs inspecionado',
             'Fora da inspeção, regra de aplicativo e regra por pessoa não valem para quem está na VPN' + (': ' + ', '.join(escapam[:5]) if escapam else '') + '.',
             'Em Detecção de intrusão, use o modo Divert. Depois, na regra que libera cada rede e cada VPN, escolha Intrusion Detection no campo Divert-to.', '/ui/ids', 'CIS 13.3, ISO A.8.20')
    item('ips_regras', 'Proteção', 6, len([f for f in x.findall('OPNsense/IDS/files/file') if f.findtext('enabled') == '1']) > 0, 'Assinaturas de ataque instaladas',
         'O IPS só reconhece o que está nas assinaturas.', 'Baixe e ative as regras ET Open.', '/ui/ids#rulesets', 'CIS 13.3, ISO A.8.7')
    item('dns_filtro', 'Proteção', 5, any(b.findtext('enabled') == '1' for b in x.findall('OPNsense/unboundplus/dnsbl/blocklist')) or _sim(x, 'OPNsense/unboundplus/dnsbl/enabled'),
         'DNS bloqueia sites maliciosos', 'Barra phishing e malware antes da conexão.', 'Ative uma lista de bloqueio no Unbound.', '/ui/unbound/dnsbl', 'CIS 9.2, ISO A.8.23')
    item('dnssec', 'Proteção', 3, _sim(x, 'OPNsense/unboundplus/general/dnssec'), 'DNSSEC ligado',
         'Impede respostas de DNS falsificadas.', 'Marque DNSSEC no Unbound.', '/ui/unbound/general', 'ISO A.8.21')
    item('ndr', 'Proteção', 8, cfg.ligado, 'NDR do Panthera ligado', 'É ele que liga os pontos de um ataque dentro da rede.', 'Use Ativar proteção na Central.',
         '/ui/panthera/', 'CIS 13.6, ISO A.8.16')
    item('miragem', 'Proteção', 3, cfg.miragem, 'Iscas ligadas', 'Pegam quem já entrou, quase sem alarme falso.', 'Ligue a Miragem.', '/ui/panthera/ajustes#miragem', 'ISO A.8.16')
    item('antimalware', 'Proteção', 5, cfg.malware, 'Antimalware de rede ligado', 'Examina arquivos baixados sem criptografia.', 'Ligue o antimalware.',
         '/ui/panthera/ajustes#malware', 'CIS 10.1, ISO A.8.7')
    item('ameacas', 'Proteção', 4, cfg.inteligencia, 'Listas de ameaças ligadas', 'Avisam quando alguém fala com um endereço já conhecido como malicioso.',
         'Ligue a inteligência de ameaças.', '/ui/panthera/ajustes#inteligencia', 'ISO A.5.7')

    copias = '/conf/backup'
    recente = max((os.path.getmtime(os.path.join(copias, f)) for f in os.listdir(copias)), default=0) if os.path.isdir(copias) else 0
    remota = any(_sim(x, c) for c in ('system/remotebackup/GDriveEnabled', 'OPNsense/backup/nextcloud/enabled', 'OPNsense/GitBackup/enabled',
                                      'OPNsense/backup/git/enabled', 'OPNsense/backup/sftp/enabled'))
    item('copia_local', 'Continuidade', 3, agora - recente < 90 * 86400, 'Cópia local da configuração', 'Permite voltar atrás depois de uma mudança errada.',
         'Salve a configuração uma vez para criar a cópia.', '/diag_backup.php', 'CIS 11.2, ISO A.8.13')
    item('copia_remota', 'Continuidade', 6, remota, 'Cópia fora do firewall', 'Se o equipamento queimar, a cópia local queima junto.',
         'Configure a cópia para outro lugar.', '/diag_backup.php', 'CIS 11.4, ISO A.8.13')
    item('log_remoto', 'Continuidade', 6, any(d.findtext('enabled') == '1' for d in x.findall('OPNsense/Syslog/destinations/destination')), 'Registros enviados para fora',
         'Quem invade apaga os registros locais.', 'Envie os registros para um SIEM.', '/ui/syslog', 'CIS 8.9, ISO A.8.15')
    item('horario', 'Continuidade', 3, bool((x.findtext('system/timeservers') or '').strip()), 'Relógio sincronizado',
         'Com o relógio errado, a investigação não fecha.', 'Informe servidores de hora, como o NTP.br.', '/services_ntpd.php', 'CIS 8.4, ISO A.8.17')

    total = sum(i['peso'] for i in itens)
    ganhos = sum(i['peso'] for i in itens if i['certo'])
    nota = round(100 * ganhos / total)
    return {'nota': nota, 'conceito': next(c for n, c in ((90, 'A'), (75, 'B'), (60, 'C'), (40, 'D'), (0, 'E')) if nota >= n),
            'itens': sorted(itens, key=lambda i: (i['certo'], -i['peso'])), 'avaliado': agora}
