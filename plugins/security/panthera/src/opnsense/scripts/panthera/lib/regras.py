"""Gera as regras do Suricata para controle de aplicativos, proteção de dados e detecções próprias."""
import json
import os
import time

from . import malware, util
from .banco import linhas

BASE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DESTINO = '/usr/local/etc/suricata/rules/panthera.rules'

INICIOS = (('programa do Windows', '4d 5a'), ('programa do Linux', '7f 45 4c 46'), ('PDF', '25 50 44 46'), ('documento do Office antigo', 'd0 cf 11 e0'),
           ('arquivo compactado', '50 4b 03 04'), ('arquivo RAR', '52 61 72 21'), ('arquivo 7-Zip', '37 7a bc af'), ('script', '23 21'), ('documento RTF', '7b 5c 72 74 66'))
EXTENSOES = ('ps1', 'vbs', 'js', 'hta', 'bat', 'cmd', 'lnk', 'iso', 'img', 'jar', 'apk', 'msi', 'one')


def catalogo():
    with open(os.path.join(BASE, 'dados', 'aplicativos.json'), encoding='utf-8') as f:
        return json.load(f)


def _texto(valor):
    """Só deixa passar o que não quebra a sintaxe da regra."""
    return ''.join(c for c in valor if c.isalnum() or c in ' .-_/()áàâãéêíóôõúçÁÀÂÃÉÊÍÓÔÕÚÇ')[:80]


def _conteudo(termo):
    return '|' + ' '.join('%02x' % b for b in termo.encode('utf-8')) + '|'


def de_aplicativos(politicas, redes_de=lambda p: p.get('origens', '').split(',')):
    apps = {a['id']: a for a in catalogo()['aplicativos']}
    sid, saida = 9110000, []
    for politica in politicas:
        if politica.get('ligada') != '1':
            continue
        redes = redes_de(politica)
        if redes is None:
            continue
        redes = [str(r) for r in util.ler_redes(redes)]
        origem = '[%s]' % ','.join(redes) if redes else '$HOME_NET'
        acao = 'drop' if politica.get('acao') == 'bloquear' else 'alert'
        for codigo in politica.get('aplicativos', '').split(','):
            app = apps.get(codigo)
            if not app:
                continue
            for dominio in app['dominios']:
                alvo = 'content:".%s"; endswith; nocase;' % dominio
                nome = 'Panthera App: %s' % _texto(app['nome'])
                for proto, campo in (('tls', 'tls.sni'), ('quic', 'quic.sni'), ('http', 'http.host'), ('dns', 'dns.query')):
                    fluxo = '' if proto in ('dns', 'quic') else ' flow:established,to_server;'
                    host = alvo.replace(' nocase;', '') if campo == 'http.host' else alvo
                    saida.append('%s %s %s any -> any any (msg:"%s";%s %s; dotprefix; %s classtype:policy-violation; sid:%d; rev:1;)'
                                 % (acao, proto, origem, nome, fluxo, campo, host, sid))
                    sid += 1
    return saida


def de_dados(cfg):
    if not cfg.dlp:
        return []
    expressoes = {
        'cpf': (9100000, 'CPF', r'/(?<![\d.])\d{3}\.?\d{3}\.?\d{3}-?\d{2}(?!\d)/'),
        'cnpj': (9100001, 'CNPJ', r'/(?<![\w.])[0-9A-Z]{2}\.?[0-9A-Z]{3}\.?[0-9A-Z]{3}\/?[0-9A-Z]{4}-?\d{2}(?!\d)/i'),
        'cartao': (9100002, 'cartão', r'/(?<![\d.])[3-6]\d{3}(?:[ -]?\d{4}){2}[ -]?\d{1,7}(?!\d)/'),
    }
    saida = []
    for tipo in cfg.dlp_tipos:
        if tipo in expressoes:
            sid, nome, exp = expressoes[tipo]
            # Sempre alerta: o dígito verificador é conferido depois, no motor, e só então vira sinal.
            saida.append('alert http $HOME_NET any -> $EXTERNAL_NET any (msg:"Panthera DLP: %s"; flow:established,to_server; '
                         'http.request_body; pcre:"%s"; classtype:policy-violation; sid:%d; rev:1;)' % (nome, exp.replace(';', r'\x3b'), sid))
    acao = 'drop' if cfg.dlp_bloquear else 'alert'
    for i, termo in enumerate(cfg.dlp_termos[:99]):
        saida.append('%s http $HOME_NET any -> $EXTERNAL_NET any (msg:"Panthera DLP: termo %s"; flow:established,to_server; '
                     'http.request_body; content:"%s"; nocase; classtype:policy-violation; sid:%d; rev:1;)'
                     % (acao, _texto(termo), _conteudo(termo), 9100900 + i))
    return saida


def proprias(cfg):
    saida = [
        'alert tcp $HOME_NET any -> any any (msg:"Panthera: Mineração por Stratum"; flow:established,to_server; '
        'content:"|22|method|22|"; content:"mining.subscribe"; distance:0; within:40; classtype:policy-violation; sid:9101000; rev:1;)',
        'alert tcp $HOME_NET any -> any any (msg:"Panthera: Mineração de Monero"; flow:established,to_server; '
        'content:"|22|login|22|"; content:"|22|agent|22|"; distance:0; content:"|22|jsonrpc|22|"; '
        'classtype:policy-violation; sid:9101001; rev:1;)',
        'alert ftp $HOME_NET any -> any any (msg:"Panthera: Senha enviada por FTP sem criptografia"; flow:established,to_server; '
        'content:"PASS "; nocase; depth:5; classtype:policy-violation; sid:9101100; rev:1;)',
        'alert http $HOME_NET any -> any any (msg:"Panthera: Senha enviada por HTTP sem criptografia"; flow:established,to_server; '
        'http.header; content:"Authorization|3a 20|Basic "; nocase; classtype:policy-violation; sid:9101101; rev:1;)',
        'alert tcp $HOME_NET any -> any 23 (msg:"Panthera: Sessão Telnet sem criptografia"; flow:established,to_server; '
        'dsize:>0; threshold:type limit,track by_src,count 1,seconds 3600; classtype:policy-violation; sid:9101102; rev:1;)',
    ]
    if cfg.quic == 'bloquear':
        # O firewall corta a porta 443. O Suricata só reconhece QUIC nela, então nas outras vale o primeiro pacote: cabeçalho longo, versão e 1200 bytes.
        for i, versao in enumerate(('00 00 00 01', '6b 33 43 cf')):
            saida.append('drop udp $HOME_NET any -> $EXTERNAL_NET any (msg:"Panthera: QUIC bloqueado"; dsize:>1199; byte_test:1,&,128,0; content:"|%s|"; offset:1; depth:4; '
                         'classtype:policy-violation; sid:%d; rev:1;)' % (versao, 9101200 + i))
    if cfg.malware:
        # Pelos primeiros bytes e pela extensão: a libmagic erra o tipo de arquivos pequenos ou montados de propósito.
        sid = 9102000
        for proto in ('http', 'smtp', 'smb', 'ftp-data'):
            for nome, inicio in INICIOS:
                saida.append('alert %s any any -> any any (msg:"Panthera: guardar %s"; file.data; content:"|%s|"; startswith; '
                             'filestore; noalert; sid:%d; rev:1;)' % (proto, nome, inicio, sid))
                sid += 1
            for extensao in EXTENSOES:
                saida.append('alert %s any any -> any any (msg:"Panthera: guardar .%s"; file.name; content:".%s"; nocase; endswith; '
                             'filestore; noalert; sid:%d; rev:1;)' % (proto, extensao, extensao, sid))
                sid += 1
        if cfg.malware_bloquear:
            for j, proto in enumerate(('http', 'smtp', 'smb', 'ftp-data')):
                saida.append('drop %s any any -> any any (msg:"Panthera Antimalware: arquivo bloqueado"; '
                             'filesha256:%s; classtype:trojan-activity; sid:%d; rev:1;)' % (proto, malware.LISTA, 9103000 + j))
    return saida


def gerar(cfg):
    corpo = ['# Gerado pelo Panthera NGFW. Mudanças feitas aqui são perdidas.']
    if cfg.ligado:
        corpo += proprias(cfg) + de_dados(cfg) + de_aplicativos(cfg.politicas, cfg.redes_da_politica)
    return '\n'.join(corpo) + '\n'


def aplicativos_vistos(db, horas):
    dominios = {d: a for a in catalogo()['aplicativos'] for d in a['dominios']}
    vistos = {}
    for l in linhas(db, 'SELECT nome, origem, sum(vezes) AS n FROM nome WHERE hora > ? GROUP BY nome, origem', (int(time.time() // 3600) - horas,)):
        partes = l['nome'].split('.')
        app = next((dominios[c] for c in ('.'.join(partes[i:]) for i in range(len(partes) - 1)) if c in dominios), None)
        if app:
            v = vistos.setdefault(app['id'], {'id': app['id'], 'nome': app['nome'], 'categoria': app['categoria'], 'vezes': 0, 'origens': set()})
            v['vezes'] += l['n']
            v['origens'].add(l['origem'])
    for v in vistos.values():
        v['dispositivos'] = len(v.pop('origens'))
    return sorted(vistos.values(), key=lambda v: -v['vezes'])
