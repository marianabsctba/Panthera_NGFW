#!/usr/local/bin/python3
"""Comandos usados pela tela, sempre com resposta em JSON."""
import json
import os
import re
import signal
import socket
import subprocess
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from lib import assistente, avisos, banco, cdr, correlacao, ensaio, frota, ha, inteligencia, postura, presenca, regras, relatorio, resposta  # noqa: E402
from lib.config import Config  # noqa: E402
from lib.detectores import CATALOGO  # noqa: E402
from lib.regras import aplicativos_vistos  # noqa: E402

BASE = os.path.dirname(os.path.abspath(__file__))
PID = '/var/run/pantherad.pid'


def _rodando():
    try:
        with open(PID) as f:
            os.kill(int(f.read()), 0)
        return True
    except (OSError, ValueError):
        return False


def _avisar_servico():
    try:
        with open(PID) as f:
            os.kill(int(f.read()), signal.SIGHUP)
    except (OSError, ValueError):
        pass


def _nomes(db):
    return {a['ip']: a for a in banco.linhas(db, 'SELECT ip, nome, usuario FROM ativo')}


def resumo(db, cfg):
    agora, hora = time.time(), int(time.time() // 3600)
    ids = subprocess.run(['/bin/pgrep', '-q', '-x', 'suricata'], capture_output=True).returncode == 0
    nota = postura.avaliar(cfg, db=db)
    por_hora = {l['hora']: l for l in banco.linhas(
        db, 'SELECT hora, sum(enviados) AS enviados, sum(recebidos) AS recebidos, sum(conexoes) AS conexoes FROM conversa WHERE hora > ? GROUP BY hora', (hora - 24,))}
    return {
        'ligado': cfg.ligado, 'rodando': _rodando(), 'conter': cfg.conter, 'suricata': ids,
        'bloqueia': (cfg.xml.findtext('OPNsense/IDS/general/mode') or 'pcap') in ('netmap', 'divert'),
        'batida': banco.ler_estado(db, 'batida', {}), 'inicio': banco.ler_estado(db, 'inicio'),
        'nota': nota['nota'], 'conceito': nota['conceito'], 'pendencias': sum(not i['certo'] for i in nota['itens']),
        'incidentes': banco.linhas(db, "SELECT i.*, a.nome, a.usuario FROM incidente i LEFT JOIN ativo a ON a.ip = i.ip "
                                       "WHERE i.estado = 'aberto' ORDER BY i.risco DESC, i.atualizado DESC LIMIT 6"),
        'abertos': db.execute("SELECT count(*) FROM incidente WHERE estado = 'aberto' AND risco >= 20").fetchone()[0],
        'dispositivos': db.execute('SELECT count(*) FROM ativo WHERE ultimo > ?', (agora - 86400,)).fetchone()[0],
        'em_quarentena': len(resposta.ativas(db, 'quarentena')), 'bloqueados': len(resposta.ativas(db, 'bloqueio')),
        'arquivos': {l['veredito']: l['n'] for l in banco.linhas(db, 'SELECT veredito, count(*) AS n FROM arquivo WHERE quando > ? GROUP BY veredito', (agora - 86400,))},
        'indicadores': db.execute('SELECT count(*) FROM indicador').fetchone()[0],
        'trafego': [{'hora': h * 3600, **{k: por_hora.get(h, {}).get(k) or 0 for k in ('enviados', 'recebidos', 'conexoes')}} for h in range(hora - 23, hora + 1)],
        'aplicativos': aplicativos_vistos(db, 24)[:8],
        'maiores': banco.linhas(db, 'SELECT c.origem AS ip, a.nome, a.usuario, sum(c.enviados) AS enviados, sum(c.recebidos) AS recebidos FROM conversa c '
                                    'LEFT JOIN ativo a ON a.ip = c.origem WHERE c.hora > ? GROUP BY c.origem ORDER BY sum(c.enviados + c.recebidos) DESC LIMIT 8', (hora - 24,)),
    }


def incidentes(db, cfg, estado='aberto'):
    lista = banco.linhas(db, 'SELECT i.*, a.nome, a.usuario, (SELECT count(*) FROM sinal s WHERE s.incidente = i.id) AS sinais FROM incidente i '
                             'LEFT JOIN ativo a ON a.ip = i.ip ' + ('' if estado == 'todos' else 'WHERE i.estado = ? ') +
                         'ORDER BY i.risco DESC, i.atualizado DESC LIMIT 500', () if estado == 'todos' else (estado,))
    presos = {a['alvo'] for a in resposta.ativas(db, 'quarentena')}
    for i in lista:
        i['quarentena'] = i['ip'] in presos
        i['dominio'] = cfg.dominio_de(i['ip'])
    return {'incidentes': lista, 'dominios': [d['nome'] for d in cfg.dominios]}


def incidente(db, cfg, numero):
    linha = db.execute('SELECT i.*, a.nome, a.usuario, a.mac, a.primeiro AS visto_desde FROM incidente i LEFT JOIN ativo a ON a.ip = i.ip WHERE i.id = ?',
                       (int(numero),)).fetchone()
    if linha is None:
        return {'ok': False, 'mensagem': 'Incidente não encontrado.'}
    sinais = banco.linhas(db, 'SELECT * FROM sinal WHERE incidente = ?', (int(numero),))
    alvos = {}
    for s in sinais:
        destino = json.loads(s['detalhe'] or '{}').get('destino') or s['alvo']
        if resposta.util.endereco(destino) and not resposta.util.em_redes(destino, resposta.util.ler_redes(cfg.redes)):
            alvos[destino] = s['alvo']
    presas = {a['alvo']: a for a in resposta.ativas(db)}
    return {'ok': True, 'incidente': dict(linha), 'etapas': correlacao.historia(sinais), 'recomendacoes': correlacao.recomendacoes(sinais),
            'quarentena': presas.get(linha['ip']), 'destinos': [{'ip': ip, 'nome': n, 'bloqueio': presas.get(ip)} for ip, n in alvos.items()]}


def mudar_incidente(db, cfg, numero, estado):
    if estado not in ('aberto', 'resolvido', 'falso'):
        return {'ok': False, 'mensagem': 'Estado desconhecido.'}
    db.execute('UPDATE incidente SET estado = ? WHERE id = ?', (estado, int(numero)))
    if not db.execute('SELECT 1 FROM incidente WHERE id = ?', (int(numero),)).fetchone():
        return {'ok': False, 'mensagem': 'Incidente não encontrado.'}
    correlacao.atualizar(db, int(numero))
    db.commit()
    return {'ok': True}


def silenciar(db, cfg, numero, alcance):
    """Deixa de avisar sobre um sinal: só para este dispositivo e destino, ou para o destino em toda a rede."""
    s = db.execute('SELECT * FROM sinal WHERE id = ?', (int(numero),)).fetchone()
    if s is None:
        return {'ok': False, 'mensagem': 'Sinal não encontrado.'}
    if alcance == 'todos' and not s['alvo']:
        return {'ok': False, 'mensagem': 'Este sinal não tem destino, então só pode ser silenciado para o dispositivo.'}
    ip = '' if alcance == 'todos' else s['ip']
    db.execute('INSERT INTO silencio (detector, ip, alvo, quando, motivo) VALUES (?, ?, ?, ?, ?)', (s['detector'], ip, s['alvo'], time.time(), s['titulo']))
    db.execute('DELETE FROM sinal WHERE detector = ? AND alvo = ? AND (? = \'\' OR ip = ?)', (s['detector'], s['alvo'], ip, ip))
    if db.execute('SELECT 1 FROM sinal WHERE incidente = ?', (s['incidente'],)).fetchone():
        correlacao.atualizar(db, s['incidente'])
    else:
        db.execute("UPDATE incidente SET estado = 'falso', risco = 0 WHERE id = ?", (s['incidente'],))
        db.execute('UPDATE ativo SET risco = 0 WHERE ip = ?', (s['ip'],))
    db.commit()
    return {'ok': True}


def silencios(db, cfg):
    return {'silencios': [{**s, 'nome': CATALOGO[s['detector']][2]} for s in banco.linhas(db, 'SELECT * FROM silencio ORDER BY id DESC')]}


def reativar(db, cfg, numero):
    db.execute('DELETE FROM silencio WHERE id = ?', (int(numero),))
    db.commit()
    return {'ok': True}


def dispositivos(db, cfg):
    hora = int(time.time() // 3600) - 24
    presos = {a['alvo'] for a in resposta.ativas(db, 'quarentena')}
    lista = banco.linhas(db, 'SELECT a.*, t.enviados, t.recebidos, t.destinos FROM ativo a LEFT JOIN (SELECT origem, sum(enviados) AS enviados, '
                             'sum(recebidos) AS recebidos, count(DISTINCT destino) AS destinos FROM conversa WHERE hora > ? GROUP BY origem) t '
                             'ON t.origem = a.ip ORDER BY a.risco DESC, a.ultimo DESC LIMIT 5000', (hora,))
    for a in lista:
        a['quarentena'] = a['ip'] in presos
        a['dominio'] = cfg.dominio_de(a['ip'])
    return {'dispositivos': lista, 'dominios': [d['nome'] for d in cfg.dominios]}


def dispositivo(db, cfg, ip):
    hora = int(time.time() // 3600) - 24 * 7
    linha = db.execute('SELECT * FROM ativo WHERE ip = ?', (ip,)).fetchone()
    if linha is None:
        return {'ok': False, 'mensagem': 'Dispositivo não encontrado.'}
    return {'ok': True, 'dispositivo': dict(linha),
            'destinos': banco.linhas(db, 'SELECT c.destino, c.porta, max(c.app) AS app, sum(c.conexoes) AS conexoes, sum(c.enviados) AS enviados, sum(c.recebidos) AS recebidos, '
                                         '(SELECT n.nome FROM nome n WHERE n.origem = c.origem AND n.destino = c.destino LIMIT 1) AS nome FROM conversa c '
                                         'WHERE c.origem = ? AND c.hora > ? GROUP BY c.destino, c.porta ORDER BY sum(c.enviados + c.recebidos) DESC LIMIT 50', (ip, hora)),
            'nomes': banco.linhas(db, 'SELECT nome, sum(vezes) AS vezes, max(hora) * 3600 AS ultima FROM nome WHERE origem = ? AND hora > ? GROUP BY nome ORDER BY vezes DESC LIMIT 50', (ip, hora)),
            'incidentes': banco.linhas(db, 'SELECT * FROM incidente WHERE ip = ? ORDER BY id DESC LIMIT 20', (ip,))}


def arquivos(db, cfg):
    return {'arquivos': banco.linhas(db, "SELECT * FROM arquivo ORDER BY veredito = 'limpo', quando DESC LIMIT 1000")}


def acoes(db, cfg):
    agora = time.time()
    lista = banco.linhas(db, 'SELECT * FROM acao ORDER BY id DESC LIMIT 500')
    for a in lista:
        a['ativa'] = a['desfeita'] is None and (a['expira'] is None or a['expira'] > agora)
    return {'acoes': lista}


def agir(db, cfg, tipo, alvo, minutos, autor, motivo):
    return resposta.aplicar(db, cfg, tipo, alvo, motivo, autor, int(minutos) or None)


def desfazer(db, cfg, numero):
    return resposta.desfazer(db, int(numero))


def opcoes_aplicativos(db, cfg):
    print(json.dumps({a['id']: '%s: %s' % (a['categoria'], a['nome']) for a in regras.catalogo()['aplicativos']}, ensure_ascii=False))


def catalogo(db, cfg):
    vistos = {v['id']: v for v in aplicativos_vistos(db, 24 * 7)}
    return {'aplicativos': [{**a, 'vezes': vistos.get(a['id'], {}).get('vezes', 0), 'dispositivos': vistos.get(a['id'], {}).get('dispositivos', 0)}
                            for a in regras.catalogo()['aplicativos']]}


def maquina(db, cfg):
    memoria = int(subprocess.run(['/sbin/sysctl', '-n', 'hw.physmem'], capture_output=True, text=True).stdout or 0)
    try:
        with open('/var/run/dmesg.boot', encoding='utf-8', errors='replace') as f:
            vetorial = 'SSSE3' in f.read()
    except OSError:
        vetorial = False
    return {'ok': True, 'memoria_mb': memoria >> 20, 'vetorial': vetorial}


def modulos(db, cfg):
    with open(os.path.join(BASE, 'dados', 'modulos.json'), encoding='utf-8') as f:
        lista = json.load(f)['modulos']
    instalados = set(subprocess.run(['/usr/local/sbin/pkg-static', 'query', '%n'], capture_output=True, text=True).stdout.split())
    for m in lista:
        m['instalado'] = m['origem'] != 'pacote' or m['pacote'] in instalados
    return {'modulos': lista}


def fontes(db, cfg):
    return {'fontes': banco.linhas(db, 'SELECT * FROM fonte ORDER BY nome')}


def atualizar_fontes(db, cfg):
    if not cfg.ligado or not cfg.inteligencia:
        return {'ok': True, 'fontes': []}
    lista = inteligencia.atualizar(db, cfg)
    if cfg.inteligencia_bloquear:
        ips = [l['valor'] for l in banco.linhas(db, "SELECT valor FROM indicador WHERE tipo = 'ip'")
               if not resposta.util.em_redes(l['valor'].split('/')[0], resposta.util.ler_redes(cfg.excecoes))]
        resposta.trocar_tabela('indicadores', ips)
    else:
        resposta.trocar_tabela('indicadores', [])
    _avisar_servico()
    return {'ok': True, 'fontes': lista}


def limpar(db, cfg, caminho, nome):
    """Limpa um documento enviado pela tela. Escreve por cima do mesmo arquivo temporário, que é da própria tela."""
    if not re.fullmatch(r'/tmp/panthera_[0-9a-f]{32}', caminho):
        return {'ok': False, 'mensagem': 'Pedido inválido.'}
    with open(os.open(caminho, os.O_RDWR | os.O_NOFOLLOW), 'r+b') as f:
        dados = f.read()
        if cdr.tipo(dados) is None:
            return {'ok': False, 'mensagem': 'Só dá para limpar PDF, Word, Excel, PowerPoint e RTF.'}
        try:
            novo, saiu = cdr.limpar(dados)
        except cdr.NaoDeu as erro:
            return {'ok': False, 'mensagem': 'Não foi possível limpar: %s.' % erro}
        f.seek(0)
        f.write(novo)
        f.truncate()
    return {'ok': True, 'nome': nome, 'removido': saiu}


def limpeza(db, cfg):
    """Situação da limpeza: o serviço, o proxy e a inspeção de HTTPS."""
    try:
        with socket.create_connection(('127.0.0.1', 1345), timeout=2):
            servico = True
    except OSError:
        servico = False
    proxy = cfg.xml.find('OPNsense/proxy')
    ler = lambda c: (proxy.findtext(c) or '') if proxy is not None else ''  # noqa: E731
    return {'ok': True, 'ligada': cfg.cdr, 'servico': servico, 'instalado': os.path.exists('/usr/local/sbin/squid'), 'proxy': ler('general/enabled') == '1',
            'quic': cfg.quic == 'bloquear', 'correio': cfg.xml.findtext('OPNsense/postfix/general/enabled') == '1', 'email': cfg.cdr_email, 'senha': cfg.senha,
            'senha_no_proxy': ler('forward/icap/enable') == '1' and '127.0.0.1:1345' in ler('forward/icap/RequestURL'), 'ligado_no_proxy': ler('forward/icap/enable') == '1' and '127.0.0.1:1345' in ler('forward/icap/ResponseURL'), 'https': ler('forward/sslbump') == '1' and ler('forward/sslurlonly') != '1',
            'limpos': db.execute("SELECT count(*) FROM arquivo WHERE veredito = 'desarmado'").fetchone()[0]}


def _arquivo_recebido(caminho):
    if not re.fullmatch(r'/tmp/panthera_[0-9a-f]{32}', caminho):
        raise ValueError(caminho)
    with open(os.open(caminho, os.O_RDONLY | os.O_NOFOLLOW), encoding='utf-8') as f:
        return json.load(f)


def login_receber(db, cfg, caminho):
    """O controlador de domínio contou quem entrou."""
    eventos = _arquivo_recebido(caminho)
    if not (cfg.ligado and cfg.login):
        return {'ok': False, 'mensagem': 'O reconhecimento de login está desligado nos ajustes do Panthera.'}
    return {'ok': True, 'valeram': presenca.anotar(db, cfg, eventos, 'windows', cfg.enderecos_proprios())}


def logins(db, cfg):
    grupos = banco.ler_estado(db, 'grupos_ad') or {}
    return {'ok': True, 'ligado': cfg.ligado and cfg.login, 'radius': cfg.login_radius, 'diretorio': cfg.login_diretorio,
            'pessoas': banco.linhas(db, "SELECT p.ip, p.usuario, p.quando, p.fonte, a.nome FROM presenca p LEFT JOIN ativo a ON a.ip = p.ip WHERE p.usuario != '' AND p.quando > ? "
                                        'ORDER BY p.quando DESC LIMIT 300', (time.time() - cfg.login_validade,)),
            'fontes': {f: (banco.ler_estado(db, 'presenca_' + f) or {}).get('visto') for f in ('windows', 'radius')},
            'grupos': [{'nome': n, 'membros': len(m)} for n, m in sorted((grupos.get('grupos') or {}).items())], 'grupos_lidos': grupos.get('quando'), 'erro': grupos.get('erro')}


def avisos_enviados(db, cfg):
    return {'ok': True, 'canais': avisos.canais(cfg), 'avisos': banco.linhas(db, 'SELECT quando, canal, assunto, enviado, tentativas, erro FROM aviso ORDER BY id DESC LIMIT 15')}


def ha_receber(db, cfg, caminho):
    """O outro firewall do par mandou as decisões dele. Devolve as daqui antes de juntar, para os dois chegarem ao mesmo estado."""
    recebidas = _arquivo_recebido(caminho)
    daqui = ha.estado(db) + [{'relogio': time.time()}]
    ha.juntar(db, cfg, recebidas)
    return daqui


COMANDOS = {
    'logins': logins, 'login_receber': login_receber, 'config_comparar_la': lambda db, cfg, escolhidos, secoes: frota.comparar_config(cfg, escolhidos.split(','), secoes),
    'config_enviar': lambda db, cfg, escolhidos, secoes: frota.enviar_config(db, cfg, escolhidos.split(','), secoes), 'config_envio': lambda db, cfg: {'ok': True, **(banco.ler_estado(db, 'config_envio') or {})},
    'avisos': avisos_enviados, 'testar_avisos': avisos.testar, 'ha_receber': ha_receber,
    'limpar': limpar, 'limpeza': limpeza, 'perguntar': lambda db, cfg, texto: assistente.perguntar(db, cfg, texto), 'frota': frota.situacao,
    'frota_bloquear': lambda db, cfg, ip, minutos, autor: {'ok': True, 'aqui': resposta.aplicar(db, cfg, 'bloqueio', ip, 'Gestão central', autor, int(minutos) or None),
                                                           'resultados': frota.bloquear(cfg, ip, minutos, autor)},
    'frota_enviar': lambda db, cfg, escolhidos: frota.enviar_regras(cfg, escolhidos.split(',')), 'frota_impressao': lambda db, cfg, url: frota.impressao(url),
    'resumo': resumo, 'incidentes': incidentes, 'incidente': incidente, 'mudar_incidente': mudar_incidente, 'silenciar': silenciar,
    'silencios': silencios, 'reativar': reativar, 'dispositivos': dispositivos, 'dispositivo': dispositivo, 'arquivos': arquivos, 'acoes': acoes,
    'agir': agir, 'desfazer': desfazer, 'opcoes_aplicativos': opcoes_aplicativos, 'catalogo': catalogo, 'modulos': modulos, 'fontes': fontes,
    'maquina': maquina, 'atualizar_fontes': atualizar_fontes, 'postura': lambda db, cfg: postura.avaliar(cfg, db=db),
    'relatorio': lambda db, cfg, dias: relatorio.gerar(db, cfg, dias, aplicativos_vistos),
    'ensaio': lambda db, cfg, tipo, valor, origens='', dias='7': ensaio.ensaiar(db, tipo, valor, origens, min(90, int(dias))),
}


def main():
    try:
        r = COMANDOS[sys.argv[1]](banco.abrir(), Config(), *sys.argv[2:])
    except frota.Falha as erro:
        r = {'ok': False, 'mensagem': str(erro)}
    except (KeyError, IndexError, TypeError, ValueError):
        r = {'ok': False, 'mensagem': 'Pedido inválido.'}
    if r is not None:
        print(json.dumps(r, ensure_ascii=False))


if __name__ == '__main__':
    main()
