"""Gestão central: um Panthera acompanha e comanda outros firewalls pela API do OPNsense."""
import base64
import hashlib
import http.client
import json
import socket
import ssl
import time
from concurrent.futures import ThreadPoolExecutor
from urllib.parse import urlsplit

from .banco import guardar_estado, ler_estado

MAXIMO = 8 * 1024 * 1024


class Falha(Exception):
    pass


def _limpa(impressao):
    return ''.join(c for c in (impressao or '').lower() if c in '0123456789abcdef')


def _partes(url):
    u = urlsplit(url)
    if u.scheme != 'https' or not u.hostname:
        raise Falha('O endereço precisa começar com https://')
    return u.hostname, u.port or 443


def impressao(url):
    """SHA-256 do certificado que o firewall apresenta agora. Serve para conferir com o que aparece no próprio firewall."""
    host, porta = _partes(url)
    contexto = ssl._create_unverified_context()  # só lê o certificado; nenhuma credencial é enviada
    try:
        with socket.create_connection((host, porta), timeout=8) as s, contexto.wrap_socket(s, server_hostname=host) as t:
            return {'ok': True, 'impressao': ':'.join('%02X' % b for b in hashlib.sha256(t.getpeercert(True)).digest())}
    except OSError:
        return {'ok': False, 'mensagem': 'O firewall não respondeu nesse endereço.'}


def pedir(f, caminho, dados=None, espera=20):
    """Uma chamada à API. A chave só é enviada depois que o certificado foi conferido."""
    host, porta = _partes(f['url'])
    fixa = _limpa(f.get('impressao'))
    contexto = ssl._create_unverified_context() if fixa else ssl.create_default_context()
    c = http.client.HTTPSConnection(host, porta, context=contexto, timeout=5)  # quem está desligado não segura a tela
    try:
        c.connect()
        c.sock.settimeout(espera)
        if fixa and hashlib.sha256(c.sock.getpeercert(True)).hexdigest() != fixa:
            raise Falha('O certificado mudou. Confira no firewall antes de aceitar o novo.')
        cab = {'Authorization': 'Basic ' + base64.b64encode(('%s:%s' % (f.get('chave', ''), f.get('segredo', ''))).encode()).decode(), 'Accept': 'application/json'}
        corpo = None
        if dados is not None:
            corpo, cab['Content-Type'] = json.dumps(dados), 'application/json'
        c.request('GET' if dados is None else 'POST', '/api/' + caminho, corpo, cab)
        r = c.getresponse()
        texto = r.read(MAXIMO)
        if r.status in (401, 403):
            raise Falha('A chave de API foi recusada ou não tem permissão.')
        if r.status == 404:
            raise Falha('O Panthera não está instalado nesse firewall.')
        if r.status != 200:
            raise Falha('O firewall respondeu com o código %d.' % r.status)
        return json.loads(texto)
    except ssl.SSLCertVerificationError:
        raise Falha('O certificado não é reconhecido. Leia a impressão digital na tela e confira.') from None
    except (OSError, http.client.HTTPException):
        raise Falha('Desligado ou fora de alcance.') from None
    except ValueError:
        raise Falha('O firewall respondeu algo inesperado.') from None
    finally:
        c.close()


def _em_todos(cfg, f):
    with ThreadPoolExecutor(max_workers=16) as p:
        return list(p.map(f, cfg.frota))


def _olhar(f):
    saida = {'uuid': f['uuid'], 'nome': f['nome'], 'url': f['url'], 'ok': False}
    try:
        r = pedir(f, 'panthera/central/resumo')
        info = pedir(f, 'diagnostics/system/system_information')
        nota = pedir(f, 'panthera/central/postura')
        inc = pedir(f, 'panthera/central/incidentes')
    except Falha as e:
        return {**saida, 'mensagem': str(e)}
    abertos = inc.get('incidentes') or []
    return {**saida, 'ok': True, 'ligado': bool(r.get('ligado')), 'rodando': bool(r.get('rodando')), 'inspecao': r.get('suricata') is not False, 'versao': str((info.get('versions') or [''])[0])[:80], 'nota': nota.get('nota'), 'conceito': str(nota.get('conceito', ''))[:4],
            'abertos': len(abertos), 'graves': sum(1 for i in abertos if (i.get('risco') or 0) >= 50),
            'incidentes': [{k: i.get(k) for k in ('id', 'ip', 'nome', 'titulo', 'risco', 'atualizado')} for i in abertos[:20]]}


def situacao(db, cfg):
    """Consulta todos ao mesmo tempo. Quem não responde aparece com o último estado conhecido."""
    antes = ler_estado(db, 'frota') or {}
    lista = _em_todos(cfg, _olhar)
    for f in lista:
        if f['ok']:
            f['visto'] = time.time()
        else:
            f['visto'] = (antes.get(f['uuid']) or {}).get('visto')
    guardar_estado(db, 'frota', {f['uuid']: {'visto': f['visto']} for f in lista})
    db.commit()
    return {'ok': True, 'firewalls': lista}


def _resultado(f, funcao):
    try:
        return {'nome': f['nome'], **funcao(f)}
    except Falha as e:
        return {'nome': f['nome'], 'ok': False, 'mensagem': str(e)}


def bloquear(cfg, ip, minutos, motivo):
    def fazer(f):
        r = pedir(f, 'panthera/central/agir', {'tipo': 'bloqueio', 'alvo': ip, 'minutos': int(minutos), 'motivo': 'Gestão central: ' + motivo}, 60)
        return {'ok': bool(r.get('ok')), 'mensagem': str(r.get('mensagem', ''))[:200]}
    return _em_todos(cfg, lambda f: _resultado(f, fazer))


LIMITES = ('usuarios', 'dias', 'inicio', 'fim')


def enviar_regras(cfg, escolhidos):
    """Copia as regras de aplicativos e as listas de ameaças daqui para os outros. O que existe lá com o mesmo nome é trocado; o resto fica como está."""
    politicas = [{k: p.get(k, '') for k in ('ligada', 'nome', 'aplicativos', 'origens', 'acao', *LIMITES)} for p in cfg.politicas if not p.get('dominio')]
    fontes = [{k: p.get(k, '') for k in ('ligada', 'nome', 'tipo', 'url')} for p in cfg.fontes]

    def fazer(f):
        # um Panthera antigo guardaria a regra sem o limite de pessoa e horário, e ela passaria a valer para todos
        if any(p[k] for p in politicas for k in LIMITES) and 'usuarios' not in (pedir(f, 'panthera/ajustes/get_politica', {}).get('politica') or {}):
            raise Falha('este firewall tem uma versão do Panthera sem regras por pessoa e horário. Atualize antes de enviar')
        for classe, itens in (('politica', politicas), ('fonte', fontes)):
            la = {r.get('nome'): r.get('uuid') for r in pedir(f, 'panthera/ajustes/search_%s' % classe, {'current': 1, 'rowCount': -1}).get('rows', [])}
            for item in itens:
                caminho = 'panthera/ajustes/' + ('set_%s/%s' % (classe, la[item['nome']]) if la.get(item['nome']) else 'add_' + classe)
                r = pedir(f, caminho, {classe: item})
                if r.get('result') != 'saved':
                    motivo = '; '.join(str(v) for v in (r.get('validations') or {}).values()) or 'recusado'
                    raise Falha('%s: %s' % (item['nome'], motivo[:200]))
        pedir(f, 'panthera/servico/reconfigure', {}, 180)
        return {'ok': True, 'mensagem': 'Enviado: %d %s e %d %s.' % (len(politicas), 'regra' if len(politicas) == 1 else 'regras', len(fontes), 'lista' if len(fontes) == 1 else 'listas')}
    alvos = [f for f in cfg.frota if f['uuid'] in escolhidos]
    with ThreadPoolExecutor(max_workers=8) as p:
        return {'ok': True, 'resultados': list(p.map(lambda f: _resultado(f, fazer), alvos)), 'de_dominio': sum(1 for x in cfg.politicas if x.get('dominio'))}

