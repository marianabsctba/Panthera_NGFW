"""Alta disponibilidade: bloqueios e quarentenas valem nos dois firewalls do par, para a proteção não sumir na troca."""
import json
import os
import subprocess
import time

from . import presenca, resposta, util
from .banco import linhas

ENVIO = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), 'ha_par.php')
FOLGA = 5
CAMPOS = ('quando', 'tipo', 'alvo', 'motivo', 'autor', 'expira', 'desfeita')


def destino(cfg):
    """Endereço do outro firewall, se este é o que envia a configuração."""
    return (cfg.xml.findtext('hasync/synchronizetoip') or '').strip()


def reserva(saida=None):
    """Verdadeiro quando este firewall está de reserva em todos os endereços CARP."""
    if saida is None:
        saida = subprocess.run(['/sbin/ifconfig'], capture_output=True, text=True).stdout
    papeis = [l.split()[1] for l in saida.splitlines() if l.strip().startswith('carp:') and len(l.split()) > 1]
    return bool(papeis) and 'MASTER' not in papeis


def estado(db):
    """A última decisão sobre cada endereço, inclusive as desfeitas: sem elas, o par traria de volta o que foi liberado."""
    acoes = linhas(db, 'SELECT %s FROM acao WHERE id IN (SELECT max(id) FROM acao GROUP BY tipo, alvo) ORDER BY id DESC LIMIT 5000' % ', '.join(CAMPOS))
    return acoes + [{'presenca': linhas(db, 'SELECT ip, usuario, quando, fonte FROM presenca')}]


def _instante(a):
    return max(a['quando'], a['desfeita'] or 0)


def _valida(a):
    numero = lambda v: isinstance(v, (int, float)) and not isinstance(v, bool)  # noqa: E731
    return isinstance(a, dict) and a.get('tipo') in ('quarentena', 'bloqueio') and isinstance(a.get('alvo'), str) and util.endereco(a['alvo']) is not None \
        and numero(a.get('quando')) and all(a.get(c) is None or numero(a[c]) for c in ('expira', 'desfeita'))


def juntar(db, cfg, recebidas):
    """Fica com a decisão mais recente sobre cada endereço. Devolve quantas mudaram aqui."""
    agora, novas, mexidos = time.time(), [], set()
    for a in recebidas if cfg.login and isinstance(recebidas, list) else []:
        if isinstance(a, dict) and 'presenca' in a:
            presenca.juntar(db, cfg, a['presenca'], cfg.enderecos_proprios())
    for a in recebidas if isinstance(recebidas, list) else []:
        if not _valida(a) or a['quando'] > agora + 300 or (a.get('desfeita') or 0) > agora + 300:
            continue
        a = {**{c: None for c in CAMPOS}, **a}
        daqui = db.execute('SELECT * FROM acao WHERE tipo = ? AND alvo = ? ORDER BY id DESC LIMIT 1', (a['tipo'], a['alvo'])).fetchone()
        if daqui and _instante(a) <= _instante(daqui):
            continue
        viva = not a['desfeita'] and (a['expira'] is None or a['expira'] > agora)
        if viva and resposta.protegido(a['alvo'], cfg):
            continue
        db.execute('UPDATE acao SET desfeita = ? WHERE tipo = ? AND alvo = ? AND desfeita IS NULL AND (expira IS NULL OR expira > ?)', (_instante(a), a['tipo'], a['alvo'], agora))
        if not daqui or a['quando'] != daqui['quando']:
            db.execute('INSERT INTO acao (quando, tipo, alvo, motivo, autor, expira, desfeita) VALUES (?, ?, ?, ?, ?, ?, ?)',
                       (a['quando'], a['tipo'], a['alvo'], str(a['motivo'] or '')[:300], str(a['autor'] or '')[:80], a['expira'], a['desfeita']))
        mexidos.add(a['tipo'])
        if viva:
            novas.append(a['alvo'])
    db.commit()
    for tipo in mexidos:
        resposta.sincronizar(db, tipo)
    for ip in novas:
        resposta.derrubar_conexoes(ip)
    return len(mexidos)


def conversar(db, cfg):
    """Manda as decisões daqui e recebe as de lá, pelo mesmo canal e com a mesma conta da sincronização do OPNsense. Devolve um aviso, se houver."""
    antes = time.time()
    r = subprocess.run(['/usr/local/bin/php', ENVIO], input=json.dumps(estado(db)), capture_output=True, text=True, timeout=40)
    depois = time.time()
    dados = json.loads(r.stdout or 'null')
    if not isinstance(dados, list):
        raise ValueError((dados or {}).get('mensagem', 'sem resposta') if isinstance(dados, dict) else 'sem resposta')
    juntar(db, cfg, dados)
    la = next((a['relogio'] for a in dados if isinstance(a, dict) and isinstance(a.get('relogio'), float)), None)
    if la is not None and not antes - FOLGA < la < depois + FOLGA:
        return 'os relógios dos dois firewalls não batem, e vale a decisão mais recente. Confira a hora em Serviços, Hora da rede'
    return None
