"""Junta sinais do mesmo dispositivo em um incidente, dá a nota de risco e conta a história."""
import json
import time

from .banco import linhas
from .detectores import CATALOGO, FASES

MEIA_VIDA = 24 * 3600
JANELA = 72 * 3600
NOME_FASE = {'inventario': 'Inventário', 'reconhecimento': 'Reconhecimento', 'acesso': 'Acesso',
             'execucao': 'Execução', 'comando': 'Comando e controle', 'lateral': 'Movimento lateral',
             'exfiltracao': 'Exfiltração'}


def calcular_risco(sinais, agora):
    """Cada detector conta uma vez, pelo sinal mais forte. O peso cai pela metade a cada 24 horas.

    Fases diferentes do ataque no mesmo dispositivo pesam mais que muitos alertas iguais."""
    por_detector = {}
    for s in sinais:
        peso = s['peso'] * 0.5 ** (max(0, agora - s['ultimo']) / MEIA_VIDA)
        por_detector[s['detector']] = max(peso, por_detector.get(s['detector'], 0))
    resto = 1.0
    for peso in por_detector.values():
        resto *= 1 - peso
    fases = {CATALOGO[d][0] for d, p in por_detector.items() if p >= 0.1} - {'inventario'}
    extra = 0.12 * max(0, len(fases) - 1)
    return min(100, round(100 * min(1.0, (1 - resto) * (1 + extra))))


def silenciado(db, s):
    return db.execute("SELECT 1 FROM silencio WHERE detector = ? AND ip IN ('', ?) AND alvo IN ('', ?) LIMIT 1",
                      (s['detector'], s['ip'], s['alvo'])).fetchone() is not None


def registrar(db, s, agora=None):
    """Grava o sinal, abre ou atualiza o incidente. Devolve o incidente, ou None se foi silenciado."""
    agora = agora or time.time()
    if silenciado(db, s):
        return None
    inc = db.execute("SELECT * FROM incidente WHERE ip = ? AND estado = 'aberto' AND atualizado > ? ORDER BY id DESC LIMIT 1",
                     (s['ip'], agora - JANELA)).fetchone()
    if inc is None:
        numero = db.execute('INSERT INTO incidente (ip, aberto, atualizado) VALUES (?, ?, ?)', (s['ip'], agora, agora)).lastrowid
    else:
        numero = inc['id']
    igual = db.execute('SELECT id FROM sinal WHERE incidente = ? AND detector = ? AND alvo = ? AND (detector <> ? OR titulo = ?)',
                       (numero, s['detector'], s['alvo'], 'ips', s['titulo'])).fetchone()
    if igual:
        db.execute('UPDATE sinal SET vezes = vezes + 1, ultimo = ?, peso = max(peso, ?), titulo = ?, detalhe = ? WHERE id = ?',
                   (agora, s['peso'], s['titulo'], json.dumps(s['detalhe'], ensure_ascii=False), igual['id']))
    else:
        db.execute('INSERT INTO sinal (incidente, quando, ip, alvo, detector, peso, titulo, detalhe, ultimo) '
                   'VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)',
                   (numero, agora, s['ip'], s['alvo'], s['detector'], s['peso'], s['titulo'],
                    json.dumps(s['detalhe'], ensure_ascii=False), agora))
    return atualizar(db, numero, agora)


def atualizar(db, numero, agora=None):
    agora = agora or time.time()
    sinais = linhas(db, 'SELECT * FROM sinal WHERE incidente = ?', (numero,))
    risco = calcular_risco(sinais, agora)
    forte = max(sinais, key=lambda s: (s['peso'], s['ultimo']))
    fases = {CATALOGO[s['detector']][0] for s in sinais} - {'inventario'}
    titulo = CATALOGO[forte['detector']][2]
    if len(fases) > 1:
        titulo += ' e mais %d %s do ataque' % (len(fases) - 1, 'etapa' if len(fases) == 2 else 'etapas')
    db.execute('UPDATE incidente SET atualizado = ?, risco = ?, maximo = max(maximo, ?), titulo = ? WHERE id = ?',
               (max(s['ultimo'] for s in sinais), risco, risco, titulo, numero))
    inc = dict(db.execute('SELECT * FROM incidente WHERE id = ?', (numero,)).fetchone())
    db.execute('UPDATE ativo SET risco = ? WHERE ip = ?', (risco if inc['estado'] == 'aberto' else 0, inc['ip']))
    return inc


def envelhecer(db, agora=None):
    """Recalcula o risco dos incidentes abertos: sem sinal novo, a nota cai sozinha."""
    for inc in linhas(db, "SELECT id FROM incidente WHERE estado = 'aberto'"):
        atualizar(db, inc['id'], agora)


def historia(sinais):
    """Organiza os sinais por etapa do ataque, na ordem em que aconteceram."""
    etapas = []
    for fase in FASES:
        da_fase = sorted((s for s in sinais if CATALOGO[s['detector']][0] == fase), key=lambda s: s['quando'])
        if da_fase:
            etapas.append({'fase': fase, 'nome': NOME_FASE[fase], 'inicio': da_fase[0]['quando'], 'sinais': [{
                'id': s['id'], 'quando': s['quando'], 'ultimo': s['ultimo'], 'vezes': s['vezes'], 'titulo': s['titulo'],
                'alvo': s['alvo'], 'detector': s['detector'], 'nome': CATALOGO[s['detector']][2],
                'tecnica': CATALOGO[s['detector']][1], 'peso': s['peso'], 'detalhe': json.loads(s['detalhe'] or '{}'),
            } for s in da_fase]})
    return sorted(etapas, key=lambda e: e['inicio'])


def recomendacoes(sinais):
    vistos, lista = set(), []
    for s in sorted(sinais, key=lambda s: -s['peso']):
        texto = CATALOGO[s['detector']][3]
        if texto not in vistos:
            vistos.add(texto)
            lista.append(texto)
    return lista[:4]
