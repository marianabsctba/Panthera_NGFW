"""Resumo do período para a direção e para auditoria."""
import time

from . import postura
from .banco import linhas
from .correlacao import NOME_FASE
from .detectores import CATALOGO


def gerar(db, cfg, dias, aplicativos):
    dias = max(1, min(90, int(dias)))
    inicio = time.time() - dias * 86400
    hora = int(inicio // 3600)
    um = lambda sql, *p: db.execute(sql, p).fetchone()[0] or 0  # noqa: E731
    sinais = {}
    for s in linhas(db, 'SELECT detector, count(DISTINCT ip) AS n FROM sinal WHERE ultimo > ? GROUP BY detector', (inicio,)):
        fase, _, nome, _ = CATALOGO[s['detector']]
        sinais.setdefault(NOME_FASE[fase], []).append({'nome': nome, 'dispositivos': s['n']})
    nota = postura.avaliar(cfg, db=db)
    primeiro = um('SELECT min(hora) FROM conversa WHERE hora > ?', hora)
    return {
        'ok': True, 'dias': dias, 'inicio': inicio, 'fim': time.time(), 'dados_desde': primeiro * 3600 if primeiro else None,
        'empresa': cfg.xml.findtext('system/domain') or '', 'nota': nota['nota'], 'conceito': nota['conceito'],
        'pendencias': [{'titulo': i['titulo'], 'corrigir': i['corrigir'], 'normas': i['normas']} for i in nota['itens'] if not i['certo']][:8],
        'incidentes': {'total': um('SELECT count(*) FROM incidente WHERE aberto > ? AND maximo >= 20', inicio),
                       'graves': um('SELECT count(*) FROM incidente WHERE aberto > ? AND maximo >= 80', inicio),
                       'resolvidos': um("SELECT count(*) FROM incidente WHERE aberto > ? AND maximo >= 20 AND estado = 'resolvido'", inicio),
                       'falsos': um("SELECT count(*) FROM incidente WHERE aberto > ? AND estado = 'falso'", inicio)},
        'piores': linhas(db, 'SELECT i.id, i.ip, i.titulo, i.maximo, i.aberto, i.estado, a.nome FROM incidente i LEFT JOIN ativo a ON a.ip = i.ip '
                             "WHERE i.aberto > ? AND i.maximo >= 20 AND i.estado != 'falso' ORDER BY i.maximo DESC, i.aberto DESC LIMIT 10", (inicio,)),
        'fases': [{'fase': f, 'sinais': sorted(s, key=lambda x: -x['dispositivos'])} for f, s in sinais.items()],
        'acoes': {t['tipo']: t['n'] for t in linhas(db, 'SELECT tipo, count(*) AS n FROM acao WHERE quando > ? GROUP BY tipo', (inicio,))},
        'arquivos': {a['veredito']: a['n'] for a in linhas(db, 'SELECT veredito, count(*) AS n FROM arquivo WHERE quando > ? GROUP BY veredito', (inicio,))},
        'dispositivos': um('SELECT count(*) FROM ativo WHERE ultimo > ?', inicio),
        'novos': um('SELECT count(*) FROM ativo WHERE primeiro > ?', inicio),
        'tipos': linhas(db, "SELECT CASE tipo WHEN '' THEN 'Não identificado' ELSE tipo END AS tipo, count(*) AS n FROM ativo WHERE ultimo > ? GROUP BY 1 ORDER BY n DESC", (inicio,)),
        'trafego': um('SELECT sum(enviados + recebidos) FROM conversa WHERE hora > ?', hora),
        'aplicativos': aplicativos(db, dias * 24)[:10],
    }
