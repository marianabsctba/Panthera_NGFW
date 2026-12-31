"""Ensaio: antes de bloquear, mostra quem teria sido afetado, com base no tráfego já visto."""
import time

from . import regras, util
from .banco import linhas


def ensaiar(db, tipo, valor, origens='', dias=7):
    hora = int((time.time() - dias * 86400) // 3600)
    redes = util.ler_redes(origens.split(',')) if origens else []
    if tipo in ('aplicativo', 'dominio'):
        if tipo == 'aplicativo':
            escolhidos = [a for a in regras.catalogo()['aplicativos'] if a['id'] in valor.split(',')]
            dominios = [d for a in escolhidos for d in a['dominios']]
        else:
            dominios = [d.strip().lower().lstrip('.') for d in valor.split(',') if d.strip()]
        if not dominios:
            return {'ok': False, 'mensagem': 'Escolha um aplicativo ou informe um domínio.'}
        filtro = ' OR '.join(['nome = ? OR nome LIKE ?'] * len(dominios))
        dados = linhas(db, 'SELECT origem, nome AS alvo, sum(vezes) AS vezes, 0 AS bytes, max(hora) AS ultima FROM nome '
                           'WHERE hora >= ? AND (%s) GROUP BY origem, nome' % filtro,
                       [hora] + [v for d in dominios for v in (d, '%.' + d)])
    elif tipo == 'endereco':
        alvo = util.ler_redes([valor])
        if not alvo:
            return {'ok': False, 'mensagem': 'Informe um endereço ou uma rede, como 203.0.113.0/24.'}
        dados = [l for l in linhas(db, 'SELECT origem, destino AS alvo, sum(conexoes) AS vezes, sum(enviados + recebidos) AS bytes, '
                                       'max(hora) AS ultima FROM conversa WHERE hora >= ? GROUP BY origem, destino', (hora,))
                 if util.em_redes(l['alvo'], alvo)]
    elif tipo == 'porta':
        if not valor.isdigit() or not 0 < int(valor) < 65536:
            return {'ok': False, 'mensagem': 'Informe uma porta de 1 a 65535.'}
        dados = linhas(db, 'SELECT origem, destino AS alvo, sum(conexoes) AS vezes, sum(enviados + recebidos) AS bytes, '
                           'max(hora) AS ultima FROM conversa WHERE hora >= ? AND porta = ? GROUP BY origem, destino', (hora, int(valor)))
    else:
        return {'ok': False, 'mensagem': 'Tipo de ensaio desconhecido.'}
    if redes:
        dados = [d for d in dados if util.em_redes(d['origem'], redes)]
    ativos = {a['ip']: a for a in linhas(db, 'SELECT ip, nome, usuario FROM ativo')}
    por_origem = {}
    for d in dados:
        o = por_origem.setdefault(d['origem'], {'ip': d['origem'], 'nome': ativos.get(d['origem'], {}).get('nome', ''),
                                                'usuario': ativos.get(d['origem'], {}).get('usuario', ''),
                                                'vezes': 0, 'bytes': 0, 'ultima': 0, 'alvos': []})
        o['vezes'] += d['vezes']
        o['bytes'] += d['bytes']
        o['ultima'] = max(o['ultima'], d['ultima'] * 3600)
        o['alvos'].append((d['vezes'], d['alvo']))
    for o in por_origem.values():
        o['alvos'] = [a for _, a in sorted(o['alvos'], reverse=True)[:5]]
    primeira = db.execute('SELECT min(hora) FROM conversa').fetchone()[0]
    vistos = min(dias * 24, int(time.time() // 3600) - primeira + 1) if primeira else 0
    return {'ok': True, 'horas': vistos, 'dispositivos': sorted(por_origem.values(), key=lambda o: -o['vezes']),
            'vezes': sum(o['vezes'] for o in por_origem.values()), 'bytes': sum(o['bytes'] for o in por_origem.values())}
