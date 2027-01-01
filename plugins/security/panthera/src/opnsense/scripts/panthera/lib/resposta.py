"""Resposta no firewall: tabelas do pf, com prazo, motivo e desfazer. Toda ação fica registrada."""
import subprocess
import time

from . import util
from .banco import linhas

TABELAS = {'quarentena': 'panthera_quarentena', 'bloqueio': 'panthera_bloqueio',
           'risco': 'panthera_risco', 'indicadores': 'panthera_indicadores', 'internas': 'panthera_internas'}
SEMPRE_INTERNO = ['224.0.0.0/4', '255.255.255.255', 'fe80::/10', 'fc00::/7', 'ff00::/8']


def pfctl(*args, entrada=None):
    return subprocess.run(['/sbin/pfctl', *args], input=entrada, capture_output=True, text=True, timeout=60)


def trocar_tabela(nome, enderecos):
    """Troca o conteúdo inteiro da tabela em uma operação, sem instante vazio."""
    validos = sorted({e for e in enderecos if util.ler_redes([e])})
    r = pfctl('-q', '-t', TABELAS[nome], '-T', 'replace', '-f', '-', entrada='\n'.join(validos) + '\n')
    return r.returncode == 0


def derrubar_conexoes(ip):
    pfctl('-q', '-k', ip)
    pfctl('-q', '-k', '0.0.0.0/0' if ':' not in ip else '::/0', '-k', ip)


def protegido(ip, cfg):
    """Endereço que nunca pode ser bloqueado: o próprio firewall e as exceções da tela."""
    alvo = util.endereco(ip)
    if alvo is None or alvo.is_loopback or alvo.is_unspecified or alvo.is_multicast:
        return 'Endereço inválido para bloqueio.'
    if ip in cfg.enderecos_proprios():
        return 'Esse endereço é do próprio firewall.'
    if ip in cfg.enderecos_do_par:
        return 'Esse endereço é do outro firewall do par.'
    if util.em_redes(ip, util.ler_redes(cfg.excecoes)):
        return 'Esse endereço está na lista de exceções.'
    return None


def ativas(db, tipo=None):
    return linhas(db, 'SELECT * FROM acao WHERE desfeita IS NULL AND (expira IS NULL OR expira > ?)'
                      + (' AND tipo = ?' if tipo else '') + ' ORDER BY id DESC',
                  (time.time(), tipo) if tipo else (time.time(),))


def _instante(db, tipo, ip):
    """Uma decisão tomada aqui vale mais que todas as já conhecidas, mesmo que o relógio do outro firewall do par esteja adiantado."""
    ultima = db.execute('SELECT max(max(quando, coalesce(desfeita, 0))) FROM acao WHERE tipo = ? AND alvo = ?', (tipo, ip)).fetchone()[0]
    return max(time.time(), (ultima or 0) + 0.001)


def aplicar(db, cfg, tipo, ip, motivo, autor, minutos=None):
    if tipo not in ('quarentena', 'bloqueio'):
        return {'ok': False, 'mensagem': 'Ação desconhecida.'}
    interno = util.em_redes(ip, util.ler_redes(cfg.redes))
    if tipo == 'quarentena' and not interno:
        return {'ok': False, 'mensagem': 'A quarentena vale só para dispositivos da rede. Para um destino externo, use o bloqueio.'}
    if tipo == 'bloqueio' and interno:
        return {'ok': False, 'mensagem': 'O bloqueio vale só para endereços externos. Para um dispositivo da rede, use a quarentena.'}
    recusa = protegido(ip, cfg)
    if recusa:
        return {'ok': False, 'mensagem': recusa}
    if any(a['alvo'] == ip for a in ativas(db, tipo)):
        return {'ok': True, 'mensagem': 'Já estava ativo.', 'repetida': True}
    expira = time.time() + minutos * 60 if minutos else None
    db.execute('INSERT INTO acao (quando, tipo, alvo, motivo, autor, expira) VALUES (?, ?, ?, ?, ?, ?)',
               (_instante(db, tipo, ip), tipo, ip, motivo[:300], autor[:80], expira))
    db.commit()
    if not sincronizar(db, tipo):
        db.execute('UPDATE acao SET desfeita = ? WHERE tipo = ? AND alvo = ? AND desfeita IS NULL', (_instante(db, tipo, ip), tipo, ip))
        db.commit()
        return {'ok': False, 'mensagem': 'O firewall recusou a mudança. Confira se as regras do Panthera estão carregadas.'}
    derrubar_conexoes(ip)
    return {'ok': True, 'mensagem': 'Aplicado.'}


def desfazer(db, numero):
    acao = db.execute('SELECT * FROM acao WHERE id = ? AND desfeita IS NULL', (numero,)).fetchone()
    if acao is None:
        return {'ok': False, 'mensagem': 'Ação não encontrada ou já desfeita.'}
    db.execute('UPDATE acao SET desfeita = ? WHERE id = ?', (_instante(db, acao['tipo'], acao['alvo']), numero))
    db.commit()
    return {'ok': sincronizar(db, acao['tipo']), 'mensagem': 'Desfeito.'}


def sincronizar(db, tipo):
    return trocar_tabela(tipo, [a['alvo'] for a in ativas(db, tipo)])


def sincronizar_risco(db, limiar):
    """Tabela para acesso por risco: use panthera_risco em qualquer regra do firewall."""
    return trocar_tabela('risco', [a['ip'] for a in linhas(db, 'SELECT ip FROM ativo WHERE risco >= ?', (limiar,))])
