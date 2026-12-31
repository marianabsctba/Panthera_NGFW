"""Listas públicas de ameaças: baixa, valida e guarda indicadores."""
import csv
import re
import time
import urllib.request

from . import util
from .banco import linhas

MAXIMO = 64 * 1024 * 1024
_DOMINIO = re.compile(r'^(?=.{4,253}$)([a-z0-9_]([a-z0-9_-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]{1,62}$')
_HASH = re.compile(r'^[0-9a-f]{64}$')
_JA3 = re.compile(r'^[0-9a-f]{32}$')
_JA4 = re.compile(r'^[tqd][0-9a-z]{9}_[0-9a-f]{12}_[0-9a-f]{12}$')
_IGNORAR = {'localhost', 'localhost.localdomain', 'broadcasthost', 'local'}


def extrair(texto, tipo):
    """Aceita texto simples, arquivo hosts e CSV. Usa o primeiro campo válido de cada linha."""
    valores = set()
    for linha in texto.splitlines():
        linha = linha.strip()
        if not linha or linha[0] in '#;/':
            continue
        try:
            campos = next(csv.reader([linha]))
        except (csv.Error, StopIteration):
            continue
        for campo in [p for c in campos for p in re.split(r'[\s;]+', c.strip().lower()) if p]:
            valor = _validar(campo, tipo)
            if valor:
                valores.add(valor)
                break
    return valores


def _validar(campo, tipo):
    if tipo == 'ip':
        rede = util.ler_redes([campo])
        # Uma lista externa não pode bloquear a rede de dentro nem um pedaço enorme da internet.
        if not rede or rede[0].is_private or rede[0].is_loopback or rede[0].is_multicast \
                or rede[0].prefixlen < (8 if rede[0].version == 4 else 19):
            return None
        return str(rede[0].network_address) if rede[0].prefixlen == rede[0].max_prefixlen else str(rede[0])
    if tipo == 'dominio':
        campo = re.sub(r'^[a-z]+://', '', campo).split('/')[0].split(':')[0]
        return campo if _DOMINIO.match(campo) and campo not in _IGNORAR else None
    if tipo == 'sha256':
        return campo if _HASH.match(campo) else None
    if tipo in ('ja3', 'ja4'):
        return campo if (_JA3 if tipo == 'ja3' else _JA4).match(campo) else None
    return None


def baixar(url):
    if not url.startswith('https://'):
        raise ValueError('use um endereço https')
    pedido = urllib.request.Request(url, headers={'User-Agent': 'PantheraNGFW/1.0'})
    with urllib.request.urlopen(pedido, timeout=60) as r:
        dados = r.read(MAXIMO + 1)
    if len(dados) > MAXIMO:
        raise ValueError('lista maior que 64 MB')
    return dados.decode('utf-8', 'replace')


def atualizar(db, cfg, buscar=baixar):
    resumo = []
    nomes = set()
    for fonte in cfg.fontes if cfg.inteligencia else []:
        nome = fonte.get('nome', '')
        if fonte.get('ligada') != '1' or not nome:
            continue
        nomes.add(nome)
        erro, valores = '', set()
        try:
            valores = extrair(buscar(fonte.get('url', '')), fonte.get('tipo', ''))
            if not valores:
                erro = 'a lista veio vazia; os dados anteriores foram mantidos'
        except (OSError, ValueError) as e:
            erro = str(e)[:200]
        if valores:
            db.execute('DELETE FROM indicador WHERE fonte = ?', (nome,))
            db.executemany('INSERT OR IGNORE INTO indicador VALUES (?, ?, ?, ?)',
                           ((fonte['tipo'], v, nome, time.time()) for v in valores))
            db.execute('INSERT INTO fonte VALUES (?, ?, ?, ?) ON CONFLICT(nome) DO UPDATE SET '
                       'atualizada = excluded.atualizada, quantidade = excluded.quantidade, erro = excluded.erro',
                       (nome, time.time(), len(valores), ''))
        else:
            db.execute("INSERT INTO fonte VALUES (?, NULL, 0, ?) ON CONFLICT(nome) DO UPDATE SET erro = excluded.erro", (nome, erro))
        db.commit()
        resumo.append({'nome': nome, 'quantidade': len(valores), 'erro': erro})
    for velha in linhas(db, 'SELECT nome FROM fonte'):
        if velha['nome'] not in nomes:
            db.execute('DELETE FROM fonte WHERE nome = ?', (velha['nome'],))
            db.execute('DELETE FROM indicador WHERE fonte = ?', (velha['nome'],))
    db.commit()
    return resumo


class Indicadores:
    """Consulta rápida em memória. Redes inteiras são comparadas à parte."""

    def __init__(self, registros=()):
        self.exatos, self.redes = {}, []
        for tipo, valor, fonte in registros:
            if tipo == 'ip' and '/' in valor:
                rede = util.ler_redes([valor])[0]
                self.redes.append((rede.version, int(rede.network_address), int(rede.broadcast_address), fonte))
            else:
                self.exatos[(tipo, valor)] = fonte
        self.redes.sort()
        self.inicios = {v: [r[1] for r in self.redes if r[0] == v] for v in (4, 6)}
        self.por_versao = {v: [r for r in self.redes if r[0] == v] for v in (4, 6)}

    def get(self, chave):
        fonte = self.exatos.get(chave)
        if fonte or chave[0] != 'ip' or not self.redes:
            return fonte
        ip = util.endereco(chave[1])
        if ip is None:
            return None
        from bisect import bisect_right
        candidatas, numero = self.por_versao[ip.version], int(ip)
        i = bisect_right(self.inicios[ip.version], numero) - 1
        # As listas podem ter redes uma dentro da outra: olha algumas anteriores.
        for r in candidatas[max(0, i - 8):i + 1]:
            if r[1] <= numero <= r[2]:
                return r[3]
        return None


def carregar(db):
    return Indicadores((l['tipo'], l['valor'], l['fonte']) for l in db.execute('SELECT tipo, valor, fonte FROM indicador'))
