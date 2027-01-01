"""Memória do motor em SQLite. O serviço escreve; a tela só lê ou pede ações."""
import json
import os
import sqlite3
import time

CAMINHO = os.environ.get('PANTHERA_BANCO', '/var/db/panthera/panthera.sqlite')

ESQUEMA = """
CREATE TABLE IF NOT EXISTS conversa (
  hora INTEGER, origem TEXT, destino TEXT, porta INTEGER, proto TEXT, app TEXT,
  conexoes INTEGER DEFAULT 0, enviados INTEGER DEFAULT 0, recebidos INTEGER DEFAULT 0,
  PRIMARY KEY (hora, origem, destino, porta, proto)) WITHOUT ROWID;
CREATE INDEX IF NOT EXISTS conversa_origem ON conversa (origem, hora);
CREATE TABLE IF NOT EXISTS nome (
  hora INTEGER, origem TEXT, nome TEXT, via TEXT, destino TEXT, vezes INTEGER DEFAULT 0,
  PRIMARY KEY (hora, origem, nome, via)) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS ativo (
  ip TEXT PRIMARY KEY, mac TEXT DEFAULT '', nome TEXT DEFAULT '', usuario TEXT DEFAULT '',
  primeiro REAL, ultimo REAL, risco INTEGER DEFAULT 0, fabricante TEXT DEFAULT '', tipo TEXT DEFAULT '');
CREATE TABLE IF NOT EXISTS conhecido (
  tipo TEXT, ip TEXT, valor TEXT, primeiro REAL, PRIMARY KEY (tipo, ip, valor)) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS incidente (
  id INTEGER PRIMARY KEY, ip TEXT, aberto REAL, atualizado REAL, estado TEXT DEFAULT 'aberto',
  risco INTEGER DEFAULT 0, maximo INTEGER DEFAULT 0, titulo TEXT DEFAULT '');
CREATE INDEX IF NOT EXISTS incidente_ip ON incidente (ip, estado);
CREATE TABLE IF NOT EXISTS sinal (
  id INTEGER PRIMARY KEY, incidente INTEGER, quando REAL, ip TEXT, alvo TEXT, detector TEXT,
  peso REAL, titulo TEXT, detalhe TEXT, vezes INTEGER DEFAULT 1, ultimo REAL);
CREATE INDEX IF NOT EXISTS sinal_incidente ON sinal (incidente);
CREATE INDEX IF NOT EXISTS sinal_ip ON sinal (ip, detector, alvo, ultimo);
CREATE TABLE IF NOT EXISTS silencio (
  id INTEGER PRIMARY KEY, detector TEXT, ip TEXT, alvo TEXT, quando REAL, motivo TEXT);
CREATE TABLE IF NOT EXISTS acao (
  id INTEGER PRIMARY KEY, quando REAL, tipo TEXT, alvo TEXT, motivo TEXT, autor TEXT, expira REAL, desfeita REAL);
CREATE TABLE IF NOT EXISTS indicador (
  tipo TEXT, valor TEXT, fonte TEXT, visto REAL, PRIMARY KEY (tipo, valor)) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS fonte (
  nome TEXT PRIMARY KEY, atualizada REAL, quantidade INTEGER, erro TEXT);
CREATE TABLE IF NOT EXISTS arquivo (
  sha256 TEXT PRIMARY KEY, nome TEXT, tipo TEXT, tamanho INTEGER, cliente TEXT, servidor TEXT,
  quando REAL, veredito TEXT, motivo TEXT);
CREATE TABLE IF NOT EXISTS aviso (
  id INTEGER PRIMARY KEY, chave TEXT, canal TEXT, quando REAL, assunto TEXT, corpo TEXT, dados TEXT, limitado INTEGER DEFAULT 1,
  tentativas INTEGER DEFAULT 0, proxima REAL, enviado REAL, erro TEXT DEFAULT '', UNIQUE (chave, canal));
CREATE TABLE IF NOT EXISTS cape (
  sha256 TEXT PRIMARY KEY, tarefa INTEGER, quando REAL, cliente TEXT, servidor TEXT, nome TEXT, fim REAL, veredito TEXT, motivo TEXT);
CREATE TABLE IF NOT EXISTS presenca (ip TEXT PRIMARY KEY, usuario TEXT, quando REAL, fonte TEXT, mac TEXT DEFAULT '');
CREATE TABLE IF NOT EXISTS regra_uso (regra TEXT PRIMARY KEY, desde REAL, ultimo REAL, pacotes INTEGER DEFAULT 0);
CREATE TABLE IF NOT EXISTS estado (chave TEXT PRIMARY KEY, valor TEXT);
"""


def abrir(caminho=None, somente_leitura=False):
    caminho = caminho or CAMINHO
    if somente_leitura:
        db = sqlite3.connect('file:%s?mode=ro' % caminho, uri=True, timeout=10)
    else:
        if caminho != ':memory:':
            os.makedirs(os.path.dirname(caminho), mode=0o750, exist_ok=True)
        db = sqlite3.connect(caminho, timeout=10)
        db.execute('PRAGMA journal_mode=WAL')
        db.execute('PRAGMA synchronous=NORMAL')
        db.executescript(ESQUEMA)
    db.row_factory = sqlite3.Row
    return db


def linhas(db, sql, parametros=()):
    return [dict(l) for l in db.execute(sql, parametros)]


def guardar_estado(db, chave, valor):
    db.execute('INSERT INTO estado VALUES (?, ?) ON CONFLICT(chave) DO UPDATE SET valor = excluded.valor',
               (chave, json.dumps(valor)))


def ler_estado(db, chave, padrao=None):
    linha = db.execute('SELECT valor FROM estado WHERE chave = ?', (chave,)).fetchone()
    return json.loads(linha[0]) if linha else padrao


def limpar(db, dias):
    corte = time.time() - dias * 86400
    db.execute('DELETE FROM conversa WHERE hora < ?', (int(corte // 3600),))
    db.execute('DELETE FROM nome WHERE hora < ?', (int(corte // 3600),))
    db.execute('DELETE FROM arquivo WHERE quando < ?', (corte,))
    db.execute('DELETE FROM cape WHERE quando < ?', (corte,))
    db.execute('DELETE FROM aviso WHERE quando < ?', (time.time() - 400 * 86400,))  # guarda o período do relatório já enviado
    # Incidentes ficam quatro vezes mais: são o histórico de investigação.
    antigo = time.time() - dias * 4 * 86400
    db.execute("DELETE FROM sinal WHERE ultimo < ?", (antigo,))
    db.execute("DELETE FROM incidente WHERE atualizado < ? AND id NOT IN (SELECT DISTINCT incidente FROM sinal)", (antigo,))
    db.execute('DELETE FROM acao WHERE quando < ? AND (desfeita IS NOT NULL OR expira < ?)', (antigo, time.time()))
    db.commit()
