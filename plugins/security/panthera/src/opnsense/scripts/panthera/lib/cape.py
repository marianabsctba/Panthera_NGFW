"""Conversa com uma sandbox CAPE própria: envia o arquivo, acompanha a análise e traz o veredito.

A CAPE limita os pedidos por minuto (dois envios, de fábrica). Por isso os arquivos esperam em uma fila no disco."""
import json
import os
import re
import time
import urllib.error
import urllib.request
import uuid

from .banco import linhas

PRAZO = 6 * 3600
FILA = '/var/db/panthera/cape'
FILA_MAXIMA = 200
MAXIMO = 200 * 1024 * 1024
PROGRAMA = (b'MZ', b'\x7fELF')


def interessa(dados, nome, veredito):
    """Vai para a CAPE o que já é suspeito e todo programa, porque só ela executa programas."""
    return veredito != 'limpo' or dados[:4].startswith(PROGRAMA) or nome.lower().endswith(('.exe', '.msi', '.dll', '.scr'))


def por_na_fila(sha, dados):
    """Guarda o arquivo até a CAPE aceitar. Fila cheia: melhor pular do que encher o disco."""
    os.makedirs(FILA, mode=0o700, exist_ok=True)
    if len(os.listdir(FILA)) >= FILA_MAXIMA:
        return False
    with open(os.path.join(FILA, sha), 'wb') as f:
        f.write(dados)
    return True


def _pedir(url, chave, dados=None, tipo=None, espera=30):
    cab = {'Accept': 'application/json', **({'Authorization': 'Token ' + chave} if chave else {}), **({'Content-Type': tipo} if tipo else {})}
    with urllib.request.urlopen(urllib.request.Request(url, dados, cab), timeout=espera) as r:
        texto = r.read(MAXIMO + 1)
    if len(texto) > MAXIMO:
        raise ValueError('resposta grande demais')
    resposta = json.loads(texto)
    if not isinstance(resposta, dict):
        raise ValueError('resposta inesperada')
    return resposta


def enviar(url, chave, nome, dados):
    """Devolve o número da tarefa. A CAPE responde 200 mesmo quando recusa, então o erro vem no corpo."""
    limite = uuid.uuid4().hex
    nome = re.sub(r'[^\w.-]', '_', nome, flags=re.ASCII)[-100:] or 'arquivo'
    corpo = ('--%s\r\nContent-Disposition: form-data; name="file"; filename="%s"\r\nContent-Type: application/octet-stream\r\n\r\n' % (limite, nome)).encode() \
        + dados + ('\r\n--%s--\r\n' % limite).encode()
    r = _pedir(url + '/apiv2/tasks/create/file/', chave, corpo, 'multipart/form-data; boundary=' + limite)
    tarefas = (r.get('data') or {}).get('task_ids') if isinstance(r.get('data'), dict) else None
    if not tarefas:
        raise ValueError(str(r.get('error_value') or 'envio recusado')[:200])
    return int(tarefas[0])


def resultado(url, chave, tarefa):
    """None enquanto roda. Depois, (veredito, explicação); veredito vazio quando a análise falhou."""
    r = _pedir('%s/apiv2/tasks/status/%d/' % (url, tarefa), chave)
    if r.get('error'):
        return '', str(r.get('error_value') or 'tarefa não encontrada')[:200]
    estado = str(r.get('data'))
    if estado.startswith('failed') or estado == 'banned':
        return '', 'a análise falhou na CAPE'
    if estado != 'reported':
        return None
    rel = _pedir('%s/apiv2/tasks/get/report/%d/' % (url, tarefa), chave, espera=120)
    if rel.get('error') and 'malscore' not in rel:
        return '', str(rel.get('error_value') or 'relatório indisponível')[:200]
    try:
        nota = float(rel.get('malscore') or 0)
    except (TypeError, ValueError):
        nota = 0.0
    situacao = str(rel.get('malstatus') or '')
    if situacao == 'Failed':
        return '', 'o programa não chegou a rodar na CAPE'
    sinais = [str(s.get('description') or s.get('name') or '') for s in sorted((s for s in rel.get('signatures') or [] if isinstance(s, dict)), key=lambda s: -(s.get('severity') or 0))]
    motivo = 'CAPE: nota %.1f de 10' % nota + (' (%s)' % '; '.join(re.sub(r'\s+', ' ', s)[:90] for s in sinais[:3] if s) if nota >= 4 and sinais else '')
    return ('malicioso' if nota >= 7 or situacao == 'Malicious' else 'suspeito' if nota >= 4 else 'limpo'), motivo


def _recusa(erro):
    """Texto quando não adianta insistir. None: limite de pedidos ou servidor fora do ar, tenta de novo depois."""
    if isinstance(erro, urllib.error.HTTPError):
        corpo = erro.read(4000).decode('utf-8', 'replace').lower() if erro.fp else ''
        if erro.code == 429 or 'limit' in corpo:
            return None
        return 'a CAPE recusou a chave' if erro.code in (401, 403) else None
    if isinstance(erro, json.JSONDecodeError):
        return 'a conta da CAPE não tem permissão para isso'
    return str(erro)[:200] if type(erro) is ValueError else None


def enviar_fila(db, cfg, agora=None):
    """Envia no máximo um por vez, no ritmo que a CAPE aceita. Devolve os que não deram certo."""
    agora, falhos = agora or time.time(), []
    for t in linhas(db, 'SELECT * FROM cape WHERE fim IS NULL AND tarefa IS NULL ORDER BY quando'):
        caminho, motivo = os.path.join(FILA, t['sha256']), None
        try:
            with open(caminho, 'rb') as f:
                dados = f.read()
        except OSError:
            motivo = 'o arquivo não está mais na fila'
        else:
            try:
                tarefa = enviar(cfg.cape_url, cfg.cape_chave, t['nome'], dados)
                db.execute('UPDATE cape SET tarefa = ?, quando = ? WHERE sha256 = ?', (tarefa, agora, t['sha256']))
                db.commit()
                os.remove(caminho)
                break
            except (OSError, ValueError) as erro:
                motivo = _recusa(erro) or ('a CAPE não respondeu em 6 horas' if agora - t['quando'] > PRAZO else None)
                if motivo is None:
                    break
        db.execute("UPDATE cape SET fim = ?, veredito = '', motivo = ? WHERE sha256 = ?", (agora, motivo, t['sha256']))
        db.commit()
        if os.path.exists(caminho):
            os.remove(caminho)
        falhos.append({**t, 'veredito': '', 'motivo': 'não examinado na CAPE: ' + motivo})
    return falhos


def acompanhar(db, cfg, agora=None):
    """Confere as análises pendentes. Devolve os arquivos que têm veredito novo."""
    agora, prontos = agora or time.time(), []
    for t in linhas(db, 'SELECT * FROM cape WHERE fim IS NULL AND tarefa IS NOT NULL ORDER BY quando LIMIT 50'):
        try:
            r = resultado(cfg.cape_url, cfg.cape_chave, t['tarefa'])
        except (OSError, ValueError) as erro:
            motivo = _recusa(erro)
            r = ('', motivo) if motivo else None
            if motivo is None and agora - t['quando'] <= PRAZO:
                break  # no limite ou fora do ar: o resto fica para a próxima volta
        if r is None and agora - t['quando'] > PRAZO:
            r = '', 'a CAPE não terminou em 6 horas'
        if r is None:
            continue
        db.execute('UPDATE cape SET fim = ?, veredito = ?, motivo = ? WHERE sha256 = ?', (agora, r[0], r[1], t['sha256']))
        db.commit()
        prontos.append({**t, 'veredito': r[0], 'motivo': r[1]})
    return prontos
