"""Percebe o login da empresa sendo digitado em um site que não é dela. A senha nunca é guardada, comparada nem registrada."""
import json
import re
import threading
import time
from email.parser import BytesParser
from urllib.parse import parse_qsl, urlsplit

MAXIMO = 1024 * 1024
CAMPO_SENHA = re.compile(r'(?i)(pass(?!port|enger|age|ive|o\b)|senha|pwd|passwd|contrase|kennwort|mot_?de_?passe)')
# nomes de campo que lembram senha mas não são uma
NAO_E = re.compile(r'(?i)(reset|forgot|esquec|remember|lembrar|show|mostrar|strength|hint|expire|policy|type|token|method|has_?pass|no_?pass|passwordless)')
EMAIL = re.compile(r'[a-z0-9._%+-]+@((?:[a-z0-9-]+\.)+[a-z]{2,})', re.I)


def _pares(nome, valor, fundo=0):
    if fundo > 6:
        return
    if isinstance(valor, dict):
        for k, v in valor.items():
            yield from _pares(str(k), v, fundo + 1)
    elif isinstance(valor, list):
        for v in valor[:200]:
            yield from _pares(nome, v, fundo + 1)
    elif isinstance(valor, str):
        yield nome, valor


def campos(tipo, corpo):
    """Nome e valor do que foi preenchido, em formulário, em JSON ou com anexos."""
    base = tipo.split(';')[0].strip().lower()
    try:
        if base == 'multipart/form-data':
            m = BytesParser().parsebytes(b'Content-Type: ' + tipo.encode('latin-1') + b'\r\n\r\n' + corpo)
            return [(str(p.get_param('name', '', 'content-disposition')), (p.get_payload(decode=True) or b'').decode('utf-8', 'replace'))
                    for p in (m.get_payload() if m.is_multipart() else []) if not p.get_filename()]
        texto = corpo.decode('utf-8', 'replace')
        if base.endswith('json') or texto.lstrip()[:1] in ('{', '['):
            return list(_pares('', json.loads(texto)))
        return parse_qsl(texto, keep_blank_values=False, max_num_fields=2000)
    except (ValueError, TypeError, RecursionError, LookupError):
        return []


def do_site(host, dominios):
    host = (host or '').lower().rstrip('.')
    return any(host == d or host.endswith('.' + d) for d in dominios)


def conta_da_empresa(valor, dominios, redes_windows=()):
    valor = valor.strip()
    m = EMAIL.fullmatch(valor)
    if m and do_site(m[1], dominios):
        return valor.lower()
    rede, barra, nome = valor.partition('\\')
    return valor.lower()[:80] if barra and nome and rede.lower() in redes_windows else None


class Vigia:
    """Junta as duas telas de login: a que pede o e-mail e a que pede a senha."""
    JANELA = 600

    def __init__(self):
        self.vistos, self.trava = {}, threading.Lock()

    def examinar(self, cfg, endereco, tipo, corpo, cliente, agora=None):
        """Devolve a conta da empresa que foi digitada com a senha neste site, ou None."""
        agora, partes = agora or time.time(), urlsplit(endereco)
        host = (partes.hostname or '').lower()
        if not host or '.' not in host or do_site(host, cfg.senha_sites) or do_site(host, cfg.senha_dominios):
            return None
        pares = campos(tipo, corpo[:MAXIMO]) + parse_qsl(partes.query, max_num_fields=2000)
        conta = next((c for c in (conta_da_empresa(v, cfg.senha_dominios, cfg.senha_redes) for _, v in pares) if c), None)
        senha = any(CAMPO_SENHA.search(n) and not NAO_E.search(n) and 4 <= len(v) <= 1024 and v.lower() not in ('true', 'false', 'null') for n, v in pares)
        with self.trava:
            if conta:
                if len(self.vistos) > 5000:
                    self.vistos = {k: v for k, v in self.vistos.items() if v[1] > agora - self.JANELA}
                self.vistos[(cliente, host)] = (conta, agora)
            elif senha and not any(EMAIL.fullmatch(v.strip()) for _, v in pares):  # com outra conta no mesmo formulário, a senha é dela
                conta, quando = self.vistos.get((cliente, host), (None, 0))
                conta = conta if quando > agora - self.JANELA else None
        return conta if senha else None
