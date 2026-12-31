"""Funções puras usadas pelos detectores. Sem acesso a disco ou rede, para testar fora do firewall."""
import ipaddress
import math
import re
from collections import Counter
from datetime import datetime
from functools import lru_cache

# Sufixos em que o registro acontece no terceiro nível. Cobre o Brasil e os mais comuns.
_SEGUNDO_NIVEL = {'com', 'net', 'org', 'gov', 'edu', 'co', 'ac', 'mil', 'jus', 'leg', 'mp', 'def', 'ind', 'inf',
                  'adv', 'eng', 'med', 'blog', 'app', 'dev', 'tec', 'art', 'or', 'ne', 'go', 'gob'}
_PRIVADAS = [ipaddress.ip_network(r) for r in (
    '10.0.0.0/8', '172.16.0.0/12', '192.168.0.0/16', '100.64.0.0/10', 'fc00::/7', 'fe80::/10')]


def instante(texto):
    """Converte a data do Suricata em segundos. Devolve None se não for uma data."""
    try:
        texto = re.sub(r'([+-]\d{2})(\d{2})$', r'\1:\2', texto)
        return datetime.fromisoformat(texto).timestamp()
    except (TypeError, ValueError):
        return None


@lru_cache(maxsize=65536)
def endereco(texto):
    try:
        return ipaddress.ip_address(texto)
    except ValueError:
        return None


def ler_redes(textos):
    redes = []
    for texto in textos:
        try:
            redes.append(ipaddress.ip_network(texto.strip(), strict=False))
        except ValueError:
            continue
    return redes


def em_redes(ip, redes):
    alvo = endereco(ip)
    return alvo is not None and any(alvo.version == r.version and alvo in r for r in redes)


def e_interno(ip, redes=None):
    return em_redes(ip, redes or _PRIVADAS)


def e_unicast(ip):
    alvo = endereco(ip)
    return alvo is not None and not (
        alvo.is_multicast or alvo.is_unspecified or alvo.is_loopback or ip == '255.255.255.255')


def entropia(texto):
    if not texto:
        return 0.0
    total = len(texto)
    return -sum(n / total * math.log2(n / total) for n in Counter(texto).values())


def dominio_registrado(nome):
    partes = nome.lower().rstrip('.').split('.')
    if len(partes) <= 2:
        return '.'.join(partes)
    if len(partes[-1]) == 2 and partes[-2] in _SEGUNDO_NIVEL:
        return '.'.join(partes[-3:])
    return '.'.join(partes[-2:])


def parece_gerado(nome):
    """Nome sorteado por algoritmo: longo, com muita entropia e poucas vogais ou muitos dígitos."""
    rotulo = dominio_registrado(nome).split('.')[0]
    if len(rotulo) < 10 or '-' in rotulo or rotulo.startswith('xn--'):
        return False
    letras = [c for c in rotulo if c.isalpha()]
    vogais = sum(c in 'aeiou' for c in letras) / max(1, len(letras))
    digitos = sum(c.isdigit() for c in rotulo) / len(rotulo)
    consoantes = max((len(p) for p in re.findall(r'[bcdfghjklmnpqrstvwxz]+', rotulo)), default=0)
    pontos = (entropia(rotulo) > 3.1) + (vogais < 0.25) + (digitos > 0.2) + (consoantes >= 5)
    return pontos >= 2


def regularidade(instantes):
    """Mede quão constante é o intervalo entre contatos. 1 é um relógio, 0 é acaso.

    Usa a mediana e o desvio mediano, que não se abalam com uma falha isolada."""
    if len(instantes) < 3:
        return 0.0, 0.0
    ordem = sorted(instantes)
    intervalos = [b - a for a, b in zip(ordem, ordem[1:])]
    meio = mediana(intervalos)
    if meio <= 0:
        return 0.0, 0.0
    desvio = mediana([abs(i - meio) for i in intervalos])
    return max(0.0, 1.0 - desvio / meio), meio


def mediana(valores):
    ordem = sorted(valores)
    n = len(ordem)
    if not n:
        return 0.0
    return float(ordem[n // 2]) if n % 2 else (ordem[n // 2 - 1] + ordem[n // 2]) / 2


def _modulo11(digitos, pesos):
    resto = sum(d * p for d, p in zip(digitos, pesos)) % 11
    return 0 if resto < 2 else 11 - resto


def cpf_valido(texto):
    d = [int(c) for c in texto if c.isdigit()]
    if len(d) != 11 or len(set(d)) == 1:
        return False
    return d[9] == _modulo11(d[:9], range(10, 1, -1)) and d[10] == _modulo11(d[:10], range(11, 1, -1))


def cnpj_valido(texto):
    """Aceita o CNPJ numérico e o alfanumérico, em que cada letra vale o código ASCII menos 48."""
    limpo = re.sub(r'[^0-9A-Za-z]', '', texto).upper()
    if len(limpo) != 14 or not limpo[12:].isdigit() or len(set(limpo)) == 1:
        return False
    d = [ord(c) - 48 for c in limpo]
    pesos = [6, 5, 4, 3, 2, 9, 8, 7, 6, 5, 4, 3, 2]
    return d[12] == _modulo11(d[:12], pesos[1:]) and d[13] == _modulo11(d[:13], pesos)


def cartao_valido(texto):
    d = [int(c) for c in texto if c.isdigit()]
    if not 13 <= len(d) <= 19 or len(set(d)) == 1:
        return False
    soma = 0
    for i, n in enumerate(reversed(d)):
        if i % 2:
            n = n * 2 - 9 if n > 4 else n * 2
        soma += n
    return soma % 10 == 0


_PADROES = {
    'cpf': (re.compile(r'(?<![\d.])\d{3}\.?\d{3}\.?\d{3}-?\d{2}(?!\d)'), cpf_valido),
    'cnpj': (re.compile(r'(?<![\w.])[0-9A-Za-z]{2}\.?[0-9A-Za-z]{3}\.?[0-9A-Za-z]{3}/?[0-9A-Za-z]{4}-?\d{2}(?!\d)'), cnpj_valido),
    'cartao': (re.compile(r'(?<![\d.])[3-6]\d{3}(?:[ -]?\d{4}){2}[ -]?\d{1,7}(?!\d)'), cartao_valido),
}


def dados_pessoais(texto, tipos=('cpf', 'cnpj', 'cartao')):
    """Conta documentos válidos no texto. Devolve quantidades e uma amostra mascarada, nunca o dado inteiro."""
    achados = {}
    for tipo in tipos:
        padrao, valido = _PADROES[tipo]
        unicos = {re.sub(r'[^0-9A-Za-z]', '', m) for m in padrao.findall(texto) if valido(m)}
        if unicos:
            amostra = sorted(unicos)[0]
            achados[tipo] = {'quantidade': len(unicos), 'amostra': '*' * (len(amostra) - 2) + amostra[-2:]}
    return achados


def tamanho(n):
    for unidade in ('B', 'KB', 'MB', 'GB', 'TB'):
        if n < 1000 or unidade == 'TB':
            return (('%d' if unidade == 'B' else '%.1f') % n).replace('.', ',') + ' ' + unidade
        n /= 1000


def duracao(segundos):
    segundos = int(round(segundos))
    if segundos < 90:
        return '%d s' % segundos
    if segundos < 5400:
        return '%d min' % round(segundos / 60)
    return '%.1f h' % (segundos / 3600)
