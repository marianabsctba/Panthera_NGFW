"""Interpretador de JavaScript/JScript para a sandbox. Nada aqui toca em arquivo, rede ou processo.

Cobre a linguagem usada por scripts maliciosos de verdade (ES5 e o mais comum do que veio depois).
O código vira funções do Python, e cada passo conta para um limite."""
import math
import random
import re
import time
from urllib.parse import quote, unquote


class Limite(Exception):
    pass


class ErroDeSintaxe(Exception):
    pass


class Lancado(Exception):
    def __init__(self, valor):
        super().__init__(texto(valor))
        self.valor = valor


class _Indefinido:
    def __repr__(self):
        return 'undefined'

    def __bool__(self):
        return False


UNDEF = _Indefinido()


class Objeto:
    __slots__ = ('props', 'proto', 'classe')

    def __init__(self, props=None, proto=None, classe='Object'):
        self.props, self.proto, self.classe = props if props is not None else {}, proto, classe

    def pega(self, k):
        o = self
        while o is not None:
            if k in o.props:
                return o.props[k]
            o = o.proto
        return UNDEF

    def poe(self, k, v):
        self.props[k] = v


class Lista(Objeto):
    __slots__ = ('itens',)

    def __init__(self, itens=()):
        super().__init__(classe='Array')
        self.itens = list(itens)


class Expressao(Objeto):
    __slots__ = ('re', 'fonte', 'marcas')

    def __init__(self, fonte, marcas=''):
        super().__init__(classe='RegExp')
        self.fonte, self.marcas = fonte, marcas
        convertido = fonte.replace('(?<', '(?P<').replace('(?P<=', '(?<=').replace('(?P<!', '(?<!').replace('[^]', r'[\s\S]').replace('[]', r'(?!)')
        try:
            self.re = re.compile(convertido, re.A | (re.I if 'i' in marcas else 0) | (re.M if 'm' in marcas else 0) | (re.S if 's' in marcas else 0))
        except (re.error, OverflowError):
            raise Lancado('SyntaxError: expressão regular') from None
        self.props['lastIndex'] = 0


class Nativa(Objeto):
    __slots__ = ('fn', 'nome')

    def __init__(self, fn, nome=''):
        super().__init__(classe='Function')
        self.fn, self.nome = fn, nome


class Funcao(Objeto):
    __slots__ = ('nome', 'params', 'corpo', 'escopo', 'fonte', 'seta', 'este')

    def __init__(self, nome, params, corpo, escopo, fonte, seta=False, este=None):
        super().__init__(classe='Function')
        self.nome, self.params, self.corpo, self.escopo, self.fonte, self.seta, self.este = nome, params, corpo, escopo, fonte, seta, este
        if not seta:
            self.props['prototype'] = Objeto({'constructor': self})


class Escopo:
    __slots__ = ('v', 'pai')

    def __init__(self, pai=None, v=None):
        self.v, self.pai = v if v is not None else {}, pai

    def dono(self, nome):
        e = self
        while e is not None:
            if nome in e.v:
                return e
            e = e.pai
        return None


# conversões

def numero(v):
    if v is True or v is False:
        return int(v)
    if isinstance(v, (int, float)):
        return v
    if v is None:
        return 0
    if v is UNDEF:
        return math.nan
    s = texto(v).strip()
    if not s:
        return 0
    try:
        if s[:2].lower() == '0x':
            return int(s, 16)
        if re.fullmatch(r'[+-]?\d+', s):
            return int(s) if len(s) < 16 else float(s)
        if re.fullmatch(r'[+-]?(\d+\.?\d*|\.\d+)([eE][+-]?\d+)?', s):
            return float(s)
    except (ValueError, OverflowError):
        pass
    return math.nan


def _do_numero(v):
    if v != v:
        return 'NaN'
    if v in (math.inf, -math.inf):
        return 'Infinity' if v > 0 else '-Infinity'
    if v == int(v) and abs(v) < 1e21:
        return str(int(v))
    s = repr(float(v))
    return re.sub(r'e([+-])0*(\d)', r'e\1\2', s)


def texto(v):
    if isinstance(v, str):
        return v
    if v is True:
        return 'true'
    if v is False:
        return 'false'
    if isinstance(v, (int, float)):
        return _do_numero(v)
    if v is None:
        return 'null'
    if v is UNDEF:
        return 'undefined'
    if isinstance(v, bytes):
        return v.decode('latin-1')
    if isinstance(v, Lista):
        return ','.join('' if x is None or x is UNDEF else texto(x) for x in v.itens)
    if isinstance(v, Expressao):
        return '/%s/%s' % (v.fonte, v.marcas)
    if isinstance(v, Funcao):
        return v.fonte
    if isinstance(v, Nativa):
        return 'function %s() { [native code] }' % v.nome
    if hasattr(v, 'como_texto'):
        return v.como_texto()
    if isinstance(v, Objeto):
        if v.classe == 'Error':
            return '%s: %s' % (texto(v.pega('name')), texto(v.pega('message')))
        return '[object %s]' % v.classe
    return str(v)


def verdade(v):
    if v is None or v is UNDEF:
        return False
    if isinstance(v, (int, float)):
        return v == v and v != 0
    return v != '' if isinstance(v, (str, bytes)) else True


def inteiro32(v):
    v = numero(v)
    if v != v or v in (math.inf, -math.inf):
        return 0
    v = int(v) & 0xFFFFFFFF
    return v - 0x100000000 if v & 0x80000000 else v


def _limpo(v):
    return int(v) if isinstance(v, float) and v == v and abs(v) < 2 ** 53 and v == int(v) else v


def _basico(v):
    return v is None or v is UNDEF or isinstance(v, (str, int, float, bool))


# leitura do código

_PALAVRAS = {'var', 'let', 'const', 'function', 'return', 'if', 'else', 'for', 'while', 'do', 'break', 'continue', 'switch', 'case', 'default', 'throw',
             'try', 'catch', 'finally', 'new', 'delete', 'typeof', 'void', 'in', 'instanceof', 'this', 'null', 'true', 'false', 'with'}
_FICHA = re.compile(r'''(?P<esp>[ \t\x0b\x0c\u00a0\ufeff]+|//[^\n\r\u2028]*|/\*[\s\S]*?\*/|<!--[^\n\r]*)|(?P<nl>[\n\r\u2028\u2029]+)
|(?P<num>0[xX][0-9a-fA-F]+|0[bB][01]+|0[oO][0-7]+|(?:\d+\.?\d*|\.\d+)(?:[eE][+-]?\d+)?)
|(?P<nome>(?:[A-Za-z_$\u0080-\uffff]|\\u[0-9a-fA-F]{4})(?:[\w$\u0080-\uffff]|\\u[0-9a-fA-F]{4})*)
|(?P<str>"(?:[^"\\\n\r]|\\(?:\r\n|[\s\S]))*"|'(?:[^'\\\n\r]|\\(?:\r\n|[\s\S]))*')
|(?P<op>>>>=|===|!==|>>>|<<=|>>=|\*\*=|\.\.\.|=>|==|!=|<=|>=|&&|\|\||\?\?|\?\.(?!\d)|\+\+|--|\+=|-=|\*=|/=|%=|&=|\|=|\^=|<<|>>|\*\*|[{}()\[\];,<>+\-*/%&|^!~?:=.@#])''', re.X)
_REGEX = re.compile(r'/((?:[^/\\\[\n\r]|\\.|\[(?:[^\]\\\n\r]|\\.)*\])+)/([a-z]*)')
_ESCAPES = {'n': '\n', 't': '\t', 'r': '\r', 'b': '\b', 'f': '\f', 'v': '\v', '0': '\0'}


def _desescapar(s):
    def troca(m):
        c = m[1]
        if c[0] in 'xu' and len(c) > 1:
            return chr(int(c.strip('xu{}'), 16))
        if c[0] in '01234567':
            return chr(int(c, 8))
        return '' if c[0] in '\r\n' else _ESCAPES.get(c, c)
    return re.sub(r'\\(x[0-9a-fA-F]{2}|u[0-9a-fA-F]{4}|u\{[0-9a-fA-F]{1,5}\}|[0-3]?[0-7]{1,2}|\r\n|[\s\S])', troca, s) if '\\' in s else s


def fichas(codigo):
    saida, i, nova_linha, n = [], 0, True, len(codigo)
    pilha_modelo = []
    while i < n:
        c = codigo[i]
        if c == '`' or (c == '}' and pilha_modelo and pilha_modelo[-1] == 0):
            if c == '}':
                pilha_modelo.pop()
            j, partes = i + 1, ''
            while True:
                if j >= n:
                    raise ErroDeSintaxe('modelo sem fim')
                if codigo[j] == '\\':
                    partes += codigo[j:j + 2]
                    j += 2
                elif codigo[j] == '`':
                    saida.append(('modelo_fim' if c == '}' else 'modelo', _desescapar(partes), nova_linha, i))
                    i = j + 1
                    break
                elif codigo[j:j + 2] == '${':
                    saida.append(('modelo_meio' if c == '}' else 'modelo_ini', _desescapar(partes), nova_linha, i))
                    pilha_modelo.append(0)
                    i = j + 2
                    break
                else:
                    partes += codigo[j]
                    j += 1
            nova_linha = False
            continue
        if c == '/' and codigo[i + 1:i + 2] not in ('/', '*'):
            t = saida[-1] if saida else None
            if t is None or (t[0] == 'op' and t[1] not in (')', ']', '}')) or (t[0] == 'pal' and t[1] not in ('this', 'null', 'true', 'false')):
                m = _REGEX.match(codigo, i)
                if m:
                    saida.append(('regex', (m[1], m[2]), nova_linha, i))
                    i, nova_linha = m.end(), False
                    continue
        m = _FICHA.match(codigo, i)
        if not m:
            raise ErroDeSintaxe('caractere inesperado em %d' % i)
        classe, valor, i0, i = m.lastgroup, m[0], i, m.end()
        if classe == 'nl' or classe == 'esp':
            nova_linha = nova_linha or classe == 'nl' or '\n' in valor
            continue
        if classe == 'num':
            baixo = valor.lower()
            if baixo[:2] in ('0x', '0b', '0o'):
                valor = int(baixo, 0)
            elif re.fullmatch(r'0[0-7]+', valor):
                valor = int(valor, 8)
            else:
                valor = int(valor) if valor.isdigit() else _limpo(float(valor))
        elif classe == 'str':
            valor = _desescapar(valor[1:-1])
        elif classe == 'nome':
            valor = _desescapar(valor)
            classe = 'pal' if valor in _PALAVRAS else 'nome'
        elif pilha_modelo and valor in '{}':
            pilha_modelo[-1] += 1 if valor == '{' else -1
        saida.append((classe, valor, nova_linha, i0))
        nova_linha = False
    saida.append(('fim', '', True, n))
    return saida


_PRECEDENCIA = {'??': 1, '||': 1, '&&': 2, '|': 3, '^': 4, '&': 5, '==': 6, '!=': 6, '===': 6, '!==': 6, '<': 7, '>': 7, '<=': 7, '>=': 7, 'instanceof': 7, 'in': 7,
                '<<': 8, '>>': 8, '>>>': 8, '+': 9, '-': 9, '*': 10, '/': 10, '%': 10, '**': 11}
_ATRIBUI = {'=', '+=', '-=', '*=', '/=', '%=', '&=', '|=', '^=', '<<=', '>>=', '>>>=', '**='}


class Leitor:
    """Transforma o código em uma árvore de tuplas."""

    def __init__(self, codigo):
        self.codigo, self.f, self.i = codigo, fichas(codigo), 0

    def ver(self, *valores):
        t = self.f[self.i]
        return t[0] in ('op', 'pal') and t[1] in valores

    def pula(self, valor):
        if self.ver(valor):
            self.i += 1
            return True
        return False

    def exige(self, valor):
        if not self.pula(valor):
            raise ErroDeSintaxe('esperava %s perto de %d' % (valor, self.f[self.i][3]))

    def nome(self, qualquer=False):
        t = self.f[self.i]
        if t[0] != 'nome' and not (qualquer and t[0] == 'pal'):
            raise ErroDeSintaxe('esperava um nome perto de %d' % t[3])
        self.i += 1
        return t[1]

    def fim_de_linha(self):
        if not self.pula(';') and not self.ver('}') and not self.f[self.i][2] and self.f[self.i][0] != 'fim':
            raise ErroDeSintaxe('faltou ponto e vírgula perto de %d' % self.f[self.i][3])

    def programa(self):
        itens = []
        while self.f[self.i][0] != 'fim':
            itens.append(self.comando())
        return itens

    def bloco(self):
        self.exige('{')
        itens = []
        while not self.pula('}'):
            itens.append(self.comando())
        return itens

    def comando(self):
        classe, valor = self.f[self.i][:2]
        if classe == 'op':
            if valor == '{':
                return ('bloco', self.bloco())
            if valor == ';':
                self.i += 1
                return ('vazio',)
        if classe == 'nome':
            if self.f[self.i + 1][:2] == ('op', ':'):
                self.i += 2
                return ('rotulo', valor, self.comando())
        if classe == 'pal':
            metodo = getattr(self, '_c_' + valor, None)
            if metodo:
                self.i += 1
                return metodo()
        e = self.expressao()
        self.fim_de_linha()
        return ('expr', e)

    def _declara(self, forma, sem_in=False):
        itens = []
        while True:
            n = self.nome()
            itens.append((n, self.atribuicao(sem_in) if self.pula('=') else None))
            if not self.pula(','):
                return ('var', forma, itens)

    def _c_var(self, forma='var'):
        d = self._declara(forma)
        self.fim_de_linha()
        return d

    def _c_let(self):
        return self._c_var('let')

    _c_const = _c_let

    def _c_function(self):
        return ('funcao', self._funcao(self.f[self.i - 1][3]))

    def _funcao(self, inicio):
        nome = self.nome() if self.f[self.i][0] == 'nome' else ''
        self.exige('(')
        return self._resto_da_funcao(nome, inicio)

    def _resto_da_funcao(self, nome, inicio):
        params = []
        while not self.pula(')'):
            resto = self.pula('...')
            params.append((self.nome(), self.atribuicao() if self.pula('=') else None, resto))
            if not self.ver(')'):
                self.exige(',')
        corpo = self.bloco()
        return (nome, params, corpo, self.codigo[inicio:self.f[self.i - 1][3] + 1])

    def _c_return(self):
        t = self.f[self.i]
        v = None if t[2] or self.ver(';', '}') or t[0] == 'fim' else self.expressao()
        self.fim_de_linha()
        return ('return', v)

    def _c_if(self):
        self.exige('(')
        c = self.expressao()
        self.exige(')')
        sim = self.comando()
        return ('if', c, sim, self.comando() if self.pula('else') else None)

    def _c_for(self):
        self.exige('(')
        inicio = None
        if self.ver('var', 'let', 'const'):
            forma = self.f[self.i][1]
            self.i += 1
            if self.f[self.i + 1][:2] in (('pal', 'in'), ('nome', 'of')):
                alvo = ('nome', self.nome())
                return self._for_cada(alvo, forma)
            inicio = self._declara('var' if forma == 'var' else 'let', True)
        elif not self.ver(';'):
            e = self.expressao(True)
            if self.ver('in') or self.f[self.i][:2] == ('nome', 'of'):
                return self._for_cada(e, None)
            inicio = ('expr', e)
        self.exige(';')
        c = None if self.ver(';') else self.expressao()
        self.exige(';')
        p = None if self.ver(')') else self.expressao()
        self.exige(')')
        return ('for', inicio, c, p, self.comando())

    def _for_cada(self, alvo, forma):
        chaves = self.f[self.i][1] == 'in'
        self.i += 1
        o = self.expressao()
        self.exige(')')
        return ('forin' if chaves else 'forof', alvo, forma, o, self.comando())

    def _c_while(self):
        self.exige('(')
        c = self.expressao()
        self.exige(')')
        return ('for', None, c, None, self.comando())

    def _c_do(self):
        corpo = self.comando()
        self.exige('while')
        self.exige('(')
        c = self.expressao()
        self.exige(')')
        self.pula(';')
        return ('do', corpo, c)

    def _salto(self, tipo):
        t = self.f[self.i]
        r = self.nome() if t[0] == 'nome' and not t[2] else None
        self.fim_de_linha()
        return (tipo, r)

    def _c_break(self):
        return self._salto('break')

    def _c_continue(self):
        return self._salto('continue')

    def _c_throw(self):
        e = self.expressao()
        self.fim_de_linha()
        return ('throw', e)

    def _c_try(self):
        corpo, nome, pega, fim = self.bloco(), None, None, None
        if self.pula('catch'):
            if self.pula('('):
                nome = self.nome()
                self.exige(')')
            pega = self.bloco()
        if self.pula('finally'):
            fim = self.bloco()
        return ('try', corpo, nome, pega, fim)

    def _c_switch(self):
        self.exige('(')
        v = self.expressao()
        self.exige(')')
        self.exige('{')
        casos = []
        while not self.pula('}'):
            teste = None if self.pula('default') else (self.exige('case'), self.expressao())[1]
            self.exige(':')
            itens = []
            while not self.ver('case', 'default', '}'):
                itens.append(self.comando())
            casos.append((teste, itens))
        return ('switch', v, casos)

    def expressao(self, sem_in=False):
        e = self.atribuicao(sem_in)
        while self.pula(','):
            e = ('virgula', e, self.atribuicao(sem_in))
        return e

    def _seta(self):
        """Reconhece (a, b) => e a => sem voltar atrás no meio de uma expressão."""
        inicio, t = self.i, self.f[self.i]
        if t[0] == 'nome' and self.f[self.i + 1][:2] == ('op', '=>'):
            params = [(t[1], None, False)]
            self.i += 2
        elif t[:2] == ('op', '('):
            fundo, j = 0, self.i
            while j < len(self.f):
                if self.f[j][0] == 'op':
                    fundo += (self.f[j][1] in '([{') - (self.f[j][1] in ')]}')
                j += 1
                if fundo == 0:
                    break
            if j >= len(self.f) or self.f[j][:2] != ('op', '=>'):
                return None
            self.i += 1
            params = []
            while not self.pula(')'):
                resto = self.pula('...')
                params.append((self.nome(), self.atribuicao() if self.pula('=') else None, resto))
                if not self.ver(')'):
                    self.exige(',')
            self.exige('=>')
        else:
            return None
        corpo = self.bloco() if self.ver('{') else [('return', self.atribuicao())]
        return ('funcao', ('', params, corpo, self.codigo[self.f[inicio][3]:self.f[self.i][3]]), True)

    def atribuicao(self, sem_in=False):
        seta = self._seta()
        if seta:
            return seta
        e = self.binaria(0, sem_in)
        if self.pula('?'):
            a = self.atribuicao()
            self.exige(':')
            return ('se', e, a, self.atribuicao(sem_in))
        t = self.f[self.i]
        if t[0] == 'op' and t[1] in _ATRIBUI:
            if e[0] not in ('nome', 'membro'):
                raise ErroDeSintaxe('atribuição inválida')
            self.i += 1
            return ('atribui', t[1][:-1], e, self.atribuicao(sem_in))
        return e

    def binaria(self, minimo, sem_in):
        e = self.unaria()
        while True:
            t = self.f[self.i]
            p = _PRECEDENCIA.get(t[1]) if t[0] in ('op', 'pal') else None
            if p is None or p <= minimo and not (p == minimo == 11) or (sem_in and t[1] == 'in'):
                return e
            self.i += 1
            e = ('bin', t[1], e, self.binaria(p, sem_in))

    def unaria(self):
        t = self.f[self.i]
        if t[0] in ('op', 'pal') and t[1] in ('!', '~', '+', '-', 'typeof', 'void', 'delete'):
            self.i += 1
            return ('un', t[1], self.unaria())
        if t[0] == 'op' and t[1] in ('++', '--'):
            self.i += 1
            return ('muda', 1 if t[1] == '++' else -1, True, self.unaria())
        e = self.posfixa(self.primaria())
        t = self.f[self.i]
        if t[0] == 'op' and t[1] in ('++', '--') and not t[2]:
            self.i += 1
            return ('muda', 1 if t[1] == '++' else -1, False, e)
        return e

    def argumentos(self):
        itens = []
        while not self.pula(')'):
            itens.append((self.pula('...'), self.atribuicao()))
            if not self.ver(')'):
                self.exige(',')
        return itens

    def posfixa(self, e, chama=True):
        while True:
            if self.pula('.'):
                e = ('membro', e, ('valor', self.nome(True)))
            elif self.ver('?.'):
                self.i += 1
                if self.pula('('):
                    e = ('chama', e, self.argumentos())
                elif self.pula('['):
                    e = ('membro', e, self.expressao())
                    self.exige(']')
                else:
                    e = ('membro', e, ('valor', self.nome(True)))
            elif self.pula('['):
                e = ('membro', e, self.expressao())
                self.exige(']')
            elif chama and self.pula('('):
                e = ('chama', e, self.argumentos())
            else:
                return e

    def primaria(self):
        classe, valor, _, inicio = self.f[self.i]
        self.i += 1
        if classe in ('num', 'str', 'modelo'):
            return ('valor', valor)
        if classe == 'nome':
            return ('nome', valor)
        if classe == 'regex':
            return ('regex', *valor)
        if classe == 'modelo_ini':
            partes = [('valor', valor)]
            while True:
                partes.append(self.expressao())
                c, v = self.f[self.i][:2]
                if c not in ('modelo_meio', 'modelo_fim'):
                    raise ErroDeSintaxe('modelo malformado')
                self.i += 1
                partes.append(('valor', v))
                if c == 'modelo_fim':
                    return ('junta', partes)
        if classe == 'pal':
            if valor in ('null', 'true', 'false'):
                return ('valor', {'null': None, 'true': True, 'false': False}[valor])
            if valor == 'this':
                return ('this',)
            if valor == 'function':
                return ('funcao', self._funcao(inicio), False)
            if valor == 'new':
                alvo = self.posfixa(self.primaria(), False)
                return ('new', alvo, self.argumentos() if self.pula('(') else [])
        if classe == 'op':
            if valor == '(':
                e = self.expressao()
                self.exige(')')
                return e
            if valor == '[':
                itens = []
                while not self.pula(']'):
                    if self.ver(','):
                        itens.append((False, ('valor', UNDEF)))
                    else:
                        itens.append((self.pula('...'), self.atribuicao()))
                    if not self.ver(']'):
                        self.exige(',')
                return ('lista', itens)
            if valor == '{':
                itens = []
                while not self.pula('}'):
                    c, chave, _, ini = self.f[self.i]
                    self.i += 1
                    if c == 'op' and chave == '[':
                        chave = self.atribuicao()
                        self.exige(']')
                    elif c in ('nome', 'pal', 'str', 'num'):
                        chave = ('valor', texto(chave))
                    else:
                        raise ErroDeSintaxe('objeto malformado')
                    if self.pula('('):
                        itens.append((chave, ('funcao', self._resto_da_funcao('', ini), False)))
                    elif self.pula(':'):
                        itens.append((chave, self.atribuicao()))
                    else:
                        itens.append((chave, ('nome', chave[1])))
                    if not self.ver('}'):
                        self.exige(',')
                return ('objeto', itens)
        raise ErroDeSintaxe('inesperado perto de %d' % inicio)


def _declaradas(comandos, nomes, funcoes):
    """Junta as variáveis e funções que o JavaScript cria antes de rodar o corpo."""
    for c in comandos:
        if not c:
            continue
        t = c[0]
        if t == 'var' and c[1] == 'var':
            nomes.update(n for n, _ in c[2])
        elif t == 'funcao':
            funcoes.append(c[1])
        elif t == 'bloco':
            _declaradas(c[1], nomes, funcoes)
        elif t == 'if':
            _declaradas([c[2], c[3]], nomes, funcoes)
        elif t == 'for':
            _declaradas([c[1], c[4]], nomes, funcoes)
        elif t in ('forin', 'forof'):
            if c[2] == 'var':
                nomes.add(c[1][1])
            _declaradas([c[4]], nomes, funcoes)
        elif t == 'do':
            _declaradas([c[1]], nomes, funcoes)
        elif t == 'rotulo':
            _declaradas([c[2]], nomes, funcoes)
        elif t == 'try':
            for parte in (c[1], c[3], c[4]):
                _declaradas(parte or [], nomes, funcoes)
        elif t == 'switch':
            for _, itens in c[2]:
                _declaradas(itens, nomes, funcoes)


class Maquina:
    def __init__(self, passos=20_000_000, segundos=8, memoria=64 * 1024 * 1024):
        self.passos, self.fim, self.memoria = passos, time.monotonic() + segundos, memoria
        self.globais = Escopo()
        self.fundo = 0
        self.sorteio = random.Random(7)
        self.adiadas = []
        self.ao_avaliar = lambda codigo: None
        self._montar()

    # execução

    def rodar(self, codigo):
        arvore = Leitor(codigo).programa()
        valor = self._corpo(arvore, self.globais, UNDEF)
        return valor

    def esvaziar(self, limite=200):
        """Roda o que foi marcado com setTimeout e eventos, sem esperar o tempo passar."""
        while self.adiadas and limite:
            limite -= 1
            f, args = self.adiadas.pop(0)
            try:
                if isinstance(f, str):
                    self.avaliar(f)
                else:
                    self.chamar(f, UNDEF, args)
            except Lancado:
                continue

    def avaliar(self, codigo, escopo=None):
        self.ao_avaliar(codigo)
        try:
            return self._corpo(Leitor(codigo).programa(), escopo or self.globais, UNDEF)
        except ErroDeSintaxe as e:
            raise Lancado(self.erro('SyntaxError', str(e))) from None

    def _corpo(self, comandos, escopo, este):
        nomes, funcoes = set(), []
        _declaradas(comandos, nomes, funcoes)
        for n in nomes:
            escopo.v.setdefault(n, UNDEF)
        for f in funcoes:
            escopo.v[f[0]] = Funcao(*f[:3], escopo, f[3])
        escopo.v.setdefault('this', este)
        ultimo = UNDEF
        for c in comandos:
            r = self.fazer(c, escopo)
            if r is not None:
                if r[0] == 'return':
                    return r[1]
                if r[0] == 'valor':
                    ultimo = r[1]
        return ultimo

    def gastar(self, n=1):
        self.passos -= n
        if self.passos < 0 or (self.passos & 1023) == 0 and time.monotonic() > self.fim:
            raise Limite

    def fazer(self, c, e):
        self.gastar()
        return getattr(self, '_f_' + c[0])(c, e)

    def _varios(self, comandos, e):
        if any(c[0] == 'var' and c[1] == 'let' for c in comandos):
            e = Escopo(e)
        for c in comandos:
            r = self.fazer(c, e)
            if r is not None and r[0] != 'valor':
                return r
        return None

    def _f_vazio(self, c, e):
        return None

    def _f_expr(self, c, e):
        return ('valor', self.ver(c[1], e))

    def _f_bloco(self, c, e):
        return self._varios(c[1], e)

    def _f_funcao(self, c, e):
        return None

    def _f_var(self, c, e):
        for nome, valor in c[2]:
            if c[1] == 'let':
                e.v[nome] = self.ver(valor, e) if valor else UNDEF
            elif valor:
                dono = e.dono(nome) or self.globais
                dono.v[nome] = self.ver(valor, e)

    def _f_return(self, c, e):
        return ('return', self.ver(c[1], e) if c[1] else UNDEF)

    def _f_if(self, c, e):
        if verdade(self.ver(c[1], e)):
            return self.fazer(c[2], e)
        return self.fazer(c[3], e) if c[3] else None

    @staticmethod
    def _sair(r, rotulo):
        """Devolve (sair do laço, resultado)."""
        if r is None or r[0] == 'valor':
            return False, None
        if r[0] == 'break':
            return True, None if r[1] in (None, rotulo) else r
        if r[0] == 'continue':
            return (False, None) if r[1] in (None, rotulo) else (True, r)
        return True, r

    def _f_for(self, c, e, rotulo=None):
        e = Escopo(e)
        if c[1]:
            self.fazer(c[1], e)
        while c[2] is None or verdade(self.ver(c[2], e)):
            sair, r = self._sair(self.fazer(c[4], e), rotulo)
            if sair:
                return r
            if c[3]:
                self.ver(c[3], e)
        return None

    def _f_do(self, c, e, rotulo=None):
        while True:
            sair, r = self._sair(self.fazer(c[1], e), rotulo)
            if sair:
                return r
            if not verdade(self.ver(c[2], e)):
                return None

    def _cada(self, c, e, itens, rotulo):
        if c[2] in ('let', 'const'):
            e = Escopo(e, {c[1][1]: UNDEF})
        for item in itens:
            self.guardar(c[1], item, e)
            sair, r = self._sair(self.fazer(c[4], e), rotulo)
            if sair:
                return r
        return None

    def _f_forin(self, c, e, rotulo=None):
        o = self.ver(c[3], e)
        chaves = [str(i) for i in range(len(o.itens if isinstance(o, Lista) else o))] if isinstance(o, (Lista, str)) else []
        while isinstance(o, Objeto):
            chaves += [k for k in o.props if k not in chaves and k != 'constructor' and not isinstance(o, Expressao)]
            o = o.proto
        return self._cada(c, e, chaves, rotulo)

    def _f_forof(self, c, e, rotulo=None):
        o = self.ver(c[3], e)
        return self._cada(c, e, list(o.itens if isinstance(o, Lista) else texto(o)), rotulo)

    def _f_rotulo(self, c, e):
        if c[2][0] in ('for', 'do', 'forin', 'forof'):
            return getattr(self, '_f_' + c[2][0])(c[2], e, c[1])
        r = self.fazer(c[2], e)
        return None if r and r[0] == 'break' and r[1] == c[1] else r

    def _f_break(self, c, e):
        return c

    _f_continue = _f_break

    def _f_throw(self, c, e):
        raise Lancado(self.ver(c[1], e))

    def _f_try(self, c, e):
        r = None
        try:
            r = self._varios(c[1], e)
        except (Lancado, RecursionError) as erro:
            if c[3] is None:
                if c[4] is None:
                    raise
                r = self._varios(c[4], e)
                if r:
                    return r
                raise
            valor = erro.valor if isinstance(erro, Lancado) else self.erro('RangeError', 'pilha')
            r = self._varios(c[3], Escopo(e, {c[2]: valor} if c[2] else {}))
        if c[4] is not None:
            f = self._varios(c[4], e)
            r = f or r
        return r

    def _f_switch(self, c, e):
        v = self.ver(c[1], e)
        achou = next((i for i, (t, _) in enumerate(c[2]) if t is not None and self.identico(v, self.ver(t, e))), None)
        if achou is None:
            achou = next((i for i, (t, _) in enumerate(c[2]) if t is None), len(c[2]))
        for _, itens in c[2][achou:]:
            r = self._varios(itens, e)
            if r:
                return None if r[0] == 'break' and r[1] is None else r
        return None

    # expressões

    def ver(self, x, e):
        self.passos -= 1
        if self.passos < 0 or (self.passos & 1023) == 0 and time.monotonic() > self.fim:
            raise Limite
        t = x[0]
        if t == 'valor':
            return x[1]
        if t == 'nome':
            n = e
            nome = x[1]
            while n is not None:
                if nome in n.v:
                    return n.v[nome]
                n = n.pai
            if nome == 'undefined':
                return UNDEF
            raise Lancado(self.erro('ReferenceError', "'%s' is undefined" % nome))
        return getattr(self, '_v_' + t)(x, e)

    def _v_this(self, x, e):
        dono = e.dono('this')
        v = dono.v['this'] if dono else UNDEF
        return self.janela if v is UNDEF or v is None else v

    def _v_virgula(self, x, e):
        self.ver(x[1], e)
        return self.ver(x[2], e)

    def _v_regex(self, x, e):
        return Expressao(x[1], x[2])

    def _v_junta(self, x, e):
        return self.medir(''.join(texto(self.primitivo(self.ver(p, e))) for p in x[1]))

    def _v_se(self, x, e):
        return self.ver(x[2] if verdade(self.ver(x[1], e)) else x[3], e)

    def _v_funcao(self, x, e):
        nome, params, corpo, fonte = x[1]
        seta = x[2]
        este = self._v_this(None, e) if seta else None
        if nome:
            e = Escopo(e)
        f = Funcao(nome, params, corpo, e, fonte, seta, este)
        if nome:
            e.v[nome] = f
        return f

    def _varios_valores(self, itens, e):
        saida = []
        for espalha, item in itens:
            v = self.ver(item, e)
            if espalha:
                saida += v.itens if isinstance(v, Lista) else list(texto(v))
            else:
                saida.append(v)
        return saida

    def _v_lista(self, x, e):
        return Lista(self._varios_valores(x[1], e))

    def _v_objeto(self, x, e):
        return Objeto({texto(self.ver(k, e)): self.ver(v, e) for k, v in x[1]})

    def _v_membro(self, x, e):
        return self.pega(self.ver(x[1], e), self.ver(x[2], e))

    def _v_chama(self, x, e):
        alvo = x[1]
        if alvo[0] == 'membro':
            o = self.ver(alvo[1], e)
            chave = self.ver(alvo[2], e)
            f = self.pega(o, chave)
            args = self._varios_valores(x[2], e)
            if f is UNDEF:
                raise Lancado(self.erro('TypeError', '%s não é função' % texto(chave)[:60]))
            return self.chamar(f, o, args)
        f = self.ver(alvo, e)
        args = self._varios_valores(x[2], e)
        if f is self.eval:
            return self.avaliar(args[0], e) if args and isinstance(args[0], str) else (args[0] if args else UNDEF)
        return self.chamar(f, UNDEF, args)

    def _v_new(self, x, e):
        return self.criar(self.ver(x[1], e), self._varios_valores(x[2], e))

    def criar(self, f, args):
        if isinstance(f, Funcao):
            proto = f.props.get('prototype')
            o = Objeto(proto=proto if isinstance(proto, Objeto) else None)
            r = self.chamar(f, o, args)
            return r if isinstance(r, Objeto) else o
        if isinstance(f, Nativa):
            return f.fn(None, args)
        if hasattr(f, 'chamar'):
            return f.chamar('', args)
        raise Lancado(self.erro('TypeError', 'não é construtor'))

    def chamar(self, f, este, args):
        self.gastar()
        if isinstance(f, Nativa):
            return f.fn(este, args)
        if not isinstance(f, Funcao):
            if hasattr(f, 'chamar'):
                return f.chamar('', args)
            raise Lancado(self.erro('TypeError', 'não é função'))
        if self.fundo > 400:
            raise Lancado(self.erro('RangeError', 'Maximum call stack size exceeded'))
        e = Escopo(f.escopo)
        for i, (nome, padrao, resto) in enumerate(f.params):
            if resto:
                e.v[nome] = Lista(args[i:])
            else:
                v = args[i] if i < len(args) else UNDEF
                e.v[nome] = self.ver(padrao, e) if v is UNDEF and padrao else v
        if not f.seta:
            argumentos = Lista(args)
            argumentos.props['callee'] = f
            e.v.setdefault('arguments', argumentos)
        self.fundo += 1
        try:
            nomes, funcoes = set(), []
            _declaradas(f.corpo, nomes, funcoes)
            for n in nomes:
                e.v.setdefault(n, UNDEF)
            for g in funcoes:
                e.v[g[0]] = Funcao(*g[:3], e, g[3])
            e.v['this'] = f.este if f.seta else este
            for c in f.corpo:
                r = self.fazer(c, e)
                if r is not None and r[0] == 'return':
                    return r[1]
            return UNDEF
        finally:
            self.fundo -= 1

    def guardar(self, alvo, valor, e):
        if alvo[0] == 'nome':
            (e.dono(alvo[1]) or self.globais).v[alvo[1]] = valor
        elif alvo[0] == 'membro':
            self.poe(self.ver(alvo[1], e), self.ver(alvo[2], e), valor)
        else:
            raise Lancado(self.erro('ReferenceError', 'atribuição inválida'))
        return valor

    def _v_atribui(self, x, e):
        _, op, alvo, valor = x
        if alvo[0] == 'membro':
            o, k = self.ver(alvo[1], e), self.ver(alvo[2], e)
            v = self.ver(valor, e) if not op else self.conta(op, self.pega(o, k), self.ver(valor, e))
            self.poe(o, k, v)
            return v
        v = self.ver(valor, e) if not op else self.conta(op, self.ver(alvo, e), self.ver(valor, e))
        return self.guardar(alvo, v, e)

    def _v_muda(self, x, e):
        _, quanto, antes, alvo = x
        velho = numero(self.primitivo(self.ver(alvo, e)))
        novo = velho + quanto
        self.guardar(alvo, novo, e)
        return novo if antes else velho

    def _v_un(self, x, e):
        op = x[1]
        if op == 'typeof':
            if x[2][0] == 'nome' and not e.dono(x[2][1]):
                return 'undefined'
            v = self.ver(x[2], e)
            if v is UNDEF:
                return 'undefined'
            if v is None:
                return 'object'
            if isinstance(v, bool):
                return 'boolean'
            if isinstance(v, (int, float)):
                return 'number'
            if isinstance(v, str):
                return 'string'
            return 'function' if isinstance(v, (Funcao, Nativa)) else 'object'
        if op == 'delete':
            if x[2][0] == 'membro':
                o = self.ver(x[2][1], e)
                if isinstance(o, Objeto):
                    o.props.pop(texto(self.ver(x[2][2], e)), None)
            return True
        v = self.primitivo(self.ver(x[2], e)) if op != '!' else self.ver(x[2], e)
        if op == '!':
            return not verdade(v)
        if op == '-':
            return -numero(v)
        if op == '+':
            return numero(v)
        if op == '~':
            return ~inteiro32(v)
        return UNDEF

    def _v_bin(self, x, e):
        op = x[1]
        a = self.ver(x[2], e)
        if op == '&&':
            return self.ver(x[3], e) if verdade(a) else a
        if op == '||':
            return a if verdade(a) else self.ver(x[3], e)
        if op == '??':
            return self.ver(x[3], e) if a is None or a is UNDEF else a
        return self.conta(op, a, self.ver(x[3], e))

    def primitivo(self, v):
        if _basico(v):
            return v
        if type(v) is Objeto:
            for metodo in ('valueOf', 'toString'):
                f = v.pega(metodo)
                if isinstance(f, Funcao):
                    r = self.chamar(f, v, [])
                    if _basico(r):
                        return r
            if v.classe == 'Date':
                return v.props['valor']
        return texto(v)

    def medir(self, s):
        self.memoria -= len(s) >> 6
        if self.memoria < 0 or len(s) > 32 * 1024 * 1024:
            raise Limite
        return s

    @staticmethod
    def identico(a, b):
        if isinstance(a, bool) or isinstance(b, bool):
            return a is b
        if isinstance(a, (int, float)) and isinstance(b, (int, float)) or isinstance(a, str) and isinstance(b, str):
            return a == b
        return a is b

    def igual(self, a, b):
        nulo_a, nulo_b = a is None or a is UNDEF, b is None or b is UNDEF
        if nulo_a or nulo_b:
            return nulo_a and nulo_b
        if not _basico(a) and not _basico(b):
            return a is b
        a, b = self.primitivo(a), self.primitivo(b)
        if isinstance(a, str) and isinstance(b, str):
            return a == b
        return numero(a) == numero(b)

    def conta(self, op, a, b):
        if op == '===':
            return self.identico(a, b)
        if op == '!==':
            return not self.identico(a, b)
        if op == '==':
            return self.igual(a, b)
        if op == '!=':
            return not self.igual(a, b)
        if op == 'instanceof':
            p = b.props.get('prototype') if isinstance(b, Objeto) else None
            o = a.proto if isinstance(a, Objeto) else None
            while o is not None:
                if o is p:
                    return True
                o = o.proto
            return isinstance(a, Objeto) and isinstance(b, Nativa) and b.nome in (a.classe, 'Object')
        if op == 'in':
            if isinstance(b, Lista) and isinstance(a, (int, float)):
                return 0 <= a < len(b.itens)
            return isinstance(b, Objeto) and b.pega(texto(a)) is not UNDEF
        a, b = self.primitivo(a), self.primitivo(b)
        if op == '+':
            if isinstance(a, str) or isinstance(b, str):
                return self.medir(texto(a) + texto(b))
            return _limpo(numero(a) + numero(b))
        if op in ('<', '>', '<=', '>='):
            if not (isinstance(a, str) and isinstance(b, str)):
                a, b = numero(a), numero(b)
            return a < b if op == '<' else a > b if op == '>' else a <= b if op == '<=' else a >= b
        if op in ('&', '|', '^', '<<', '>>'):
            a, b = inteiro32(a), inteiro32(b)
            r = a & b if op == '&' else a | b if op == '|' else a ^ b if op == '^' else a << (b & 31) if op == '<<' else a >> (b & 31)
            return inteiro32(r)
        if op == '>>>':
            return (inteiro32(a) & 0xFFFFFFFF) >> (inteiro32(b) & 31)
        a, b = numero(a), numero(b)
        try:
            if op == '-':
                return _limpo(a - b)
            if op == '*':
                return _limpo(float(a) * b if abs(a) > 2 ** 53 or abs(b) > 2 ** 53 else a * b)
            if op == '/':
                if b == 0:
                    return math.nan if a == 0 or a != a else math.copysign(math.inf, a)
                return _limpo(a / b)
            if op == '%':
                return _limpo(math.fmod(a, b)) if b else math.nan
            return _limpo(float(a) ** b)
        except (OverflowError, ValueError, ZeroDivisionError):
            return math.nan if op == '%' else math.inf

    # propriedades

    def pega(self, o, k):
        if isinstance(o, Lista):
            if isinstance(k, (int, float)) and not isinstance(k, bool) or isinstance(k, str) and k.isdigit():
                i = int(k) if k == k else -1
                return o.itens[i] if 0 <= i < len(o.itens) else UNDEF
            k = texto(k)
            if k == 'length':
                return len(o.itens)
            v = o.props.get(k, UNDEF)
            return v if v is not UNDEF else self.de_lista.get(k, UNDEF)
        if isinstance(o, str):
            if isinstance(k, (int, float)) and not isinstance(k, bool) or isinstance(k, str) and k.isdigit():
                i = int(k) if k == k else -1
                return o[i] if 0 <= i < len(o) else UNDEF
            k = texto(k)
            return len(o) if k == 'length' else self.de_texto.get(k, UNDEF)
        k = texto(k)
        if o is None or o is UNDEF:
            raise Lancado(self.erro('TypeError', "'%s' is null or not an object" % k[:60]))
        if hasattr(o, 'chamar'):
            return o.pega(k)
        if isinstance(o, Expressao):
            if k in ('test', 'exec'):
                return self.de_regex[k]
            return {'source': o.fonte, 'global': 'g' in o.marcas}.get(k, o.pega(k))
        if isinstance(o, (Funcao, Nativa)):
            v = o.pega(k)
            if v is UNDEF and k in self.de_funcao:
                return self.de_funcao[k]
            if v is UNDEF and k == 'length':
                return len(o.params) if isinstance(o, Funcao) else 0
            return o.nome if v is UNDEF and k == 'name' else v
        if isinstance(o, Objeto):
            v = o.pega(k)
            if v is UNDEF and o is self.janela:
                return self.globais.v.get(k, UNDEF)
            return v if v is not UNDEF else self.de_data.get(k, UNDEF) if o.classe == 'Date' and k in self.de_data else self.de_objeto.get(k, UNDEF)
        if isinstance(o, (int, float)):
            return self.de_numero.get(k, UNDEF)
        return UNDEF

    def poe(self, o, k, v):
        if isinstance(o, Lista):
            if isinstance(k, (int, float)) and not isinstance(k, bool) and k == k or isinstance(k, str) and k.isdigit():
                i = int(k)
                if i >= len(o.itens):
                    if i > 5_000_000:
                        raise Limite
                    self.memoria -= (i + 1 - len(o.itens)) >> 3
                    if self.memoria < 0:
                        raise Limite
                    o.itens.extend([UNDEF] * (i + 1 - len(o.itens)))
                o.itens[i] = v
                return
            if k == 'length':
                n = max(0, min(int(numero(v)), 5_000_000))
                del o.itens[n:]
                o.itens.extend([UNDEF] * (n - len(o.itens)))
                return
        if o is None or o is UNDEF:
            raise Lancado(self.erro('TypeError', "'%s' is null or not an object" % texto(k)[:60]))
        if o is self.janela:
            self.globais.v[texto(k)] = v
        elif isinstance(o, Objeto):
            o.poe(texto(k), v)
        elif hasattr(o, 'poe'):
            o.poe(texto(k), v)

    def erro(self, nome, mensagem):
        return Objeto({'name': nome, 'message': mensagem, 'description': mensagem, 'number': -2146823281}, classe='Error')

    # biblioteca

    def _montar(self):
        def arg(a, i, padrao=UNDEF):
            return a[i] if i < len(a) else padrao

        def t(a, i):
            return texto(self.primitivo(arg(a, i)))

        def n(a, i, padrao=0):
            v = numero(self.primitivo(a[i])) if i < len(a) and a[i] is not UNDEF else padrao
            return int(max(-2 ** 53, min(2 ** 53, v))) if v == v else 0

        def faixa(v, tamanho):
            return max(0, v + tamanho) if v < 0 else min(v, tamanho)

        def nativas(d):
            return {k: Nativa(f, k) for k, f in d.items()}

        def s(este):
            return este if isinstance(este, str) else texto(self.primitivo(este))

        def fatia(este, a):
            x = este.itens if isinstance(este, Lista) else s(este)
            ini, fim = faixa(n(a, 0), len(x)), faixa(n(a, 1, len(x)), len(x))
            r = x[ini:max(ini, fim)]
            return Lista(r) if isinstance(este, Lista) else r

        def substring(este, a):
            x = s(este)
            i, j = max(0, min(n(a, 0), len(x))), max(0, min(n(a, 1, len(x)), len(x)))
            return x[min(i, j):max(i, j)]

        def substr(este, a):
            x = s(este)
            i = faixa(n(a, 0), len(x))
            return x[i:i + max(0, n(a, 1, len(x)))]

        def partir(este, a):
            x, sep = s(este), arg(a, 0)
            if sep is UNDEF:
                return Lista([x])
            if isinstance(sep, Expressao):
                r = sep.re.split(x)
            else:
                r = list(x) if texto(sep) == '' else x.split(texto(sep))
            self.gastar(len(r))
            return Lista(r[:n(a, 1)] if len(a) > 1 else r)

        def expandir(m, molde):
            def um(g):
                c = g[1]
                if c == '&':
                    return m[0]
                if c == '$':
                    return '$'
                return (m[int(c)] or '') if m.re.groups >= int(c) else g[0]
            return re.sub(r'\$([&$]|\d{1,2})', um, molde)

        def trocar(este, a, todos=False):
            x, alvo, por = s(este), arg(a, 0), arg(a, 1)
            if isinstance(alvo, Expressao):
                def por_m(m):
                    self.gastar(5)
                    if isinstance(por, (Funcao, Nativa)):
                        return texto(self.chamar(por, UNDEF, [m[0], *[UNDEF if g is None else g for g in m.groups()], m.start(), x]))
                    return expandir(m, texto(por))
                return self.medir(alvo.re.sub(por_m, x, count=0 if 'g' in alvo.marcas else 1))
            alvo = texto(alvo)
            if isinstance(por, (Funcao, Nativa)):
                i = x.find(alvo)
                return x if i < 0 else x[:i] + texto(self.chamar(por, UNDEF, [alvo, i, x])) + x[i + len(alvo):]
            return self.medir(x.replace(alvo, texto(por), -1 if todos else 1))

        def casar(este, a):
            x, r = s(este), arg(a, 0)
            r = r if isinstance(r, Expressao) else Expressao(texto(r))
            if 'g' in r.marcas:
                achados = [m[0] for m in r.re.finditer(x)]
                return Lista(achados) if achados else None
            return executar(r, [x])

        def executar(r, a):
            x, g = t(a, 0), 'g' in r.marcas
            m = r.re.search(x, int(numero(r.props['lastIndex'])) if g else 0)
            if g:
                r.props['lastIndex'] = m.end() + (m.end() == m.start()) if m else 0
            if not m:
                return None
            saida = Lista([m[0], *[UNDEF if v is None else v for v in m.groups()]])
            saida.props.update(index=m.start(), input=x)
            return saida

        self.de_regex = nativas({'exec': executar, 'test': lambda r, a: executar(r, a) is not None})
        self.de_texto = nativas({
            'charAt': lambda x, a: s(x)[n(a, 0):n(a, 0) + 1] if n(a, 0) >= 0 else '',
            'charCodeAt': lambda x, a: ord(s(x)[n(a, 0)]) if 0 <= n(a, 0) < len(s(x)) else math.nan,
            'codePointAt': lambda x, a: ord(s(x)[n(a, 0)]) if 0 <= n(a, 0) < len(s(x)) else UNDEF,
            'indexOf': lambda x, a: s(x).find(t(a, 0), max(0, n(a, 1))), 'lastIndexOf': lambda x, a: s(x).rfind(t(a, 0)),
            'includes': lambda x, a: t(a, 0) in s(x), 'startsWith': lambda x, a: s(x).startswith(t(a, 0)), 'endsWith': lambda x, a: s(x).endswith(t(a, 0)),
            'slice': fatia, 'substring': substring, 'substr': substr, 'split': partir, 'replace': trocar, 'replaceAll': lambda x, a: trocar(x, a, True),
            'toLowerCase': lambda x, a: s(x).lower(), 'toUpperCase': lambda x, a: s(x).upper(), 'trim': lambda x, a: s(x).strip(),
            'toString': lambda x, a: s(x), 'valueOf': lambda x, a: s(x), 'concat': lambda x, a: self.medir(s(x) + ''.join(texto(v) for v in a)),
            'match': casar, 'search': lambda x, a: (lambda m: m.start() if m else -1)((arg(a, 0) if isinstance(arg(a, 0), Expressao) else Expressao(t(a, 0))).re.search(s(x))),
            'repeat': lambda x, a: self.medir(s(x) * max(0, min(n(a, 0), 32 * 1024 * 1024 // max(1, len(s(x)))))),
            'padStart': lambda x, a: s(x).rjust(min(n(a, 0), 1000000), (t(a, 1) if len(a) > 1 else ' ')[:1] or ' '),
            'padEnd': lambda x, a: s(x).ljust(min(n(a, 0), 1000000), (t(a, 1) if len(a) > 1 else ' ')[:1] or ' '),
        })

        def por_item(f):
            return lambda este, a: f(este, lambda v, i: self.chamar(arg(a, 0), arg(a, 1), [v, i, este]))

        def ordenar(este, a):
            from functools import cmp_to_key
            f = arg(a, 0)
            if f is UNDEF:
                este.itens.sort(key=texto)
            else:
                este.itens.sort(key=cmp_to_key(lambda x, y: (lambda r: (r > 0) - (r < 0))(numero(self.chamar(f, UNDEF, [x, y])))))
            return este

        def emendar(este, a):
            i = faixa(n(a, 0), len(este.itens))
            q = max(0, n(a, 1, len(este.itens)))
            fora = este.itens[i:i + q]
            este.itens[i:i + q] = a[2:]
            return Lista(fora)

        def reduzir(este, a):
            itens = list(este.itens)
            if len(a) > 1:
                v, ini = a[1], 0
            elif itens:
                v, ini = itens[0], 1
            else:
                raise Lancado(self.erro('TypeError', 'lista vazia'))
            for i in range(ini, len(itens)):
                v = self.chamar(a[0], UNDEF, [v, itens[i], i, este])
            return v

        def indice(este, a):
            return next((i for i, v in enumerate(este.itens) if self.identico(v, arg(a, 0))), -1)

        def empurra(este, a):
            self.memoria -= len(a)
            if self.memoria < 0:
                raise Limite
            este.itens.extend(a)
            return len(este.itens)

        self.de_lista = nativas({
            'push': empurra, 'pop': lambda x, a: x.itens.pop() if x.itens else UNDEF, 'shift': lambda x, a: x.itens.pop(0) if x.itens else UNDEF,
            'unshift': lambda x, a: (x.itens.__setitem__(slice(0, 0), a), len(x.itens))[1], 'reverse': lambda x, a: (x.itens.reverse(), x)[1],
            'join': lambda x, a: self.medir((t(a, 0) if len(a) else ',').join('' if v is None or v is UNDEF else texto(self.primitivo(v)) for v in x.itens)),
            'slice': fatia, 'splice': emendar, 'indexOf': indice, 'includes': lambda x, a: indice(x, a) >= 0, 'sort': ordenar, 'reduce': reduzir,
            'concat': lambda x, a: Lista(x.itens + [i for v in a for i in (v.itens if isinstance(v, Lista) else [v])]), 'toString': lambda x, a: texto(x),
            'forEach': por_item(lambda x, f: [f(v, i) for i, v in enumerate(list(x.itens))] and UNDEF or UNDEF),
            'map': por_item(lambda x, f: Lista(f(v, i) for i, v in enumerate(list(x.itens)))),
            'filter': por_item(lambda x, f: Lista(v for i, v in enumerate(list(x.itens)) if verdade(f(v, i)))),
            'some': por_item(lambda x, f: any(verdade(f(v, i)) for i, v in enumerate(list(x.itens)))),
            'every': por_item(lambda x, f: all(verdade(f(v, i)) for i, v in enumerate(list(x.itens)))),
            'find': por_item(lambda x, f: next((v for i, v in enumerate(list(x.itens)) if verdade(f(v, i))), UNDEF)),
        })

        def para_base(x, a):
            base, v = n(a, 0, 10), numero(x)
            if base == 10 or v != v or not 2 <= base <= 36:
                return texto(v)
            v, sinal, saida = abs(v), '-' if v < 0 else '', ''
            i, frac = int(v), v - int(v)
            while True:
                i, r = divmod(i, base)
                saida = '0123456789abcdefghijklmnopqrstuvwxyz'[r] + saida
                if not i:
                    break
            if frac:
                saida += '.'
                for _ in range(52):
                    frac *= base
                    saida += '0123456789abcdefghijklmnopqrstuvwxyz'[int(frac)]
                    frac -= int(frac)
                    if not frac:
                        break
            return sinal + saida
        self.de_numero = nativas({'toString': para_base, 'valueOf': lambda x, a: x, 'toFixed': lambda x, a: '%.*f' % (min(100, max(0, n(a, 0))), numero(x))})

        def aplicar(f, a):
            lista = arg(a, 1)
            return self.chamar(f, arg(a, 0), list(lista.itens) if isinstance(lista, Lista) else [])
        self.de_funcao = nativas({
            'call': lambda f, a: self.chamar(f, arg(a, 0), a[1:]), 'apply': aplicar, 'toString': lambda f, a: texto(f),
            'bind': lambda f, a: Nativa(lambda este, b: self.chamar(f, arg(a, 0), a[1:] + b)),
        })
        self.de_objeto = nativas({'toString': lambda o, a: texto(o), 'valueOf': lambda o, a: o,
                                  'hasOwnProperty': lambda o, a: isinstance(o, Objeto) and t(a, 0) in o.props or isinstance(o, Lista) and t(a, 0).isdigit() and int(t(a, 0)) < len(o.itens)})
        agora = time.gmtime(1_767_225_600)

        def data(_, a):
            return Objeto({'valor': numero(a[0]) if len(a) == 1 and isinstance(a[0], (int, float)) else 1_767_225_600_000}, classe='Date')
        self.de_data = nativas({'getTime': lambda o, a: o.props['valor'], 'valueOf': lambda o, a: o.props['valor'], 'getFullYear': lambda o, a: agora.tm_year,
                                'getMonth': lambda o, a: agora.tm_mon - 1, 'getDate': lambda o, a: agora.tm_mday, 'getDay': lambda o, a: 4, 'getHours': lambda o, a: 10,
                                'getMinutes': lambda o, a: 30, 'getSeconds': lambda o, a: self.sorteio.randrange(60), 'getMilliseconds': lambda o, a: self.sorteio.randrange(1000),
                                'getYear': lambda o, a: agora.tm_year - 1900, 'toString': lambda o, a: 'Thu Jan 1 10:30:00 UTC 2026', 'setTime': lambda o, a: UNDEF,
                                'getTimezoneOffset': lambda o, a: 180})

        def inteiro(_, a):
            x, base = t(a, 0).strip(), n(a, 1)
            m = re.match(r'([+-]?)(0[xX])?([0-9a-zA-Z]*)', x)
            if m[2] and base in (0, 16):
                base = 16
            elif m[2]:
                m = re.match(r'([+-]?)()(0)', x)
            base = base or 10
            digitos = ''
            for c in m[3]:
                if int(c, 36) >= base:
                    break
                digitos += c
            return (-1 if m[1] == '-' else 1) * int(digitos[:300], base) if digitos and 2 <= base <= 36 else math.nan

        def real(_, a):
            m = re.match(r'\s*([+-]?(?:\d+\.?\d*|\.\d+)(?:[eE][+-]?\d+)?)', t(a, 0))
            return _limpo(float(m[1])) if m else math.nan

        def unescape(_, a):
            return re.sub(r'%u([0-9a-fA-F]{4})|%([0-9a-fA-F]{2})', lambda m: chr(int(m[1] or m[2], 16)), t(a, 0))

        def funcao(_, a):
            corpo = t(a, len(a) - 1) if a else ''
            self.ao_avaliar(corpo)
            try:
                arvore = Leitor('(function(%s){%s\n})' % (','.join(texto(p) for p in a[:-1]), corpo)).programa()
            except ErroDeSintaxe as e:
                raise Lancado(self.erro('SyntaxError', str(e))) from None
            return self.ver(arvore[0][1], self.globais)

        def nova_lista(_, a):
            if len(a) == 1 and isinstance(a[0], (int, float)) and not isinstance(a[0], bool):
                return Lista([UNDEF] * max(0, min(int(a[0]), 5_000_000)))
            return Lista(a)

        def base64_abre(_, a):
            import base64
            import binascii
            try:
                return base64.b64decode(re.sub(r'\s', '', t(a, 0)) + '===').decode('latin-1')
            except (binascii.Error, ValueError):
                raise Lancado(self.erro('Error', 'base64 inválido')) from None

        def base64_fecha(_, a):
            import base64
            return base64.b64encode(t(a, 0).encode('latin-1', 'replace')).decode()

        def para_json(v, fundo=0):
            import json
            if fundo > 50 or v is UNDEF or isinstance(v, (Funcao, Nativa)):
                return 'null'
            if isinstance(v, Lista):
                return '[' + ','.join(para_json(i, fundo + 1) for i in v.itens) + ']'
            if isinstance(v, Objeto):
                return '{' + ','.join(json.dumps(k) + ':' + para_json(i, fundo + 1) for k, i in v.props.items()) + '}'
            return json.dumps(v) if not isinstance(v, float) or v == v else 'null'

        def de_json(_, a):
            import json

            def monta(v):
                if isinstance(v, list):
                    return Lista(monta(i) for i in v)
                return Objeto({k: monta(i) for k, i in v.items()}) if isinstance(v, dict) else v
            try:
                return monta(json.loads(t(a, 0)))
            except (ValueError, RecursionError):
                raise Lancado(self.erro('SyntaxError', 'JSON')) from None

        def matematica(f):
            def fazer(_, a):
                try:
                    return _limpo(f(*[numero(self.primitivo(v)) for v in a]))
                except (ValueError, OverflowError, TypeError, ZeroDivisionError):
                    return math.nan
            return fazer

        def adiar(_, a):
            self.adiadas.append((arg(a, 0), a[2:]))
            return len(self.adiadas)

        def fabrica(nome):
            return Nativa(lambda _, a: self.erro(nome, t(a, 0) if a else ''), nome)
        self.eval = Nativa(lambda _, a: self.avaliar(a[0]) if a and isinstance(a[0], str) else arg(a, 0), 'eval')
        texto_f = Nativa(lambda _, a: t(a, 0) if a else '', 'String')
        texto_f.props['fromCharCode'] = Nativa(lambda _, a: ''.join(chr(inteiro32(v) & 0xFFFF) for v in a), 'fromCharCode')
        texto_f.props['prototype'] = Objeto(self.de_texto)
        lista_f = Nativa(nova_lista, 'Array')
        lista_f.props['isArray'] = Nativa(lambda _, a: isinstance(arg(a, 0), Lista))
        lista_f.props['from'] = Nativa(lambda _, a: Lista(list(a[0].itens) if isinstance(arg(a, 0), Lista) else list(t(a, 0))))
        lista_f.props['prototype'] = Objeto(self.de_lista)
        objeto_f = Nativa(lambda _, a: a[0] if a and isinstance(a[0], Objeto) else Objeto(), 'Object')
        objeto_f.props.update(nativas({
            'keys': lambda _, a: Lista([str(i) for i in range(len(a[0].itens))] if isinstance(arg(a, 0), Lista) else list(getattr(arg(a, 0), 'props', {}))),
            'values': lambda _, a: Lista(getattr(arg(a, 0), 'props', {}).values()), 'create': lambda _, a: Objeto(proto=arg(a, 0) if isinstance(arg(a, 0), Objeto) else None),
            'assign': lambda _, a: ([a[0].props.update(getattr(o, 'props', {})) for o in a[1:]], a[0])[1], 'freeze': lambda _, a: arg(a, 0),
            'defineProperty': lambda _, a: (a[0].poe(t(a, 1), a[2].pega('value')), a[0])[1] if len(a) > 2 and isinstance(a[0], Objeto) and isinstance(a[2], Objeto) else UNDEF}))
        objeto_f.props['prototype'] = Objeto(self.de_objeto)
        data_f = Nativa(data, 'Date')
        data_f.props['now'] = Nativa(lambda _, a: 1_767_225_600_000)
        numero_f = Nativa(lambda _, a: numero(self.primitivo(a[0])) if a else 0, 'Number')
        numero_f.props['MAX_SAFE_INTEGER'] = 2 ** 53 - 1
        mat = nativas({'floor': matematica(math.floor), 'ceil': matematica(math.ceil), 'round': matematica(lambda x: math.floor(x + 0.5)), 'abs': matematica(abs),
                       'max': matematica(lambda *v: max(v, default=-math.inf)), 'min': matematica(lambda *v: min(v, default=math.inf)), 'pow': matematica(lambda x, y: float(x) ** y),
                       'sqrt': matematica(math.sqrt), 'sin': matematica(math.sin), 'cos': matematica(math.cos), 'tan': matematica(math.tan), 'atan': matematica(math.atan),
                       'log': matematica(math.log), 'exp': matematica(math.exp), 'random': lambda _, a: self.sorteio.random()})
        mat['PI'], mat['E'] = math.pi, math.e
        self.janela = Objeto(classe='Window')
        funcao_f = Nativa(funcao, 'Function')
        # caminho que códigos disfarçados usam para chegar ao eval
        for tabela, criador in ((self.de_texto, texto_f), (self.de_lista, lista_f), (self.de_numero, numero_f), (self.de_funcao, funcao_f), (self.de_objeto, objeto_f)):
            tabela['constructor'] = criador
        self.globais.v.update({
            'this': UNDEF, 'NaN': math.nan, 'Infinity': math.inf, 'Math': Objeto(mat), 'String': texto_f, 'Array': lista_f, 'Object': objeto_f, 'Date': data_f, 'Number': numero_f,
            'eval': self.eval, 'JSON': Objeto(nativas({'stringify': lambda _, a: para_json(arg(a, 0)), 'parse': de_json})),
            'Function': funcao_f, 'Boolean': Nativa(lambda _, a: verdade(arg(a, 0)), 'Boolean'),
            'RegExp': Nativa(lambda _, a: Expressao(a[0].fonte if isinstance(arg(a, 0), Expressao) else t(a, 0), t(a, 1) if len(a) > 1 else ''), 'RegExp'),
            **{e: fabrica(e) for e in ('Error', 'TypeError', 'RangeError', 'SyntaxError', 'ReferenceError')},
            **nativas({'parseInt': inteiro, 'parseFloat': real, 'isNaN': lambda _, a: numero(arg(a, 0)) != numero(arg(a, 0)), 'isFinite': lambda _, a: math.isfinite(numero(arg(a, 0))),
                       'unescape': unescape, 'escape': lambda _, a: quote(t(a, 0), safe='@*_+-./'), 'decodeURIComponent': lambda _, a: unquote(t(a, 0)), 'decodeURI': lambda _, a: unquote(t(a, 0)),
                       'encodeURIComponent': lambda _, a: quote(t(a, 0), safe="!'()*-._~"), 'encodeURI': lambda _, a: quote(t(a, 0), safe="!'()*-._~;,/?:@&=+$#"),
                       'atob': base64_abre, 'btoa': base64_fecha, 'setTimeout': adiar, 'setInterval': adiar, 'clearTimeout': lambda _, a: UNDEF, 'clearInterval': lambda _, a: UNDEF}),
        })
        for nome in ('window', 'self', 'globalThis', 'top', 'parent'):
            self.globais.v[nome] = self.janela
