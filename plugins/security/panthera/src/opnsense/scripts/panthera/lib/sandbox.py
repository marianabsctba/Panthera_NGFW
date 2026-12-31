"""Sandbox de scripts: roda o arquivo em um Windows de mentira e anota o que ele tentaria fazer.

JScript e JavaScript são executados pelo interpretador próprio (jscript.py). PowerShell, VBScript e lote não são executados:
as camadas de disfarce são abertas até aparecer o comando final. Nada é gravado, nenhum programa abre e nada sai para a rede."""
import base64
import binascii
import io
import json
import os
import re
import subprocess
import sys
import threading
import zipfile
import zlib

if __package__ in (None, ''):
    sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from lib import jscript  # noqa: E402
from lib.jscript import UNDEF, Lancado, Lista, Nativa, Objeto, texto  # noqa: E402

SCRIPTS = ('js', 'jse', 'wsf', 'hta', 'vbs', 'vbe', 'ps1', 'psm1', 'bat', 'cmd')
MAXIMO = 2 * 1024 * 1024
AMBIENTE = {'temp': r'C:\Users\ana\AppData\Local\Temp', 'tmp': r'C:\Users\ana\AppData\Local\Temp', 'appdata': r'C:\Users\ana\AppData\Roaming',
            'localappdata': r'C:\Users\ana\AppData\Local', 'userprofile': r'C:\Users\ana', 'public': r'C:\Users\Public', 'programdata': r'C:\ProgramData',
            'windir': r'C:\Windows', 'systemroot': r'C:\Windows', 'comspec': r'C:\Windows\System32\cmd.exe', 'username': 'ana', 'computername': 'FINANCEIRO-07',
            'userdomain': 'EMPRESA', 'homedrive': 'C:', 'processor_architecture': 'AMD64', 'number_of_processors': '4', 'startup': r'C:\Users\ana\AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup',
            'desktop': r'C:\Users\ana\Desktop', 'mydocuments': r'C:\Users\ana\Documents'}
ISCA = 'MZ' + '\x90' * 60 + 'programa de mentira' * 400


class Diario:
    """O que o script tentou fazer, na ordem."""

    def __init__(self):
        self.acoes = []

    def anotar(self, tipo, alvo):
        item = (tipo, re.sub(r'[\x00-\x1f]+', ' ', texto(alvo)).strip()[:600])
        if item not in self.acoes and len(self.acoes) < 60:
            self.acoes.append(item)


def expandir(t):
    return re.sub(r'%([\w ()]+)%', lambda m: AMBIENTE.get(m[1].lower(), m[0]), t)


class Falso:
    """Objeto do Windows que aceita qualquer nome, sem diferenciar maiúsculas, como o COM faz."""

    def __init__(self, nome, diario, fazer=None, **props):
        self.nome, self.diario, self.fazer, self.props = nome, diario, fazer or {}, {k.lower(): v for k, v in props.items()}

    def pega(self, k):
        k = k.lower()
        if k in self.props:
            return self.props[k]
        return Nativa(lambda _, a: self.chamar(k, a), k)

    def poe(self, k, v):
        self.props[k.lower()] = v

    def chamar(self, k, args):
        f = self.fazer.get(k)
        if f:
            return f(self, args)
        return Falso(self.nome, self.diario) if k not in ('', 'close', 'quit') else UNDEF

    def como_texto(self):
        return texto(self.props.get('', self.nome))


def objeto_do_windows(nome, d):
    chave = nome.lower().strip()

    def t(a, i, padrao=''):
        return texto(a[i]) if i < len(a) and a[i] is not UNDEF else padrao

    def executa(o, a):
        d.anotar('executa', expandir(' '.join(texto(v) for v in a[:2] if isinstance(v, str))))
        return 0

    if chave == 'wscript.shell':
        def atalho(o, a):
            return Falso('atalho', d, {'save': lambda s, _: (d.anotar('persiste', 'atalho %s para %s %s' % (t(a, 0), texto(s.props.get('targetpath', '')), texto(s.props.get('arguments', '')))), UNDEF)[1]})

        def exec_(o, a):
            executa(o, a)
            fluxo = Falso('saida', d, {'readall': lambda *_: '', 'readline': lambda *_: ''}, atendofstream=True)
            return Falso('processo', d, stdout=fluxo, stderr=fluxo, stdin=fluxo, status=1, exitcode=0, processid=4242)

        def registro(o, a):
            d.anotar('persiste' if re.search(r'(?i)\\(run|runonce|winlogon|image file execution)', t(a, 0)) else 'registro', '%s = %s' % (t(a, 0), t(a, 1)))
            return UNDEF

        def ambiente(o, a):
            return Falso('ambiente', d, {'': lambda _, b: AMBIENTE.get(t(b, 0).lower(), ''), 'item': lambda _, b: AMBIENTE.get(t(b, 0).lower(), '')})

        def ler_registro(o, a):
            if re.search(r'(?i)version|productname', t(a, 0)):
                return 'Windows 11 Pro'
            raise Lancado(Objeto({'name': 'Error', 'message': 'não existe', 'number': -2147024894}, classe='Error'))
        pastas = Falso('pastas', d, {'': lambda _, a: AMBIENTE.get(t(a, 0).lower(), AMBIENTE['userprofile']), 'item': lambda _, a: AMBIENTE.get(t(a, 0).lower(), '')})
        return Falso(nome, d, {'run': executa, 'exec': exec_, 'expandenvironmentstrings': lambda o, a: expandir(t(a, 0)), 'regwrite': registro, 'regread': ler_registro,
                               'regdelete': lambda o, a: (d.anotar('registro', 'apaga ' + t(a, 0)), UNDEF)[1], 'environment': ambiente, 'createshortcut': atalho,
                               'popup': lambda o, a: 1, 'sendkeys': lambda o, a: UNDEF, 'appactivate': lambda o, a: True}, specialfolders=pastas, currentdirectory=AMBIENTE['temp'])
    if chave == 'shell.application':
        return Falso(nome, d, {'shellexecute': executa, 'open': executa, 'isuseranadmin': lambda *_: True})
    if 'xmlhttp' in chave or 'winhttp' in chave:
        def abre(o, a):
            o.props['_pedido'] = '%s %s' % (t(a, 0, 'GET').upper(), t(a, 1))
            return UNDEF

        def manda(o, a):
            d.anotar('acessa', o.props.get('_pedido', '') + (' enviando %d caracteres' % len(t(a, 0)) if t(a, 0) else ''))
            f = o.props.get('onreadystatechange')
            if isinstance(f, jscript.Funcao) and d.maquina:
                d.maquina.chamar(f, UNDEF, [])
            return UNDEF
        return Falso(nome, d, {'open': abre, 'send': manda, 'setrequestheader': lambda *_: UNDEF, 'setoption': lambda *_: UNDEF, 'option': lambda *_: UNDEF, 'settimeouts': lambda *_: UNDEF,
                               'getresponseheader': lambda *_: '', 'getallresponseheaders': lambda *_: '', 'waitforresponse': lambda *_: True, 'setproxy': lambda *_: UNDEF},
                     status=200, statustext='OK', readystate=4, responsebody=ISCA, responsetext=ISCA, responsestream=ISCA)
    if chave == 'adodb.stream':
        def escreve(o, a):
            o.props['_dados'] = (o.props.get('_dados', '') + t(a, 0))[:8_000_000]
            return UNDEF
        return Falso(nome, d, {'open': lambda *_: UNDEF, 'close': lambda *_: UNDEF, 'write': escreve, 'writetext': escreve, 'read': lambda o, _: o.props.get('_dados', ''),
                               'readtext': lambda o, _: o.props.get('_dados', ''), 'savetofile': lambda o, a: (d.anotar('grava', expandir(t(a, 0))), UNDEF)[1],
                               'loadfromfile': lambda *_: UNDEF, 'copyto': lambda *_: UNDEF, 'flush': lambda *_: UNDEF}, position=0, size=len(ISCA))
    if chave == 'scripting.filesystemobject':
        def arquivo(o, a):
            caminho = t(a, 0)
            escreve = lambda *_: (d.anotar('grava', caminho), UNDEF)[1]  # noqa: E731
            return Falso('arquivo', d, {'write': escreve, 'writeline': escreve, 'close': lambda *_: UNDEF, 'readall': lambda *_: '', 'readline': lambda *_: ''}, atendofstream=True, size=len(ISCA), path=caminho)
        return Falso(nome, d, {'createtextfile': arquivo, 'opentextfile': arquivo, 'getfile': arquivo, 'fileexists': lambda o, a: True, 'folderexists': lambda o, a: True,
                               'getspecialfolder': lambda o, a: AMBIENTE['temp'] if t(a, 0) == '2' else AMBIENTE['windir'] + (r'\System32' if t(a, 0) == '1' else ''),
                               'gettempname': lambda *_: 'rad5F3A1.tmp', 'buildpath': lambda o, a: t(a, 0).rstrip('\\') + '\\' + t(a, 1), 'getparentfoldername': lambda o, a: t(a, 0).rpartition('\\')[0],
                               'getfilename': lambda o, a: t(a, 0).rpartition('\\')[2], 'getabsolutepathname': lambda o, a: t(a, 0), 'getextensionname': lambda o, a: t(a, 0).rpartition('.')[2],
                               'deletefile': lambda o, a: (d.anotar('apaga', t(a, 0)), UNDEF)[1], 'copyfile': lambda o, a: (d.anotar('grava', t(a, 1)), UNDEF)[1],
                               'movefile': lambda o, a: (d.anotar('grava', t(a, 1)), UNDEF)[1], 'createfolder': lambda *_: UNDEF})
    if 'dom' in chave:
        def cria(o, a):
            return No(d)
        return Falso(nome, d, {'createelement': cria, 'loadxml': lambda *_: True, 'load': lambda o, a: (d.anotar('acessa', t(a, 0)), True)[1]})
    if chave.startswith('winmgmts') or 'wbem' in chave:
        def processo(o, a):
            return Falso('win32_process', d, {'create': executa, 'spawninstance_': processo})
        return Falso(nome, d, {'get': processo, 'execquery': lambda *_: Lista(), 'instancesof': lambda *_: Lista(), 'connectserver': lambda o, a: o, '': processo})
    if chave.startswith('script'):
        d.anotar('acessa', nome)
    if chave == 'scripting.dictionary':
        return Falso(nome, d, {'add': lambda o, a: (o.props.__setitem__('_' + t(a, 0), a[1] if len(a) > 1 else UNDEF), UNDEF)[1], 'item': lambda o, a: o.props.get('_' + t(a, 0), UNDEF),
                               '': lambda o, a: o.props.get('_' + t(a, 0), UNDEF), 'exists': lambda o, a: '_' + t(a, 0) in o.props})
    if 'schedule' in chave:
        return Falso(nome, d, {'registertaskdefinition': lambda o, a: (d.anotar('persiste', 'tarefa agendada ' + t(a, 0)), Falso(nome, d))[1], 'getfolder': lambda o, a: o, 'newtask': lambda *_: Falso('tarefa', d)})
    return Falso(nome, d)


class No(Falso):
    """Elemento de XML usado para abrir base64 sem escrever uma função para isso."""

    def __init__(self, diario):
        super().__init__('elemento', diario)

    def pega(self, k):
        if k.lower() == 'nodetypedvalue' and texto(self.props.get('datatype', '')).lower() in ('bin.base64', 'bin.hex'):
            bruto = re.sub(r'\s', '', texto(self.props.get('text', '')))
            try:
                return (base64.b64decode(bruto + '===') if 'base64' in texto(self.props['datatype']).lower() else bytes.fromhex(bruto)).decode('latin-1')
            except (ValueError, binascii.Error):
                return ''
        return super().pega(k)


# JavaScript

def _montar(maquina, d, nome):
    d.maquina = maquina
    windows = Nativa(lambda _, a: objeto_do_windows(texto(a[0]) if a else '', d), 'ActiveXObject')

    def sair(_, a):
        raise jscript.Limite
    argumentos = Falso('argumentos', d, {'': lambda *_: '', 'item': lambda *_: '', 'count': lambda *_: 0}, length=0)
    nada = lambda *_: UNDEF  # noqa: E731
    saida = Falso('saida', d, {'write': nada, 'writeline': nada})
    wscript = Falso('Windows Script Host', d, {'createobject': lambda o, a: windows.fn(None, a), 'sleep': nada, 'echo': nada, 'quit': lambda o, a: sair(o, a)},
                    scriptfullname=AMBIENTE['desktop'] + '\\' + (nome or 'nota.js'), scriptname=nome or 'nota.js', arguments=argumentos, version='5.812', name='Windows Script Host',
                    path=r'C:\Windows\System32', fullname=r'C:\Windows\System32\wscript.exe', interactive=True, stdout=saida, stderr=saida)

    def escreve(o, a):
        html = ''.join(texto(v) for v in a)
        for trecho in re.findall(r'(?is)<script[^>]*>(.*?)</script>', html):
            maquina.adiadas.append((trecho, []))
        for alvo in re.findall(r'(?i)<(?:iframe|script|embed|object)[^>]+(?:src|data)\s*=\s*["\']?([^"\'\s>]+)', html):
            d.anotar('acessa', alvo)
        return UNDEF

    def elemento(o, a):
        e = Falso(texto(a[0]) if a else '', d, {'click': lambda s, _: (_baixou(d, s), UNDEF)[1], 'appendchild': lambda s, b: b[0] if b else UNDEF,
                                                'setattribute': lambda s, b: (s.poe(texto(b[0]), b[1]), UNDEF)[1] if len(b) > 1 else UNDEF, 'dispatchevent': lambda s, _: (_baixou(d, s), True)[1],
                                                'getelementsbytagname': lambda *_: Lista([Falso('elemento', d)])}, innerhtml='', style=Objeto())
        return e

    def bolha(_, a):
        partes = a[0].itens if a and isinstance(a[0], Lista) else []
        return Falso('blob', d, tamanho=sum(len(texto(p)) for p in partes), inicio=texto(partes[0])[:4] if partes else '')
    documento = Falso('document', d, {'write': escreve, 'writeln': escreve, 'createelement': elemento, 'getelementbyid': elemento, 'getelementsbytagname': lambda *_: Lista([elemento(None, [])]),
                                      'queryselector': elemento, 'addeventlistener': lambda o, a: (maquina.adiadas.append((a[1], [Objeto()])), UNDEF)[1] if len(a) > 1 else UNDEF},
                      cookie='', body=elemento(None, []), documentelement=elemento(None, []), head=elemento(None, []), readystate='complete', referrer='', url='https://exemplo.invalid/', title='')

    class Local(Falso):
        def poe(self, k, v):
            d.anotar('acessa', v)
            super().poe(k, v)
    local = Local('https://exemplo.invalid/', d, {'replace': lambda o, a: (d.anotar('acessa', a[0] if a else ''), UNDEF)[1], 'assign': lambda o, a: (d.anotar('acessa', a[0] if a else ''), UNDEF)[1]},
                  href='https://exemplo.invalid/', hostname='exemplo.invalid', protocol='https:', search='', hash='')
    documento.props['location'] = local

    def salvar(o, a):
        d.anotar('monta', texto(a[1]) if len(a) > 1 else 'arquivo')
        return True
    navegador = Falso('navigator', d, {'mssaveblob': salvar, 'mssaveoropenblob': salvar}, useragent='Mozilla/5.0 (Windows NT 10.0; Win64; x64)', platform='Win32', language='pt-BR', appname='Netscape', plugins=Lista())
    ouvir = Nativa(lambda _, a: (maquina.adiadas.append((a[1], [Objeto()])), UNDEF)[1] if len(a) > 1 else UNDEF)
    maquina.globais.v.update({
        'WScript': wscript, 'WSH': wscript, 'ActiveXObject': windows, 'GetObject': Nativa(lambda _, a: objeto_do_windows(texto(a[0]) if a else '', d)), 'document': documento, 'location': local,
        'navigator': navegador, 'Blob': Nativa(bolha, 'Blob'), 'File': Nativa(bolha, 'File'), 'addEventListener': ouvir, 'attachEvent': ouvir,
        'URL': Falso('URL', d, {'createobjecturl': lambda o, a: a[0] if a else '', 'revokeobjecturl': nada}), 'Uint8Array': Nativa(lambda _, a: Lista(a[0].itens if a and isinstance(a[0], Lista) else [0] * min(int(jscript.numero(a[0])) if a and isinstance(a[0], (int, float)) else 0, 5_000_000))),
        'console': Falso('console', d, {'log': nada, 'warn': nada, 'error': nada}), 'alert': Nativa(nada), 'XMLHttpRequest': Nativa(lambda _, a: objeto_do_windows('msxml2.xmlhttp', d)),
        'ScriptEngine': Nativa(lambda *_: 'JScript'), 'screen': Objeto({'width': 1920, 'height': 1080}), 'CollectGarbage': Nativa(nada),
        'fetch': Nativa(lambda _, a: (d.anotar('acessa', a[0] if a else ''), Falso('promessa', d))[1]),
    })


def _baixou(d, e):
    alvo = e.props.get('href')
    if isinstance(alvo, Falso) and alvo.nome == 'blob' or isinstance(alvo, str) and alvo.startswith('data:'):
        d.anotar('monta', e.props.get('download', 'arquivo'))
    elif alvo not in (None, '', UNDEF):
        d.anotar('acessa', alvo)


def rodar_js(codigo, nome, d, segundos=8):
    """Executa e devolve um aviso quando não chegou ao fim."""
    m = jscript.Maquina(segundos=segundos)
    _montar(m, d, nome)
    camadas = []
    m.ao_avaliar = lambda c: camadas.append(c) if len(camadas) < 40 else None
    aviso = ''
    try:
        try:
            m.rodar(codigo)
        except Lancado as e:
            aviso = 'o script parou com erro: ' + texto(e.valor)[:120]
        m.esvaziar()
    except jscript.Limite:
        aviso = 'interrompido no limite de tempo' if not d.acoes else ''
    except jscript.ErroDeSintaxe:
        aviso = 'código que o interpretador não entende'
    return aviso, camadas


# PowerShell, VBScript e lote

_S = r"'((?:[^']|'')*)'"
_D = r'"((?:[^"]|"")*)"'


def _aspas(s):
    return "'" + s.replace("'", "''") + "'"


def abrir_camadas(codigo, maximo=12):
    """Resolve as contas de texto que escondem o comando. Devolve todas as camadas, da original até a mais aberta."""
    camadas, t = [codigo], codigo[:MAXIMO]
    for _ in range(maximo):
        antes = t
        t = re.sub(r'`(?=[A-Za-z(."\'-])', '', t)
        t = re.sub(r'(?<=[A-Za-z])\^(?=[A-Za-z:/.\\-])', '', t)
        t = re.sub(r'(?i)\[char\]\s*\(?\s*(0x[0-9a-f]+|\d+)\s*\)?', lambda m: _aspas(chr(int(m[1], 0) & 0xFFFF)), t)
        t = re.sub(r'(?i)\bchrw?\$?\(\s*(&h[0-9a-f]+|\d+)\s*(?:([-+^]|xor)\s*(\d+)\s*)?\)', _chr, t)
        t = re.sub(r'(?i)\bstrreverse\(\s*%s\s*\)' % _D, lambda m: '"' + m[1][::-1] + '"', t)
        t = re.sub(r'(?i)\(?\s*((?:"[^"]*"|\'[^\']*\'))\s*\)?\s*-f\s*((?:"[^"]*"|\'[^\']*\')(?:\s*,\s*(?:"[^"]*"|\'[^\']*\'))*)\s*\)?', _formato, t)
        t = re.sub(r"(?i)\(?%s\)?\s*(?:\.\s*'?replace'?\s*\(\s*|\s*-c?replace\s*)%s\s*,\s*%s\s*\)?" % (_S, _S, _S), lambda m: _aspas(m[1].replace(m[2], m[3]) if m[2] else m[1]), t)
        t = re.sub(r'(?i)\breplace\(\s*%s\s*,\s*%s\s*,\s*%s\s*\)' % (_D, _D, _D), lambda m: '"' + (m[1].replace(m[2], m[3]) if m[2] else m[1]) + '"', t)
        t = re.sub(r"'\s*\+\s*'", '', t)
        t = re.sub(r'"\s*[+&]\s*(?:_\s*\r?\n\s*)?"', '', t)
        t = re.sub(r"\(\s*('(?:[^']|'')*')\s*\)", r'\1', t)
        t = _variaveis(t)
        for bruto in re.findall(r'(?i)-e(?:nc?|ncodedcommand)?\s+["\']?([A-Za-z0-9+/=]{24,})', t) + re.findall(r'(?i)frombase64string\(?\s*["\']([A-Za-z0-9+/=\s]{16,})["\']', t):
            aberto = _base64(bruto)
            if aberto and aberto not in camadas:
                camadas.append(aberto)
                t = t.replace(bruto, '') + '\n' + aberto
        if len(t) > 4 * MAXIMO:
            break
        if t == antes:
            break
        camadas.append(t)
    return camadas


def _chr(m):
    n = int(m[1].lower().replace('&h', '0x'), 0)
    if m[2]:
        k = int(m[3])
        n = n + k if m[2] == '+' else n - k if m[2] == '-' else n ^ k
    return '"' + chr(n & 0xFFFF) + '"' if n != 34 else '""""'


def _formato(m):
    itens = [i[1:-1] for i in re.findall(r'"[^"]*"|\'[^\']*\'', m[2])]
    return _aspas(re.sub(r'\{(\d+)\}', lambda g: itens[int(g[1])] if int(g[1]) < len(itens) else g[0], m[1][1:-1]))


def _variaveis(t):
    """Troca variáveis que guardam um texto fixo pelo próprio texto, quando recebem valor uma vez só."""
    valores = {}
    for m in re.finditer(r'(?im)(?:^|[;:{\n])\s*(?:dim |set |const |private |\$(?:global:|script:)?)?([a-z_]\w*)\s*=\s*("[^"\n]*"|\'[^\'\n]*\')\s*(?=[;:\r\n}]|$)', t):
        valores.setdefault(m[1].lower(), []).append(m[2])
    unicos = {k: v[0] for k, v in valores.items() if len(set(v)) == 1}
    if not unicos:
        return t
    grupo = '|'.join(sorted(map(re.escape, unicos), key=len, reverse=True)[:400])
    t = re.sub(r'(?i)\.\s*\$(%s)\b(?=\s*\()' % grupo, lambda m: '.' + unicos[m[1].lower()].strip('"\''), t)
    t = re.sub(r'(?i)(?<=[+&(,= ])\s*\$?\b(%s)\b(?=\s*[+&),;:\r\n]|$)(?!\s*=)' % grupo, lambda m: unicos[m[1].lower()], t)
    return t


def _base64(bruto):
    try:
        dados = base64.b64decode(re.sub(r'\s', '', bruto) + '===')
    except (ValueError, binascii.Error):
        return None
    for janela in (47, -15):
        try:
            aberto = zlib.decompressobj(janela).decompress(dados, 4 * MAXIMO)
            if len(aberto) > 8:
                dados = aberto
                break
        except zlib.error:
            continue
    if dados[:2] == b'MZ':
        return '# programa do Windows embutido'
    for codigo in (['utf-16-le'] if dados[1:2] == b'\0' and dados[3:4] == b'\0' else []) + ['utf-8']:
        try:
            s = dados.decode(codigo)
        except UnicodeDecodeError:
            continue
        if sum(c.isprintable() or c in '\r\n\t' for c in s) > 0.9 * len(s):
            return s
    return None


SINAIS = [
    ('acessa', r'''(?i)(?:downloadstring|downloadfile|downloaddata|openread|invoke-webrequest|invoke-restmethod|\biwr\b|\birm\b|start-bitstransfer|\bwget\b|\bcurl\b|bitsadmin|certutil[^\n]*urlcache|\.open\b|mshta)[^\n]{0,200}?((?:https?|ftp)://[^\s"'),;]+)'''),
    ('executa', r'(?i)((?:\biex\b|invoke-expression|start-process|saps\b|\.run\b|\.exec\b|shellexecute|\bcreate\(|rundll32|regsvr32|mshta|wmic[^\n]*call create|cmd(?:\.exe)? */[ck]|powershell(?:\.exe)?\s+-)[^\n]{0,160})'),
    ('persiste', r'(?i)((?:currentversion\\+run|schtasks[^\n]{0,60}/create|new-scheduledtask|register-scheduledtask|start menu\\+programs\\+startup|new-service)[^\n]{0,120})'),
    ('sabota', r'(?i)((?:vssadmin[^\n]*delete|wbadmin[^\n]*delete|bcdedit[^\n]*recoveryenabled|shadowcopy[^\n]*delete|wevtutil[^\n]* cl )[^\n]{0,80})'),
    ('evade', r'(?i)(amsiutils|amsiinitfailed|amsiscanbuffer|set-mppreference[^\n]{0,80}|add-mppreference[^\n]{0,80}|etweventwrite)'),
    ('injeta', r'(?i)(virtualalloc\w*|createthread|writeprocessmemory|getdelegateforfunctionpointer|\[(?:system\.)?reflection\.assembly\]::load|assembly\]::load)'),
    ('grava', r'''(?i)(?:savetofile|downloadfile\([^,\n]+,|-outfile|writeallbytes\(|createtextfile\()\s*["'(]*([^"'),;\n]{4,160})'''),
]


def procurar(camadas, d):
    for t in camadas:
        for tipo, exp in SINAIS:
            for m in list(re.finditer(exp, t))[:8]:
                d.anotar(tipo, m[1])


# resultado

PESOS = {'acessa': 15, 'executa': 40, 'grava': 15, 'persiste': 50, 'sabota': 90, 'evade': 70, 'injeta': 65, 'monta': 45, 'registro': 10, 'apaga': 5}
FRASES = {'acessa': 'acessa', 'executa': 'executa', 'grava': 'grava', 'persiste': 'fica instalado em', 'sabota': 'impede a recuperação com', 'evade': 'desliga a proteção com',
          'injeta': 'carrega código na memória com', 'monta': 'monta um arquivo no navegador:', 'registro': 'muda o registro', 'apaga': 'apaga'}


def julgar(d, camadas):
    tipos = {t for t, _ in d.acoes}
    nota = sum(PESOS[t] for t in tipos)
    if {'acessa', 'executa'} <= tipos:
        nota += 40
    if any(t == 'executa' and re.search(r'(?i)powershell[^\n]*(-w\w*\s+h|-e\w*\s+[A-Za-z0-9+/=]{40})|mshta\s+http|regsvr32[^\n]*http', a) for t, a in d.acoes):
        nota += 30
    if any(t == 'monta' and re.search(r'(?i)\.(iso|img|exe|scr|js|jse|vbs|hta|lnk|msi|bat|cmd|ps1|zip|one)\b', a) for t, a in d.acoes):
        nota += 30
    if camadas > 2 and tipos & {'executa', 'acessa', 'monta'}:
        nota += 15
    return min(100, nota)


def _tipo(dados, nome):
    ext = nome.rpartition('.')[2].lower()
    if ext in SCRIPTS:
        return {'jse': 'js', 'psm1': 'ps1', 'vbe': 'vbs', 'cmd': 'bat'}.get(ext, ext)
    inicio = dados[:4096].lower()
    if b'\0' in inicio[4:] and not dados.startswith((b'\xff\xfe', b'\xfe\xff')):
        return None
    if b'activexobject' in inicio or b'wscript.createobject(' in inicio and b';' in inicio:
        return 'js'
    if b'<hta:application' in inicio or b'<job' in inicio and b'<script' in inicio:
        return 'hta'
    if re.search(rb'invoke-expression|\biex\b|new-object\s+(system\.)?net\.webclient|\[system\.|param\s*\(', inicio):
        return 'ps1'
    if re.search(rb'createobject\(|on error resume next', inicio):
        return 'vbs'
    return None


def _decodificar(dados):
    for marca, codigo in ((b'\xff\xfe', 'utf-16'), (b'\xfe\xff', 'utf-16'), (b'\xef\xbb\xbf', 'utf-8-sig')):
        if dados.startswith(marca):
            return dados.decode(codigo, 'replace')
    try:
        return dados.decode('utf-8')
    except UnicodeDecodeError:
        return dados.decode('cp1252', 'replace')


def _biblioteca_web(codigo):
    """Script comum de página: não usa nada do Windows nem monta arquivo. Examinar todos só gastaria processador."""
    return re.search(r'\b(document|window)\b|\bmodule\.exports\b|\bdefine\.amd\b', codigo) and not re.search(r'(?i)wscript|activex|getobject|createobject|mssave|new blob|fromcharcode|unescape|\\x[0-9a-f]{2}\\x', codigo)


def examinar(dados, nome='', segundos=8):
    """Devolve None se não é script ou {'nota', 'acoes', 'aviso'}."""
    if len(dados) > MAXIMO:
        return None
    if dados[:4] == b'PK\x03\x04':
        return _dentro_do_zip(dados, segundos)
    tipo = _tipo(dados, nome)
    if tipo is None:
        return None
    codigo, d, aviso, quantas = _decodificar(dados), Diario(), '', 1
    d.maquina = None
    if tipo in ('hta', 'wsf'):
        blocos = re.findall(r'(?is)<script([^>]*)>(.*?)</script>', codigo)
        partes = [('vbs' if 'vbs' in a.lower() else 'js', re.sub(r'^\s*<!\[CDATA\[|\]\]>\s*$', '', c)) for a, c in blocos]
    else:
        partes = [(tipo, codigo)]
    if tipo == 'js' and _biblioteca_web(codigo):
        return {'nota': 0, 'acoes': [], 'aviso': ''}
    for lingua, parte in partes:
        if lingua == 'js':
            aviso, internas = rodar_js(parte, nome, d, segundos)
            quantas = max(quantas, 1 + len(internas))
            if 'não entende' in aviso:
                procurar(abrir_camadas(parte), d)
        else:
            camadas = abrir_camadas(parte)
            quantas = max(quantas, len(camadas))
            procurar(camadas[-6:], d)
    # o comando que o script manda executar costuma ter outra camada dentro
    for tipo_acao, alvo in list(d.acoes):
        if tipo_acao == 'executa' and re.search(r'(?i)powershell|cmd|mshta|wscript', alvo):
            camadas = abrir_camadas(alvo)
            procurar(camadas[1:] or camadas, d)
    return {'nota': julgar(d, quantas), 'acoes': d.acoes, 'aviso': aviso}


def _dentro_do_zip(dados, segundos):
    pior = None
    try:
        with zipfile.ZipFile(io.BytesIO(dados)) as z:
            itens = [i for i in z.infolist()[:500] if i.filename.rpartition('.')[2].lower() in SCRIPTS and i.file_size <= MAXIMO and not i.flag_bits & 1][:4]
            for i in itens:
                with z.open(i) as f:
                    r = examinar(f.read(MAXIMO), i.filename.rpartition('/')[2], segundos / len(itens))
                if r and (pior is None or r['nota'] > pior['nota']):
                    pior = r
    except (zipfile.BadZipFile, NotImplementedError, OSError, zlib.error, EOFError, RuntimeError):
        return None
    return pior


def resumir(r, quantas=4):
    """Texto curto para a tela: o que o arquivo faria."""
    # Conta o que mais importa primeiro, e o endereço junto.
    ordem = sorted(range(len(r['acoes'])), key=lambda i: (-PESOS[r['acoes'][i][0]], i))[:quantas]
    return 'ao rodar: ' + '; '.join('%s %s' % (FRASES[r['acoes'][i][0]], r['acoes'][i][1][:140]) for i in sorted(ordem))


# processo separado

def examinar_isolado(dados, nome='', espera=20):
    """Roda em outro processo, sem privilégio e com teto de memória e processador: o arquivo é hostil por definição."""
    if len(dados) > MAXIMO or dados[:4] != b'PK\x03\x04' and _tipo(dados, nome) is None:
        return None
    try:
        r = subprocess.run([sys.executable, '-I', os.path.abspath(__file__), re.sub(r'[^\w. -]', '_', nome)[-120:]], input=dados, capture_output=True, timeout=espera, env={}, cwd='/')
        return json.loads(r.stdout) if r.returncode == 0 and r.stdout else None
    except (subprocess.TimeoutExpired, OSError, ValueError):
        return None


def _principal():
    dados = sys.stdin.buffer.read(MAXIMO + 1)
    try:
        import resource
        resource.setrlimit(resource.RLIMIT_CPU, (15, 15))
        resource.setrlimit(resource.RLIMIT_AS, (1024 * 1024 * 1024,) * 2)
        resource.setrlimit(resource.RLIMIT_FSIZE, (0, 0))
        if os.getuid() == 0:
            os.setgroups([])
            os.setgid(65534)
            os.setuid(65534)
        resource.setrlimit(resource.RLIMIT_NPROC, (0, 0))
    except (ImportError, ValueError, OSError):
        sys.exit(3)  # sem conseguir largar o privilégio, não examina
    print(json.dumps(examinar(dados, sys.argv[1] if len(sys.argv) > 1 else '')), flush=True)


if __name__ == '__main__':
    # código muito aninhado precisa de pilha maior do que a do processo principal
    sys.setrecursionlimit(20000)
    threading.stack_size(256 * 1024 * 1024)
    t = threading.Thread(target=_principal)
    t.start()
    t.join()
