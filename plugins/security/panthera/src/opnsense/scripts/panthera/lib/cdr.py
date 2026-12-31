"""Limpeza de documentos (CDR): remove o que é ativo e devolve o mesmo documento, sem depender de assinatura.

Cada formato é refeito a partir das partes conhecidas. O que não dá para refazer com segurança é informado, nunca escondido."""
import io
import re
import struct
import zipfile
import zlib

MAXIMO_ABERTO = 200 * 1024 * 1024
MAXIMO_PARTES = 5000
BLOQUEADO = 'https://bloqueado.invalid/'


class NaoDeu(Exception):
    """O documento não pôde ser refeito. O texto é o motivo mostrado na tela."""


def tipo(dados):
    if b'%PDF-' in dados[:1024]:
        return 'pdf'
    if dados[:4] == b'PK\x03\x04':
        return 'office' if b'[Content_Types].xml' in dados else None
    if dados[:8] == b'\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1':
        return 'ole'
    if dados[:4] == b'{\\rt':
        return 'rtf'
    return None


def limpar(dados):
    """Devolve (documento novo, lista do que saiu). Se nada saiu, o documento volta igual."""
    formato = tipo(dados)
    if formato is None:
        return dados, []
    try:
        novo, saiu = {'pdf': _pdf, 'office': _office, 'ole': _ole, 'rtf': _rtf}[formato](dados)
    except (ValueError, LookupError, ArithmeticError, NotImplementedError, EOFError, OSError, RecursionError, RuntimeError, struct.error, zipfile.BadZipFile, zlib.error):
        raise NaoDeu('documento danificado') from None
    return (novo, list(dict.fromkeys(saiu))) if saiu else (dados, [])


# PDF

ATIVOS = {b'JavaScript': 'JavaScript', b'JS': 'JavaScript', b'OpenAction': 'ação ao abrir', b'AA': 'ação automática', b'Launch': 'abertura de programa',
          b'EmbeddedFiles': 'arquivo embutido', b'EmbeddedFile': 'arquivo embutido', b'RichMedia': 'mídia ativa', b'XFA': 'formulário XFA',
          b'SubmitForm': 'envio de formulário', b'ImportData': 'importação de dados', b'GoToE': 'arquivo embutido', b'GoToR': 'abertura de outro arquivo'}
_NOME = re.compile(rb'/((?:[^\x00\t\n\x0c\r ()<>\[\]{}/%#]|#[0-9A-Fa-f]{2})+)')
_OBJETO = re.compile(rb'(?<!\d)(\d{1,8})[\x00\t\n\x0c\r ]+(\d{1,5})[\x00\t\n\x0c\r ]+obj\b')
_FLUXO = re.compile(rb'stream(\r\n|\n|\r)')


def _nomes(trecho, saiu):
    """Troca os nomes ativos por um nome sem significado. Vale também para nomes disfarçados, como /J#61vaScript."""
    def trocar(m):
        nome = re.sub(rb'#([0-9A-Fa-f]{2})', lambda h: bytes([int(h[1], 16)]), m[1])
        if nome in ATIVOS:
            saiu.append(ATIVOS[nome])
            return b'/PnRemovido'
        return m[0]
    return _NOME.sub(trocar, trecho)


def _valor(dicionario, chave):
    m = re.search(rb'/' + chave + rb'[\x00\t\n\x0c\r ]*(\d+)(?:[\x00\t\n\x0c\r ]+(\d+)[\x00\t\n\x0c\r ]+(R)\b)?', dicionario)
    return (int(m[1]), bool(m[3])) if m else (None, False)


def _abrir(dicionario, corpo):
    filtros = re.findall(rb'/(\w+Decode|Crypt)\b', dicionario)
    if any(f != b'FlateDecode' for f in filtros) or b'/Predictor' in dicionario or len(filtros) > 1:
        raise NaoDeu('PDF com compactação interna que não dá para conferir')
    if not filtros:
        return corpo
    d = zlib.decompressobj()
    try:
        aberto = d.decompress(corpo, MAXIMO_ABERTO)
    except zlib.error:
        raise NaoDeu('PDF com uma parte danificada') from None
    if d.unconsumed_tail:
        raise NaoDeu('PDF grande demais depois de aberto')
    return aberto


def _pdf(dados):
    """Refaz o arquivo: lê cada objeto, abre os que vêm compactados, tira o que é ativo e escreve um índice novo."""
    saiu, brutos, i = [], [], dados.find(b'%PDF-')
    versao = re.match(rb'%PDF-\d\.\d', dados[i:i + 8])
    trailers = []
    while True:
        m = _OBJETO.search(dados, i)
        if not m:
            trailers.append(dados[i:])
            break
        trailers.append(dados[i:m.start()])
        numero, inicio = int(m[1]), m.end()
        fim, f = dados.find(b'endobj', inicio), _FLUXO.search(dados, inicio)
        fim = len(dados) if fim < 0 else fim
        if f and f.start() < fim:
            brutos.append([numero, int(m[2]), dados[inicio:f.start()], f.end()])
            tamanho, indireto = _valor(brutos[-1][2], b'Length')
            alvo = f.end() + tamanho if tamanho is not None and not indireto else -1
            if alvo < 0 or not re.match(rb'\s*endstream', dados[alvo:alvo + 20]):
                achado = re.compile(rb'\r?\n?endstream').search(dados, f.end())
                if not achado:
                    raise NaoDeu('PDF com uma parte cortada')
                alvo = achado.start()
            brutos[-1].append(alvo)
            fim = dados.find(b'endobj', alvo)
            i = len(dados) if fim < 0 else fim + 6
        else:
            brutos.append([numero, int(m[2]), dados[inicio:fim], None, None])
            i = fim + 6
        if len(brutos) > 200000:
            raise NaoDeu('PDF com objetos demais')
    objetos, raiz, info = {}, None, None
    for texto in trailers + [b[2] for b in brutos if b[3] is not None and re.search(rb'/Type\s*/XRef\b', b[2])]:
        if b'/Encrypt' in texto:
            raise NaoDeu('PDF com senha ou protegido')
        m = re.search(rb'/Root\s+(\d+)\s+(\d+)\s+R', texto)
        raiz = (int(m[1]), int(m[2])) if m else raiz
        m = re.search(rb'/Info\s+(\d+)\s+(\d+)\s+R', texto)
        info = (int(m[1]), int(m[2])) if m else info
    total = 0
    for numero, geracao, dicionario, ini, fim in brutos:
        if ini is None:
            objetos[numero] = (geracao, _nomes(dicionario, saiu), None)
            continue
        claro = re.sub(rb'#([0-9A-Fa-f]{2})', lambda h: bytes([int(h[1], 16)]), dicionario)
        if re.search(rb'/Type\s*/XRef\b', claro):
            continue
        corpo = dados[ini:fim]
        if re.search(rb'/Type\s*/ObjStm\b', claro):
            aberto = _abrir(claro, corpo)
            total += len(aberto)
            quantos, primeiro = _valor(claro, b'N')[0], _valor(claro, b'First')[0]
            if total > MAXIMO_ABERTO or quantos is None or primeiro is None:
                raise NaoDeu('PDF com uma parte danificada')
            indices = [int(x) for x in aberto[:primeiro].split()[:2 * quantos]]
            pares = list(zip(indices[::2], indices[1::2]))
            for k, (n, desloca) in enumerate(pares):
                ate = pares[k + 1][1] if k + 1 < len(pares) else len(aberto) - primeiro
                objetos[n] = (0, _nomes(aberto[primeiro + desloca:primeiro + ate], saiu), None)
            continue
        antes = len(saiu)
        dicionario = _nomes(dicionario, saiu)
        if 'arquivo embutido' in saiu[antes:]:
            corpo = b''
            dicionario = re.sub(rb'/(Filter|DecodeParms)\s*(\[[^\]]*\]|/\w+|<<.*?>>)', b'', dicionario, flags=re.S)
        # o valor da chave Length pode apontar para outro objeto; aqui ele passa a ser o número certo
        dicionario = re.sub(rb'/Length[\x00\t\n\x0c\r ]*\d+([\x00\t\n\x0c\r ]+\d+[\x00\t\n\x0c\r ]+R\b)?', b'/Length %d' % len(corpo), dicionario, count=1)
        objetos[numero] = (geracao, dicionario, corpo)
    if raiz is None:
        achado = next((n for n, o in objetos.items() if re.search(rb'/Type\s*/Catalog\b', o[1])), None)
        raiz = (achado, objetos[achado][0]) if achado is not None else None
    if raiz is None or raiz[0] not in objetos:
        raise NaoDeu('PDF sem índice válido')
    if not saiu:
        return dados, []
    saida, posicoes = io.BytesIO(), {}
    saida.write((versao[0] if versao else b'%PDF-1.7') + b'\n%\xe2\xe3\xcf\xd3\n')
    for n in sorted(objetos):
        geracao, corpo, fluxo = objetos[n]
        posicoes[n] = saida.tell()
        saida.write(b'%d %d obj\n' % (n, geracao) + corpo.strip(b'\r\n '))
        if fluxo is not None:
            saida.write(b'\nstream\n' + fluxo + b'\nendstream')
        saida.write(b'\nendobj\n')
    indice, maior = saida.tell(), max(objetos)
    if maior > 2_000_000:
        raise NaoDeu('PDF com numeração fora do normal')
    saida.write(b'xref\n0 1\n0000000000 65535 f \n')
    grupo = []
    for n in [*sorted(objetos), None]:
        if grupo and n != grupo[-1] + 1:
            saida.write(b'%d %d\n' % (grupo[0], len(grupo)) + b''.join(b'%010d %05d n \n' % (posicoes[g], objetos[g][0]) for g in grupo))
            grupo = []
        if n:
            grupo.append(n)
    saida.write(b'trailer\n<< /Size %d /Root %d %d R' % (maior + 1, *raiz) + (b' /Info %d %d R' % info if info and info[0] in objetos else b'')
                + b' >>\nstartxref\n%d\n%%%%EOF\n' % indice)
    return saida.getvalue(), saiu


# Office (docx, xlsx, pptx e variantes com macro)

_RELACAO = re.compile(r'<(?:\w+:)?Relationship\b[^>]*?(?:/>|>\s*</(?:\w+:)?Relationship>)', re.S)
_VAZIO_MACRO = b'<?xml version="1.0" encoding="UTF-8" standalone="yes"?><xm:macrosheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" ' \
               b'xmlns:xm="http://schemas.microsoft.com/office/excel/2006/main"><sheetData/></xm:macrosheet>'


def _atributo(marca, nome):
    m = re.search(r'\b%s\s*=\s*("([^"]*)"|\'([^\']*)\')' % nome, marca)
    return (m[2] if m[2] is not None else m[3]) if m else ''


def _texto_xml(dados):
    if dados[:2] in (b'\xff\xfe', b'\xfe\xff'):
        return dados.decode('utf-16'), 'utf-16'
    return dados.decode('utf-8-sig'), 'utf-8'


def _relacoes(texto, saiu):
    def trocar(m):
        marca = m[0]
        alvo, classe = _atributo(marca, 'Target'), _atributo(marca, 'Type').rsplit('/', 1)[-1]
        if classe in ('vbaProject', 'wordVbaData') or alvo.lower().endswith('vbaproject.bin'):
            return ''
        if _atributo(marca, 'TargetMode').lower() != 'external':
            return marca
        if classe == 'hyperlink' and re.match(r'(?i)(https?://|mailto:|tel:|#)', alvo.strip()):
            return marca
        saiu.append({'attachedTemplate': 'modelo externo', 'hyperlink': 'link para programa ou arquivo'}.get(classe, 'conteúdo externo'))
        if classe == 'attachedTemplate':
            return ''
        return re.sub(r'\bTarget\s*=\s*("[^"]*"|\'[^\']*\')', 'Target="%s"' % BLOQUEADO, marca)
    return _RELACAO.sub(trocar, texto)


def _campos(texto, saiu):
    """Campos DDE rodam comandos. O texto do campo pode vir picado em vários trechos, por isso a busca é no conjunto."""
    trechos = re.findall(r'<w:instrText\b[^>]*>(.*?)</w:instrText>', texto, re.S)
    if re.search(r'DDE(AUTO)?', re.sub(r'\s|&quot;|"', '', ''.join(trechos)), re.I):
        saiu.append('comando DDE')
        texto = re.sub(r'(<w:instrText\b[^>]*>).*?(</w:instrText>)', r'\1\2', texto, flags=re.S)
    novo = re.sub(r'(\bw:instr\s*=\s*)("[^"]*DDE[^"]*"|\'[^\']*DDE[^\']*\')', r'\1""', texto, flags=re.I)
    if novo != texto:
        saiu.append('comando DDE')
    return novo


def _office(dados, fundo=0):
    saiu, saida = [], io.BytesIO()
    try:
        z = zipfile.ZipFile(io.BytesIO(dados))
    except zipfile.BadZipFile:
        raise NaoDeu('documento do Office danificado') from None
    partes = z.infolist()
    if len(partes) > MAXIMO_PARTES or sum(p.file_size for p in partes) > MAXIMO_ABERTO:
        raise NaoDeu('documento grande demais depois de aberto')
    if any(p.flag_bits & 1 for p in partes):
        raise NaoDeu('documento com senha')
    if len({p.filename.lower() for p in partes}) != len(partes):
        # duas partes com o mesmo nome fazem o Office e o firewall lerem coisas diferentes
        raise NaoDeu('documento com partes repetidas')
    with zipfile.ZipFile(saida, 'w', zipfile.ZIP_DEFLATED) as novo:
        for p in partes:
            nome = p.filename.lower()
            try:
                with z.open(p) as f:
                    corpo = f.read(MAXIMO_ABERTO + 1)
            except (zipfile.BadZipFile, NotImplementedError, zlib.error, EOFError, OSError):
                raise NaoDeu('documento do Office danificado') from None
            if re.search(r'(^|/)vba(project\w*\.bin|data\.xml)(\.rels)?$', nome):
                saiu.append('macro')
                continue
            if '/macrosheets/' in nome and nome.endswith('.xml'):
                saiu.append('macro do Excel 4')
                corpo = _VAZIO_MACRO
            elif '/activex/' in nome and nome.endswith('.bin'):
                saiu.append('controle ActiveX')
                corpo = b''
            elif '/embeddings/' in nome:
                if tipo(corpo) == 'office' and fundo < 3:
                    corpo, dentro = _office(corpo, fundo + 1)
                    saiu += dentro
                else:
                    saiu.append('objeto embutido')
                    corpo = b''
            elif nome.endswith(('.xml', '.rels', '.vml')):
                try:
                    texto, codigo = _texto_xml(corpo)
                except UnicodeDecodeError:
                    raise NaoDeu('documento do Office com texto ilegível') from None
                if '<!DOCTYPE' in texto or '<!ENTITY' in texto:
                    raise NaoDeu('documento do Office com estrutura proibida')
                antes = texto
                if nome.endswith('.rels'):
                    texto = _relacoes(texto, saiu)
                elif nome == '[content_types].xml':
                    texto = re.sub(r'<(?:\w+:)?Override\b[^>]*vba(Project\w*\.bin|Data\.xml)[^>]*/>', '', texto, flags=re.I)
                elif nome.startswith('word/'):
                    texto = _campos(texto, saiu)
                    if nome == 'word/settings.xml':
                        texto = re.sub(r'<w:attachedTemplate\b[^>]*/>', '', texto)
                elif nome.startswith('xl/externallinks/') and re.search(r'<(?:\w+:)?ddeLink\b', texto):
                    saiu.append('comando DDE')
                    texto = re.sub(r'\b(ddeService|ddeTopic)\s*=\s*("[^"]*"|\'[^\']*\')', r'\1="bloqueado"', texto)
                elif nome.startswith('xl/worksheets/'):
                    novo_texto = re.sub(r'<f\b[^>]*>[^<]*\|[^<]*![^<]*</f>', '', texto)
                    if novo_texto != texto:
                        saiu.append('comando DDE')
                    texto = novo_texto
                if texto != antes:
                    corpo = texto.encode(codigo)
            novo.writestr(zipfile.ZipInfo(p.filename, p.date_time), corpo, zipfile.ZIP_DEFLATED)
    return (saida.getvalue(), saiu) if saiu else (dados, [])


# Office antigo (doc, xls, ppt)

_PASTAS = {'Macros': 'Mbcros', '_VBA_PROJECT_CUR': '_VBX_PROJECT_CUR', 'VBA': 'VBX', 'ObjectPool': 'ObjectPxxl'}


def _ole(dados):
    """Desliga as pastas de macro e de objetos no índice do arquivo. O texto não é tocado."""
    try:
        tamanho = 1 << struct.unpack_from('<H', dados, 30)[0]
        diretorio, = struct.unpack_from('<I', dados, 48)
        fat = []
        difat = list(struct.unpack_from('<109I', dados, 76))
        proximo, quantos = struct.unpack_from('<II', dados, 68)
        while quantos and proximo < 0xFFFFFFFA and len(difat) < 200000:
            bloco = struct.unpack_from('<%dI' % (tamanho // 4), dados, (proximo + 1) * tamanho)
            difat += bloco[:-1]
            proximo, quantos = bloco[-1], quantos - 1
        for setor in difat:
            if setor < 0xFFFFFFFA:
                fat += struct.unpack_from('<%dI' % (tamanho // 4), dados, (setor + 1) * tamanho)
        novo, saiu, vistos = bytearray(dados), [], set()
        while diretorio < 0xFFFFFFFA and diretorio not in vistos:
            vistos.add(diretorio)
            base = (diretorio + 1) * tamanho
            for i in range(base, base + tamanho, 128):
                comprimento, = struct.unpack_from('<H', dados, i + 64)
                nome = dados[i:i + max(0, min(comprimento, 64) - 2)].decode('utf-16-le', 'replace')
                troca = next((v for k, v in _PASTAS.items() if k.lower() == nome.lower()), None)
                if troca and dados[i + 66] == 1:
                    novo[i:i + 2 * len(troca)] = troca.encode('utf-16-le')
                    saiu.append('objeto embutido' if nome.lower() == 'objectpool' else 'macro')
            diretorio = fat[diretorio]
    except (struct.error, IndexError, OverflowError):
        raise NaoDeu('documento antigo do Office danificado') from None
    return bytes(novo), saiu


# RTF

def _rtf(dados):
    saiu = []

    def trocar(m):
        saiu.append({b'object': 'objeto embutido', b'template': 'modelo externo'}.get(m[1].lower(), 'objeto embutido'))
        return b'\\pnremovido'
    novo = re.sub(rb'\\(objdata|objupdate|objautlink|objocx|objemb|objlink|object|objclass|template)(?![a-zA-Z])', trocar, dados)
    # O conteúdo do objeto é uma sequência longa em hexadecimal, que pode vir quebrada por espaços.
    if saiu:
        novo = re.sub(rb'(?:[0-9a-fA-F]{2}[\s]*){64,}', lambda m: b'' if b'pnremovido' in novo[max(0, m.start() - 400):m.start()] else m[0], novo)
    antes = novo
    novo = re.sub(rb'(?i)\bDDE(AUTO)?\b', b'REMOVIDO', novo)
    if novo != antes:
        saiu.append('comando DDE')
    return novo, saiu
