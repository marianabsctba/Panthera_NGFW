#!/usr/local/bin/python3
"""Serviço de exame do Panthera. O proxy manda cada resposta por ICAP e recebe o arquivo limpo, o original ou uma página de bloqueio; cada envio de formulário
passa pela busca de senha da empresa em outro site. O Postfix manda os e-mails por milter.

Só escuta na própria máquina e roda sem privilégio. O pantherad liga, vigia e desliga este processo."""
import hashlib
import html
import json
import os
import re
import socketserver
import sys
import syslog
import threading
import time
import traceback
import zlib
from urllib.parse import unquote, urlsplit

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from lib import cape, cdr, correio, malware, senha  # noqa: E402
from lib.config import Config  # noqa: E402

ENTRADA = '/var/db/panthera_entrada'  # fora da pasta do motor, que este processo não pode abrir
PORTA = 1345
SEM_PRIVILEGIO = 65534  # nobody
MAXIMO = malware.MAXIMO
PREVIA = 4096
INTERESSE = re.compile(r'(?i)pdf|msword|officedocument|ms-?excel|ms-?powerpoint|rtf|x-msdownload|x-dosexec|zip|x-rar|x-7z|octet-stream|javascript-?enc|hta|x-ms|x-sh|java-archive')
EXTENSAO = re.compile(r'(?i)\.(pdf|docx?|docm|dotm|xlsx?|xlsm|xlsb|pptx?|pptm|rtf|zip|rar|7z|exe|msi|dll|scr|ps1|vbs|jse?|wsf|hta|bat|cmd|lnk|iso|img|jar)$')
INICIOS = (b'MZ', b'%PDF', b'PK\x03\x04', b'\xd0\xcf\x11\xe0', b'{\\rt', b'Rar!', b'7z\xbc\xaf', b'\x7fELF')


class Fim(Exception):
    """O proxy encerrou a conexão."""


def nome_do_arquivo(cabecalho, endereco):
    m = re.search(r'(?im)^content-disposition:.*?filename\*?=(?:UTF-8\'\')?"?([^";\r\n]+)', cabecalho)
    nome = unquote(m[1]) if m else unquote(urlsplit(endereco).path)
    return re.split(r'[\\/]', nome.strip())[-1][:200]


def campo(cabecalho, nome):
    m = re.search(r'(?im)^%s:[ \t]*([^\r\n]*)' % re.escape(nome), cabecalho)
    return m[1].strip() if m else ''


def decidir(cfg, cabecalho, endereco, corpo, cliente):
    """Examina um arquivo. Devolve (cabeçalho, corpo) para mandar ao cliente e o registro para o banco."""
    nome, codificado = nome_do_arquivo(cabecalho, endereco), campo(cabecalho, 'content-encoding').lower()
    dados = corpo
    if codificado in ('gzip', 'x-gzip', 'deflate'):
        d = zlib.decompressobj(47 if 'gzip' in codificado else 15)
        try:
            dados = d.decompress(corpo, MAXIMO)
        except zlib.error:
            return cabecalho, corpo, None
        if d.unconsumed_tail:
            return cabecalho, corpo, None
    registro = {'sha256': hashlib.sha256(dados).hexdigest(), 'nome': nome or 'arquivo', 'tipo': campo(cabecalho, 'content-type')[:200], 'tamanho': len(dados),
                'cliente': cliente, 'servidor': urlsplit(endereco).hostname or '', 'quando': time.time()}
    veredito, motivo = malware.julgar(cfg, dados, nome) if cfg.malware else ('limpo', '')
    novo, saiu = dados, []
    # Documento com parte ativa é limpo e entregue. Só é barrado quando o antivírus conhece a ameaça ou quando não dá para limpar.
    limpavel = cfg.cdr and cdr.tipo(dados) is not None and not motivo.startswith('ClamAV')
    if limpavel:
        try:
            novo, saiu = cdr.limpar(dados)
        except cdr.NaoDeu as erro:
            motivo = '; '.join(filter(None, [motivo, 'não foi limpo: %s' % erro]))
    if veredito == 'malicioso' and cfg.cdr_bloquear and not saiu:
        tentar(guardar, registro['sha256'], dados)
        return *pagina('Arquivo bloqueado', ['%s é perigoso e não foi entregue.' % (nome or 'O arquivo'), motivo, 'Se você precisa dele, fale com quem cuida da rede.']), {**registro, 'veredito': veredito, 'motivo': motivo + '; bloqueado no proxy'}
    if saiu:
        texto = 'removido: ' + ', '.join(saiu)
        limpo = [l for l in cabecalho.split('\r\n') if l and not re.match(r'(?i)(content-length|content-encoding|etag|content-md5|digest|repr-digest|accept-ranges|transfer-encoding):', l)]
        cabecalho = '\r\n'.join(limpo + ['Content-Length: %d' % len(novo), 'X-Panthera: documento limpo']) + '\r\n\r\n'
        # Documento limpo é entregue sem a parte perigosa, então deixa de ser ameaça para quem recebeu.
        return cabecalho, novo, {**registro, 'veredito': 'desarmado', 'motivo': '; '.join(filter(None, [motivo, texto]))}
    if cfg.malware and cfg.cape_url and cape.interessa(dados, nome, veredito):
        tentar(guardar, registro['sha256'], dados, 'programa')
        registro['cape'] = True
    return cabecalho, corpo, {**registro, 'veredito': veredito, 'motivo': motivo or 'sem ameaça conhecida'}


def pagina(titulo, paragrafos):
    corpo = ('<!doctype html><html lang="pt-BR"><meta charset="utf-8"><meta name="viewport" content="width=device-width"><title>%s</title><body style="background:#0b0b0d;color:#f3f3f5;'
             'font:16px system-ui;max-width:36em;margin:12vh auto;padding:0 1em"><h1 style="color:#ff8fd2;font-size:22px">%s</h1>%s</body></html>'
             % (titulo, titulo, ''.join('<p>%s</p>' % html.escape(p) for p in paragrafos))).encode()
    return 'HTTP/1.1 403 Forbidden\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: %d\r\nCache-Control: no-store\r\n\r\n' % len(corpo), corpo


def tentar(f, *args):
    """Anotar o resultado é secundário: se falhar, a decisão sobre o arquivo continua valendo."""
    try:
        f(*args)
    except OSError as erro:
        syslog.syslog(syslog.LOG_ERR, 'limpeza: resultado não gravado: %s' % erro)


def guardar(sha, dados, fim='retido'):
    """Deixa uma cópia para o pantherad: 'retido' vai para a área restrita, 'programa' vai para a CAPE."""
    os.makedirs(ENTRADA, mode=0o700, exist_ok=True)
    if fim == 'programa' and sum(n.endswith('.programa') for n in os.listdir(ENTRADA)) >= 50:
        return  # a CAPE não está dando conta: melhor pular do que encher o disco
    with open(os.path.join(ENTRADA, sha + '.tmp'), 'wb') as f:
        f.write(dados)
    os.rename(os.path.join(ENTRADA, sha + '.tmp'), os.path.join(ENTRADA, sha + '.' + fim))


def avisar(registro):
    """Entrega o resultado ao pantherad, que é quem gera sinais e incidentes."""
    os.makedirs(ENTRADA, mode=0o700, exist_ok=True)
    caminho = os.path.join(ENTRADA, '%d-%s' % (time.time_ns(), registro.get('sha256', 'senha')[:12]))
    with open(caminho + '.tmp', 'w', encoding='utf-8') as f:
        json.dump(registro, f, ensure_ascii=False)
    os.rename(caminho + '.tmp', caminho + '.json')


class Conversa(socketserver.StreamRequestHandler):
    timeout = 120
    cfg = None
    vigia = senha.Vigia()
    versao = '"panthera-2"'

    def _linhas(self):
        linhas = []
        while True:
            l = self.rfile.readline(65537)
            if not l:
                raise Fim
            if l in (b'\r\n', b'\n'):
                if linhas:
                    return linhas
                continue
            linhas.append(l.decode('latin-1').rstrip('\r\n'))
            if len(linhas) > 200 or len(l) > 65536:
                raise Fim

    def _pedaco(self):
        """Lê um pedaço. Devolve (dados, 'fim' ou 'ieof' ou None)."""
        cab = self.rfile.readline(1024)
        if not cab:
            raise Fim
        partes = cab.decode('latin-1').strip().split(';')
        try:
            tamanho = int(partes[0], 16)
        except ValueError:
            raise Fim from None
        if tamanho == 0:
            while self.rfile.readline(65537) not in (b'\r\n', b'\n', b''):
                pass
            return b'', 'ieof' if 'ieof' in partes[-1] else 'fim'
        if tamanho > 64 * 1024 * 1024:
            raise Fim
        dados = self.rfile.read(tamanho)
        self.rfile.readline(8)
        return dados, None

    def _mandar(self, situacao, extras=(), corpo=b''):
        self.wfile.write(('ICAP/1.0 %s\r\nISTag: %s\r\n%s\r\n' % (situacao, self.versao, ''.join(e + '\r\n' for e in extras))).encode('latin-1') + corpo)
        self.wfile.flush()

    def _responder(self, cabecalho, corpo, continua=False, lado='res'):
        bruto = cabecalho.encode('latin-1', 'replace')
        saida = bruto
        for i in range(0, len(corpo), 65536):
            parte = corpo[i:i + 65536]
            saida += b'%x\r\n' % len(parte) + parte + b'\r\n'
        self._mandar('200 OK', ['Encapsulated: %s-hdr=0, %s-body=%d' % (lado, lado, len(bruto))], saida + (b'' if continua else b'0\r\n\r\n'))

    def handle(self):
        try:
            while self._pedido():
                pass
        except (Fim, OSError):
            pass

    def _pedido(self):
        linhas = self._linhas()
        metodo = linhas[0].split(' ')[0]
        cab = {k.strip().lower(): v.strip() for k, _, v in (l.partition(':') for l in linhas[1:])}
        if metodo == 'OPTIONS':
            self._mandar('200 OK', ['Methods: ' + ('REQMOD' if '/pedido' in linhas[0] else 'RESPMOD'), 'Service: Panthera', 'Max-Connections: 100', 'Options-TTL: 600', 'Allow: 204', 'Preview: %d' % PREVIA,
                                    'Transfer-Preview: *', 'Encapsulated: null-body=0'])
            return True
        if metodo not in ('RESPMOD', 'REQMOD'):
            self._mandar('405 Method Not Allowed', ['Encapsulated: null-body=0', 'Connection: close'])
            return False
        partes = [(n, int(v)) for n, v in re.findall(r'([\w-]+)=(\d+)', cab.get('encapsulated', ''))]
        tamanho = max((v for _, v in partes), default=0)
        if tamanho > 1024 * 1024:
            raise Fim
        cabecalhos = self.rfile.read(tamanho)
        fatias = {n: cabecalhos[v:partes[i + 1][1] if i + 1 < len(partes) else None].decode('latin-1') for i, (n, v) in enumerate(partes)}
        resposta, pedido = fatias.get('res-hdr', ''), fatias.get('req-hdr', '').split(' ')
        endereco = pedido[1] if len(pedido) > 1 else ''
        pode_204 = '204' in cab.get('allow', '')
        if metodo == 'REQMOD':
            return self._formulario(fatias, endereco, cab, pode_204)
        if 'res-body' not in fatias:
            if pode_204:
                self._mandar('204 No Content', ['Encapsulated: null-body=0'])
            else:
                bruto = resposta.encode('latin-1')
                self._mandar('200 OK', ['Encapsulated: res-hdr=0, null-body=%d' % len(bruto)], bruto)
            return True
        corpo, fim, previa = [], None, 'preview' in cab
        while fim is None:
            dados, fim = self._pedaco()
            corpo.append(dados)
        inicio = b''.join(corpo)
        interessa = resposta[:20].split(' ')[1:2] == ['200'] and (inicio.startswith(INICIOS) or EXTENSAO.search(nome_do_arquivo(resposta, endereco))
                                                                 or INTERESSE.search(campo(resposta, 'content-type')))
        if previa and not interessa:
            self._mandar('204 No Content', ['Encapsulated: null-body=0'])
            return True
        if previa and fim != 'ieof':
            self.wfile.write(b'ICAP/1.0 100 Continue\r\n\r\n')
            self.wfile.flush()
            fim, total = None, len(inicio)
            while fim is None:
                dados, fim = self._pedaco()
                corpo.append(dados)
                total += len(dados)
                if total > MAXIMO and fim is None:
                    # Grande demais para examinar: devolve o que chegou e repassa o resto direto.
                    self._responder(resposta, b''.join(corpo), continua=True)
                    while fim is None:
                        dados, fim = self._pedaco()
                        if dados:
                            self.wfile.write(b'%x\r\n' % len(dados) + dados + b'\r\n')
                    self.wfile.write(b'0\r\n\r\n')
                    self.wfile.flush()
                    return True
        inteiro = b''.join(corpo)
        novo_cab, novo = resposta, inteiro
        if interessa and inteiro:
            try:
                novo_cab, novo, registro = decidir(self.cfg, resposta, endereco, inteiro, cab.get('x-client-ip', ''))
                if registro:
                    tentar(avisar, registro)
            except Exception:
                # Uma falha daqui não pode deixar a rede sem navegar. O erro fica no registro.
                syslog.syslog(syslog.LOG_ERR, 'limpeza: ' + traceback.format_exc()[-400:])
        if novo is inteiro and (pode_204 or previa and fim == 'ieof' and len(corpo) <= 2):
            self._mandar('204 No Content', ['Encapsulated: null-body=0'])
        else:
            self._responder(novo_cab, novo)
        return True


    def _formulario(self, fatias, endereco, cab, pode_204):
        """Um pedido do navegador a caminho do site. Só interessa o que alguém preencheu; o resto segue sem espera."""
        pedido = fatias.get('req-hdr', '')
        tem_corpo = 'req-body' in fatias
        tipo = campo(pedido, 'content-type')
        declarado = campo(pedido, 'content-length')
        interessa = not pedido.startswith('CONNECT ') and (not declarado.isdigit() or int(declarado) <= senha.MAXIMO) \
            and not re.match(r'(?i)(image|audio|video|font)/|application/(octet-stream|grpc|x-protobuf|ocsp)', tipo) and not campo(pedido, 'content-encoding')
        corpo, fim, total = [], None if tem_corpo else 'ieof', 0
        while fim is None:
            dados, fim = self._pedaco()
            corpo.append(dados)
            total += len(dados)
            if total > senha.MAXIMO and 'preview' not in cab and fim is None:
                return self._repassar(pedido, corpo)
        if 'preview' in cab and fim != 'ieof':
            if not interessa:
                self._mandar('204 No Content', ['Encapsulated: null-body=0'])
                return True
            self.wfile.write(b'ICAP/1.0 100 Continue\r\n\r\n')
            self.wfile.flush()
            fim = None
            while fim is None:
                dados, fim = self._pedaco()
                corpo.append(dados)
                total += len(dados)
                if total > senha.MAXIMO and fim is None:
                    return self._repassar(pedido, corpo)
        inteiro = b''.join(corpo)
        try:
            conta = self.vigia.examinar(self.cfg, endereco, tipo, inteiro, cab.get('x-client-ip', '')) if interessa and self.cfg.senha else None
        except Exception:
            conta = None
            syslog.syslog(syslog.LOG_ERR, 'senha: ' + traceback.format_exc()[-400:])
        if conta:
            site = urlsplit(endereco).hostname or ''
            tentar(avisar, {'classe': 'senha', 'conta': conta, 'site': site, 'cliente': cab.get('x-client-ip', ''), 'quando': time.time(), 'barrado': self.cfg.senha_bloquear})
            if self.cfg.senha_bloquear:
                self._responder(*pagina('Sua senha não foi enviada', ['Você digitou a conta %s da empresa em %s, que não é um site da empresa.' % (conta, site),
                                                                      'Pode ser uma página falsa, feita para roubar sua senha. O firewall segurou o envio.',
                                                                      'Se o site é mesmo usado no trabalho, peça a quem cuida da rede para liberar.']))
                return True
        if pode_204 or 'preview' in cab and fim == 'ieof' and tem_corpo:
            self._mandar('204 No Content', ['Encapsulated: null-body=0'])
        elif tem_corpo:
            self._responder(pedido, inteiro, lado='req')
        else:
            bruto = pedido.encode('latin-1')
            self._mandar('200 OK', ['Encapsulated: req-hdr=0, null-body=%d' % len(bruto)], bruto)
        return True

    def _repassar(self, pedido, corpo):
        """Envio grande demais para ser um login: devolve o que chegou e repassa o resto direto."""
        self._responder(pedido, b''.join(corpo), continua=True, lado='req')
        fim = None
        while fim is None:
            dados, fim = self._pedaco()
            if dados:
                self.wfile.write(b'%x\r\n' % len(dados) + dados + b'\r\n')
        self.wfile.write(b'0\r\n\r\n')
        self.wfile.flush()
        return True


class Servidor(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True
    request_queue_size = 128


def main():
    syslog.openlog('panthera', syslog.LOG_PID, syslog.LOG_LOCAL4)
    Conversa.cfg = cfg = Config()
    correio.Milter.cfg, correio.Milter.avisar = cfg, staticmethod(lambda r: tentar(avisar, r))
    correio.Milter.guardar = staticmethod(lambda sha, dados: tentar(guardar, sha, dados))
    os.makedirs(ENTRADA, mode=0o700, exist_ok=True)
    if os.getuid() == 0:
        os.chown(ENTRADA, SEM_PRIVILEGIO, SEM_PRIVILEGIO)
        os.setgroups([])
        os.setgid(SEM_PRIVILEGIO)
        os.setuid(SEM_PRIVILEGIO)
    if cfg.cdr and cfg.cdr_email:
        threading.Thread(target=Servidor(('127.0.0.1', correio.PORTA), correio.Milter).serve_forever, daemon=True).start()
    with Servidor(('127.0.0.1', PORTA), Conversa) as s:
        s.serve_forever()


if __name__ == '__main__':
    main()
