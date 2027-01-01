"""Limpa os anexos dos e-mails que chegam de fora. O Postfix entrega cada mensagem por milter e recebe de volta o corpo limpo."""
import hashlib
import ipaddress
import re
import socketserver
import struct
import syslog
import time
import traceback
from email import policy
from email.generator import BytesGenerator
from email.header import decode_header, make_header
from email.parser import BytesParser
from io import BytesIO

from . import cdr, malware, util

PORTA = 1346
MAXIMO = 64 * 1024 * 1024
MUDA_CORPO, MUDA_CABECALHO, POE_CABECALHO = 0x02, 0x10, 0x01
SEM = 0x02 | 0x04 | 0x08  # não precisa de HELO, remetente nem destinatário
SEGUE, ACEITA = b'c', b'a'


class Fim(Exception):
    """O Postfix encerrou a conversa."""


def _nome(parte):
    nome = parte.get_filename() or parte.get_param('name') or ''
    try:
        return re.split(r'[\\/]', str(make_header(decode_header(nome))))[-1].strip()[:200]
    except (ValueError, LookupError, UnicodeError):
        return 'anexo'


def _trocar(parte, dados):
    """Troca só o conteúdo. Nome e tipo do anexo continuam iguais."""
    import base64
    texto = base64.b64encode(dados).decode()
    parte.set_payload('\r\n'.join(texto[i:i + 76] for i in range(0, len(texto), 76)) + '\r\n')
    del parte['content-transfer-encoding']
    parte['Content-Transfer-Encoding'] = 'base64'


def _retirar(parte, nome, motivo):
    for c in ('content-type', 'content-disposition', 'content-id', 'content-description'):
        del parte[c]
    parte['Content-Type'] = 'text/plain; charset="utf-8"'
    parte['Content-Disposition'] = 'inline'
    _trocar(parte, ('O anexo "%s" foi retirado pelo firewall: %s.\r\nSe você precisa dele, fale com quem cuida da rede.\r\n' % (nome, motivo)).encode())


def limpar(cfg, mensagem, cliente='', guardar=None):
    """Recebe a mensagem inteira. Devolve (mensagem nova ou None se nada mudou, registros, avisos)."""
    m = BytesParser(policy=policy.compat32.clone(linesep='\r\n')).parsebytes(mensagem)
    # Mexer em mensagem assinada quebraria a assinatura, então nela só se retira o que é ameaça conhecida. A cifrada não dá para ler.
    assinada = any(p.get_content_type() == 'multipart/signed' or p.get_param('smime-type') == 'signed-data' for p in m.walk())
    registros, avisos, mudou = [], [], False
    for parte in m.walk():
        if parte.is_multipart():
            continue
        nome = _nome(parte)
        if not nome and parte.get_content_maintype() in ('text', 'multipart', 'message'):
            continue
        dados = parte.get_payload(decode=True) or b''
        if not dados or len(dados) > malware.MAXIMO:
            continue
        nome = nome or 'anexo'
        veredito, motivo = malware.julgar(cfg, dados, nome) if cfg.malware else ('limpo', '')
        novo, saiu = dados, []
        if not assinada and cdr.tipo(dados) is not None and not motivo.startswith('ClamAV'):
            try:
                novo, saiu = cdr.limpar(dados)
            except cdr.NaoDeu as erro:
                motivo = '; '.join(filter(None, [motivo, 'não foi limpo: %s' % erro]))
        r = {'sha256': hashlib.sha256(dados).hexdigest(), 'nome': nome, 'tipo': parte.get_content_type()[:200], 'tamanho': len(dados), 'cliente': cliente,
             'servidor': 'e-mail', 'quando': time.time()}
        if saiu:
            _trocar(parte, novo)
            mudou = True
            avisos.append('%s limpo' % nome)
            r.update(veredito='desarmado', motivo='; '.join(filter(None, [motivo, 'removido: ' + ', '.join(saiu)])))
        elif veredito == 'malicioso' and cfg.cdr_bloquear:
            if guardar:
                guardar(r['sha256'], dados)
            _retirar(parte, nome, 'é perigoso')
            mudou = True
            avisos.append('%s retirado' % nome)
            r.update(veredito='malicioso', motivo=motivo + '; retirado do e-mail')
        else:
            r.update(veredito=veredito, motivo=motivo or 'sem ameaça conhecida')
        registros.append(r)
    if not mudou:
        return None, registros, avisos
    saida = BytesIO()
    BytesGenerator(saida, mangle_from_=False, policy=policy.compat32.clone(linesep='\r\n', max_line_length=0)).flatten(m)
    return saida.getvalue(), registros, avisos


class Milter(socketserver.StreamRequestHandler):
    """Protocolo milter, versão 6. Cada conexão do Postfix pode trazer várias mensagens."""
    timeout = 300
    cfg, avisar, guardar = None, staticmethod(lambda r: None), None

    def _ler(self):
        tamanho = self.rfile.read(4)
        if len(tamanho) < 4:
            raise Fim
        n = struct.unpack('!I', tamanho)[0]
        if not 0 < n <= 1024 * 1024:
            raise Fim
        dados = self.rfile.read(n)
        if len(dados) < n:
            raise Fim
        return dados[:1], dados[1:]

    def _mandar(self, comando, dados=b''):
        self.wfile.write(struct.pack('!I', len(dados) + 1) + comando + dados)

    def handle(self):
        self.cliente = ''
        self._zerar()
        try:
            while True:
                comando, dados = self._ler()
                resposta = self._tratar(comando, dados)
                if resposta:
                    self._mandar(resposta)
                self.wfile.flush()
        except (Fim, OSError):
            pass

    def _zerar(self):
        self.cabecalhos, self.corpo, self.tamanho = [], [], 0

    def _tratar(self, comando, dados):
        if comando == b'O':
            versao, acoes, _ = struct.unpack('!III', dados[:12])
            self.pode = acoes & (MUDA_CORPO | MUDA_CABECALHO | POE_CABECALHO)
            self._mandar(b'O', struct.pack('!III', min(versao, 6), self.pode, SEM))
            return None
        if comando == b'C':
            familia = dados[dados.index(b'\0') + 1:]
            self.cliente = familia[3:].split(b'\0')[0].decode('latin-1').replace('IPv6:', '') if familia[:1] in (b'4', b'6') else ''
            self.de_dentro = not self.cliente or util.em_redes(self.cliente, util.ler_redes(self.cfg.redes)) or ipaddress.ip_address(self.cliente).is_loopback
            return ACEITA if self.de_dentro else SEGUE  # o que sai daqui leva a assinatura DKIM da empresa: mexer nele a quebraria
        if comando == b'L':
            nome, valor = (dados.split(b'\0') + [b''])[:2]
            self.cabecalhos.append((nome, valor))
            return SEGUE
        if comando == b'B':
            self.tamanho += len(dados)
            if self.tamanho > MAXIMO:
                self._zerar()
                return ACEITA
            self.corpo.append(dados)
            return SEGUE
        if comando == b'E':
            if dados:
                self.corpo.append(dados)
            try:
                self._limpar()
            except OSError:
                raise
            except Exception:
                # Uma falha daqui não pode parar o correio. O erro fica no registro.
                syslog.syslog(syslog.LOG_ERR, 'anexos: ' + traceback.format_exc()[-400:])
            self._zerar()
            return ACEITA
        if comando == b'Q':
            raise Fim
        if comando in (b'A', b'K'):
            self._zerar()
            return None
        return None if comando == b'D' else SEGUE

    def _limpar(self):
        # o Postfix entrega o valor com \n nas linhas dobradas
        cab = b''.join(n + b': ' + v.lstrip(b' ').replace(b'\r\n', b'\n').replace(b'\n', b'\r\n') + b'\r\n' for n, v in self.cabecalhos)
        if b'content-type' not in cab.lower():
            return
        nova, registros, avisos = limpar(self.cfg, cab + b'\r\n' + b''.join(self.corpo), self.cliente, self.guardar)
        for r in registros:
            self.avisar(r)
        if nova is None or not self.pode & MUDA_CORPO:
            return
        topo, _, corpo = nova.partition(b'\r\n\r\n')
        depois = BytesParser(policy=policy.compat32).parsebytes(topo + b'\r\n\r\n', headersonly=True)
        for nome in ('Content-Type', 'Content-Transfer-Encoding', 'Content-Disposition'):  # mudam quando o anexo é a mensagem inteira
            antes = next((v for n, v in self.cabecalhos if n.lower() == nome.lower().encode()), None)
            valor = re.sub(r'\r\n', '\n', str(depois[nome])) if depois[nome] is not None else ''
            if antes is None and valor:
                self._mandar(b'h', nome.encode() + b'\0' + valor.encode('latin-1', 'replace') + b'\0')
            elif antes is not None and antes.decode('latin-1').replace('\r\n', '\n').strip() != valor.strip():
                self._mandar(b'm', struct.pack('!I', 1) + nome.encode() + b'\0' + valor.encode('latin-1', 'replace') + b'\0')
        for i in range(0, len(corpo), 65535):
            self._mandar(b'b', corpo[i:i + 65535])
        self._mandar(b'h', b'X-Panthera\0' + re.sub(r'[^\x20-\x7e]', '?', '; '.join(avisos))[:900].encode() + b'\0')
