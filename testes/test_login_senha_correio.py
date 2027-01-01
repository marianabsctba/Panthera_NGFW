"""Testes do login do Windows e do Wi-Fi, da senha da empresa em outro site, dos anexos de e-mail e da cópia da configuração."""
import base64
import hashlib
import json
import os
import socket
import struct
import sys
import tempfile
import threading
import time
import unittest
import xml.etree.ElementTree as ET
from email import message_from_bytes, policy
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), '../plugins/security/panthera/src/opnsense/scripts/panthera'))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import panthera_icap  # noqa: E402
import pantherad  # noqa: E402
from lib import banco, correio, frota, ha, presenca, resposta, senha  # noqa: E402
from lib.config import Config  # noqa: E402
from test_protecao import office, pdf  # noqa: E402

LOGIN = '<login><ligado>1</ligado><validade>10</validade><ignorar>backup</ignorar><ignorar_enderecos>192.168.1.9/32</ignorar_enderecos><radius>1</radius><radius_segredo>segredo-forte</radius_segredo><radius_clientes>127.0.0.1/32</radius_clientes></login>'
SENHA = '<senha><ligado>1</ligado><dominios>empresa.com.br</dominios><redes_windows>EMPRESA</redes_windows><sites>login.microsoftonline.com</sites><acao>%s</acao></senha>'


def config(extra=''):
    return Config(ET.fromstring('<opnsense><system><group><name>Local</name></group></system><OPNsense><Panthera><geral><ligado>1</ligado></geral>%s</Panthera></OPNsense></opnsense>' % extra))


class Login(unittest.TestCase):
    def setUp(self):
        self.db, self.cfg, self.agora = banco.abrir(':memory:'), config(LOGIN), time.time()

    def anotar(self, *eventos):
        return presenca.anotar(self.db, self.cfg, [dict(zip(('usuario', 'ip', 'quando', 'tipo'), e)) for e in eventos], 'windows', {'192.168.1.1'})

    def quem(self, macs=None):
        return presenca.atuais(self.db, self.cfg, macs or {})

    def test_nomes_viram_a_mesma_pessoa(self):
        for nome in ('EMPRESA\\Ana', 'ana@empresa.local', ' ANA '):
            self.assertEqual(presenca.pessoa(nome), 'ana')
        for nome in ('PC-01$', 'ANONYMOUS LOGON', 'DWM-3', '', None, '-', 'a,b', 'x' * 81):
            self.assertIsNone(presenca.pessoa(nome))

    def test_so_vale_evento_de_pessoa_em_rede_interna(self):
        self.assertEqual(self.anotar(('ana', '::ffff:192.168.1.10', self.agora), ('PC$', '192.168.1.11', self.agora), ('bia', '203.0.113.5', self.agora), ('backup', '192.168.1.12', self.agora),
                                     ('caio', '192.168.1.9', self.agora), ('davi', '192.168.1.1', self.agora), ('eva', 'lixo', self.agora), ('fabi', '192.168.1.13', self.agora - 11 * 3600),
                                     ('gil', '192.168.1.14', float('nan'))), 1)
        self.assertEqual(self.quem(), {'192.168.1.10': 'ana'})

    def test_o_mais_novo_vence_e_o_atrasado_nao_volta(self):
        self.anotar(('ana', '192.168.1.10', self.agora - 60), ('bia', '192.168.1.10', self.agora - 30))
        self.anotar(('ana', '192.168.1.10', self.agora - 50))
        self.assertEqual(self.quem(), {'192.168.1.10': 'bia'})
        self.anotar(('ana', '192.168.1.10', self.agora, 'saiu'))  # quem saiu não é quem está lá
        self.assertEqual(self.quem(), {'192.168.1.10': 'bia'})
        self.anotar(('bia', '192.168.1.10', self.agora, 'saiu'))
        self.assertEqual(self.quem(), {})

    def test_outro_aparelho_no_mesmo_endereco_perde_o_nome(self):
        self.anotar(('ana', '192.168.1.10', self.agora))
        self.assertEqual(self.quem({'192.168.1.10': 'aa:aa:aa:aa:aa:aa'}), {'192.168.1.10': 'ana'})
        self.assertEqual(self.quem({'192.168.1.10': 'bb:bb:bb:bb:bb:bb'}), {})
        self.assertEqual(self.quem({'192.168.1.10': 'aa:aa:aa:aa:aa:aa'}), {})

    def test_par_recebe_o_login_e_a_saida(self):
        outro = banco.abrir(':memory:')
        with mock.patch.object(resposta, 'pfctl', return_value=mock.Mock(returncode=0)):
            self.anotar(('ana', '192.168.1.10', self.agora - 20))
            ha.juntar(outro, self.cfg, json.loads(json.dumps(ha.estado(self.db))))
            self.assertEqual(presenca.atuais(outro, self.cfg, {}), {'192.168.1.10': 'ana'})
            self.anotar(('ana', '192.168.1.10', self.agora, 'saiu'))
            ha.juntar(self.db, self.cfg, ha.estado(outro))
            self.assertEqual(self.quem(), {})
            ha.juntar(outro, self.cfg, ha.estado(self.db))
            self.assertEqual(presenca.atuais(outro, self.cfg, {}), {})
            ha.juntar(outro, self.cfg, [{'presenca': 'lixo'}, {'presenca': [1, {'ip': 'x', 'quando': self.agora}, {'ip': '8.8.8.8', 'usuario': 'z', 'quando': self.agora}]}])
            self.assertEqual(presenca.atuais(outro, self.cfg, {}), {})

    def test_grupo_do_ad_vale_na_regra(self):
        self.cfg.sessoes, self.cfg.grupos = {'ana': {'192.168.1.10'}, 'bia': {'192.168.1.11'}}, {'financeiro': ['ana']}
        self.assertEqual(self.cfg.enderecos_de(['Financeiro']), {'192.168.1.10'})
        self.assertEqual(self.cfg.enderecos_de(['financeiro', 'bia']), {'192.168.1.10', '192.168.1.11'})

    def test_grupos_sao_lidos_de_tempos_em_tempos_e_sobrevivem_a_falha(self):
        cfg = config(LOGIN.replace('<validade>', '<diretorio>AD</diretorio><validade>') + '<aplicativos><politica><usuarios>Financeiro,local</usuarios></politica></aplicativos>')
        with mock.patch.object(presenca, 'ler_grupos', return_value={'financeiro': ['ana']}) as ler:
            presenca.atualizar_grupos(self.db, cfg)
            presenca.atualizar_grupos(self.db, cfg)
            ler.assert_called_once_with(cfg, ['financeiro'])
        antes = banco.ler_estado(self.db, 'grupos_ad')
        banco.guardar_estado(self.db, 'grupos_ad', {**antes, 'quando': 0})
        with mock.patch.object(presenca, 'ler_grupos', side_effect=ValueError('fora do ar')):
            self.assertEqual(presenca.atualizar_grupos(self.db, cfg), 'fora do ar')
        self.assertEqual(banco.ler_estado(self.db, 'grupos_ad')['grupos'], {'financeiro': ['ana']})


def contabilidade(situacao, atributos, segredo=b'segredo-forte', numero=7):
    corpo = struct.pack('!BBI', 40, 6, situacao) + b''.join(bytes([t, len(v) + 2]) + v for t, v in atributos)
    cab = struct.pack('!BBH', 4, numero, 20 + len(corpo))
    return cab + hashlib.md5(cab + bytes(16) + corpo + segredo).digest() + corpo


class RadiusTeste(unittest.TestCase):
    ANA = [(1, b'EMPRESA\\ana'), (8, bytes([192, 168, 1, 30]))]

    def test_le_entrada_saida_e_aparelho_sem_endereco(self):
        e, r = presenca.ler_contabilidade(contabilidade(1, self.ANA), 'segredo-forte')
        self.assertEqual((e['usuario'], e['ip'], e['tipo'], r[0], r[1], len(r)), ('EMPRESA\\ana', '192.168.1.30', 'entrou', 5, 7, 20))
        self.assertEqual(presenca.ler_contabilidade(contabilidade(2, self.ANA), 'segredo-forte')[0]['tipo'], 'saiu')
        e, _ = presenca.ler_contabilidade(contabilidade(3, [(1, b'ana'), (31, b'AA-BB-CC-00-11-22')]), 'segredo-forte', {'192.168.1.31': 'aa:bb:cc:00:11:22'})
        self.assertEqual(e['ip'], '192.168.1.31')
        self.assertIsNone(presenca.ler_contabilidade(contabilidade(7, []), 'segredo-forte')[0])

    def test_recusa_sem_o_segredo_certo_e_pacote_quebrado(self):
        bom = contabilidade(1, self.ANA)
        for ruim in (contabilidade(1, self.ANA, b'outro'), bom[:-1] + b'x', bom[:30], b'', b'\x01' + bom[1:]):
            with self.assertRaises(ValueError):
                presenca.ler_contabilidade(ruim, 'segredo-forte')
        with self.assertRaises(ValueError):
            presenca.ler_contabilidade(contabilidade(1, self.ANA, b''), '')

    def test_servico_responde_a_quem_esta_na_lista(self):
        db, cfg, r = banco.abrir(':memory:'), config(LOGIN), presenca.Radius(0)
        self.addCleanup(r.fechar)
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as c:
            c.settimeout(2)
            c.sendto(contabilidade(1, self.ANA), ('127.0.0.1', r.s.getsockname()[1]))
            self.assertIsNone(r.atender(db, cfg, {}, set(), 0.3))
            self.assertEqual(c.recv(100)[0], 5)
            self.assertEqual(presenca.atuais(db, cfg, {}), {'192.168.1.30': 'ana'})
            c.sendto(contabilidade(1, self.ANA, b'errado'), ('127.0.0.1', r.s.getsockname()[1]))
            self.assertIn('segredo', r.atender(db, cfg, {}, set(), 0.3))
            cfg.login_radius_clientes = ['10.0.0.1/32']
            c.sendto(contabilidade(2, self.ANA), ('127.0.0.1', r.s.getsockname()[1]))
            r.atender(db, cfg, {}, set(), 0.3)
            self.assertEqual(presenca.atuais(db, cfg, {}), {'192.168.1.30': 'ana'})


FORM = 'application/x-www-form-urlencoded'


class Senha(unittest.TestCase):
    def setUp(self):
        self.cfg, self.v = config(SENHA % 'bloquear'), senha.Vigia()

    def ver(self, corpo, site='https://login-empresa.example.net/entrar', tipo=FORM, cliente='192.168.1.10', agora=None):
        return self.v.examinar(self.cfg, site, tipo, corpo if isinstance(corpo, bytes) else corpo.encode(), cliente, agora)

    def test_percebe_em_formulario_json_e_multipart(self):
        self.assertEqual(self.ver('email=Ana%40empresa.com.br&senha=abc12345'), 'ana@empresa.com.br')
        self.assertEqual(self.ver(json.dumps({'u': {'login': 'ana@filial.empresa.com.br'}, 'passwd': 'abc12345'}), tipo='application/json'), 'ana@filial.empresa.com.br')
        self.assertEqual(self.ver('user=EMPRESA%5Cana&password=abc12345'), 'empresa\\ana')
        partes = ''.join('--x\r\nContent-Disposition: form-data; name="%s"\r\n\r\n%s\r\n' % p for p in (('login', 'ana@empresa.com.br'), ('pwd', 'abc12345'))) + '--x--\r\n'
        self.assertEqual(self.ver(partes, tipo='multipart/form-data; boundary=x'), 'ana@empresa.com.br')
        self.assertEqual(self.ver('', 'https://falso.example.net/?email=ana@empresa.com.br&senha=abc12345'), 'ana@empresa.com.br')

    def test_junta_a_tela_do_email_com_a_da_senha(self):
        self.assertIsNone(self.ver('loginfmt=ana@empresa.com.br', agora=1000))
        self.assertIsNone(self.ver('passwd=abc12345', cliente='192.168.1.11', agora=1010))
        self.assertIsNone(self.ver('passwd=abc12345', 'https://outro.example.net/', agora=1010))
        self.assertEqual(self.ver('passwd=abc12345', agora=1010), 'ana@empresa.com.br')
        self.assertIsNone(self.ver('email=ana@gmail.com&passwd=abc12345', agora=1020))
        self.assertIsNone(self.ver('passwd=abc12345', agora=5000))

    def test_deixa_passar_o_que_nao_e_fuga(self):
        for site in ('https://login.microsoftonline.com/x', 'https://mail.empresa.com.br/', 'https://empresa.com.br/', 'http://intranet/'):
            self.assertIsNone(self.ver('email=ana@empresa.com.br&senha=abc12345', site))
        for corpo in ('email=ana@gmail.com&senha=abc12345', 'email=ana@empresa.com.br&assunto=oi', 'email=ana@empresa.com.br&senha=', 'email=ana@empresa.com.br&remember_password=true',
                      'email=ana@empresa.com.br&passenger=Ana+Silva', 'email=ana@naoempresa.com.br&senha=abc12345', 'texto=fale+com+ana@empresa.com.br&senha=abc12345', '{"a":', '{' * 5000):
            self.assertIsNone(senha.Vigia().examinar(self.cfg, 'https://x.example.net/', FORM, corpo.encode(), 'c'), corpo[:60])
        # imitação do nome da empresa não passa por ela
        self.assertIsNotNone(self.ver('email=ana@empresa.com.br&senha=abc12345', 'https://empresa.com.br.example.net/'))


class SenhaNoProxy(unittest.TestCase):
    def setUp(self):
        self.pasta = tempfile.TemporaryDirectory()
        self.addCleanup(self.pasta.cleanup)
        p = mock.patch.object(panthera_icap, 'ENTRADA', self.pasta.name + '/e')
        p.start()
        self.addCleanup(p.stop)
        panthera_icap.Conversa.cfg, panthera_icap.Conversa.vigia = config(SENHA % 'bloquear'), senha.Vigia()
        self.s = panthera_icap.Servidor(('127.0.0.1', 0), panthera_icap.Conversa)
        threading.Thread(target=self.s.serve_forever, daemon=True).start()
        self.addCleanup(self.s.server_close)
        self.addCleanup(self.s.shutdown)

    def pedir(self, corpo, url='https://falso.example.net/entrar', previa=True, allow=True, cab=''):
        pedido = ('POST %s HTTP/1.1\r\nHost: falso\r\nContent-Type: %s\r\n%s\r\n' % (url, FORM, cab)).encode()
        with socket.create_connection(self.s.server_address, timeout=10) as s:
            f = s.makefile('rb')
            s.sendall(('REQMOD icap://x/pedido ICAP/1.0\r\nHost: x\r\nX-Client-IP: 192.168.1.10\r\n%s%sEncapsulated: req-hdr=0, req-body=%d\r\n\r\n' % (
                'Allow: 204\r\n' if allow else '', 'Preview: 4096\r\n' if previa else '', len(pedido))).encode() + pedido)
            pedaco = lambda d: b'%x\r\n' % len(d) + d + b'\r\n'  # noqa: E731
            if previa:
                s.sendall(pedaco(corpo[:4096]) + (b'0; ieof\r\n\r\n' if len(corpo) <= 4096 else b'0\r\n\r\n'))
                if len(corpo) > 4096:
                    linha = f.readline()
                    if b' 100 ' not in linha:
                        return linha, b''
                    f.readline()
                    s.sendall(b''.join(pedaco(corpo[i:i + 65536]) for i in range(4096, len(corpo), 65536)) + b'0\r\n\r\n')
            else:
                s.sendall(b''.join(pedaco(corpo[i:i + 65536]) for i in range(0, len(corpo), 65536)) + b'0\r\n\r\n')
            s.shutdown(socket.SHUT_WR)
            return f.readline(), f.read()

    def registros(self):
        e = panthera_icap.ENTRADA
        return [json.load(open(os.path.join(e, n), encoding='utf-8')) for n in sorted(os.listdir(e))] if os.path.isdir(e) else []

    def test_barra_e_nao_guarda_a_senha(self):
        linha, resto = self.pedir(b'email=ana@empresa.com.br&senha=Segredo123')
        self.assertIn(b' 200 ', linha)
        self.assertIn(b'res-hdr=0', resto)
        self.assertIn('não foi enviada'.encode(), resto)
        r = self.registros()
        self.assertEqual((r[0]['classe'], r[0]['conta'], r[0]['site'], r[0]['cliente'], r[0]['barrado']), ('senha', 'ana@empresa.com.br', 'falso.example.net', '192.168.1.10', True))
        self.assertNotIn('Segredo123', json.dumps(r))

    def test_so_avisa_quando_e_para_avisar(self):
        panthera_icap.Conversa.cfg = config(SENHA % 'avisar')
        self.assertIn(b' 204 ', self.pedir(b'email=ana@empresa.com.br&senha=Segredo123')[0])
        self.assertFalse(self.registros()[0]['barrado'])

    def test_o_resto_passa_inteiro(self):
        self.assertIn(b' 204 ', self.pedir(b'busca=gato')[0])
        self.assertIn(b' 204 ', self.pedir(b'a=' + b'x' * 20000)[0])
        self.assertIn(b' 204 ', self.pedir(b'a=' + b'x' * 20000, cab='Content-Length: 9000000\r\n')[0])
        grande = b'a=' + os.urandom(1_400_000)
        linha, resto = self.pedir(grande, allow=False)
        cab, _, corpo = resto.partition(b'\r\n\r\n')
        self.assertIn(b'req-hdr=0', cab)
        corpo, inteiro = corpo.partition(b'\r\n\r\n')[2], b''
        while corpo:
            n, _, corpo = corpo.partition(b'\r\n')
            n = int(n, 16)
            inteiro, corpo = inteiro + corpo[:n], corpo[n + 2:]
        self.assertEqual(inteiro, grande)
        linha, resto = self.pedir(b'busca=gato', previa=False, allow=False)
        self.assertIn(b'busca=gato', resto)

    def test_motor_abre_incidente(self):
        self.pedir(b'email=ana@empresa.com.br&senha=Segredo123')
        s = pantherad.Servico.__new__(pantherad.Servico)
        s.resultados, s.na_cape, s.sinal = pantherad.Queue(), set(), mock.Mock()
        with mock.patch.object(pantherad, 'ENTRADA', panthera_icap.ENTRADA):
            s.receber_da_limpeza()
        s.colher()
        d = s.sinal.call_args[0][0]
        self.assertEqual((d['detector'], d['ip'], d['alvo']), ('senha_fora', '192.168.1.10', 'falso.example.net'))
        self.assertEqual(os.listdir(panthera_icap.ENTRADA), [])


def email(*anexos, assinado=False):
    linhas = ['From: a@fora.example', 'To: b@empresa.com.br', 'Subject: =?utf-8?q?Or=C3=A7amento?=', 'DKIM-Signature: v=1; a=rsa-sha256;\r\n b=abc', 'MIME-Version: 1.0',
              'Content-Type: multipart/%s; boundary="b1"' % ('signed; protocol="application/pkcs7-signature"' if assinado else 'mixed'), '', '--b1', 'Content-Type: text/plain; charset=utf-8', 'Content-Transfer-Encoding: 8bit', '', 'Olá, segue.', '']
    for nome, tipo, dados in anexos:
        linhas += ['--b1', 'Content-Type: %s; name="%s"' % (tipo, nome), 'Content-Disposition: attachment; filename="%s"' % nome, 'Content-Transfer-Encoding: base64', '', base64.encodebytes(dados).decode().replace('\n', '\r\n')]
    return '\r\n'.join(linhas + ['--b1--', '']).encode()


PROGRAMA = b'MZ' + bytes(62) + b'programa'
MACRO = office({'word/document.xml': '<w:document>Texto que fica</w:document>', 'word/vbaProject.bin': 'AutoOpen Shell'})


class Correio(unittest.TestCase):
    def setUp(self):
        self.cfg = config('<limpeza><ligado>1</ligado><email>1</email></limpeza>')

    def partes(self, bruto):
        return [p for p in message_from_bytes(bruto, policy=policy.default).walk() if p.get_content_disposition() == 'attachment']

    def test_limpa_so_o_anexo_perigoso(self):
        limpo = pdf(False)
        novo, registros, avisos = correio.limpar(self.cfg, email(('conta.pdf', 'application/pdf', pdf(True)), ('ok.pdf', 'application/pdf', limpo), ('nota.docm', 'application/vnd.ms-word', MACRO), ('foto.bin', 'application/octet-stream', b'1234')))
        p = self.partes(novo)
        self.assertEqual([x.get_filename() for x in p], ['conta.pdf', 'ok.pdf', 'nota.docm', 'foto.bin'])
        self.assertNotIn(b'/J#61vaScript', p[0].get_payload(decode=True))
        self.assertIn(b'Texto que fica', p[0].get_payload(decode=True))
        self.assertEqual(p[1].get_payload(decode=True), limpo)
        self.assertNotIn(b'vbaProject.bin', p[2].get_payload(decode=True))
        self.assertIn('Olá, segue.'.encode(), novo)
        self.assertEqual([r['veredito'] for r in registros], ['desarmado', 'limpo', 'desarmado', 'limpo'])
        self.assertEqual(len(avisos), 2)

    def test_nada_a_limpar_nao_muda_nada(self):
        self.assertIsNone(correio.limpar(self.cfg, email(('ok.pdf', 'application/pdf', pdf(False))))[0])
        self.assertIsNone(correio.limpar(self.cfg, b'Subject: x\r\n\r\noi')[0])

    def test_assinada_nao_e_alterada_mas_ameaca_sai(self):
        self.assertIsNone(correio.limpar(self.cfg, email(('conta.pdf', 'application/pdf', pdf(True)), assinado=True))[0])
        self.cfg.malware, guardados = True, []
        with mock.patch.object(correio.malware, 'julgar', side_effect=lambda c, d, n: ('malicioso', 'ClamAV: Eicar') if d == PROGRAMA else ('limpo', '')):
            novo, registros, _ = correio.limpar(self.cfg, email(('x.exe', 'application/octet-stream', PROGRAMA)), '203.0.113.5', lambda *a: guardados.append(a))
        self.assertNotIn(base64.b64encode(PROGRAMA)[:20], novo)
        self.assertIn('foi retirado pelo firewall', message_from_bytes(novo, policy=policy.default).get_payload()[1].get_content())
        self.assertEqual((registros[0]['veredito'], guardados[0][1]), ('malicioso', PROGRAMA))


class Postfix:
    """O lado do Postfix no protocolo milter."""
    def __init__(self, endereco):
        self.s = socket.create_connection(endereco, timeout=10)
        self.f = self.s.makefile('rb')

    def mandar(self, c, d=b''):
        self.s.sendall(struct.pack('!I', len(d) + 1) + c + d)

    def ler(self):
        n = struct.unpack('!I', self.f.read(4))[0]
        d = self.f.read(n)
        return d[:1], d[1:]

    def entregar(self, bruto, cliente='203.0.113.5'):
        self.mandar(b'O', struct.pack('!III', 6, 0x1ff, 0x1fffff))
        self.ler()
        self.mandar(b'D', b'Cj\0mx\0')
        self.mandar(b'C', b'mx.fora.example\x004' + struct.pack('!H', 25) + cliente.encode() + b'\0')
        if self.ler()[0] == b'a':
            return None
        topo, _, corpo = bruto.partition(b'\r\n\r\n')
        for l in topo.replace(b'\r\n ', b'\n ').split(b'\r\n'):
            n, _, v = l.partition(b':')
            self.mandar(b'L', n + b'\0' + v.strip(b' ') + b'\0')
            assert self.ler()[0] == b'c'
        for i in range(0, len(corpo), 65535):
            self.mandar(b'B', corpo[i:i + 65535])
            assert self.ler()[0] == b'c'
        self.mandar(b'E')
        respostas = []
        while not respostas or respostas[-1][0] != b'a':
            respostas.append(self.ler())
        return respostas


class MilterTeste(unittest.TestCase):
    def setUp(self):
        self.vistos = []
        self.enterContext(mock.patch.multiple(correio.Milter, cfg=config('<limpeza><ligado>1</ligado><email>1</email></limpeza>'), avisar=staticmethod(self.vistos.append)))
        self.s = panthera_icap.Servidor(('127.0.0.1', 0), correio.Milter)
        threading.Thread(target=self.s.serve_forever, daemon=True).start()
        self.addCleanup(self.s.server_close)
        self.addCleanup(self.s.shutdown)

    def test_duas_mensagens_na_mesma_conexao(self):
        p = Postfix(self.s.server_address)
        self.addCleanup(p.s.close)
        r = p.entregar(email(('grande.bin', 'application/octet-stream', os.urandom(200_000)), ('conta.pdf', 'application/pdf', pdf(True))))
        corpo = b''.join(d for c, d in r if c == b'b')
        self.assertNotIn(base64.b64encode(pdf(True))[:60], corpo)
        self.assertTrue(corpo.startswith(b'--b1') and corpo.rstrip().endswith(b'--b1--'))
        self.assertIn(b'X-Panthera\0conta.pdf limpo\0', [d for c, d in r if c == b'h'])
        self.assertFalse([d for c, d in r if c == b'm'])  # os cabeçalhos da mensagem ficam como vieram
        p.mandar(b'A')
        self.assertEqual(p.entregar(email(('ok.pdf', 'application/pdf', pdf(False)))), [(b'a', b'')])
        self.assertEqual(self.vistos[1]['cliente'], '203.0.113.5')

    def test_anexo_que_e_a_mensagem_inteira(self):
        bruto = b'Subject: x\r\nContent-Type: application/pdf;\r\n name="a.pdf"\r\nContent-Transfer-Encoding: 7bit\r\n\r\n' + pdf(True).replace(b'\n', b'\r\n')
        p = Postfix(self.s.server_address)
        self.addCleanup(p.s.close)
        r = p.entregar(bruto)
        self.assertIn((b'm', struct.pack('!I', 1) + b'Content-Transfer-Encoding\0base64\0'), r)
        self.assertNotIn(b'/J#61vaScript', base64.b64decode(b''.join(d for c, d in r if c == b'b')))

    def test_de_dentro_segue_sem_exame(self):
        p = Postfix(self.s.server_address)
        self.addCleanup(p.s.close)
        self.assertIsNone(p.entregar(email(), '192.168.1.20'))

    def test_falha_nao_para_o_correio(self):
        p = Postfix(self.s.server_address)
        self.addCleanup(p.s.close)
        with mock.patch.object(correio, 'limpar', side_effect=RuntimeError('x')):
            self.assertEqual(p.entregar(email()), [(b'a', b'')])


class CopiaDaConfiguracao(unittest.TestCase):
    A, B = 'a' * 8 + '-0000-0000-0000-' + '0' * 12, 'b' * 8 + '-0000-0000-0000-' + '0' * 12

    def enviar(self, responder, limite=5):
        pasta = tempfile.TemporaryDirectory()
        self.addCleanup(pasta.cleanup)
        db = banco.abrir(pasta.name + '/b.sqlite')
        self.addCleanup(db.close)
        cfg = mock.Mock(frota=[{'uuid': self.A, 'nome': 'filial'}, {'uuid': self.B, 'nome': 'loja'}])
        with mock.patch.object(frota, '_daqui', return_value={'dados': 'x'}), mock.patch.object(frota, 'pedir', side_effect=responder) as p:
            frota.enviar_config(db, cfg, [self.A], 'rules', 0.01, limite)
        return banco.ler_estado(db, 'config_envio')['firewalls'], [c[0][1].split('/')[2] for c in p.call_args_list]

    def test_so_confirma_depois_de_aplicado(self):
        fases = iter(['aplicando', frota.Falha('fora'), 'aguardando', 'aguardando', 'pronto'])

        def responder(f, caminho, dados=None, espera=0):
            if '/situacao/' in caminho:
                x = next(fases)
                if isinstance(x, Exception):
                    raise x
                return {'ok': True, 'fase': x}
            return {'ok': True, 'id': '1' * 32}
        r, chamadas = self.enviar(responder)
        self.assertTrue(r[self.A]['ok'])
        self.assertNotIn(self.B, r)
        self.assertEqual(chamadas, ['aplicar', 'situacao', 'situacao', 'situacao', 'confirmar', 'situacao', 'situacao'])

    def test_acesso_cortado_e_recusa_sao_contados(self):
        r, _ = self.enviar(lambda f, c, *a: {'ok': True, 'fase': 'desfeito', 'id': '1' * 32})
        self.assertIn('voltou ao que era', r[self.A]['mensagem'])
        r, _ = self.enviar(lambda f, c, *a: {'ok': False, 'mensagem': 'A interface opt9 não existe aqui.'})
        self.assertIn('opt9', r[self.A]['mensagem'])
        r, _ = self.enviar(mock.Mock(side_effect=frota.Falha('A chave de API foi recusada ou não tem permissão.')))
        self.assertIn('receber configuração', r[self.A]['mensagem'])


if __name__ == '__main__':
    unittest.main()
