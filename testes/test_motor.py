"""Testes do motor com eventos no formato do Suricata. Rodam em qualquer sistema: python3 -m unittest discover testes"""
import io
import json
import os
import random
import sys
import time
import unittest
import xml.etree.ElementTree as ET
import zipfile
from datetime import datetime, timezone
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), '../plugins/security/panthera/src/opnsense/scripts/panthera'))
import pantheractl  # noqa: E402
from lib import banco, correlacao, ensaio, identidade, inteligencia, malware, postura, regras, relatorio, resposta, util  # noqa: E402
from lib.config import Config  # noqa: E402
from lib.detectores import CATALOGO, Detectores  # noqa: E402

REDES = ['192.168.1.0/24', '10.0.0.0/8']
T0 = 1_800_000_000
PC, SERVIDOR, FORA = '192.168.1.10', '192.168.1.200', '203.0.113.7'


def quando(t):
    return datetime.fromtimestamp(t, timezone.utc).strftime('%Y-%m-%dT%H:%M:%S.%f+0000')


def fluxo(t, destino, porta=443, origem=PC, ida=1500, volta=6000, pacotes=10, proto='TCP'):
    return {'timestamp': quando(t + 1), 'event_type': 'flow', 'src_ip': origem, 'dest_ip': destino, 'dest_port': porta, 'proto': proto,
            'flow': {'start': quando(t), 'bytes_toserver': ida, 'bytes_toclient': volta, 'pkts_toclient': pacotes}}


def dns(t, nome, rcode='NOERROR', origem=PC, resposta=True):
    if resposta:
        return {'timestamp': quando(t), 'event_type': 'dns', 'src_ip': '192.168.1.1', 'src_port': 53, 'dest_ip': origem, 'dest_port': 5000,
                'dns': {'type': 'response', 'rcode': rcode, 'queries': [{'rrname': nome}], 'answers': []}}
    return {'timestamp': quando(t), 'event_type': 'dns', 'src_ip': origem, 'src_port': 5000, 'dest_ip': '192.168.1.1', 'dest_port': 53,
            'dns': {'type': 'request', 'queries': [{'rrname': nome}]}}


def novo(**k):
    return Detectores(REDES, proprios=['192.168.1.1'], **k)


def rodar(d, eventos):
    return [s for e in eventos for s in d.processar(e)]


def tipos(sinais):
    return [s['detector'] for s in sinais]


class Utilidades(unittest.TestCase):
    def test_documentos(self):
        self.assertTrue(util.cpf_valido('529.982.247-25'))
        self.assertFalse(util.cpf_valido('529.982.247-26'))
        self.assertFalse(util.cpf_valido('111.111.111-11'))
        self.assertTrue(util.cnpj_valido('11.222.333/0001-81'))
        self.assertFalse(util.cnpj_valido('11.222.333/0001-82'))
        self.assertTrue(util.cnpj_valido('12.ABC.345/01DE-35'))
        self.assertTrue(util.cartao_valido('4111 1111 1111 1111'))
        self.assertFalse(util.cartao_valido('4111 1111 1111 1112'))

    def test_dado_pessoal_nunca_aparece_inteiro(self):
        achados = util.dados_pessoais('cpf=529.982.247-25&x=52998224725&pedido=12345678901')
        self.assertEqual(achados, {'cpf': {'quantidade': 1, 'amostra': '*********25'}})
        self.assertNotIn('529', json.dumps(achados))

    def test_dominio_registrado(self):
        self.assertEqual(util.dominio_registrado('www.exemplo.com.br'), 'exemplo.com.br')
        self.assertEqual(util.dominio_registrado('a.b.exemplo.com'), 'exemplo.com')

    def test_nome_gerado(self):
        for n in ('xkqzvbnwrtplm.com', 'q8f7x2k9d1z5.net', 'wvtrqpsdfgkjh.biz'):
            self.assertTrue(util.parece_gerado(n), n)
        for n in ('google.com', 'mercadolivre.com.br', 'bancodobrasil.com.br', 'stackoverflow.com', 'githubusercontent.com',
                  'magazineluiza.com.br', 'receita.fazenda.gov.br', 'wikipedia.org', 'instagram.com', 'transparencia.gov.br'):
            self.assertFalse(util.parece_gerado(n), n)


class Deteccao(unittest.TestCase):
    def setUp(self):
        random.seed(7)

    def test_beacon(self):
        s = rodar(novo(), [fluxo(T0 + i * 60 + random.uniform(-2, 2), FORA, ida=512) for i in range(20)])
        self.assertEqual(tipos(s), ['beacon'])
        self.assertAlmostEqual(s[0]['detalhe']['intervalo'], 60, delta=3)

    def test_navegacao_nao_e_beacon(self):
        t, ev = T0, []
        for _ in range(300):
            t += random.expovariate(1 / 40)
            ev.append(fluxo(t, FORA, ida=random.randint(400, 9000)))
        self.assertEqual(rodar(novo(), ev), [])

    def test_beacon_depois_de_uso_normal(self):
        t, ev = T0, []
        for _ in range(30):
            t += random.expovariate(1 / 40)
            ev.append(fluxo(t, FORA, ida=random.randint(400, 9000)))
        ev += [fluxo(t + 40 + i * 25, FORA, ida=331) for i in range(16)]
        self.assertEqual(tipos(rodar(novo(), ev)), ['beacon'])

    def test_varredura_de_portas(self):
        self.assertEqual(tipos(rodar(novo(), [fluxo(T0 + i * .1, SERVIDOR, porta=1 + i, volta=60, pacotes=1) for i in range(100)])), ['varredura_portas'])

    def test_varredura_da_rede(self):
        self.assertEqual(tipos(rodar(novo(), [fluxo(T0 + i * .1, '192.168.1.%d' % (i + 20), porta=8080, volta=0, pacotes=0) for i in range(60)])), ['varredura_rede'])

    def test_muitos_sites_nao_e_varredura(self):
        self.assertEqual(rodar(novo(), [fluxo(T0 + i * .2, '203.0.113.%d' % (i % 250)) for i in range(400)]), [])

    def test_forca_bruta(self):
        self.assertIn('forca_bruta', tipos(rodar(novo(), [fluxo(T0 + i * 2, SERVIDOR, porta=22) for i in range(30)])))

    def test_movimento_lateral(self):
        ev = [fluxo(T0 + i * 30, '10.1.1.%d' % i, porta=3389) for i in range(1, 6)]
        self.assertEqual(tipos(rodar(novo(), ev)), ['lateral'])
        self.assertEqual(rodar(novo(conhecido=lambda t, ip, v: False), ev), [])

    def test_exfiltracao_compara_com_o_normal(self):
        ev = [fluxo(T0 + i, FORA, ida=20_000_000, volta=1000) for i in range(10)]
        self.assertEqual(tipos(rodar(novo(saida_normal=lambda ip: 5_000_000), ev)), ['exfiltracao'])
        self.assertEqual(rodar(novo(saida_normal=lambda ip: 100_000_000), ev), [])

    def test_download_grande_nao_e_exfiltracao(self):
        self.assertEqual(rodar(novo(), [fluxo(T0, FORA, ida=60_000_000, volta=9_000_000_000)]), [])

    def test_dga(self):
        letras = 'bcdfghjklmnpqrstvwxz0123456789'
        ev = [dns(T0 + i, ''.join(random.choice(letras) for _ in range(16)) + '.com', 'NXDOMAIN') for i in range(20)]
        self.assertEqual(tipos(rodar(novo(), ev)), ['dga'])

    def test_erro_de_digitacao_nao_e_dga(self):
        self.assertEqual(rodar(novo(), [dns(T0 + i, 'intranet%d.empresa.com.br' % i, 'NXDOMAIN') for i in range(50)]), [])

    def test_tunel_dns(self):
        ev = [dns(T0 + i * .5, '%040x.tunel.exemplo.net' % random.getrandbits(160), resposta=False) for i in range(90)]
        self.assertEqual(tipos(rodar(novo(), ev)), ['tunel_dns'])

    def test_indicadores(self):
        ind = inteligencia.Indicadores([('ip', '203.0.113.0/24', 'Teste'), ('ip', '198.51.100.9', 'Teste'), ('dominio', 'mau.example.net', 'Teste')])
        self.assertEqual(ind.get(('ip', '203.0.113.200')), 'Teste')
        self.assertIsNone(ind.get(('ip', '203.0.114.1')))
        self.assertEqual(tipos(rodar(novo(indicadores=ind), [fluxo(T0, FORA), dns(T0, 'mau.example.net', resposta=False)])), ['indicador', 'indicador'])

    def test_dlp_confere_o_digito(self):
        def alerta(corpo):
            return {'timestamp': quando(T0), 'event_type': 'alert', 'src_ip': PC, 'dest_ip': FORA, 'alert': {'signature_id': 9100000, 'signature': 'x'},
                    'http': {'hostname': 'site.example', 'http_request_body_printable': corpo}}
        self.assertEqual(tipos(rodar(novo(), [alerta('cpf=529.982.247-25')])), ['dlp'])
        self.assertEqual(rodar(novo(), [alerta('pedido=529.982.247-26')]), [])

    def test_executavel_disfarcado(self):
        ev = {'timestamp': quando(T0), 'event_type': 'fileinfo', 'src_ip': FORA, 'dest_ip': PC, 'fileinfo': {'filename': '/foto.jpg', 'magic': 'PE32 executable (GUI)'}}
        self.assertEqual(tipos(rodar(novo(), [ev])), ['executavel_disfarcado'])

    def test_evento_estranho_nao_derruba(self):
        d = novo()
        for ev in ({}, {'timestamp': 'x', 'event_type': 'flow'}, {'timestamp': quando(T0), 'event_type': 'flow', 'src_ip': 'lixo', 'dest_ip': 'lixo'},
                   {'timestamp': quando(T0), 'event_type': 'tls', 'src_ip': PC, 'dest_ip': FORA, 'tls': {}}, {'timestamp': quando(T0), 'event_type': 'dns', 'src_ip': PC, 'dest_ip': FORA, 'dns': {}}):
            self.assertEqual(rodar(d, [ev]), [])

    def test_memoria_limitada(self):
        d = novo()
        rodar(d, [fluxo(T0 + i / 100, '100.%d.%d.%d' % (i >> 16 & 63 | 128, i >> 8 & 255, i & 255)) for i in range(40000)])
        self.assertLessEqual(len(d.batidas), 30000)


class Correlacao(unittest.TestCase):
    def setUp(self):
        self.db = banco.abrir(':memory:')

    def sinal(self, detector, alvo='x', peso=0.5):
        return {'detector': detector, 'ip': PC, 'alvo': alvo, 'peso': peso, 'titulo': detector + alvo, 'detalhe': {}}

    def test_cadeia_vale_mais_que_repeticao(self):
        for i in range(50):
            igual = correlacao.registrar(self.db, self.sinal('ips', 'alvo%d' % i, 0.3), T0)
        self.assertLess(igual['risco'], 35)
        for d in ('varredura_rede', 'beacon', 'lateral'):
            inc = correlacao.registrar(self.db, self.sinal(d), T0)
        self.assertGreater(inc['risco'], 85)
        self.assertEqual(inc['id'], igual['id'])

    def test_risco_cai_com_o_tempo(self):
        inc = correlacao.registrar(self.db, self.sinal('beacon'), T0)
        correlacao.envelhecer(self.db, T0 + 48 * 3600)
        self.assertLess(self.db.execute('SELECT risco FROM incidente').fetchone()[0], inc['risco'] / 3)

    def test_silencio(self):
        self.db.execute("INSERT INTO silencio (detector, ip, alvo, quando) VALUES ('beacon', '', 'bom', 0)")
        self.assertIsNone(correlacao.registrar(self.db, self.sinal('beacon', 'bom'), T0))
        self.assertIsNotNone(correlacao.registrar(self.db, self.sinal('beacon', 'outro'), T0))

    def test_todo_detector_tem_orientacao(self):
        for nome, (fase, _, titulo, fazer) in CATALOGO.items():
            self.assertIn(fase, correlacao.NOME_FASE, nome)
            self.assertTrue(titulo and fazer)


class Dominios(unittest.TestCase):
    XML = ('<opnsense><interfaces><opt1><ipaddr>10.20.0.1</ipaddr><subnet>24</subnet></opt1><opt2><ipaddr>dhcp</ipaddr></opt2></interfaces><OPNsense><Panthera><dominios>'
           '<dominio uuid="a"><ligado>1</ligado><nome>Visitas</nome><interfaces>opt1</interfaces></dominio><dominio uuid="b"><ligado>1</ligado><nome>DHCP</nome><interfaces>opt2</interfaces></dominio>'
           '<dominio uuid="c"><ligado>0</ligado><nome>Off</nome><interfaces>opt1</interfaces></dominio></dominios></Panthera></OPNsense></opnsense>')

    def test_regra_nunca_vaza_para_outra_rede(self):
        c = Config(ET.fromstring(self.XML))
        p = {'ligada': '1', 'aplicativos': 'tiktok', 'acao': 'bloquear'}
        self.assertEqual(c.redes_da_politica({**p, 'dominio': 'a'}), ['10.20.0.0/24'])
        self.assertEqual(c.redes_da_politica({**p, 'dominio': 'a', 'origens': '10.20.0.8/32,10.99.0.0/24'}), ['10.20.0.8/32'])
        for sem_rede in ({'dominio': 'b'}, {'dominio': 'c'}, {'dominio': 'apagado'}, {'dominio': 'a', 'origens': '10.99.0.0/24'}):
            self.assertEqual(regras.de_aplicativos([{**p, **sem_rede}], c.redes_da_politica), [], sem_rede)
        self.assertEqual((c.dominio_de('10.20.0.7'), c.dominio_de(PC), c.dominio_de('fe80::1')), ('Visitas', '', ''))


def config(extra=''):
    return Config(ET.fromstring('<opnsense><system><webgui><protocol>https</protocol></webgui></system><interfaces><lan><ipaddr>192.168.1.1</ipaddr></lan></interfaces>'
                                '<OPNsense><Panthera><geral><ligado>1</ligado><redes>192.168.1.0/24</redes><excecoes>192.168.1.5</excecoes></geral>%s</Panthera></OPNsense></opnsense>' % extra))


class Resposta(unittest.TestCase):
    def setUp(self):
        self.db, self.cfg, self.tabelas = banco.abrir(':memory:'), config(), {}
        for alvo in (mock.patch.object(resposta, 'trocar_tabela', lambda n, e: self.tabelas.__setitem__(n, sorted(e)) or True), mock.patch.object(resposta, 'derrubar_conexoes')):
            alvo.start()
            self.addCleanup(alvo.stop)

    def test_protege_firewall_e_excecoes(self):
        for tipo, ip in (('quarentena', '192.168.1.1'), ('quarentena', '192.168.1.5'), ('quarentena', FORA), ('bloqueio', PC), ('bloqueio', 'lixo'), ('outra', PC)):
            self.assertFalse(resposta.aplicar(self.db, self.cfg, tipo, ip, 'm', 'a')['ok'], (tipo, ip))
        self.assertEqual(self.tabelas, {})

    def test_aplica_vence_e_desfaz(self):
        self.assertTrue(resposta.aplicar(self.db, self.cfg, 'quarentena', PC, 'm', 'a', 10)['ok'])
        self.assertEqual(self.tabelas['quarentena'], [PC])
        self.assertTrue(resposta.aplicar(self.db, self.cfg, 'quarentena', PC, 'm', 'a', 10)['repetida'])
        self.db.execute('UPDATE acao SET expira = 1')
        resposta.sincronizar(self.db, 'quarentena')
        self.assertEqual(self.tabelas['quarentena'], [])
        resposta.aplicar(self.db, self.cfg, 'bloqueio', FORA, 'm', 'a')
        resposta.desfazer(self.db, 2)
        self.assertEqual(self.tabelas['bloqueio'], [])


class Regras(unittest.TestCase):
    def test_politica(self):
        linhas = regras.de_aplicativos([{'ligada': '1', 'aplicativos': 'tiktok,inexistente', 'acao': 'bloquear', 'origens': '192.168.1.0/28'}])
        self.assertTrue(linhas and all(l.startswith('drop ') and '[192.168.1.0/28]' in l for l in linhas))
        self.assertEqual(len({l.split('sid:')[1] for l in linhas}), len(linhas))

    def test_termo_nao_injeta_regra(self):
        cfg = config('<dlp><ligado>1</ligado><termos>a"; sid:1; content:"b</termos></dlp>')
        termo = [l for l in regras.de_dados(cfg) if 'termo' in l][0]
        self.assertEqual(termo.count('sid:'), 1)
        self.assertEqual(termo.count('content:'), 1)

    def test_catalogo(self):
        apps = regras.catalogo()['aplicativos']
        self.assertGreater(len(apps), 150)
        for a in apps:
            for d in a['dominios']:
                self.assertRegex(d, r'^[a-z0-9-]+(\.[a-z0-9-]+)+$')


class Listas(unittest.TestCase):
    def test_formatos(self):
        self.assertEqual(inteligencia.extrair('# x\n1.2.3.4\n5.6.7.0/24 ; SBL1\n', 'ip'), {'1.2.3.4', '5.6.7.0/24'})
        self.assertEqual(inteligencia.extrair('127.0.0.1\tmau.example.com\n', 'dominio'), {'mau.example.com'})
        self.assertEqual(inteligencia.extrair('"2026-01-01","%s","x"' % ('a' * 64), 'sha256'), {'a' * 64})

    def test_lista_nao_derruba_a_rede(self):
        self.assertEqual(inteligencia.extrair('0.0.0.0/0\n10.0.0.0/8\n192.168.1.1\n127.0.0.1\n128.0.0.0/1\n', 'ip'), set())

    def test_lista_vazia_mantem_a_anterior(self):
        db = banco.abrir(':memory:')
        cfg = config('<inteligencia><ligado>1</ligado><fontes><fonte><ligada>1</ligada><nome>L</nome><tipo>ip</tipo><url>https://x</url></fonte></fontes></inteligencia>')
        inteligencia.atualizar(db, cfg, lambda u: '1.2.3.4')
        inteligencia.atualizar(db, cfg, lambda u: '<html>erro</html>')
        self.assertEqual(db.execute('SELECT count(*) FROM indicador').fetchone()[0], 1)


class Antimalware(unittest.TestCase):
    def zip(self, nome):
        b = io.BytesIO()
        with zipfile.ZipFile(b, 'w') as z:
            z.writestr(nome, 'conteudo')
        return b.getvalue()

    def test_analise(self):
        self.assertGreaterEqual(malware.analisar(self.zip('boleto.pdf.exe'))[0], 60)
        self.assertEqual(malware.analisar(self.zip('relatorio.pdf'))[0], 0)
        self.assertGreaterEqual(malware.analisar(b'powershell -nop -enc ' + b'QUFB' * 20)[0], 60)
        self.assertEqual(malware.analisar(b'%PDF-1.7 texto comum')[0], 0)
        self.assertEqual(malware.analisar(b'')[0], 0)


class Outros(unittest.TestCase):
    def test_identidade(self):
        casos = {('Hangzhou Hikvision Digital Technology', '', ()): 'Câmera', ('', 'iPhone-de-Ana', ()): 'Celular ou tablet', ('Intel Corporate', 'DESKTOP-A1B2', ()): 'Computador',
                 ('Endereço aleatório', '', ('ctldl.windowsupdate.com',)): 'Computador', ('Espressif Inc.', '', ()): 'Casa inteligente', ('Intel Corporate', '', ()): '',
                 ('Siemens AG', '', ()): 'Automação industrial', ('', 'financeiro', ('naowindowsupdate.com',)): ''}
        for (marca, nome, procurados), certo in casos.items():
            self.assertEqual(identidade.tipo(marca, nome, procurados), certo, (marca, nome))
        self.assertEqual(identidade.fabricante('da:11:22:33:44:55'), 'Endereço aleatório')
        self.assertEqual(identidade.fabricante('(incomplete)'), '')

    def test_regra_sem_uso_so_depois_de_30_dias(self):
        db, agora = banco.abrir(':memory:'), time.time()
        cfg = Config(ET.fromstring('<o><OPNsense><Firewall><Filter><rules>' + ''.join('<rule uuid="%s"><description>%s</description></rule>' % (u, u) for u in 'abc') + '</rules></Filter></Firewall></OPNsense></o>'))
        dia = 86400
        db.executemany('INSERT INTO regra_uso VALUES (?, ?, ?, 0)', [('a', agora - 40 * dia, None), ('b', agora - 40 * dia, agora - dia), ('c', agora - 5 * dia, None)])
        self.assertEqual(postura.sem_uso(cfg, db, agora), ['a'])

    def test_relatorio(self):
        db = banco.abrir(':memory:')
        correlacao.registrar(db, {'detector': 'beacon', 'ip': PC, 'alvo': 'x', 'peso': .9, 'titulo': 't', 'detalhe': {}})
        with mock.patch.object(postura, '_rodando', lambda p: False), mock.patch('lib.postura.subprocess.run'):
            db.execute("INSERT INTO nome VALUES (?, ?, 'www.tiktok.com', 'tls', ?, 5)", (int(time.time() // 3600), PC, FORA))
            r = relatorio.gerar(db, config(), 7, pantheractl.aplicativos_vistos)
        self.assertEqual(r['incidentes']['total'], 1)
        self.assertEqual([(a['id'], a['vezes'], a['dispositivos']) for a in json.loads(json.dumps(r))['aplicativos']], [('tiktok', 5, 1)])

    def test_ensaio(self):
        db, h = banco.abrir(':memory:'), int(time.time() // 3600)
        db.execute("INSERT INTO nome VALUES (?, ?, 'www.tiktok.com', 'tls', ?, 5)", (h, PC, FORA))
        db.execute("INSERT INTO nome VALUES (?, ?, 'naotiktok.com', 'tls', ?, 5)", (h, SERVIDOR, FORA))
        db.execute("INSERT INTO conversa VALUES (?, ?, ?, 3389, 'TCP', '', 2, 10, 20)", (h, PC, FORA))
        r = ensaio.ensaiar(db, 'aplicativo', 'tiktok')
        self.assertEqual([d['ip'] for d in r['dispositivos']], [PC])
        self.assertEqual(ensaio.ensaiar(db, 'porta', '3389')['bytes'], 30)
        self.assertEqual(ensaio.ensaiar(db, 'endereco', '203.0.113.0/24')['vezes'], 2)
        self.assertFalse(ensaio.ensaiar(db, 'porta', "1; DROP")['ok'])

    def test_vpn_sem_inspecao(self):
        def xml(modo, interfaces='lan,opt3,opt4'):
            return ET.fromstring('<o><interfaces><lan><if>em0</if></lan><opt3><if>ovpns1</if></opt3><opt4><if>wg0</if></opt4></interfaces><OPNsense>'
                                 '<IDS><general><enabled>1</enabled><mode>%s</mode><interfaces>%s</interfaces></general></IDS>'
                                 '<OpenVPN><Instances><Instance><enabled>1</enabled><role>server</role><vpnid>1</vpnid><description>equipe</description></Instance></Instances></OpenVPN>'
                                 '<wireguard><general><enabled>1</enabled></general><server><servers><server><enabled>1</enabled><instance>0</instance><name>casa</name></server></servers></server></wireguard>'
                                 '</OPNsense></o>' % (modo, interfaces))
        duas = ['OpenVPN equipe', 'WireGuard casa']
        self.assertEqual(postura.vpn_sem_inspecao(xml('netmap', 'lan'), ''), (duas, duas))
        self.assertEqual(postura.vpn_sem_inspecao(xml('netmap'), '')[1], ['OpenVPN equipe'])
        certas = 'pass in quick on ovpns1 inet all flags S/SA keep state divert-to 8000\npass in quick on wg0 inet all keep state divert-to 8000\n'
        self.assertEqual(postura.vpn_sem_inspecao(xml('divert'), certas)[1], [])
        # a regra do grupo vem antes e libera sem inspecionar
        self.assertEqual(postura.vpn_sem_inspecao(xml('divert'), 'pass in quick on openvpn inet all keep state\n' + certas)[1], ['OpenVPN equipe'])
        self.assertEqual(postura.vpn_sem_inspecao(xml('divert'), '')[1], duas)

    def test_postura(self):
        r = postura.avaliar(config(), rodando=lambda p: False)
        self.assertTrue(0 <= r['nota'] <= 100)
        aberta = '<OPNsense><Firewall><Filter><rules><rule><enabled>1</enabled><action>pass</action><interface>wan</interface><source_net>any</source_net><destination_net>any</destination_net></rule></rules></Filter></Firewall></OPNsense>'
        cfg = Config(ET.fromstring('<opnsense>%s</opnsense>' % aberta))
        self.assertFalse({i['id']: i for i in postura.avaliar(cfg, rodando=lambda p: False)['itens']}['wan_aberta']['certo'])
        lan = Config(ET.fromstring('<opnsense>%s</opnsense>' % aberta.replace('>wan<', '>lan<').replace('<source_net>any', '<source_net>lan')))
        self.assertFalse({i['id']: i for i in postura.avaliar(lan, rodando=lambda p: False)['itens']}['saida_livre']['certo'])


if __name__ == '__main__':
    unittest.main()
