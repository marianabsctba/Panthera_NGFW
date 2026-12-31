#!/usr/bin/env python3
"""Mede quantos eventos por segundo o motor aguenta, do JSON até o banco. Rode no próprio firewall: python3 testes/desempenho.py [segundos]"""
import json
import os
import random
import resource
import sys
import tempfile
import time

pasta = tempfile.mkdtemp()
os.environ['PANTHERA_BANCO'] = os.path.join(pasta, 'teste.sqlite')
base = '/usr/local/opnsense/scripts/panthera'
sys.path.insert(0, base if os.path.isdir(base) else os.path.join(os.path.dirname(os.path.abspath(__file__)), '../plugins/security/panthera/src/opnsense/scripts/panthera'))
import pantherad  # noqa: E402
from lib import miragem  # noqa: E402

miragem.Miragem = lambda *a: type('Isca', (), {'recusadas': [], 'portas': [], 'encerrar': lambda s: None})()
random.seed(1)
agora = time.time()


def evento(i):
    ip = '192.168.%d.%d' % (random.randint(1, 4), random.randint(2, 250))
    fora = '%d.%d.%d.%d' % (random.choice((23, 52, 104, 142)), random.randint(0, 40), random.randint(0, 255), random.randint(1, 254))
    t = time.strftime('%Y-%m-%dT%H:%M:%S', time.gmtime(agora + i / 2000)) + '.%06d+0000' % random.randint(0, 999999)
    comum = {'timestamp': t, 'flow_id': i, 'in_iface': 'vtnet0', 'src_ip': ip, 'src_port': random.randint(1024, 65000), 'dest_ip': fora, 'dest_port': 443, 'proto': 'TCP'}
    sorte = random.random()
    nome = 'www.site%d.com.br' % random.randint(1, 4000)
    if sorte < .5:
        return {**comum, 'event_type': 'flow', 'app_proto': 'tls', 'flow': {'pkts_toserver': 12, 'pkts_toclient': 20, 'bytes_toserver': random.randint(500, 9000), 'bytes_toclient': random.randint(900, 900000), 'start': t, 'end': t, 'state': 'closed'}}
    if sorte < .75:
        return {**comum, 'event_type': 'dns', 'dest_ip': '192.168.1.1', 'dest_port': 53, 'dns': {'type': 'request', 'id': 1, 'queries': [{'rrname': nome, 'rrtype': 'A'}]}}
    if sorte < .95:
        return {**comum, 'event_type': 'tls', 'tls': {'sni': nome, 'version': 'TLS 1.3', 'ja3': {'hash': '%032x' % random.randint(1, 60)}, 'ja4': 't13d%04d' % random.randint(1, 60)}}
    return {**comum, 'event_type': 'http', 'dest_port': 80, 'http': {'hostname': nome, 'url': '/', 'http_method': 'GET', 'status': 200}}


limite = float(sys.argv[1]) if len(sys.argv) > 1 else 15
linhas = [json.dumps(evento(i)).encode() for i in range(60000)]
s = pantherad.Servico()
s.rotina = lambda: None
total, inicio, cpu = 0, time.monotonic(), time.process_time()
while time.monotonic() - inicio < limite:
    for i in range(0, len(linhas), 10000):
        for linha in linhas[i:i + 10000]:
            s.evento(linha)
        s.descarregar()
        total += 10000
gasto = time.monotonic() - inicio
memoria = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss / (1024 if sys.platform != 'darwin' else 1048576)
print('%d eventos em %.1f s: %d por segundo, %.0f%% de um núcleo, %.0f MB de memória' % (total, gasto, total / gasto, 100 * (time.process_time() - cpu) / gasto, memoria))
