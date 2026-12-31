#!/usr/bin/env python3
"""Mostra o painel da VM em http://localhost:8480, só para ver as telas do laboratório."""
import http.client
import ssl
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

DESTINO = '192.168.1.1'
SEM_VERIFICAR = ssl._create_unverified_context()  # certificado autoassinado da VM


class Ponte(BaseHTTPRequestHandler):
    protocol_version = 'HTTP/1.1'

    def _passar(self):
        tamanho = int(self.headers.get('Content-Length') or 0)
        corpo = self.rfile.read(tamanho) if tamanho else None
        cab = {k: v.replace('http://localhost:8480', 'https://' + DESTINO) for k, v in self.headers.items() if k.lower() not in ('host', 'accept-encoding', 'connection')}
        c = http.client.HTTPSConnection(DESTINO, context=SEM_VERIFICAR, timeout=200)
        c.request(self.command, self.path, corpo, {**cab, 'Host': DESTINO})
        r = c.getresponse()
        dados = r.read()
        self.send_response(r.status)
        for k, v in r.getheaders():
            if k.lower() in ('transfer-encoding', 'content-length', 'connection', 'strict-transport-security'):
                continue
            self.send_header(k, v.replace('https://' + DESTINO, '').replace('; secure', '').replace('; Secure', ''))
        self.send_header('Content-Length', str(len(dados)))
        self.end_headers()
        if self.command != 'HEAD':
            self.wfile.write(dados)

    do_GET = do_POST = do_HEAD = _passar

    def log_message(self, *_):
        pass


ThreadingHTTPServer(('127.0.0.1', 8480), Ponte).serve_forever()
