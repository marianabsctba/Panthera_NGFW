#!/usr/bin/env python3
"""Servidores falsos do laboratório: SSH e RDP que só se apresentam e um site que entrega o arquivo de teste EICAR."""
import io
import socketserver
import threading
import zipfile
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

EICAR = 'X5O!P%@AP[4\\PZX54(P^)7CC)7}$' + 'EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*'


class Banner(socketserver.BaseRequestHandler):
    def handle(self):
        self.request.sendall(b'SSH-2.0-OpenSSH_9.9\r\n')


class Site(BaseHTTPRequestHandler):
    def do_GET(self):
        corpo = b'ola'
        if self.path == '/eicar.zip':
            pacote = io.BytesIO()
            with zipfile.ZipFile(pacote, 'w') as z:
                z.writestr(zipfile.ZipInfo('boleto.txt', (2026, 1, 1, 0, 0, 0)), EICAR)  # data fixa: mesmo SHA-256 sempre
            corpo = pacote.getvalue()
        self.send_response(200)
        self.send_header('Content-Length', str(len(corpo)))
        self.end_headers()
        self.wfile.write(corpo)

    def do_POST(self):
        falta = int(self.headers.get('Content-Length') or 0)
        while falta > 0:
            falta -= len(self.rfile.read(min(falta, 65536))) or falta
        self.do_GET()

    def log_message(self, *_):
        pass


class Servidor(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True


if __name__ == '__main__':
    for i in range(11, 17):
        for porta in (22, 3389):
            threading.Thread(target=Servidor(('10.60.0.%d' % i, porta), Banner).serve_forever, daemon=True).start()
    threading.Thread(target=ThreadingHTTPServer(('203.0.113.9', 80), Site).serve_forever, daemon=True).start()
    ThreadingHTTPServer(('10.60.0.12', 8000), Site).serve_forever()
