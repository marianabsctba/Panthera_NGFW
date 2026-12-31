"""Miragem: portas de isca. Ninguém tem motivo para tocar nelas, então um toque já é um sinal forte."""
import selectors
import socket
import threading
import time

SAUDACAO = {21: b'220 FTP\r\n', 23: b'\r\nlogin: ', 3306: b'J\x00\x00\x00\x0a8.0.36\x00', 5900: b'RFB 003.008\n'}
NOMES = {21: 'FTP', 22: 'SSH', 23: 'Telnet', 445: 'compartilhamento de arquivos', 1433: 'SQL Server', 3306: 'MySQL',
         3389: 'área de trabalho remota', 5432: 'PostgreSQL', 5900: 'VNC', 6379: 'Redis', 9200: 'Elasticsearch'}


class Miragem:
    def __init__(self, portas, enderecos, avisar):
        self.avisar, self.portas, self.recusadas = avisar, [], []
        self.seletor = selectors.DefaultSelector()
        self.parar = threading.Event()
        for endereco in enderecos or ['0.0.0.0']:
            for porta in portas:
                s = socket.socket(socket.AF_INET6 if ':' in endereco else socket.AF_INET, socket.SOCK_STREAM)
                s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                try:
                    s.bind((endereco, porta))
                    s.listen(16)
                    s.setblocking(False)
                except OSError:
                    # Porta usada por um serviço de verdade: fica com ele.
                    s.close()
                    self.recusadas.append(porta)
                    continue
                self.portas.append(porta)
                self.seletor.register(s, selectors.EVENT_READ, ('isca', porta))
        self.linha = threading.Thread(target=self._rodar, name='miragem', daemon=True)
        self.linha.start()

    def _rodar(self):
        abertas = {}
        while not self.parar.is_set():
            for chave, _ in self.seletor.select(timeout=1):
                tipo, porta = chave.data
                if tipo == 'isca':
                    try:
                        conexao, origem = chave.fileobj.accept()
                    except OSError:
                        continue
                    self.avisar(origem[0], porta)
                    if len(abertas) >= 64:
                        conexao.close()
                        continue
                    conexao.setblocking(False)
                    try:
                        conexao.send(SAUDACAO.get(porta, b''))
                    except OSError:
                        pass
                    abertas[conexao] = time.time()
                    self.seletor.register(conexao, selectors.EVENT_READ, ('visita', porta))
                else:
                    # Lê e descarta: a isca não guarda senha digitada.
                    try:
                        vivo = chave.fileobj.recv(1024)
                    except OSError:
                        vivo = b''
                    if not vivo:
                        self._fechar(abertas, chave.fileobj)
            for c in [c for c, t in abertas.items() if time.time() - t > 15]:
                self._fechar(abertas, c)

    def _fechar(self, abertas, conexao):
        abertas.pop(conexao, None)
        try:
            self.seletor.unregister(conexao)
        except (KeyError, ValueError):
            pass
        conexao.close()

    def encerrar(self):
        self.parar.set()
        self.linha.join(timeout=3)
        for chave in list(self.seletor.get_map().values()):
            chave.fileobj.close()
        self.seletor.close()
