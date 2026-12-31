#!/usr/bin/env python3
"""Fala com o console serial da VM do laboratório: serial.py "comando" [segundos]."""
import os
import re
import socket
import sys
import time

s = socket.socket(socket.AF_UNIX)
s.connect(os.path.join(os.environ.get('NGFW_LAB', os.path.expanduser('~/ngfw-lab')), 'serial.sock'))
s.settimeout(1)


def ler(ate, limite):
    fim, texto = time.time() + limite, ''
    while time.time() < fim:
        try:
            texto += s.recv(65536).decode('utf-8', 'replace')
        except socket.timeout:
            pass
        if re.search(ate, texto):
            break
    return texto


comando, limite = sys.argv[1], int(sys.argv[2]) if len(sys.argv) > 2 else 30
s.sendall(b'\r')
tela = ler(r'(login: |# |Enter an option: )$', limite)
if 'login: ' in tela[-20:]:
    s.sendall(b'root\r')
    ler('assword:', 10)
    s.sendall(b'opnsense\r')
    tela = ler(r'(# |option: )$', 30)
if tela.rstrip().endswith('option:'):
    s.sendall(b'8\r')
    tela = ler(r'# $', 15)
s.sendall(comando.encode() + b'; echo FIM_$?\r')
print(ler(r'FIM_\d+\r', limite)[-6000:] or tela[-3000:])
