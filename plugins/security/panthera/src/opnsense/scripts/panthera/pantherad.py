#!/usr/local/bin/python3
"""Serviço do Panthera NGFW: lê o Suricata, detecta, junta em incidentes e responde."""
import json
import os
import re
import shutil
import signal
import sqlite3
import subprocess
import sys
import syslog
import threading
import time
import traceback
from queue import Empty, Full, Queue

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from lib import banco, correlacao, identidade, inteligencia, malware, miragem, regras, resposta, util  # noqa: E402
from lib.config import Config  # noqa: E402
from lib.detectores import Detectores  # noqa: E402

EVE = '/var/log/suricata/panthera.json'
SURICATA = '/usr/local/etc/suricata/suricata.yaml'
EXTRA = '/usr/local/etc/suricata/conf.d/panthera.yaml'
INSTALADA = '/usr/local/etc/suricata/opnsense.rules/panthera.rules'
PID = '/var/run/pantherad.pid'
LIMPEZA = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'panthera_icap.py')
ENTRADA = '/var/db/panthera_entrada'
PROXY = '/usr/local/etc/squid/pre-auth/60-panthera.conf'
# Pedaço de arquivo ou compactação desconhecida passariam sem exame.
PROXY_TEXTO = ('# Gerado pelo Panthera NGFW.\n'
               'acl panthera_arquivos urlpath_regex -i \\.(pdf|docx?|docm|dotm|xls[xmb]?|ppt[xm]?|rtf|zip|rar|7z|exe|msi|dll|scr|ps1|vbs|jse|wsf|hta|bat|cmd|lnk|iso|img|jar)([?;]|$)\n'
               'request_header_access Range deny panthera_arquivos\nrequest_header_access Accept-Encoding deny panthera_arquivos\n')
EVE_MAXIMO = 256 * 1024 * 1024


def registrar(texto, nivel=syslog.LOG_NOTICE):
    syslog.syslog(nivel, texto)


def configd(*args, espera=120):
    r = subprocess.run(['/usr/local/sbin/configctl', *args], capture_output=True, text=True, timeout=espera)
    return r.stdout.strip()


def configuracao_suricata(cfg):
    """Acrescenta a saída do Panthera às saídas que o OPNsense já configurou.

    No Suricata, repetir `outputs` troca a lista inteira. Por isso a lista original é copiada e a nossa entra no fim."""
    if not cfg.ligado or not os.path.exists(SURICATA):
        return None
    bloco, dentro = [], False
    with open(SURICATA, encoding='utf-8') as f:
        for linha in f:
            if linha.startswith('outputs:'):
                dentro = True
            elif dentro and linha.strip() and not linha[0].isspace() and linha[0] != '#':
                break
            if dentro and linha.strip():
                bloco.append(linha.rstrip())
    if not bloco:
        return None
    tipos = ['alert:', '    payload: no', '    payload-printable: yes', '    http-body-printable: yes', '    payload-buffer-size: 16kb',
             'flow', 'dns', 'tls:', '    extended: yes', '    ja3: on', '    ja4: on', 'http:', '    extended: yes',
             'files:', '    force-magic: yes', '    force-hash: [sha256]', 'smb', 'ssh', 'rdp']
    saida = ['%YAML 1.1', '---', '# Gerado pelo Panthera NGFW. Mudanças feitas aqui são perdidas.'] + bloco
    saida += ['  - eve-log:', '      enabled: yes', '      filetype: regular', '      filename: panthera.json', '      community-id: true',
              '      types:']
    saida += [('            ' + t.strip()) if t.startswith(' ') else '        - ' + t for t in tipos]
    if cfg.malware:
        saida += ['  - file-store:', '      version: 2', '      enabled: yes', '      dir: filestore', '      force-hash: [sha256]',
                  '      stream-depth: 32mb', '      max-open-files: 256']
    return '\n'.join(saida) + '\n'


def escrever(caminho, texto):
    """Grava só se mudou. Devolve True quando houve mudança."""
    try:
        with open(caminho, encoding='utf-8') as f:
            atual = f.read()
    except OSError:
        atual = None
    if atual == texto:
        return False
    if texto is None:
        os.remove(caminho)
        return True
    os.makedirs(os.path.dirname(caminho), exist_ok=True)
    with open(caminho + '.novo', 'w', encoding='utf-8') as f:
        f.write(texto)
    os.replace(caminho + '.novo', caminho)
    return True


def regras_pendentes():
    """Compara com a cópia que o Suricata usa, para não perder uma mudança nem se o motor reiniciar no meio."""
    try:
        instalada = os.path.getmtime(INSTALADA)
        return any(os.path.exists(f) and os.path.getmtime(f) > instalada for f in (regras.DESTINO, malware.LISTA))
    except OSError:
        return False


def suricata_pronto():
    """O aviso para recarregar se perde se chegar enquanto o Suricata ainda carrega as assinaturas."""
    r = subprocess.run(['/bin/ps', '-ax', '-o', 'etimes=', '-o', 'comm='], capture_output=True, text=True).stdout
    idades = [int(l.split()[0]) for l in r.splitlines() if l.split()[1:] == ['suricata']]
    return bool(idades) and min(idades) > 60


def aplicar_suricata(cfg):
    """Deixa o Suricata igual à configuração do Panthera e só reinicia o que precisa."""
    mudou_saida = escrever(EXTRA, configuracao_suricata(cfg))
    escrever(regras.DESTINO, regras.gerar(cfg))
    if mudou_saida:
        # O modelo do OPNsense inclui conf.d/*.yaml, então precisa ser gerado de novo.
        configd('template', 'reload', 'OPNsense/IDS')
        configd('ids', 'reload')
        if cfg.xml.findtext('OPNsense/IDS/general/enabled') == '1':
            configd('ids', 'restart')
        registrar('Suricata reconfigurado')


class Leitor:
    """Acompanha o arquivo de eventos, inclusive quando ele é trocado ou cortado."""

    def __init__(self, caminho, do_inicio=False):
        self.caminho, self.arquivo, self.no, self.resto = caminho, None, None, b''
        self._abrir(do_inicio)

    def _abrir(self, do_inicio):
        try:
            self.arquivo = open(self.caminho, 'rb')
        except OSError:
            self.arquivo = None
            return
        self.no = os.fstat(self.arquivo.fileno()).st_ino
        self.resto = b''
        if not do_inicio:
            self.arquivo.seek(0, os.SEEK_END)

    def ler(self):
        if self.arquivo is None:
            self._abrir(True)
            if self.arquivo is None:
                return []
        dados = self.arquivo.read(4 * 1024 * 1024)
        if not dados:
            try:
                st = os.stat(self.caminho)
                if st.st_ino != self.no or st.st_size < self.arquivo.tell():
                    self.arquivo.close()
                    self._abrir(True)
            except OSError:
                self.arquivo.close()
                self.arquivo = None
            return []
        partes = (self.resto + dados).split(b'\n')
        self.resto = partes.pop()
        return partes


class Servico:
    def __init__(self):
        self.db = banco.abrir()
        self.cfg = Config()
        self.parar = threading.Event()
        self.recarregar = threading.Event()
        self.fila = Queue(maxsize=2000)
        self.resultados = Queue(maxsize=2000)
        self.conversas, self.nomes, self.vistos = {}, {}, {}
        self.servidores = set()
        self.isca = self.limpeza = None
        self.eventos = self.descartados = 0
        self.proximo = {}
        self.montar()
        threading.Thread(target=self._examinador, name='antimalware', daemon=True).start()

    def montar(self):
        cfg = self.cfg
        self.redes = util.ler_redes(cfg.redes)
        self.proprios = cfg.enderecos_proprios() | self._enderecos_da_maquina()
        self.excecoes = util.ler_redes(cfg.excecoes)
        self.detectores = Detectores(cfg.redes, cfg.sensibilidade, self.proprios, inteligencia.carregar(self.db),
                                     self._saida_normal, self._conhecido)
        if self.isca:
            self.isca.encerrar()
            self.isca = None
        if cfg.miragem:
            self.isca = miragem.Miragem(cfg.miragem_portas, cfg.miragem_enderecos,
                                        lambda ip, porta: self._por(self.resultados, ('isca', ip, porta)))
            if self.isca.recusadas:
                registrar('portas de isca já em uso: %s' % sorted(set(self.isca.recusadas)), syslog.LOG_WARNING)

        self.parar_limpeza()

    def parar_limpeza(self):
        if self.limpeza:
            self.limpeza.terminate()
            try:
                self.limpeza.wait(10)
            except subprocess.TimeoutExpired:
                self.limpeza.kill()
            self.limpeza = None

    def cuidar_da_limpeza(self):
        """Mantém o serviço de limpeza de pé enquanto estiver ligado, e o proxy sem atalhos que o driblem."""
        quer = self.cfg.ligado and self.cfg.cdr
        if quer and (self.limpeza is None or self.limpeza.poll() is not None):
            if self.limpeza is not None:
                registrar('limpeza de documentos caiu e será religada', syslog.LOG_WARNING)
            self.limpeza = subprocess.Popen([sys.executable, LIMPEZA], stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        if os.path.isdir(os.path.dirname(PROXY)):
            usa = quer and '127.0.0.1:1345' in (self.cfg.xml.findtext('OPNsense/proxy/forward/icap/ResponseURL') or '')
            if (usa or os.path.exists(PROXY)) and escrever(PROXY, PROXY_TEXTO if usa else None) and self.cfg.xml.findtext('OPNsense/proxy/general/enabled') == '1':
                configd('proxy', 'reload')

    def receber_da_limpeza(self):
        try:
            todos = os.listdir(ENTRADA)
        except OSError:
            return
        for n in todos:
            if re.fullmatch(r'[0-9a-f]{64}\.retido', n) and os.path.isfile(os.path.join(ENTRADA, n)) and not os.path.islink(os.path.join(ENTRADA, n)):
                os.makedirs(malware.RETIDOS, mode=0o700, exist_ok=True)
                destino = os.path.join(malware.RETIDOS, n[:64])
                shutil.move(os.path.join(ENTRADA, n), destino)
                os.chown(destino, 0, 0)
                os.chmod(destino, 0o400)
        nomes = sorted(n for n in todos if n.endswith('.json'))[:500]
        for n in nomes:
            caminho = os.path.join(ENTRADA, n)
            try:
                with open(caminho, encoding='utf-8') as f:
                    self._por(self.resultados, ('arquivo', json.load(f), None))
            except ValueError:
                pass
            os.remove(caminho)

    @staticmethod
    def _enderecos_da_maquina():
        saida = subprocess.run(['/sbin/ifconfig'], capture_output=True, text=True).stdout
        return {p.split()[1].split('%')[0] for p in saida.splitlines() if p.strip().startswith('inet')}

    @staticmethod
    def _por(fila, item):
        try:
            fila.put_nowait(item)
            return True
        except Full:
            return False

    # histórico usado pelos detectores

    def _saida_normal(self, ip):
        """Mediana das horas com maior envio de cada dia. None enquanto não há três dias de histórico."""
        dias = banco.linhas(self.db, 'SELECT max(t) AS t FROM (SELECT hora, hora / 24 AS dia, sum(enviados) AS t FROM conversa '
                                     'WHERE origem = ? AND hora < ? GROUP BY hora) GROUP BY dia', (ip, int(time.time() // 3600)))
        return util.mediana([d['t'] for d in dias]) if len(dias) >= 3 else None

    def _conhecido(self, tipo, ip, valor):
        """Aprende o que é normal. True: novidade real. False: já conhecido. None: ainda aprendendo ou não se aplica."""
        if tipo == 'servidor':
            return True if ip in self.servidores else None
        linha = self.db.execute('SELECT primeiro FROM conhecido WHERE tipo = ? AND ip = ? AND valor = ?', (tipo, ip, valor)).fetchone()
        agora = time.time()
        if linha:
            # Um acesso só vira hábito depois de um dia; antes disso continua contando como novo.
            return False if agora - linha[0] > 86400 else None
        ativo = self.db.execute('SELECT primeiro FROM ativo WHERE ip = ?', (ip,)).fetchone()
        self.db.execute('INSERT OR IGNORE INTO conhecido VALUES (?, ?, ?, ?)', (tipo, ip, valor, agora))
        return True if ativo and agora - ativo[0] > 3 * 86400 else None

    # entrada de eventos

    def evento(self, linha):
        try:
            ev = json.loads(linha)
        except ValueError:
            return
        self.eventos += 1
        self._guardar(ev)
        for s in self.detectores.processar(ev):
            self.sinal(s)
        info = ev.get('fileinfo')
        if info and info.get('stored') and self.cfg.malware:
            origem, destino = ev.get('src_ip'), ev.get('dest_ip')
            cliente, servidor = (destino, origem) if util.em_redes(destino, self.redes) else (origem, destino)
            if not self._por(self.fila, (info, cliente, servidor)):
                self.descartados += 1

    def _guardar(self, ev):
        tipo, origem, destino = ev.get('event_type'), ev.get('src_ip'), ev.get('dest_ip')
        t = util.instante(ev.get('timestamp'))
        if not origem or t is None:
            return
        hora = int(t // 3600)
        if tipo == 'flow':
            for ip in (origem, destino):
                if util.em_redes(ip, self.redes) and ip not in self.proprios and util.e_unicast(ip) \
                        and (ip == origem or ev.get('flow', {}).get('pkts_toclient')):
                    self.vistos[ip] = max(t, self.vistos.get(ip, 0))
            if util.em_redes(origem, self.redes) and util.e_unicast(destino):
                f = ev.get('flow', {})
                c = self.conversas.setdefault((hora, origem, destino, ev.get('dest_port', 0), ev.get('proto', '')), [ev.get('app_proto', ''), 0, 0, 0])
                c[1] += 1
                c[2] += f.get('bytes_toserver', 0)
                c[3] += f.get('bytes_toclient', 0)
            return
        nome = None
        if tipo == 'tls':
            nome = ev.get('tls', {}).get('sni')
        elif tipo == 'http':
            nome = ev.get('http', {}).get('hostname')
        elif tipo == 'dns' and ev['dns'].get('type') in ('query', 'request'):
            nome = (ev['dns'].get('queries') or [{}])[0].get('rrname') or ev['dns'].get('rrname')
        if nome and util.em_redes(origem, self.redes) and origem not in self.proprios:
            chave = (hora, origem, nome.lower()[:253], tipo)
            self.nomes[chave] = (destino, self.nomes.get(chave, (None, 0))[1] + 1)

    def descarregar(self):
        novos = []
        for ip, t in self.vistos.items():
            if self.db.execute('UPDATE ativo SET ultimo = max(ultimo, ?) WHERE ip = ?', (t, ip)).rowcount == 0:
                self.db.execute('INSERT INTO ativo (ip, primeiro, ultimo) VALUES (?, ?, ?)', (ip, t, t))
                novos.append(ip)
        self.db.executemany('INSERT INTO conversa VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?) ON CONFLICT DO UPDATE SET conexoes = conexoes + excluded.conexoes, '
                            'enviados = enviados + excluded.enviados, recebidos = recebidos + excluded.recebidos',
                            [(*k, *v) for k, v in self.conversas.items()])
        self.db.executemany('INSERT INTO nome VALUES (?, ?, ?, ?, ?, ?) ON CONFLICT DO UPDATE SET vezes = vezes + excluded.vezes',
                            [(*k, *v) for k, v in self.nomes.items()])
        self.conversas, self.nomes, self.vistos = {}, {}, {}
        # Nas primeiras 24 horas todo dispositivo é novo: só aprende.
        inicio = banco.ler_estado(self.db, 'inicio')
        if inicio is None:
            banco.guardar_estado(self.db, 'inicio', time.time())
        elif time.time() - inicio > 86400:
            for ip in novos:
                self.sinal({'detector': 'dispositivo_novo', 'ip': ip, 'alvo': '', 'peso': 0.08,
                            'titulo': 'Apareceu na rede pela primeira vez', 'detalhe': {}})
        banco.guardar_estado(self.db, 'batida', {'quando': time.time(), 'eventos': self.eventos, 'descartados': self.descartados,
                                                 'iscas': sorted(set(self.isca.portas)) if self.isca else []})
        self.db.commit()

    # sinais e resposta

    def sinal(self, s):
        if s['ip'] in self.proprios or util.em_redes(s['ip'], self.excecoes):
            return
        inc = correlacao.registrar(self.db, s)
        if inc is None:
            return
        self.db.commit()
        registrar('sinal=%s ip=%s alvo=%s risco=%d incidente=%d %s' % (s['detector'], s['ip'], s['alvo'], inc['risco'], inc['id'], s['titulo']))
        self.proximo['risco'] = 0
        if self.cfg.conter and inc['risco'] >= self.cfg.limiar:
            r = resposta.aplicar(self.db, self.cfg, 'quarentena', s['ip'], 'Incidente %d: %s' % (inc['id'], inc['titulo']),
                                 'automático', self.cfg.quarentena_min or None)
            if not r.get('repetida'):
                registrar('quarentena ip=%s ok=%s %s' % (s['ip'], r['ok'], r['mensagem']), syslog.LOG_WARNING)

    def _examinador(self):
        while not self.parar.is_set():
            try:
                info, cliente, servidor = self.fila.get(timeout=2)
            except Empty:
                continue
            try:
                r = malware.examinar(self.cfg, info, cliente, servidor)
                if r:
                    self._por(self.resultados, ('arquivo', r, None))
            except Exception:
                registrar('antimalware: ' + traceback.format_exc()[-400:], syslog.LOG_ERR)

    def colher(self):
        while True:
            try:
                tipo, a, b = self.resultados.get_nowait()
            except Empty:
                return
            if tipo == 'isca':
                if util.em_redes(a, self.redes):
                    self.sinal({'detector': 'isca', 'ip': a, 'alvo': 'porta %d' % b, 'peso': 0.7,
                                'titulo': 'Tocou na isca de %s (porta %d)' % (miragem.NOMES.get(b, 'rede'), b), 'detalhe': {'porta': b}})
                continue
            self.db.execute('INSERT OR REPLACE INTO arquivo VALUES (:sha256, :nome, :tipo, :tamanho, :cliente, :servidor, :quando, :veredito, :motivo)', a)
            if a['veredito'] not in ('limpo', 'desarmado'):
                self.sinal({'detector': 'malware', 'ip': a['cliente'], 'alvo': a['servidor'], 'peso': 0.85 if a['veredito'] == 'malicioso' else 0.5,
                            'titulo': 'Recebeu %s: %s' % (a['nome'], a['motivo']), 'detalhe': {'sha256': a['sha256'], 'tipo': a['tipo']}})
                self.proximo['hashes'] = 0
            self.db.commit()

    # tarefas de tempo em tempo

    def _hora_de(self, nome, intervalo):
        if time.monotonic() < self.proximo.get(nome, 0):
            return False
        self.proximo[nome] = time.monotonic() + intervalo
        return True

    def rotina(self):
        if self._hora_de('descarregar', 10):
            self.descarregar()
        if self._hora_de('risco', 60):
            correlacao.envelhecer(self.db)
            self.db.commit()
            resposta.sincronizar_risco(self.db, self.cfg.limiar_risco)
            for tipo in ('quarentena', 'bloqueio'):
                resposta.sincronizar(self.db, tipo)
            resposta.trocar_tabela('internas', [*self.cfg.redes, *self.proprios, *resposta.SEMPRE_INTERNO])
        if self._hora_de('limpeza_viva', 10):
            self.cuidar_da_limpeza()
        self.receber_da_limpeza()
        if self._hora_de('suricata', 60):
            aplicar_suricata(self.cfg)
        if self.cfg.malware_bloquear and self.cfg.malware and self._hora_de('hashes', 300):
            hashes = [l['sha256'] for l in banco.linhas(self.db, "SELECT sha256 FROM arquivo WHERE veredito = 'malicioso'")]
            hashes += [l['valor'] for l in banco.linhas(self.db, "SELECT valor FROM indicador WHERE tipo = 'sha256'")]
            malware.gravar_lista(hashes)
        if self._hora_de('recarga', 10) and regras_pendentes() and suricata_pronto():
            configd('ids', 'reload')
            registrar('regras do Panthera atualizadas')
        if self._hora_de('nomes', 300):
            self.identificar()
        if self._hora_de('regras', 1800):
            self.medir_regras()
        if self._hora_de('limpeza', 3600):
            banco.limpar(self.db, self.cfg.retencao)
            malware.limpar()
            if os.path.exists(EVE) and os.path.getsize(EVE) > EVE_MAXIMO:
                os.truncate(EVE, 0)

    def identificar(self):
        """Dá nome aos endereços: MAC pela tabela ARP, nome pelo DHCP e usuário pelo portal e pela VPN."""
        for linha in subprocess.run(['/usr/sbin/arp', '-an'], capture_output=True, text=True).stdout.splitlines():
            p = linha.split()
            if len(p) > 3 and ':' in p[3]:
                self.db.execute('UPDATE ativo SET mac = ? WHERE ip = ?', (p[3], p[1].strip('()')))
        for caminho in ('/var/db/dnsmasq.leases',):
            if os.path.exists(caminho):
                with open(caminho, encoding='utf-8', errors='replace') as f:
                    for p in (l.split() for l in f):
                        if len(p) >= 4 and p[3] != '*':
                            self.db.execute('UPDATE ativo SET nome = ? WHERE ip = ?', (p[3][:80], p[2]))
        for caminho in ('/var/db/kea/kea-leases4.csv',):
            if os.path.exists(caminho):
                with open(caminho, encoding='utf-8', errors='replace') as f:
                    for p in (l.split(',') for l in f):
                        if len(p) > 8 and p[8]:
                            self.db.execute('UPDATE ativo SET nome = ? WHERE ip = ?', (p[8].rstrip('.')[:80], p[0]))
        procurados = {}
        for l in self.db.execute('SELECT DISTINCT origem, nome FROM nome WHERE hora > ?', (int(time.time() // 3600) - 48,)):
            procurados.setdefault(l['origem'], set()).add(l['nome'])
        for a in banco.linhas(self.db, 'SELECT ip, mac, nome FROM ativo WHERE ultimo > ?', (time.time() - 86400,)):
            marca = identidade.fabricante(a['mac'])
            self.db.execute('UPDATE ativo SET fabricante = ?, tipo = ? WHERE ip = ?', (marca, identidade.tipo(marca, a['nome'], procurados.get(a['ip'], ())), a['ip']))
        usuarios = {}
        try:
            for zona in json.loads(configd('captiveportal', 'list_zones') or '{}'):
                for c in json.loads(configd('captiveportal', 'list_clients', str(zona)) or '[]'):
                    usuarios[c.get('ipAddress')] = c.get('userName')
        except (ValueError, TypeError, AttributeError, subprocess.TimeoutExpired):
            pass
        try:
            for servidor in json.loads(configd('openvpn', 'connections', 'server') or '{}').get('server', {}).values():
                for c in servidor.get('client_list', []) if isinstance(servidor, dict) else []:
                    usuarios[c.get('virtual_address')] = c.get('username') or c.get('common_name')
        except (ValueError, TypeError, AttributeError, subprocess.TimeoutExpired):
            pass
        for ip, usuario in usuarios.items():
            if ip and usuario:
                self.db.execute('UPDATE ativo SET usuario = ? WHERE ip = ?', (str(usuario)[:80], ip))
        # Quem recebe conexões de vários dispositivos em porta baixa é servidor.
        self.servidores = {l['destino'] for l in banco.linhas(self.db, 'SELECT destino FROM conversa WHERE porta < 1024 AND recebidos > 0 AND hora > ? '
                                                              'GROUP BY destino HAVING count(DISTINCT origem) >= 5', (int(time.time() // 3600) - 168,))
                           if util.em_redes(l['destino'], self.redes)}
        self.db.commit()

    def medir_regras(self):
        """Anota quando cada regra do administrador foi usada. Os contadores do pf zeram a cada recarga, por isso o histórico fica aqui."""
        try:
            medidas = json.loads(configd('filter', 'rule', 'stats') or '{}')
        except (ValueError, subprocess.TimeoutExpired):
            return
        agora = time.time()
        minhas = {r.get('uuid') for r in self.cfg.xml.findall('OPNsense/Firewall/Filter/rules/rule') if r.findtext('enabled') != '0'}
        for regra in minhas - {None}:
            pacotes = (medidas.get(regra) or {}).get('packets', 0)
            self.db.execute('INSERT INTO regra_uso VALUES (?, ?, ?, ?) ON CONFLICT(regra) DO UPDATE SET '
                            'ultimo = CASE WHEN excluded.pacotes > 0 AND excluded.pacotes != pacotes THEN ? ELSE ultimo END, pacotes = excluded.pacotes',
                            (regra, agora, agora if pacotes else None, pacotes, agora))
        for l in banco.linhas(self.db, 'SELECT regra FROM regra_uso'):
            if l['regra'] not in minhas:
                self.db.execute('DELETE FROM regra_uso WHERE regra = ?', (l['regra'],))
        self.db.commit()

    def rodar(self):
        leitor = Leitor(EVE)
        registrar('iniciado em modo %s' % ('conter' if self.cfg.conter else 'observar'))
        while not self.parar.is_set():
            if self.recarregar.is_set():
                self.recarregar.clear()
                self.cfg = Config()
                self.montar()
                self.proximo.clear()
                registrar('configuração recarregada')
            linhas = leitor.ler()
            for linha in linhas:
                try:
                    self.evento(linha)
                except (KeyError, TypeError, ValueError, AttributeError):
                    # Um evento fora do formato não pode parar a proteção.
                    registrar('evento ignorado: ' + traceback.format_exc()[-300:], syslog.LOG_WARNING)
            try:
                self.colher()
                self.rotina()
            except (sqlite3.OperationalError, OSError, subprocess.SubprocessError):
                registrar('rotina: ' + traceback.format_exc()[-400:], syslog.LOG_ERR)
            if not linhas:
                self.parar.wait(0.5)
        self.descarregar()
        self.parar_limpeza()
        if self.isca:
            self.isca.encerrar()
        registrar('encerrado')


def main():
    syslog.openlog('panthera', syslog.LOG_PID, syslog.LOG_LOCAL4)
    servico = Servico()
    signal.signal(signal.SIGTERM, lambda *_: servico.parar.set())
    signal.signal(signal.SIGINT, lambda *_: servico.parar.set())
    signal.signal(signal.SIGHUP, lambda *_: servico.recarregar.set())
    with open(PID, 'w') as f:
        f.write(str(os.getpid()))
    try:
        servico.rodar()
    finally:
        os.remove(PID)


if __name__ == '__main__':
    main()
