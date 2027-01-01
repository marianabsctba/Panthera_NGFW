"""Detectores de rede. Recebem um evento do Suricata e devolvem sinais.

Cada detector guarda só o necessário na memória e tem limite de tamanho. Os números saem
de `LIMITES` e são ajustados pela sensibilidade escolhida na tela."""
from collections import OrderedDict, deque

from . import util

# detector: (fase, técnica do MITRE ATT&CK, nome, o que fazer)
CATALOGO = {
    'senha_fora': ('acesso', 'T1566.002', 'Senha da empresa digitada em outro site',
                   'Troque a senha da conta agora e encerre as sessões abertas dela. Se o site for legítimo, ponha na lista de permitidos.'),
    'varredura_portas': ('reconhecimento', 'T1046', 'Varredura de portas',
                         'Confirme se é uma ferramenta de inventário. Se não for, isole o dispositivo.'),
    'varredura_rede': ('reconhecimento', 'T1018', 'Varredura da rede',
                       'Confirme se é uma ferramenta de inventário. Se não for, isole o dispositivo.'),
    'isca': ('reconhecimento', 'T1046', 'Tocou em uma isca',
             'Ninguém tem motivo para acessar a isca. Isole e investigue o dispositivo.'),
    'forca_bruta': ('acesso', 'T1110', 'Tentativas repetidas de login',
                    'Veja os registros do servidor de destino e troque a senha das contas tentadas.'),
    'texto_aberto': ('acesso', 'T1040', 'Senha sem criptografia',
                     'Troque o serviço por SSH, SFTP ou HTTPS e mude a senha usada.'),
    'ips': ('acesso', 'T1190', 'Assinatura do IPS',
            'Abra a assinatura e confira se o sistema de destino é vulnerável.'),
    'malware': ('execucao', 'T1204', 'Arquivo malicioso',
                'Procure o arquivo no dispositivo e faça uma verificação completa.'),
    'executavel_disfarcado': ('execucao', 'T1036', 'Executável disfarçado',
                              'Confira a origem do arquivo antes que alguém o abra.'),
    'beacon': ('comando', 'T1071', 'Contato periódico com um servidor',
               'Descubra qual programa faz o contato. Se ninguém reconhecer, bloqueie o destino.'),
    'dga': ('comando', 'T1568.002', 'Domínios gerados por algoritmo',
            'Isole o dispositivo e procure o programa que faz as consultas.'),
    'tunel_dns': ('comando', 'T1071.004', 'Túnel por DNS',
                  'Bloqueie o domínio e descubra qual programa faz as consultas.'),
    'dns_paralelo': ('comando', 'T1572', 'DNS fora do firewall',
                     'Configure o dispositivo para usar o DNS do firewall.'),
    'indicador': ('comando', 'T1071', 'Destino em lista de ameaças',
                  'Bloqueie o destino e investigue o dispositivo.'),
    'mineracao': ('comando', 'T1496', 'Mineração de criptomoeda',
                  'Encontre o minerador e descubra como ele entrou.'),
    'lateral': ('lateral', 'T1021', 'Acesso administrativo a vários dispositivos',
                'Confirme com o time de TI. Se ninguém reconhecer, isole o dispositivo.'),
    'exfiltracao': ('exfiltracao', 'T1048', 'Envio de dados acima do normal',
                    'Descubra o que foi enviado e se o destino é autorizado.'),
    'dlp': ('exfiltracao', 'T1048.003', 'Dados pessoais saindo da rede',
            'Avalie se houve incidente com dados pessoais (LGPD, art. 48).'),
    'dispositivo_novo': ('inventario', '', 'Dispositivo novo na rede',
                         'Confirme de quem é o dispositivo.'),
    'cliente_novo': ('inventario', '', 'Programa novo em um servidor',
                     'Confirme se algo foi instalado ou atualizado.'),
}
FASES = ['inventario', 'reconhecimento', 'acesso', 'execucao', 'comando', 'lateral', 'exfiltracao']

LIMITES = {
    'portas': 40, 'hosts': 30, 'janela_varredura': 120,
    'beacon_contatos': 10, 'beacon_regularidade': 0.85, 'beacon_intervalo_min': 5, 'beacon_duracao_min': 300,
    'dga_nomes': 12, 'janela_dga': 600,
    'tunel_nomes': 60, 'tunel_tamanho': 24, 'janela_tunel': 600,
    'bruta_tentativas': 20, 'janela_bruta': 120,
    'lateral_hosts': 4, 'janela_lateral': 900,
    'exfil_minimo': 50_000_000, 'exfil_vezes': 5,
}
PORTAS_ADMIN = {22: 'SSH', 135: 'RPC', 139: 'SMB', 445: 'SMB', 3389: 'RDP', 5900: 'VNC', 5985: 'WinRM', 5986: 'WinRM'}
PORTAS_LOGIN = {21: 'FTP', 22: 'SSH', 23: 'Telnet', 445: 'SMB', 1433: 'SQL Server', 3306: 'MySQL', 3389: 'RDP',
                5432: 'PostgreSQL', 5900: 'VNC'}
DNS_PUBLICO = {'1.1.1.1', '1.0.0.1', '8.8.8.8', '8.8.4.4', '9.9.9.9', '149.112.112.112', '208.67.222.222',
               '208.67.220.220', '94.140.14.14', '94.140.15.15'}
NOMES_DOH = {'dns.google', 'cloudflare-dns.com', 'mozilla.cloudflare-dns.com', 'one.one.one.one', 'dns.quad9.net',
             'doh.opendns.com', 'dns.adguard-dns.com', 'dns.nextdns.io', 'doh.cleanbrowsing.org'}
# Serviços legítimos que consultam nomes longos e únicos ou batem ponto em intervalo fixo.
RUIDO_DNS = {'in-addr.arpa', 'ip6.arpa', 'local', 'akamaiedge.net', 'akadns.net', 'cloudfront.net', 'amazonaws.com',
             'windows.com', 'microsoft.com', 'apple.com', 'icloud.com', 'googleapis.com', 'gstatic.com', 'office.com',
             'azure.com', 'sophosxl.net', 'mcafee.com', 'spamhaus.org', 'opnsense.org'}


class Janela(OrderedDict):
    """Dicionário com tamanho máximo: o item parado há mais tempo sai primeiro."""

    def __init__(self, maximo, fabrica):
        super().__init__()
        self.maximo, self.fabrica = maximo, fabrica

    def obter(self, chave):
        if chave in self:
            self.move_to_end(chave)
        else:
            self[chave] = self.fabrica()
            if len(self) > self.maximo:
                self.popitem(last=False)
        return self[chave]


def sinal(detector, ip, alvo, peso, titulo, **detalhe):
    return {'detector': detector, 'ip': ip, 'alvo': alvo or '', 'peso': peso, 'titulo': titulo, 'detalhe': detalhe}


class Detectores:
    def __init__(self, redes, sensibilidade=1.0, proprios=(), indicadores=None, saida_normal=None, conhecido=None):
        self.redes = util.ler_redes(redes)
        self.proprios = set(proprios)
        self.fator = sensibilidade
        self.indicadores = indicadores if indicadores is not None else {}
        self.saida_normal = saida_normal or (lambda ip: None)
        self.conhecido = conhecido or (lambda tipo, ip, valor: None)
        self.portas = Janela(20000, dict)
        self.hosts = Janela(5000, dict)
        self.batidas = Janela(30000, lambda: {'t': deque(maxlen=48), 'b': deque(maxlen=48)})
        self.gerados = Janela(5000, dict)
        self.tunel = Janela(5000, dict)
        self.logins = Janela(10000, lambda: deque(maxlen=200))
        self.admin = Janela(5000, dict)
        self.saida = Janela(5000, dict)
        self.nomes = Janela(50000, lambda: [''])
        self.avisados = Janela(20000, lambda: [0.0])

    # apoio

    def interno(self, ip):
        return util.em_redes(ip, self.redes)

    def _limite(self, chave):
        return max(3, LIMITES[chave] / self.fator)

    def _uma_vez(self, chave, agora, espera=1800):
        marca = self.avisados.obter(chave)
        if agora - marca[0] < espera:
            return False
        marca[0] = agora
        return True

    @staticmethod
    def _na_janela(mapa, chave, agora, janela, valor=None):
        mapa[chave] = (agora, valor)
        if len(mapa) > 4096:
            del mapa[next(iter(mapa))]
        velhos = [k for k, (t, _) in mapa.items() if agora - t > janela]
        for k in velhos:
            del mapa[k]
        return mapa

    def _indicador(self, tipo, valor):
        return self.indicadores.get((tipo, valor))

    # entrada

    def processar(self, ev):
        agora = util.instante(ev.get('timestamp'))
        origem, destino = ev.get('src_ip'), ev.get('dest_ip')
        if agora is None or not origem or not destino:
            return []
        metodo = getattr(self, '_ev_' + str(ev.get('event_type')), None)
        return [s for s in metodo(ev, agora, origem, destino) if s] if metodo else []

    # conversas

    def _ev_flow(self, ev, agora, origem, destino):
        if not self.interno(origem) or origem in self.proprios or not util.e_unicast(destino):
            return
        fluxo = ev.get('flow', {})
        porta, proto = ev.get('dest_port', 0), ev.get('proto', '')
        inicio = util.instante(fluxo.get('start')) or agora
        enviados, recebidos = fluxo.get('bytes_toserver', 0), fluxo.get('bytes_toclient', 0)
        yield from self._varredura(origem, destino, porta, proto, inicio, fluxo)
        yield from self._acesso(origem, destino, porta, proto, inicio, fluxo)
        if self.interno(destino):
            return
        fonte = self._indicador('ip', destino)
        if fonte and self._uma_vez(('ioc', origem, destino), inicio):
            yield sinal('indicador', origem, destino, 0.75, 'Falou com %s, que está na lista %s' % (destino, fonte),
                        fonte=fonte, porta=porta)
        yield from self._beacon(origem, destino, porta, proto, inicio, enviados)
        yield from self._exfiltracao(origem, destino, porta, agora, enviados, recebidos)

    def _varredura(self, origem, destino, porta, proto, t, fluxo):
        # Só conta conversa que não deu certo: navegar em muitos sites não é varredura.
        if proto not in ('TCP', 'UDP') or fluxo.get('pkts_toclient', 0) > 2 or not porta:
            return
        janela = LIMITES['janela_varredura']
        portas = self._na_janela(self.portas.obter((origem, destino)), porta, t, janela)
        if len(portas) >= self._limite('portas') and self._uma_vez(('vp', origem, destino), t):
            yield sinal('varredura_portas', origem, destino, 0.55,
                        'Testou %d portas de %s em até %s' % (len(portas), destino, util.duracao(janela)),
                        portas=sorted(portas)[:30])
        if self.interno(destino):
            hosts = self._na_janela(self.hosts.obter((origem, porta)), destino, t, janela)
            if len(hosts) >= self._limite('hosts') and self._uma_vez(('vr', origem, porta), t):
                yield sinal('varredura_rede', origem, 'porta %d' % porta, 0.55,
                            'Procurou a porta %d em %d endereços da rede' % (porta, len(hosts)),
                            exemplos=list(hosts)[:20])

    def _acesso(self, origem, destino, porta, proto, t, fluxo):
        if proto != 'TCP' or fluxo.get('pkts_toclient', 0) < 2:
            return
        if porta in PORTAS_LOGIN:
            fila = self.logins.obter((origem, destino, porta))
            fila.append(t)
            recentes = sum(1 for x in fila if t - x <= LIMITES['janela_bruta'])
            if recentes >= self._limite('bruta_tentativas') and self._uma_vez(('fb', origem, destino, porta), t):
                yield sinal('forca_bruta', origem, destino, 0.6,
                            '%d conexões de %s em %s em até %s' % (
                                recentes, PORTAS_LOGIN[porta], destino, util.duracao(LIMITES['janela_bruta'])),
                            servico=PORTAS_LOGIN[porta], porta=porta)
        if porta in PORTAS_ADMIN and self.interno(destino) and destino not in self.proprios:
            if self.conhecido('admin', origem, '%s:%d' % (destino, porta)) is False:
                return
            alvos = self._na_janela(self.admin.obter(origem), destino, t, LIMITES['janela_lateral'], PORTAS_ADMIN[porta])
            if len(alvos) >= self._limite('lateral_hosts') and self._uma_vez(('lt', origem), t):
                servicos = sorted({v for _, v in alvos.values()})
                yield sinal('lateral', origem, '', 0.6,
                            'Abriu %s em %d dispositivos que nunca acessava' % (', '.join(servicos), len(alvos)),
                            dispositivos=list(alvos)[:20], servicos=servicos)

    def _beacon(self, origem, destino, porta, proto, t, enviados):
        if porta in (53, 123, 853) or proto not in ('TCP', 'UDP'):
            return
        serie = self.batidas.obter((origem, destino, porta))
        # Conexões abertas juntas contam como um contato só.
        if serie['t'] and abs(t - serie['t'][-1]) < 2:
            return
        serie['t'].append(t)
        serie['b'].append(enviados)
        if len(serie['t']) < self._limite('beacon_contatos'):
            return
        # Olha também só os contatos recentes: um uso normal e antigo do mesmo servidor não pode esconder o ritmo.
        # Como poucos contatos podem parecer regulares por acaso, essas janelas exigem um ritmo bem mais exato.
        for quantos, exigido in ((len(serie['t']), LIMITES['beacon_regularidade']), (24, 0.95), (16, 0.97)):
            tempos = list(serie['t'])[-quantos:]
            regular, intervalo = util.regularidade(tempos)
            duracao = max(tempos) - min(tempos)
            if intervalo >= LIMITES['beacon_intervalo_min'] and duracao >= LIMITES['beacon_duracao_min'] / self.fator \
                    and regular >= 1 - (1 - exigido) * self.fator:
                break
        else:
            return
        nome = self.nomes[destino][0] if destino in self.nomes else ''
        if nome and util.dominio_registrado(nome) in RUIDO_DNS:
            return
        if not self._uma_vez(('bc', origem, destino, porta), t, 6 * 3600):
            return
        volumes = list(serie['b'])[-quantos:]
        meio = util.mediana(volumes)
        constante = meio > 0 and util.mediana([abs(b - meio) for b in volumes]) / meio < 0.05
        yield sinal('beacon', origem, nome or destino, 0.55 if constante else 0.4,
                    'Contato com %s a cada %s, %d vezes%s' % (
                        nome or destino, util.duracao(intervalo), len(tempos),
                        ', sempre com o mesmo tamanho' if constante else ''),
                    destino=destino, porta=porta, intervalo=round(intervalo, 1), regularidade=round(regular, 2))

    def _exfiltracao(self, origem, destino, porta, agora, enviados, recebidos):
        if enviados <= recebidos:
            return
        hora = int(agora // 3600)
        conta = self.saida.obter(origem)
        if conta.get('hora') != hora:
            conta.clear()
            conta.update(hora=hora, total=0, destinos={})
        conta['total'] += enviados
        conta['destinos'][destino] = conta['destinos'].get(destino, 0) + enviados
        minimo = LIMITES['exfil_minimo'] / self.fator
        if conta['total'] < minimo:
            return
        normal = self.saida_normal(origem)
        if normal is not None and conta['total'] < max(minimo, normal * LIMITES['exfil_vezes'] / self.fator):
            return
        if not self._uma_vez(('ex', origem), agora, 3600):
            return
        maior = max(conta['destinos'], key=conta['destinos'].get)
        nome = self.nomes[maior][0] if maior in self.nomes else ''
        comparacao = '; o normal dele é %s' % util.tamanho(normal) if normal else '; ainda sem histórico para comparar'
        yield sinal('exfiltracao', origem, nome or maior, 0.65 if normal else 0.4,
                    'Enviou %s em uma hora, a maior parte para %s%s' % (
                        util.tamanho(conta['total']), nome or maior, comparacao),
                    destino=maior, bytes=conta['total'], normal=normal)

    # nomes

    def _ev_dns(self, ev, agora, origem, destino):
        dns = ev.get('dns', {})
        resposta = dns.get('type') in ('answer', 'response')
        cliente, servidor = (destino, origem) if resposta and not self.interno(origem) else (origem, destino)
        if resposta and ev.get('src_port') == 53:
            cliente, servidor = destino, origem
        if not self.interno(cliente) or cliente in self.proprios:
            return
        consultas = [q.get('rrname', '') for q in dns.get('queries', [])] or [dns.get('rrname', '')]
        for nome in filter(None, (c.lower().rstrip('.') for c in consultas)):
            base = util.dominio_registrado(nome)
            if resposta:
                for r in dns.get('answers', []):
                    if r.get('rrtype') in ('A', 'AAAA') and r.get('rdata'):
                        self.nomes.obter(r['rdata'])[0] = nome
                if dns.get('rcode') == 'NXDOMAIN' and util.parece_gerado(nome):
                    vistos = self._na_janela(self.gerados.obter(cliente), base, agora, LIMITES['janela_dga'])
                    if len(vistos) >= self._limite('dga_nomes') and self._uma_vez(('dga', cliente), agora, 3600):
                        yield sinal('dga', cliente, '', 0.7,
                                    'Consultou %d domínios sorteados que não existem' % len(vistos),
                                    exemplos=list(vistos)[-8:])
                continue
            fonte = self._indicador('dominio', nome) or self._indicador('dominio', base)
            if fonte and self._uma_vez(('ioc', cliente, nome), agora):
                yield sinal('indicador', cliente, nome, 0.7, 'Consultou %s, que está na lista %s' % (nome, fonte), fonte=fonte)
            if base in RUIDO_DNS or nome.endswith('.arpa'):
                continue
            prefixo = nome[:-len(base)].rstrip('.')
            if len(prefixo) >= LIMITES['tunel_tamanho'] and util.entropia(prefixo.replace('.', '')) > 3.2:
                vistos = self._na_janela(self.tunel.obter((cliente, base)), prefixo, agora, LIMITES['janela_tunel'])
                if len(vistos) >= self._limite('tunel_nomes') and self._uma_vez(('tn', cliente, base), agora, 3600):
                    yield sinal('tunel_dns', cliente, base, 0.7,
                                '%d subdomínios longos e únicos de %s em até %s' % (
                                    len(vistos), base, util.duracao(LIMITES['janela_tunel'])),
                                exemplos=list(vistos)[-4:], bytes=sum(map(len, vistos)))
        if not resposta and servidor in DNS_PUBLICO and self._uma_vez(('dp', cliente), agora, 86400):
            yield sinal('dns_paralelo', cliente, servidor, 0.1, 'Usa o DNS %s em vez do firewall' % servidor)

    def _ev_tls(self, ev, agora, origem, destino):
        if not self.interno(origem) or origem in self.proprios:
            return
        tls = ev.get('tls', {})
        sni = (tls.get('sni') or '').lower()
        if sni:
            self.nomes.obter(destino)[0] = sni
            fonte = self._indicador('dominio', sni) or self._indicador('dominio', util.dominio_registrado(sni))
            if fonte and self._uma_vez(('ioc', origem, sni), agora):
                yield sinal('indicador', origem, sni, 0.75, 'Abriu %s, que está na lista %s' % (sni, fonte), fonte=fonte)
            if sni in NOMES_DOH and self._uma_vez(('dp', origem), agora, 86400):
                yield sinal('dns_paralelo', origem, sni, 0.15, 'Usa DNS cifrado por %s, fora do firewall' % sni)
        ja4 = tls.get('ja4')
        ja4 = ja4.get('hash') if isinstance(ja4, dict) else ja4
        ja3 = tls.get('ja3')
        ja3 = ja3.get('hash') if isinstance(ja3, dict) else ja3
        for tipo, valor in (('ja4', ja4), ('ja3', ja3)):
            fonte = valor and self._indicador(tipo, valor)
            if fonte and self._uma_vez(('ioc', origem, valor), agora):
                yield sinal('indicador', origem, sni or destino, 0.7,
                            'Programa com a impressão digital %s, da lista %s' % (valor, fonte), fonte=fonte)
        if ja4 and self.conhecido('servidor', origem, '') is not None and self.conhecido('ja4', origem, ja4) is True:
            yield sinal('cliente_novo', origem, sni or destino, 0.15,
                        'Servidor usou um programa de rede que nunca tinha usado', ja4=ja4, destino=sni or destino)

    def _ev_http(self, ev, agora, origem, destino):
        if not self.interno(origem) or origem in self.proprios:
            return
        nome = (ev.get('http', {}).get('hostname') or '').lower()
        if nome and util.endereco(nome) is None:
            self.nomes.obter(destino)[0] = nome
        fonte = nome and (self._indicador('dominio', nome) or self._indicador('dominio', util.dominio_registrado(nome)))
        if fonte and self._uma_vez(('ioc', origem, nome), agora):
            yield sinal('indicador', origem, nome, 0.75, 'Abriu %s, que está na lista %s' % (nome, fonte), fonte=fonte)

    # alertas

    def _ev_alert(self, ev, agora, origem, destino):
        alerta = ev.get('alert', {})
        sid, texto = alerta.get('signature_id', 0), alerta.get('signature', '')
        dentro = origem if self.interno(origem) and origem not in self.proprios else destino
        fora = destino if dentro == origem else origem
        if not self.interno(dentro):
            return
        if 9100000 <= sid < 9200000:
            yield from self._regra_propria(sid, ev, agora, dentro, fora)
            return
        gravidade = alerta.get('severity', 3)
        # Tentativa que vem de fora quase sempre é ruído da internet; de dentro para fora é que preocupa.
        peso = {1: 0.5, 2: 0.25}.get(gravidade, 0.08) * (1 if dentro == origem else 0.4)
        if self._uma_vez(('ips', dentro, fora, sid), agora, 600):
            yield sinal('ips', dentro, fora, round(peso, 2), texto, sid=sid, categoria=alerta.get('category', ''),
                        bloqueado=alerta.get('action') == 'blocked')

    def _regra_propria(self, sid, ev, agora, dentro, fora):
        if 9100000 <= sid < 9101000:
            corpo = (ev.get('http', {}).get('http_request_body_printable') or '') + (ev.get('payload_printable') or '')
            achados = util.dados_pessoais(corpo)
            termo = sid >= 9100900
            if not achados and not termo:
                return
            if self._uma_vez(('dlp', dentro, fora, sid), agora, 300):
                nome = (ev.get('http', {}).get('hostname') or '') or fora
                rotulos = {'cpf': 'CPF', 'cnpj': 'CNPJ', 'cartao': 'cartão'}
                resumo = ', '.join('%d %s' % (a['quantidade'], rotulos[t]) for t, a in achados.items())
                total = sum(a['quantidade'] for a in achados.values())
                yield sinal('dlp', dentro, nome, 0.6 if total >= 10 else 0.35,
                            'Enviou %s sem criptografia para %s' % (resumo or 'conteúdo com termo protegido', nome),
                            achados=achados)
        elif 9101000 <= sid < 9101200:  # o QUIC bloqueado (9101200) é política, não ameaça
            detector = 'mineracao' if sid < 9101100 else 'texto_aberto'
            if self._uma_vez((detector, dentro, fora), agora, 3600):
                yield sinal(detector, dentro, fora, 0.65 if detector == 'mineracao' else 0.25,
                            ev['alert'].get('signature', '').replace('Panthera: ', ''), porta=ev.get('dest_port'))

    def _ev_fileinfo(self, ev, agora, origem, destino):
        arquivo = ev.get('fileinfo', {})
        nome, magico = (arquivo.get('filename') or '').lower(), (arquivo.get('magic') or '').lower()
        # O arquivo vem do servidor: quem recebe é o destino, menos no envio.
        cliente = destino if self.interno(destino) and destino not in self.proprios else origem
        if not self.interno(cliente) or cliente in self.proprios:
            return
        fonte = arquivo.get('sha256') and self._indicador('sha256', arquivo['sha256'])
        if fonte and self._uma_vez(('ioc', cliente, arquivo['sha256']), agora):
            yield sinal('malware', cliente, origem if cliente == destino else destino, 0.85,
                        'Recebeu %s, que está na lista %s' % (nome.split('/')[-1] or 'um arquivo', fonte),
                        sha256=arquivo['sha256'], fonte=fonte)
        executavel = any(m in magico for m in ('pe32', 'elf ', 'mach-o', 'ms-dos executable'))
        extensao = nome.rsplit('.', 1)[-1] if '.' in nome.rsplit('/', 1)[-1] else ''
        if executavel and extensao in ('jpg', 'jpeg', 'png', 'gif', 'pdf', 'txt', 'doc', 'docx', 'xls', 'xlsx', 'mp4', 'css', 'html') \
                and self._uma_vez(('dis', cliente, nome), agora):
            yield sinal('executavel_disfarcado', cliente, origem, 0.7,
                        'Recebeu um programa com nome de .%s: %s' % (extensao, nome.split('/')[-1][:80]),
                        sha256=arquivo.get('sha256'), tipo=arquivo.get('magic', '')[:120])
