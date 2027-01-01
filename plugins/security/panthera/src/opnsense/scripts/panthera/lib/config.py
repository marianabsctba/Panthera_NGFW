"""Lê a configuração direto do config.xml, com o mesmo padrão do modelo da tela."""
import ipaddress
import os
import time
import xml.etree.ElementTree as ET
from urllib.parse import urlsplit

CAMINHO = os.environ.get('PANTHERA_CONFIG', '/conf/config.xml')


DIAS = ('seg', 'ter', 'qua', 'qui', 'sex', 'sab', 'dom')


def _lista(texto):
    return [v.strip() for v in (texto or '').replace('\n', ',').split(',') if v.strip()]


class Config:
    def __init__(self, raiz=None):
        self.xml = raiz if raiz is not None else ET.parse(CAMINHO).getroot()
        no = self.xml.find('OPNsense/Panthera')
        self.no = no if no is not None else ET.Element('Panthera')

        self.ligado = self._sim('geral/ligado')
        self.conter = self._texto('geral/modo', 'observar') == 'conter'
        self.limiar = self._numero('geral/limiar', 80)
        self.quarentena_min = self._numero('geral/quarentena_min', 60)
        self.limiar_risco = self._numero('geral/limiar_risco', 50)
        self.retencao = self._numero('geral/retencao', 14)
        self.redes = _lista(self._texto('geral/redes', '10.0.0.0/8,172.16.0.0/12,192.168.0.0/16'))
        self.excecoes = _lista(self._texto('geral/excecoes'))
        self.sensibilidade = {'baixa': 0.7, 'media': 1.0, 'alta': 1.4}.get(self._texto('geral/sensibilidade', 'media'), 1.0)

        self.dlp = self._sim('dlp/ligado')
        self.dlp_tipos = _lista(self._texto('dlp/tipos', 'cpf,cnpj,cartao'))
        self.dlp_termos = _lista(self._texto('dlp/termos'))
        self.dlp_bloquear = self._sim('dlp/bloquear')

        self.malware = self._sim('malware/ligado')
        self.malware_clamav = self._sim('malware/clamav')
        self.malware_bloquear = self._sim('malware/bloquear')
        self.sandbox = self._texto('malware/sandbox', '1') == '1'
        self.cape_url = self._texto('malware/cape_url').rstrip('/')
        self.cape_chave = self._texto('malware/cape_chave')

        self.cdr = self._sim('limpeza/ligado')
        self.cdr_bloquear = self._texto('limpeza/bloquear', '1') == '1'
        self.cdr_email = self._sim('limpeza/email')
        self.senha = self._sim('senha/ligado')
        self.senha_dominios = [d.lower().lstrip('@.') for d in _lista(self._texto('senha/dominios'))]
        self.senha_redes = [d.lower() for d in _lista(self._texto('senha/redes_windows'))]
        self.senha_sites = [d.lower().lstrip('.') for d in _lista(self._texto('senha/sites'))]
        self.senha_bloquear = self._texto('senha/acao', 'avisar') == 'bloquear'

        self.login = self._sim('login/ligado')
        self.login_validade = self._numero('login/validade', 10) * 3600
        self.login_ignorar = {u.lower() for u in _lista(self._texto('login/ignorar'))}
        self.login_ignorar_enderecos = _lista(self._texto('login/ignorar_enderecos'))
        self.login_diretorio = self._texto('login/diretorio')
        self.login_radius = self._sim('login/radius')
        self.login_radius_segredo = self._texto('login/radius_segredo')
        self.login_radius_clientes = _lista(self._texto('login/radius_clientes'))
        self.quic = self._texto('geral/quic', 'liberar')

        self.modelo_url = self._texto('assistente/url').rstrip('/') if self._sim('assistente/ligado') else ''
        self.modelo_nome = self._texto('assistente/modelo')
        self.modelo_chave = self._texto('assistente/chave')
        self.frota = [{**self._item(f), 'uuid': f.get('uuid', '')} for f in self.no.findall('frota/firewall') if f.findtext('ligado') == '1']

        self.avisos = self._sim('avisos/ligado')
        self.aviso_risco = self._numero('avisos/risco', 50)
        self.aviso_email = _lista(self._texto('avisos/email'))
        self.aviso_servidor = self._texto('avisos/servidor')
        self.aviso_porta = self._numero('avisos/porta', 587)
        self.aviso_seguranca = self._texto('avisos/seguranca', 'starttls')
        self.aviso_usuario = self._texto('avisos/usuario')
        self.aviso_senha = self._texto('avisos/senha')
        self.aviso_remetente = self._texto('avisos/remetente')
        self.aviso_webhook = self._texto('avisos/webhook')
        self.aviso_relatorio = self._texto('avisos/relatorio', 'nunca')
        self.sessoes = {}  # usuário -> endereços em uso agora; quem preenche é o motor

        self.grupos = {}  # grupo do AD -> usuários, também preenchido pelo motor

        self.miragem = self._sim('miragem/ligado')
        self.enderecos_do_par = {e for e in (self._host(self.xml.findtext('hasync/synchronizetoip')), (self.xml.findtext('hasync/pfsyncpeerip') or '').strip()) if e}
        self.miragem_portas = [int(p) for p in _lista(self._texto('miragem/portas', '23,445,1433,3389,5900'))
                               if p.isdigit() and 0 < int(p) < 65536]
        self.miragem_enderecos = _lista(self._texto('miragem/enderecos'))

        self.inteligencia = self._sim('inteligencia/ligado')
        self.inteligencia_bloquear = self._sim('inteligencia/bloquear')
        self.fontes = [self._item(f) for f in self.no.findall('inteligencia/fontes/fonte')]
        self.dominios = [self._dominio(d) for d in self.no.findall('dominios/dominio') if d.findtext('ligado') == '1']
        self.politicas = [self._item(p) for p in self.no.findall('aplicativos/politica')]

    @staticmethod
    def _host(endereco):
        endereco = (endereco or '').strip()
        try:
            return (urlsplit(endereco).hostname or '') if '://' in endereco else endereco
        except ValueError:
            return ''

    @staticmethod
    def _item(no):
        return {filho.tag: (filho.text or '').strip() for filho in no}

    def _dominio(self, no):
        d = {**self._item(no), 'uuid': no.get('uuid', '')}
        d['redes'] = []
        for nome in _lista(d.get('interfaces')):
            i = self.xml.find('interfaces/' + nome)
            for endereco, prefixo in (('ipaddr', 'subnet'), ('ipaddrv6', 'subnetv6')) if i is not None else ():
                try:
                    d['redes'].append(str(ipaddress.ip_network('%s/%s' % (i.findtext(endereco), i.findtext(prefixo)), strict=False)))
                except ValueError:
                    pass  # endereço por DHCP ou sem IP: não há rede fixa para associar
        return d

    def dominio_de(self, ip):
        alvo = ipaddress.ip_address(ip)
        return next((d['nome'] for d in self.dominios for r in d['redes'] if alvo in ipaddress.ip_network(r)), '')

    def redes_da_politica(self, politica):
        """Redes em que a regra vale agora. Lista vazia: todas. None: fora do horário, sem usuário conectado ou domínio que não dá para aplicar."""
        if not self.no_horario(politica):
            return None
        redes, pessoas = self._redes_fixas(politica), _lista(politica.get('usuarios'))
        if not pessoas or redes is None:
            return redes
        ips = sorted(self.enderecos_de(pessoas))
        if redes:
            dentro = [ipaddress.ip_network(r, strict=False) for r in redes]
            ips = [i for i in ips if any(ipaddress.ip_address(i) in r for r in dentro)]
        return ips or None

    def no_horario(self, politica, agora=None):
        """O período que atravessa a meia-noite pertence ao dia em que começa."""
        t = time.localtime(agora)
        dias = _lista(politica.get('dias'))
        inicio, fim = politica.get('inicio') or '00:00', politica.get('fim') or '24:00'
        hora, hoje = '%02d:%02d' % (t.tm_hour, t.tm_min), t.tm_wday
        vale = lambda d: not dias or DIAS[d] in dias  # noqa: E731
        if inicio < fim:
            return vale(hoje) and inicio <= hora < fim
        return vale(hoje) and hora >= inicio or vale((hoje - 1) % 7) and hora < fim

    def enderecos_de(self, pessoas):
        """Endereços em uso agora por estes usuários ou pelos membros destes grupos, daqui ou do AD."""
        procurados = {p.lower() for p in pessoas}
        nomes = {u.findtext('uid'): (u.findtext('name') or '').lower() for u in self.xml.findall('system/user')}
        for g in self.xml.findall('system/group'):
            if (g.findtext('name') or '').lower() in procurados:
                procurados |= {nomes[m] for no in g.findall('member') for m in _lista(no.text) if m in nomes}
        for grupo in [p for p in procurados if p in self.grupos]:
            procurados |= set(self.grupos[grupo])
        return {ip for usuario, ips in self.sessoes.items() if usuario.lower() in procurados for ip in ips}

    def _redes_fixas(self, politica):
        origens = _lista(politica.get('origens'))
        if not politica.get('dominio'):
            return origens
        d = next((d for d in self.dominios if d['uuid'] == politica['dominio']), None)
        if d is None or not d['redes']:
            return None
        if not origens:
            return d['redes']
        dentro = [ipaddress.ip_network(r) for r in d['redes']]
        redes = [ipaddress.ip_network(o, strict=False) for o in origens]
        return [str(r) for r in redes if any(r.version == x.version and r.subnet_of(x) for x in dentro)] or None

    def _texto(self, caminho, padrao=''):
        valor = self.no.findtext(caminho)
        return valor.strip() if valor is not None and valor.strip() else padrao

    def _sim(self, caminho):
        return self._texto(caminho) == '1'

    def _numero(self, caminho, padrao):
        texto = self._texto(caminho)
        return int(texto) if texto.isdigit() else padrao

    def enderecos_proprios(self):
        """Endereços fixos do firewall, que nunca podem ir para a quarentena."""
        proprios = set()
        for no in self.xml.findall('interfaces/*/ipaddr') + self.xml.findall('interfaces/*/ipaddrv6') \
                + self.xml.findall('virtualip/vip/subnet'):
            if no.text and no.text[:1].isdigit() or no.text and ':' in no.text:
                proprios.add(no.text.strip())
        return proprios
