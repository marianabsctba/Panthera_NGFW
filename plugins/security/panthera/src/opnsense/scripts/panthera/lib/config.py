"""Lê a configuração direto do config.xml, com o mesmo padrão do modelo da tela."""
import ipaddress
import os
import xml.etree.ElementTree as ET

CAMINHO = os.environ.get('PANTHERA_CONFIG', '/conf/config.xml')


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
        self.quic = self._texto('geral/quic', 'liberar')

        self.modelo_url = self._texto('assistente/url').rstrip('/') if self._sim('assistente/ligado') else ''
        self.modelo_nome = self._texto('assistente/modelo')
        self.modelo_chave = self._texto('assistente/chave')
        self.frota = [{**self._item(f), 'uuid': f.get('uuid', '')} for f in self.no.findall('frota/firewall') if f.findtext('ligado') == '1']

        self.miragem = self._sim('miragem/ligado')
        self.miragem_portas = [int(p) for p in _lista(self._texto('miragem/portas', '23,445,1433,3389,5900'))
                               if p.isdigit() and 0 < int(p) < 65536]
        self.miragem_enderecos = _lista(self._texto('miragem/enderecos'))

        self.inteligencia = self._sim('inteligencia/ligado')
        self.inteligencia_bloquear = self._sim('inteligencia/bloquear')
        self.fontes = [self._item(f) for f in self.no.findall('inteligencia/fontes/fonte')]
        self.dominios = [self._dominio(d) for d in self.no.findall('dominios/dominio') if d.findtext('ligado') == '1']
        self.politicas = [self._item(p) for p in self.no.findall('aplicativos/politica')]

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
        """Redes em que a regra vale. Lista vazia: todas. None: a regra aponta para um domínio que não dá para aplicar."""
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
