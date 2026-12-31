"""Descobre o que é cada aparelho pelo fabricante da placa, pelo nome no DHCP e pelos serviços que ele procura."""
import csv
import re

FABRICANTES = '/usr/local/opnsense/contrib/ieee/oui.csv'

# A ordem importa: o primeiro que combina vence. Fabricante só decide quando faz um tipo só de aparelho.
TIPOS = (
    ('Câmera', ('hikvision', 'dahua', 'axis communications', 'intelbras', 'reolink', 'ezviz', 'uniview', 'hanwha vision'),
     ('camera', 'ipcam', 'ipc-', 'dvr', 'nvr'), ('hik-connect.com', 'hikvision.com', 'ezvizlife.com', 'dahuasecurity.com', 'easy4ipcloud.com', 'intelbras.com.br')),
    ('Impressora', ('brother industries', 'seiko epson', 'kyocera display', 'lexmark', 'zebra technologies', 'canon inc', 'ricoh', 'xerox', 'konica minolta'),
     ('printer', 'impressora', 'epson', 'brother', 'brw', 'npi'), ('hpeprint.com', 'epsonconnect.com', 'hpsmart.com')),
    ('Automação industrial', ('siemens ag', 'rockwell', 'schneider electric', 'wago', 'beckhoff', 'phoenix contact', 'moxa', 'weg ', 'altus sistemas', 'omron', 'mitsubishi electric', 'abb '),
     ('plc', 'clp-', 'ihm', 'scada'), ()),
    ('Telefone IP', ('yealink', 'grandstream', 'polycom', 'snom', 'fanvil'), ('sip-', 'voip', 'yealink'), ()),
    ('Videogame', ('nintendo', 'sony interactive'), ('playstation', 'ps4', 'ps5', 'xbox', 'nintendo'), ('playstation.net', 'nintendo.net', 'xboxlive.com')),
    ('TV e streaming', ('roku', 'tcl king', 'vizio', 'hisense'), ('smarttv', 'smart-tv', 'bravia', 'chromecast', 'roku', 'firetv', 'fire-tv', 'appletv', 'apple-tv', 'webostv'),
     ('lgtvsdp.com', 'lgsmartad.com', 'samsungcloudsolution.com', 'samsungotn.net', 'roku.com', 'androidtvwatsonfe-pa.googleapis.com')),
    ('Casa inteligente', ('tuya', 'espressif', 'shelly', 'signify', 'sonoff', 'nest labs', 'ecobee', 'sonos', 'irobot'),
     ('esp_', 'esp-', 'tasmota', 'shelly', 'echo-', 'alexa', 'google-home', 'nest-', 'lampada'), ('tuyaus.com', 'tuyaeu.com', 'tuya.com', 'ewelink.cc', 'meethue.com')),
    ('Servidor', ('synology', 'qnap', 'supermicro', 'super micro'), ('srv', 'server', 'servidor', 'nas', 'proxmox', 'esxi'), ()),
    ('Equipamento de rede', ('ubiquiti', 'mikrotik', 'routerboard', 'ruckus', 'aruba', 'cisco systems', 'juniper', 'fortinet', 'tp-link', 'datacom', 'extreme networks'),
     ('switch', 'router', 'roteador', 'unifi', 'mikrotik', 'ap-'), ('ui.com', 'cloud2.mikrotik.com')),
    ('Celular ou tablet', (), ('iphone', 'ipad', 'android', 'galaxy', 'redmi', 'xiaomi', 'moto-', 'motorola', 'poco', 'realme'),
     ('mtalk.google.com', 'connectivitycheck.gstatic.com', 'android.clients.google.com')),
    ('Computador', (), ('desktop-', 'laptop-', 'notebook', 'macbook', 'imac', 'thinkpad', 'ubuntu', 'pc-', 'win-'),
     ('windowsupdate.com', 'msftconnecttest.com', 'swscan.apple.com', 'connectivity-check.ubuntu.com', 'packages.microsoft.com')),
)
# Aparelhos que ninguém atualiza e que não deveriam falar com qualquer lugar.
COISAS = {'Câmera', 'Impressora', 'Automação industrial', 'Telefone IP', 'TV e streaming', 'Casa inteligente'}
_fabricantes = None


def fabricante(mac):
    """Nome registrado no IEEE. Endereço sorteado pelo próprio aparelho não tem fabricante."""
    global _fabricantes
    limpo = (mac or '').replace(':', '').replace('-', '').upper()
    if not re.fullmatch('[0-9A-F]{12}', limpo):
        return ''
    if int(limpo[1], 16) & 2:
        return 'Endereço aleatório'
    if _fabricantes is None:
        try:
            with open(FABRICANTES, newline='', encoding='utf-8', errors='replace') as f:
                _fabricantes = {l[1]: l[2].strip() for l in csv.reader(f) if len(l) > 2}
        except OSError:
            _fabricantes = {}
    return _fabricantes.get(limpo[:6], '')[:80]


def tipo(marca, nome, procurados):
    """O nome dado ao aparelho vale mais que o serviço procurado, que vale mais que o fabricante da placa."""
    marca, nome = (marca or '').lower(), (nome or '').lower()
    for rotulo, _, nomes, _ in TIPOS:
        if any(nome.startswith(n) or '-' + n in nome or '_' + n in nome for n in nomes):
            return rotulo
    for rotulo, _, _, servicos in TIPOS:
        if any(p == s or p.endswith('.' + s) for p in procurados for s in servicos):
            return rotulo
    for rotulo, marcas, _, _ in TIPOS:
        if any(marca.startswith(m) or ' ' + m in marca for m in marcas):
            return rotulo
    return ''
