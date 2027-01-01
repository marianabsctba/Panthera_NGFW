"""Quem está em cada computador, contado por quem autentica: o controlador de domínio ou o Wi-Fi com RADIUS. Os grupos vêm do AD por LDAP."""
import hashlib
import hmac
import ipaddress
import re
import select
import socket
import ssl
import struct
import time

from . import banco, util

CERTIFICADOS = '/usr/local/etc/ssl/cert.pem'
DE_MAQUINA = {'', '-', 'system', 'sistema', 'anonymous', 'anonymous logon', 'logon anônimo', 'local service', 'network service', 'guest', 'convidado', 'krbtgt'}
EM_CADEIA = '1.2.840.113556.1.4.1941'  # regra do AD que segue grupo dentro de grupo
MAXIMO = 5000


def pessoa(nome):
    """EMPRESA\\ana, ana@empresa.local e Ana viram ana. Conta de computador ou de serviço do Windows vira None."""
    nome = str(nome or '').strip().split('\\')[-1].split('@')[0].strip().lower()
    if nome in DE_MAQUINA or nome.endswith('$') or re.match(r'(dwm|umfd)-\d+$', nome) or not re.fullmatch(r'[^,"<>\x00-\x1f]{1,80}', nome):
        return None
    return nome


def anotar(db, cfg, eventos, fonte, proprios=()):
    """Guarda quem entrou e apaga quem saiu. Um aviso atrasado não passa por cima de um mais novo. Devolve quantos valeram."""
    agora, valeram = time.time(), 0
    redes, fora = util.ler_redes(cfg.redes), util.ler_redes(cfg.login_ignorar_enderecos)
    for e in list(eventos)[:MAXIMO]:
        if not isinstance(e, dict):
            continue
        ip, usuario = str(e.get('ip') or '').strip(), pessoa(e.get('usuario'))
        if ip.lower().startswith('::ffff:'):
            ip = ip[7:]
        try:
            ip, quando = str(ipaddress.ip_address(ip)), min(float(e.get('quando') or agora), agora)
        except (ValueError, TypeError, OverflowError):
            continue
        if not usuario or usuario in cfg.login_ignorar or ip in proprios or not util.em_redes(ip, redes) or util.em_redes(ip, fora) or not quando > agora - cfg.login_validade:
            continue
        if e.get('tipo') == 'saiu':
            # a linha fica, sem nome: sem ela, o outro firewall do par traria de volta quem já saiu
            valeram += db.execute("UPDATE presenca SET usuario = '', quando = ? WHERE ip = ? AND usuario = ? AND quando <= ?", (quando, ip, usuario, quando)).rowcount
        else:
            valeram += db.execute('INSERT INTO presenca VALUES (?, ?, ?, ?, ?) ON CONFLICT(ip) DO UPDATE SET usuario = excluded.usuario, quando = excluded.quando, '
                                  'fonte = excluded.fonte, mac = excluded.mac WHERE excluded.quando >= quando', (ip, usuario, quando, fonte, '')).rowcount
    banco.guardar_estado(db, 'presenca_' + fonte, {'visto': agora})
    db.commit()
    return valeram


def atuais(db, cfg, macs):
    """Endereço -> usuário de quem ainda vale. Se outro aparelho pegou o endereço, o nome de antes não serve para ele."""
    saida = {}
    for l in banco.linhas(db, 'SELECT * FROM presenca'):
        mac = macs.get(l['ip'], '')
        if l['quando'] < time.time() - cfg.login_validade:
            db.execute('DELETE FROM presenca WHERE ip = ? AND quando = ?', (l['ip'], l['quando']))
            continue
        if not l['usuario']:
            continue
        if mac and l['mac'] and mac != l['mac']:
            db.execute("UPDATE presenca SET usuario = '' WHERE ip = ? AND quando = ?", (l['ip'], l['quando']))
            continue
        if mac and not l['mac']:
            db.execute('UPDATE presenca SET mac = ? WHERE ip = ? AND quando = ?', (mac, l['ip'], l['quando']))
        saida[l['ip']] = l['usuario']
    return saida


def juntar(db, cfg, recebidas, proprios=()):
    """O que o outro firewall do par sabe. Vale o login mais recente de cada endereço."""
    redes, agora = util.ler_redes(cfg.redes), time.time()
    for l in recebidas[:MAXIMO] if isinstance(recebidas, list) else []:
        if not isinstance(l, dict) or not isinstance(l.get('quando'), (int, float)) or not agora - cfg.login_validade < l['quando'] <= agora + 300:
            continue
        ip, usuario = str(l.get('ip')), pessoa(l.get('usuario')) or ''
        if util.endereco(ip) and util.em_redes(ip, redes) and ip not in proprios:
            db.execute('INSERT INTO presenca VALUES (?, ?, ?, ?, ?) ON CONFLICT(ip) DO UPDATE SET usuario = excluded.usuario, quando = excluded.quando, fonte = excluded.fonte, mac = excluded.mac '
                       'WHERE excluded.quando > quando', (ip, usuario, l['quando'], str(l.get('fonte'))[:20], ''))
    db.commit()


# RADIUS: o ponto de acesso ou o switch conta quando alguém entra e sai (RFC 2866)

def ler_contabilidade(pacote, segredo, macs=None):
    """Devolve (evento ou None, resposta). Levanta ValueError se o pacote não foi assinado com o segredo combinado."""
    if len(pacote) < 20 or not segredo:
        raise ValueError('pacote curto')
    codigo, numero, tamanho = struct.unpack('!BBH', pacote[:4])
    if codigo != 4 or not 20 <= tamanho <= len(pacote):
        raise ValueError('não é contabilidade')
    segredo, pacote = segredo.encode(), pacote[:tamanho]
    if not hmac.compare_digest(hashlib.md5(pacote[:4] + bytes(16) + pacote[20:] + segredo).digest(), pacote[4:20]):  # o RADIUS define MD5
        raise ValueError('segredo diferente')
    campos, i = {}, 20
    while i + 2 <= tamanho:
        tipo, n = pacote[i], pacote[i + 1]
        if n < 2 or i + n > tamanho:
            raise ValueError('atributo inválido')
        campos.setdefault(tipo, pacote[i + 2:i + n])
        i += n
    cab = struct.pack('!BBH', 5, numero, 20)
    resposta = cab + hashlib.md5(cab + pacote[4:20] + segredo).digest()
    situacao = int.from_bytes(campos.get(40, b''), 'big')
    ip = str(ipaddress.ip_address(campos[8])) if len(campos.get(8, b'')) == 4 else str(ipaddress.ip_address(campos[168])) if len(campos.get(168, b'')) == 16 else ''
    if not ip and campos.get(31):
        aparelho = re.sub(r'[^0-9a-f]', '', campos[31].decode('latin-1').lower())[:12]
        ip = next((e for e, m in (macs or {}).items() if m.replace(':', '') == aparelho), '')
    if situacao not in (1, 2, 3) or not ip or not campos.get(1):
        return None, resposta
    return {'usuario': campos[1].decode('utf-8', 'replace'), 'ip': ip, 'tipo': 'saiu' if situacao == 2 else 'entrou'}, resposta


class Radius:
    """Escuta a contabilidade. Só responde a quem está na lista e assina com o segredo."""
    def __init__(self, porta=1813):
        self.s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            self.s.bind(('0.0.0.0', porta))  # a regra do firewall só abre a porta para os clientes cadastrados
        except OSError:
            self.s.close()
            raise

    def atender(self, db, cfg, macs, proprios, espera=1.0):
        """Lê o que chegar nesse tempo. Devolve o problema, se houver."""
        fim, problema, clientes = time.time() + espera, None, util.ler_redes(cfg.login_radius_clientes)
        while (resta := fim - time.time()) > 0 and select.select([self.s], [], [], resta)[0]:
            pacote, de = self.s.recvfrom(4096)
            if not util.em_redes(de[0], clientes):
                continue
            try:
                evento, resposta = ler_contabilidade(pacote, cfg.login_radius_segredo, macs)
            except ValueError as erro:
                problema = 'pacote de %s recusado: %s' % (de[0], erro)
                continue
            if evento:
                anotar(db, cfg, [evento], 'radius', proprios)
            self.s.sendto(resposta, de)
        return problema

    def fechar(self):
        self.s.close()


# Grupos do AD

def servidor_ldap(cfg):
    for s in cfg.xml.findall('system/authserver'):
        if s.findtext('name') == cfg.login_diretorio and (s.findtext('type') or '').startswith('ldap'):
            return {f.tag: (f.text or '').strip() for f in s}
    return None


def ler_grupos(cfg, nomes):
    """Membros de cada grupo do AD, contando grupo dentro de grupo e o grupo principal da conta."""
    from ldap3 import AUTO_BIND_NO_TLS, AUTO_BIND_TLS_BEFORE_BIND, NONE, SUBTREE, Connection, Server, Tls
    from ldap3.core.exceptions import LDAPException
    from ldap3.utils.conv import escape_filter_chars as seguro
    s = servidor_ldap(cfg)
    if s is None:
        raise ValueError('escolha um servidor LDAP nos ajustes de Login do Windows')
    tipo, grupos = s.get('ldap_urltype', ''), {}
    cifrado = 'Standard' not in tipo
    # com a versão dita aqui, vale a conferência comum de autoridade e nome, igual à do login do OPNsense; sem ela, o Python recusa autoridades internas mais antigas
    tls = Tls(validate=ssl.CERT_REQUIRED, version=ssl.PROTOCOL_TLS_CLIENT, ca_certs_file=CERTIFICADOS) if cifrado else None
    campo = s.get('ldap_attr_user') or 'sAMAccountName'
    try:
        servidor = Server(s['host'], port=int(s.get('ldap_port') or (636 if cifrado and 'StartTLS' not in tipo else 389)), use_ssl=cifrado and 'StartTLS' not in tipo, tls=tls, get_info=NONE, connect_timeout=5)
        with Connection(servidor, s.get('ldap_binddn') or None, s.get('ldap_bindpw') or None, read_only=True, receive_timeout=15, auto_referrals=False,
                        auto_bind=AUTO_BIND_TLS_BEFORE_BIND if 'StartTLS' in tipo else AUTO_BIND_NO_TLS) as c:
            def buscar(filtro, campos):
                return [r for r in c.extend.standard.paged_search(s.get('ldap_basedn', ''), filtro, SUBTREE, attributes=campos, paged_size=500, generator=True) if r.get('type') == 'searchResEntry']

            def um(r, nome):
                v = r['attributes'].get(nome) or ''
                return str(v[0] if isinstance(v, list) else v)
            for nome in nomes:
                membros = set()
                for g in buscar('(&(objectClass=group)(|(cn=%s)(sAMAccountName=%s)))' % (seguro(nome), seguro(nome)), ['objectSid']):
                    sid = g['raw_attributes'].get('objectSid') or [b'']
                    principal = '(primaryGroupID=%d)' % int.from_bytes(sid[0][-4:], 'little') if len(sid[0]) >= 12 else ''
                    filtro = '(&(objectClass=user)(!(objectClass=computer))(|(memberOf:%s:=%s)%s))' % (EM_CADEIA, seguro(g['dn']), principal)
                    membros |= {p for p in (pessoa(um(r, campo)) for r in buscar(filtro, [campo])) if p}
                grupos[nome] = sorted(membros)
    except (LDAPException, KeyError) as erro:
        raise ValueError('o servidor LDAP não respondeu como esperado: %s' % (str(erro)[:150] or type(erro).__name__)) from None
    return grupos


def atualizar_grupos(db, cfg):
    """De dez em dez minutos, ou logo que uma regra citar um nome novo. Se o AD não responder, vale o que já se sabia."""
    if not (cfg.login and cfg.login_diretorio):
        return None
    locais = {(g.findtext('name') or '').lower() for g in cfg.xml.findall('system/group')}
    nomes = sorted({n.strip().lower() for p in cfg.politicas for n in (p.get('usuarios') or '').split(',') if n.strip()} - locais)
    antes = banco.ler_estado(db, 'grupos_ad') or {}
    if antes.get('nomes') == nomes and time.time() - antes.get('quando', 0) < 600:
        return antes.get('erro')
    try:
        novo = {'nomes': nomes, 'quando': time.time(), 'grupos': {n: m for n, m in ler_grupos(cfg, nomes).items() if m}, 'erro': None}
    except ValueError as erro:
        novo = {'nomes': nomes, 'quando': time.time() - 540, 'grupos': antes.get('grupos') or {}, 'erro': str(erro)}
    banco.guardar_estado(db, 'grupos_ad', novo)
    db.commit()
    return novo['erro']
