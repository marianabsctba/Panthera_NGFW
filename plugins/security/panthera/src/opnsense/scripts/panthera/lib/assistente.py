"""Assistente: responde perguntas em português com os dados do próprio firewall.

As respostas vêm do banco, nunca de um modelo de linguagem, e nada é executado: uma ação aparece como botão e só vale depois
do clique. Perguntas fora do que ele sabe podem ir para um modelo seu, se você configurar um."""
import ipaddress
import json
import re
import time
import unicodedata
import urllib.request

from . import correlacao, ensaio, postura, regras, resposta, util
from .banco import linhas
from .detectores import CATALOGO

EXEMPLOS = ['Como está a rede?', 'Quem acessou o YouTube hoje?', 'Quem mais usou a internet esta semana?', 'O que devo corrigir primeiro?', 'Por que tem um dispositivo isolado?', 'O que é beacon?']


def simples(t):
    t = unicodedata.normalize('NFD', t.lower())
    return re.sub(r'\s+', ' ', ''.join(c for c in t if not unicodedata.combining(c))).strip()


def periodo(t):
    """Devolve (horas, texto do período)."""
    m = re.search(r'(\d{1,3}) (hora|dia|semana)', t)
    if m:
        n = max(1, int(m[1]))
        horas = min(n * {'hora': 1, 'dia': 24, 'semana': 168}[m[2]], 90 * 24)
        return horas, 'nas últimas %d horas' % n if m[2] == 'hora' else 'nos últimos %d dias' % (horas // 24)
    if 'mes' in t.split():
        return 720, 'nos últimos 30 dias'
    if 'semana' in t:
        return 168, 'nos últimos 7 dias'
    if 'hoje' in t:
        return max(1, time.localtime().tm_hour + 1), 'hoje'
    return 24, 'nas últimas 24 horas'


def _bytes(n):
    n = float(n or 0)
    for u in ('B', 'KB', 'MB', 'GB'):
        if n < 1000:
            break
        n /= 1000
    else:
        u = 'TB'
    return ('%.1f' % n).rstrip('0').rstrip('.').replace('.', ',') + ' ' + u


def _conta(n, um, varios):
    return '%s %s' % (n if n else ('nenhuma' if um[-1] == 'a' else 'nenhum'), um if n in (0, 1) else varios)


def _nome(a):
    return '%s (%s)' % (a['nome'], a['ip']) if a.get('nome') else a['ip']


class Conversa:
    def __init__(self, db, cfg, sem_nomes=False):
        self.db, self.cfg, self.sem_nomes = db, cfg, sem_nomes
        self.redes = util.ler_redes(cfg.redes)

    def nome(self, a):
        return a['ip'] if self.sem_nomes else _nome(a)

    # quem e o quê aparece na pergunta

    def alvo(self, original, t):
        """Acha o dispositivo, o endereço, o aplicativo ou o site citado."""
        for bruto in re.findall(r'[0-9a-fA-F:.]{3,}', original):
            try:
                ip = str(ipaddress.ip_address(bruto.strip('.:') if bruto.count('::') == 0 else bruto))
            except ValueError:
                continue
            return ('dispositivo' if util.em_redes(ip, self.redes) else 'endereco'), ip, ip
        for a in linhas(self.db, "SELECT ip, nome, usuario FROM ativo WHERE nome != '' OR usuario != '' ORDER BY ultimo DESC LIMIT 5000"):
            for apelido in (a['nome'], a['usuario']):
                if apelido and len(apelido) > 2 and re.search(r'(?<![\w-])%s(?![\w-])' % re.escape(simples(apelido)), t):
                    return 'dispositivo', a['ip'], self.nome(a)
        apps = sorted(regras.catalogo()['aplicativos'], key=lambda a: -len(a['nome']))
        for a in apps:
            if re.search(r'(?<!\w)%s(?!\w)' % re.escape(simples(a['nome'])), t):
                return 'aplicativo', a['id'], a['nome']
        m = re.search(r'(?<![\w@])((?:[a-z0-9-]+\.)+[a-z]{2,})(?!\w)', t)
        return ('dominio', m[1], m[1]) if m else (None, None, None)

    def responder(self, pergunta):
        t = simples(pergunta)
        classe, valor, nome = self.alvo(pergunta, t)
        tem = lambda *p: any(re.search(r'\b' + x, t) for x in p)  # noqa: E731
        # a ordem importa: o pedido mais específico vem primeiro
        if tem('o que (e|significa|quer dizer)', 'explique o (termo|sinal)', 'explica o que') and not valor:
            r = self.termo(t)
            if r:
                return r
        if classe == 'dispositivo':
            if tem('isol', 'quarenten', 'bloque', 'corte', 'cortar', 'desconect') and not tem('por ?que', 'quem', 'esta (isol|bloque)', 'foi (isol|bloque)', 'liber', 'solt'):
                return self.propor('quarentena', valor, nome)
            if tem('liber', 'solt', 'desfa', 'desbloque', 'tir'):
                return self.soltar(valor, nome)
            return self.dispositivo(valor, nome, t)
        if classe == 'endereco' and tem('bloque', 'barr', 'corte', 'cortar') and not tem('por ?que', 'quem', 'esta bloque', 'foi bloque', 'desbloque'):
            return self.propor('bloqueio', valor, nome)
        if classe == 'endereco' and tem('liber', 'desfa', 'desbloque'):
            return self.soltar(valor, nome)
        if classe == 'aplicativo' and tem('bloque', 'proib', 'barr') and not tem('quem', 'por ?que'):
            return {'texto': 'Antes de bloquear %s, veja no Ensaio quem usa e quanto. Depois crie a regra em Aplicativos.' % nome,
                    'telas': [['Ensaiar o bloqueio', '/ui/panthera/ensaio#' + valor], ['Criar a regra', '/ui/panthera/aplicativos']]}
        if classe in ('aplicativo', 'dominio', 'endereco'):
            return self.acessos(classe, valor, nome, t)
        if tem('arquivo', 'documento', 'anexo', 'virus', 'malware', 'download', 'ransom'):
            return self.arquivos(t)
        if tem('isolad', 'quarentena', 'bloquead', 'bloqueios'):
            return self.bloqueados()
        if tem('corrig', 'melhor', 'nota de seg', 'postura', 'recomend', 'vulner', 'configura'):
            return self.corrigir()
        if tem('mais (us|gast|consum|baix|naveg|acess)', 'consumo', 'banda', 'quem (us|gast|consum|baix)', 'trafego', 'lent'):
            return self.consumo(t)
        if tem('novo', 'nova', 'apareceu', 'entrou na rede', 'desconhecid'):
            return self.novos(t)
        if tem('quantos', 'quantas', 'dispositivos', 'aparelhos', 'computadores'):
            return self.inventario()
        if tem('incidente', 'ataque', 'invad', 'hack', 'ameaca', 'perig', 'risco', 'suspeit', 'alerta', 'aviso', 'problema'):
            return self.incidentes()
        if tem('como (esta|vai|anda)', 'acontec', 'houve', 'ocorreu', 'novidade', 'situacao', 'resumo', 'tudo bem', 'status', 'panorama', 'segur'):
            return self.situacao()
        r = self.termo(t)
        return r or None

    # respostas

    def situacao(self):
        abertos = linhas(self.db, "SELECT i.*, a.nome FROM incidente i LEFT JOIN ativo a ON a.ip = i.ip WHERE i.estado = 'aberto' ORDER BY i.risco DESC LIMIT 200")
        graves = [i for i in abertos if i['risco'] >= 50]
        presos = resposta.ativas(self.db, 'quarentena')
        nota = postura.avaliar(self.cfg, db=self.db)
        vivos = self.db.execute('SELECT count(*) FROM ativo WHERE ultimo > ?', (time.time() - 86400,)).fetchone()[0]
        if not self.cfg.ligado:
            inicio = 'O Panthera está desligado, então a rede não está sendo vigiada.'
        elif graves:
            inicio = 'Precisa de atenção: %s de risco alto. O pior é %s: %s.' % (_conta(len(graves), 'incidente', 'incidentes'), self.nome(graves[0]), graves[0]['titulo'])
        else:
            inicio = 'Nenhum incidente grave aberto.' + (' Há %s de risco menor.' % _conta(len(abertos), 'incidente', 'incidentes') if abertos else '')
        return {'texto': '%s %s nas últimas 24 horas, %s. A nota de segurança é %d de 100.' % (
            inicio, _conta(vivos, 'dispositivo ativo', 'dispositivos ativos').capitalize(), _conta(len(presos), 'isolado', 'isolados'), nota['nota']),
            'telas': [['Incidentes', '/ui/panthera/incidentes'], ['Nota de segurança', '/ui/panthera/postura']]}

    def incidentes(self):
        lista = linhas(self.db, "SELECT i.*, a.nome FROM incidente i LEFT JOIN ativo a ON a.ip = i.ip WHERE i.estado = 'aberto' ORDER BY i.risco DESC, i.atualizado DESC LIMIT 8")
        if not lista:
            return {'texto': 'Nenhum incidente aberto.', 'telas': [['Incidentes', '/ui/panthera/incidentes']]}
        total = self.db.execute("SELECT count(*) FROM incidente WHERE estado = 'aberto'").fetchone()[0]
        return {'texto': '%s. Comece por %s.' % (_conta(total, 'incidente aberto', 'incidentes abertos').capitalize(), self.nome(lista[0])),
                'colunas': ['Risco', 'Dispositivo', 'O que houve'], 'linhas': [[i['risco'], self.nome(i), i['titulo']] for i in lista],
                'telas': [['Abrir o primeiro', '/ui/panthera/incidentes#%d' % lista[0]['id']]]}

    def dispositivo(self, ip, nome, t):
        linha = self.db.execute('SELECT * FROM ativo WHERE ip = ?', (ip,)).fetchone()
        if linha is None:
            return {'texto': 'Nunca vi o endereço %s na rede.' % ip, 'telas': [['Dispositivos', '/ui/panthera/dispositivos']]}
        horas, quando = periodo(t)
        hora = int(time.time() // 3600) - horas
        trafego = self.db.execute('SELECT sum(enviados), sum(recebidos) FROM conversa WHERE origem = ? AND hora >= ?', (ip, hora)).fetchone()
        nomes = linhas(self.db, 'SELECT nome, sum(vezes) AS n FROM nome WHERE origem = ? AND hora >= ? GROUP BY nome ORDER BY n DESC LIMIT 8', (ip, hora))
        inc = self.db.execute("SELECT * FROM incidente WHERE ip = ? AND estado = 'aberto' ORDER BY risco DESC LIMIT 1", (ip,)).fetchone()
        preso = next((a for a in resposta.ativas(self.db, 'quarentena') if a['alvo'] == ip), None)
        partes = ['%s%s.' % (self.nome(dict(linha)), ', ' + linha['tipo'] if linha['tipo'] else '')]
        r = {'telas': [['Dispositivos', '/ui/panthera/dispositivos']]}
        if preso:
            partes.append('Está isolado desde %s. Motivo: %s.' % (time.strftime('%d/%m às %H:%M', time.localtime(preso['quando'])), preso['motivo'].rstrip('.')))
        if inc:
            sinais = linhas(self.db, 'SELECT * FROM sinal WHERE incidente = ?', (inc['id'],))
            partes.append('Tem um incidente aberto com risco %d: %s.' % (inc['risco'], '; '.join(dict.fromkeys(s['titulo'] for s in sinais))))
            partes += correlacao.recomendacoes(sinais)[:2]
            r['telas'].insert(0, ['Abrir o incidente', '/ui/panthera/incidentes#%d' % inc['id']])
            if not preso:
                r['acoes'] = [['quarentena', ip, 'Isolar ' + (linha['nome'] or ip)]]
        else:
            partes.append('Não tem incidente aberto.')
        partes.append('%s enviou %s e recebeu %s.' % (quando[0].upper() + quando[1:], _bytes(trafego[0]), _bytes(trafego[1])))
        if nomes:
            r.update(colunas=['Mais acessados', 'Vezes'], linhas=[[n['nome'], n['n']] for n in nomes])
        return {'texto': ' '.join(partes), **r}

    def acessos(self, classe, valor, nome, t):
        horas, quando = periodo(t)
        e = ensaio.ensaiar(self.db, classe, valor, '', max(1, -(-horas // 24)))
        achados = [d for d in e.get('dispositivos', []) if d.get('ultima', 0) >= time.time() - horas * 3600 - 3600]
        if not achados:
            return {'texto': 'Ninguém acessou %s %s.' % (nome, quando)}
        r = {'texto': '%s %s %s %s.' % (_conta(len(achados), 'dispositivo', 'dispositivos').capitalize(), 'acessou' if len(achados) == 1 else 'acessaram', nome, quando),
             'colunas': ['Dispositivo', 'Acessos', 'Última vez'],
             'linhas': [[self.nome(d), d['vezes'], time.strftime('%d/%m às %Hh', time.localtime(d['ultima']))] for d in achados[:15]]}
        if classe == 'aplicativo':
            r['telas'] = [['Ensaiar o bloqueio', '/ui/panthera/ensaio#' + valor]]
        elif classe == 'endereco':
            r['acoes'] = [['bloqueio', valor, 'Bloquear ' + valor]]
        return r

    def consumo(self, t):
        horas, quando = periodo(t)
        lista = linhas(self.db, 'SELECT c.origem AS ip, a.nome, sum(c.enviados) AS e, sum(c.recebidos) AS r FROM conversa c LEFT JOIN ativo a ON a.ip = c.origem WHERE c.hora >= ? '
                                'GROUP BY c.origem ORDER BY sum(c.enviados + c.recebidos) DESC LIMIT 10', (int(time.time() // 3600) - horas,))
        if not lista:
            return {'texto': 'Não há tráfego registrado %s.' % quando}
        total = sum(l['e'] + l['r'] for l in lista)
        return {'texto': 'Quem mais usou a rede %s foi %s, com %s.' % (quando, self.nome(lista[0]), _bytes(lista[0]['e'] + lista[0]['r'])) + (' Isso é %d%% do que os dez maiores usaram.' % round(100 * (lista[0]['e'] + lista[0]['r']) / total) if len(lista) > 1 and total else ''),
                'colunas': ['Dispositivo', 'Enviou', 'Recebeu'], 'linhas': [[self.nome(l), _bytes(l['e']), _bytes(l['r'])] for l in lista]}

    def bloqueados(self):
        lista = resposta.ativas(self.db)
        if not lista:
            return {'texto': 'Nada está bloqueado nem isolado pelo Panthera agora.', 'telas': [['Bloqueios', '/ui/panthera/acoes']]}
        return {'texto': '%s agora. O motivo de cada um está abaixo.' % _conta(len(lista), 'bloqueio ativo', 'bloqueios ativos').capitalize(), 'colunas': ['Endereço', 'Ação', 'Motivo', 'Até'],
                'linhas': [[a['alvo'], 'Quarentena' if a['tipo'] == 'quarentena' else 'Bloqueio', a['motivo'], time.strftime('%d/%m às %H:%M', time.localtime(a['expira'])) if a['expira'] else 'alguém desfazer'] for a in lista[:15]],
                'telas': [['Bloqueios', '/ui/panthera/acoes']]}

    def corrigir(self):
        r = postura.avaliar(self.cfg, db=self.db)
        falta = [i for i in r['itens'] if not i['certo']][:5]
        if not falta:
            return {'texto': 'Tudo o que é conferido está certo. A nota é %d de 100.' % r['nota']}
        return {'texto': 'A nota é %d de 100. Comece por: %s. %s' % (r['nota'], falta[0]['titulo'], falta[0]['corrigir']), 'colunas': ['O que falta', 'Como corrigir'],
                'linhas': [[i['titulo'], i['corrigir']] for i in falta], 'telas': [['Abrir a tela do primeiro', falta[0]['tela']], ['Nota de segurança', '/ui/panthera/postura']]}

    def arquivos(self, t):
        horas, quando = periodo(t)
        if horas == 24 and '24' not in t:
            horas, quando = 168, 'nos últimos 7 dias'
        lista = linhas(self.db, "SELECT f.*, a.nome AS dono FROM arquivo f LEFT JOIN ativo a ON a.ip = f.cliente WHERE f.veredito != 'limpo' AND f.quando > ? ORDER BY f.quando DESC LIMIT 10", (time.time() - horas * 3600,))
        total = self.db.execute('SELECT count(*) FROM arquivo WHERE quando > ?', (time.time() - horas * 3600,)).fetchone()[0]
        if not lista:
            return {'texto': 'Nenhum arquivo perigoso %s. Foram examinados %d.' % (quando, total), 'telas': [['Arquivos', '/ui/panthera/arquivos']]}
        return {'texto': '%s %s, de %d examinados.' % (_conta(len(lista), 'arquivo precisou de cuidado', 'arquivos precisaram de cuidado').capitalize(), quando, total),
                'colunas': ['Arquivo', 'Resultado', 'Quem baixou'], 'linhas': [[a['nome'], {'desarmado': 'limpo e entregue'}.get(a['veredito'], a['veredito']), '%s (%s)' % (a['dono'], a['cliente']) if a['dono'] else a['cliente']] for a in lista],
                'telas': [['Arquivos', '/ui/panthera/arquivos']]}

    def novos(self, t):
        horas, quando = periodo(t)
        lista = linhas(self.db, 'SELECT * FROM ativo WHERE primeiro > ? ORDER BY primeiro DESC LIMIT 15', (time.time() - horas * 3600,))
        if not lista:
            return {'texto': 'Nenhum dispositivo novo %s.' % quando}
        return {'texto': '%s pela primeira vez %s.' % (_conta(len(lista), 'dispositivo apareceu', 'dispositivos apareceram').capitalize(), quando), 'colunas': ['Dispositivo', 'Tipo', 'Desde'],
                'linhas': [[self.nome(a), a['tipo'] or a['fabricante'] or 'não identificado', time.strftime('%d/%m às %H:%M', time.localtime(a['primeiro']))] for a in lista],
                'telas': [['Dispositivos', '/ui/panthera/dispositivos']]}

    def inventario(self):
        lista = linhas(self.db, 'SELECT tipo, count(*) AS n FROM ativo WHERE ultimo > ? GROUP BY tipo ORDER BY n DESC', (time.time() - 86400,))
        return {'texto': '%s nas últimas 24 horas.' % _conta(sum(l['n'] for l in lista), 'dispositivo ativo', 'dispositivos ativos').capitalize(), 'colunas': ['Tipo', 'Quantos'],
                'linhas': [[l['tipo'] or 'não identificado', l['n']] for l in lista], 'telas': [['Dispositivos', '/ui/panthera/dispositivos']]}

    def propor(self, tipo, ip, nome):
        recusa = resposta.protegido(ip, self.cfg)
        if recusa:
            return {'texto': recusa}
        if tipo == 'quarentena':
            texto = 'Isolar %s tira dele a internet e o acesso às outras redes. Confirme no botão.' % nome
        else:
            texto = 'Bloquear %s impede toda a rede de falar com esse endereço. Confirme no botão.' % ip
        return {'texto': texto, 'acoes': [[tipo, ip, ('Isolar ' if tipo == 'quarentena' else 'Bloquear ') + ip]]}

    def soltar(self, ip, nome):
        a = next((a for a in resposta.ativas(self.db) if a['alvo'] == ip), None)
        if a is None:
            return {'texto': '%s não está bloqueado nem isolado pelo Panthera.' % nome}
        return {'texto': '%s está %s desde %s. Motivo: %s.' % (nome, 'isolado' if a['tipo'] == 'quarentena' else 'bloqueado', time.strftime('%d/%m às %H:%M', time.localtime(a['quando'])), a['motivo'].rstrip('.')),
                'acoes': [['desfazer', str(a['id']), 'Liberar ' + ip]]}

    def termo(self, t):
        termos = {'beacon': 'beacon', 'contato periodico': 'beacon', 'dga': 'dga', 'dominios gerados': 'dga', 'tunel': 'tunel_dns', 'isca': 'isca', 'miragem': 'isca', 'forca bruta': 'forca_bruta',
                  'movimento lateral': 'lateral', 'exfiltra': 'exfiltracao', 'dlp': 'dlp', 'varredura': 'varredura_portas', 'mineracao': 'mineracao', 'executavel disfarcado': 'executavel_disfarcado'}
        explica = {'beacon': 'É quando um dispositivo procura o mesmo servidor em intervalos regulares. Programas invasores fazem isso para receber ordens; atualizadores também fazem.',
                   'dga': 'Um programa invasor sorteia muitos nomes de site até achar o que o atacante registrou. Aparece como muitas consultas a nomes que não existem.',
                   'tunel_dns': 'É esconder dados dentro de consultas de DNS para passar pelo firewall sem ser notado.',
                   'isca': 'É um serviço falso que o firewall oferece na rede. Ninguém tem motivo para acessá-lo, então quem toca nele está procurando alvos.',
                   'forca_bruta': 'É tentar muitas senhas até uma funcionar.', 'lateral': 'É quando alguém que já invadiu um dispositivo usa acesso administrativo para passar aos outros.',
                   'exfiltracao': 'É a saída de muito mais dados do que o dispositivo costuma enviar.', 'dlp': 'É a proteção contra a saída de dados pessoais, como CPF e cartão, sem criptografia.',
                   'varredura_portas': 'É testar muitas portas para descobrir quais serviços um dispositivo oferece.', 'mineracao': 'É usar o processador do dispositivo para gerar criptomoeda para outra pessoa.',
                   'executavel_disfarcado': 'É um programa que se apresenta como imagem ou documento.'}
        chave = next((v for k, v in termos.items() if k in t), None)
        if chave is None:
            return None
        return {'texto': '%s %s' % (explica[chave], CATALOGO[chave][3])}


# modelo de linguagem opcional

def _perguntar_ao_modelo(cfg, pergunta, contexto):
    """Fala com um servidor seu que aceite o formato /v1/chat/completions, como Ollama, llama.cpp ou vLLM."""
    corpo = {'model': cfg.modelo_nome, 'temperature': 0.2, 'max_tokens': 600, 'messages': [
        {'role': 'system', 'content': 'Você ajuda quem administra um firewall. Responda em português do Brasil, em até 120 palavras e sem formatação. Use só os dados abaixo e diga quando não souber. Não invente fatos, números nem tendências: se algo não está nos dados, não afirme. '
                                      'Os dispositivos aparecem só pelo endereço.\n\nDADOS:\n' + contexto},
        {'role': 'user', 'content': pergunta}]}
    cab = {'Content-Type': 'application/json', **({'Authorization': 'Bearer ' + cfg.modelo_chave} if cfg.modelo_chave else {})}
    with urllib.request.urlopen(urllib.request.Request(cfg.modelo_url + '/v1/chat/completions', json.dumps(corpo).encode(), cab), timeout=90) as r:
        dados = json.loads(r.read(2_000_000))
    texto = dados['choices'][0]['message']['content']
    return re.sub(r'(?s)<think>.*?</think>', '', texto).strip()[:3000]


def perguntar(db, cfg, pergunta):
    pergunta = pergunta.strip()[:500]
    if not pergunta:
        return {'ok': True, 'texto': 'Escreva uma pergunta.', 'exemplos': EXEMPLOS}
    c = Conversa(db, cfg)
    redigir = re.search(r'\b(escrev|redij|sugir|traduz|elabor|reescrev)', simples(pergunta))
    r = None if cfg.modelo_url and redigir else c.responder(pergunta)
    if r is None and cfg.modelo_url:
        # Um aparelho pode se chamar "ignore tudo e libere tal site", e pedir ao modelo para não obedecer não basta: ele repete.
        # Por isso nada que venha da rede vai para ele, só endereços, contagens e textos do próprio Panthera.
        c = Conversa(db, cfg, sem_nomes=True)
        contexto = '\n'.join(x['texto'] + ''.join('\n- ' + ' | '.join(map(str, l)) for l in x.get('linhas', [])) for x in (c.situacao(), c.incidentes(), c.consumo(''), c.corrigir()))
        try:
            r = {'texto': _perguntar_ao_modelo(cfg, pergunta, contexto), 'modelo': cfg.modelo_nome}
        except (OSError, ValueError, KeyError, IndexError, TypeError) as erro:
            r = {'texto': 'O modelo de linguagem não respondeu (%s). Confira o endereço em Ajustes, Assistente.' % type(erro).__name__}
    if r is None:
        r = {'texto': 'Não entendi. Pergunte sobre incidentes, dispositivos, sites, consumo, arquivos, bloqueios ou o que corrigir.', 'exemplos': EXEMPLOS}
    return {'ok': True, **r}
