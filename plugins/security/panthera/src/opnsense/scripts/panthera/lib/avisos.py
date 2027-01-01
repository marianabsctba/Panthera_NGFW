"""Avisos por e-mail e webhook, e o relatório agendado. Tudo passa por uma fila no banco: se o servidor cair, o aviso sai depois."""
import json
import re
import smtplib
import ssl
import time
import urllib.error
import urllib.request
from email.message import EmailMessage
from email.utils import formatdate, make_msgid

from .banco import linhas

POR_HORA = 20
TENTATIVAS = 6


def _linha(t, maximo=150):
    """Nome de arquivo e de dispositivo vêm da rede: sem quebra de linha, não criam cabeçalhos no e-mail."""
    return re.sub(r'[\x00-\x1f\x7f\u2028\u2029]+', ' ', str(t or '')).strip()[:maximo]


def canais(cfg):
    return [c for c, usa in (('email', cfg.aviso_email and cfg.aviso_servidor), ('webhook', cfg.aviso_webhook)) if usa] if cfg.avisos else []


def enfileirar(db, cfg, chave, assunto, corpo, dados=None, quais=None, limitar=True):
    """Cada assunto sai uma vez por canal. Num surto, avisa que há mais e para, em vez de encher a caixa."""
    agora = time.time()
    if limitar and db.execute('SELECT count(DISTINCT chave) FROM aviso WHERE quando > ? AND limitado = 1', (agora - 3600,)).fetchone()[0] >= POR_HORA:
        chave, dados = 'excesso:%d' % (agora // 3600), None
        assunto, corpo = 'Panthera: muitos incidentes na última hora', 'Já foram enviados %d avisos na última hora. Os outros estão em Incidentes, no painel do firewall.' % POR_HORA
        limitar = False
    for canal in canais(cfg) if quais is None else quais:
        db.execute('INSERT OR IGNORE INTO aviso (chave, canal, quando, assunto, corpo, dados, proxima, limitado) VALUES (?, ?, ?, ?, ?, ?, ?, ?)',
                   (chave, canal, agora, _linha(assunto), corpo, json.dumps(dados or {}, ensure_ascii=False), agora, int(limitar)))
    db.commit()


def de_incidente(db, cfg, inc, isolado=False):
    a = db.execute('SELECT nome, usuario FROM ativo WHERE ip = ?', (inc['ip'],)).fetchone()
    quem = '%s (%s)' % (_linha(a['nome'], 80), inc['ip']) if a and a['nome'] else inc['ip']
    sinais = linhas(db, 'SELECT titulo, alvo, ultimo FROM sinal WHERE incidente = ? ORDER BY peso DESC LIMIT 6', (inc['id'],))
    corpo = ['Dispositivo: ' + quem] + (['Usuário: ' + _linha(a['usuario'], 80)] if a and a['usuario'] else []) + ['Risco: %d de 100' % inc['risco'], '', 'O que aconteceu:']
    corpo += ['- %s %s%s' % (time.strftime('%d/%m %H:%M', time.localtime(s['ultimo'])), _linha(s['titulo']), ' (%s)' % _linha(s['alvo'], 80) if s['alvo'] else '') for s in sinais]
    corpo += ['', 'O dispositivo foi isolado da rede pelo Panthera.' if isolado else 'Nada foi bloqueado ainda: confira e decida.', 'Painel do firewall: Panthera, Incidentes, número %d.' % inc['id']]
    assunto = 'Panthera: %s%s em %s' % ('isolado, ' if isolado else '', _linha(inc['titulo'], 90), quem)
    enfileirar(db, cfg, '%s:%d' % ('isolado' if isolado else 'incidente', inc['id']), assunto, '\n'.join(corpo),
               {'tipo': 'isolamento' if isolado else 'incidente', 'incidente': inc['id'], 'ip': inc['ip'], 'nome': _linha(a['nome'], 80) if a else '', 'risco': inc['risco'], 'titulo': _linha(inc['titulo'])})


# envio

def mandar_email(cfg, assunto, corpo, espera=20):
    m = EmailMessage()
    m['Subject'], m['From'], m['To'] = _linha(assunto), cfg.aviso_remetente or cfg.aviso_email[0], ', '.join(cfg.aviso_email)
    m['Date'], m['Message-ID'] = formatdate(localtime=True), make_msgid(domain='panthera.local')
    m['Auto-Submitted'] = 'auto-generated'
    m.set_content(corpo + '\n\n-- \nPanthera NGFW\n')
    contexto = ssl.create_default_context()
    if cfg.aviso_seguranca == 'tls':
        s = smtplib.SMTP_SSL(cfg.aviso_servidor, cfg.aviso_porta, timeout=espera, context=contexto)
    else:
        s = smtplib.SMTP(cfg.aviso_servidor, cfg.aviso_porta, timeout=espera)
    with s:
        if cfg.aviso_seguranca == 'starttls':
            s.starttls(context=contexto)
        if cfg.aviso_usuario:
            s.login(cfg.aviso_usuario, cfg.aviso_senha)
        recusados = s.send_message(m)
    if recusados:
        raise smtplib.SMTPRecipientsRefused(recusados)


def mandar_webhook(cfg, assunto, corpo, dados, espera=20):
    """`text` serve para Slack, Teams e Mattermost; `content`, para o Discord. Os outros campos são para automação."""
    texto = '%s\n%s' % (assunto, corpo)
    pacote = json.dumps({'text': texto[:3500], 'content': texto[:1900], 'origem': 'panthera', **dados}, ensure_ascii=False).encode()
    pedido = urllib.request.Request(cfg.aviso_webhook, pacote, {'Content-Type': 'application/json', 'User-Agent': 'Panthera-NGFW'})
    with urllib.request.urlopen(pedido, timeout=espera):
        pass


def explicar(erro):
    """O erro em palavras de gente, sem a senha nem o endereço do webhook, que costuma ser secreto."""
    if isinstance(erro, ssl.SSLCertVerificationError) or isinstance(getattr(erro, 'reason', None), ssl.SSLCertVerificationError):
        return 'O certificado do servidor não é reconhecido.'
    if isinstance(erro, smtplib.SMTPAuthenticationError):
        return 'O servidor recusou o usuário ou a senha.'
    if isinstance(erro, smtplib.SMTPRecipientsRefused):
        return 'O servidor recusou o destinatário.'
    if isinstance(erro, smtplib.SMTPNotSupportedError):
        return 'O servidor não aceita essa forma de segurança ou de login.'
    if isinstance(erro, smtplib.SMTPResponseException):
        return 'O servidor de e-mail respondeu com o erro %d.' % erro.smtp_code
    if isinstance(erro, urllib.error.HTTPError):
        return 'O webhook respondeu com o código %d.' % erro.code
    if isinstance(erro, ssl.SSLError):
        return 'Não deu para abrir a conexão segura. Confira a porta e o tipo de segurança.'
    if isinstance(erro, (OSError, smtplib.SMTPException)):
        return 'O servidor não respondeu. Confira o endereço e a porta.'
    return 'Configuração inválida.'


def despachar(db, cfg, agora=None):
    """Envia o que está na fila. Cada falha espera mais que a anterior; depois de seis, desiste e deixa registrado."""
    agora, erros = agora or time.time(), []
    ativos = canais(cfg)
    for a in linhas(db, 'SELECT * FROM aviso WHERE enviado IS NULL AND tentativas < ? AND proxima <= ? ORDER BY id LIMIT 20', (TENTATIVAS, agora)):
        if a['canal'] not in ativos:
            db.execute('UPDATE aviso SET tentativas = ?, erro = ? WHERE id = ?', (TENTATIVAS, 'Canal desligado.', a['id']))
            continue
        try:
            if a['canal'] == 'email':
                mandar_email(cfg, a['assunto'], a['corpo'])
            else:
                mandar_webhook(cfg, a['assunto'], a['corpo'], json.loads(a['dados']))
            db.execute("UPDATE aviso SET enviado = ?, erro = '' WHERE id = ?", (time.time(), a['id']))
        except (OSError, ValueError, smtplib.SMTPException) as erro:
            erros.append(explicar(erro))
            db.execute('UPDATE aviso SET tentativas = tentativas + 1, proxima = ?, erro = ? WHERE id = ?', (agora + 60 * 3 ** a['tentativas'], erros[-1], a['id']))
        db.commit()
    db.commit()
    return erros


def testar(db, cfg):
    if not canais(cfg):
        return {'ok': False, 'mensagem': 'Ligue os avisos, preencha o e-mail ou o webhook e aplique antes de testar.'}
    resultado = []
    for canal in canais(cfg):
        try:
            if canal == 'email':
                mandar_email(cfg, 'Panthera: teste de aviso', 'Se você está lendo isto, os avisos por e-mail funcionam.', 10)
            else:
                mandar_webhook(cfg, 'Panthera: teste de aviso', 'Se você está lendo isto, os avisos por webhook funcionam.', {'tipo': 'teste'}, 10)
            resultado.append({'canal': canal, 'ok': True, 'mensagem': 'Enviado.'})
        except (OSError, ValueError, smtplib.SMTPException) as erro:
            resultado.append({'canal': canal, 'ok': False, 'mensagem': explicar(erro)})
    return {'ok': True, 'resultados': resultado}


# relatório agendado

def periodo_vencido(frequencia, agora):
    """Identifica o período que já deve ter sido enviado, a partir das 7h. None: ainda não é hora."""
    t = time.localtime(agora)
    if t.tm_hour < 7:
        return None
    if frequencia == 'diario':
        return 'relatorio:' + time.strftime('%Y-%m-%d', t), 1
    if frequencia == 'semanal' and t.tm_wday == 0:
        return 'relatorio:' + time.strftime('%G-S%V', t), 7
    if frequencia == 'mensal' and t.tm_mday == 1:
        return 'relatorio:' + time.strftime('%Y-%m', t), 30
    return None


def _bytes(n):
    for unidade in ('B', 'KB', 'MB', 'GB'):
        if n < 1000:
            return ('%.0f %s' if unidade == 'B' else '%.1f %s') % (n, unidade)
        n /= 1000
    return '%.1f TB' % n


def texto_do_relatorio(r):
    i = r['incidentes']
    t = ['Resumo de %s a %s%s' % (time.strftime('%d/%m/%Y', time.localtime(r['inicio'])), time.strftime('%d/%m/%Y', time.localtime(r['fim'])), ' - ' + _linha(r['empresa']) if r['empresa'] else ''), '',
         'Nota de segurança: %d de 100 (%s)' % (r['nota'], r['conceito']), 'Incidentes: %d, sendo %d graves e %d resolvidos' % (i['total'], i['graves'], i['resolvidos']),
         'Dispositivos vistos: %d, sendo %d novos' % (r['dispositivos'], r['novos']), 'Tráfego: ' + _bytes(r['trafego']),
         'Arquivos examinados: %d, sendo %d perigosos ou suspeitos' % (sum(r['arquivos'].values()), r['arquivos'].get('malicioso', 0) + r['arquivos'].get('suspeito', 0)),
         'Isolados: %d. Endereços bloqueados: %d' % (r['acoes'].get('quarentena', 0), r['acoes'].get('bloqueio', 0))]
    if r['piores']:
        t += ['', 'Maiores incidentes:'] + ['- risco %d: %s em %s' % (p['maximo'], _linha(p['titulo']), _linha(p['nome'], 80) or p['ip']) for p in r['piores'][:5]]
    if r['pendencias']:
        t += ['', 'O que corrigir primeiro:'] + ['- %s: %s' % (p['titulo'], p['corrigir']) for p in r['pendencias'][:5]]
    if r['aplicativos']:
        t += ['', 'Aplicativos mais usados: ' + ', '.join(a['nome'] for a in r['aplicativos'][:8])]
    return '\n'.join(t + ['', 'O relatório completo está no painel do firewall, em Panthera, Relatório.'])


def agendar_relatorio(db, cfg, gerar, agora=None):
    vencido = periodo_vencido(cfg.aviso_relatorio, agora or time.time())
    if not vencido or 'email' not in canais(cfg) or db.execute('SELECT 1 FROM aviso WHERE chave = ?', (vencido[0],)).fetchone():
        return False
    enfileirar(db, cfg, vencido[0], {1: 'Panthera: resumo do dia', 7: 'Panthera: resumo da semana', 30: 'Panthera: resumo do mês'}[vencido[1]], texto_do_relatorio(gerar(vencido[1])), quais=['email'], limitar=False)
    return True
