# Arquitetura

```
rede ── Suricata ── panthera.json ── pantherad ── SQLite ── tela e API
             ▲                           │
             └── regras e hashes ────────┤
        pf ◄── tabelas ──────────────────┘
```

O **Suricata** inspeciona o tráfego e escreve um evento por conexão, consulta DNS, site e arquivo. O **pantherad** lê esses eventos, detecta, junta em incidentes e age pelas tabelas do **pf**. A tela conversa com ele pela API do OPNsense.

Com a limpeza ligada, os downloads feitos pelo proxy passam antes por outro processo, o **panthera_icap**, que limpa ou barra o arquivo na hora:

```
dispositivo ── Squid ── panthera_icap ── arquivo limpo
                             │
                             └── resultado ── pantherad
```

O mesmo processo olha os formulários enviados pelo proxy, para achar a senha da empresa em site falso, e recebe os anexos de e-mail do Postfix. Quem entrou no Windows chega por dois caminhos:

```
controlador de domínio ── Panthera-Login.ps1 ── API ──┐
                                                      ├── quem está em cada endereço ── regras
ponto de acesso Wi-Fi ── RADIUS ──────────────────────┘
```

## Onde está cada coisa

| Pasta | Conteúdo |
|---|---|
| `plugins/security/panthera` | O plugin: motor, tela, API e regras |
| `plugins/misc/theme-panthera` | O tema |
| `ferramentas` | Gera o tema a partir do tema padrão do OPNsense |
| `testes` | Testes do motor e medição de desempenho |
| `lab` | Máquina virtual e ataques simulados |

Dentro do plugin, o motor fica em `src/opnsense/scripts/panthera`:

| Arquivo | Papel |
|---|---|
| `pantherad.py` | Serviço que lê os eventos e mantém tudo atualizado |
| `pantheractl.py` | Comandos usados pela tela |
| `lib/detectores.py` | Um detector para cada comportamento, com os limites no topo |
| `lib/correlacao.py` | Junta sinais em incidentes e calcula o risco |
| `lib/resposta.py` | Quarentena e bloqueio, com proteção contra bloquear o próprio firewall |
| `lib/regras.py` | Gera as regras de aplicativos, dados pessoais e captura de arquivos |
| `panthera_icap.py` | Recebe os arquivos do proxy e devolve limpos ou barrados |
| `lib/cdr.py` | Refaz PDF, Office e RTF sem a parte ativa |
| `lib/correio.py` e `postfix_preparar.sh` | Limpam os anexos que passam pelo Postfix |
| `lib/senha.py` | Acha a conta da empresa em formulários enviados a outros sites |
| `lib/presenca.py` | Quem está em cada endereço, e os grupos do Active Directory |
| `lib/sandbox.py` e `lib/jscript.py` | Acompanham o que um script faria, em um ambiente simulado |
| `lib/assistente.py` | Responde perguntas com os dados do banco |
| `lib/frota.py` | Conversa com os outros firewalls |
| `config_remota.php` | Compara, aplica e desfaz a configuração vinda de outro firewall |
| `lib/ha.py` e `ha_par.php` | Levam bloqueios e quarentenas ao outro firewall do par |
| `lib/avisos.py` | Fila de e-mails e webhooks, e relatório agendado |
| `lib/cape.py` | Fila de envio e leitura do veredito da CAPE |
| `lib/ensaio.py` | Calcula quem seria afetado por um bloqueio |

## Decisões

**Só pontos de extensão oficiais.** Nenhum arquivo do OPNsense é alterado, para que as atualizações continuem funcionando.

**Python no motor.** O trabalho pesado, que é olhar cada pacote, fica com o Suricata e o pf, em C. O motor só recebe os eventos prontos. Em uma máquina virtual, ele processou 32 mil eventos por segundo em um núcleo. Meça no seu equipamento com `python3 testes/desempenho.py`.

**Arquivo suspeito longe do root.** Quem abre arquivos da internet roda sem privilégio, e a sandbox roda em um processo separado, com limite de tempo e memória. O interpretador de JScript é próprio e não tem acesso a disco nem a rede.

**QUIC é bloqueado, e não aberto.** Os navegadores não aceitam, em QUIC, o certificado que a própria empresa instala. O [Chrome](https://chromium.googlesource.com/chromium/src/+/main/net/data/ssl/chrome_root_store/faq.md) documenta isso, e o [Firefox](https://bugzilla.mozilla.org/show_bug.cgi?id=1925014) desliga o HTTP/3 quando encontra um certificado assim. Abrir o QUIC daria erro na tela da pessoa. Com ele recusado, o navegador usa HTTPS comum, que o proxy examina.

**A configuração copiada precisa de confirmação.** O firewall que recebe guarda o que tinha, aplica e espera 90 segundos. Se quem enviou não conseguir mais falar com ele, tudo volta. Contas, certificados e acesso ao painel nunca são copiados, para que uma chave de gestão não vire acesso de administrador.

**A senha não é guardada.** A vigia olha o formulário, decide e esquece. Ficam no registro a conta, o site e o dispositivo.

**O certificado vem antes da chave.** Na gestão central, a chave de API só é enviada depois que o certificado do outro firewall confere. Se ele mudar, a conversa para.

**O modelo de linguagem não lê texto da rede.** Quem controla um aparelho controla o nome dele, e pedir ao modelo para não obedecer não bastou no teste. Por isso ele recebe só endereços, contagens e textos do próprio Panthera.

**O que depende de outro servidor roda à parte.** E-mail, CAPE e o outro firewall do par têm cada um a sua fila. Se um demora, a detecção continua.

**Vectorscan nas assinaturas.** Com 51 mil assinaturas, o algoritmo padrão usou 2,6 GB de memória; o Vectorscan, 0,6 GB. A ativação escolhe o Vectorscan quando o processador permite e recusa máquinas com pouca memória.

**Domínios virtuais por regras.** Um domínio é um grupo de interfaces que o pf impede de falar com o resto. As regras ficam depois da proteção do OPNsense contra perder o acesso ao painel.

**Risco que cai com o tempo.** Cada sinal soma ao risco do dispositivo, etapas diferentes do ataque pesam mais que repetição, e o total diminui se nada novo acontece.
