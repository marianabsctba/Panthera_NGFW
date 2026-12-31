# Arquitetura

```
rede ── Suricata ── panthera.json ── pantherad ── SQLite ── tela e API
             ▲                           │
             └── regras e hashes ────────┤
        pf ◄── tabelas ──────────────────┘
```

O **Suricata** inspeciona o tráfego e escreve um evento por conexão, consulta DNS, site e arquivo. O **pantherad** lê esses eventos, detecta, junta em incidentes e age pelas tabelas do **pf**. A tela conversa com ele pela API do OPNsense.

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
| `lib/ensaio.py` | Calcula quem seria afetado por um bloqueio |

## Decisões

**Só pontos de extensão oficiais.** Nenhum arquivo do OPNsense é alterado, para que as atualizações continuem funcionando.

**Python no motor.** O trabalho pesado, que é olhar cada pacote, fica com o Suricata e o pf, em C. O motor só recebe os eventos prontos. Em uma máquina virtual, ele processou 32 mil eventos por segundo em um núcleo. Meça no seu equipamento com `python3 testes/desempenho.py`.

**Vectorscan nas assinaturas.** Com 51 mil assinaturas, o algoritmo padrão usou 2,6 GB de memória; o Vectorscan, 0,6 GB. A ativação escolhe o Vectorscan quando o processador permite e recusa máquinas com pouca memória.

**Domínios virtuais por regras.** Um domínio é um grupo de interfaces que o pf impede de falar com o resto. As regras ficam depois da proteção do OPNsense contra perder o acesso ao painel.

**Risco que cai com o tempo.** Cada sinal soma ao risco do dispositivo, etapas diferentes do ataque pesam mais que repetição, e o total diminui se nada novo acontece.
