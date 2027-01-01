# Panthera NGFW

Transforma o OPNsense em um firewall de nova geração completo, em português, com tela preta e rosa metálico.

**Powered by marianabs**

![Central do Panthera, com incidentes, nota de segurança e tráfego](docs/telas/central.jpg)

O OPNsense continua fazendo o que já faz bem: firewall, NAT, VPN, roteamento e alta disponibilidade. O Panthera é um plugin que acrescenta o que falta, sem alterar nenhum arquivo do sistema. Dá para instalar em um OPNsense que já está em uso e remover depois.

**Estado:** versão 1.2, testada em máquina virtual com OPNsense 26.7. Ainda não rodou em rede de produção.

## Demonstração em vídeo

[![Assistir à demonstração do Panthera NGFW](docs/video/capa.jpg)](https://github.com/marianabsctba/Panthera_NGFW/raw/main/docs/video/demonstracao.mp4)

[Assistir ao vídeo](https://github.com/marianabsctba/Panthera_NGFW/raw/main/docs/video/demonstracao.mp4) (5 min, 25 MB, com legendas e sem som). Passa pelo firewall inteiro, gravado em laboratório com ataques simulados. Se o navegador baixar o arquivo, é só abrir.

## O que o Panthera acrescenta

- **NDR.** Aprende o normal de cada dispositivo e detecta varredura, força bruta, movimento lateral, contato periódico com servidor de comando, túnel por DNS, domínios sorteados e envio anormal de dados.
- **Incidentes que contam a história.** Os sinais de um dispositivo viram um incidente só, em ordem, com risco de 0 a 100, etapa do ataque e o que fazer.
- **Quarentena.** Isola com um clique, ou sozinho no modo Conter. Vence no prazo e pode ser desfeita.
- **Controle de aplicativos.** 163 aplicativos em 18 categorias, incluindo bancos, apostas e IA generativa, com regra por rede, domínio virtual, usuário, grupo, dia e horário.
- **Login do Windows.** Reconhece quem entrou no computador, pelo Active Directory ou pelo Wi-Fi, e usa os grupos do AD nas regras.
- **Domínios virtuais.** Separa redes, setores ou clientes no mesmo equipamento.
- **Antimalware de rede.** Captura arquivos no tráfego, analisa, consulta o ClamAV e bloqueia o que já foi reconhecido.
- **Limpeza de documentos.** Tira macros, scripts e arquivos escondidos de PDF e Office baixados pelo proxy, e entrega o documento limpo. Faz o mesmo com anexos de e-mail.
- **Senha da empresa em site falso.** Barra o envio quando alguém digita a conta da empresa em um site que não é dela.
- **Sandbox para scripts.** Mostra o que um script faria, como baixar e executar um programa, e barra antes de chegar.
- **QUIC.** Bloqueia o protocolo que desvia da inspeção, e o navegador volta ao HTTPS comum.
- **Dados pessoais.** Avisa ou bloqueia CPF, CNPJ e cartão saindo sem criptografia, conferindo os dígitos para evitar alarme falso.
- **Gerenciamento.** Serviços, administradores, cópia da configuração, atualizações e reinício em uma tela só, que também funciona no celular.
- **Gestão central.** Acompanha vários firewalls, bloqueia um endereço em todos e copia a configuração entre eles. Se a cópia cortar o acesso, o outro firewall volta sozinho ao que era.
- **Assistente.** Responde perguntas em português sobre a sua rede. Só age depois do seu clique.
- **Avisos.** Manda e-mail ou webhook quando um incidente passa do risco que você escolher, e quando a própria inspeção para. Também envia o relatório por dia, semana ou mês.
- **Alta disponibilidade.** Um bloqueio ou uma quarentena vale nos dois firewalls do par e continua valendo na troca.
- **Listas de ameaças**, **nota de segurança** com o que corrigir primeiro e **relatório** pronto para imprimir.

### O que é diferente

- **Ensaio:** antes de bloquear, mostra no tráfego real quem seria afetado.
- **Miragem:** abre serviços falsos no firewall. Ninguém tem motivo para tocar neles, então quem toca é suspeito.
- **Acesso por risco:** regras do firewall podem usar o risco do dispositivo, que muda sozinho.

WAF, proxy com inspeção de HTTPS, antispam, SD-WAN e outros vêm de módulos oficiais do OPNsense, reunidos na tela Módulos. A lista completa está em [docs/comparacao.md](docs/comparacao.md).

## Telas

### No dia a dia

| | |
|---|---|
| ![Incidente com as etapas do ataque e o que fazer](docs/telas/incidente.jpg) | ![Dispositivos com risco, usuário e tráfego](docs/telas/dispositivos.jpg) |
| ![Bloqueios e quarentenas, com motivo e prazo](docs/telas/bloqueios.jpg) | ![Assistente respondendo como está a rede](docs/telas/assistente.jpg) |
| ![Nota de segurança com o que corrigir primeiro](docs/telas/nota.jpg) | ![Relatório de segurança da rede](docs/telas/relatorio.jpg) |

### Controle

| | |
|---|---|
| ![Regras de aplicativos por usuário e horário](docs/telas/aplicativos.jpg) | ![Ensaio mostrando quem seria afetado pelo bloqueio do TikTok](docs/telas/ensaio.jpg) |
| ![Domínios virtuais](docs/telas/dominios.jpg) | ![Quem entrou em cada computador, pelo login do Windows](docs/telas/login.jpg) |

### Proteção

| | |
|---|---|
| ![Aviso de que a senha da empresa não foi enviada ao site falso](docs/telas/senha-barrada.jpg) | ![Aviso de que o arquivo com vírus não foi entregue](docs/telas/arquivo-barrado.jpg) |
| ![Arquivos barrados e documentos limpos, da web e do e-mail](docs/telas/arquivos.jpg) | ![Ajustes da proteção da senha da empresa](docs/telas/senha.jpg) |
| ![Alertas do IPS com tentativas de ataque](docs/telas/ips.jpg) | ![Regras do WAF](docs/telas/waf.jpg) |

### Gerenciamento

| | |
|---|---|
| ![Gerenciamento, com serviços, administradores e cópias](docs/telas/gerenciamento.jpg) | ![Gestão central com outro firewall](docs/telas/frota.jpg) |
| ![Comparação antes de copiar a configuração para outro firewall](docs/telas/copia.jpg) | ![Alta disponibilidade entre dois firewalls](docs/telas/par.jpg) |
| ![Módulos reunidos em uma tela](docs/telas/modulos.jpg) | ![Ajustes do Panthera](docs/telas/ajustes.jpg) |
| ![Pessoas conectadas pela VPN](docs/telas/vpn.jpg) | ![Conexões ao vivo, com a regra que decidiu](docs/telas/trafego.jpg) |
| ![Tela de entrada](docs/telas/entrada.jpg) | |

### No celular

<img src="docs/telas/celular.jpg" alt="Central no celular" width="260"> <img src="docs/telas/celular-incidente.jpg" alt="Incidente no celular" width="260">

Os dados das telas são de ataques simulados no laboratório.

## Começar

Precisa de OPNsense 26.7, 4 GB de memória (8 GB recomendados) e processador com SSSE3. No próprio firewall, como root:

```sh
sh construir.sh -i
```

Depois abra **Panthera → Central** e siga o botão de ativação. O passo a passo está em [docs/instalacao.md](docs/instalacao.md).

O Panthera começa no modo Observar: avisa e espera a sua decisão.

## Leia antes de usar

Nenhum firewall enxerga tudo. [docs/limites.md](docs/limites.md) diz o que este não faz.

## Desenvolver

```sh
python3 -m unittest discover testes     # testes do motor, em qualquer sistema
python3 testes/desempenho.py            # eventos por segundo
```

- [docs/arquitetura.md](docs/arquitetura.md): como as peças se ligam.
- [lab/](lab): sobe um OPNsense em máquina virtual, com clientes isolados e ataques simulados.

## Licença

BSD de 2 cláusulas, a mesma do OPNsense. Veja [LICENSE](LICENSE) e [AVISOS.md](AVISOS.md).

OPNsense é marca da Deciso B.V. Este projeto é independente e não tem vínculo com ela.
