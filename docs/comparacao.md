# Comparação com FortiGate, Sophos, Palo Alto e Check Point

A coluna dos fabricantes vem da documentação pública deles em dezembro de 2026: FortiOS 8.0, Sophos Firewall 23, PAN-OS 12.2 e Check Point R82. Não testei os equipamentos deles, e muitos recursos exigem licença à parte. Ter o mesmo recurso também não significa ter a mesma qualidade: as assinaturas e a pesquisa de ameaças deles são pagas e maiores.

**Como ler a coluna do Panthera**

- **Panthera:** feito neste projeto.
- **OPNsense:** já vem no sistema.
- **Módulo:** pacote oficial do OPNsense, instalado à parte e reunido na tela Módulos.
- **Não tem:** fica de fora por enquanto.

## Rede

| Recurso | Panthera NGFW | Nos fabricantes |
|---|---|---|
| Firewall com estado, NAT e bloqueio por país | OPNsense | Os quatro |
| VPN entre redes e de acesso remoto | OPNsense: IPsec, OpenVPN e WireGuard | Os quatro |
| VPN IPsec pós-quântica (ML-KEM) | OPNsense. Sem teste aqui | FortiGate, Palo Alto e Check Point |
| SD-WAN | OPNsense, básico: vários links com troca automática | Os quatro, mais completo |
| Roteamento dinâmico | Módulo FRRouting | Os quatro |
| Controle de banda | OPNsense | Os quatro |
| Alta disponibilidade | OPNsense; o Panthera leva bloqueios e quarentenas para o outro firewall | Os quatro |
| Domínios virtuais | Panthera: tráfego, internet e aplicativos | FortiGate, Palo Alto e Check Point. Não encontrei no Sophos |
| Portal de visitantes | OPNsense | Os quatro |
| Controle de Wi-Fi e switches do fabricante | Não tem | Varia por fabricante |

## Ameaças

| Recurso | Panthera NGFW | Nos fabricantes |
|---|---|---|
| IPS | OPNsense, com Suricata e assinaturas abertas | Os quatro, com assinaturas próprias |
| Antimalware | Panthera e módulo ClamAV | Os quatro |
| Sandbox | Panthera, para scripts. Programas só com um servidor CAPE seu | Os quatro, em nuvem ou aparelho do fabricante |
| Listas externas de ameaças | Panthera | Os quatro |
| Reputação colaborativa | Módulo CrowdSec | Não verifiquei |
| Proteção contra negação de serviço | OPNsense, básico | Os quatro |
| Documentos reconstruídos sem conteúdo ativo (CDR) | Panthera, com o módulo Squid, e em e-mail com o Postfix | FortiGate e Check Point, também em e-mail |
| Senha da empresa digitada em site falso | Panthera, com o módulo Squid. Reconhece a conta, não confere a senha no AD | FortiGate e Palo Alto; Check Point em parte |

## Aplicativos e conteúdo

| Recurso | Panthera NGFW | Nos fabricantes |
|---|---|---|
| Controle de aplicativos | Panthera, 163 aplicativos | Os quatro, com catálogos maiores |
| Regra por usuário ou grupo | Panthera, com login do Windows, Wi-Fi, portal ou VPN, e grupos do Active Directory | Os quatro |
| Regra por dia e horário | Panthera e OPNsense | Os quatro |
| Controle de IA generativa | Panthera, por aplicativo | Os quatro, alguns olhando o conteúdo |
| Filtro de sites | OPNsense, por DNS, e módulo Squid | Os quatro |
| Inspeção de HTTPS | Módulo Squid | Os quatro |
| QUIC | Panthera bloqueia e força o HTTPS comum. Não lê o conteúdo | FortiGate, Palo Alto e Check Point leem o conteúdo |
| Proteção de dados pessoais | Panthera, com CPF, CNPJ e cartão | Os quatro; no Sophos, só no e-mail |
| WAF | Módulo nginx com NAXSI | FortiGate e Sophos; Check Point em parte |
| E-mail | Módulos Postfix e Rspamd | FortiGate, Sophos e Check Point |

## Detecção e resposta

| Recurso | Panthera NGFW | Nos fabricantes |
|---|---|---|
| NDR | Panthera, incluído | Em geral, outro produto do fabricante |
| Iscas | Panthera, incluído | Em geral, outro produto do fabricante |
| Incidente contado em ordem, com o que fazer | Panthera | Não verifiquei |
| Quarentena automática | Panthera | Não verifiquei |
| Acesso por risco do dispositivo | Panthera | Em geral, no produto de ZTNA do fabricante |
| Ensaio de bloqueio no tráfego real | Panthera | Não encontrei na documentação que li |

## Gestão

| Recurso | Panthera NGFW | Nos fabricantes |
|---|---|---|
| Serviços, contas, cópias e atualizações em uma tela | Panthera, com as APIs do OPNsense | Os quatro |
| API e perfis de administrador | OPNsense | Os quatro |
| Envio de registros para SIEM | OPNsense e módulo Wazuh | Os quatro |
| Avisos por e-mail | Panthera, e também por webhook | Os quatro |
| Relatório agendado por e-mail | Panthera | Sophos, Palo Alto e Check Point |
| Nota de segurança | Panthera, com referência a CIS e ISO 27001 | Alguns |
| Regras sem uso | Panthera, depois de 30 dias de medição | Alguns |
| Relatório para imprimir | Panthera, sem envio agendado | Alguns, com envio agendado |
| Gestão central de vários firewalls | Panthera: situação, bloqueio em todos e cópia da configuração, com volta automática | Outro produto do fabricante, mais completo |
| Assistente | Panthera, por perguntas em português. Modelo de linguagem opcional, sem teste real | Alguns |

## Fontes

- [Guia de administração do FortiOS](https://docs.fortinet.com/document/fortigate/8.0.2/administration-guide/)
- [Documentação do Sophos Firewall](https://docs.sophos.com/nsg/sophos-firewall/)
- [Documentação da Palo Alto Networks](https://docs.paloaltonetworks.com)
- [Documentação da Check Point](https://sc1.checkpoint.com/documents)
