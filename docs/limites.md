# Limites

## Tráfego cifrado

Quase tudo hoje é HTTPS. Sem abrir a criptografia, o Panthera vê o nome do site, o volume e o ritmo, mas não o conteúdo. Por isso:

- antimalware e proteção de dados pessoais só funcionam no que passa sem criptografia;
- para examinar HTTPS, use os módulos Squid e C-ICAP e instale o certificado do firewall em cada dispositivo;
- um aplicativo que esconde o nome do site (ECH) ou usa VPN pode escapar do controle de aplicativos.

## Mesmo segmento de rede

O firewall só vê o que passa por ele. Dois computadores no mesmo switch conversam sem ele saber, e a quarentena não os separa. Use VLANs para dividir a rede.

## Domínios virtuais

Separam interfaces, tráfego, acesso à internet e regras de aplicativos. **Não** separam tabela de rotas, administradores nem registros. Se cada cliente precisa do próprio administrador, use uma máquina virtual para cada um.

## Bloqueio

- Aplicativos e dados pessoais só são bloqueados com o IPS em modo de bloqueio. No modo de detecção, viram aviso.
- Um arquivo malicioso inédito é reconhecido depois de passar. O bloqueio vale da segunda vez em diante.
- Mudanças em regras de aplicativos levam cerca de um minuto para valer.
- Alguns sinais, como envio anormal de dados, só saem quando a conexão termina.

## O que os grandes têm e aqui não tem

- Chip dedicado: o desempenho depende do seu processador.
- Assinaturas comerciais e equipe de pesquisa. As usadas aqui são abertas.
- Sandbox incluída. Dá para enviar arquivos a um servidor CAPE seu, mas essa integração ainda não foi testada com um servidor real.
- Reconstrução de documentos sem conteúdo ativo (CDR), inspeção de QUIC, assistente de IA e gestão central de vários firewalls.

## O que já foi testado

Em máquina virtual com OPNsense 26.7, com ataques simulados pelo laboratório: varredura de portas, força bruta, movimento lateral, túnel por DNS, domínios sorteados, envio anormal de dados, contato periódico com servidor de comando, isca, arquivo EICAR, CPF sem criptografia, bloqueio de aplicativo por domínio virtual, isolamento entre domínios, quarentena manual e automática, e WAF contra SQL injection e XSS.

Ainda **sem** teste: rede de produção, equipamento físico, alta disponibilidade, inspeção de HTTPS pelo Squid, gateway de e-mail, CAPE e desempenho com tráfego real de muitos usuários.
