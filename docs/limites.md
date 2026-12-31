# Limites

## Tráfego cifrado

Quase tudo hoje é HTTPS. Sem abrir a criptografia, o Panthera vê o nome do site, o volume e o ritmo, mas não o conteúdo. Por isso:

- antimalware e proteção de dados pessoais só funcionam no que passa sem criptografia;
- para examinar e limpar o que vem por HTTPS, use o módulo Squid com inspeção e instale o certificado do firewall em cada dispositivo;
- alguns aplicativos, como os de banco, recusam esse certificado. Coloque os sites deles na lista de exceções do Squid;
- um aplicativo que esconde o nome do site (ECH) ou usa VPN pode escapar do controle de aplicativos.

## Mesmo segmento de rede

O firewall só vê o que passa por ele. Dois computadores no mesmo switch conversam sem ele saber, e a quarentena não os separa. Use VLANs para dividir a rede.

## Domínios virtuais

Separam interfaces, tráfego, acesso à internet e regras de aplicativos. **Não** separam tabela de rotas, administradores nem registros. Se cada cliente precisa do próprio administrador, use uma máquina virtual para cada um.

## Bloqueio

- Aplicativos e dados pessoais só são bloqueados com o IPS em modo de bloqueio. No modo de detecção, viram aviso.
- Fora do proxy, um arquivo malicioso inédito é reconhecido depois de passar, e o bloqueio vale da segunda vez em diante. Pelo proxy com a limpeza ligada, ele é barrado já na primeira.
- Mudanças em regras de aplicativos levam cerca de um minuto para valer.
- Alguns sinais, como envio anormal de dados, só saem quando a conexão termina.

## Limpeza de documentos

- Vale para PDF, Office e RTF baixados pelo proxy. Não cobre anexos de e-mail.
- Nos formatos antigos do Office (.doc, .xls, .ppt), só as macros são desativadas.
- Documento com senha não pode ser limpo. Ele é entregue como veio, a menos que o antivírus o reconheça.
- Macros e formulários legítimos também são removidos. Quem depende deles precisa de uma exceção no proxy.
- Se a limpeza parar, a navegação continua e os arquivos passam sem limpeza até ela voltar, em segundos. Preferi isso a derrubar a internet.

## Sandbox

- A incluída acompanha scripts: JScript, HTML, VBScript, PowerShell e arquivos de lote. JScript é executado em um ambiente simulado; os outros são lidos e desembaralhados.
- Programas (.exe) não são executados. Para isso, use um servidor CAPE seu. Essa integração ainda não foi testada com um servidor real.
- Um script feito para perceber a simulação pode esconder o que faria.

## QUIC

O Panthera bloqueia, e o navegador volta para o HTTPS comum, que o proxy sabe examinar. Ele não abre o conteúdo do QUIC. Se a versão do protocolo mudar, o bloqueio fora da porta 443 precisa ser atualizado.

## Assistente

Responde perguntas sobre a rede a partir dos dados do firewall e só propõe ações, que dependem do seu clique. Sem um modelo de linguagem, entende um conjunto limitado de perguntas. Dá para ligar um modelo seu; nesse caso, um resumo da rede é enviado ao endereço que você configurar. O uso com um modelo real ainda não foi testado.

## Gestão central

- Mostra a situação de cada firewall, bloqueia um endereço em todos e copia regras de aplicativos e listas de ameaças. O resto da configuração continua em cada um.
- A chave de API dos outros firewalls fica guardada na configuração deste. Crie uma chave só para isso, com acesso apenas ao Panthera.

## O que os grandes têm e aqui não tem

- Chip dedicado: o desempenho depende do seu processador.
- Assinaturas comerciais e equipe de pesquisa. As usadas aqui são abertas.
- Sandbox que executa programas em Windows de verdade, sem servidor à parte.
- Leitura do conteúdo de QUIC.
- Gestão central da configuração inteira.
- Controle de Wi-Fi e switches da mesma marca.

## O que já foi testado

Em máquina virtual com OPNsense 26.7, com ataques simulados pelo laboratório: varredura de portas, força bruta, movimento lateral, túnel por DNS, domínios sorteados, envio anormal de dados, contato periódico com servidor de comando, isca, arquivo EICAR, CPF sem criptografia, bloqueio de aplicativo por domínio virtual, isolamento entre domínios, quarentena manual e automática, e WAF contra SQL injection e XSS.

Também em máquina virtual:

- limpeza de PDF e Word pelo proxy, com e sem HTTPS, conferindo que o texto fica e a parte ativa sai;
- script malicioso barrado na primeira vez, e arquivo comum de 40 MB entregue sem alteração;
- QUIC bloqueado na porta 443 e em outra porta;
- navegação mantida com a limpeza parada, desligada e depois de remover o plugin;
- gestão central entre dois firewalls, com um terceiro desligado e com o certificado trocado.

Ainda **sem** teste: rede de produção, equipamento físico, alta disponibilidade, gateway de e-mail, CAPE, assistente com modelo de linguagem e desempenho com tráfego real de muitos usuários.
