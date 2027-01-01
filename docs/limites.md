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
- Mudanças em regras de aplicativos levam cerca de um minuto para valer. O mesmo vale para o começo e o fim de um horário e para quem acaba de entrar com o seu usuário.
- Conexões já abertas podem continuar até terminar.

## Regras por usuário

- O Panthera sabe quem é a pessoa pelo login do Windows, pelo Wi-Fi com RADIUS, pelo portal de visitantes, pela OpenVPN ou pelo WireGuard.
- **Na VPN, a regra só vale se o tráfego dela for inspecionado.** Com a inspeção só na rede interna, quem está na VPN escapa da regra. Veja em [instalação](instalacao.md#pessoas-na-vpn). A Nota de segurança avisa quando isso acontece.
- O login do Windows vale por endereço. Em um servidor com várias pessoas ao mesmo tempo, como o de área de trabalho remota, vale a última que entrou: coloque esse endereço em **Endereços a ignorar**.
- O Windows não avisa o controlador quando a pessoa sai. O nome fica até vencer o prazo escolhido, até outra pessoa entrar ou até o endereço mudar de dispositivo.
- Um cliente OpenVPN que cai sem avisar mantém o nome no endereço até o servidor encerrar a sessão, cerca de 2 minutos com o ajuste que usei.
- Os grupos do Active Directory são lidos a cada 10 minutos. Se ele não responder, vale a última leitura.
- Uma regra para um usuário não vale para quem ainda não se identificou. Para barrar quem não entrou, exija o portal.

## Alta disponibilidade

- Bloqueios e quarentenas passam de um firewall para o outro em cerca de 15 segundos. Incidentes, histórico e o que foi aprendido da rede ficam em cada um.
- Vale a decisão mais recente, então os dois relógios precisam estar certos. O Panthera avisa no registro quando não estão.
- Na troca, a conexão que medi parou por 3,5 segundos e continuou.

## Memória e desempenho

- Ao recarregar regras, o Suricata usa quase o dobro da memória por alguns segundos. Com 3 GB e todos os módulos ligados, o sistema encerrou o Suricata. O Panthera religa e avisa, mas a rede fica sem inspeção nesse intervalo.
- Com 200 endereços navegando ao mesmo tempo, em máquina virtual, passaram 243 Mbit/s com a inspeção e 974 Mbit/s sem ela. Com a inspeção, a placa virtual descartou pacotes, e 5% das respostas demoraram mais de um segundo. Uma placa física tem filas maiores, mas isso eu não medi.
- Alguns sinais, como envio anormal de dados, só saem quando a conexão termina.

## Limpeza de documentos

- Vale para PDF, Office e RTF baixados pelo proxy. Nos anexos de e-mail, vale para o que chega pelo Postfix do firewall; e-mail lido no navegador passa pelo proxy.
- E-mail com assinatura digital não é alterado, porque a assinatura deixaria de valer. Dele só sai o que já é reconhecido como malicioso.
- Trocar um anexo invalida a assinatura DKIM do remetente. Confira o DKIM no Rspamd, que roda antes, e não no servidor seguinte.
- Nos formatos antigos do Office (.doc, .xls, .ppt), só as macros são desativadas.
- Documento com senha não pode ser limpo. Ele é entregue como veio, a menos que o antivírus o reconheça.
- Macros e formulários legítimos também são removidos. Quem depende deles precisa de uma exceção no proxy.
- Se a limpeza parar, a navegação continua e os arquivos passam sem limpeza até ela voltar, em segundos. Preferi isso a derrubar a internet.

## Senha da empresa em site falso

- Depende do proxy com inspeção de HTTPS. Site na lista de exceções do proxy não é vigiado.
- Reconhece a **conta** da empresa junto de um campo de senha. Não confere se a senha é a verdadeira.
- Um site que embaralha a senha no navegador antes de enviar, ou que a manda fora de um formulário comum, pode escapar.
- Quem usa o e-mail da empresa para se cadastrar em um serviço legítimo também é barrado, até você liberar o site.

## Sandbox

- A incluída acompanha scripts: JScript, HTML, VBScript, PowerShell e arquivos de lote. JScript é executado em um ambiente simulado; os outros são lidos e desembaralhados.
- Programas (.exe) não são executados. Para isso, use um servidor CAPE seu.
- O veredito da CAPE chega minutos depois do download. O arquivo já foi entregue: o Panthera avisa quem baixou e barra os próximos.
- Testei com a API oficial do CAPEv2, mas sem uma máquina Windows por trás: o envio e a leitura do relatório são reais, e a análise foi simulada.
- Um script feito para perceber a simulação pode esconder o que faria.

## QUIC

O Panthera bloqueia, e o navegador volta para o HTTPS comum, que o proxy sabe examinar. Ele não abre o conteúdo do QUIC, e isso é uma escolha: os navegadores não aceitam, em QUIC, o certificado que o firewall usaria para isso. Veja em [arquitetura](arquitetura.md#decisões). Se a versão do protocolo mudar, o bloqueio fora da porta 443 precisa ser atualizado.

## Assistente

Responde perguntas sobre a rede a partir dos dados do firewall e só propõe ações, que dependem do seu clique. Sem um modelo de linguagem, entende um conjunto limitado de perguntas. Dá para ligar um modelo seu; nesse caso, um resumo da rede é enviado ao endereço que você configurar.

- O modelo recebe só endereços, contagens e textos do próprio Panthera. Nomes de dispositivos, sites e arquivos ficam de fora: no teste, um aparelho com uma ordem no nome conseguiu que o modelo a repetisse como conselho.
- O modelo pode inventar. No teste, um de 3 bilhões de parâmetros escreveu que os golpes tinham aumentado, sem nenhum dado sobre isso. Confira antes de usar.

## Gestão central

- Mostra a situação de cada firewall, bloqueia um endereço em todos e copia a configuração deste para eles.
- A cópia é de mão única e por seção: o destino fica igual à origem. Não há modelo com variações por filial.
- Os dois precisam da mesma versão do OPNsense, e as interfaces usadas precisam existir nos dois com o mesmo nome interno.
- Senhas que fazem parte de uma seção, como a do servidor de e-mail dos avisos, vão junto. Contas, certificados e acesso ao painel, não.
- A chave de API dos outros firewalls fica guardada na configuração deste. Crie uma chave só para isso, com acesso apenas ao Panthera.

## O que os grandes têm e aqui não tem

- Chip dedicado: o desempenho depende do seu processador.
- Assinaturas comerciais e equipe de pesquisa. As usadas aqui são abertas.
- Sandbox que executa programas em Windows de verdade, sem servidor à parte.
- Leitura do conteúdo de QUIC.
- Conferir se a senha digitada em outro site é a mesma do Active Directory.
- Gestão central com modelos, histórico e aprovação de mudanças.
- Controle de Wi-Fi e switches da mesma marca.

## O que já foi testado

Em máquina virtual com OPNsense 26.7, com ataques simulados pelo laboratório: varredura de portas, força bruta, movimento lateral, túnel por DNS, domínios sorteados, envio anormal de dados, contato periódico com servidor de comando, isca, arquivo EICAR, CPF sem criptografia, bloqueio de aplicativo por domínio virtual, isolamento entre domínios, quarentena manual e automática, e WAF contra SQL injection e XSS.

Também em máquina virtual:

- limpeza de PDF e Word pelo proxy, com e sem HTTPS, conferindo que o texto fica e a parte ativa sai;
- script malicioso barrado na primeira vez, e arquivo comum de 40 MB entregue sem alteração;
- QUIC bloqueado na porta 443 e em outra porta;
- navegação mantida com a limpeza parada, desligada e depois de remover o plugin;
- gestão central entre dois firewalls, com um terceiro desligado e com o certificado trocado, e **Bloquear em todos** clicado na tela;
- alta disponibilidade: um firewall congelado, o outro assumindo, a quarentena valendo nos dois e a liberação também, inclusive com os relógios diferentes;
- regra por grupo de usuários com entrada pelo portal, e regra por horário;
- avisos por e-mail cifrado e por webhook, com certificado recusado e reenvio automático;
- queda do Suricata, com religamento e aviso;
- gateway de e-mail: mensagem comum entregue; vírus, vírus em ZIP, spam, programa anexado e repasse para fora recusados;
- assistente com um modelo local;
- 200 endereços navegando ao mesmo tempo, com a isca acusada em 3 segundos.

Na versão 1.2, também em máquina virtual:

- login em um domínio Active Directory feito com Samba 4, com Kerberos, grupo dentro de grupo lido por LDAP cifrado, e regra por grupo aplicada em 36 segundos. Certificado trocado e autoridade desconhecida foram recusados;
- coletor no PowerShell 5.1, com eventos montados a partir dos logins reais do Samba;
- RADIUS com entrada, saída, segredo errado e equipamento fora da lista;
- senha da empresa em site falso, em uma e em duas telas, por HTTPS, com sites liberados e conta pessoal passando, e sem a senha em nenhum registro;
- anexos de e-mail limpos, com e sem o Rspamd, mensagem assinada preservada e anexo de 6 MB entregue inteiro;
- QUIC recusado em 2 milissegundos, e a mesma página aberta por HTTPS inspecionado;
- configuração copiada entre dois firewalls. Uma regra que cortava o acesso foi desfeita sozinha em cerca de 100 segundos;
- regra por pessoa com clientes OpenVPN e WireGuard conectados;
- e-mail e navegação mantidos com o Panthera parado e depois de removido.

Ainda **sem** teste: rede de produção, equipamento físico, CAPE executando um programa de verdade, o coletor instalado em um Windows Server, celular ou navegador real atrás do bloqueio de QUIC, e uso por muitas pessoas reais.
