# Instalação

## Antes de começar

- OPNsense 26.7 atualizado em **Sistema → Firmware**. O instalador de módulos recusa sistemas desatualizados.
- 4 GB de memória no mínimo. Use 8 GB se for ligar o ClamAV, que sozinho usa mais de 1 GB: se a memória acabar, o sistema encerra a inspeção de tráfego.
- Processador com SSSE3, presente em praticamente todo x86 desde 2008. Sem ele, as assinaturas ocupam cerca de quatro vezes mais memória.
- Placas de rede com suporte a netmap para bloquear ataques. Sem esse suporte, use o modo de detecção.
- Uma cópia da configuração: **Sistema → Configuração → Cópias**.

## Instalar

Copie a pasta do projeto para o firewall e rode como root:

```sh
sh construir.sh -i
```

O script baixa a estrutura oficial de plugins do OPNsense, monta os pacotes em `pacotes/` e instala. Para só montar, tire o `-i`.

Escolha o tema em **Sistema → Configurações → Geral → Tema → panthera**.

## Ativar

1. Abra **Panthera → Central** e use o botão de ativação.
2. Escolha as redes internas e se o IPS só avisa ou também bloqueia.
3. Aguarde as assinaturas carregarem. No laboratório levou menos de um minuto depois do download.

Se você ainda não tinha escolhido assinaturas no OPNsense, a ativação liga um conjunto recomendado e agenda a atualização diária.

## Primeiros dias

- Deixe no modo **Observar** por pelo menos uma semana. É o tempo de o Panthera aprender o normal da rede.
- Em **Incidentes**, marque o que for alarme falso. Ele para de avisar.
- Inclua servidores críticos em **Ajustes → Nunca bloquear**.
- Só então passe para **Conter**, em que o Panthera isola sozinho.

## Limpar documentos

1. Em **Panthera → Módulos**, instale o Squid.
2. Em **Serviços → Squid**, ligue o proxy nas redes internas. Para incluir HTTPS, ligue a inspeção e instale o certificado do firewall nos dispositivos.
3. Em **Panthera → Ajustes → Limpeza de documentos**, ligue a limpeza, aplique e use **Ligar no proxy**. A mesma aba mostra o que falta.
4. Em **Ajustes → Geral**, bloqueie o QUIC. Sem isso, o navegador pode desviar do proxy.

Avise as pessoas antes de abrir o HTTPS. Isso permite ver o conteúdo do que elas acessam e, em empresas, precisa de regra clara.

## Limpar anexos de e-mail

1. Em **Panthera → Módulos**, instale o Postfix e configure-o como entrada de e-mail da empresa. O Rspamd é recomendado: ele recusa vírus e spam antes.
2. Em **Panthera → Ajustes → Limpeza de documentos**, ligue **Limpar anexos de e-mail** e aplique.

E-mails que saem das suas redes internas passam sem exame. Confira em **Ajustes → Geral** se as redes internas não incluem o servidor que entrega mensagens de fora, ou nada será limpo.

## Barrar a senha da empresa em site falso

1. Deixe o proxy com inspeção de HTTPS, como em Limpar documentos.
2. Em **Panthera → Ajustes → Senha da empresa**, informe os domínios de e-mail da empresa e os sites que podem receber esse login, como o sistema de um fornecedor.
3. Comece com **Só avisar**. Quando a lista de sites estiver completa, passe para **Barrar o envio**.

## Receber avisos

1. Em **Panthera → Ajustes → Avisos e relatório**, preencha o servidor de e-mail, um webhook ou os dois.
2. Escolha a partir de qual risco avisar e se quer o relatório por e-mail.
3. Aplique e use **Enviar teste**.

Se o servidor de e-mail usa um certificado da própria empresa, cadastre a autoridade em **Sistema → Confiança → Autoridades**. O Panthera não envia a senha a um servidor que não consegue conferir.

## Regras por pessoa e por horário

Em **Panthera → Aplicativos**, a regra aceita usuários ou grupos, dias e horário. O firewall sabe quem é a pessoa pelo login do Windows, pelo Wi-Fi com RADIUS, pelo portal do OPNsense ou pela VPN.

### Login do Windows

1. Cadastre o Active Directory em **Sistema → Acesso → Servidores**, com LDAP cifrado, e a autoridade dele em **Sistema → Confiança → Autoridades**. Serve para ler os grupos.
2. Em **Panthera → Ajustes → Login do Windows**, ligue, escolha esse servidor e aplique.
3. Crie uma conta só com a permissão **Panthera NGFW: avisar logins do domínio** e gere uma chave de API. Essa chave não lê nem muda mais nada.
4. Na mesma aba, baixe o coletor e siga os passos em cada controlador de domínio.

### Wi-Fi com RADIUS

Ligue **Receber logins por RADIUS** e aponte a contabilidade (porta 1813) dos pontos de acesso ou do servidor RADIUS para o firewall, com o mesmo segredo.

### Pessoas na VPN

A regra só vale se o tráfego da VPN passar pela inspeção. **Nota de segurança** mostra quando não passa.

1. Em **Interfaces → Atribuições**, atribua a interface da VPN e ligue.
2. Em **Serviços → Detecção de intrusão**, use o modo **Divert**.
3. Em **Firewall → Regras**, nas regras que liberam cada rede interna e cada VPN, escolha **Intrusion Detection** no campo **Divert-to**. Uma regra do grupo OpenVPN ou WireGuard sem esse campo vem antes e tira a VPN da inspeção.

Só com WireGuard, também dá para manter o modo Netmap e incluir a interface da VPN na inspeção. Com OpenVPN, isso não funcionou no teste.

## Dois firewalls em alta disponibilidade

1. Configure o par no OPNsense, em **Sistema → Alta disponibilidade**, e inclua o Panthera entre os serviços sincronizados.
2. Instale o Panthera nos dois. Bloqueios e quarentenas passam de um para o outro pela mesma conta, sem outro ajuste.
3. Confira a hora dos dois em **Serviços → Hora da rede**.

## Acompanhar outros firewalls

1. No outro firewall, instale o Panthera e crie um usuário com acesso só ao Panthera e ao painel inicial. Gere uma chave de API para ele.
2. Neste, abra **Panthera → Gestão central** e cadastre o endereço e a chave.
3. Se o certificado for o de fábrica, use **Ler impressão digital** e compare com a que aparece no outro firewall.

Use essa conexão por VPN ou rede de gerência, não pela internet aberta.

Para copiar a configuração inteira, dê à conta do outro firewall também a permissão **Panthera NGFW: receber configuração de outro firewall**. Depois, em **Copiar a configuração daqui**, marque o que copiar, compare e aplique. O que você marca fica igual ao de origem, inclusive apagando o que só existe no destino. A comparação mostra cada item antes.

## Remover

Em **Sistema → Firmware → Plugins**, remova `os-panthera` e `os-theme-panthera`. As regras e tabelas do Panthera saem junto, e o proxy continua navegando sem a limpeza. O IPS continua ligado, porque pertence ao OPNsense; desligue em **Serviços → Detecção de intrusão** se quiser.
