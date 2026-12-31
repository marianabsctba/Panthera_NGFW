# Instalação

## Antes de começar

- OPNsense 26.7 atualizado em **Sistema → Firmware**. O instalador de módulos recusa sistemas desatualizados.
- 4 GB de memória no mínimo. Recomendo 8 GB se for ligar o ClamAV, que sozinho usa mais de 1 GB.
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

## Remover

Em **Sistema → Firmware → Plugins**, remova `os-panthera` e `os-theme-panthera`. As regras e tabelas do Panthera saem junto. O IPS continua ligado, porque pertence ao OPNsense; desligue em **Serviços → Detecção de intrusão** se quiser.
