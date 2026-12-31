#!/bin/sh
# Instala na VM todos os módulos oficiais do catálogo, para provar que convivem.
AQUI="$(cd "$(dirname "$0")" && pwd)"
P=$(grep -oE '"os-[a-z0-9-]+"' "$AQUI/../plugins/security/panthera/src/opnsense/scripts/panthera/dados/modulos.json" | tr -d '"' | sort -u | tr '\n' ' ')
echo "$P"
# Atualizar antes: módulo novo sobre sistema velho troca o Python sem trocar as bibliotecas dele.
echo "pkg upgrade -y > /root/atualiza.log 2>&1; pkg install -y $P > /root/modulos.log 2>&1; echo saida=\$?; tail -3 /root/modulos.log; pkg query %n | grep ^os-; df -h / | tail -1" | sh "$AQUI/v.sh" sh
