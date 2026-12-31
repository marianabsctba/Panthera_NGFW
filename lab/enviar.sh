#!/bin/sh
# Copia o projeto para a VM do laboratório, em /root/panthera.
AQUI="$(cd "$(dirname "$0")" && pwd)"
tar -C "$AQUI/.." -cf - plugins testes construir.sh | sh "$AQUI/v.sh" 'rm -rf /root/panthera; mkdir -p /root/panthera; tar -xf - -C /root/panthera'
