#!/bin/sh
# Roda um comando na VM do laboratório.
exec ssh -i "${NGFW_LAB:-$HOME/ngfw-lab}/chave" -o StrictHostKeyChecking=accept-new -o UserKnownHostsFile="${NGFW_LAB:-$HOME/ngfw-lab}/hosts" -o LogLevel=ERROR -o ConnectTimeout=8 root@192.168.1.1 "$@"
