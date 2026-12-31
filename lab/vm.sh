#!/bin/sh
# Sobe o OPNsense do laboratório. A WAN sai por NAT; a LAN fica na ponte criada por rede.sh.
DIR="${NGFW_LAB:-$HOME/ngfw-lab}"
exec qemu-system-x86_64 -name ngfw-lab -enable-kvm -cpu host -smp 4 -m 4096 \
    -drive file="$DIR/disco.qcow2",if=virtio,discard=unmap,cache=none \
    -netdev tap,id=lan,ifname=tap-ngfw,script=no,downscript=no -device virtio-net-pci,netdev=lan,mac=52:54:00:77:00:01 \
    -netdev user,id=wan -device virtio-net-pci,netdev=wan,mac=52:54:00:77:00:02 \
    -display none -serial unix:"$DIR/serial.sock",server,nowait -monitor unix:"$DIR/monitor.sock",server,nowait
