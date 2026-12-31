#!/bin/sh
# Rede do laboratório: uma ponte isolada com o firewall e dois clientes. Rode como root no Linux.
set -e
case "$1" in
sobe)
    ip link add br-ngfw type bridge 2>/dev/null || true
    ip addr replace 192.168.1.50/24 dev br-ngfw
    ip link set br-ngfw up
    ip tuntap add tap-ngfw mode tap user "${2:-1000}" 2>/dev/null || true
    ip link set tap-ngfw master br-ngfw up
    for n in 101 102; do
        ip netns add "c$n" 2>/dev/null || continue
        ip link add "v$n" type veth peer name eth0 netns "c$n"
        ip link set "v$n" master br-ngfw up
        ip -n "c$n" addr add "192.168.1.$n/24" dev eth0
        ip -n "c$n" link set eth0 up
        ip -n "c$n" link set lo up
        ip -n "c$n" route add default via 192.168.1.1
        mkdir -p "/etc/netns/c$n"
        echo "nameserver 192.168.1.1" > "/etc/netns/c$n/resolv.conf"
    done
    # c103 fica na VLAN 20, para testar os domínios virtuais
    if ip netns add c103 2>/dev/null; then
        ip link add v103 type veth peer name eth0 netns c103
        ip link set v103 master br-ngfw up
        ip -n c103 link set eth0 up
        ip -n c103 link add link eth0 name eth0.20 type vlan id 20
        ip -n c103 addr add 10.20.0.103/24 dev eth0.20
        ip -n c103 link set eth0.20 up
        ip -n c103 link set lo up
        ip -n c103 route add default via 10.20.0.1
    fi
    ;;
desce)
    for n in 101 102 103; do ip netns del "c$n" 2>/dev/null || true; rm -rf "/etc/netns/c$n"; done
    ip link del tap-ngfw 2>/dev/null || true
    ip link del br-ngfw 2>/dev/null || true
    ;;
*) echo "uso: $0 sobe [uid]|desce"; exit 1 ;;
esac
