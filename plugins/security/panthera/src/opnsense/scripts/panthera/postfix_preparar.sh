#!/bin/sh
# Roda antes de o Postfix iniciar: faz a preparação do OPNsense e acrescenta a limpeza de anexos depois dos filtros que já existem.
/usr/local/opnsense/scripts/OPNsense/Postfix/setup.sh
atual=$(/usr/local/sbin/postconf -h smtpd_milters)
case "$atual" in
*127.0.0.1:1346*) ;;
*) /usr/local/sbin/postconf -e "smtpd_milters=${atual:+$atual, }{ inet:127.0.0.1:1346, connect_timeout=5s, content_timeout=300s, default_action=accept }" ;;
esac
