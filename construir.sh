#!/bin/sh
# Monta os pacotes no próprio OPNsense. Rode como root: sh construir.sh
# Os pacotes ficam em ./pacotes. Com -i, também instala.
set -e
cd "$(dirname "$0")"
AQUI=$(pwd)
VERSAO=$(opnsense-version -a)
ARVORE=${ARVORE:-/tmp/panthera-arvore}

if [ ! -f "$ARVORE/Mk/plugins.mk" ]; then
	mkdir -p "$ARVORE"
	echo "Baixando a estrutura de plugins do OPNsense $VERSAO"
	fetch -qo - "https://codeload.github.com/opnsense/plugins/tar.gz/refs/heads/stable/$VERSAO" | tar -xzf - -C "$ARVORE" --strip-components 1
fi

mkdir -p pacotes
for P in security/panthera misc/theme-panthera; do
	rm -rf "${ARVORE:?}/$P"
	mkdir -p "$ARVORE/$P"
	cp -R "$AQUI/plugins/$P/" "$ARVORE/$P/"
	find "$ARVORE/$P" -name __pycache__ -prune -exec rm -rf {} +
	chmod 755 "$ARVORE/$P"/src/etc/rc.d/* "$ARVORE/$P"/src/opnsense/scripts/panthera/*.py "$ARVORE/$P"/src/opnsense/scripts/panthera/*.sh 2>/dev/null || :
	make -C "$ARVORE/$P" package PKGDIR="$AQUI/pacotes" > /tmp/panthera-construir.log 2>&1 || { tail -20 /tmp/panthera-construir.log; exit 1; }
done
ls pacotes
if [ "$1" = "-i" ]; then
	pkg add -f pacotes/*.pkg
fi
