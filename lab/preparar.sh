#!/bin/sh
# Libera SSH por chave na VM do laboratório. O arquivo vai pela rede isolada; o console só dá a partida.
DIR="${NGFW_LAB:-$HOME/ngfw-lab}"; AQUI="$(cd "$(dirname "$0")" && pwd)"
[ -f "$DIR/chave" ] || ssh-keygen -q -t ed25519 -N '' -C laboratorio -f "$DIR/chave"
mkdir -p "$DIR/web"
cat > "$DIR/web/ssh.php" <<P
<?php
require_once('config.inc');
require_once('util.inc');
\$config['system']['ssh']['enabled'] = 'enabled';
\$config['system']['ssh']['permitrootlogin'] = '1';
foreach (\$config['system']['user'] as &\$u) {
    if (\$u['name'] == 'root') {
        \$u['authorizedkeys'] = '$(base64 -w0 < "$DIR/chave.pub")';
    }
}
write_config('laboratorio');
P
python3 -m http.server 8099 --bind 192.168.1.50 --directory "$DIR/web" >/dev/null 2>&1 &
W=$!
sleep 1
python3 "$AQUI/serial.py" "fetch -qo /tmp/s.php http://192.168.1.50:8099/ssh.php && php /tmp/s.php && configctl auth sync user root && configctl openssh restart" 40
kill $W
