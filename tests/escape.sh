#!/bin/bash
# Builds the locked room for a few seconds, runs probe.py inside it, and
# removes it again. Needs sudo. Listens on 127.0.0.1 only, never the internet.
cd "$(dirname "$0")/.." || exit 1
UNITS=/run/systemd/system; NAME=room22-escape-test
clean() {
  sudo systemctl stop $NAME.service $NAME.socket 2>/dev/null
  sudo rm -f "${UNITS:?}/${NAME:?}.service" "${UNITS:?}/${NAME:?}.socket"
  sudo systemctl daemon-reload; sudo systemctl reset-failed $NAME.service 2>/dev/null
  sudo rm -rf "/var/lib/private/${NAME:?}" "/var/lib/${NAME:?}"
}
trap clean EXIT
sed 's/:2222$/:2223/' deploy/room22.socket | sudo tee $UNITS/$NAME.socket >/dev/null
sed "s#^ExecStart=.*#ExecStart=/opt/room22/.venv/bin/python tests/probe.py\nType=oneshot#
     s#room22\.socket#$NAME.socket#; s#^StateDirectory=room22\$#StateDirectory=$NAME\nBindReadOnlyPaths=$PWD:/opt/room22#; /^Restart/d" deploy/room22.service |
  sudo tee $UNITS/$NAME.service >/dev/null
sudo systemctl daemon-reload; START=$(date '+%F %T')
sudo systemctl start $NAME.socket && sudo systemctl start $NAME.service 2>/dev/null
sleep .5
OUT=$(sudo journalctl -u $NAME --no-pager -o cat --since "$START")
grep -E '^(OPEN|closed)' <<<"$OUT"
TRIED=$(grep -cE '^(OPEN|closed)' <<<"$OUT"); OPEN=$(grep -c '^OPEN' <<<"$OUT")
# The last attempt takes too much memory: being stopped there is the right answer.
grep -q 'oom-kill' <<<"$OUT" && { echo 'closed use 400 MB of memory                stopped by the memory limit'; TRIED=$((TRIED+1)); }
echo "$TRIED ways out tried, $OPEN open"
[ "$OPEN" = 0 ] && [ "$TRIED" -ge 27 ]
