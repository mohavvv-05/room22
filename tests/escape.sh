#!/bin/bash
# Builds the locked room for a few seconds under another name, and removes it
# again. Needs sudo. Listens on 127.0.0.1 only, never the internet.
#   1. probe.py runs in the place of the front door and of the storage
#      program, and tries to get out.
#   2. The real programs start. We log in, type something, and look if the
#      storage program wrote it down.
cd "$(dirname "$0")/.." || exit 1
UNITS=/run/systemd/system; N=room22-test; WORK=$(mktemp -d)
LIST="$N.service $N.socket $N-telnet.socket $N-vault.service $N-line.socket $N-bell.service"
clean() {
  sudo systemctl stop $LIST 2>/dev/null
  for u in $LIST; do sudo rm -f "${UNITS:?}/$u"; done
  sudo systemctl daemon-reload; sudo systemctl reset-failed $LIST 2>/dev/null
  sudo rm -rf "/var/lib/private/${N:?}" "/var/lib/${N:?}" "/run/${N:?}" "/var/lib/private/${N:?}-bell" "/var/lib/${N:?}-bell"; rm -rf "${WORK:?}"
}
trap clean EXIT
build() {   # build probe | build real
  for u in room22.service room22.socket room22-telnet.socket room22-vault.service room22-line.socket room22-bell.service; do
    sed "s#/opt/room22#@CODE@#g; s#-m room22#-m @NAME@#g; s#room22\.toml#@SET@#g; s#room22#$N#g; s#@SET@#room22.toml#g; s#@CODE@#/opt/room22#g; s#@NAME@#room22#g; s#127.0.0.1:2222#127.0.0.1:2223#; s#127.0.0.1:2323#127.0.0.1:2324#
         s#^WorkingDirectory=.*#&\nBindReadOnlyPaths=$PWD:/opt/room22#" "deploy/$u" > "$WORK/${u/room22/$N}"
  done
  [ "$1" = probe ] && sed -i "s#^ExecStart=.*#ExecStart=/opt/room22/.venv/bin/python -m tests.probe \$WHO\nType=oneshot#; /^Restart/d" "$WORK/$N.service" "$WORK/$N-vault.service" &&
    sed -i 's#\$WHO#door#' "$WORK/$N.service" && sed -i 's#\$WHO#store#' "$WORK/$N-vault.service" && sed -i "s/ $N-vault.service//; /^After=/d" "$WORK/$N.service"
  for u in $LIST; do sudo cp "$WORK/$u" "$UNITS/$u"; done
  sudo systemctl daemon-reload
}
START=$(date '+%F %T')
if [ "$1" != real ]; then                                          # "escape.sh real" does only the second part
echo "1. Ways out"
build probe
sudo systemctl start $N-line.socket $N.socket || exit 1
sudo systemctl start $N-vault.service 2>/dev/null &                # it makes the keys the door needs
for _ in $(seq 160); do sudo test -e "/var/lib/private/$N/bell.toml" && break; sleep .25; done          # the last file it makes
sudo systemctl start $N.service 2>/dev/null; wait
sleep .5
OUT=$(sudo journalctl -u $N.service -u $N-vault.service --no-pager -o cat --since "$START")
grep -E '^(OPEN|closed|the program|before)' <<<"$OUT"
TRIED=$(grep -cE '^(OPEN|closed)' <<<"$OUT"); OPEN=$(grep -c '^OPEN' <<<"$OUT")
# The last attempt takes too much memory: being stopped there is the right answer.
KILLED=$(grep -c "Failed with result 'oom-kill'" <<<"$OUT"); TRIED=$((TRIED + KILLED))
echo "$TRIED ways out tried, $OPEN open"; echo
[ "$TRIED" -ge 65 ] || grep -vE '^(OPEN|closed)' <<<"$OUT" | tail -20
sudo systemctl stop $LIST 2>/dev/null; sudo rm -rf "/var/lib/private/${N:?}" "/var/lib/${N:?}"
fi

echo "2. The real programs"
build real
sudo systemctl reset-failed $LIST 2>/dev/null
sudo systemctl start $N-line.socket $N.socket $N-telnet.socket || exit 1
.venv/bin/python tests/knock.py 2223 2324; KNOCK=$?                    # the first start is slow: it makes the keys
T=$(date +%s%N); sudo systemctl restart $N-vault.service $N.service; .venv/bin/python tests/knock.py 2223 2324 || KNOCK=1
echo "A restart and a visit take $((($(date +%s%N) - T) / 1000000)) ms."
sleep .5
[ "$KNOCK" = 0 ] || sudo sh -c "cat /var/lib/private/$N/events-*.jsonl" | tail -5
WROTE=$(sudo sh -c "cat /var/lib/private/$N/events-*.jsonl" | grep -c '"ev": "\(command\|upload\|close\)"')
CAST=$(sudo sh -c "ls /var/lib/private/$N/casts/*/*.cast" | wc -l)
echo "The storage program wrote $WROTE events and $CAST recording(s)."
for u in $N.service $N-vault.service; do echo "$u: $(systemctl show $u -P MemoryCurrent | awk '{printf "%.0f MB", $1/1048576}') of memory, $(systemctl show $u -P ActiveState)"; done
[ "$WROTE" -ge 4 ] && [ "$CAST" -ge 1 ] || sudo journalctl -u $N.service -u $N-vault.service --no-pager -o cat --since "$START" | tail -30
# The bell may use the internet, but not this server or its neighbours. A web server waits here: nobody may ring at it.
RING=$(mktemp -d); python3 -c "
import socket, sys
s = socket.create_server(('0.0.0.0', 2325))
while True:
    s.accept()[0].close(); open(sys.argv[1] + '/rang', 'w').close()" "$RING" 2>/dev/null & WEB=$!
sudo sh -c "echo 'url = \"https://127.0.0.1:2325/x\"' > /var/lib/private/$N/bell.toml; echo '[{\"t\": '$(date +%s)', \"id\": \"0123456789\"}]' > /var/lib/private/$N/rings.json"
sudo systemctl start $N-bell.service 2>/dev/null; sleep .3
[ -e "$RING/rang" ] && RANG=yes || RANG=no; curl -s -m 2 http://127.0.0.1:2325/; sleep .1; [ -e "$RING/rang" ] && WORKS=yes || WORKS=no; kill $WEB
BELL=$(sudo journalctl -u $N-bell.service --no-pager -o cat --since "$START" | grep -c 'did not ring: URLError')
[ "$BELL" = 1 ] && [ $RANG = no ] && [ $WORKS = yes ] && echo "The bell cannot reach this server." || { echo "THE BELL IS NOT LOCKED"; KNOCK=1; }
rm -r "${RING:?}"
[ "${OPEN:-0}" = 0 ] && [ "${TRIED:-99}" -ge 65 ] && [ "$KNOCK" = 0 ] && [ "$WROTE" -ge 4 ] && [ "$CAST" -ge 1 ] && echo "All good."
