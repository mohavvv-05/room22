#!/bin/bash
# Room 22, the honeypot. Copy this file to /usr/local/sbin/room22.
#   sudo room22 close        close it now, and keep it closed after a restart
#   sudo room22 open         open it again
#   sudo room22 status       is it open, how big is it
#   sudo room22 live         watch who is here now, as they type
#   sudo room22 ring         who holds the server, and who threw out whom
#   sudo room22 visits       the last visits; then: sudo room22 replay ID, or timeline ID
#   sudo room22 people       only the visits of a person, not of a program
#   sudo room22 report       the last 7 days;  families: attackers with the same habits
#   sudo room22 uploads      files that attackers brought (only size and hashes are kept)
#   sudo room22 company      the fake company, and who can go where
#   sudo room22 cowrie 7     the last 7 days in the format of Cowrie, for other programs
#   sudo room22 why          why they left, and how sure that is;  why ID: the end of one visit
#   sudo room22 gaps         what attackers asked for and Room 22 cannot do yet
#   sudo room22 abuse 1      a list for AbuseIPDB, only with enough proof and without your own addresses
#   sudo room22 iocs 7       files, links, pools and wallets of attackers, with how sure we are
#   sudo room22 telnet on    open or close (off) the second door
#   sudo room22 bell on      a message on your phone when a person comes in (or off)
[ "$(id -u)" = 0 ] || { echo "Use: sudo room22 $*"; exit 1; }
# Your own addresses: every one that ever logged in to the real SSH of this server. The
# log is big and the disk is slow, so after the first time we only open the files that changed
# since then. A line must begin with "Accepted": attackers choose the user name in it, but
# never the beginning.
mine() {
  local d=${ROOM22_MINE:-/var/lib/room22-mine} where=() first=""; mkdir -p -m 700 "$d"; touch "$d/addresses" "$d/now"
  if [ -e "$d/looked" ]; then
    mapfile -t where < <(find /var/log/journal /run/log/journal -name 'system*.journal' -newer "$d/looked" -printf '--file=%p\n' 2>/dev/null)
    where+=(--since "@$(($(stat -c %Y "$d/looked") - 120))")
  else
    first=yes; echo "Looking for your own addresses in the log of the real SSH. Only the first time takes a minute." >&2
  fi
  { cat "$d/addresses"; [ -z "$first" ] && [ ${#where[@]} -le 2 ] || journalctl "${where[@]}" _UID=0 _COMM=sshd-session + _UID=0 _COMM=sshd -q -o cat --no-pager -g '^Accepted ' |
    sed -nE 's/^Accepted [a-z/-]+ for [^ ]+ from ([0-9a-fA-F.:]+) port [0-9]+.*/\1/p'; } | sort -u > "$d/new" && mv "$d/new" "$d/addresses" && mv "$d/now" "$d/looked"
  [ -s "$d/addresses" ] || echo "No login to the real SSH found, so nothing is left out. Look for your own address before you send this list." >&2
  cat "$d/addresses"
}
memory() { echo $(( $(systemctl show "$1" -p MemoryCurrent --value | grep -E '^[0-9]+$' || echo 0) / 1048576 )) MB; }
case "$1" in
  close) systemctl disable --now room22.socket room22-telnet.socket 2>/dev/null; systemctl stop room22.service; echo "Room 22 is closed. No door answers." ;;
  open)  systemctl enable --now room22-line.socket room22.socket 2>/dev/null; echo "Room 22 is open on port 22." ;;
  status)
    echo "Front door: $(systemctl is-active room22.socket), at startup: $(systemctl is-enabled room22.socket)"
    echo "Program:    $(systemctl is-active room22.service), memory $(memory room22.service)"
    echo "Storage:    $(systemctl is-active room22-vault.service), memory $(memory room22-vault.service)"
    echo "Telnet:     $(systemctl is-active room22-telnet.socket), bell: $(systemctl is-active room22-bell.timer)"
    log=/var/lib/private/room22/events-$(date -u +%F).jsonl; size=$(stat -c %s "$log" 2>/dev/null || echo 0)
    most=$(sed -nE 's/^events_per_day *= *([0-9]+).*/\1/p' /var/lib/private/room22/room22.toml 2>/dev/null); most=${most:-83886080}
    note=""; [ $((size * 4)) -gt $((most * 3)) ] && note=", NEARLY FULL: from loud addresses only new things are written"
    [ "$size" -gt "$most" ] && note=", FULL: nothing more is written until midnight UTC"
    echo "Log today:  $((size / 1048576)) of $((most / 1048576)) MB$note, $(grep '"ev": "repeat"' "$log" 2>/dev/null | sed -nE 's/.*"visits": ([0-9]+).*/\1/p' | awk '{n += $1} END {print n + 0}') repeated visits only counted"
    echo "Recordings: $(du -sh /var/lib/private/room22 | cut -f1)" ;;
  visits|people|replay|timeline|families|report|uploads|company|sample|live|ring|cowrie|abuse|iocs|why|gaps)
    case "$1" in abuse|iocs|gaps) ROOM22_OWN=$(mine | tr '\n' ' '); export ROOM22_OWN ROOM22_LISTED="${ROOM22_MINE:-/var/lib/room22-mine}/listed" ;; esac
    [ "$1" = live ] || renice -n 10 $$ >/dev/null         # the doors and the websites go first
    cd /opt/room22 && PYTHONDONTWRITEBYTECODE=1 exec .venv/bin/python -m room22 "$@" --data /var/lib/private/room22 ;;
  telnet)
    case "$2" in
      on)  # both doors stop first: a knock on port 22 would start the program again, without Telnet
           systemctl stop room22.socket room22.service; systemctl enable room22-telnet.socket 2>/dev/null
           systemctl start room22-telnet.socket room22.socket && systemctl start room22.service ;;
      off) systemctl disable --now room22-telnet.socket 2>/dev/null; systemctl restart room22.service ;;
    esac
    echo "Telnet: $(systemctl is-active room22-telnet.socket)" ;;
  bell)
    case "$2" in
      on)  grep -q '^url' /var/lib/private/room22/bell.toml || { echo "First write your address in /var/lib/private/room22/bell.toml:  url = \"https://...\""; exit 1; }
           systemctl enable --now room22-bell.timer 2>/dev/null ;;
      off) systemctl disable --now room22-bell.timer 2>/dev/null ;;
    esac
    echo "Bell: $(systemctl is-active room22-bell.timer)" ;;
  *) sed -n '2,19p' "$0" | sed 's/^# \?//' ;;
esac
