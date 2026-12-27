#!/bin/bash
# Runs every test, two at a time, in about a minute.
cd "$(dirname "$0")" || exit 1
PY=../.venv/bin/python; OUT=$(mktemp -d)
printf '%s\n' test_safety.Safety.test_{1_code_cannot_reach_the_machine,2_nothing_real_is_touched,3_heavy_lines_end_quickly,4_random_lines} \
  test_visit.Visits.test_{all_bots,planted_key_opens_the_door,strange_password_never_works,one_password_per_user,visitors_see_their_own_address,keyboard} \
  test_door.Attacks.test_{broken_greetings_and_floods,one_address_cannot_fill_the_room,strange_clients,no_way_out,same_manners_as_openssh} |
  xargs -P 2 -I{} sh -c "$PY -W ignore -m unittest {} > $OUT/{} 2>&1 && echo 'ok    {}' || { echo 'FAIL  {}'; grep -v '^Executing' $OUT/{} | tail -25; }"
rm -r "$OUT"
