#!/bin/bash
# Runs every test, four at a time (most of them wait, like a person who types).
# About two minutes on a small server with two processors.
cd "$(dirname "$0")" || exit 1
PY=../.venv/bin/python; OUT=$(mktemp -d); trap 'rm -r "${OUT:?}"' EXIT
$PY - <<'P' | xargs -P "${JOBS:-4}" -I{} nice sh -c "$PY -W ignore -m unittest {} > $OUT/{} 2>&1 && echo 'ok    {}' || { echo 'FAIL  {}'; grep -v 'Executing' $OUT/{} | tail -25; echo '{}' >> $OUT/failed; }"
import unittest
def names(suite):
    for t in suite:
        yield from names(t) if isinstance(t, unittest.TestSuite) else [t.id()]
print('\n'.join(sorted(names(unittest.defaultTestLoader.discover('.')), key=lambda n: ('safety' in n, 'person' not in n, n))))
P
N=$(ls "$OUT" | grep -c '^test_'); [ -e "$OUT/failed" ] && { echo "$N tests, FAILED: $(tr '\n' ' ' < "$OUT/failed")"; exit 1; }
echo "$N tests, all good"
