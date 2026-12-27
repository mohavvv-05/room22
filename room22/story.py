"""Shows the recordings in the terminal: visits, replay, families, report."""
import glob
import json
import os
import re
import sys
import time

from .explain import explain
from .families import families as group, number_names, visits as gather

B, D, C, O, X = '\x1b[1m', '\x1b[2m', '\x1b[36m', '\x1b[33m', '\x1b[0m'


def safe(text):
    """An attacker can put control codes in a command. Never print them raw."""
    return re.sub(r'[\x00-\x08\x0b-\x1f\x7f-\x9f\u200b-\u200f\u202a-\u202e\u2066-\u2069]', '·', text)


def events(folder, days=7):
    out = []
    for path in sorted(glob.glob(os.path.join(folder, 'events-*.jsonl')))[-days:]:
        with open(path, encoding='utf-8') as f:
            for line in f:
                try:
                    out.append(json.loads(line))
                except ValueError:
                    pass                      # a line cut in half by a power loss
    return out


def visits(folder, *_):
    for v in [v for v in gather(events(folder)) if v['commands']][-40:]:
        print('%s%s%s  %s  %-15s  %3d commands  %5.0f s  %s' % (B, v['id'], X, time.strftime('%d %b %H:%M', time.gmtime(v['t'])), v['ip'],
                                                               len(v['commands']), v['seconds'], safe(v['commands'][0])[:60]))


def replay(folder, id_, speed=1):
    if not id_ or not re.fullmatch(r'[0-9a-f]{10}', id_):
        sys.exit('Give the ID of a visit. "visits" lists them.')
    found = glob.glob(os.path.join(folder, 'casts', '*', id_ + '.cast'))
    if not found:
        sys.exit('No recording with this ID.')
    with open(found[0], encoding='utf-8') as f:
        head, *frames = [json.loads(line) for line in f]
    card = head['room22']
    print('%sVisit %s%s  %s logged in as %s with "%s"\n' % (B, id_, X, card['ip'], safe(card['user']), safe(card['password'])))
    before = 0
    for t, kind, text in frames:
        time.sleep(min(2.0, max(0, t - before)) / max(speed, .1))
        before = t
        if kind == 'm':
            for c in safe(text):
                sys.stdout.write(C + c + X)
                sys.stdout.flush()
                time.sleep(.012 / max(speed, .1))
            print()
            for goal, tech, name, say in explain(text):
                print('%s   %s  (%s %s)%s' % (O, say, tech, name, X))
        else:
            sys.stdout.write(D + '\n'.join(safe(l) for l in text.split('\n')) + X)
            sys.stdout.flush()
    print()


def families(folder, *_):
    for f in number_names(group(gather(events(folder, 60)))):
        print('%s%s%s  %s\n  %d visits from %d addresses%s' % (B, f['name'], X, f['habit'], f['visits'], f['addresses'],
                                                             ', kills our fake rival miner' if f['fights_rival'] else ''))
        print('  %s%s%s' % (D, safe(f['commands'][0])[:110], X))
        print('  ' + ', '.join('%s %s' % x for x in sorted(f['techniques'].items())) + '\n')


def report(folder, *_):
    ev = events(folder)
    v = gather(ev)
    inside = [x for x in v if x['commands']]
    unknown = {}
    for x in v:
        for n in x['unknown']:
            unknown[n] = unknown.get(n, 0) + 1
    print('%sLast 7 days in Room 22%s' % (B, X))
    for label, n in [('Connections', len(v)), ('Addresses', len({x['ip'] for x in v})), ('Password tries', sum(x['tries'] for x in v)),
                     ('Got in', sum(x['in'] for x in v)), ('Typed something', len(inside)), ('Commands recorded', sum(len(x['commands']) for x in v)),
                     ('Longest visit (s)', max([x['seconds'] for x in inside] or [0])), ('Took the bait', sum(bool(x['bait']) for x in v)),
                     ('Left a key', sum(bool(x['keys']) for x in v)), ('Tried to use us as a proxy', sum(bool(x['tunnels']) for x in v)),
                     ('Bot families', len(group(v))), ('Our own bugs', sum(e['ev'] == 'bug' for e in ev))]:
        print('  %-28s %s' % (label, n))
    if unknown:
        print('  Commands to write next:', ', '.join(safe(k) for k, _ in sorted(unknown.items(), key=lambda x: -x[1])[:12]))
