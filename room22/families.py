"""Groups attackers that behave the same way.

A bot changes its address every day, but not its habits. So we ignore the
address and compare three things: the program it connects with (HASSH), the
commands it types, and their order. Links, numbers and random names are
replaced by a word first, because those change on every visit.
"""
import re
from collections import Counter, defaultdict

from .explain import explain

SAME = 0.6                   # how alike two visits must be, from 0 to 1

HABITS = [                   # the first habit that fits gives the family its name
    ('trap', 'Trap Spotter', 'finds out if the server is real, before anything else'),
    ('move', 'Room Hopper', 'goes on from machine to machine'),
    ('steal', 'Pocket Searcher', 'searches for passwords, keys and wallets'),
    ('money', 'Gold Digger', 'wants the processor to mine coins'),
    ('stay', 'Key Planter', 'makes sure it can come back'),
    ('fight', 'Rival Hunter', 'removes other attackers first'),
    ('bring', 'Delivery Bot', 'brings a program and starts it'),
    ('break', 'Wrecker', 'destroys what it finds'),
    ('hide', 'Ghost', 'cleans its traces'),
    ('test', 'Door Tester', 'checks if the machine is real, then leaves'),
    ('look', 'Window Shopper', 'looks at the machine and leaves'),
]


def shape(command):
    """The command without the parts that change every time."""
    s = command.lower()
    s = re.sub(r'(ssh|ecdsa)-[\w@.\-]+\s+aaaa[\w+/=]+(\s+[^\s"\';]+)?', 'KEY', s)
    s = re.sub(r'(https?|ftp|tftp)://[^\s"\';|&)]+', 'URL', s)
    s = re.sub(r'\b\d{1,3}(\.\d{1,3}){3}(:\d+)?\b', 'IP', s)
    s = re.sub(r'(?<=:)[^\s"\'|]{6,}(?=["\']?\s*\|\s*chpasswd)', 'PASS', s)
    s = re.sub(r'[\w+/]{40,}={0,2}', 'BLOB', s)
    s = re.sub(r'(?<=busybox )[a-z]{4,}', 'WORD', s)
    s = re.sub(r'((?:/var)?/tmp|/dev/shm)/\.?[\w$.]+', r'\1/NAME', s)
    s = re.sub(r'\b(?=\w*\d)(?=\w*[a-z])\w{7,}\b', 'NAME', s)
    s = re.sub(r'(?:\\x[0-9a-f]{1,2}){3,}', 'HEX', s)       # a word of their own, written in hex: each address has another one
    s = re.sub(r'\d+', '0', s)
    return re.sub(r'\s+', ' ', s).strip()


def shapes(visit):
    """The same, for a whole visit. Many bots also type the password they got in with."""
    word = visit['password'] if len(visit['password']) > 2 else None
    return [shape(c.replace(word, 'PASS') if word else c) for c in visit['commands']]


def pieces(shapes):
    """Small overlapping parts of the visit, so order matters a little."""
    words = [w for s in shapes for w in re.split(r'[\s;|&]+', s) if w]
    return frozenset(words) | frozenset(zip(words, words[1:]))


def alike(a, b):
    return len(a & b) / len(a | b) if a or b else 0.0


def visits(events):
    """Puts the events of each visit together."""
    out = {}
    for e in events:
        if 'id' not in e or 'ip' not in e:       # written by the storage program itself
            continue
        v = out.setdefault(e['id'], {'id': e['id'], 'ip': e['ip'], 't': e['t'], 'commands': [], 'tries': 0, 'seconds': 0,
                                     'user': '', 'password': '', 'hassh': None, 'client': '', 'urls': [], 'bait': [], 'keys': [],
                                     'rival': False, 'unknown': [], 'tunnels': 0, 'in': False,
                                     'person': None, 'uploads': [], 'moves': [], 'looks': [], 'took': [], 'why': '', 'shared': 0,
                                     'tools': [], 'won': [], 'thrown': False, 'open': True})
        k = e['ev']
        if k == 'command':
            v['commands'].append(e['text'])
        elif k == 'login':
            v['tries'] += 1
            if e['ok']:
                v.update({'in': True, 'user': e['user'], 'password': e.get('password', '(key)')})
        elif k == 'knock':
            v['hassh'], v['client'] = e['hassh'], e['client']
        elif k == 'url':
            v['urls'].append(e['url'])
        elif k == 'bait':
            v['bait'].append(e['path'])
        elif k == 'key':
            v['keys'].append(e['print'])
        elif k == 'rival':
            v['rival'] = True
        elif k == 'unknown':
            v['unknown'].append(e['name'])
        elif k == 'tunnel':
            v['tunnels'] += 1
        elif k == 'person':
            v['person'] = e['yes']
        elif k == 'upload':
            v['uploads'].append({x: e.get(x) for x in ('name', 'size', 'sha256', 'kind', 'arch', 'how')})
        elif k == 'move':
            v['moves'].append(e['to'])
        elif k == 'look':
            v['looks'].append(e['at'])
        elif k == 'file' and e['op'] == 'download':
            v['took'].append(e['path'])
        elif k == 'tool':
            v['tools'].append(e['what'])
        elif k == 'won':
            v['won'].append(e['over'])
        elif k == 'thrown':
            v['thrown'] = True
        elif k == 'shared':
            v['shared'] += 1
        elif k == 'close':
            v['seconds'], v['why'], v['open'] = e['seconds'], e.get('why', ''), False
    return list(out.values())


def families(all_visits):
    groups = []
    for v in sorted((v for v in all_visits if v['commands']), key=lambda v: v['t']):
        lines = shapes(v)
        mine, best, score = pieces(lines), None, SAME
        for g in groups:
            s = max(alike(mine, p) for p in g['samples'])
            s = min(1.0, s + (0.05 if v['hassh'] and v['hassh'] in g['hassh'] else 0))
            if s >= score:
                best, score = g, s
        if best is None:
            best = {'samples': [], 'visits': [], 'hassh': Counter(), 'shapes': lines}
            groups.append(best)
        if len(best['samples']) < 5 and mine not in best['samples']:
            best['samples'].append(mine)
        best['visits'].append(v)
        best['hassh'][v['hassh']] += 1
    return [describe(g) for g in sorted(groups, key=lambda g: -len(g['visits']))]


def describe(group):
    goals, techniques, who = Counter(), {}, group['visits']
    for c in who[0]['commands']:
        for goal, tech, name, _ in explain(c, 9):
            goals[goal] += 1
            techniques[tech] = name
    habit = next(((n, d) for g, n, d in HABITS if goals[g]), ('Quiet Guest', 'types things we do not understand yet'))
    return {'name': habit[0], 'habit': habit[1], 'visits': len(who), 'addresses': len({v['ip'] for v in who}),
            'first': min(v['t'] for v in who), 'last': max(v['t'] for v in who), 'techniques': techniques,
            'passwords': Counter(v['user'] + ':' + v['password'] for v in who).most_common(3),
            'fights_rival': any(v['rival'] for v in who), 'example': who[-1]['id'], 'commands': who[0]['commands'][:6]}


def number_names(list_):
    """Two different Key Planters become Key Planter 1 and Key Planter 2."""
    seen, total = defaultdict(int), Counter(f['name'] for f in list_)
    for f in list_:
        seen[f['name']] += 1
        if total[f['name']] > 1:
            f['name'] += ' %d' % seen[f['name']]
    return list_
