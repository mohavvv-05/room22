"""Shows the recordings in the terminal: visits, replay, timeline, families, report, live, ring."""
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


WHO = {True: O + 'person ' + X, False: 'program', None: '       '}


def count(n, word):
    return '%d %s' % (n, word if n == 1 else word + ('es' if word[-1] == 's' else 's'))


def lasted(v):
    """Nobody said goodbye yet: they are inside, or Room 22 was started again."""
    return '%.0f s' % v['seconds'] if not v['open'] else 'still here' if time.time() - v['t'] < 3700 else 'cut off'


def again(all_events):
    """Loud addresses that only repeated themselves are counted, not written down (crowd.py)."""
    rows = {}
    for e in all_events:
        if e['ev'] == 'repeat':
            row = rows.setdefault((time.strftime('%d %b', time.gmtime(e['t'])), e['ip']), [0, 0])
            row[0] += e['visits']
            row[1] += e['in']
    return rows


def visits(folder, *_, only=None):
    found = events(folder)
    for v in [v for v in gather(found) if (v['commands'] or v['uploads']) and (only is None or v['person'] == only)][-40:]:
        first = v['commands'][0] if v['commands'] else 'sent a file: ' + str(v['uploads'][0]['name'])
        print('%s%s%s  %s  %-15s  %s  %12s  %10s  %s' % (B, v['id'], X, time.strftime('%d %b %H:%M', time.gmtime(v['t'])), v['ip'], WHO[v['person']],
                                                                   count(len(v['commands']), 'command'), lasted(v), safe(first).split('\n')[0][:60]))
    for (day, ip), (n, inside) in list(again(found).items())[-10:] if only is None else ():
        print('%s%s  %s came %s more and did nothing new (%d times inside). Only counted.%s' % (D, day, ip, count(n, 'time'), inside, X))


def people(folder, *_):
    visits(folder, only=True)


def replay(folder, id_, speed=1):
    if not id_ or not re.fullmatch(r'[0-9a-f]{10}', id_):
        sys.exit('Give the ID of a visit. "visits" lists them.')
    found = glob.glob(os.path.join(folder, 'casts', '*', id_ + '.cast'))
    if not found:
        sys.exit('No recording with this ID. Of a script that comes again and again, only the first 20 visits of a day are recorded.')
    with open(found[0], encoding='utf-8') as f:
        head, *frames = [json.loads(line) for line in f]
    card = head['room22']
    print('%sVisit %s%s  %s logged in as %s with "%s"\n' % (B, id_, X, card['ip'], safe(card['user']), safe(card['password'])))
    before, end, full = 0, '', False
    for t, kind, text in frames:
        time.sleep(min(2.0, max(0, t - before)) / max(speed, .1))
        before = t
        if kind == 'm':
            if not end.rstrip().endswith(safe(text).split('\n')[-1].rstrip()):       # nobody saw them type: show it
                for c in safe(text):
                    sys.stdout.write(C + c + X)
                    sys.stdout.flush()
                    time.sleep(.012 / max(speed, .1))
                print()
            for goal, tech, name, say in explain(text):
                print('%s   %s  (%s %s)%s' % (O, say, tech, name, X))
            continue
        shown = ''
        for part in re.split(r'(\x1b\[\?1049[hl])', text):             # nano, top, less...
            if part[:3] == '\x1b[?':
                if part[-1] == 'h' and not full:
                    shown += '   (a program that fills the screen)\n'
                full = part[-1] == 'h'
            elif not full:
                shown += part
        end = (end + colors(shown, False))[-300:]
        sys.stdout.write(D + colors(shown) + X)
        sys.stdout.flush()
    print()


def colors(text, keep=True):
    """Without the codes that move the cursor. Only colours may stay."""
    parts = re.split(r'(\x1b\[[0-9;?]*[A-Za-z])', re.sub(r'\r(?!\n)', '\n', text).replace('\r', ''))
    return ''.join(('' if i % 2 and not (keep and p[-1] == 'm') else p if i % 2 else '\n'.join(safe(l) for l in p.split('\n'))) for i, p in enumerate(parts))


SAY = {
    'knock': lambda e: 'knocks with %s' % e['client'], 'login': lambda e: ('gets in as %s with ' if e['ok'] else 'tries %s with ') % e['user'] + ('"%s"' % e['password'] if 'password' in e else 'a key'),
    'command': lambda e: 'types: ' + e['text'], 'bait': lambda e: 'takes the bait: ' + e['path'], 'file': lambda e: '%s: %s' % ({'read': 'reads', 'list': 'looks in', 'download': 'takes away', 'copy': 'copies', 'move': 'moves'}.get(e['op'], e['op']), e['path']),
    'look': lambda e: 'learns about: %s (%s)' % (e['at'], e['how']), 'write': lambda e: 'writes %s (%d letters)' % (e['path'], e['size']), 'delete': lambda e: 'deletes ' + e['path'],
    'upload': lambda e: 'sends a file by %s: %s, %d bytes, %s\n%ssha256 %s' % (e['how'], e['path'] or 'no name', e['size'], ' '.join(str(e[k]) for k in ('kind', 'arch') if e.get(k)) + (', cut: too big' if e.get('cut') else ''), ' ' * 14, e['sha256']),
    'url': lambda e: 'wants to download ' + e['url'], 'outward': lambda e: 'tries to call out: %s %s' % (e['tool'], e['target']), 'move': lambda e: 'goes to %s as %s (%s)' % (e['to'], e['user'], e['how']),
    'inside-login': lambda e: '%s %s@%s with "%s"' % ('opens' if e['ok'] else 'fails at', e['user'], e['to'], e['password']), 'person': lambda e: ('is a person: ' if e['yes'] else 'is a program: ') + e['why'],
    'run': lambda e: 'starts ' + e['path'], 'key': lambda e: 'leaves a key: ' + e['note'], 'password': lambda e: 'changes the password of %s to "%s"' % (e['user'], e['new']), 'tunnel': lambda e: 'wants to use us as a proxy to ' + e['to'],
    'sql': lambda e: 'asks the database: ' + e['text'], 'rival': lambda e: 'kills the fake rival miner', 'owner': lambda e: 'is asked by %s: "%s"' % (e['who'], e['says']), 'escape': lambda e: 'tries to leave a container: ' + e['how'],
    'threw': lambda e: ('kills the shell of another attacker (%s)' % e['of'] if e['what'] == 'session' else 'throws out a %s of another attacker (%s): %s' % (e['what'], e['of'], e['name'])),
    'hit': lambda e: 'kills %s of %s, but it comes back by itself' % (e['name'], e['of']), 'won': lambda e: 'WINS against %s: %s' % (e['over'], ', '.join(e['what'])) + (', and takes the server' if e['belt'] else ''),
    'belt': lambda e: 'now holds the server', 'robbed': lambda e: 'comes back, and another attacker took everything: ' + ', '.join(e['names']), 'thrown': lambda e: 'is thrown out by another attacker',
    'tool': lambda e: 'starts a %s: %s' % (e['what'], e['name']) + (', for %s' % e['pool'] if e.get('pool') else ''), 'inside': lambda e: 'unpacks %s: %d files' % (e['name'], e['count']),
    'clue': lambda e: 'left a clue in %s: %s' % (e['path'], '; '.join('%s %s' % (k, ', '.join(e[k])) for k in ('pools', 'wallets', 'chat', 'links') if e.get(k))),
    'through': lambda e: 'sends %d bytes to %s, through our dead end (%s) %s' % (e['size'], e['to'], e['kind'], e['what']),
    'unknown': lambda e: 'asks for "%s", which we do not have' % e['name'], 'gap': lambda e: 'uses %s %s, and we only do as if' % (e['name'], e.get('how', '') if e.get('what') == 'option' else ''), 'limit': lambda e: 'comes to a limit: ' + e['why'],
    'lock': lambda e: '%s the user %s' % ('opens' if e.get('open') else 'locks', e['user']), 'user': lambda e: 'makes or removes a user: ' + ' '.join(str(v) for k, v in e.items() if k in ('op', 'user', 'name')), 'bug': lambda e: 'finds a mistake of ours: ' + e['what'],
    'small': lambda e: 'its small program says %s, and %s' % ('"%s"' % e['said'].strip()[:80] if e['said'] else 'nothing', {'exit': 'ends with %s', 'signal': 'crashes (signal %s)', 'stays': 'goes on: %s'}[e['end']] % e['code']) + (' (%s)' % e['no'] if e.get('no') else ''),
    'heard': lambda e: 'never got in, and sent %s' % ('%d bytes: %s' % (e['bytes'], e['first'][:200]) if e['bytes'] else 'nothing at all'),
    'empty': lambda e: 'opens %s to send a file by %s, but %s' % (e['path'] or 'a connection', e['how'], e.get('why') or 'nothing comes'),
    'repeat': lambda e: '%s came %s more and did nothing new (%d times inside)' % (e['ip'], count(e['visits'], 'time'), e['in']), 'log-full': lambda e: 'THE LOG OF TODAY IS FULL. Nothing more is written down until midnight (UTC).',
    'shared': lambda e: 'knows a password we only showed to %s' % e['first'], 'close': lambda e: 'is gone after %s s: %s' % (e['seconds'], e['why']),
}


def told(e):
    """One event in plain words."""
    return SAY.get(e['ev'], lambda e: e['ev'] + ' ' + json.dumps({k: v for k, v in e.items() if k not in ('t', 'ev', 'id', 'ip')}))(e)


def live(folder, id_=None, *_):
    """What happens at this moment. Ctrl+C stops watching; the attacker does not notice."""
    quiet = {'knock', 'look', 'file', 'person'} if not id_ else set()
    print('%sWatching Room 22.%s Ctrl+C stops it.' % (B, X))
    path, f, left = '', None, ''
    while True:
        today = os.path.join(folder, 'events-%s.jsonl' % time.strftime('%F', time.gmtime()))
        if today != path and os.path.exists(today):
            f = open(today, encoding='utf-8')
            f.seek(0, 2 if not path else 0)
            path, left = today, ''
        for line in (f.read(1 << 20) if f else '').splitlines(True):
            left += line
            if not left.endswith('\n'):
                break
            line, left = left, ''
            try:
                e = json.loads(line)
            except ValueError:
                continue
            if e['ev'] in ('repeat', 'log-full') and not id_:
                print('%s %s%s%s' % (time.strftime('%H:%M:%S', time.gmtime(e['t'])), O if e['ev'] == 'log-full' else D, safe(told(e)), X), flush=True)
            if 'id' not in e or id_ and not e['id'].startswith(id_) or e['ev'] in quiet and not (e['ev'] == 'person' and e['yes']) or not id_ and e['ev'] == 'login' and not e['ok']:
                continue
            color = {'command': C, 'login': B, 'threw': O, 'won': O, 'person': O, 'thrown': O}.get(e['ev'], D)
            print('%s %s%-4s %-15s%s %s%s%s' % (time.strftime('%H:%M:%S', time.gmtime(e['t'])), D, e['id'][:4], e['ip'], X, color, safe(told(e)).replace('\n', '\n' + ' ' * 31), X), flush=True)
            for _, tech, name, say in explain(e['text']) if e['ev'] == 'command' else ():
                print(' ' * 31 + '%s%s (%s %s)%s' % (O, say, tech, name, X), flush=True)
        time.sleep(.5)


def ring(folder, *_):
    """Who holds the server now, and who threw out whom."""
    try:
        with open(os.path.join(folder, 'ring.json'), encoding='utf-8') as f:
            r = json.loads(f.read() or '{}')
    except FileNotFoundError:
        r = {}
    now, k = time.time(), r.get('king')
    long = lambda s: '%d days' % (s // 86400) if s > 172800 else '%d hours' % (s // 3600) if s > 7200 else '%d minutes' % (s // 60)
    print('%sThe server belongs to %s%s' % (B, '%s, for %s' % (k['ip'], long(now - k['since'])) if k else 'nobody', X))
    for t in r.get('traces', []):
        print('  %-8s %-15s %s%-44s%s %s ago' % (t['kind'], t['ip'], C, safe(t['name'] if t['kind'] in ('program', 'user', 'key') else t['path']), X, long(now - t['since'])))
    if r.get('fights'):
        print('\n%sThe last fights%s' % (B, X))
    for f in r.get('fights', [])[-15:]:
        print('  %s  %s threw out %s: %s%s  %s%s' % (time.strftime('%d %b %H:%M', time.gmtime(f['t'])), f['by'], f['of'], ', '.join(f['what']), ', and took the server' if f['belt'] else '',
                                                       '%s%s' % (O, count(f.get('points', 0), 'point')), (X + D + '  (%s)' % safe(f['less']) if f.get('less') else '') + X))
    gangs, score = r.get('gangs', {}), {}
    for f in r.get('fights', []):
        row = score.setdefault(gangs.get(f['by'], f['by']), {'ips': set(), 'points': 0, 'wins': 0, 'paid': 0})
        row['ips'].add(f['by'])
        row['points'] += f.get('points', 0)
        row['wins'] += 1
        row['paid'] += bool(f.get('points'))
    if score:
        print('\n%sPoints%s  (a win against the same network, or the same loser again, gives none)' % (B, X))
    for row in sorted(score.values(), key=lambda s: -s['points'])[:10]:
        print('  %4d  %-15s %s, %d of them counted' % (row['points'], sorted(row['ips'])[0] + (' and %d more' % (len(row['ips']) - 1) if len(row['ips']) > 1 else ''), count(row['wins'], 'win'), row['paid']))


def timeline(folder, id_, *_):
    """Everything one visitor did, in plain words."""
    mine = [e for e in events(folder, 60) if id_ and e.get('id', '').startswith(id_)]
    if not mine:
        sys.exit('Give the ID of a visit. "visits" lists them.')
    print('%sVisit %s%s from %s, %s UTC' % (B, mine[0]['id'], X, mine[0]['ip'], time.strftime('%d %b %Y %H:%M', time.gmtime(mine[0]['t']))))
    for e in mine:
        say = told(e)
        color = {'command': C, 'login': B, 'bait': O, 'upload': O, 'move': O, 'person': O}.get(e['ev'], D)
        print('%8.1f s    %s%s%s%s' % (e['t'] - mine[0]['t'], '[%s] ' % e['on'] if 'on' in e else '', color, safe(say).replace('\n', '\n' + ' ' * 14) if e['ev'] != 'upload' else safe(say), X))


def uploads(folder, *_):
    """The files attackers brought. We have their hashes, so others may know them."""
    found = {}
    for e in events(folder, 60):
        if e['ev'] == 'upload':
            f = found.setdefault(e['sha256'], {'n': 0, 'ips': set(), 'e': e})
            f['n'] += 1
            f['ips'].add(e['ip'])
    for sha, f in sorted(found.items(), key=lambda x: -x[1]['n'])[:60]:
        e = f['e']
        kept = os.path.exists(os.path.join(folder, 'samples', sha + '.r22'))
        print('%s%s%s\n  %s, %d bytes, %s, seen %s from %s%s' % (B, sha, X, safe(e['name'] or 'no name'), e['size'], ' '.join(str(e[k]) for k in ('kind', 'arch') if e.get(k)), count(f['n'], 'time'), count(len(f['ips']), 'address'), ', kept' if kept else ''))
    if found:
        print('\nTo see what the world knows about a file, search its hash on virustotal.com. Do not upload anything.')


def sample(folder, sha, file=None):
    from .vault import unpack
    if not sha or not re.fullmatch(r'[0-9a-f]{64}', sha) or not file:
        sys.exit('Use: sample SHA256 NEW_FILE')
    with open(os.open(file, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o400), 'wb') as f:
        f.write(unpack(os.path.join(folder, 'samples', sha + '.r22')))
    print('Written to %s. It is real malware. Do not start it.' % file)


def company(folder, *_):
    """Who can go where in your fake company."""
    from .company import KEYS, PASSWORDS, ROLES, Company
    from .machines import ROLES as KINDS
    if not os.path.exists(os.path.join(folder, 'seed.json')):
        sys.exit('There is no company in %s yet. Start "serve" once, or run "init".' % folder)
    with open(os.path.join(folder, 'seed.json'), encoding='utf-8') as f:
        seed = json.load(f)
    co = Company(seed['seed'], seed['boot'])
    print('%sBorealine Freight%s  %s0/24  people: %s\n' % (B, X, co.net, ', '.join(co.people)))
    for role in ROLES:
        f = co.facts[role]
        print('%s%-10s%s %-15s %-34s %d cores, %d GB' % (B, f['host'], X, f['ip'], KINDS[role]['system'].pretty, f['cores'], round(f['mem_kb'] / 1048576)))
        for (frm, path), doors in KEYS.items():
            if frm == role:
                print('%s             key %s opens %s%s' % (D, path, ', '.join('%s@%s' % (u, co.facts[r]['host']) for r, u in sorted(doors)), X))
    print('\nPasswords in files open: ' + ', '.join('%s@%s' % (u, co.facts[r]['host']) for r, u in PASSWORDS))


def families(folder, *_):
    for f in number_names(group(gather(events(folder, 60)))):
        print('%s%s%s  %s\n  %s from %s%s' % (B, f['name'], X, f['habit'], count(f['visits'], 'visit'), count(f['addresses'], 'address'),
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
    for label, n in [('Connections', len(v)), ('Repeats, only counted', sum(e['visits'] for e in ev if e['ev'] == 'repeat')), ('Addresses', len({x['ip'] for x in v})), ('Password tries', sum(x['tries'] for x in v)),
                     ('Got in', sum(x['in'] for x in v)), ('Typed something', len(inside)), ('Commands recorded', sum(len(x['commands']) for x in v)),
                     ('Longest visit (s)', max([x['seconds'] for x in inside] or [0])), ('Took the bait', sum(bool(x['bait']) for x in v)),
                     ('Left a key', sum(bool(x['keys']) for x in v)), ('Tried to use us as a proxy', sum(bool(x['tunnels']) for x in v)),
                     ('Typed by a person', sum(x['person'] is True for x in inside)), ('Went to another machine', sum(bool(x['moves']) for x in v)),
                     ('Files brought to us', sum(len(x['uploads']) for x in v)), ('Different files', len({u['sha256'] for x in v for u in x['uploads']})), ('Took files away', sum(bool(x['took']) for x in v)),
                     ('Used a leaked password', sum(bool(x['shared']) for x in v)), ('Started a tool', sum(bool(x['tools']) for x in v)), ('Came by Telnet', sum(x['client'] == 'telnet' for x in v)), ('Families', len(group(v))), ('Our own bugs', sum(e['ev'] == 'bug' for e in ev))]:
        print('  %-28s %s' % (label, n))
    looks = {}
    for x in v:
        for topic in set(x['looks']):
            looks[topic] = looks.get(topic, 0) + 1
    wasted = sum(x['seconds'] for x in v if x['in'])
    print('  %-28s %s' % ('Time they lost here', '%d hours %d minutes' % (wasted // 3600, wasted % 3600 // 60)))
    print('  %-28s %s' % ('Fights won', sum(e['ev'] == 'won' for e in ev)))
    if looks:
        print('  What they want to know:', ', '.join('%s %d' % x for x in sorted(looks.items(), key=lambda x: -x[1])[:8]))
    if unknown:
        print('  Commands to write next:', ', '.join(safe(k) for k, _ in sorted(unknown.items(), key=lambda x: -x[1])[:12]))
