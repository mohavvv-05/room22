"""Why did they leave? And what do attackers ask that we cannot do yet?

"room22 why" reads the end of each visit and says what stopped it, with the
proof and how sure we are. Most visits end because a program is finished or
because its own clock ran out. That is not the same as "they saw the trap",
so we never say that: "probe-exit" is the nearest, and it says "guess" when
it is one.

"room22 gaps" is the list of things to build next: commands that we do not
have, commands that only do as if, and options that no code looks at.
"""
import calendar
import collections
import re
import sys
import time

from .families import visits as gather
from .log import events, every, one
from .story import B, D, O, X, count, safe, told

TAGS = {
    'auth-mismatch': 'the password was wrong', 'ring-conflict': 'another attacker was in the way', 'bot-timeout': 'its own clock ran out while we were still answering', 'probe-exit': 'only asked questions about the machine, then left',
    'no-answer': 'its small test program got no good answer from us', 'missing-command': 'the last thing it asked for does not exist here', 'upload-cut': 'its file was too big for us', 'our-limit': 'we ended it: a limit of Room 22', 'our-mistake': 'a mistake in Room 22', 'idle': 'said nothing any more',
    'finished': 'did its whole list', 'left': 'a person who closed the door', 'just-knocked': 'never tried to log in', 'hung-up': 'the line went dead',
}
ASKS = re.compile(r'honeypot|cowrie|kippo|dionaea|__SSHB_\d|/proc/(1|self|thread-self)/(comm|exe|cgroup|status)\b|/\.dockerenv|systemd-detect-virt|\bTOPD?=', re.I)
WORDS = re.compile(r'honeypot|cowrie|kippo|dionaea', re.I)
DID = {'key', 'upload', 'run', 'tool', 'cron', 'password', 'install', 'rootkit', 'lock', 'user'}       # they came to stay
OWN = re.compile(r'(/tmp|/var/tmp|/dev/shm|/run|/root/\.\w+|\.{1,2})/')      # a program they brought
NO = {'changed': 'another attacker changed it', 'early': 'we let nobody in at the first try', 'strong': 'too strong: nobody here has it', 'other': 'this user has another password now', 'nobody': 'there is no such user'}


def last_line(v):
    return re.sub(r'\d+', '0', v['commands'][-1])[:400] if v['commands'] else ''


def judge(v, own, ends):
    """(tag, how sure, the proof in words) for one visit. own: its events, ends: how many visits stopped at the same command."""
    close = next((e for e in own if e['ev'] == 'close'), None)
    if close is None:
        return 'still-here', 'sure', 'the visit is not over'
    why, wait = close.get('why', ''), 0
    live = [e for e in own if not e.get('late')]
    if not v['in']:
        no = collections.Counter(e.get('no', 'unknown reason') for e in own if e['ev'] == 'login' and not e['ok'])
        if not no:
            return 'just-knocked', 'sure', 'a scanner, or a program that wants another kind of door'
        text = '; '.join('%s: %s' % (count(n, 'try').replace('trys', 'tries'), NO.get(r, r)) for r, n in no.most_common())
        return ('ring-conflict' if no['changed'] else 'auth-mismatch'), 'sure', text
    if v['thrown'] or why.startswith('thrown'):
        return 'ring-conflict', 'sure', 'another attacker killed this session'
    typed = [e for e in live if e['ev'] == 'command']
    after = live[live.index(typed[-1]) + 1:] if typed else live
    if typed:
        wait = close['t'] - typed[-1]['t']
    bug = next((e for e in own if e['ev'] == 'bug'), None)
    if bug:
        return 'our-mistake', 'sure' if bug in after else 'guess', bug['what']
    limit = next((e for e in live if e['ev'] == 'limit' and not e['why'].startswith(('background', 'upload'))), None)
    if limit or why in ('limit', 'time', 'took too much'):
        return 'our-limit', 'sure', (limit or {}).get('why') or {'time': 'the longest time for one visit is over', 'took too much': 'it copied too much from us'}.get(why, 'too much of something')
    if why == 'idle':
        return 'idle', 'sure', 'no word for a long time after "%s"' % (typed[-1]['text'].strip().split('\n')[0][:60] if typed else 'the login')
    cut = next((e for e in own if e['ev'] == 'upload' and e.get('cut')), None)
    if cut:
        return 'upload-cut', 'sure', '%s, after %d bytes' % (cut['name'], cut['size'])
    test = silent(own)
    if test:
        return test
    if close.get('busy') and v['person']:
        return 'left', 'likely', 'closed the line while "%s" was still open' % typed[-1]['text'].strip().split('\n')[0][:40] if typed else 'closed the line'
    if close.get('busy'):
        return 'bot-timeout', 'sure' if wait > 4 else 'guess', 'left %.0f s after it sent the last command, and that one was still running' % wait
    if wait > 8 and not v['person'] and why != 'left':           # we had answered everything
        stays = any(e['ev'] in DID for e in own)
        return 'finished' if stays else 'bot-timeout', 'likely' if stays else 'guess', '%s, and %.0f s later it closed the line' % ('it did what it came for' if stays else 'it had all its answers', wait)
    same = ends[last_line(v)]
    gone = [e for e in after if e['ev'] in ('unknown', 'gap')]
    if gone and not any(e['ev'] in DID for e in after):
        names = ', '.join(sorted({e['name'] + (' ' + e.get('how', '') if e.get('what') == 'option' else '') for e in gone}))[:120]
        return 'missing-command', 'likely' if gone[-1]['ev'] == 'unknown' and same < 3 else 'guess', names
    asked = [e for e in typed if ASKS.search(e['text'])]
    if asked and not any(e['ev'] in DID for e in own):
        words = any(WORDS.search(e['text']) for e in asked)
        return 'probe-exit', 'likely' if words else 'guess', '%s, and nothing else%s' % ('looked for the names of honeypots' if words else 'asked what a trap would answer wrong', ' (%d visits end like this)' % same if same > 1 else '')
    if v['person']:
        return 'left', 'sure' if why == 'left' else 'likely', 'after %.0f s' % v['seconds']
    if not typed and not v['uploads']:
        return 'finished', 'likely', 'only wanted to know if the password works' if not v['tunnels'] else 'tried to use us as a proxy'
    if same > 2:
        return 'finished', 'sure', '%d visits stop at the same command' % same
    if why == 'hung up' and wait < .3:
        return 'hung-up', 'guess', 'left %.1f s after the last command, before our answer could help it' % wait
    return 'finished', 'likely', 'nothing went wrong, and it closed the line itself'


def silent(own):
    """Some send a program of a few hundred bytes, only to see if it really runs. Did it get an answer?"""
    ran = [e for e in own if e['ev'] == 'small']
    if ran:
        return ('no-answer', 'likely', '%s: %s' % (ran[-1]['path'], ran[-1]['no'])) if ran[-1].get('no') else None
    started = {e.get('sha256') for e in own if e['ev'] == 'run'}         # before version 3.2 there was never an answer
    tests = [e for e in own if e['ev'] == 'upload' and e.get('kind') == 'program' and e['size'] <= 4096 and e.get('arch') in ('x86', 'x86-64') and e['sha256'] in started]
    if tests and all(e['size'] <= 4096 for e in own if e['ev'] == 'upload'):
        return 'no-answer', 'likely' if len(tests) > 1 else 'guess', 'it started %s, and nothing came back' % ' and '.join('a program of %d bytes' % e['size'] for e in tests[:3])
    return None


def why(folder, id_=None, *_):
    last = {}
    for e in events(folder, kinds=('command',)):             # how many visits stop at the same command?
        last[e['id']] = hash(last_line({'commands': [e['text']]}))
    ends = collections.Counter(last.values())
    if id_:
        own = one(folder, 7, id_)
        if not own:
            sys.exit('No visit with this ID in the last 7 days.')
        v, = gather(own)
        tag, sure, text = judge(v, own, {last_line(v): ends[hash(last_line(v))]})
        print('%sVisit %s%s from %s, %.0f s, %s\n\n%s%s%s (%s): %s\n%s\n\nThe end of it:' % (B, v['id'], X, v['ip'], v['seconds'], count(len(v['commands']), 'command'), O, tag, X, sure, TAGS.get(tag, tag), safe(text)))
        start = own[0]['t']
        for e in own[-14:]:
            print('  %s%7.1f s%s  %s%s' % (D, e['t'] - start, X, safe(told(e)).split('\n')[0][:150], ' (after they were gone)' if e.get('late') else ''))
        return
    total, inside = collections.Counter(), []
    for v, own, many in every(folder):
        tag, sure, text = judge(v, own, {last_line(v): ends[hash(last_line(v))]})
        total[tag, sure] += many
        if v['in']:
            inside.append((v['t'], v['id'], v['ip'], tag, sure, safe(text)[:90]))
            if len(inside) > 1000:
                inside = sorted(inside)[-30:]
    for t, visit, ip, tag, sure, text in sorted(inside)[-30:]:
        print('%s%s%s  %s  %-15s  %s%-15s%s %-6s  %s' % (B, visit, X, time.strftime('%d %b %H:%M', time.gmtime(t)), ip, O, tag, X, sure, text))
    print('\n%sThe last 7 days%s' % (B, X))
    for (tag, sure), n in total.most_common():
        print('%7d  %-15s %-6s  %s' % (n, tag, sure, TAGS.get(tag, '')))
    print('\nOne visit, with its end: sudo room22 why ID')


# What an older version could not do yet. It comes back on the list when it happens again after this day.
SOLVED = {'took too long': '2026-12-29 03:15', 'systemctl --all': '2026-12-29 23:22', 'sysctl -w': '2026-12-29 23:22'}
ROUTER = re.compile(r'/(ip|system|interface|user|tool|export|routing|file|log)$')      # words of MikroTik routers: a Linux does not have them either


def missing(all_events, own=()):
    """[(kind, name, how often, from how many addresses, an example, solved now)], the most wanted first.

    Your own visits do not count, and neither does what no real server has."""
    from .export import LOCAL
    seen = {}
    for e in all_events:
        kind = {'unknown': 'no such command', 'bug': 'our mistake', 'limit': 'a limit'}.get(e['ev']) or e['ev'] == 'gap' and {'option': 'option ignored', 'command': 'no such command'}.get(e.get('what'), 'only pretends')
        if not kind or e.get('ip') in own or LOCAL.match(e.get('ip') or ''):
            continue
        if kind == 'no such command' and ROUTER.match(e.get('name', '')):
            continue
        if kind == 'no such command' and OWN.match(e.get('name', '')):
            kind = 'their own file'                          # it never arrived, or another attacker removed it
        name = e.get('name') or e.get('what') or e.get('why', '')
        if e['ev'] == 'bug':
            name = e['what']
        if kind == 'option ignored':
            name += ' ' + e.get('how', '')
        if kind == 'a limit':
            name = e['why']
        row = seen.setdefault((kind, name[:80]), [0, set(), '', 0])
        row[0] += 1
        row[1].add(e.get('ip'))
        row[2:] = e.get('id', ''), max(row[3], e['t'])
    from .commands import COMMANDS
    day = lambda name: calendar.timegm(time.strptime(SOLVED[name], '%Y-%m-%d %H:%M')) if name in SOLVED else 0
    now = lambda kind, name, last: kind == 'no such command' and name.split()[0].rsplit('/', 1)[-1] in COMMANDS or last < day(name)
    return sorted(((k, n, many, len(ips), id_, now(k, n, last)) for (k, n), (many, ips, id_, last) in seen.items()), key=lambda r: (r[5], r[0] == 'their own file', -r[3], -r[2]))


def gaps(folder, *_):
    from .export import yours
    rows = missing(events(folder, 30, kinds=('unknown', 'gap', 'bug', 'limit')), yours(folder))
    open_, theirs = ([r for r in rows if not r[5] and (r[0] == 'their own file') == x] for x in (False, True))
    print('%sWhat attackers asked for and did not really get%s (30 days)\n' % (B, X))
    if open_:
        print('  addresses  times  what             name')
    for kind, name, many, ips, id_, _ in open_[:60]:
        print('%11d%7d  %-15s  %s  %s%s%s' % (ips, many, kind, safe(name), D, id_, X))
    if not open_:
        print('  nothing')
    done = [safe(r[1]) for r in rows if r[5]]
    if done:
        print('\n%sSolved since they asked: %s%s' % (D, ', '.join(done[:40]), X))
    if theirs:
        print('%sTheir own files that never arrived, or that somebody removed: %s%s' % (D, ', '.join('%s (%s)' % (safe(r[1]), r[4]) for r in theirs[:12]), X))
