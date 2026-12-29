"""Gives what we recorded to other programs.

  cowrie   the same events in the words of Cowrie, the best known honeypot.
           Many tools (Splunk, ELK, dashboards) can read that already.
  abuse    a list for the website of AbuseIPDB: who attacked us, and how.
           It only makes the file. You send it, with your own account.
  iocs     files, links, mining pools, wallets and keys, for a block list.
"""
import csv
import json
import os
import re
import sys
import time

from .explain import explain
from .families import visits as gather
from .story import events
from .why import split


def cowrie_lines(all_events, sensor='room22'):
    """Every event of ours as one or more events of Cowrie."""
    visit = {}
    for e in all_events:
        k = e['ev']
        if 'id' not in e or 'ip' not in e:
            continue
        v = visit.setdefault(e['id'], {'by': 'ssh', 'new': True})
        base = {'timestamp': time.strftime('%Y-%m-%dT%H:%M:%S', time.gmtime(e['t'])) + '.%06dZ' % (e['t'] % 1 * 1e6), 'session': e['id'], 'src_ip': e['ip'], 'sensor': sensor}

        def say(name, message, **data):
            return {'eventid': 'cowrie.' + name, **data, 'message': message, 'protocol': v['by'], **base}
        if k == 'knock':
            v['by'] = 'telnet' if e.get('client') == 'telnet' else 'ssh'
            yield say('session.connect', 'New connection: %s [session: %s]' % (e['ip'], e['id']), src_port=0, dst_ip='0.0.0.0', dst_port=23 if v['by'] == 'telnet' else 22)
            if v['by'] == 'ssh':
                yield say('client.version', 'Remote SSH version: %s' % e.get('client'), version=e.get('client'))
                if e.get('hassh'):
                    yield say('client.kex', 'SSH client hassh fingerprint: %s' % e['hassh'], hassh=e['hassh'])
        elif k == 'login':
            how = 'success' if e['ok'] else 'failed'
            word = {'password': e['password']} if 'password' in e else {'fingerprint': e.get('key', ''), 'type': 'publickey'}
            yield say('login.' + how, 'login attempt [%s/%s] %s' % (e['user'], e.get('password', 'key'), 'succeeded' if e['ok'] else 'failed'), username=e['user'], **word)
        elif k == 'command':
            yield say('command.input', 'CMD: ' + e['text'], input=e['text'])
        elif k == 'unknown':
            yield say('command.failed', 'Command not found: ' + e['name'], input=e['name'])
        elif k == 'url':
            yield say('session.file_download.failed', 'Attempt to download file(s) from URL (%s) failed' % e['url'], url=e['url'], error='address not allowed')
        elif k == 'upload':
            yield say('session.file_upload', 'uploaded file "%s"' % e.get('name'), filename=e.get('name'), shasum=e['sha256'], destfile=e.get('path'))
        elif k == 'password':
            yield say('command.chpasswd', 'Changed password of ' + e['user'], realm='chpasswd', username=e['user'])
        elif k == 'tunnel' and re.fullmatch(r'[^ ]+:\d+', e['to']):
            host, _, port = e['to'].rpartition(':')
            yield say('direct-tcpip.request', 'direct-tcp connection request to %s' % e['to'], dst_ip=host, dst_port=int(port), orig_ip=e['ip'], orig_port=0)
        elif k == 'through':
            host, _, port = e['to'].rpartition(':')
            yield say('direct-tcpip.data', 'direct-tcp forward to %s with data %s' % (e['to'], e['what']), dst_ip=host, dst_port=int(port), data=e['what'])
        elif k == 'close':
            ms = int(e['seconds'] * 1000)
            if e.get('commands'):
                yield say('log.closed', 'Closing TTY Log: casts/%s/%s.cast after %.1f seconds' % (time.strftime('%F', time.gmtime(e['t'] - e['seconds'])), e['id'], e['seconds']), ttylog='%s.cast' % e['id'], duration_ms=ms)
            yield say('session.closed', 'Connection lost after %.1f seconds' % e['seconds'], duration_ms=ms)


def cowrie(folder, days=None, *_):
    """room22 cowrie [DAYS] > cowrie.json"""
    for line in cowrie_lines(events(folder, int(days) if days and days.isdigit() else 1)):
        sys.stdout.write(json.dumps(line) + '\n')


# --- lists that you may give to others --------------------------------------------
# A wrong line hurts somebody who did nothing: a rented address has a new user
# tomorrow, and behind one address can be a whole street. So each line has a
# number for how sure we are, and the weak ones stay home.
ENOUGH = 50                          # of 100: less than this is not printed
FRESH = 2                            # days: an older address may belong to somebody else now
AGAIN = 7                            # days until we list the same address again
HARM = {'key': 35, 'upload': 25, 'tool': 30, 'cron': 25, 'password': 35, 'rootkit': 30, 'run': 20, 'install': 10, 'user': 20, 'service': 20, 'hide': 15}
LOCAL = re.compile(r'(127|10|192\.168|172\.(1[6-9]|2\d|3[01])|169\.254|0)\.|100\.(6[4-9]|[7-9]\d|1[01]\d|12[0-7])\.|::1?$|f[cdef]|2001:db8|(192\.0\.2|198\.51\.100|203\.0\.113)\.', re.I)


def proof(v, own):
    """0 to 100: how sure is it that somebody at this address attacks? For all its visits together."""
    tries = sum(x['tries'] for x in v)
    n = min(40, tries * 4) + (15 if sum(bool(x['tries']) for x in v) > 2 else 0)
    n += 20 if any(x['commands'] for x in v) else 10 if any(x['tunnels'] for x in v) else 0
    n += min(50, sum(HARM.get(k, 0) for k in {e['ev'] for x in v for e in own.get(x['id'], ())}))
    if len({x['hassh'] for x in v if x['hassh']}) > 3:       # many different programs: many people behind one address
        n -= 25
    return max(0, min(100, n))


# The numbers AbuseIPDB uses: 18 brute force, 22 SSH, 23 a device that attacks, 20 a taken-over host, 14 port scan, 15 hacking
def abuse_rows(all_events, own=(), left=None, enough=ENOUGH, now=None, tor=(), listed=None, held=None):
    """[(address, categories, time, comment)]: one for each address, never our own.

    held counts what stays home and why; listed is {address: when we listed it before}."""
    best, held, listed = {}, held if held is not None else {}, listed or {}
    all_events = list(all_events)
    events_of = split(all_events)
    for v in gather(all_events):
        if v['ip'] in own:
            if left is not None:
                left.add(v['ip'])
            continue
        if LOCAL.match(v['ip']) or not (v['tries'] > 1 or v['commands']):
            continue
        row = best.setdefault(v['ip'], {'t': v['t'], 'tries': 0, 'does': {}, 'telnet': False, 'visits': []})
        row['t'], row['tries'] = max(row['t'], v['t']), row['tries'] + v['tries']
        row['telnet'] |= v['client'] == 'telnet'
        row['visits'].append(v)
        for c in v['commands'][:40]:
            for _, tech, name, _ in explain(c):
                row['does'][tech] = name
    for ip, r in sorted(best.items(), key=lambda x: -x[1]['t']):
        sure = proof(r['visits'], events_of)
        no = 'too little proof' if sure < enough else 'Tor exits: thousands of people share them' if ip in tor else 'seen too long ago, the address may have a new owner' if now and now - r['t'] > FRESH * 86400 else \
            'on your last list already' if ip in listed and r['t'] - listed[ip] < AGAIN * 86400 else ''
        if no:
            held[no] = held.get(no, 0) + 1
            continue
        kinds = ['18', '23' if r['telnet'] else '22'] + ['15'] * bool(r['does'])
        does = '; then: ' + ', '.join('%s %s' % (t, n) for t, n in list(r['does'].items())[:4]) if r['does'] else ''
        yield ip, ','.join(kinds), time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime(r['t'])), 'Honeypot: %d %s login attempts%s (confidence %d/100)' % (r['tries'], 'Telnet' if r['telnet'] else 'SSH', does, sure)


def yours(folder):
    """The command "room22" gives us the addresses that logged in to the real SSH: those are yours."""
    from .__main__ import settings
    known = settings(folder)
    return {known.get('public_ip'), *known.get('never_let_in', []), *os.environ.get('ROOM22_OWN', '').split()}


def lines_of(path):
    try:
        with open(path, encoding='utf-8') as f:
            return [l.split() for l in f if l.strip() and l[0] != '#']
    except OSError:
        return []


def abuse(folder, days=None, what=None, *_):
    """room22 abuse [DAYS] > report.csv    and after you sent it: room22 abuse DAYS sent"""
    left, held, now = set(), {}, time.time()
    memory = os.environ.get('ROOM22_LISTED') or os.path.join(folder, 'abuse-sent')
    listed = {l[0]: float(l[1]) for l in lines_of(memory) if len(l) == 2 and l[1].isdigit()}
    tor = {l[0] for l in lines_of(os.path.join(folder, 'tor-exits.txt'))}
    rows = list(abuse_rows(events(folder, int(days) if days and days.isdigit() else 1), yours(folder), left, now=now, tor=tor, listed=listed, held=held))
    if what == 'sent':                                       # remember them, so that nobody is reported every day
        with open(memory, 'w', encoding='utf-8') as f:
            f.write(''.join('%s %d\n' % (ip, t) for ip, t in {**{ip: t for ip, t in listed.items() if now - t < 60 * 86400}, **{r[0]: now for r in rows}}.items()))
        return print('Remembered %d addresses. They stay off the list for %d days.' % (len(rows), AGAIN))
    out = csv.writer(sys.stdout, lineterminator='\n')
    out.writerow(['IP', 'Categories', 'ReportDate', 'Comment'])
    out.writerows(rows)
    say = lambda text: print(text, file=sys.stderr)
    say('\n%d addresses on the list. Nothing was sent.' % len(rows))
    if left:
        say('Left out because they are yours: %d address%s' % (len(left), 'es' * (len(left) > 1)))
    for no, n in sorted(held.items(), key=lambda x: -x[1]):
        say('Left out: %d (%s)' % (n, no))
    if not tor:
        say('No list of Tor exits here. Put one in %s, one address per line, and they are left out.' % os.path.join(folder, 'tor-exits.txt'))
    say('Read it before you send it. Send it soon: tomorrow these addresses can belong to somebody else.\nAfterwards: sudo room22 abuse %s sent' % (days or 1))
    return None


KNOWN = re.compile(r'(^|\.)(github\.com|githubusercontent\.com|gitlab\.com|pastebin\.com|google\.com|googleapis\.com|ubuntu\.com|debian\.org|python\.org|pypi\.org|docker\.com|docker\.io|npmjs\.org|cloudflare\.com|microsoft\.com|ipinfo\.io|ifconfig\.me|icanhazip\.com|ipify\.org|example\.(com|org|net))$')


LINK = re.compile(r'(?:[a-z]{2,6}://)?(?:[^\s/@]+@)?(?:[\w-]+(?:\.[\w-]+)+|\[[\da-f:]+\]|0x[\da-f]{8})(?::\d{1,5})?(?:[/?#]\S*)?', re.I)


def tidy(value):
    """0xC6120009 and 198.18.0.9 are the same server."""
    return re.sub(r'(?<![\w.])0x([\da-f]{8})(?![\w.])', lambda m: '.'.join(str(b) for b in bytes.fromhex(m[1])), value, count=1, flags=re.I)


def ioc_rows(all_events, own=(), now=None):
    """[(kind, value, how sure, first, last, addresses, note)]: files, links, pools, wallets and keys of attackers."""
    out = {}

    def add(e, kind, value, sure, note=''):
        if kind in ('url', 'mining pool', 'chat server', 'server'):
            if not LINK.fullmatch(value):                    # "-qt /tmp/x" is not a link, and "http://([^/]+" is a piece of a script
                return
            value = tidy(value)
        r = out.setdefault((kind, value), [sure, e['t'], e['t'], set(), note])
        r[0], r[1], r[2] = max(r[0], sure), min(r[1], e['t']), max(r[2], e['t'])
        r[3].add(e['ip'])
    for e in all_events:
        if e.get('ip') in own or 'ip' not in e or LOCAL.match(e['ip']):
            continue
        k = e['ev']
        if k == 'upload' and not e.get('cut'):
            add(e, 'sha256', e['sha256'], {'program': 90, 'script': 75}.get(e.get('kind'), 60 if 'archive' in str(e.get('kind')) else 20), '%s, %s bytes' % (e.get('kind', 'file'), e['size']))
        elif k == 'inside':
            for name, size, kind, sha in e['files']:
                if sha:
                    add(e, 'sha256', sha, {'program': 85, 'script': 70}.get(kind, 15), '%s, %s bytes, from an archive' % (kind, size))
        elif k == 'url':
            add(e, 'url', e['url'], 60)
        elif k == 'clue':
            for name, sure in (('pools', 80), ('wallets', 85), ('chat', 60), ('links', 45)):
                for value in e.get(name) or ():
                    add(e, {'pools': 'mining pool', 'wallets': 'wallet', 'chat': 'chat server', 'links': 'url'}[name], value, sure)
        elif k == 'outward' and re.fullmatch(r'[\d.]+:\d+', e['target']) and e['tool'] in ('its own program', '/dev/tcp', '/dev/udp'):
            add(e, 'server', e['target'], 75, 'its program calls this address')
        elif k == 'key':
            add(e, 'ssh key', e['print'], 80, 'sha256 of the public key, 128 bits')
    for (kind, value), (sure, first, last, ips, note) in out.items():
        host = re.sub(r':\d+$', '', value.split('://')[-1].split('/')[0].split('@')[-1])
        if kind in ('url', 'mining pool', 'chat server', 'server'):
            if kind == 'chat server' and re.search(r'pool|xmr|monero', host, re.I):
                sure, note = 20, 'a mining pool: often only a rival that the script wants to stop'
            elif KNOWN.search(host):
                sure, note = 10, 'a normal website: block the full link, never the site'
            elif re.fullmatch(r'[\d.]+', host):
                note = 'an address: it can have a new owner soon'
                sure -= 20 * bool(now and now - last > 7 * 86400)
        sure += 10 * (len(ips) > 1) if sure > 10 else 0
        if not (kind == 'url' and LOCAL.match(host)):
            yield kind, value, max(5, min(99, sure)), first, last, len(ips), note


def iocs(folder, days=None, *_):
    """room22 iocs [DAYS] > list.csv"""
    out, day = csv.writer(sys.stdout, lineterminator='\n'), lambda t: time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime(t))
    out.writerow(['Type', 'Value', 'Confidence', 'First', 'Last', 'Addresses', 'Note'])
    rows = sorted(ioc_rows(events(folder, int(days) if days and days.isdigit() else 7), yours(folder), time.time()), key=lambda r: (-r[2], r[0], r[1]))
    for kind, value, sure, first, last, n, note in rows:
        out.writerow([kind, value.replace('http', 'hxxp', 1) if kind == 'url' else value, sure, day(first), day(last), n, note])
    print('\n%d lines. Confidence is out of 100; under 50 is only a hint. Nothing was sent.' % len(rows), file=sys.stderr)
