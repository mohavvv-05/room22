"""Gives what we recorded to other programs.

  cowrie   the same events in the words of Cowrie, the best known honeypot.
           Many tools (Splunk, ELK, dashboards) can read that already.
  abuse    a list for the website of AbuseIPDB: who attacked us, and how.
           It only makes the file. You send it, with your own account.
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


# The numbers AbuseIPDB uses: 18 brute force, 22 SSH, 23 a device that attacks, 20 a taken-over host, 14 port scan, 15 hacking
def abuse_rows(all_events, own=(), quiet=900, left=None):
    """[(address, categories, time, comment)]: one for each address, never our own."""
    best = {}
    for v in gather(all_events):
        if v['ip'] in own:
            if left is not None:
                left.add(v['ip'])
            continue
        if re.match(r'(127|10|192\.168|172\.(1[6-9]|2\d|3[01])|169\.254|0)\.|::1$|f[cde]', v['ip']) or not (v['tries'] > 1 or v['commands']):
            continue
        row = best.setdefault(v['ip'], {'t': v['t'], 'tries': 0, 'in': 0, 'does': {}, 'telnet': False})
        row['t'], row['tries'], row['in'] = max(row['t'], v['t']), row['tries'] + v['tries'], row['in'] + bool(v['in'])
        row['telnet'] |= v['client'] == 'telnet'
        for c in v['commands'][:40]:
            for _, tech, name, _ in explain(c):
                row['does'][tech] = name
    for ip, r in sorted(best.items(), key=lambda x: -x[1]['t']):
        kinds = ['18', '23' if r['telnet'] else '22'] + ['15'] * bool(r['does'])
        does = '; then: ' + ', '.join('%s %s' % (t, n) for t, n in list(r['does'].items())[:4]) if r['does'] else ''
        yield ip, ','.join(kinds), time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime(r['t'])), 'Honeypot: %d %s login attempts%s' % (r['tries'], 'Telnet' if r['telnet'] else 'SSH', does)


def abuse(folder, days=None, *_):
    """room22 abuse [DAYS] > report.csv"""
    from .__main__ import settings
    known, left = settings(folder), set()
    # The command "room22" gives us the addresses that logged in to the real SSH: those are yours.
    own = {known.get('public_ip'), *known.get('never_let_in', []), *os.environ.get('ROOM22_OWN', '').split()}
    out = csv.writer(sys.stdout, lineterminator='\n')
    out.writerow(['IP', 'Categories', 'ReportDate', 'Comment'])
    for row in abuse_rows(events(folder, int(days) if days and days.isdigit() else 1), own, left=left):
        out.writerow(row)
    if left:
        print('Left out because they are yours: %d address%s' % (len(left), 'es' * (len(left) > 1)), file=sys.stderr)
