"""Keeps one loud attacker from filling the log.

On 30 December 2026 one Telnet program came 52,000 times in six hours, from
three addresses, always with the same ten lines. The log of the day was full
at six in the morning, and nobody else was written down until midnight.

So every network (a /24) gets a part of the day's log. That is enough for
some 5,000 visits, and a normal day never reaches it. After that, a visit
waits here until it is over. Does it do something that nobody did today? Then
all of it is written down. If not, it is only counted, and a "repeat" line
says how often the address came. The last quarter of the log is for addresses
that wrote very little.

The Telnet door is stricter. More than 50,000 visits a day come there, and in
all of them together are some 260 different passwords and 20 different links.
So only the first visits of each address are written down, and after that only
the ones with something new: a password, a command, a link. The rest is counted.
"""
import hashlib
import json
import re

from .families import shape

SAME = 20                    # recordings of the same script in one day
WAITING, LONGEST = 200, 200  # visits that wait here, and events of one visit
MANY = 20_000                # networks, and different things done, that we remember for a day
EVERY = 600                  # seconds between two "repeat" lines of an address
FIRST, FIRST_IN = 3, 2       # Telnet visits of one address that are written down each day, and those that got in
PASSWORDS = 2000             # different ones of a day; somebody with a longer list is only counted


def block(ip):
    """The direct neighbours of an address: /24, or /48 for IPv6."""
    return ':'.join(ip.split(':')[:3]) if ':' in ip else ip.rpartition('.')[0]


class Crowd:
    def __init__(self, room):
        self.room, self.each, self.little = room, room // 20, room // 320      # bytes: a day, one network, "very little"
        self.spent, self.known, self.open = {}, set(), {}
        self.more, self.since, self.casts = {}, None, {}
        self.came, self.words = {}, 0                        # {(address, got in?): Telnet visits written down}, new passwords

    def load(self, lines):
        """After a restart: who wrote how much today."""
        for line in lines:
            ip = re.search(r'"ip": "([0-9a-fA-F.:]{2,45})"', line)
            if ip:
                self.pay(block(ip[1]), len(line))
                if '"client": "telnet"' in line or '"by": "telnet"' in line and '"ok": true' in line:
                    self.again(ip[1], '"by"' in line)

    def pay(self, net, size):
        net = net if net in self.spent or len(self.spent) < MANY else 'the rest'
        self.spent[net] = self.spent.get(net, 0) + size

    def again(self, ip, inside):
        """One more Telnet visit of this address. How many were there before?"""
        before = self.came.get((ip, inside), 0 if len(self.came) < MANY else FIRST)
        if before < FIRST:
            self.came[ip, inside] = before + 1
        return before

    def new(self, e):
        """Did anybody do this today?"""
        kind = e['ev']
        if kind == 'person':
            return e.get('yes') is True                      # a person is always worth a page
        if kind == 'login' and e.get('by') == 'telnet':
            first = e.get('ok') is True and self.again(e['ip'], True) < FIRST_IN
            fresh = self.words < PASSWORDS and self.first('login', '%s %s' % (e.get('user'), e.get('password')))
            self.words += fresh
            return first or fresh
        what = {'command': 'text', 'url': 'url', 'upload': 'sha256', 'key': 'print', 'tunnel': 'to', 'heard': 'first'}.get(kind)
        if not what:
            return False
        text = str(e.get(what))[:1000]
        if kind == 'command':
            text = shape(text)
        elif kind == 'url':                                  # the same link on another port is the same
            text = re.sub(r'^([^/]*?):\d+(?=/|$)', r'\1', text.split('://')[-1])
        elif kind == 'heard':                                # only the first line: after it comes the password
            text = re.sub(r'(\\xff\\xf[b-e](\\x..|.))+', '', text).split('\\x0d')[0].split('\\x0a')[0][:24]
        return self.first(kind, text)

    def first(self, kind, text):
        """True only once a day for the same thing."""
        mark = hashlib.sha256(('%s %s' % (kind, text)).encode('utf-8', 'replace')).digest()[:8]
        if mark in self.known or len(self.known) >= MANY:
            return False
        self.known.add(mark)
        return True

    def take(self, e, used):
        """The events to write down now: this one, none, or a whole visit that waited."""
        ip, id_, end = e.get('ip'), e.get('id'), e['ev'] == 'close'
        if not isinstance(ip, str) or not id_:
            return [e]                                       # Room 22 says something about itself
        net, new = block(ip), self.new(e)
        spent = self.spent.get(net, 0)
        loud = spent > self.each or used > self.room * .75 and spent > self.little
        door = e['ev'] == 'knock' and e.get('client') == 'telnet'
        if door:
            loud |= self.again(ip, False) >= FIRST
        if id_ not in self.open:
            if e.get('late'):
                return self.write([e], net) if not loud else []
            if len(self.open) >= 5 * WAITING:
                self.count(self.open.pop(next(iter(self.open))))
            self.open[id_] = {'ip': ip, 't': e['t'], 'tries': 0, 'in': 0, 'commands': 0, 'telnet': door, 'events': []} if loud else None
        wait = self.open.pop(id_) if end else self.open[id_]
        if wait is None:
            return self.write([e], net) if end or spent < 2 * self.each else []
        if len(wait['events']) < LONGEST:
            wait['events'].append(e)
        wait['tries'] += e['ev'] == 'login'
        wait['in'] |= e['ev'] == 'login' and e.get('ok') is True
        wait['commands'] += e['ev'] == 'command'
        if new and spent < 2 * self.each:
            if not end:
                self.open[id_] = None
            return self.write(wait['events'], net)
        if end:
            self.count(wait)
        return []

    def write(self, events, net):
        self.pay(net, sum(len(json.dumps(e)) + 1 for e in events))
        return events

    def count(self, wait):
        if wait is None:
            return
        row = self.more.setdefault(wait['ip'], {'since': wait['t'], 'visits': 0, 'tries': 0, 'in': 0, 'commands': 0, 'telnet': 0})
        row['visits'] += 1
        for k in ('tries', 'in', 'commands', 'telnet'):
            row[k] += int(wait[k])

    def sums(self, now, all_=False):
        """One "repeat" line for each address that only repeated itself."""
        if self.since is None:
            self.since = now
        if not self.more or not all_ and now - self.since < EVERY and len(self.more) < 500:
            return []
        more, self.more, self.since = self.more, {}, now
        return [{'t': round(now, 3), 'ev': 'repeat', 'ip': ip, **row} for ip, row in more.items()]

    def cast(self, id_, head, frames, limit):
        """Is this recording worth its place? The first ones of each script are, and every person."""
        if self.open.get(id_) is not None:
            return False                                     # nothing new so far
        card = head.get('room22') if isinstance(head, dict) else None
        card = card if isinstance(card, dict) else {}
        net, size = 'cast ' + block(str(card.get('ip'))), sum(len(f[2]) for f in frames if isinstance(f, list) and len(f) == 3 and isinstance(f[2], str))
        if card.get('person') is not True:
            lines = sorted({shape(f[2][:1000]) for f in frames if isinstance(f, list) and len(f) == 3 and f[1] == 'm' and isinstance(f[2], str)})
            script = hashlib.sha256('\n'.join(lines).encode('utf-8', 'replace')).digest()[:8]
            if self.casts.get(script, 0) >= SAME or self.spent.get(net, 0) > limit // 5:
                return False
            if script in self.casts or len(self.casts) < MANY:
                self.casts[script] = self.casts.get(script, 0) + 1
        self.pay(net, size)
        return True
