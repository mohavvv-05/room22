"""The ring: all attackers share one server, and they fight for it.

Each visitor still writes on their own layer (see disk.py). But a real server
is shared, so what one attacker leaves must be there for the next one, who can
delete it, kill it and take over. That is this file.

What passes from one visitor to another is only a trace: "a program with this
name, this size, started at this time". It is made new by us. The bytes of a
file, the real key, the address of a mining pool or any other text somebody
wrote never reach another visitor. So nobody can use the ring to hand out
programs or messages.

The rules are simple, because the score must be honest:

  - The server belongs to whoever has something here that stays: a running
    program, a key, a user, a cron job or a service.
  - You win only when you really remove something that somebody else left.
  - The same key or the same program from two addresses is one gang. A gang
    that cleans up after itself wins nothing.
"""
import base64
import hashlib
import re
import time
from collections import deque

from .accounts import Accounts, hash_like
from .node import Node

MOST, MOST_EACH, FILES = 80, 16, 9             # traces for everybody, and for one address
KEEP = 10 * 86400                    # seconds; then the trace is gone, like an old file in /tmp
STAYS = ('program', 'key', 'user', 'cron', 'service')
KINDS = STAYS + ('file',)
BACK = 'cron', 'service'             # these start a killed program again
WHEN = re.compile(r'@(?:reboot|hourly|daily|weekly|monthly|yearly|annually|midnight)|(?:[\d*/,-]{1,12}[ \t]+){4}[\d*/,-]{1,12}')
KEY = re.compile(r'((?:ssh|ecdsa|sk)-[\w@.\-]{3,60})\s+(AAAA[0-9A-Za-z+/=]{20,2000})[ \t]*([^\s"\']{0,80})')
KEY_TYPES = ('ssh-rsa', 'ssh-ed25519', 'ecdsa-sha2-nistp256', 'ssh-dss')
CRONTABS = '/var/spool/cron/crontabs/', '/var/spool/cron/', '/etc/cron.d/'
UNITS = '/etc/systemd/system/', '/lib/systemd/system/', '/usr/lib/systemd/system/'
NOT = re.compile(r'^/(proc|sys)/|/\.ssh/|/\.\w*_history$|^/var/(log|spool)/|^/etc/(passwd|shadow|group|gshadow|crontab|hosts|resolv\.conf)')
BUSY = 60.0                          # percent of a processor: more is a miner


def tidy(name, most=24):
    """A name without anything that could be a message or a trick."""
    name = re.sub(r'[^A-Za-z0-9._+-]', '_', name)[:most]
    return '_' + name[1:] if name[:1] == '-' else name or '_'


def tidy_path(path):
    parts = [tidy(p) for p in path.split('/') if p not in ('', '.', '..')]
    return '/' + '/'.join(parts[:6])


POINTS = {'session': 3, 'program': 3, 'service': 3, 'cron': 2, 'key': 2, 'user': 2, 'file': 1}


def network(ip):
    """The neighbourhood of an address: /16, or /32 for IPv6. Rented servers often come as a block."""
    return ':'.join(ip.split(':')[:2]) if ':' in ip else '.'.join(ip.split('.')[:2])


def points(fight, before=(), person=None, others=1, gang=lambda ip: ip):
    """(points, why it is less) of one fight.

    Removing something is easy: most scripts begin with "kill everything".
    So a win counts by what was taken, and it counts less when it was no
    real fight: the same network, the same loser again, a blind sweep, or
    something that stood there for only a moment."""
    kinds = fight['what']
    full = sum(POINTS.get(k, 1) * min(2, kinds.count(k)) for k in set(kinds)) + 5 * fight['belt']
    if network(fight['by']) == network(fight['of']):
        return 0, 'the same network'
    if any(gang(f['by']) == gang(fight['by']) and gang(f['of']) == gang(fight['of']) and 0 <= fight['t'] - f['t'] < 86400 for f in before):
        return 0, 'the same two again'
    less = []
    if person is False and (others > 1 or sum(gang(f['by']) == gang(fight['by']) and fight['t'] - f['t'] < 86400 for f in before) >= 2):
        less.append('a blind sweep')
    if fight['held'] < 60:
        less.append('it stood there for less than a minute')
    return max(1, full >> len(less)), ' and '.join(less)


class Trace:
    """One thing that somebody left. Only these few facts exist for the others."""
    FIELDS = ('role', 'kind', 'ip', 'visit', 'since', 'path', 'name', 'size', 'mode', 'user', 'uid', 'pid', 'cpu', 'rss', 'gpu', 'mark', 'look', 'when')
    __slots__ = FIELDS + ('loose', 'real', 'row', 'down', 'node')

    def __init__(self, **facts):
        for k in self.FIELDS:
            setattr(self, k, facts.get(k, 0 if k in ('since', 'size', 'mode', 'uid', 'pid', 'cpu', 'rss', 'gpu') else ''))
        self.loose = True                # its owner has no copy of it any more (we started again)
        self.real = self.row = self.node = None
        self.down = 0                    # killed, but cron brings it back at this time

    def facts(self):
        return {k: getattr(self, k) for k in self.FIELDS}


class View:
    """What the traces on one machine look like as files and lines."""

    def __init__(self, ring, role):
        self.nodes, self.names, self.lines, self.files, self.programs = {}, {}, {}, {}, []
        # These lists change too when somebody makes a user or changes a password
        self.more = {'/etc/shadow', '/etc/group'} if any(r == role for r, _ in ring.accounts.changes) or any(t.role == role and t.kind == 'user' for t in ring.traces) else ()
        for t in ring.traces:
            if t.role != role:
                continue
            if t.kind == 'program':
                self.programs.append(t)
                continue
            if t.kind in ('key', 'user', 'cron'):
                self.lines.setdefault(t.path, []).append(t)
            else:
                self.files[t.path] = t
                self.nodes[t.path] = ring.node(t)
            here = t.path
            while here != '/':                               # the folders on the way
                parent, _, name = here.rpartition('/')
                parent = parent or '/'
                self.names.setdefault(parent, set()).add(name)
                if here != t.path and here not in self.nodes:
                    self.nodes[here] = Node('d', '', 0o755, t.uid, t.uid, t.since)
                here = parent


class Ring:
    def __init__(self, seed, guests=None, planted=None, welcome=None):
        self.seed, self.guests = seed, guests if guests is not None else {}
        self.planted, self.welcome = planted if planted is not None else {}, welcome if welcome is not None else {}
        self.traces, self.fights, self.robbed = [], deque(maxlen=60), {}
        self.king, self.before = None, None                  # who holds the server, and who held it last
        self.gangs, self.bands, self.last_gang = {}, {}, 0   # address -> gang, key or program -> gang
        self.pids, self.views, self.inside = {}, {}, []
        self.accounts = Accounts(seed, self.same)
        self.dirty = False

    # --- what others see ---------------------------------------------------
    def view(self, role):
        if role not in self.views:
            self.views[role] = View(self, role)
        return self.views[role]

    def changed(self):
        self.views, self.dirty = {}, True

    def word(self, text, n=40):
        return hashlib.sha256(('%s:ring:%s' % (self.seed, text)).encode('utf-8', 'surrogateescape')).hexdigest()[:n]

    def node(self, t):
        """The file another visitor finds. We made everything in it."""
        if t.node is None:
            from .world import elf
            label, size = t.mark or t.path, max(64, t.size)
            if t.kind == 'service':
                text, size = '[Unit]\nDescription=%s\nAfter=network.target\n\n[Service]\nType=simple\nExecStart=%s\nRestart=always\n\n[Install]\nWantedBy=multi-user.target\n' % (t.name, t.when or '/usr/bin/' + t.name), None
            elif t.look == 'script':
                text, size = '#!/bin/bash\ncd "$(dirname "$0")" || exit\nchmod +x ./*\nfor f in ./*; do\n  [ -x "$f" ] && [ "$f" != "$0" ] && nohup "$f" >/dev/null 2>&1 &\ndone\n', None
            elif t.look == 'program':
                text = lambda: elf(label, size)
            else:
                text = lambda: '\x1f\udc8b\x08\0' + elf(label, size)[60:]
            t.node = Node('f', text, t.mode or 0o755, t.uid, t.uid, t.since, size=size, tag='ring')
        return t.node

    def line(self, t):
        """The line another visitor reads in a list: a key, a user or a cron job."""
        if t.kind == 'key':
            raw = hashlib.shake_128(self.word(t.mark).encode()).digest(400)
            size = {'ssh-rsa': 256, 'ssh-ed25519': 32}.get(t.look, 65)
            blob = lambda b: len(b).to_bytes(4, 'big') + b
            body = blob(t.look.encode()) + (blob(b'\1\0\1') + blob(b'\0' + bytes([raw[0] | 128]) + raw[1:size]) if t.look == 'ssh-rsa' else blob(raw[:size]))
            return '%s %s %s' % (t.look, base64.b64encode(body).decode(), t.name)
        if t.kind == 'user':
            return '%s:x:%d:%d::%s:/bin/bash' % (t.name, t.uid, t.uid, '/root' if t.look == 'root' else '/home/' + t.name)
        return '%s %s%s >/dev/null 2>&1' % (t.when, 'root ' if t.path.startswith('/etc/') else '', t.name)

    def is_mine(self, t, layer):
        return t.ip == layer.guest.ip and not t.loose

    def mixed(self, layer, path, node):
        """A list with the lines of the others in it, after what was always there."""
        lines = [self.line(t) for t in self.view(layer.role).lines.get(path, ()) if not self.is_mine(t, layer)]
        if not lines:
            return node
        old = layer.disk.nodes.get(path)
        text = node.text(layer.shell) if node is not None else ''
        base = old.text(layer.shell) if old is not None else ''
        at = len(base) if text.startswith(base) else 0
        new = node.copy() if node is not None else Node('f', '', 0o600)
        new.data, new.size, new.tag, new.sums = text[:at] + ''.join(l + '\n' for l in lines) + text[at:], None, None, None
        new.mtime = max([new.mtime] + [int(t.since) for t in self.view(layer.role).lines[path]])
        return new

    def completed(self, layer, path, node):
        """/etc/shadow and /etc/group: they must say the same as /etc/passwd and the last password."""
        text, now = node.text(layer.shell) if node is not None else '', time.time()
        have = {l.split(':')[0] for l in text.splitlines()}
        if path == '/etc/shadow':
            for (role, user), row in self.accounts.changes.items():
                last = row[-1]
                if role == layer.role and user in have and last['ip'] != layer.guest.ip:
                    text = re.sub('^%s:[^:\n]*:[^:\n]*:' % re.escape(user), lambda m: '%s:%s:%d:' % (user, hash_like(last['h'], user), last['t'] // 86400), text, count=1, flags=re.M)
        for t in self.view(layer.role).lines.get('/etc/passwd', ()):
            if t.kind == 'user' and t.name not in have:
                made = self.accounts.of(layer.role, t.name)
                text += '%s:x:%d:\n' % (t.name, t.uid) if path == '/etc/group' else '%s:%s:%d:0:99999:7:::\n' % (t.name, hash_like(made[-1]['h'], t.name) if made else '!', min(now, t.since) // 86400)
        new = node.copy() if node is not None else Node('f', '', 0o640)
        new.data, new.size, new.tag, new.sums = text, None, None, None
        return new

    def users(self, role):
        """{name: number} of the users that attackers made on this machine."""
        return {t.name: t.uid for t in self.view(role).lines.get('/etc/passwd', ()) if t.kind == 'user'}

    def rows(self, layer):
        """The programs of the others, for ps, top and /proc."""
        now, out = time.time(), []
        for t in self.view(layer.role).programs:
            if t.down and t.down <= now:
                self.rise(t)
            if not t.down and not self.is_mine(t, layer):
                out.append(dict(user=t.user, pid=t.pid, ppid=1, cpu=t.cpu, mem=round(t.rss * 100 / layer.mem_kb, 1), vsz=t.rss * 3, rss=t.rss, tty='?', stat='Sl' if t.cpu > BUSY else 'S',
                                cmd=t.name, exe=t.path, t=t.since, unit='ssh.service', gpu=t.gpu))
        return out

    def rise(self, t):
        """Cron or systemd started it again."""
        t.pid, t.since, t.down = self.next_pid(t.role), t.down, 0
        if t.row is not None:
            t.row.update(pid=t.pid, t=t.since, down=0)
        self.dirty = True

    def next_pid(self, role):
        self.pids[role] = self.pids.get(role, 60000) + 3
        return self.pids[role]

    def others(self, layer):
        """[(terminal, address, session)] of the attackers who are inside right now."""
        out = [s for s in self.inside if s.guest is not layer.guest and s.home.world.role == layer.role]
        a, b, c, _ = layer.guest.co.net.split('.')           # never the real address: it may belong to a victim
        return [('pts/%d' % (i + 2), '%s.%s.%d.%d' % (a, b, int(c) + 1, 20 + int(self.word(s.guest.ip, 4), 16) % 200), s) for i, s in enumerate(out[-4:])]

    def shells(self, layer):
        out = []
        for tty, _, s in self.others(layer):
            for p in s.home.chain:
                out.append({**p, 'own': False, 'tty': tty if p['tty'] != '?' else '?', 'cmd': p['cmd'].replace('pts/0', tty)})
        return out

    # --- what a visitor leaves ------------------------------------------------
    def sync(self, guest):
        """Look at what this visitor has now, and update their traces."""
        found = {}
        for role, layer in guest.layers.items():
            if layer.ring is self:
                for t in self.look(layer, guest, role):
                    found[t.role, t.kind, t.path if t.kind != 'program' else t.pid, t.mark if t.kind == 'key' else t.name] = t
        mine = {(t.role, t.kind, t.path if t.kind != 'program' else t.pid, t.mark if t.kind == 'key' else t.name): t for t in self.traces if t.ip == guest.ip and not t.loose}
        changed = False
        for key, t in mine.items():
            if key not in found and not t.down:              # they took it away themselves
                self.traces.remove(t)
                changed = True
                if t.kind == 'user':
                    self.accounts.drop(t.role, t.name)
        room = MOST_EACH - sum(t.ip == guest.ip for t in self.traces)
        for key, t in sorted(found.items(), key=lambda x: x[1].kind == 'file'):      # what stays goes first
            if key in mine or t.kind == 'file' and self.theirs(t, guest):
                continue
            for old in [o for o in self.traces if o.ip == guest.ip and o.loose and (o.role, o.kind, o.path) == (t.role, t.kind, t.path)]:
                self.traces.remove(old)                      # the same thing again, after we started again
                room += 1
            if room <= 0:
                break
            room -= 1
            t.loose = False
            self.traces.append(t)
            changed = True
            if t.mark and t.kind in ('key', 'program', 'file'):
                self.join(guest.ip, t.mark)
            if t.kind == 'user' and t.when == 'hash' and not self.accounts.of(t.role, t.name):
                self.accounts.change(t.role, t.name, None, guest.ip, guest.visit)      # they wrote a hash in /etc/passwd
        if changed:
            self.trim()
            self.changed()
            self.belt(guest)

    def theirs(self, t, guest):
        old = self.view(t.role).files.get(t.path)
        return old is not None and old.ip != guest.ip

    def look(self, layer, guest, role):
        """What this visitor has on one machine that others could find."""
        now, disk, users, out = time.time(), layer.disk.nodes, layer.users or {}, []
        base = dict(role=role, ip=guest.ip, visit=guest.visit, since=now)
        started = {p['exe']: p for p in layer.born if p.get('exe') and p['pid'] not in layer.dead}
        for p in started.values():
            node = layer.mine.get(p['exe'])
            t = Trace(**{**base, 'since': p['t']}, kind='program', path=tidy_path(p['exe']), name=self.shown(p), user=p['user'] if p['user'] in users else 'root', pid=p['pid'], cpu=p['cpu'], rss=p['rss'], gpu=p.get('gpu', 0), mark=mark_of(node))
            t.row, t.real = p, (p['exe'], None)
            out.append(t)
        files = []
        for path, n in layer.mine.items():
            if n is None or n.kind != 'f':
                continue
            if path.endswith(('/authorized_keys', '/authorized_keys2')):
                for kind, blob, note in KEY.findall(n.data if isinstance(n.data, str) else '')[:4]:
                    t = Trace(**base, kind='key', path=path, name='@'.join(tidy(n) for n in (note or 'root@localhost').split('@')[:2]), mark=hashlib.sha256(blob.encode()).hexdigest()[:32], look=kind if kind in KEY_TYPES else 'ssh-rsa')
                    if not any(o.kind == 'key' and o.mark == t.mark and o.path == path for o in out) and blob not in text_of(disk.get(path)):
                        t.real = path, blob
                        out.append(t)
            elif path == '/etc/passwd':
                old = {l.split(':')[0] for l in text_of(disk.get(path)).splitlines()}
                for l in text_of(n).splitlines():
                    f = l.split(':')
                    if len(f) > 6 and f[0] not in old and f[2].isdigit():
                        t = Trace(**base, kind='user', path=path, name=tidy(f[0]), uid=int(f[2]) if int(f[2]) < 60000 else 1000, look='root' if f[5] == '/root' else '', when='hash' if len(f[1]) > 4 else '')
                        t.real = path, l
                        out.append(t)
            elif path.startswith(CRONTABS):
                old = text_of(disk.get(path))
                for l in text_of(n).splitlines()[:40]:
                    m = WHEN.match(l.strip())
                    if m and l not in old:
                        t = Trace(**base, kind='cron', path=tidy_path(path), name=program_in(l.strip()[m.end():]), when=re.sub(r'\s+', ' ', m[0]))
                        t.real = path, l
                        out.append(t)
            elif path.startswith(UNITS) and path.endswith('.service') and path not in disk:
                m = re.search(r'^ExecStart=[-@!]*(\S+)', text_of(n), re.M)
                t = Trace(**base, kind='service', path=tidy_path(path[:-8]) + '.service', name=tidy(path.rsplit('/', 1)[1][:-8]), when=tidy_path(m[1]) if m else '', mode=0o644)
                t.real = path, None
                out.append(t)
            elif path not in disk and not NOT.search(path) and (n.sums or n.mode & 0o111 or n.tag == 'elf' or path in started):
                files.append((path not in started, not n.mode & 0o111, path, n))
        for _, _, path, n in sorted(files, key=lambda x: x[:3])[:FILES]:
            text = n.data if isinstance(n.data, str) else ''
            look = 'script' if text[:2] == '#!' else 'program' if text[:4] == '\x7fELF' or (n.sums or {}).get('elf') else 'data'
            t = Trace(**base, kind='file', path=tidy_path(path), name=tidy(path.rsplit('/', 1)[1]), size=min(n.length(layer.shell), 1 << 26), mode=n.mode & 0o777, uid=n.uid if n.uid < 60000 else 0, mark=mark_of(n), look=look)
            t.real = path, None
            if t.path not in disk:
                out.append(t)
        return out

    def shown(self, p):
        """The name in "ps": without its arguments, those are a text."""
        words = p['cmd'].split() or [p['exe']]
        if p['exe'] == '/usr/bin/bash' and len(words) > 1:   # a script that never ends
            return '/bin/bash ' + tidy(words[1].rsplit('/', 1)[-1])
        first = words[0]
        return ('./' if first[:2] == './' else '') + tidy_path(first).lstrip('/' if first[:1] != '/' else '')[:60]

    def trim(self):
        """Old traces go, and when it is too full the fullest address loses its oldest."""
        now = time.time()
        for t in [t for t in self.traces if now - t.since > KEEP]:
            self.traces.remove(t)
        while len(self.traces) > MOST:
            count = {}
            for t in self.traces:
                count[t.ip] = count.get(t.ip, 0) + 1
            most = max(count.values())
            self.traces.remove(next(t for t in self.traces if count[t.ip] == most))

    # --- the fight ---------------------------------------------------------------
    def throw(self, t, guest):
        """This visitor removed something. It is gone for everybody, its owner too."""
        if t not in self.traces:
            return
        self.traces.remove(t)
        self.changed()
        self.evict(t)
        if t.ip != guest.ip and (t.kind != 'file' or t.size):       # an empty test file is nothing to fight for
            self.robbed.setdefault(t.ip, []).append((t.kind, t.name, guest.ip))
            if len(self.robbed) > 500:
                self.robbed.pop(next(iter(self.robbed)))
            guest.took.append(t)
            guest.note('threw', what=t.kind, name=t.name, owner=t.visit, of=t.ip, after=int(time.time() - t.since))
        if t.kind in BACK:                                   # nobody starts them again now
            for p in [p for p in self.traces if p.kind == 'program' and p.down and p.ip == t.ip and p.role == t.role and not self.comes_back(p)]:
                self.throw(p, guest)
        self.belt(guest)

    def comes_back(self, t):
        return any(o.kind in BACK and o.ip == t.ip and o.role == t.role for o in self.traces)

    def killed(self, layer, pid):
        """True when this process belongs to another attacker."""
        for tty, _, s in self.others(layer):
            if any(p['pid'] == pid for p in s.home.chain):
                layer.guest.note('threw', what='session', name=tty, owner=s.guest.visit, of=s.guest.ip, after=int(time.time() - s.began))
                layer.guest.took.append(Trace(kind='session', ip=s.guest.ip, visit=s.guest.visit, since=s.began))
                self.inside.remove(s)
                s.throw_out()
                return True
        t = next((t for t in self.view(layer.role).programs if t.pid == pid and not self.is_mine(t, layer)), None)
        if t is None:
            return False
        if self.comes_back(t):
            t.down = time.time() + 61 - time.time() % 60
            if t.row is not None:
                t.row['down'] = t.down
            self.dirty = True
            if t.ip != layer.guest.ip:
                layer.guest.note('hit', name=t.name, owner=t.visit, of=t.ip)
        else:
            self.throw(t, layer.guest)
        return True

    def evict(self, t):
        """Take it away from the layer of its owner."""
        if t.kind == 'key':
            for blob in [b for b in self.planted if hashlib.sha256(b.encode()).hexdigest()[:32] == t.mark]:
                del self.planted[blob]
        if t.kind == 'user':
            self.welcome.get(t.ip, {}).pop(t.name, None)
            self.accounts.drop(t.role, t.name)
        guest = self.guests.get(t.ip)
        layer = guest and guest.layers.get(t.role)
        if not layer or t.loose or not t.real:
            return
        path, line = t.real
        if t.kind == 'program':
            layer.dead.add(t.row['pid'])
        elif line is None:
            while path != '/' and (path == t.real[0] or path in layer.mine and path not in layer.disk.nodes and not layer.list(path)):
                layer.mine.pop(path, None)                   # and the folder, when it was the last one in it
                folder, _, name = path.rpartition('/')
                layer.added.get(folder or '/', set()).discard(name)
                path = folder or '/'
        else:
            node = layer.mine.get(path)
            if node is not None and isinstance(node.data, str):
                node.data, node.size = ''.join(l for l in node.data.splitlines(True) if line not in l), None
                if not node.data and path not in layer.disk.nodes and path.startswith(CRONTABS):
                    layer.mine.pop(path, None)               # crontab -r removes the whole file
                    layer.added.get(path.rpartition('/')[0], set()).discard(path.rpartition('/')[2])

    def rebooted(self, layer):
        """Every program stops. Those with a cron job or a service come back."""
        for t in [t for t in self.view(layer.role).programs if not self.is_mine(t, layer)]:
            if not t.down:
                self.killed(layer, t.pid)

    # --- gangs and the belt ----------------------------------------------------------
    def same(self, a, b):
        """Are these two addresses one gang, as far as we know?"""
        return a == b or a in self.gangs and self.gangs[a] == self.gangs.get(b)

    def gang(self, ip):
        if ip not in self.gangs:
            if len(self.gangs) > 2000:
                self.gangs.pop(next(iter(self.gangs)))
            self.last_gang += 1
            self.gangs[ip] = self.last_gang
        return self.gangs[ip]

    def join(self, ip, mark):
        """The same key or the same program: the same people."""
        mine, theirs = self.gang(ip), self.bands.get(mark)
        if theirs is None:
            if len(self.bands) > 2000:
                self.bands.pop(next(iter(self.bands)))
            self.bands[mark] = mine
        elif theirs != mine:
            for d in (self.gangs, self.bands):
                for k in [k for k, g in d.items() if g == mine]:
                    d[k] = theirs
            if self.king and self.king['gang'] == mine:
                self.king['gang'] = theirs

    def belt(self, guest=None, end=False):
        """Who holds the server now? Somebody who just threw out the holder gets
        the time of their visit to put something there, before it goes to the next."""
        now, k = time.time(), self.king
        holders = {}
        for t in self.traces:
            if t.kind in STAYS:
                holders.setdefault(self.gang(t.ip), t)
        if k and k['gang'] in holders:
            if not any(t.ip == k['ip'] for t in self.traces):
                k.update(ip=holders[k['gang']].ip, visit=holders[k['gang']].visit)
            return
        if k:
            self.before = {**k, 'until': now, 'by': guest.ip if guest and guest.ip != k['ip'] else ''}
            self.king, self.dirty = None, True
        if not holders:
            return
        b = self.before
        if b and b['gang'] in holders and now - b['until'] < 300:       # only cleaned up and came back
            t = holders[b['gang']]
            self.king = {'gang': b['gang'], 'ip': t.ip, 'visit': t.visit, 'since': b['since'], 'over': b.get('over', '')}
            self.before = None
            return
        mine = guest and holders.get(self.gang(guest.ip))
        if b and b['by'] and not mine and not end and any(s.guest.ip == b['by'] for s in self.inside):
            return
        t = mine or min(holders.values(), key=lambda t: t.since)
        won = bool(mine and b and b['by'] == guest.ip and now - b['until'] < 3600)
        self.king = {'gang': self.gang(t.ip), 'ip': t.ip, 'visit': t.visit, 'since': now, 'over': b['ip'] if won else ''}
        if guest:
            guest.note('belt', holder=t.ip, over=self.king['over'], held=int(b['until'] - b['since']) if won else 0)

    def arrive(self, session):
        guest = session.guest
        self.inside.append(session)
        lost = [(k, n) for k, n, by in self.robbed.pop(guest.ip, ()) if self.gang(by) != self.gang(guest.ip)]
        if lost:                                             # they come back, and it is gone
            guest.note('robbed', lost=[k for k, _ in lost][:12], names=[n for _, n in lost][:12])

    def leave(self, session):
        if session in self.inside:
            self.inside.remove(session)
        self.sync(session.guest)
        self.count(session.guest)
        self.belt(session.guest, True)

    def count(self, guest):
        """The score of this visit. Only now we know if they are one gang."""
        took, guest.took = guest.took, []
        mine, losers = self.gang(guest.ip) if took else 0, {}
        for t in took:
            if self.gang(t.ip) != mine:
                losers.setdefault(t.ip, []).append(t)
        for ip, things in losers.items():
            k = self.king
            fight = {'t': round(time.time()), 'by': guest.ip, 'visit': guest.visit, 'of': ip, 'their': things[0].visit, 'what': [t.kind for t in things][:12],
                     'held': int(time.time() - min(t.since for t in things)), 'belt': bool(k and k['ip'] == guest.ip and k['over'] == ip)}
            fight['points'], fight['less'] = points(fight, self.fights, guest.person, len(losers), self.gang)
            self.fights.append(fight)
            self.dirty = True
            guest.note('won', **{('over' if a == 'of' else a): b for a, b in fight.items() if a not in ('t', 'by', 'visit')})

    def loosen(self, ip=None):
        """We forget what a visitor wrote. Their traces stay for the others."""
        for t in self.traces:
            if ip in (None, t.ip):
                t.loose, t.real, t.row = True, None, None

    def opens(self, blob, user):
        """A key from before we started again still works, until somebody removes it."""
        mark = hashlib.sha256(blob.encode()).hexdigest()[:32]
        home = '/root' if user == 'root' or any(t.kind == 'user' and t.name == user and t.look == 'root' for t in self.traces) else '/home/' + user
        return any(t.kind == 'key' and t.mark == mark and t.path in (home + '/.ssh/authorized_keys', home + '/.ssh/authorized_keys2') for t in self.traces)

    # --- to the storage program, and back -------------------------------------------
    def wipe(self):
        self.__init__(self.seed, self.guests, self.planted, self.welcome)

    def state(self):
        self.dirty = False
        near = {t.ip for t in self.traces} | {f[k] for f in self.fights for k in ('by', 'of')} | ({self.king['ip']} if self.king else set()) | {c['ip'] for row in self.accounts.changes.values() for c in row} | {ip for _, who in self.accounts.opened.values() for ip in who}
        return {'v': 1, 't': round(time.time()), 'traces': [t.facts() for t in self.traces], 'king': self.king, 'fights': list(self.fights),
                'gangs': {ip: g for ip, g in self.gangs.items() if ip in near}, 'bands': dict(list(self.bands.items())[-300:]), 'pids': self.pids, 'accounts': self.accounts.state()}

    def load(self, data):
        """Read it back. Nothing in it is trusted: every field is made clean again."""
        num = lambda x, top=1 << 40: min(max(0, x), top) if isinstance(x, (int, float)) and x == x else 0
        text = lambda x, n=64: re.sub(r'[^A-Za-z0-9._:/@*, +-]', '_', x)[:n] if isinstance(x, str) else ''
        address = lambda x: x if isinstance(x, str) and re.fullmatch(r'[0-9a-fA-F.:]{2,45}', x) else ''
        now = time.time()
        for f in data.get('traces', [])[:MOST]:
            t = Trace(**{k: (num(f.get(k)) if isinstance(v, (int, float)) else text(f.get(k))) for k, v in Trace().facts().items()})
            t.ip, t.path, t.since = address(f.get('ip')), tidy_path(t.path), min(t.since, now)
            t.name = re.sub(r'[*:,]', '_', t.name) if t.kind == 'program' else re.sub(r'[ *:,]', '_', t.name) if t.kind in ('cron', 'key') else tidy(t.name)
            t.pid, t.uid, t.mode = int(t.pid) % 4194304, int(t.uid) % 60000, int(t.mode) & 0o777
            if t.kind == 'cron' and not WHEN.fullmatch(t.when) or t.kind == 'key' and t.look not in KEY_TYPES or t.kind not in KINDS or not t.ip or not t.role:
                continue
            self.traces.append(t)
        self.gangs = {ip: int(num(g, 1 << 30)) for ip, g in list(data.get('gangs', {}).items())[:2000] if address(ip)}
        self.bands = {text(m, 64): int(num(g, 1 << 30)) for m, g in list(data.get('bands', {}).items())[:300]}
        self.last_gang = max([0, *self.gangs.values(), *self.bands.values()])
        self.pids = {text(r, 12): int(num(p, 4000000)) for r, p in list(data.get('pids', {}).items())[:12]}
        k = data.get('king')
        if k and address(k.get('ip')):
            self.king = {'gang': int(num(k.get('gang'))), 'ip': k['ip'], 'visit': text(k.get('visit'), 10), 'since': min(num(k.get('since')), now), 'over': address(k.get('over'))}
        for f in data.get('fights', [])[-60:]:
            if address(f.get('by')) and address(f.get('of')):
                fight = ({'t': int(num(f.get('t'))), 'by': f['by'], 'visit': text(f.get('visit'), 10), 'of': f['of'], 'their': text(f.get('their'), 10),
                                    'what': [w for w in f.get('what', []) if w in KINDS + ('session',)][:12], 'held': int(num(f.get('held'))), 'belt': f.get('belt') is True})
                there = isinstance(f.get('points'), int)     # fights from before we counted points get them now
                fight['points'], fight['less'] = (int(num(f['points'], 99)), text(f.get('less'), 80)) if there else points(fight, self.fights, gang=lambda ip: self.gangs.get(ip, ip))
                self.fights.append(fight)
        self.accounts.load(data.get('accounts') or {})
        self.trim()
        self.belt()
        self.views = {}


def text_of(node):
    return node.data if node is not None and isinstance(node.data, str) else node.text() if node is not None and node.tag != 'live' else ''


def mark_of(node):
    """Two visitors with the same program: we see it at its hash."""
    return ((node.sums or {}).get('sha256') or '')[:32] if node is not None else ''


def program_in(command):
    """The program in a line for cron. The rest of the line is theirs, we do not pass it on."""
    m = re.search(r'(?<![\w:/])/(?!dev/null)[\w.+/-]{2,120}', command)
    return tidy_path(m[0]) if m else tidy(command.split()[0].rsplit('/', 1)[-1]) if command.split() else 'sh'
