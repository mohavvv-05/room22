"""The fake disk.

There is no real file behind it. Files are Python objects in memory, so a
path like ../../etc/shadow can only ever reach a file that we invented.

One Disk is shared by everybody and never changes. Each visitor writes on
their own Layer, a thin sheet on top of the shared disk. Between the two is
the ring (ring.py): the traces that other visitors left.
"""
import posixpath
import time

from .living import process_file, process_names
from .node import DiskError, Node                         # noqa: F401

MAX_NODES = 1200             # files one visitor may create or change
MAX_BYTES = 512 * 1024       # bytes we remember of what one visitor wrote
START = 1024                 # after that: only the start of each file, and its size
NOTHING = Node()


def weight(node):
    return len(node.data) if node is not None and isinstance(node.data, str) else 0


class Disk:
    """The shared, read-only disk."""

    def __init__(self):
        self.nodes = {'/': Node('d')}
        self.names = {'/': set()}
        self.inside = {}                 # folder -> how many folders are in it, when somebody asked
        self.open = None                 # the only folders where one may write, on a small device

    def add(self, path, node):
        parent, name = posixpath.split(path)
        if parent not in self.nodes:
            self.add(parent, Node('d', mtime=node.mtime))
        self.nodes[path] = node
        self.names[parent].add(name)
        if node.kind == 'd':
            self.names.setdefault(path, set())


class Purse:
    """What one visitor may still use, on all machines together."""

    def __init__(self):
        self.nodes = self.bytes = 0
        self.spent, self.at = 0.0, 0.0   # processor time, given back slowly
        self.looks, self.looked = 0, set()       # texts we searched for clues


class Layer:
    """What one visitor sees on one machine: the shared disk plus their own changes."""

    def __init__(self, disk, purse=None, ring=None, guest=None, role=None):
        self.disk, self.purse = disk, purse or Purse()
        self.ring, self.guest, self.role = ring, guest, role     # what others left here
        self.users, self.mem_kb = {}, 1 << 24
        self.mine = {}                   # path -> Node, or None when deleted
        self.added = {}                  # folder -> the names they touched in it
        self.dead = set()                # processes they killed
        self.born = []                   # programs they started
        self.stopped, self.again, self.jobs = set(), {}, {}     # services they stopped, services they restarted: unit -> (pid, time)
        self.extra, self.gone = {}, set()        # packages they installed or removed
        self.sql = {}                    # what they changed in the databases
        self.boxes = {}                  # containers they stopped or removed
        self.logins, self.sudo = [], []  # lines for auth.log
        self.owner = None                # the administrator, when they are here too
        self.last = {}                   # user -> (time, address) of the last login
        self.own_pids = 0
        self.boot = None                 # when they restarted the machine
        self.servants = None, {}         # the system's processes, kept until something changes
        self.shell = None                # who is looking now: /proc shows their processes
        self.known = None, None          # the users and groups, kept until a list changes
        self.locks = {}                  # path -> the letters of chattr: i nobody may change it, a only add to it

    @property
    def pids(self):
        """The last process number. On a shared server everybody counts on."""
        return self.ring.pids.get(self.role, 0) if self.ring else self.own_pids

    @pids.setter
    def pids(self, n):
        if self.ring:
            self.ring.pids[self.role] = n
        else:
            self.own_pids = n

    def kill(self, pid):
        if not (self.ring and self.ring.killed(self, pid)):
            self.dead.add(pid)

    # --- looking ---------------------------------------------------------
    def raw(self, path):
        if self.ring:
            view = self.ring.view(self.role)
            if path in view.lines:
                return self.ring.mixed(self, path, self.alone(path))
            if path in view.more:
                return self.ring.completed(self, path, self.alone(path))
        return self.alone(path)

    def people(self, world):
        """({name: (number, home)}, {name: [(number, group), ...]}), as the files in /etc say now:
        with the users that this visitor and the others made."""
        now = self.mine.get('/etc/passwd', world), self.mine.get('/etc/group', world), self.ring and self.ring.view(self.role)
        if self.known[0] is None or any(a is not b for a, b in zip(self.known[0], now)):
            rows = lambda path: [l.split(':') for l in (self.raw(path) or NOTHING).text(self.shell).splitlines()[:600]]
            listed = [r for r in rows('/etc/passwd') if len(r) > 5 and r[2].isdigit() and r[0]]
            users = {}
            for r in listed:
                users.setdefault(r[0], (int(r[2][:9]), r[5] or '/'))
            if 'root' not in users:                          # they broke the file: we go on with the old one
                self.known = now, (world.users, world.groups)
                return self.known[1]
            lines = [(int(r[2][:9]), r[0], r[3].split(',')) for r in rows('/etc/group') if len(r) > 3 and r[2].isdigit()]
            names = {n: g for n, g, _ in reversed(lines)}
            same = '/etc/group' not in self.mine
            groups = {r[0]: world.groups[r[0]] if same and r[0] in world.groups else
                      [(int('0' + r[3][:9]) if r[3].isdigit() else 0, names.get(int('0' + r[3][:9]) if r[3].isdigit() else 0, r[3]))] + [(n, g) for n, g, who in lines if r[0] in who] for r in reversed(listed)}
            self.known = now, (users, groups)
        return self.known[1]

    def alone(self, path):
        """Without the lines of the others in it."""
        if path in self.mine:
            return self.mine[path]
        node = self.disk.nodes.get(path)
        if node is None and self.shell and path.startswith('/proc/'):
            return process_file(self.shell, path)
        if node is None and self.ring:
            return self.ring.view(self.role).nodes.get(path)
        if node is not None and node.tag == 'live':
            node.mtime = node.data.last() if hasattr(node.data, 'last') else int(time.time())
        return node

    def resolve(self, path, cwd='/', last=True):
        """Turn any path into a clean absolute one, following links."""
        for _ in range(12):
            if not path.startswith('/'):
                path = cwd.rstrip('/') + '/' + path
            path = '/' + posixpath.normpath(path[:4096]).lstrip('/')
            parts = [p for p in path.split('/') if p]
            here = ''
            for i, part in enumerate(parts):
                here += '/' + part
                n = self.raw(here)
                if n is not None and n.kind == 'l' and (last or i < len(parts) - 1):
                    target = n.text(self.shell)
                    base = posixpath.dirname(here) or '/'
                    if not target.startswith('/'):
                        target = base.rstrip('/') + '/' + target
                    path = '/'.join([target] + parts[i + 1:])
                    break
            else:
                return here or '/'
        raise DiskError('Too many levels of symbolic links')

    def get(self, path, cwd='/', last=True):
        return self.raw(self.resolve(path, cwd, last))

    def list(self, path):
        names = {n for n in self.disk.names.get(path, ()) if self.mine.get(join(path, n), 1) is not None}
        names.update(n for n in self.added.get(path, ()) if self.mine.get(join(path, n)) is not None)
        if self.ring:
            names.update(n for n in self.ring.view(self.role).names.get(path, ()) if self.mine.get(join(path, n), 1) is not None)
        if self.shell and path.startswith('/proc'):
            names.update(process_names(self.shell, path))
        return sorted(names)

    def folders(self, path):
        """How many folders are in this one. "ls -l" shows it as the number of links."""
        count = lambda get: sum((get(join(path, n)) or NOTHING).kind == 'd' for n in self.list(path)[:60])
        if path in self.added or self.ring and path in self.ring.view(self.role).names:
            return count(self.raw)
        if path not in self.disk.inside:
            self.disk.inside[path] = count(self.disk.nodes.get)
        return self.disk.inside[path]

    # --- changing --------------------------------------------------------
    def unlocked(self, path, append=False, gone=False):
        """After "chattr +i" not even root may change it."""
        has, above = self.locks.get(path, ''), self.locks.get(posixpath.dirname(path), '')
        if 'i' in has or 'a' in has and not append or 'i' in above and (gone or self.raw(path) is None) or 'a' in above and gone:
            raise DiskError('Operation not permitted')

    def closed(self, path):
        """Most of a router is a picture that nobody can change."""
        if self.disk.open and not path.startswith(self.disk.open):
            raise DiskError('Read-only file system')

    config = None                        # the settings of a router, when this visitor changed them (router.py)

    def _room(self):
        if self.purse.nodes >= MAX_NODES:
            raise DiskError('Disk quota exceeded')           # not "disk full": df shows how much is free

    def _set(self, path, node):
        self.purse.nodes += path not in self.mine
        self.purse.bytes += weight(node) - weight(self.mine.get(path))
        self.mine[path] = node
        if path != '/':
            self.added.setdefault(posixpath.dirname(path), set()).add(posixpath.basename(path))

    def put(self, path, node):
        parent = self.raw(posixpath.dirname(path))
        if path.startswith('/proc/'):
            raise DiskError('Permission denied')
        if parent is None:
            raise DiskError('No such file or directory')
        if parent.kind != 'd':
            raise DiskError('Not a directory')
        self.closed(path)
        if self.locks:
            old = self.raw(path)
            self.unlocked(path, old is not None and isinstance(node.data, str) and isinstance(old.data, str) and node.data.startswith(old.data))
        if self.ring:
            self.take(path, node)
        self._room()
        size = weight(node)
        if size > START and self.purse.bytes + size - weight(self.mine.get(path)) > MAX_BYTES:
            node.size = node.length()                        # they do not notice, and our memory stays small
            node.data = node.data[:START]
        if self.shell and self.raw(path) is None:
            self._now(posixpath.dirname(path), parent)
        self._set(path, node)

    def take(self, path, node=None):
        """They write over something, or remove it. Did it belong to another visitor?"""
        view = self.ring.view(self.role)
        others = {self.ring.line(t): t for t in view.lines.get(path, ()) if not self.ring.is_mine(t, self)}
        if others:
            lines = node.data.splitlines(True) if node is not None and isinstance(node.data, str) else []
            there = {l.rstrip('\n') for l in lines}
            if there & set(others):                          # our lines stay ours: only theirs are kept in their layer
                node.data = ''.join(l for l in lines if l.rstrip('\n') not in others)
            for line, t in others.items():
                if line not in there:
                    self.ring.throw(t, self.guest)
        t = view.files.get(path)
        if t is not None and not self.ring.is_mine(t, self):
            self.ring.throw(t, self.guest)

    def _now(self, folder, node):
        """Something in this folder came or went: its time changes."""
        node = node.copy()
        node.mtime = time.time()
        self._set(folder, node)

    def write(self, path, text, append=False, uid=0):
        old = self.raw(path)
        if old is not None and old.kind == 'd':
            raise DiskError('Is a directory')
        if old is not None and old.kind == 'c':
            return
        hidden = 0                       # bytes of the old file that we do not have
        if append and old is not None:
            before = old.text(self.shell)
            hidden = max(0, (old.size or 0) - len(before.encode('utf-8', 'surrogateescape')))
            text = before + text
        node = old.copy() if old is not None else Node('f', uid=uid, gid=uid)
        node.data, node.size, node.cmd, node.tag, node.sums, node.pack = text, None, None, None, None, None
        node.mtime = time.time()
        if hidden:
            node.size = hidden + len(text.encode('utf-8', 'surrogateescape'))
        self.put(path, node)

    def change(self, path, **what):
        self.closed(path)
        if self.locks:
            self.unlocked(path)
        node = self.raw(path).copy()
        for k, v in what.items():
            setattr(node, k, v)
        self._room()
        self._set(path, node)

    def remove(self, path):
        if path == '/':
            raise DiskError('Operation not permitted')
        self.closed(path)
        if self.locks:
            self.unlocked(path, gone=True)
        for name in self.list(path):
            self.remove(join(path, name))
        if self.ring:
            self.take(path)
        parent = posixpath.dirname(path)
        if self.shell and self.raw(parent) is not None and not path.startswith('/proc/'):
            self._now(parent, self.raw(parent))
        if path in self.disk.nodes:
            if path not in self.mine:
                self._room()
            self._set(path, None)
        else:
            if path in self.mine:                            # what they take away counts no more
                self.purse.nodes -= 1
                self.purse.bytes -= weight(self.mine.pop(path))
            self.added.get(posixpath.dirname(path), set()).discard(posixpath.basename(path))


class Guest:
    """One visitor: an address, and what it did on each machine."""

    def __init__(self, company, ip, ring=None):
        self.co, self.ip, self.ring = company, ip, ring
        self.visit, self.took = '', []   # the visit of this moment, and what it took from others
        self.note = lambda kind, /, **data: None
        self.layers, self.purse, self.touched = {}, Purse(), time.time()
        self.hosts = set()               # machines whose key they accepted
        self.person = None               # True when a person types, False for a program
        self.passwords = {}              # (machine, user) -> the password that let them in
        self.hashes = {}                 # what "openssl passwd" gave them -> the password in it

    def layer(self, world):
        self.touched = time.time()
        name = world.role if not world.box else world.box['name']
        if name not in self.layers:
            layer = self.layers[name] = Layer(world.disk, self.purse, self.ring if not world.box or world.role == 'router' else None, self, world.role)
            layer.users, layer.mem_kb = world.users, world.mem_kb
        return self.layers[name]


def join(folder, name):
    return folder.rstrip('/') + '/' + name
