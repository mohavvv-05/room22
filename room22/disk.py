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

MAX_NODES = 400              # files one visitor may create or change
MAX_BYTES = 512 * 1024       # bytes one visitor may write in total
NOTHING = Node()


class Disk:
    """The shared, read-only disk."""

    def __init__(self):
        self.nodes = {'/': Node('d')}
        self.names = {'/': set()}
        self.inside = {}                 # folder -> how many folders are in it, when somebody asked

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
        self.stopped, self.again = set(), {}     # services they stopped, services they restarted: unit -> (pid, time)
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
        if self.ring and path in self.ring.view(self.role).lines:
            return self.ring.mixed(self, path, self.alone(path))
        return self.alone(path)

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
    def _room(self, extra):
        if self.purse.nodes >= MAX_NODES or self.purse.bytes + extra > MAX_BYTES:
            raise DiskError('No space left on device')

    def _set(self, path, node):
        self.purse.nodes += path not in self.mine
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
        if self.ring:
            self.take(path, node)
        size = len(node.data) if isinstance(node.data, str) else 0
        self._room(size)
        self.purse.bytes += size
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
        if append and old is not None:
            text = old.text(self.shell) + text
        node = old.copy() if old is not None else Node('f', uid=uid, gid=uid)
        node.data, node.size, node.cmd, node.tag, node.sums, node.pack = text, None, None, None, None, None
        node.mtime = time.time()
        self.put(path, node)

    def change(self, path, **what):
        node = self.raw(path).copy()
        for k, v in what.items():
            setattr(node, k, v)
        self._room(0)
        self._set(path, node)

    def remove(self, path):
        if path == '/':
            raise DiskError('Operation not permitted')
        for name in self.list(path):
            self.remove(join(path, name))
        if self.ring:
            self.take(path)
        parent = posixpath.dirname(path)
        if self.shell and self.raw(parent) is not None and not path.startswith('/proc/'):
            self._now(parent, self.raw(parent))
        if path in self.disk.nodes:
            if path not in self.mine:
                self._room(0)
            self._set(path, None)
        else:
            self.mine.pop(path, None)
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

    def layer(self, world):
        self.touched = time.time()
        name = world.role if not world.box else world.box['name']
        if name not in self.layers:
            layer = self.layers[name] = Layer(world.disk, self.purse, self.ring if not world.box else None, self, world.role)
            layer.users, layer.mem_kb = world.users, world.mem_kb
        return self.layers[name]


def join(folder, name):
    return folder.rstrip('/') + '/' + name
