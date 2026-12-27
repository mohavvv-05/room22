"""The fake disk.

There is no real file behind it. Files are Python objects in memory, so a
path like ../../etc/shadow can only ever reach a file that we invented.

One Disk is shared by everybody and never changes. Each visitor writes on
their own Layer, a thin sheet on top of the shared disk.
"""
import posixpath
import time

MAX_NODES = 400              # files one visitor may create or change
MAX_BYTES = 512 * 1024       # bytes one visitor may write in total


class DiskError(Exception):
    """An error with the same words a real Linux would use."""


class Node:
    __slots__ = ('kind', 'mode', 'uid', 'gid', 'mtime', 'data', 'size', 'cmd', 'tag')

    def __init__(self, kind='f', data='', mode=None, uid=0, gid=0, mtime=0, size=None, cmd=None, tag=None):
        self.kind = kind                 # f file, d folder, l link, c device
        self.mode = mode if mode is not None else {'d': 0o755, 'l': 0o777}.get(kind, 0o644)
        self.uid, self.gid, self.mtime = uid, gid, mtime
        self.data = data                 # text, or a function that makes the text
        self.size = size                 # size to show when it is not len(data)
        self.cmd = cmd                   # name of the fake command behind a program
        self.tag = tag                   # 'bait', 'elf' (a fake download)...

    def text(self):
        return self.data() if callable(self.data) else self.data

    def length(self):
        if self.size is not None:
            return self.size
        if self.kind == 'd':
            return 4096
        return 0 if callable(self.data) else len(self.data.encode('utf-8', 'surrogateescape'))

    def copy(self):
        n = Node.__new__(Node)
        for k in Node.__slots__:
            setattr(n, k, getattr(self, k))
        return n


class Disk:
    """The shared, read-only disk."""

    def __init__(self):
        self.nodes = {'/': Node('d')}
        self.names = {'/': set()}

    def add(self, path, node):
        parent, name = posixpath.split(path)
        if parent not in self.nodes:
            self.add(parent, Node('d', mtime=node.mtime))
        self.nodes[path] = node
        self.names[parent].add(name)
        if node.kind == 'd':
            self.names.setdefault(path, set())


class Layer:
    """What one visitor sees: the shared disk plus their own changes."""

    def __init__(self, disk):
        self.disk = disk
        self.mine = {}                   # path -> Node, or None when deleted
        self.used = 0
        self.dead = set()                # processes they killed
        self.touched = time.time()

    # --- looking ---------------------------------------------------------
    def raw(self, path):
        if path in self.mine:
            return self.mine[path]
        return self.disk.nodes.get(path)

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
                    target = n.text()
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
        prefix = path.rstrip('/') + '/'
        for p, n in self.mine.items():
            if n is not None and p.startswith(prefix) and '/' not in p[len(prefix):] and p != '/':
                names.add(p[len(prefix):])
        return sorted(names)

    # --- changing --------------------------------------------------------
    def _room(self, extra):
        if len(self.mine) >= MAX_NODES or self.used + extra > MAX_BYTES:
            raise DiskError('No space left on device')

    def put(self, path, node):
        parent = self.raw(posixpath.dirname(path))
        if parent is None:
            raise DiskError('No such file or directory')
        if parent.kind != 'd':
            raise DiskError('Not a directory')
        size = len(node.data) if isinstance(node.data, str) else 0
        self._room(size)
        self.used += size
        self.mine[path] = node

    def write(self, path, text, append=False, uid=0):
        old = self.raw(path)
        if old is not None and old.kind == 'd':
            raise DiskError('Is a directory')
        if old is not None and old.kind == 'c':
            return
        if append and old is not None:
            text = old.text() + text
        node = old.copy() if old is not None else Node('f', uid=uid, gid=uid)
        node.data, node.size, node.cmd, node.tag = text, None, None, None
        node.mtime = time.time()
        self.put(path, node)

    def change(self, path, **what):
        node = self.raw(path).copy()
        for k, v in what.items():
            setattr(node, k, v)
        self._room(0)
        self.mine[path] = node

    def remove(self, path):
        if path == '/':
            raise DiskError('Operation not permitted')
        for name in self.list(path):
            self.remove(join(path, name))
        if path in self.disk.nodes:
            if path not in self.mine:
                self._room(0)
            self.mine[path] = None
        else:
            self.mine.pop(path, None)


def join(folder, name):
    return folder.rstrip('/') + '/' + name
