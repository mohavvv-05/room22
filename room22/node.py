"""One file, folder, link or device on the fake disk."""


class DiskError(Exception):
    """An error with the same words a real Linux would use."""


class Node:
    __slots__ = ('kind', 'mode', 'uid', 'gid', 'mtime', 'data', 'size', 'cmd', 'tag', 'sums', 'pack', 'links')

    def __init__(self, kind='f', data='', mode=None, uid=0, gid=0, mtime=0, size=None, cmd=None, tag=None):
        self.kind = kind                 # f file, d folder, l link, c device
        self.mode = mode if mode is not None else {'d': 0o755, 'l': 0o777}.get(kind, 0o644)
        self.uid, self.gid, self.mtime = uid, gid, mtime
        self.data = data                 # text, or a function that makes the text
        self.size = size                 # size to show when it is not len(data)
        self.cmd = cmd                   # name of the fake command behind a program
        self.tag = tag                   # 'bait', 'live' (changes with time), 'elf' (a fake download)
        self.sums = None                 # facts about an uploaded file: its real hashes, what it is
        self.links = 1                   # names of the same file (ln)
        self.pack = None                 # what is inside an archive: [(path, Node), ...]

    def text(self, sh=None):
        return self.data if not callable(self.data) else self.data(sh) if self.tag == 'live' else self.data()

    def length(self, sh=None):
        if self.size is not None:
            return self.size
        if self.kind == 'd':
            return 4096
        return len(self.text(sh).encode('utf-8', 'surrogateescape'))

    def copy(self):
        n = Node.__new__(Node)
        for k in Node.__slots__:
            setattr(n, k, getattr(self, k))
        return n
