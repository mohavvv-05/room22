"""Files in and out: sftp, scp, and "cat > file".

An uploaded file is never written to the real disk and never started. While
it arrives we count its bytes and make its hashes. It stays in memory for a
while, so somebody who takes it back gets the same bytes. When the newest
files need the room (32 MB for everybody), the oldest one keeps only its
first 64 KB. With "keep_samples" a copy goes to the storage program.

There are limits: per file, per visit, and per day for everybody. A file may
be much bigger than what we keep of it, because counting costs nothing. An
attacker who is told "disk full" while df shows 40 GB free knows enough.
So behind the last limit the answer is what a server with quotas says.
"""
import base64
import hashlib
import posixpath
import secrets
import shlex
import time
from asyncio import IncompleteReadError

from .disk import join
from .kits import clues
from .lookat import Sums
from .node import DiskError, Node

ONE_FILE, ONE_VISIT, ONE_DAY = 64 << 20, 192 << 20, 2 << 30      # bytes we count and hash
KEEP = 16 << 20                      # bytes we keep of one file, to look inside
SHOWN = 64 * 1024                    # bytes of a file we remember
OUT = 16 << 20                       # bytes one visit may take with it
WHOLE = 32 << 20                     # bytes of whole files in memory, for all visitors together


class TooMuch(Exception):
    pass


class Whole:
    """The bytes of an uploaded file, 16 MB at most, until the room is needed."""
    __slots__ = 'data', 'shelf'

    def __init__(self, shelf):
        self.data, self.shelf = bytearray(), shelf
        shelf.append(self)

    def add(self, more):
        if self.data is None or len(self.data) >= KEEP:
            return
        self.data += more[:KEEP - len(self.data)]
        used = sum(len(w.data) for w in self.shelf)
        while used > WHOLE:
            old = self.shelf.popleft()
            used -= len(old.data)
            old.data = None


class Drop:
    """A file on its way in."""

    def __init__(self, room, visit, path, how, node=None):
        self.room, self.visit, self.path, self.how = room, visit, path, how
        self.sums, self.start, self.facts = Sums(), time.time(), {}
        self.node, self.full, self.id = node, '', secrets.token_hex(5)
        self.whole = Whole(room.shelf)
        self.asked = []                                      # sftp: what the other side asked, step by step

    def add(self, data):
        """Take a piece. False when it is more than we want."""
        day = int(time.time() // 86400)
        if self.room.received[0] != day:
            self.room.received = [day, 0]
        if not self.full:
            self.full = 'file' if self.sums.size + len(data) > ONE_FILE else 'visit' if self.visit.received + len(data) > ONE_VISIT else 'day' if self.room.received[1] + len(data) > ONE_DAY else ''
            if self.full:
                self.visit.event('limit', why='upload: too much for one ' + self.full, size=self.sums.size)
        if self.full:
            return False
        self.visit.received += len(data)
        self.room.received[1] += len(data)
        self.sums.add(data)
        self.whole.add(data)
        if self.room.set['keep_samples'] and self.sums.size <= self.room.set['sample_size'] + len(data):
            for i in range(0, len(data), 48 * 1024):
                self.send(data=base64.b64encode(data[i:i + 48 * 1024]).decode())
        return True

    def send(self, **more):
        self.room.line.send({'k': 'sample', 'id': self.visit.id, 'up': self.id, **more})

    def close(self, **more):
        """The file is complete. Returns what we know about it."""
        facts = self.facts = self.sums.facts()
        facts['whole'] = self.whole
        if self.room.set['keep_samples']:
            self.send(end=True, whole=not self.full and self.sums.size <= self.room.set['sample_size'])
        if self.node is not None and facts['size']:
            self.fill(self.node)
        if facts['size']:
            text = {k: facts[k] for k in ('kind', 'arch', 'packed', 'static', 'go') if facts.get(k)}
            self.visit.event('upload', how=self.how, path=self.path[:300], name=posixpath.basename(self.path)[:120], size=facts['size'], md5=facts['md5'], sha1=facts['sha1'], sha256=facts['sha256'],
                             seconds=round(time.time() - self.start, 1), **text, **more, **({'cut': True, 'most': self.full} if self.full else {}))
            if facts['kind'] in ('script', 'text'):
                found = clues(self.sums.head[:SHOWN].decode('utf-8', 'surrogateescape'))
                if found:
                    self.visit.event('clue', path=self.path[:200], **found)
            if facts['kind'] == 'ssh key' or 'authorized_keys' in self.path:
                self.room.notice_keys(self.visit, self.sums.head[:SHOWN].decode('utf-8', 'surrogateescape'))
        elif self.how in ('scp', 'sftp'):                    # a name without a file: later its own script finds nothing
            self.visit.event('empty', how=self.how, path=self.path[:300], **({'asked': ' '.join(self.asked)} if self.asked else {}))
        return facts

    def fill(self, node):
        node.data = self.sums.head[:SHOWN].decode('utf-8', 'surrogateescape')
        node.size, node.sums = self.facts['size'], self.facts


def contents(sh, path, node):
    """(the bytes of a file, or only its start, and its size)"""
    if node.sums and node.size:
        whole = node.sums['whole'].data if 'whole' in node.sums else None
        if whole is not None and len(whole) == node.size:
            return whole, node.size
        return node.data.encode('utf-8', 'surrogateescape'), node.size
    text = sh.opened(path, node).encode('utf-8', 'surrogateescape')
    return text, max(len(text), node.size or 0) if '@@' not in str(node.data)[:9] else len(text)


def piece(path, text, size, at, n):
    """A part of a file. When we have only the start of a big one, noise follows."""
    n = max(0, min(n, size - at))
    out = bytes(text[at:at + n])
    if len(out) < n:
        out += hashlib.shake_128(('%s:%d' % (path, at)).encode('utf-8', 'surrogateescape')).digest(n - len(out))
    return out


def space(sh, path):
    """(all, free, free for users, files) in blocks of 4 KB, for the disk under this path."""
    from .system import filesystems
    _, kind, size, use, _ = max((r for r in filesystems(sh) if path == r[4] or path.startswith(r[4].rstrip('/') + '/')), key=lambda r: len(r[4]))
    free = max(0, size - use)
    return size // 4, free // 4, int(free * (.95 if kind == 'ext4' else 1)) // 4, size // 16


# --- sftp -----------------------------------------------------------------------

def u32(n):
    return (n & 0xffffffff).to_bytes(4, 'big')


def s(b):
    b = b if isinstance(b, bytes) else b.encode('utf-8', 'surrogateescape')
    return u32(len(b)) + b


class Reader:
    def __init__(self, data):
        self.data, self.i = data, 0

    def int(self, n=4):
        self.i += n
        if self.i > len(self.data):
            raise ValueError('packet too short')
        return int.from_bytes(self.data[self.i - n:self.i], 'big')

    def raw(self):
        n = self.int()
        self.i += n
        if self.i > len(self.data):
            raise ValueError('packet too short')
        return self.data[self.i - n:self.i]

    def text(self):
        return self.raw().decode('utf-8', 'surrogateescape')

    def attrs(self):
        flags, out = self.int(), {}
        if flags & 1:
            out['size'] = self.int(8)
        if flags & 2:
            out['uid'], out['gid'] = self.int(), self.int()
        if flags & 4:
            out['mode'] = self.int() & 0o7777
        if flags & 8:
            self.int()
            out['mtime'] = self.int()
        return out


KINDS = {'f': 0o100000, 'd': 0o040000, 'l': 0o120000, 'c': 0o020000, 'b': 0o060000, 's': 0o140000}
CODES = {'No such file or directory': 2, 'Permission denied': 3}
WORDS = {0: 'Success', 1: 'End of file', 2: 'No such file', 3: 'Permission denied', 4: 'Failure', 8: 'Operation unsupported'}
EXTENSIONS = [('posix-rename@openssh.com', '1'), ('statvfs@openssh.com', '2'), ('fstatvfs@openssh.com', '2'), ('hardlink@openssh.com', '1'), ('fsync@openssh.com', '1'), ('lsetstat@openssh.com', '1')]


class Sftp:
    """The part of a real sftp-server that clients use (version 3)."""

    def __init__(self, room, visit, sh):
        self.room, self.visit, self.sh = room, visit, sh
        self.open, self.next, self.asked = {}, 0, []

    def attrs(self, node):
        return u32(15) + node.length(self.sh).to_bytes(8, 'big') + u32(node.uid) + u32(node.gid) + u32(KINDS[node.kind] | node.mode) + u32(int(node.mtime)) * 2

    def handle(self, what):
        if len(self.open) >= 64:
            raise DiskError('Too many open files')
        self.next += 1
        self.open[u32(self.next)] = what
        return b'\x66' + self.id + s(u32(self.next))

    def status(self, code, words=None):
        return b'\x65' + self.id + u32(code) + s(words or WORDS.get(code, 'Failure')) + s('')

    def look(self, path, last=True, bit=0):
        full = self.sh.path(path or '.', last)
        if not self.sh.reach(full):
            raise DiskError('Permission denied')
        node = self.sh.layer.raw(full)
        if node is None:
            raise DiskError('No such file or directory')
        if bit and not self.sh.allowed(node, bit):
            raise DiskError('Permission denied')
        return full, node

    def answer(self, packet):
        """One question from the client, one answer."""
        kind, r = packet[0], Reader(packet)
        r.i = 1
        if kind == 1:
            return b'\x02' + u32(3) + b''.join(s(a) + s(b) for a, b in EXTENSIONS)
        self.id = u32(r.int())
        work = getattr(self, ACTIONS.get(kind, 'nothing'))
        if len(self.asked) < 30:
            self.asked.append(ACTIONS.get(kind, 'do_%d' % kind)[3:])
        try:
            self.sh.steps = 0
            return work(r) or self.status(0)
        except DiskError as e:
            if kind in (3, 6):                               # they wanted to bring or take a file
                self.visit.event('empty', how='sftp', path=Reader(packet[5:]).text()[:300] if kind == 3 else '', why='we refused: %s' % e)
            return self.status(next((c for t, c in CODES.items() if t in str(e)), 4))

    def nothing(self, r):
        return self.status(8)

    def do_open(self, r):
        name, flags, attrs = r.text(), r.int(), r.attrs()
        sh, path = self.sh, self.sh.path(name)
        node = sh.layer.raw(path)
        if flags & 2 or flags & 4 or flags & 8:              # write, append, create
            if node is None and not flags & 8:
                raise DiskError('No such file or directory')
            if node is not None and node.kind == 'd':
                raise DiskError('Is a directory')
            folder = sh.layer.raw(posixpath.dirname(path))
            if folder is None:
                raise DiskError('No such file or directory')
            if not sh.reach(path) or not sh.allowed(node or folder, 2):
                raise DiskError('Permission denied')
            new = Node('f', '', attrs.get('mode', 0o644) & 0o7777 if node is None else node.mode, sh.uid, sh.uid, time.time())
            sh.layer.put(path, new)
            drop = Drop(self.room, self.visit, path, 'sftp', new)
            drop.asked = self.asked
            return self.handle(drop)
        full, node = self.look(name, bit=4)
        if node.kind == 'd':
            raise DiskError('Is a directory')
        text, size = contents(sh, full, node)
        return self.handle([full, text, size, 0])

    def do_close(self, r):
        what = self.open.pop(r.raw(), None)
        if what is None:
            raise DiskError('Bad handle')
        self.finish(what)

    def finish(self, what):
        if isinstance(what, Drop):
            what.close(mode='%04o' % what.node.mode)
        elif what[1] is not None and what[3]:
            self.visit.event('file', op='download', path=what[0][:300], size=what[3])

    def do_read(self, r):
        what, at, n = self.open.get(r.raw()), r.int(8), r.int()
        if not isinstance(what, list) or what[1] is None:
            raise DiskError('Bad handle')
        data = piece(what[0], what[1], what[2], at, min(n, 65536))
        if not data:
            return self.status(1)
        what[3] += len(data)
        self.visit.sent += len(data)
        if self.visit.sent > OUT:
            raise TooMuch('took too much')
        return b'\x67' + self.id + s(data)

    def do_write(self, r):
        what, _, data = self.open.get(r.raw()), r.int(8), r.raw()
        if not isinstance(what, Drop):
            raise DiskError('Bad handle')
        if not what.add(data):
            return self.status(4, 'Failure')                 # OpenSSH has no better word for a quota

    def do_stat(self, r):
        return b'\x69' + self.id + self.attrs(self.look(r.text())[1])

    def do_lstat(self, r):
        return b'\x69' + self.id + self.attrs(self.look(r.text(), False)[1])

    def do_fstat(self, r):
        what = self.open.get(r.raw())
        node = what.node if isinstance(what, Drop) else self.sh.layer.raw(what[0]) if what else None
        if node is None:
            raise DiskError('Bad handle')
        return b'\x69' + self.id + self.attrs(node)

    def change(self, path, node, attrs):
        attrs.pop('size', None)
        if self.sh.uid not in (0, node.uid) or self.sh.uid and 'uid' in attrs and attrs['uid'] != node.uid:
            raise DiskError('Permission denied')
        if attrs:
            self.sh.layer.change(path, **attrs)
            if 'mode' in attrs:
                self.visit.event('file', op='chmod %o' % attrs['mode'], path=path[:300])

    def do_setstat(self, r):
        self.change(*self.look(r.text()), r.attrs())

    def do_fsetstat(self, r):
        what, attrs = self.open.get(r.raw()), r.attrs()
        if isinstance(what, Drop):                           # keep the same node: the file is still coming
            for k in ('mode', 'mtime'):
                if k in attrs:
                    setattr(what.node, k, attrs[k])
        elif what:
            self.change(what[0], self.sh.layer.raw(what[0]), attrs)

    def do_opendir(self, r):
        path, node = self.look(r.text(), bit=4)
        if node.kind != 'd':
            raise DiskError('Not a directory')
        self.visit.event('file', op='list', path=path[:300])
        return self.handle([path, None, ['.', '..'] + self.sh.layer.list(path), 0])

    def do_readdir(self, r):
        from .commands import mode_text, names_of
        what = self.open.get(r.raw())
        if not isinstance(what, list) or what[1] is not None:
            raise DiskError('Bad handle')
        names, what[2] = what[2][:100], what[2][100:]
        if not names:
            return self.status(1)
        owner, group = names_of(self.sh)
        out, count = b'', 0
        for n in names:
            node = self.sh.layer.raw(what[0] if n == '.' else posixpath.dirname(what[0]) if n == '..' else join(what[0], n))
            if node is None:
                continue
            when = time.strftime('%b %e %H:%M' if time.time() - node.mtime < 182 * 86400 else '%b %e  %Y', time.gmtime(node.mtime))
            out += s(n) + s('%s    1 %-8s %-8s %8d %s %s' % (mode_text(node), owner.get(node.uid, node.uid), group.get(node.gid, node.gid), node.length(self.sh), when, n)) + self.attrs(node)
            count += 1
        return b'\x68' + self.id + u32(count) + out

    def folder_of(self, path):
        folder = self.sh.layer.raw(posixpath.dirname(path))
        if folder is None:
            raise DiskError('No such file or directory')
        if not self.sh.reach(path) or not self.sh.allowed(folder, 2):
            raise DiskError('Permission denied')

    def do_remove(self, r):
        path, node = self.look(r.text(), False)
        self.folder_of(path)
        if node.kind == 'd':
            raise DiskError('Failure')
        self.sh.layer.remove(path)
        self.visit.event('delete', path=path[:300])

    def do_rmdir(self, r):
        path, node = self.look(r.text(), False)
        self.folder_of(path)
        if node.kind != 'd' or self.sh.layer.list(path):
            raise DiskError('Failure')
        self.sh.layer.remove(path)
        self.visit.event('delete', path=path[:300])

    def do_mkdir(self, r):
        path = self.sh.path(r.text())
        attrs = r.attrs()
        self.folder_of(path)
        if self.sh.layer.raw(path) is not None:
            raise DiskError('Failure')
        self.sh.layer.put(path, Node('d', '', attrs.get('mode', 0o755), self.sh.uid, self.sh.uid, time.time()))
        self.visit.event('file', op='mkdir', path=path[:300])

    def do_realpath(self, r):
        path = self.sh.path(r.text() or '.')
        return b'\x68' + self.id + u32(1) + s(path) * 2 + u32(0)

    def do_rename(self, r):
        (old, node), new = self.look(r.text(), False), self.sh.path(r.text())
        self.folder_of(old)
        self.folder_of(new)
        for name in [old] + ([] if node.kind != 'd' else [join(old, n) for n in self.sh.layer.list(old)]):
            self.sh.layer.put(new + name[len(old):], self.sh.layer.raw(name))
        self.sh.layer.remove(old)
        self.visit.event('file', op='move', path='%s -> %s' % (old[:150], new[:150]))

    def do_readlink(self, r):
        path, node = self.look(r.text(), False)
        if node.kind != 'l':
            raise DiskError('Failure')
        return b'\x68' + self.id + u32(1) + s(node.text(self.sh)) * 2 + u32(0)

    def do_symlink(self, r):
        to, path = r.text(), self.sh.path(r.text(), False)
        self.folder_of(path)
        self.sh.layer.put(path, Node('l', to[:1000], None, self.sh.uid, self.sh.uid, time.time()))

    def do_extended(self, r):
        name = r.text()
        if name == 'posix-rename@openssh.com':
            return self.do_rename(r)
        if name in ('statvfs@openssh.com', 'fstatvfs@openssh.com'):
            what = r.raw()
            what = self.open.get(what) if name[0] == 'f' else what.decode('utf-8', 'surrogateescape')
            path = self.sh.path(what) if isinstance(what, str) else what.path if isinstance(what, Drop) else str(what[0]) if what else '/'
            size, free, left, files = space(self.sh, path)   # the same numbers as df
            return b'\xc9' + self.id + b''.join(n.to_bytes(8, 'big') for n in (4096, 4096, size, free, left, files, files * 9 // 10, files * 9 // 10, 0xfc01, 0, 255))
        return self.status(0 if name == 'fsync@openssh.com' else 8)


ACTIONS = {3: 'do_open', 4: 'do_close', 5: 'do_read', 6: 'do_write', 7: 'do_lstat', 8: 'do_fstat', 9: 'do_setstat', 10: 'do_fsetstat', 11: 'do_opendir', 12: 'do_readdir', 13: 'do_remove', 14: 'do_mkdir', 15: 'do_rmdir',
           16: 'do_realpath', 17: 'do_stat', 18: 'do_rename', 19: 'do_readlink', 20: 'do_symlink', 200: 'do_extended'}


async def sftp(room, visit, sh, read, write):
    """read(n) gives exactly n bytes; write(data) sends them."""
    server = Sftp(room, visit, sh)
    try:
        while True:
            n = int.from_bytes(await read(4), 'big')
            if not 1 <= n <= 300 * 1024:                     # a real one also hangs up here
                visit.event('empty', how='sftp', path='', why='it sent a packet of %d bytes' % n)
                return
            packet = await read(n)
            with sh.limit():
                reply = server.answer(packet)
            await write(u32(len(reply)) + reply)
    except (ValueError, IncompleteReadError):
        return
    finally:
        for what in server.open.values():                    # they left in the middle of a file
            server.finish(what)


# --- scp -------------------------------------------------------------------------

async def scp(room, visit, sh, command, read, write):
    """The old way to copy: "scp -t folder" takes files, "scp -f file" gives them."""
    try:
        words = shlex.split(command)[1:]
    except ValueError:
        return 1
    flags = ''.join(w[1:] for w in words if w[:1] == '-')
    names = [w for w in words if w[:1] != '-'] or ['.']
    try:
        return await (take if 't' in flags else give)(room, visit, sh, names, flags, read, write)
    except IncompleteReadError:
        return 1


async def complain(write, text):
    await write(b'\x01' + ('scp: %s\n' % text).encode('utf-8', 'surrogateescape'))


async def take(room, visit, sh, names, flags, read, write):
    here, stack, when, code = sh.path(names[0]), [], None, 0
    await write(b'\0')
    while True:
        try:
            first = await read(1)
        except IncompleteReadError:
            return code
        line = first
        while line[-1:] != b'\n' and len(line) < 2000:
            line += await read(1)
        text = line[1:].rstrip(b'\n').decode('utf-8', 'surrogateescape')
        if first == b'T':
            when = int(text.split()[0]) if text.split()[:1] and text.split()[0].isdigit() else None
        elif first == b'E':
            here = stack.pop() if stack else here
        elif first in (b'C', b'D'):
            try:
                mode, size, name = text.split(' ', 2)
                mode, size = int(mode, 8) & 0o7777, int(size)
            except ValueError:
                await complain(write, 'protocol error: ' + text[:60])
                return 1
            name = posixpath.basename(name)
            node = sh.layer.raw(here)
            path = join(here, name) if node is not None and node.kind == 'd' else here
            try:
                folder, old = sh.layer.raw(posixpath.dirname(path)), sh.layer.raw(path)
                if folder is None:
                    raise DiskError('No such file or directory')
                if not sh.reach(path) or not sh.allowed(old if old is not None and first == b'C' else folder, 2):
                    raise DiskError('Permission denied')
                if first == b'D':
                    if old is None:
                        sh.layer.put(path, Node('d', '', mode, sh.uid, sh.uid, time.time()))
                    stack.append(here)
                    here = path
                else:
                    new = Node('f', '', mode, sh.uid, sh.uid, when or time.time())
                    sh.layer.put(path, new)
            except DiskError as e:
                visit.event('empty', how='scp', path=path[:300], why='we refused: %s' % e)
                await complain(write, '%s: %s' % (path, e))
                code = 1
                continue
            if first == b'C':
                await write(b'\0')
                drop, left = Drop(room, visit, path, 'scp', new), size
                try:
                    while left:
                        data = await read(min(left, 32768))
                        left -= len(data)
                        if not drop.add(data):
                            await complain(write, '%s: Disk quota exceeded' % path)
                            return 1
                    await read(1)
                finally:
                    drop.close(mode='%04o' % mode)
                when = None
        else:
            return 1
        await write(b'\0')


async def give(room, visit, sh, names, flags, read, write):
    async def one(path, node):
        base = posixpath.basename(path) or '/'
        if node.kind == 'd':
            if 'r' not in flags:
                await complain(write, '%s: not a regular file' % path)
                return 1
            await write(('D%04o 0 %s\n' % (node.mode, base)).encode('utf-8', 'surrogateescape'))
            await read(1)
            for n in sh.layer.list(path)[:300]:
                inside = sh.layer.raw(join(path, n))
                if inside is not None and inside.kind in 'fd' and sh.allowed(inside, 4):
                    await one(join(path, n), inside)
            await write(b'E\n')
            await read(1)
            return 0
        text, size = contents(sh, path, node)
        await write(('C%04o %d %s\n' % (node.mode, size, base)).encode('utf-8', 'surrogateescape'))
        await read(1)
        for at in range(0, size, 32768):
            visit.sent += 32768
            if visit.sent > OUT:
                raise TooMuch('took too much')
            await write(piece(path, text, size, at, 32768))
        visit.event('file', op='download', path=path[:300], size=size)
        await write(b'\0')
        await read(1)
        return 0

    code = 0
    await read(1)
    for name in names[:50]:
        path = sh.path(name)
        node = sh.layer.raw(path)
        if node is None or not sh.reach(path) or not sh.allowed(node, 4):
            await complain(write, '%s: %s' % (name, 'No such file or directory' if node is None else 'Permission denied'))
            code = 1
            continue
        code = await one(path, node) or code
    return code
