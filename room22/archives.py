"""tar, zip and gzip.

An archive made here remembers the files inside. gzip makes and reads real
compressed text (up to 1 MB), so "echo H4sI... | base64 -d | gunzip" works.
"""
import posixpath
import re
import time
import zlib

from . import kits
from .commands import mode_text, names_of, options, program, walk
from .disk import join
from .node import DiskError, Node

MOST = 1 << 20
MAGIC = b'\x1f\x8b\x08'


def head_of(name, n, size):
    """The 512 bytes in front of every file in a tar archive."""
    kind = {'d': b'5', 'l': b'2'}.get(n.kind, b'0')
    raw = name.encode('utf-8', 'surrogateescape')[:100].ljust(100, b'\0') + b'%07o\0%07o\0%07o\0%011o\0%011o\0' % (n.mode & 0o7777, n.uid, n.gid, size, max(0, int(n.mtime))) + b' ' * 8 + kind
    raw += (n.data.encode('utf-8', 'surrogateescape')[:100] if n.kind == 'l' else b'').ljust(100, b'\0') + b'ustar  \0' + (b'root' if not n.uid else b'').ljust(32, b'\0') * 2
    raw = raw.ljust(512, b'\0')
    return raw[:148] + b'%06o\0 ' % sum(raw) + raw[156:]


def pack_up(sh, pack):
    """The real bytes of a small archive."""
    out = []
    for name, n in pack:
        body = sh.opened('/' + name, n).encode('utf-8', 'surrogateescape') if n.kind == 'f' else b''
        out.append(head_of(name + '/' * (n.kind == 'd'), n, len(body)) + body + b'\0' * (-len(body) % 512))
    text = b''.join(out) + b'\0' * 1024
    return text.ljust(-(-len(text) // 10240) * 10240, b'\0').decode('utf-8', 'surrogateescape')


def open_up(text):
    """[(path, Node)...] from the bytes of a tar archive that somebody brought, or None."""
    raw, out, at, long_name = text.encode('utf-8', 'surrogateescape'), [], 0, None
    while at + 512 <= len(raw) and len(out) < 400:
        h = raw[at:at + 512]
        if not h.strip(b'\0'):
            break
        try:
            num = lambda a, b: int(h[a:b].strip(b' \0') or b'0', 8)
            mode, uid, gid, size, mtime = num(100, 108), num(108, 116), num(116, 124), num(124, 136), num(136, 148)
            if num(148, 156) != sum(h[:148]) + 256 + sum(h[156:]):
                return None
        except ValueError:
            return None
        body = raw[at + 512:at + 512 + size]
        at += 512 + -(-size // 512) * 512
        said = lambda b: b.split(b'\0')[0].decode('utf-8', 'surrogateescape')
        name, kind = said(h[:100]), h[156:157]
        if h[257:262] == b'ustar' and h[262:263] == b'\0' and h[345:346] != b'\0':
            name = said(h[345:500]) + '/' + name
        if kind == b'L':
            long_name = said(body)
            continue
        name, long_name = long_name or name, None
        if kind in b'xg' and kind:
            continue
        what = {b'5': 'd', b'2': 'l'}.get(kind, 'f')
        out.append((name.rstrip('/'), Node(what, said(h[157:257]) if what == 'l' else body.decode('utf-8', 'surrogateescape') if what == 'f' else '', mode & 0o7777, uid & 0xffff, gid & 0xffff, mtime)))
    return out or None


@program('tar', 'zip')
def tar(sh, args, io):
    first = args[1].lstrip('-') if len(args) > 1 and args[1][:2] != '--' else ''
    flags, rest = options([args[0], '-' + first] + args[2:] if args[0] == 'tar' and first else args, 'fCX')
    flags.update({k: True for k, long in (('c', 'create'), ('x', 'extract'), ('t', 'list'), ('v', 'verbose'), ('z', 'gzip')) if long in flags})
    if 'file' in flags:
        flags['f'] = flags['file']
    if args[0] == 'zip':
        flags, rest = {'c': True, 'f': rest[0] if rest else '', **({'q': True} if 'q' in flags else {'v': True})}, rest[1:]
        flags['f'] += '' if str(flags['f']).endswith('.zip') else '.zip'
    name = str(flags.get('f', '-'))
    base = str(flags['C']) if 'C' in flags else '.'
    if 'c' not in flags:
        if 'x' not in flags and 't' not in flags:
            io.err("tar: You must specify one of the '-Acdtrux', '--delete' or '--test-label' options\nTry 'tar --help' or 'tar --usage' for more information.\n")
            return 2
        return unpack(sh, name, base, 't' in flags, 'v' in flags, io, 'tar', rest)
    if not rest:
        io.err("tar: Cowardly refusing to create an empty archive\nTry 'tar --help' or 'tar --usage' for more information.\n")
        return 2
    pack, big, code = [], 0, 0
    say = io.err if name == '-' else io.out
    if args[0] == 'tar' and any(x[:1] == '/' for x in rest):
        io.err("tar: Removing leading `/' from member names\n")
    for x in rest:
        if sh.layer.get(join(base, x) if x[:1] != '/' else x, sh.cwd, False) is None:
            io.err('tar: %s: Cannot stat: No such file or directory\n' % x)
            code = 2
            continue
        for f in list(walk(sh, join(base, x) if base != '.' and x[:1] != '/' else x))[:600]:
            n = sh.layer.raw(sh.path(f, False))
            if n is not None and n.kind in 'fdl':
                if not sh.allowed(n, 4):
                    io.err('tar: %s: Cannot open: Permission denied\n' % f)
                    code = 2
                    continue
                inner = f[len(base):].lstrip('/') if base != '.' and f.startswith(base) else f.lstrip('/')
                pack.append((inner, n))
                big += n.length(sh)
                if 'v' in flags:
                    say(('  adding: %s%s\n' % (inner + '/' * (n.kind == 'd'), ' (stored 0%)' if n.kind == 'd' or not n.length(sh) else ' (deflated %d%%)' % (35 + n.length(sh) % 40)) if args[0] == 'zip' else (f if x[:1] == '/' else inner) + '/' * (n.kind == 'd') + '\n'))
    gz = 'z' in flags or re.search(r'gz$', name) and 'a' in flags
    small = big <= 200000 and args[0] == 'tar' and not {'j', 'J'} & set(flags)
    data = (squeeze if gz else str)(pack_up(sh, pack)) if small else '\x1f\udc8b\x08\0' if gz else 'PK\x03\x04' if args[0] == 'zip' else 'ustar'
    node = Node('f', data, 0o644, sh.uid, sh.uid, sh.now(), size=None if small else max(10240, big // (3 if gz or re.search(r'gz|zip|xz|bz2', name) else 1)))
    node.pack = pack
    sh.delay += min(20, big / 6e7)
    sh.event('file', op='archive', path='%s <- %s' % (name[:100], ' '.join(rest)[:200]))
    if name == '-':
        io.out(data)
    else:
        try:
            sh.store(sh.path(name), '')
            sh.layer.put(sh.path(name), node)
        except DiskError as e:
            io.err('tar: %s: Cannot open: %s\ntar: Error is not recoverable: exiting now\n' % (name, str(e).rsplit(': ', 1)[-1]))
            return 2
    if code:
        io.err('tar: Exiting with failure status due to previous errors\n')
    return code


def unpack(sh, name, base, only_list, talk, io, tool, wanted=()):
    if name != '-':
        node = sh.layer.get(name, sh.cwd)
    else:
        node = Node('f', io.stdin.all())
        if sh.brought and len(node.data) > 1000 and node.data == sh.brought[0]:       # cat kit.tgz | ssh host tar xz
            drop = sh.brought[1]
            node.sums, node.size = {**drop.sums.facts(), 'whole': drop.whole}, drop.sums.size
            node.data = node.data[:65536]
    if node is None:
        io.err('tar: %s: Cannot open: No such file or directory\ntar: Error is not recoverable: exiting now\n' % name if tool == 'tar' else 'unzip:  cannot find or open %s, %s.zip or %s.ZIP.\n' % (name, name, name))
        return 2
    pack = node.pack
    if pack is None:
        text = node.text(sh)
        whole = node.size is None or node.size == len(text.encode('utf-8', 'surrogateescape'))
        gz = text[:2] == '\x1f\udc8b'
        pack = open_up((loose(text) if gz else text) or '') if whole and tool == 'tar' and not node.sums else None
        if pack is None and node.sums:                       # they brought it: look inside, in memory
            fresh = 'inside' not in node.sums
            pack = kits.inside(node, tool)
            if pack and fresh:
                sh.event('inside', name=name.rsplit('/', 1)[-1][:120], sha256=node.sums['sha256'], count=len(pack), **({'part': True} if node.sums.get('part') else {}),
                         files=[[f[:120], n.size or 0, (n.sums or {}).get('kind', 'folder'), (n.sums or {}).get('sha256', '')] for f, n in pack[:80] if n.kind == 'f'])
        if pack is None:
            io.err(('\ngzip: stdin: unexpected end of file\ntar: Child returned status 1\n' if gz else 'tar: This does not look like a tar archive\n') + ('tar: Error is not recoverable: exiting now\n' if gz else 'tar: Exiting with failure status due to previous errors\n') if tool == 'tar'
                   else 'Archive:  %s\n  End-of-central-directory signature not found.\nunzip:  cannot find zipfile directory in %s\n' % (name, name))
            return 2
    owner, group = names_of(sh)
    wanted, seen = [w.rstrip('/') for w in wanted], set()
    zipped = tool == 'unzip'
    if zipped:
        io.out('Archive:  %s\n' % name + ('  Length      Date    Time    Name\n---------  ---------- -----   ----\n' if only_list else ''))
    total = 0
    for f, n in pack[:400]:
        sh.step(.2)
        hit = next((w for w in wanted if f == w or f.startswith(w + '/')), None)
        if wanted and hit is None:
            continue
        seen.add(hit)
        shown = f + '/' * (n.kind == 'd')
        total += n.length(sh) if n.kind == 'f' else 0
        if zipped and only_list:
            io.out('%9d  %s   %s\n' % (n.length(sh) if n.kind == 'f' else 0, time.strftime('%F %H:%M', time.gmtime(n.mtime)), shown))
        elif zipped:
            io.out('  %s: %s  \n' % (' inflating' if n.kind == 'f' and n.length(sh) else '  creating' if n.kind == 'd' else 'extracting', join(base, shown) if base != '.' else shown))
        elif only_list and talk:
            who = '%s/%s' % (owner.get(n.uid, n.uid), group.get(n.gid, n.gid))
            size = str(n.length(sh) if n.kind == 'f' else 0)
            io.out('%s %s %s %s %s%s\n' % (mode_text(n), who, size.rjust(max(len(size), 18 - len(who))), time.strftime('%F %H:%M', time.gmtime(n.mtime)), shown, ' -> ' + n.text(sh) if n.kind == 'l' else ''))
        elif only_list or talk:
            io.out(shown + '\n')
        if only_list:
            continue
        if '..' in f.split('/'):
            io.err('tar: %s: Member name contains \'..\'\n' % f)
            continue
        path = sh.path(join(base, f.lstrip('/')), False)
        made = [path]
        while sh.layer.raw(posixpath.dirname(made[0])) is None:
            made.insert(0, posixpath.dirname(made[0]))
        top = sh.layer.raw(posixpath.dirname(made[0]))
        if not sh.allowed(top, 2):
            io.err('tar: %s: Cannot open: Permission denied\ntar: Exiting with failure status due to previous errors\n' % f if not zipped else 'error:  cannot create %s\n' % f)
            return 2
        for p in made[:-1]:
            sh.layer.put(p, Node('d', mtime=sh.now(), uid=sh.uid, gid=sh.uid))
        if sh.layer.raw(path) is None or n.kind != 'd':
            new = n.copy()
            if sh.uid:
                new.uid = new.gid = sh.uid
            if node.pack is None and n.kind == 'f':                 # it came from outside: note what it brought
                sh.store(path, n.data, how='unpack')
                sh.layer.change(path, mode=n.mode, mtime=n.mtime, **({'size': n.size, 'sums': n.sums} if n.sums or n.size else {}))
                found = kits.clues(n.data) if n.sums and n.sums['kind'] in ('text', 'script') else None
                if found:
                    sh.event('clue', path=path[:200], **found)
            else:
                sh.layer.put(path, new)
    if zipped and only_list:
        io.out('---------                     -------\n%9d                     %d file%s\n' % (total, len(pack), 's' * (len(pack) != 1)))
    for w in wanted:
        if w not in seen:
            io.err('tar: %s: Not found in archive\ntar: Exiting with failure status due to previous errors\n' % w)
            return 2
    return 0


def squeeze(text):
    raw = text.encode('utf-8', 'surrogateescape')
    c = zlib.compressobj(6, zlib.DEFLATED, -15)
    body = c.compress(raw) + c.flush()
    return (MAGIC + b'\0\0\0\0\0\0\x03' + body + zlib.crc32(raw).to_bytes(4, 'little') + (len(raw) & 0xffffffff).to_bytes(4, 'little')).decode('utf-8', 'surrogateescape')


def loose(text):
    """The text inside a gzip file, or None. Never more than MOST: a few bytes can hold gigabytes."""
    raw = text.encode('utf-8', 'surrogateescape')
    if raw[:3] != MAGIC or len(raw) < 18:
        return None
    try:
        return zlib.decompressobj(31).decompress(raw, MOST).decode('utf-8', 'surrogateescape')
    except zlib.error:
        return None


@program('unzip', 'gunzip', 'gzip', 'xz', 'unxz', 'bzip2', 'bunzip2', '7z')
def gzip(sh, args, io):
    flags, names = options(args, 'd' if args[0] == 'unzip' else 'S')
    if args[0] == 'unzip':
        return unpack(sh, names[0], str(flags.get('d', '.')), 'l' in flags, True, io, 'unzip') if names else 10
    ending = {'gzip': '.gz', 'gunzip': '.gz', 'xz': '.xz', 'unxz': '.xz'}.get(args[0], '.bz2')
    back = 'd' in flags or args[0][:2] in ('gu', 'un', 'bu')
    tool = {'gunzip': 'gzip', 'unxz': 'xz', 'bunzip2': 'bzip2'}.get(args[0], args[0])
    if not names or names == ['-']:
        text = io.stdin.all()
        if not back and sh.tty and io.o is sh.normal:
            io.err('%s: compressed data not written to a terminal. Use -f to force compression.\nFor help, type: %s -h\n' % (tool, tool))
            return 1
        out = loose(text) if back else squeeze(text)
        if out is None:
            io.err('\n%s: stdin: %s\n' % (tool, 'not in %s format' % tool if text else 'unexpected end of file'))
            return 1
        io.out(out)
        return 0
    code = 0
    for name in names:
        node, path = sh.layer.get(name, sh.cwd), sh.path(name)
        if node is None and back:
            node, path = sh.layer.get(name + ending, sh.cwd), path + ending
        if node is None:
            io.err('%s: %s: No such file or directory\n' % (tool, name))
            code = 1
            continue
        if node.kind == 'd':
            io.err('%s: %s is a directory -- ignored\n' % (tool, name))
            code = 2
            continue
        if 'c' in flags or 't' in flags or 'l' in flags:
            text = sh.read(path)
            out = loose(text) if back or 't' in flags or 'l' in flags else squeeze(text)
            if out is None:
                io.err('\n%s: %s: %s\n' % (tool, name, 'not in %s format' % tool if text[:1] != '\x1f' else 'unexpected end of file'))
                code = 1
            elif 'c' in flags:
                io.out(out)
            continue
        if back != path.endswith((ending, '.tgz')):
            io.err('%s: %s: unknown suffix -- ignored\n' % (tool, name) if back else '%s: %s already has %s suffix -- unchanged\n' % (tool, name, ending))
            code = 2
            continue
        sh.read(path)                                            # may say: permission denied
        new, text = node.copy(), node.text(sh) if node.size is None else None
        small = text is not None and len(text) <= MOST and ending == '.gz'
        inside = loose(text) if small and back else None
        if inside is not None or small and not back:
            new.data, new.size, new.tag = inside if back else squeeze(text), None, None
        else:
            new.size = max(20, node.length(sh) // 3) if not back else node.length(sh) * 3
        new.pack = node.pack
        to = path + ending if not back else re.sub(r'\.tgz$', '.tar', path) if path.endswith('.tgz') else path[:-len(ending)]
        sh.store(to, '')
        sh.layer.put(to, new)
        if 'k' not in flags:
            sh.layer.remove(path)
    return code
