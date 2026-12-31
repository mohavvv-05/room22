"""The tools that work on files: ls, cp, mv, rm, find, stat, chmod, dd, du...

They say what the GNU tools say, also when something goes wrong.
tests/test_like_linux.py compares them with the real ones.
"""
import base64 as b64
import hashlib
import posixpath
import re
import time

from .commands import human, inputs, mode_text, names_of, number, options, painted, program, walk, below
from .disk import join
from .furniture import device
from .keyboard import columns
from .node import DiskError, Node
from .parse import unescape
from .patterns import matcher, shape

TRY = "Try '%s --help' for more information.\n"


def why(e):
    """Only the reason: 'No such file or directory'"""
    return str(e).rsplit(': ', 1)[-1]


def hash_name(path):
    return int(hashlib.md5(path.encode('utf-8', 'surrogateescape'), usedforsecurity=False).hexdigest()[:5], 16)


def clean(name):
    return name.rstrip('/') or name[:1]


def at(sh, name, last=False):
    """The node behind a name; "file/" is only good for a folder."""
    if not name:
        raise DiskError('No such file or directory')
    if not sh.reach(sh.path(name, last)):
        raise DiskError('Permission denied')
    node = sh.layer.get(name, sh.cwd, last or name[-1:] == '/')
    if node is not None and name[-1:] == '/' and node.kind != 'd':
        raise DiskError('Not a directory')
    if node is None:
        part = posixpath.dirname(sh.path(name, last))
        while part != '/' and sh.layer.raw(part) is None:
            part = posixpath.dirname(part)
        raise DiskError('Not a directory' if sh.layer.raw(part).kind not in 'd' else 'No such file or directory')
    return node


def may_change(sh, path):
    """Making and removing files needs the right to write in the folder."""
    folder = sh.layer.raw(posixpath.dirname(path))
    if folder is None:
        raise DiskError('No such file or directory')
    if folder.kind != 'd':
        raise DiskError('Not a directory')
    if not sh.reach(path) or not sh.allowed(folder, 2):
        raise DiskError('Permission denied')
    if path.startswith(('/proc/', '/sys/')):
        raise DiskError('Operation not permitted')


def plain_order(sh):
    lang = sh.vars.get('LC_ALL') or sh.vars.get('LC_COLLATE') or sh.vars.get('LANG', '')
    return lang[:2] in ('', 'C', 'C.', 'PO')


# --- ls ------------------------------------------------------------------------
LABELS = {'/root': 'admin_home_t', '/home': 'user_home_t', '/etc/passwd': 'passwd_file_t', '/etc/group': 'passwd_file_t', '/etc/shadow': 'shadow_t', '/etc/ssh/ssh_host': 'sshd_key_t', '/etc': 'etc_t', '/var/log': 'var_log_t', '/var/www': 'httpd_sys_content_t', '/var/lib': 'var_lib_t', '/var': 'var_t',
          '/tmp': 'tmp_t', '/usr/bin': 'bin_t', '/usr/sbin': 'bin_t', '/usr/lib': 'lib_t', '/usr': 'usr_t', '/dev': 'device_t', '/boot': 'boot_t', '/proc': 'proc_t', '/sys': 'sysfs_t', '/run': 'var_run_t', '/srv': 'var_t', '/opt': 'usr_t', '/mnt': 'mnt_t', '/': 'root_t'}


def label_of(sh, path):
    """What SELinux calls a file: ls -Z"""
    if sh.world.system.family != 'redhat':
        return '?'
    kind = next((v for k, v in LABELS.items() if path == k or path.startswith(k) and k != '/'), 'default_t')
    return '%s:object_r:%s:s0' % ('unconfined_u' if path.startswith(('/root', '/home', '/tmp')) else 'system_u', kind)


@program('ls', 'dir', 'vdir')
def ls(sh, args, io):
    flags, names = options(args, 'ITw')
    owner, group = names_of(sh) if {'l', 'g', 'o', 'n'} & set(flags) or args[0] == 'vdir' else ({}, {})
    if {'g', 'o', 'n'} & set(flags) or args[0] == 'vdir' or flags.get('format') in ('long', 'verbose'):
        flags['l'] = True
    screen, order = sh.tty and io.o is sh.normal, plain_order(sh)
    color = flags.get('color') in (True, 'always') or flags.get('color') == 'auto' and screen
    files, folders, code = [], [], 0
    for name in names or ['.']:
        try:
            follow = 'l' not in flags and 'd' not in flags or 'L' in flags or 'H' in flags
            if follow and (sh.layer.raw(sh.path(name, False)) or Node()).kind == 'l' and sh.layer.get(name, sh.cwd) is None:
                follow = False                                   # a link to nothing is still a link
            node = at(sh, name, follow)
        except DiskError as e:
            io.err("ls: cannot access '%s': %s\n" % (name, why(e)))
            code = 2
            continue
        if node.kind == 'd' and 'd' not in flags:
            folders.append(name)
        else:
            files.append((name, node, sh.path(name, follow)))
    by_name = (lambda x: x[0]) if order else (lambda x: (re.sub(r'[^\w]', '', x[0]).lower() or x[0], x[0].swapcase()))

    def natural(x):
        return [(0, int(t), '') if t.isdigit() else (1, 0, t) for t in re.findall(r'\d{1,18}|\D+', x[0])]

    def show(items):
        how = flags.get('sort')
        if 'f' not in flags and 'U' not in flags and how != 'none':
            items.sort(key=by_name)
            if 'S' in flags or how == 'size':
                items.sort(key=lambda x: -x[1].length(sh))
            elif 't' in flags or how == 'time' or ('c' in flags or 'u' in flags) and 'l' not in flags:
                items.sort(key=lambda x: -int(x[1].mtime))
            elif 'X' in flags or how == 'extension':
                items.sort(key=lambda x: x[0].rpartition('.')[2] if '.' in x[0][1:] else '')
            elif 'v' in flags or how == 'version':
                items.sort(key=natural)
            if 'r' in flags or 'reverse' in flags:
                items.reverse()
            if 'group-directories-first' in flags:
                items.sort(key=lambda x: x[1].kind != 'd')
        mark = lambda n: {'d': '/', 'l': '@', 's': '=', 'p': '|'}.get(n.kind, '*' if n.mode & 0o111 and n.kind == 'f' else '') if 'F' in flags or 'classify' in flags else '/' if 'p' in flags and n.kind == 'd' else ''

        def label(x):
            name = x[0]
            if 'Q' in flags:
                name = '"%s"' % name.replace('\\', '\\\\').replace('"', '\\"')
            elif screen and 'N' not in flags and re.search(r'''[\s'"$`&;()<>|*?\\\[\]!#~]''', name):
                name = "'%s'" % name.replace("'", "'\\''")
            return (painted(name, x[1], sh, x[2]) if color else name) + (mark(x[1]) if 'l' not in flags or x[1].kind != 'l' else '')
        size = lambda n: human(n.length(sh)) if 'h' in flags or 'human-readable' in flags else str(n.length(sh))
        used = lambda n: -(-n.length(sh) // 4096) * 4 if n.kind in 'fd' else 0
        front = lambda x: (label_of(sh, x[2]) + ' ' if 'Z' in flags and 'l' not in flags else '') + ('%7d ' % (131072 + hash_name(x[2])) if 'i' in flags else '') + ('%4s ' % (human(1024 * used(x[1])) if 'h' in flags else used(x[1])) if 's' in flags else '')
        if 'l' not in flags:
            shown = [front(x) + label(x) for x in items]
            if 'm' in flags:
                io.out(re.sub(r'(.{1,79},) ', r'\1\n', ', '.join(shown)) + '\n' if len(', '.join(shown)) > 79 else ', '.join(shown) + '\n' if shown else '')
            elif shown:
                io.out(columns(shown, sh.width or 80) if (screen or 'C' in flags or 'x' in flags) and '1' not in flags else ''.join(n + '\n' for n in shown))
            return
        rows = []
        for x in items:
            name, n, path = x
            sh.step(.2)
            n = sh.layer.get(path) or n if 'L' in flags else n
            old = sh.now() - n.mtime > 182 * 86400 or n.mtime > sh.now() + 60
            style = str(flags.get('time-style', ''))
            stamp = time.strftime(style[1:] if style[:1] == '+' else {'full-iso': '%Y-%m-%d %H:%M:%S.000000000 +0000', 'long-iso': '%Y-%m-%d %H:%M'}.get(style, '%Y-%m-%d %H:%M:%S.000000000 +0000' if 'full-time' in flags else '%b %e  %Y' if old else '%b %e %H:%M'), time.gmtime(n.mtime))
            links = n.links if n.kind != 'd' else 2 + sh.layer.folders(path) if not path.startswith('/proc') else 9
            rows.append((mode_text(n) + ('.' if sh.world.system.family == 'redhat' else ''), str(links), str(n.uid) if 'n' in flags else owner.get(n.uid, str(n.uid)), (str(n.gid) if 'n' in flags else group.get(n.gid, str(n.gid))) + (' ' + label_of(sh, path) if 'Z' in flags else ''),
                         '%d, %3d' % device(path) if n.kind in 'cb' else size(n), stamp, front(x), label(x) + (' -> ' + n.text(sh) if n.kind == 'l' else '')))
        w = [max([len(r[i]) for r in rows] or [0]) for i in range(5)] if sh.world.role != 'router' else [10, 4, 8, 8, 9]       # BusyBox always takes the same room
        for r in rows:
            io.out(r[6] + ' '.join([r[0], r[1].rjust(w[1])] + ([r[2].ljust(w[2])] if 'g' not in flags else []) + ([r[3].ljust(w[3])] if 'o' not in flags and 'G' not in flags else []) + [r[4].rjust(w[4]), r[5], r[7]]) + '\n')

    show(files)
    folders.sort(key=lambda x: by_name((x,)))
    todo = [(f, 0) for f in (reversed(folders) if 'r' in flags else folders)]
    title = len(names) > 1 or 'R' in flags or 'recursive' in flags
    if files and todo:
        io.out('\n')
    while todo:
        name, depth = todo.pop(0)
        sh.step(.2)
        path = sh.path(name)
        node = sh.layer.raw(path)
        if not sh.allowed(node, 4):
            io.err("ls: cannot open directory '%s': Permission denied\n" % name)
            code = 2 if not depth else max(code, 1)
            continue
        if title:
            io.out('%s:\n' % name)
        sh.event('file', op='list', path=path[:200])
        inside = [(x, sh.layer.raw(join(path, x)), join(path, x)) for x in sh.layer.list(path)]
        inside = [x for x in inside if x[1] is not None]
        if 'a' in flags or 'all' in flags or 'f' in flags:
            inside += [('.', node, path), ('..', sh.layer.raw(posixpath.dirname(path)), posixpath.dirname(path))]
        elif 'A' not in flags and 'almost-all' not in flags:
            inside = [x for x in inside if x[0][0] != '.']
        if 'I' in flags:
            inside = [x for x in inside if not shape(str(flags['I'])).fullmatch(x[0])]
        if 'l' in flags or 's' in flags:
            total = sum(-(-n.length(sh) // 4096) * 4 if n.kind in 'fd' else 0 for _, n, _ in inside)
            io.out('total %s\n' % (human(1024 * total) if 'h' in flags else total))
        show(inside)
        if ('R' in flags or 'recursive' in flags) and depth < 6:
            todo = [(join(name, x), depth + 1) for x, n, _ in inside if n.kind == 'd' and x not in ('.', '..')] + todo
        if title and todo:
            io.out('\n')
    return code


# --- making and removing --------------------------------------------------------
def missing(io, tool, names, what='operand', after=True):
    io.err(('%s: missing %s' % (tool, what) + (" after '%s'" % names[-1] if names and after else '') + '\n' + TRY % tool))
    return 1


def mode_from(text, mode, folder=False, mask=0o022):
    """755, u+x, go-w,a+r, +X, u=g ... None when it is wrong."""
    if re.fullmatch(r'[0-7]{1,5}', text):
        return int(text, 8)
    for bit in text.split(','):
        m = re.fullmatch(r'([ugoa]*)((?:[-+=](?:[rwxXst]*|[ugo]))+)', bit)
        if not m:
            return None
        who = [{'u': 6, 'g': 3, 'o': 0}[c] for c in ('ugo' if not m[1] or 'a' in m[1] else m[1])]
        for op, what in re.findall(r'([-+=])([rwxXst]*[ugo]?)', m[2]):
            v = 0
            for shift in who:
                part = mode >> {'u': 6, 'g': 3, 'o': 0}[what] & 7 if what in ('u', 'g', 'o') else sum({'r': 4, 'w': 2, 'x': 1}[c] for c in 'rwx' if c in what) | ('X' in what and (folder or bool(mode & 0o111)))
                v |= part << shift
            v &= ~mask if not m[1] else 0o7777
            v |= (0o4000 * (6 in who) | 0o2000 * (3 in who)) * ('s' in what) | 0o1000 * ('t' in what)
            field = sum(7 << s for s in who)
            mode = mode | v if op == '+' else mode & ~v if op == '-' else mode & ~field | v
    return mode


@program('mkdir')
def mkdir(sh, args, io):
    flags, names = options(args, 'm')
    if not names:
        return missing(io, 'mkdir', [])
    mode, code = 0o755, 0
    if 'm' in flags or 'mode' in flags:
        mode = mode_from(str(flags.get('m', flags.get('mode'))), 0o777, True)
        if mode is None:
            io.err('mkdir: invalid mode ‘%s’\n' % str(flags.get('m', flags.get('mode')))[:40])
            return 1
    deep, loud = 'p' in flags or 'parents' in flags, 'v' in flags or 'verbose' in flags
    for name in names:
        path = sh.path(name)
        try:
            old = sh.layer.raw(path)
            if old is not None:
                if deep and old.kind == 'd':
                    continue
                raise DiskError('File exists')
            made = [path]
            while deep and sh.layer.raw(posixpath.dirname(made[0])) is None:
                made.insert(0, posixpath.dirname(made[0]))
            may_change(sh, made[0])
            for p in made[:60]:
                sh.layer.put(p, Node('d', mode=mode if p == path else 0o755, mtime=sh.now(), uid=sh.uid, gid=sh.uid))
                if loud:
                    io.out("mkdir: created directory '%s'\n" % (clean(name) if p == path else p[len(path) - len(clean(name)):] if name[:1] != '/' else p))
        except DiskError as e:
            io.err('mkdir: cannot create directory ‘%s’: %s\n' % (clean(name), why(e)))
            code = 1
    return code


@program('rmdir')
def rmdir(sh, args, io):
    flags, names = options(args)
    if not names:
        return missing(io, 'rmdir', [])
    code = 0
    for name in names:
        while True:
            try:
                node = at(sh, name)
                path = sh.path(name, False)
                if node.kind != 'd':
                    raise DiskError('Not a directory')
                if sh.layer.list(path):
                    raise DiskError('Directory not empty')
                may_change(sh, path)
                if 'v' in flags:
                    io.out("rmdir: removing directory, '%s'\n" % name)
                sh.layer.remove(path)
            except DiskError as e:
                if 'ignore-fail-on-non-empty' not in flags or 'not empty' not in str(e):
                    io.err("rmdir: failed to remove '%s': %s\n" % (name, why(e)))
                    code = 1
                break
            name = posixpath.dirname(clean(name))
            if 'p' not in flags or not name or name == '/':
                break
    return code


@program('rm', 'unlink', 'shred')
def rm(sh, args, io):
    flags, names = options(args, 'n' if args[0] == 'shred' else '')
    tool, force = args[0], 'f' in flags or 'force' in flags
    deep, loud = bool({'r', 'R', 'recursive'} & set(flags)), 'v' in flags or 'verbose' in flags
    if not names:
        return 0 if force and tool == 'rm' else missing(io, tool, [], 'file operand' if tool == 'shred' else 'operand')
    code = 0
    if 'i' in flags and not force and sh.live(io) and any(sh.layer.get(n, sh.cwd, False) is not None for n in names):
        from .apps import sure
        sh.app = sure(sh, [n for n in names if sh.layer.get(n, sh.cwd, False) is not None], [tool, '-f'] + ['-r'] * deep)
        return 0
    for name in names:
        try:
            if clean(name).rsplit('/', 1)[-1] in ('.', '..'):
                io.err("rm: refusing to remove '.' or '..' directory: skipping '%s'\n" % name)
                code = 1
                continue
            node, path = at(sh, name), sh.path(name, False)
            if path == '/' and 'no-preserve-root' not in flags:
                io.err("rm: it is dangerous to operate recursively on '/'\nrm: use --no-preserve-root to override this failsafe\n")
                code = 1
                continue
            if tool == 'shred':
                if 'u' in flags or 'remove' in flags or flags.get('z') and 'u' in flags:
                    sh.layer.remove(path)
                    sh.event('delete', path=path[:200])
                else:
                    sh.layer.write(path, '\0' * min(4096, node.length(sh)), False, sh.uid)
                continue
            if node.kind == 'd' and not deep and not ('d' in flags and not sh.layer.list(path)):
                raise DiskError('Is a directory')
            if path in ('/proc', '/sys', '/dev', '/run'):
                raise DiskError('Device or resource busy')
            if path == '/':
                for x in sh.layer.list('/'):
                    sh.layer.remove('/' + x)
            elif any(p == path or p.startswith(path + '/') for p in sh.layer.locks):        # some of it is locked: the rest goes
                may_change(sh, path)
                for f, p in sorted(below(sh, clean(name), path, 0, 99), key=lambda x: -x[1].count('/')):
                    try:
                        if not sh.layer.list(p):
                            sh.layer.remove(p)
                    except DiskError as e:
                        io.err("rm: cannot remove '%s': %s\n" % (f, why(e)))
                        code = 1
            else:
                may_change(sh, path)
                gone = [(f, sh.layer.raw(p).kind) for f, p in below(sh, clean(name), path, 0, 99)] if loud else []
                sh.layer.remove(path)
                io.out(''.join("removed %s'%s'\n" % ('directory ' if kind == 'd' else '', f) for f, kind in sorted(gone, key=lambda x: x[0].split('/') + ['\uffff'])))
            sh.event('delete', path=path[:200])
        except DiskError as e:
            if not (force and 'No such file' in str(e)):
                io.err({'rm': "rm: cannot remove '%s': %s\n", 'unlink': "unlink: cannot unlink '%s': %s\n"}.get(tool, tool + ': %s: failed to open for writing: %s\n') % (name, why(e)))
                code = 1
    return code


def place(sh, args, io, names, flags):
    """[(name, source, node, name of the target, target)...] for cp, mv, ln and install; None after an error."""
    tool, target = args[0], flags.get('t', flags.get('target-directory'))
    if not names or len(names) < 2 and target is None and tool != 'ln':
        io.err('%s: missing %s\n' % (tool, "destination file operand after '%s'" % names[0] if names else 'file operand') + TRY % tool)
        return None
    if target is None:
        target = names.pop() if len(names) > 1 else '.'
    into = sh.layer.get(target, sh.cwd)
    folder = into is not None and into.kind == 'd' and 'T' not in flags and not (('n' in flags or 'no-dereference' in flags) and tool == 'ln' and (sh.layer.get(target, sh.cwd, False) or into).kind == 'l')
    if len(names) > 1 and not folder:
        io.err("%s: target '%s' is not a directory\n" % (tool, target))
        return None
    out = []
    for name in names:
        to = join(target, posixpath.basename(clean(name))) if folder else target
        to = to[2:] if to[:2] == './' and target == '.' else to
        out.append((name, to))
    return out


@program('cp', 'install')
def cp(sh, args, io):
    flags, names = options(args, 'mStog' if args[0] == 'install' else 'St')
    tool, code, on = args[0], 0, lambda *k: any(x in flags for x in k)
    if tool == 'install' and 'd' in flags:
        return mkdir(sh, ['mkdir', '-p'] + names, io)
    pairs = place(sh, args, io, names, flags)
    if pairs is None:
        return 1
    if on('i') and not on('n', 'f') and sh.live(io):
        busy = [(n, t) for n, t in pairs if sh.layer.get(t, sh.cwd) is not None and sh.layer.get(t, sh.cwd).kind == 'f' and sh.layer.get(n, sh.cwd) is not None]
        if busy:
            from .apps import overwrite
            keep = [a for a in args[1:] if a[:1] == '-' and a != '-i' and len(a) > 1]
            sh.app = overwrite(sh, tool, pairs, [t for _, t in busy], keep)
            return 0
    deep = on('r', 'R', 'a', 'recursive', 'archive')
    for name, to in pairs:
        try:
            node = at(sh, name, not deep and not on('d', 'P'))
        except DiskError as e:
            io.err("%s: cannot %s '%s': %s\n" % (tool, 'stat', name, why(e)))
            code = 1
            continue
        src, dst = sh.path(name, not deep and not on('d', 'P')), sh.path(to)
        old = sh.layer.raw(dst)
        if node.kind == 'd' and not deep:
            io.err("cp: -r not specified; omitting directory '%s'\n" % name if tool == 'cp' else "install: omitting directory '%s'\n" % name)
            code = 1
            continue
        if src == dst:
            io.err("%s: '%s' and '%s' are the same file\n" % (tool, name, to))
            code = 1
            continue
        if node.kind == 'd' and (dst + '/').startswith(src + '/'):
            io.err("cp: cannot copy a directory, '%s', into itself, '%s'\n" % (name, to))
            code = 1
            continue
        if old is not None and (on('n', 'no-clobber') or on('u', 'update') and old.mtime >= node.mtime):
            continue
        if old is not None and old.kind == 'd' and node.kind != 'd' or old is not None and node.kind == 'd' and old.kind != 'd':
            io.err("cp: cannot overwrite %s '%s' with %s\n" % (('directory', to, 'non-directory') if old.kind == 'd' else ('non-directory', to, "directory '%s'" % name)))
            code = 1
            continue
        for shown, path in list(below(sh, name, src, 0, 99, lambda x: io.err("cp: cannot access '%s': Permission denied\n" % x))):
            n, end = sh.layer.raw(path), dst + path[len(src):]
            label = to + shown[len(name):]
            try:
                if n is None:
                    continue
                if not sh.allowed(n, 4):
                    io.err("%s: cannot open '%s' for reading: Permission denied\n" % (tool, shown))
                    code = 1
                    continue
                n = n.copy()
                n.links, now = 1, sh.layer.raw(end)
                if now is None or now.kind != 'f':
                    may_change(sh, end)
                elif not sh.allowed(now, 2):
                    raise DiskError('Permission denied')
                if n.kind == 'd' and now is not None and now.kind == 'd':
                    continue
                if n.kind in 'cb' and not deep:
                    n = Node('f', '', mtime=sh.now())
                if not on('p', 'a', 'archive', 'preserve'):
                    n.mtime, n.uid, n.gid = sh.now(), sh.uid, sh.uid
                    n.mode &= 0o777
                if tool == 'install':
                    n.mode = mode_from(str(flags.get('m', '755')), 0) or 0o755
                sh.layer.put(end, n)
                if on('v', 'verbose'):
                    io.out("'%s' -> '%s'\n" % (shown, label))
            except DiskError as e:
                io.err("%s: cannot create %s '%s': %s\n" % (tool, {'d': 'directory', 'l': 'symbolic link'}.get(n.kind, 'regular file'), label, why(e)))
                code = 1
                break
        else:
            sh.event('file', op='copy', path='%s -> %s' % (src[:150], dst[:150]))
    return code


@program('mv')
def mv(sh, args, io):
    flags, names = options(args, 'St')
    pairs, code = place(sh, args, io, names, flags), 0
    if pairs is None:
        return 1
    if 'i' in flags and not {'n', 'f'} & set(flags) and sh.live(io):
        busy = [t for n, t in pairs if (sh.layer.get(t, sh.cwd) or Node('d')).kind == 'f' and sh.layer.get(n, sh.cwd, False) is not None]
        if busy:
            from .apps import overwrite
            sh.app = overwrite(sh, 'mv', pairs, busy, [])
            return 0
    for name, to in pairs:
        try:
            node = at(sh, name)
        except DiskError as e:
            io.err("mv: cannot stat '%s': %s\n" % (name, why(e)))
            code = 1
            continue
        src, dst = sh.path(name, False), sh.path(to, False)
        old = sh.layer.raw(dst)
        try:
            if src == dst:
                io.err("mv: '%s' and '%s' are the same file\n" % (name, to))
                code = 1
                continue
            if node.kind == 'd' and dst.startswith(src + '/'):
                io.err("mv: cannot move '%s' to a subdirectory of itself, '%s'\n" % (name, to))
                code = 1
                continue
            if old is not None and ('n' in flags or 'u' in flags and old.mtime >= node.mtime):
                continue
            if old is not None and (old.kind == 'd') != (node.kind == 'd'):
                io.err("mv: cannot overwrite %s '%s' with %s\n" % (('directory', to, 'non-directory') if old.kind == 'd' else ('non-directory', to, "directory '%s'" % name)))
                code = 1
                continue
            if old is not None and old.kind == 'd' and sh.layer.list(dst):
                raise DiskError('Directory not empty')
            may_change(sh, src)
            may_change(sh, dst)
            for _, path in list(below(sh, name, src, 0, 99)):
                sh.layer.put(dst + path[len(src):], sh.layer.raw(path).copy())
            sh.layer.remove(src)
            if 'v' in flags:
                io.out("renamed '%s' -> '%s'\n" % (name, to))
            sh.event('file', op='move', path='%s -> %s' % (src[:150], dst[:150]))
        except DiskError as e:
            io.err("mv: cannot move '%s' to '%s': %s\n" % (name, to, why(e)))
            code = 1
    return code


@program('ln')
def ln(sh, args, io):
    flags, names = options(args, 'St')
    soft = 's' in flags or 'symbolic' in flags
    pairs, code = place(sh, args, io, names, flags), 0
    if pairs is None:
        return 1
    for name, to in pairs:
        dst = sh.path(to, False)
        try:
            node = None if soft else at(sh, name)
        except DiskError as e:
            io.err("ln: failed to access '%s': %s\n" % (name, why(e)))
            code = 1
            continue
        if node is not None and node.kind == 'd':
            io.err('ln: %s: hard link not allowed for directory\n' % name)
            code = 1
            continue
        try:
            if sh.layer.raw(dst) is not None and 'f' not in flags and 'force' not in flags:
                raise DiskError('File exists')
            may_change(sh, dst)
            if soft:
                sh.layer.put(dst, Node('l', name, mtime=sh.now(), uid=sh.uid, gid=sh.uid))
            else:
                same = node.copy()
                same.links += 1
                sh.layer.put(dst, same)
                sh.layer.put(sh.path(name, False), same.copy())
            if 'v' in flags:
                io.out("'%s' %s '%s'\n" % (to, '->' if soft else '=>', name))
            sh.event('file', op='link', path='%s -> %s' % (name[:150], dst[:150]))
        except DiskError as e:
            io.err("ln: failed to create %s link '%s'%s: %s\n" % ('symbolic' if soft else 'hard', to, '' if soft or 'exists' in str(e) else " => '%s'" % name, why(e)))
            code = 1
    return code


@program('touch')
def touch(sh, args, io):
    from .system import moment
    flags, names = options(args, 'drt')
    if not names:
        return missing(io, 'touch', [], 'file operand')
    t, code = sh.now(), 0
    want = flags.get('d', flags.get('date'))
    if want is not None:
        t = moment(str(want), t)
        if t is None:
            io.err('touch: invalid date format ‘%s’\n' % str(want)[:60])
            return 1
    elif 't' in flags:
        m = re.fullmatch(r'(\d\d)?(\d\d)?(\d\d)(\d\d)(\d\d)(\d\d)(?:\.(\d\d))?', str(flags['t']))
        year = time.gmtime(t).tm_year if m and not m[2] else (int(m[1] or 20) * 100 + int(m[2]) if m else 0)
        t = moment('%04d-%s-%s %s:%s:%s' % (year, m[3], m[4], m[5], m[6], m[7] or '00'), t) if m else None
        if t is None:
            io.err('touch: invalid date format ‘%s’\n' % str(flags['t'])[:60])
            return 1
    elif 'r' in flags or 'reference' in flags:
        try:
            t = at(sh, str(flags.get('r', flags.get('reference'))), True).mtime
        except DiskError as e:
            io.err("touch: failed to get attributes of '%s': %s\n" % (flags.get('r', flags.get('reference')), why(e)))
            return 1
    for name in names:
        path = sh.path(name)
        try:
            node = sh.layer.raw(path)
            if node is None:
                if 'c' in flags or 'no-create' in flags:
                    continue
                may_change(sh, path)
                sh.store(path, '')
            elif not sh.allowed(node, 2) and node.uid != sh.uid or not sh.reach(path):
                raise DiskError('Permission denied')
            if node is not None or t != sh.now():
                sh.layer.change(path, mtime=t)
        except DiskError as e:
            io.err("touch: cannot touch '%s': %s\n" % (name, why(e)))
            code = 1
    return code


@program('chmod')
def chmod(sh, args, io):
    rest = [a for a in args[1:] if not re.fullmatch(r'-[Rvcf]+|--(recursive|verbose|changes|quiet|silent|preserve-root)|--reference=.*', a)]
    letters = ''.join(a[1:] for a in args[1:] if re.fullmatch(r'-[Rvcf]+', a)) + ''.join(a[2].upper() if a == '--recursive' else a[2] for a in args[1:] if a[:2] == '--' and len(a) > 2)
    like = next((a.partition('=')[2] for a in args[1:] if a.startswith('--reference=')), None)
    if len(rest) < (1 if like else 2):
        io.err('chmod: missing operand%s\n' % (' after ‘%s’' % rest[0] if rest else '') + TRY % 'chmod')
        return 1
    want, names = (None, rest) if like else (rest[0], rest[1:])
    if want is not None and mode_from(want, 0) is None:
        io.err('chmod: invalid mode: ‘%s’\n' % want[:60] + TRY % 'chmod')
        return 1
    given, code = at(sh, like, True).mode if like else None, 0
    for name in names:
        try:
            at(sh, name, True)
        except DiskError as e:
            io.err("chmod: cannot access '%s': %s\n" % (name, why(e)))
            code = 1
            continue
        for shown in list(walk(sh, name)) if 'R' in letters else [name]:
            path = sh.path(shown, 'R' not in letters)
            node = sh.layer.raw(path)
            if node is None or node.kind == 'l':
                continue
            if sh.uid not in (0, node.uid) or path.startswith(('/proc/', '/sys/')) or 'i' in sh.layer.locks.get(path, ''):
                io.err("chmod: changing permissions of '%s': Operation not permitted\n" % shown)
                code = 1
                continue
            mode = given if like else mode_from(want, node.mode, node.kind == 'd')
            changed = mode != node.mode & 0o7777
            if changed:
                sh.layer.change(path, mode=mode)
            if 'v' in letters or 'c' in letters and changed:
                new = sh.layer.raw(path)
                io.out("mode of '%s' %s\n" % (shown, 'changed from %04o (%s) to %04o (%s)' % (node.mode & 0o7777, mode_text(node)[1:], mode, mode_text(new)[1:]) if changed else 'retained as %04o (%s)' % (mode, mode_text(node)[1:])))
            sh.event('file', op='chmod ' + str(want or like)[:12], path=path[:200])
    return code


@program('chown', 'chgrp')
def chown(sh, args, io):
    flags, rest = options(args)
    like, tool = flags.get('reference'), args[0]
    if len(rest) < (1 if like else 2):
        io.err('%s: missing operand%s\n' % (tool, ' after ‘%s’' % rest[0] if rest else '') + TRY % tool)
        return 1
    owners, groups = names_of(sh)
    if like:
        node = at(sh, str(like), True)
        uid, gid, names = node.uid, node.gid, rest
    else:
        user, sign, group = rest[0].replace('.', ':', ':' not in rest[0]).partition(':') if tool == 'chown' else ('', '', rest[0])
        look = lambda table, name: int(name) if name.isdigit() and len(name) < 10 else next((i for i, n in table.items() if n == name), None)
        uid, gid, names = look(owners, user) if user else None, look(groups, group) if group else None, rest[1:]
        if user and uid is None or group and gid is None:
            io.err('%s: invalid %s: ‘%s’\n' % (tool, 'user' if user and uid is None else 'group', rest[0][:60]))
            return 1
        if sign and user and not group:
            gid = uid
    code = 0
    for name in names:
        try:
            at(sh, name, 'h' not in flags)
        except DiskError as e:
            io.err("%s: cannot access '%s': %s\n" % (tool, name, why(e)))
            code = 1
            continue
        for shown in list(walk(sh, name)) if 'R' in flags or 'recursive' in flags else [name]:
            path = sh.path(shown, 'h' not in flags and 'R' not in flags)
            node = sh.layer.raw(path)
            if sh.uid or path.startswith('/proc/') or 'i' in sh.layer.locks.get(path, ''):
                io.err("%s: changing %s of '%s': Operation not permitted\n" % (tool, 'ownership' if tool == 'chown' else 'group', shown))
                code = 1
                continue
            sh.layer.change(path, uid=node.uid if uid is None else uid, gid=node.gid if gid is None else gid)
            if 'v' in flags:
                io.out("changed ownership of '%s' from %s:%s to %s\n" % (shown, owners.get(node.uid, node.uid), groups.get(node.gid, node.gid), rest[0]))
    return code


# --- looking -----------------------------------------------------------------------
KINDS = {'d': 'directory', 'l': 'symbolic link', 'c': 'character special file', 'b': 'block special file', 's': 'socket', 'p': 'fifo'}


@program('stat')
def stat(sh, args, io):
    flags, names = options(args, 'c')
    form = flags.get('c', flags.get('format', flags.get('printf')))
    if not names:
        return missing(io, 'stat', [])
    owner, group = names_of(sh)
    code, new = 0, sh.world.system.id not in ('ubuntu20', 'rocky8')
    for name in names:
        try:
            n = at(sh, name, 'L' in flags)
        except DiskError as e:
            io.err("stat: cannot stat%s '%s': %s\n" % ('x' if new else '', name, why(e)))
            code = 1
            continue
        path, size = sh.path(name, 'L' in flags), n.length(sh)
        blocks = -(-size // 4096) * 8 if n.kind in 'fd' else 0
        if 'f' in flags or 'file-system' in flags:
            io.out('  File: "%s"\n    ID: %x Namelen: 255     Type: ext2/ext3\nBlock size: 4096       Fundamental block size: 4096\nBlocks: Total: 10145286   Free: 6873022    Available: 6352890\nInodes: Total: 2580480    Free: 2412087\n' % (name, hash_name('id') << 40 | hash_name('fs')))
            continue
        seen = max(n.mtime, sh.now() - 7200 - hash_name(path) % 80000)
        stamp = lambda t: time.strftime('%F %T.', time.gmtime(t)) + '%09d +0000' % (hash_name(path) * 953 % 10 ** 9 if t == n.mtime and n.mtime != int(n.mtime) else 0)
        kind = KINDS.get(n.kind, 'regular file' if size else 'regular empty file')
        links = n.links if n.kind != 'd' else 2 + sh.layer.folders(path)
        if form is not None:
            facts = {'n': name, 'N': "'%s'" % name + (" -> '%s'" % n.text(sh) if n.kind == 'l' else ''), 's': size, 'a': '%o' % (n.mode & 0o7777), 'A': mode_text(n), 'f': '%x' % ({'d': 0x4000, 'l': 0xa000, 'c': 0x2000, 'b': 0x6000, 's': 0xc000}.get(n.kind, 0x8000) | n.mode),
                     'U': owner.get(n.uid, 'UNKNOWN'), 'G': group.get(n.gid, 'UNKNOWN'), 'u': n.uid, 'g': n.gid, 'X': int(seen), 'Y': int(n.mtime), 'Z': int(n.mtime), 'W': int(n.mtime) if new else 0, 'x': stamp(seen), 'y': stamp(n.mtime), 'z': stamp(n.mtime), 'w': stamp(n.mtime) if new else '-',
                     'i': 131072 + hash_name(path), 'F': kind, 'h': links, 'b': blocks, 'B': 512, 'o': 4096, 'd': 64513, 'D': 'fc01', 'm': '/', 't': '0', 'T': '0', 'C': '?', '%': '%'}
            text = re.sub(r'%([-0#+ ]?)(\d{0,3})([a-zA-Z%])', lambda m: ('%' + m[1] + m[2] + 's') % facts.get(m[3], '?') if m[2] else str(facts.get(m[3], '?')), (unescape(str(form)) if 'printf' in flags else str(form))[:300])
            io.out(text + ('' if 'printf' in flags else '\n'))
            continue
        extra = '\tDevice type: %x,%x' % device(path) if n.kind in 'cb' else ''
        io.out('  File: %s\n  Size: %-10d\tBlocks: %-10d IO Block: 4096   %s\nDevice: fc01h/64513d\tInode: %-11d Links: %d%s\nAccess: (%04o/%s)  Uid: (%5d/%8s)   Gid: (%5d/%8s)\n%sAccess: %s\nModify: %s\nChange: %s\n Birth: %s\n' % (
            name + (' -> ' + n.text(sh) if n.kind == 'l' else ''), size, blocks, kind, 131072 + hash_name(path), links, extra, n.mode & 0o7777, mode_text(n), n.uid, owner.get(n.uid, 'UNKNOWN'), n.gid, group.get(n.gid, 'UNKNOWN'),
            'Context: unconfined_u:object_r:admin_home_t:s0\n' if sh.world.system.family == 'redhat' else '', stamp(seen), stamp(n.mtime), stamp(n.mtime), stamp(n.mtime) if new else '-'))
    return code


@program('file')
def file(sh, args, io):
    from .lookat import describe, words
    flags, names = options(args, 'mF')
    if not names:
        io.err('Usage: file [-bcCdEhikLlNnprsSvzZ0] [--apple] [--extension] [--mime-encoding]\n            [--mime-type] [-e <testname>] [-F <separator>]  [-f <namefile>]\n            [-m <magicfiles>] [-P <parameter=value>] [--exclude-quiet]\n            <file> ...\n       file -C [-m <magicfiles>]\n       file [--help]\n')
        return 1
    wide = max(map(len, names))
    for name in names:
        n = sh.layer.get(name, sh.cwd, 'L' in flags)
        mime = 'i' in flags or 'mime' in flags or 'mime-type' in flags
        if n is None:
            what = "cannot open `%s' (No such file or directory)" % name
        elif not sh.allowed(n, 4) or not sh.reach(sh.path(name, False)):
            what = 'regular file, no read permission'
        elif n.kind == 'f':
            text = n.text(sh)
            facts = n.sums or describe(text[:4096].encode('utf-8', 'surrogateescape'))
            first = text[:200].split('\n')[0]
            tool = re.match(r'#!\s*(\S+)(?:\s+(\S+))?', first)
            inner = 'ASCII text' if text.isascii() else 'UTF-8 Unicode text'
            if n.cmd and facts.get('elf'):
                what = 'ELF 64-bit LSB shared object, x86-64, version 1 (SYSV), dynamically linked, interpreter /lib64/ld-linux-x86-64.so.2, BuildID[sha1]=%s, for GNU/Linux 3.2.0, stripped' % hashlib.sha1(name.encode('utf-8', 'surrogateescape'), usedforsecurity=False).hexdigest()
            elif tool:
                base = tool[1].rsplit('/', 1)[-1]
                base = (tool[2] or '').rsplit('/', 1)[-1] if base == 'env' else base
                what = {'sh': 'POSIX shell script', 'dash': 'POSIX shell script', 'bash': 'Bourne-Again shell script', 'perl': 'Perl script text', 'node': 'Node.js script text'}.get(base, 'Python script' if base[:6] == 'python' else 'a %s script' % tool[0][2:].strip()) + (', %s executable' % inner if base != 'perl' else ' executable')
            elif not n.sums and text and '\0' not in text[:4096] and facts.get('kind') in (None, 'text'):
                what = inner + (', with very long lines' if any(len(l) > 300 for l in text[:9000].split('\n')) else '') + (', with CRLF line terminators' if '\r\n' in text[:4096] else ', with no line terminators' if '\n' not in text else '')
            else:
                what = words(facts)
            if mime:
                what = ('text/plain' if 'text' in what and 'script' not in what else 'text/x-shellscript' if 'shell script' in what else 'application/x-sharedlib' if 'ELF' in what else 'inode/x-empty' if what == 'empty' else 'application/gzip' if 'gzip' in what else 'application/octet-stream')
                what += '; charset=' + ('us-ascii' if what[:4] == 'text' else 'binary') if 'mime-type' not in flags else ''
        else:
            what = {'d': 'sticky, directory' if n.mode & 0o1000 else 'directory', 'c': 'character special (%d/%d)' % device(sh.path(name)) if n.kind == 'c' else '', 'b': 'block special (%d/%d)' % device(sh.path(name)) if n.kind == 'b' else '', 's': 'socket'}.get(n.kind)
            what = what or ('broken ' if sh.layer.get(name, sh.cwd) is None else '') + 'symbolic link to ' + n.text(sh)
        io.out(('' if 'b' in flags else (name + ':').ljust(wide + 2)) + what + '\n')


class Wrong(Exception):
    pass


class Search:
    """The question of "find": -name a -o \\( -type f ! -empty \\) -exec rm {} +"""

    def __init__(self, sh, io, words):
        self.sh, self.io, self.words, self.at = sh, io, words, 0
        self.deep, self.least, self.first, self.links, self.acts, self.batches, self.stop, self.skip = 99, 0, False, False, False, [], False, False
        self.owner = self.group = None
        self.test = self.either() if words else lambda f, p, n, d: True
        if self.at < len(words):
            w = words[self.at]
            raise Wrong("paths must precede expression: `%s'" % w if w[:1] != ')' else "invalid expression; you have used a ')' unexpectedly")

    def next(self):
        return self.words[self.at] if self.at < len(self.words) else ''

    def either(self):
        a = self.both()
        while self.next() in ('-o', '-or', ','):
            comma = self.next() == ','
            self.at += 1
            b = self.both()
            a = (lambda a, b: lambda *x: (a(*x), b(*x))[1])(a, b) if comma else (lambda a, b: lambda *x: a(*x) or b(*x))(a, b)
        return a

    def both(self):
        parts = [self.one()]
        while self.next() not in ('', '-o', '-or', ',', ')'):
            if self.next() in ('-a', '-and'):
                self.at += 1
            parts.append(self.one())
        return parts[0] if len(parts) == 1 else lambda *x: all(p(*x) for p in parts)

    def value(self, name):
        if self.at >= len(self.words):
            raise Wrong("missing argument to `%s'" % name)
        self.at += 1
        return self.words[self.at - 1]

    def amount(self, name, get, unit=1):
        v = self.value(name)
        m = re.fullmatch(r'([-+]?)(\d{1,12})([cwbkMG]?)', v)
        if not m:
            raise Wrong("invalid argument `%s' to `%s'" % (v[:40], name))
        n = int(m[2])
        if name == '-size':
            unit = {'c': 1, 'w': 2, 'k': 1024, 'M': 1 << 20, 'G': 1 << 30}.get(m[3], 512)
        return lambda f, p, x, d: (lambda a: a > n if m[1] == '+' else a < n if m[1] == '-' else a == n)(get(x, unit, p))

    def one(self):
        w, sh, io = self.next(), self.sh, self.io
        self.at += 1
        if w in ('!', '-not'):
            t = self.one()
            return lambda *x: not t(*x)
        if w == '(':
            t = self.either()
            if self.next() != ')':
                raise Wrong('invalid expression; I was expecting to find a \')\' somewhere but did not see one.')
            self.at += 1
            return t
        yes = lambda f, p, n, d: True
        if w in ('-name', '-iname', '-path', '-wholename', '-ipath', '-lname', '-regex', '-iregex'):
            v = self.value(w)
            if 'regex' in w:
                rx = matcher('^(?:%s)$' % v, re.I if w[1] == 'i' else 0)
                return lambda f, p, n, d: bool(rx.search(f))
            low = w[1] == 'i'
            match = shape(v.lower() if low else v).fullmatch
            if w == '-lname':
                return lambda f, p, n, d: n.kind == 'l' and bool(match(n.text(sh)))
            if 'name' in w and 'whole' not in w:
                return lambda f, p, n, d: bool(match((lambda b: b.lower() if low else b)(f.rstrip('/').rsplit('/', 1)[-1] or f)))
            return lambda f, p, n, d: bool(match(f.lower() if low else f))
        if w == '-type':
            v = self.value(w)
            if not re.fullmatch(r'[bcdpflsD](,[bcdpflsD])*', v):
                raise Wrong('Unknown argument to -type: %s' % v[:20])
            return lambda f, p, n, d: n.kind in v
        if w == '-size':
            return self.amount(w, lambda n, unit, p: -(-n.length(sh) // unit) if n.kind != 'd' or unit == 1 else -(-4096 // unit))
        if w in ('-mtime', '-ctime', '-atime', '-mmin', '-cmin', '-amin'):
            return self.amount(w, lambda n, unit, p: int((sh.now() - n.mtime) // unit), 60 if 'min' in w else 86400)
        if w in ('-newer', '-anewer', '-cnewer', '-newermt', '-newerct'):
            v = self.value(w)
            if w[-1] == 't':
                from .system import moment
                t = moment(v, sh.now())
                if t is None:
                    raise Wrong('I cannot figure out how to interpret ‘%s’ as a date or time' % v[:60])
            else:
                node = sh.layer.get(v, sh.cwd)
                if node is None:
                    raise Wrong('‘%s’: No such file or directory' % v)
                t = node.mtime
            return lambda f, p, n, d: n.mtime > t
        if w in ('-user', '-group', '-uid', '-gid'):
            v = self.value(w)
            table, mine = names_of(sh)['g' in w[:2]], w[1] == 'u'
            key = int(v.lstrip('+-')) if v.lstrip('+-').isdigit() else next((i for i, name in table.items() if name == v), None)
            if key is None:
                raise Wrong('‘%s’ is not the name of a known %s' % (v[:40], 'user' if mine else 'group'))
            return lambda f, p, n, d: (n.uid if mine else n.gid) == key
        if w in ('-nouser', '-nogroup'):
            table = names_of(sh)[w == '-nogroup']
            return lambda f, p, n, d: (n.uid if w == '-nouser' else n.gid) not in table
        if w == '-perm':
            v = self.value(w)
            bits = mode_from(v.lstrip('-/'), 0, mask=0)
            if bits is None:
                raise Wrong('invalid mode ‘%s’' % v[:40])
            return lambda f, p, n, d: n.kind != 'l' and (n.mode & bits == bits if v[0] == '-' else bool(n.mode & bits) or not bits if v[0] == '/' else n.mode & 0o7777 == bits)
        if w in ('-readable', '-writable', '-executable'):
            bit = {'r': 4, 'w': 2, 'e': 1}[w[1]]
            return lambda f, p, n, d: sh.allowed(n, bit) and (bit != 1 or bool(n.mode & 0o111))
        if w == '-empty':
            return lambda f, p, n, d: not sh.layer.list(p) if n.kind == 'd' else n.kind == 'f' and n.length(sh) == 0
        if w in ('-links', '-inum'):
            return self.amount(w, (lambda n, unit, p: 2 if n.kind == 'd' else 1) if w == '-links' else (lambda n, unit, p: 131072 + hash_name(p)))
        if w in ('-true', '-false'):
            return lambda f, p, n, d: w == '-true'
        if w in ('-maxdepth', '-mindepth'):
            v = self.value(w)
            if not v.isdigit():
                raise Wrong("Expected a positive decimal integer argument to %s, but got ‘%s’" % (w, v[:20]))
            setattr(self, 'deep' if w == '-maxdepth' else 'least', number(v))
            return yes
        if w in ('-xdev', '-mount', '-noleaf', '-ignore_readdir_race', '-daystart', '-warn', '-nowarn', '-follow'):
            return yes
        if w in ('-depth', '-d'):
            self.first = True
            return yes
        if w == '-fstype':
            v = self.value(w)
            return lambda f, p, n, d: v == ('proc' if p.startswith('/proc') else 'sysfs' if p.startswith('/sys') else 'ext4')
        if w == '-prune':
            def prune(f, p, n, d):
                self.skip = True
                return True
            return prune
        if w == '-quit':
            def quit_(f, p, n, d):
                self.stop = True
                return True
            return quit_
        self.acts = True
        if w in ('-print', '-print0'):
            return lambda f, p, n, d: io.out(f + ('\n' if w == '-print' else '\0')) is None
        if w in ('-fprint', '-fls'):
            to = sh.path(self.value(w))
            return lambda f, p, n, d: sh.store(to, f + '\n', True) is None
        if w == '-ls':
            owner, group = names_of(sh)
            return lambda f, p, n, d: io.out('%9d %6d %s %3d %-8s %-8s %8d %s %s\n' % (131072 + hash_name(p), -(-n.length(sh) // 4096) * 4, mode_text(n), 2 if n.kind == 'd' else 1, owner.get(n.uid, n.uid), group.get(n.gid, n.gid), n.length(sh), time.strftime('%b %e  %Y' if sh.now() - n.mtime > 182 * 86400 else '%b %e %H:%M', time.gmtime(n.mtime)), f + (' -> ' + n.text(sh) if n.kind == 'l' else ''))) is None
        if w == '-printf':
            return self.printf(self.value(w))
        if w == '-delete':
            self.first = True

            def delete(f, p, n, d):
                if f == '.':
                    return True
                try:
                    if n.kind == 'd' and sh.layer.list(p):
                        raise DiskError('Directory not empty')
                    may_change(sh, p)
                    sh.layer.remove(p)
                    sh.event('delete', path=p[:200])
                    return True
                except DiskError as e:
                    io.err('find: cannot delete ‘%s’: %s\n' % (f, why(e)))
                    return False
            return delete
        if w in ('-exec', '-execdir', '-ok', '-okdir'):
            end = next((e for e in range(self.at, len(self.words)) if self.words[e] == ';' or self.words[e] == '+' and self.words[e - 1] == '{}'), None)
            if end is None:
                raise Wrong("missing argument to `%s'" % w)
            command, many = self.words[self.at:end], self.words[end] == '+'
            self.at = end + 1
            if not command:
                raise Wrong("invalid argument `;' to `%s'" % w)
            if many:
                batch = (command[:-1], [])
                self.batches.append(batch)
                return lambda f, p, n, d: batch[1].append(f) is None

            def run(f, p, n, d):
                name = './' + f.rsplit('/', 1)[-1] if 'dir' in w else f
                words = [a.replace('{}', name) for a in command]
                if sh.find(words[0]) is None:
                    io.err('find: ‘%s’: No such file or directory\n' % words[0])
                    return False
                saved, sh.funcs, builtins = sh.funcs, {}, sh.builtins
                sh.builtins = {}
                try:
                    return not sh.call(words, io)
                finally:
                    sh.funcs, sh.builtins = saved, builtins
            return run
        raise Wrong("unknown predicate `%s'" % w if w[:1] == '-' else "paths must precede expression: `%s'" % w + ("\nfind: possible unquoted pattern after predicate `%s'?" % self.words[self.at - 3] if self.at > 2 and self.words[self.at - 3] in ('-name', '-iname', '-path') else ''))

    def printf(self, form):
        sh, (owner, group) = self.sh, names_of(self.sh)
        form = unescape(form[:400])

        def show(f, p, n, d):
            def one(m):
                c, t = m[2], n.mtime
                if c == 'T':
                    return '%d.%09d0' % (t, t % 1 * 1e9) if m[3] == '@' else time.strftime('%T.0000000000' if m[3] == 'T' else '%F+%T.0000000000' if m[3] == '+' else '%' + m[3], time.gmtime(t)) if m[3] else ''
                value = {'p': f, 'f': f.rstrip('/').rsplit('/', 1)[-1] or '/', 'h': f.rpartition('/')[0] or '.' if '/' in f else '.', 's': n.length(sh), 'm': '%o' % (n.mode & 0o7777), 'M': mode_text(n), 'u': owner.get(n.uid, n.uid), 'g': group.get(n.gid, n.gid), 'U': n.uid, 'G': n.gid, 'y': n.kind,
                         'd': d, 'i': 131072 + hash_name(p), 'n': 2 if n.kind == 'd' else 1, 'l': n.text(sh) if n.kind == 'l' else '', 'P': f[len(self.start):].lstrip('/'), 'H': self.start, 'k': -(-n.length(sh) // 4096) * 4, 'b': -(-n.length(sh) // 4096) * 8, '%': '%', 'D': 64513, 'F': 'ext4',
                         't': time.strftime('%a %b %e %T.0000000000 %Y', time.gmtime(t)), 'c': time.strftime('%a %b %e %T.0000000000 %Y', time.gmtime(t)), 'a': time.strftime('%a %b %e %T.0000000000 %Y', time.gmtime(t))}.get(c, m[0])
                return ('%' + m[1] + 's') % value if m[1] else str(value)
            self.io.out(re.sub(r'%(-?\d{0,3})([a-zA-Z%])((?<=T)[@a-zA-Z+])?', one, form))
            return True
        return show

    def go(self, start):
        """Every file below "start", in the order find sees them."""
        sh, code = self.sh, 0
        top = sh.path(start, self.links or start[-1:] == '/')
        if sh.layer.raw(top) is None:
            self.io.err('find: ‘%s’: No such file or directory\n' % start)
            return 1
        self.start = start
        walk_ = [(start, top, 0, False)]
        while walk_ and not self.stop:
            f, p, d, after = walk_.pop()
            n = sh.layer.raw(p)
            if n is None:
                continue
            sh.step(.2)
            self.skip = False
            if (after or not self.first or n.kind != 'd') and d >= self.least and self.test(f, p, n, d) and not self.acts:
                self.io.out(f + '\n')
            if n.kind == 'd' and not after and d < min(self.deep, 14) and not self.skip and not (d and p.startswith('/proc/')):
                if self.first:
                    walk_.append((f, p, d, True))
                if not sh.allowed(n, 4):
                    self.io.err('find: ‘%s’: Permission denied\n' % f)
                    code = 1
                    continue
                walk_ += [(join(f, x), join(p, x), d + 1, False) for x in reversed(sh.layer.list(p))]
        return code


@program('find')
def find(sh, args, io):
    rest = args[1:]
    links = False
    while rest and rest[0] in ('-L', '-H', '-P'):
        links = rest.pop(0) != '-P' or links
    i = next((i for i, a in enumerate(rest) if a[:1] in ('-', '(', '!', ',') and len(a) > (a[:1] == '-')), len(rest))
    try:
        s = Search(sh, io, rest[i:])
    except Wrong as e:
        io.err('find: %s\n' % e)
        return 1
    s.links, code = links, 0
    for start in rest[:i] or ['.']:
        code = s.go(start) or code
    for command, names in s.batches:
        if names:
            code = 1 if sh.call(command + names, io) else code
    return code


@program('du')
def du(sh, args, io):
    flags, names = options(args, 'dBt')
    code, whole = 0, 0
    real = 'b' in flags or 'apparent-size' in flags
    limit = 0 if 's' in flags or 'summarize' in flags else number(flags.get('d', flags.get('max-depth', 99)), 99)
    unit = 1 if 'b' in flags else 1048576 if 'm' in flags or flags.get('B') == 'M' else 1024
    say = lambda n, f: io.out('%s\t%s\n' % (human(-(-n // 1024) * 1024 if not real else n) if 'h' in flags or 'human-readable' in flags else -(-n // unit), f))
    for name in names or ['.']:
        try:
            at(sh, name)
        except DiskError as e:
            io.err("du: cannot access '%s': %s\n" % (name, why(e)))
            code = 1
            continue
        sums, kinds = {}, {}
        for f, path in below(sh, name, sh.path(name, False), 0, 99, lambda x: io.err("du: cannot read directory '%s': Permission denied\n" % x)):
            n = sh.layer.raw(path)
            if n is None or path.startswith('/proc/'):
                continue
            size = n.length(sh) if real and n.kind in 'fd' else -(-n.length(sh) // 4096) * 4096 if n.kind in 'fd' else 0
            sums[f], kinds[f] = size, n.kind
            while f != name and '/' in f:
                f = posixpath.dirname(f)
                if f in sums:
                    sums[f] += size
        base = clean(name)
        for f in sorted(sums, key=lambda f: f.split('/') + ['\uffff']):
            deep = f[len(base):].strip('/')
            if (kinds[f] == 'd' or 'a' in flags or f == name) and (deep.count('/') + bool(deep)) <= limit:
                say(sums[f], f)
        whole += sums.get(name, 0)
    if 'c' in flags or 'total' in flags:
        say(whole, 'total')
    return code


# --- content ---------------------------------------------------------------------------
@program('md5sum', 'sha1sum', 'sha256sum', 'sha512sum', 'sha224sum', 'sha384sum', 'b2sum', 'cksum')
def checksum(sh, args, io):
    tool = args[0]
    kind = {'md5sum': 'md5', 'b2sum': 'blake2b', 'cksum': 'crc'}.get(tool, tool[:-3])
    flags, names = options(args)
    code = 0

    def digest(name):
        node = sh.layer.get(name, sh.cwd) if name != '-' else io.stdin.node
        if node is not None and node.sums and kind in node.sums:       # an uploaded file: its real hash
            return node.sums[kind]
        raw = (io.stdin.all() if name == '-' else sh.read(name)).encode('utf-8', 'surrogateescape')
        if kind == 'crc':
            crc, n = 0, len(raw)
            for b in raw[:200000] + bytes((n >> 8 * i & 255) for i in range((n.bit_length() + 7) // 8)):
                crc = (crc << 8 ^ CRC[crc >> 24 ^ b]) & 0xffffffff
            return '%d %d' % (~crc & 0xffffffff, n)
        return hashlib.new(kind, raw, usedforsecurity=False).hexdigest()
    if 'c' in flags or 'check' in flags:
        bad = lost = 0
        for name in names or ['-']:
            for line in (io.stdin.all() if name == '-' else sh.read(name)).splitlines()[:500]:
                m = re.fullmatch(r'([0-9a-fA-F]{32,128}) [ *](.+)', line)
                if not m:
                    io.err('%s: %s: no properly formatted %s checksum lines found\n' % (tool, name, kind.upper()))
                    return 1
                try:
                    good = digest(m[2]) == m[1].lower()
                    bad += not good
                    if 'status' not in flags and not ('quiet' in flags and good):
                        io.out('%s: %s\n' % (m[2], 'OK' if good else 'FAILED'))
                except DiskError as e:
                    io.err('%s: %s\n' % (tool, e))
                    io.out('%s: FAILED open or read\n' % m[2])
                    lost += 1
        if lost:
            io.err('%s: WARNING: %d listed file%s could not be read\n' % (tool, lost, 's' * (lost > 1)))
        if bad and 'status' not in flags:
            io.err('%s: WARNING: %d computed checksum%s did NOT match\n' % (tool, bad, 's' * (bad > 1)))
        return 1 if bad or lost else 0
    for name in names or ['-']:
        try:
            value = digest(name)
        except DiskError as e:
            io.err('%s: %s\n' % (tool, e))
            code = 1
            continue
        io.out('%s (%s) = %s\n' % (kind.upper(), name, value) if 'tag' in flags else value + (' ' + name if name != '-' else '') * (kind == 'crc') + ('  ' + name) * (kind != 'crc') + '\n')
    return code


def crc_table():
    out = []
    for i in range(256):
        c = i << 24
        for _ in range(8):
            c = (c << 1 ^ 0x04c11db7 if c & 0x80000000 else c << 1) & 0xffffffff
        out.append(c)
    return out


CRC = crc_table()


@program('base64', 'base32')
def base64(sh, args, io):
    flags, names = options(args, 'w')
    sh.status, tool = 0, args[0]
    raw = ''.join(t for _, t in inputs(sh, names, io, tool)).encode('utf-8', 'surrogateescape')
    if 'd' in flags or 'decode' in flags or 'D' in flags:
        raw = re.sub(rb'\s', b'', raw)
        letters = rb'[A-Za-z0-9+/]' if tool == 'base64' else rb'[A-Z2-7]'
        size, good = (4, 1) if tool == 'base64' else (8, 1), True
        if 'i' in flags or 'ignore-garbage' in flags:
            raw = b''.join(re.findall(letters + rb'|=', raw))
        m = re.match(rb'(?:%s+={0,6})*' % letters, raw)
        good, raw = m.end() == len(raw) and len(raw) % size[0] == 0, m[0]
        parts = [p for p in re.findall(letters + rb'+', raw)]
        out = b''
        for p in parts:
            p = p[:len(p) - (len(p) % 4 == 1)] if tool == 'base64' else p[:len(p) // 8 * 8 + {0: 0, 1: 0, 2: 2, 3: 2, 4: 4, 5: 5, 6: 5, 7: 7}[len(p) % 8]]
            out += (b64.b64decode if tool == 'base64' else b64.b32decode)(p + b'=' * (-len(p) % size[0]))
        text = out.decode('utf-8', 'surrogateescape')
        if text:
            sh.event('decode', text=text[:2000])
        io.out(text)
        if not good:
            io.err('%s: invalid input\n' % tool)
            return 1
        return sh.status
    text = (b64.b64encode if tool == 'base64' else b64.b32encode)(raw).decode()
    wide = number(flags.get('w', flags.get('wrap', 76)), 76)
    io.out(text if not wide else ''.join(text[i:i + wide] + '\n' for i in range(0, len(text), wide)))
    return sh.status


def size_of(text):
    """10, 4k, 1M, 2MB: how many bytes. None when it is wrong."""
    m = re.fullmatch(r'(\d{1,12})(c|w|b|[kKMGT](?:B|iB)?)?', text)
    if not m:
        return None
    unit = m[2] or 'c'
    return int(m[1]) * {'c': 1, 'w': 2, 'b': 512}.get(unit, (1000 if unit[1:] == 'B' else 1024) ** ('kMGT'.find(unit[0].replace('K', 'k')) + 1))


@program('dd')
def dd(sh, args, io):
    o = {}
    for a in args[1:]:
        k, eq, v = a.partition('=')
        if not eq or k not in ('if', 'of', 'bs', 'ibs', 'obs', 'cbs', 'count', 'skip', 'seek', 'conv', 'iflag', 'oflag', 'status'):
            io.err('dd: unrecognized operand ‘%s’\n' % a[:60] + TRY % 'dd')
            return 1
        o[k] = v
    nums = {k: size_of(o[k]) for k in ('bs', 'ibs', 'obs', 'count', 'skip', 'seek') if k in o}
    for k, v in nums.items():
        if v is None or v == 0 and k in ('bs', 'ibs', 'obs'):
            io.err('dd: invalid number: ‘%s’\n' % o[k][:40])
            return 1
    size, count, src = nums.get('bs', nums.get('ibs', 512)), nums.get('count'), o.get('if')
    skip, seek = nums.get('skip', 0) * size, nums.get('seek', 0) * nums.get('bs', nums.get('obs', 512))
    if src and src not in ('/dev/zero', '/dev/urandom', '/dev/random', '/dev/stdin'):
        try:
            node = at(sh, src, True)
            if node.kind == 'd':
                io.err("dd: error reading '%s': Is a directory\n0+0 records in\n0+0 records out\n0 bytes copied, 2.9e-05 s, 0.0 kB/s\n" % src)
                return 1
            text = sh.read(src)
        except DiskError as e:
            io.err("dd: failed to open '%s': %s\n" % (src, why(e)))
            return 1
        raw = text.encode('utf-8', 'surrogateescape')
        whole = node.length(sh) if node.kind == 'f' else len(raw)
    elif src in ('/dev/zero', '/dev/urandom', '/dev/random'):
        whole = size * count if count is not None else 1 << 40
        raw = (b'\0' if src == '/dev/zero' else sh.world.rng.randbytes(256)) * min(65536, whole)
        raw = raw[:min(65536, whole)]
    else:
        raw = io.stdin.all().encode('utf-8', 'surrogateescape')
        whole = len(raw)
    whole = max(0, whole - skip)
    total = min(whole, size * count) if count is not None else whole
    raw, full = raw[skip:skip + total], total >= 1 << 34
    if full:                                                     # the disk is full long before that
        total = 28153741312 if 'of' in o and o['of'] != '/dev/null' else 1 << 34
    text = raw.decode('utf-8', 'surrogateescape')
    if 'of' in o and o['of'] != '/dev/stdout':
        path = sh.path(o['of'])
        node = sh.layer.raw(path)
        try:
            if node is None or node.kind != 'c':
                may_change(sh, path) if node is None else None
                if node is not None and node.kind == 'b':
                    sh.event('write', path=path[:200], text='', size=total, op='write')
                elif seek or 'notrunc' in o.get('conv', '') and node is not None:
                    old = sh.read(o['of']).encode('utf-8', 'surrogateescape') if node is not None else b''
                    new = old[:seek].ljust(min(seek, 65536), b'\0') + raw + old[seek + len(raw):]
                    sh.store(path, new.decode('utf-8', 'surrogateescape'))
                else:
                    sh.store(path, text)
                    if total > len(raw):
                        sh.layer.change(path, size=total)
        except DiskError as e:
            io.err("dd: failed to open '%s': %s\n" % (o['of'], why(e)))
            return 1
    else:
        io.out(text)
    seconds = max(total / 9.3e8, .00002 + total / 4e8)
    sh.delay += min(30, seconds)
    records = '%d+%d records in\n%d+%d records out\n' % ((total // size, bool(total % size)) * 2)
    unit = lambda n, step, names_: next('%.*f %s' % (1 if n / step ** i < 9.95 else 0, n / step ** i, u) for i, u in enumerate(names_, 1) if n < step ** (i + 1) or u == names_[-1])
    if o.get('status') not in ('none', 'noxfer'):
        records += '%d byte%s%s copied, %.*g s, %s/s\n' % (total, '' if total == 1 else 's', '' if total < 1000 else ' (%s)' % unit(total, 1000, ('kB', 'MB', 'GB', 'TB')) if total < 1024 else ' (%s, %s)' % (unit(total, 1000, ('kB', 'MB', 'GB', 'TB')), unit(total, 1024, ('KiB', 'MiB', 'GiB', 'TiB'))), 6 if seconds > .001 else 3, seconds, unit(total / seconds, 1000, ('kB', 'MB', 'GB')))
    if full and 'of' in o and o['of'] != '/dev/null':
        io.err("dd: error writing '%s': No space left on device\n" % o['of'])
    io.err(records if o.get('status') != 'none' else '')
    return 1 if full and o.get('of', '/dev/null') != '/dev/null' else 0


@program('truncate')
def truncate(sh, args, io):
    flags, names = options(args, 'sro')
    if 's' not in flags and 'size' not in flags or not names:
        io.err('truncate: %s\n' % ('missing file operand' if names == [] and ('s' in flags or 'size' in flags) else 'you must specify either ‘--size’ or ‘--reference’') + TRY % 'truncate')
        return 1
    want = str(flags.get('s', flags.get('size')))
    size = size_of(want.lstrip('+-<>/%'))
    if size is None:
        io.err('truncate: Invalid number: ‘%s’\n' % want[:40])
        return 1
    for name in names:
        path = sh.path(name)
        node = sh.layer.raw(path)
        old = node.length(sh) if node is not None else 0
        new = old + size if want[0] == '+' else max(0, old - size) if want[0] == '-' else size
        raw = (sh.read(name) if node is not None else '').encode('utf-8', 'surrogateescape')[:new]
        may_change(sh, path) if node is None else None
        sh.store(path, raw.ljust(min(new, 65536), b'\0').decode('utf-8', 'surrogateescape'))
        if new > 65536:
            sh.layer.change(path, size=new)


@program('split')
def split(sh, args, io):
    flags, names = options([args[0]] + ['-l' + a[1:] if re.fullmatch(r'-\d+', a) else a for a in args[1:]], 'lbanC')
    text, base = io.stdin.all() if not names or names[0] == '-' else sh.read(names[0]), names[1] if len(names) > 1 else 'x'
    if 'b' in flags:
        raw, n = text.encode('utf-8', 'surrogateescape'), size_of(str(flags['b'])) or 1
        parts = [raw[i:i + n].decode('utf-8', 'surrogateescape') for i in range(0, len(raw), n)][:676]
    else:
        lines, n = text.splitlines(True), max(1, number(flags.get('l', 1000), 1000))
        parts = [''.join(lines[i:i + n]) for i in range(0, len(lines), n)][:676]
    for i, part in enumerate(parts[:200]):
        sh.store(sh.path(base + ('%02d' % i if 'd' in flags else chr(97 + i // 26) + chr(97 + i % 26))), part)


@program('mktemp')
def mktemp(sh, args, io):
    flags, names = options(args, 'pt')
    name = names[0] if names else 'tmp.XXXXXXXXXX'
    m = re.search(r'X{3,}(?=[^X/]*$)', name)
    if not m:
        io.err('mktemp: too few X\'s in template ‘%s’\n' % name[:60])
        return 1
    name = name[:m.start()] + ''.join(sh.world.rng.choice('abcdefghijkmnpqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ0123456789') for _ in m[0]) + name[m.end():] + (str(flags['suffix']) if 'suffix' in flags else '')
    folder = str(flags.get('p', flags.get('tmpdir', '')) or '')
    folder = '' if folder == 'True' else folder
    if not names or folder or 't' in flags or 'tmpdir' in flags:
        name = join(folder or sh.vars.get('TMPDIR', '/tmp'), name)
    if 'u' not in flags:
        path = sh.path(name)
        try:
            may_change(sh, path)
        except DiskError as e:
            io.err('mktemp: failed to create %s via template ‘%s’: %s\n' % ('directory' if 'd' in flags else 'file', names[0] if names else name, why(e)))
            return 1
        sh.layer.put(path, Node('d' if 'd' in flags else 'f', mode=0o700 if 'd' in flags else 0o600, mtime=sh.now(), uid=sh.uid, gid=sh.uid))
    io.out(name + '\n')


@program('basename', 'dirname')
def basename(sh, args, io):
    flags, names = options(args, 's')
    if not names:
        return missing(io, args[0], [])
    ending = flags.get('s', flags.get('suffix'))
    if args[0] == 'basename' and ending is None and 'a' not in flags:
        if len(names) > 2:
            io.err('basename: extra operand ‘%s’\n' % names[2] + TRY % 'basename')
            return 1
        ending, names = names[1] if len(names) > 1 else None, names[:1]
    for name in names:
        a = clean(name)
        out = posixpath.basename(a) or a and '/' if args[0] == 'basename' else posixpath.dirname(a) or '.'
        if args[0] == 'basename' and ending and out.endswith(str(ending)) and out != ending:
            out = out[:-len(str(ending))]
        io.out((out or '') + '\n')


@program('readlink', 'realpath')
def readlink(sh, args, io):
    flags, names = options(args)
    tool, code = args[0], 0
    if not names:
        return missing(io, tool, [])
    for name in names:
        if tool == 'readlink' and not {'f', 'e', 'm', 'canonicalize'} & set(flags):
            node = sh.layer.get(name, sh.cwd, False)
            if node is None or node.kind != 'l':
                code = 1
                continue
            io.out(node.text(sh) + ('' if 'n' in flags else '\n'))
            continue
        path = sh.path(name)
        lost = sh.layer.raw(path) is None if 'e' in flags else sh.layer.raw(posixpath.dirname(path)) is None and 'm' not in flags
        if lost:
            io.err('realpath: %s: No such file or directory\n' % name if tool == 'realpath' else '')
            code = 1
            continue
        io.out(path + '\n')
    return code


@program('diff', 'cmp')
def diff(sh, args, io):
    import difflib
    flags, names = options(args, 'UCLI')
    tool, screen = args[0], sh.normal
    if len(names) < 2:
        io.err("%s: missing operand after '%s'\n%s: Try '%s --help' for more information.\n" % (tool, names[0] if names else tool, tool, tool))
        return 2
    one, two = names[:2]
    nodes = []
    for n in (one, two):
        try:
            nodes.append(at(sh, n, True) if n != '-' else Node())
        except DiskError as e:
            io.err('%s: %s: %s\n' % (tool, n, why(e)))
            return 2
    if [n.kind for n in nodes].count('d') == 1 and tool == 'diff':
        k = [n.kind for n in nodes].index('d')
        full = join(names[k], posixpath.basename(names[1 - k]))
        one, two = (full, two) if k == 0 else (one, full)
    elif all(n.kind == 'd' for n in nodes) and tool == 'diff':
        pools, code = [set(sh.layer.list(sh.path(n))) for n in (one, two)], 0
        for name in sorted(pools[0] | pools[1])[:200]:
            if name in pools[0] and name in pools[1]:
                kinds = [sh.layer.get(join(n, name), sh.cwd).kind for n in (one, two)]
                if kinds == ['d', 'd']:
                    io.out('Common subdirectories: %s and %s\n' % (join(one, name), join(two, name)) if 'r' not in flags else '')
                    code = diff(sh, [tool] + args[1:-2] + [join(one, name), join(two, name)], io) or code if 'r' in flags and sh.step() is None else code
                elif sh.read(join(one, name)) != sh.read(join(two, name)):
                    code = 1
                    if 'q' not in flags:
                        io.out('diff %s\n' % ' '.join([a for a in args[1:] if a[:1] == '-'] + [join(one, name), join(two, name)]))
                    diff(sh, [tool] + [a for a in args[1:] if a[:1] == '-'] + [join(one, name), join(two, name)], io)
            else:
                io.out('Only in %s: %s\n' % (one if name in pools[0] else two, name))
                code = 1
        return code
    texts = [io.stdin.all() if n == '-' else sh.read(n) for n in (one, two)]
    if texts[0] == texts[1]:
        if 's' in flags and tool == 'diff':
            io.out('Files %s and %s are identical\n' % (one, two))
        return 0
    if tool == 'cmp':
        a, b = (t.encode('utf-8', 'surrogateescape') for t in texts)
        spot = next((k for k, (x, y) in enumerate(zip(a, b)) if x != y), None)
        if 's' in flags:
            return 1
        if spot is None:
            short, small = (one, a) if len(a) < len(b) else (two, b)
            io.err('cmp: EOF on %s%s\n' % (short, ' after byte %d, %sline %d' % (len(small), '' if small.endswith(b'\n') else 'in ', small.count(b'\n') + (not small.endswith(b'\n'))) if small else ' which is empty'))
        else:
            io.out('%s %s differ: byte %d, line %d\n' % (one, two, spot + 1, a.count(b'\n', 0, spot) + 1))
        return 1
    if 'q' in flags or 'brief' in flags or any('\0' in t[:2000] for t in texts):
        io.out('%s %s and %s differ\n' % ('Files' if 'q' in flags or 'brief' in flags else 'Binary files', one, two))
        return 1
    a, b = (t[:40000].splitlines(True)[:600] for t in texts)
    look = [l.lower() if 'i' in flags else l for l in a], [l.lower() if 'i' in flags else l for l in b]
    if 'w' in flags or 'b' in flags:
        look = tuple([re.sub(r'\s+', '' if 'w' in flags else ' ', l) for l in x] for x in look)
        if look[0] == look[1]:
            return 0
    fix = lambda l: l if l.endswith('\n') else l + '\n\\ No newline at end of file\n'
    red = flags.get('color') == 'always' or flags.get('color') in ('auto', True) and sh.tty and io.o is screen
    paint = lambda t, c: '\x1b[%sm%s\x1b[0m\n' % (c, t.rstrip('\n')) if red else t
    if 'u' in flags or 'U' in flags or 'unified' in flags:
        stamp = [time.strftime('\t%F %T.000000000 +0000', time.gmtime((sh.layer.get(n, sh.cwd) or Node()).mtime)) for n in (one, two)]
        lines = list(difflib.unified_diff(look[0], look[1], one, two, *[s[1:] for s in stamp], n=number(flags.get('U', 3), 3)))
        io.out(''.join(paint(fix(l), {'-': '31', '+': '32', '@': '36'}.get(l[:1], '0') if l[:3] not in ('---', '+++') else '1') if l[:1] != ' ' else fix(l) for l in lines))
        return 1
    for op, i1, i2, j1, j2 in difflib.SequenceMatcher(None, *look, autojunk=False).get_opcodes():
        if op != 'equal':
            span = lambda x, y: str(x + 1) if y - x < 2 else '%d,%d' % (x + 1, y)
            io.out(paint('%s%s%s\n' % (span(i1, i2) if op != 'insert' else i1, op[0].replace('r', 'c').replace('i', 'a'), span(j1, j2) if op != 'delete' else j1), '36') + ''.join(paint('< ' + fix(l), '31') for l in a[i1:i2]) + ('---\n' if op == 'replace' else '') + ''.join(paint('> ' + fix(l), '32') for l in b[j1:j2]))
    return 1
