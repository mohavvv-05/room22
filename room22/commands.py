"""The fake commands: the shell's own words, text tools and files.

Each one is a small Python function that prints what a real Linux would
print. system.py, network.py, packages.py, database.py, containers.py and
languages.py hold the others. To add one, write a function with @program:

    @program('hello')
    def hello(sh, args, io):
        io.out('hi\\n')

args[0] is the name, io.stdin is what comes from the pipe, and the return
value is the exit code (nothing means 0). on='debian' or on='web' says where
it exists; on='nowhere' means a visitor must install it first. When somebody
tries a command that is missing, the log gets an "unknown" event, so we know
what to write next.
"""
import base64 as b64
import functools
import hashlib
import posixpath
import re

from .disk import join
from .node import DiskError, Node
from .parse import unescape
from .patterns import matcher

COMMANDS, PATHS, BUILTINS, ONLY = {}, [], {}, {}
# A container has very little inside.
IN_BOX = set('sh bash ls cat cp mv rm mkdir rmdir touch chmod chown ln echo printf pwd id whoami uname hostname env date df du ps kill grep egrep fgrep sed awk cut sort uniq tr head tail wc tee find xargs sleep test true false '
             'mount umount dd stat readlink realpath basename dirname mktemp md5sum sha256sum base64 seq yes tar gzip gunzip which apt apt-get dpkg passwd su login free uptime nproc arch python3 perl more timeout nohup nice tac nl od clear reset getent'.split())


def program(*names, at='/usr/bin', on=''):
    def keep(func):
        for name in names:
            COMMANDS[name] = func
            PATHS.append((name, at + '/' + name))
            if on:
                ONLY[name] = set(on.split())
        return func
    return keep


def missing_on(world):
    """The commands this machine does not have."""
    kinds = {world.system.family, world.system.id, world.role}
    return {n for n, _ in PATHS if world.box and n not in IN_BOX or n in ONLY and not ONLY[n] & kinds}


def table(rows, right=(), least=None, gap=2):
    """Lines with straight columns. The last column is never filled up."""
    if not rows:
        return ''
    least = least or {}
    wide = [max([least.get(i, 0)] + [len(str(r[i])) for r in rows if i < len(r)]) for i in range(max(map(len, rows)))]
    return ''.join((' ' * gap).join(str(c) if i == len(r) - 1 and i not in right else str(c).rjust(wide[i]) if i in right else str(c).ljust(wide[i]) for i, c in enumerate(r)).rstrip() + '\n' for r in rows)


def builtin(*names):
    def keep(func):
        for name in names:
            BUILTINS[name] = func
        return func
    return keep


def options(args, with_value=''):
    """Split ['-n', '3', 'file'] into ({'n': '3'}, ['file'])."""
    flags, rest, i = {}, [], 1
    while i < len(args):
        a = args[i]
        i += 1
        if a == '--':
            rest += args[i:]
            break
        if a.startswith('--'):
            k, _, v = a[2:].partition('=')
            flags[k] = v or True
        elif len(a) > 1 and a[0] == '-':
            for j, c in enumerate(a[1:], 2):
                if c in with_value:
                    value = a[j:]
                    if not value and i < len(args):
                        value = args[i]
                        i += 1
                    flags[c] = value
                    break
                flags[c] = True
        else:
            rest.append(a)
    return flags, rest


CANNOT = {'head': "head: cannot open '%s' for reading: %s\n", 'tail': "tail: cannot open '%s' for reading: %s\n", 'tac': "tac: failed to open '%s' for reading: %s\n", 'sort': 'sort: cannot read: %s: %s\n', 'sed': "sed: can't read %s: %s\n"}


def inputs(sh, names, io, label):
    """The text of each file, or of the pipe when there is no file."""
    if not names:
        yield '', io.stdin.all()
    for name in names:
        try:
            yield name, io.stdin.all() if name == '-' else sh.read(name)
        except DiskError as e:
            io.err(CANNOT[label] % tuple(str(e).rsplit(': ', 1)) if label in CANNOT else '%s: %s\n' % (label, e))
            sh.status = 1


def number(text, default=0):
    m = re.match(r'[+-]?\d{1,9}', str(text))
    return int(m.group()) if m else default


def human(n):
    for unit in ('', 'K', 'M', 'G', 'T'):
        if n < 1024 or unit == 'T':
            return ('%d%s' % (n, unit)) if n >= 10 or not unit else '%.1f%s' % (n, unit)
        n /= 1024


# ======================= inside the shell itself ==========================

@builtin('cd')
def cd(sh, args, io):
    dash = sh.name == 'sh' and sh.world.system.family == 'debian'
    args, real = args[:], False
    while len(args) > 1 and args[1][:1] == '-' and args[1] != '-':
        word = args.pop(1)
        if word == '--':
            break
        bad = re.sub(r'[LP]' if dash else r'[LPe@]', '', word[1:])
        if bad:
            io.err('%s: cd: %s\n' % (sh.prefix(), 'Illegal option -' + bad[0] if dash else '-%s: invalid option\ncd: usage: cd [-L|[-P [-e]] [-@]] [dir]' % bad[0]))
            return 2
        real = 'P' in word
    args = args[:2] if dash else args                        # dash does not mind more words, bash does
    name = args[1] if len(args) > 1 else sh.home
    name = sh.vars.get('OLDPWD', sh.cwd) if name == '-' else name
    path = sh.layer.resolve(name, sh.cwd) if real and name else sh.path(name)
    node = sh.layer.raw(path)
    if len(args) > 2:
        io.err('%s: cd: too many arguments\n' % sh.prefix())
        return 1
    if node is None or node.kind != 'd' or not sh.allowed(node, 1) or not sh.reach(path):
        if dash:
            io.err("%s: cd: can't cd to %s\n" % (sh.prefix(), name))
            return 2
        why = 'Permission denied' if not sh.reach(path) else 'No such file or directory' if node is None else 'Not a directory' if node.kind != 'd' else 'Permission denied'
        io.err('%s: cd: %s: %s\n' % (sh.prefix(), name, why))
        return 1
    if name == sh.vars.get('OLDPWD') and args[1:2] == ['-']:
        io.out(path + '\n')
    sh.vars['OLDPWD'], sh.cwd, sh.vars['PWD'] = sh.cwd, path, path


@builtin('pwd')
def pwd(sh, args, io):
    io.out(sh.cwd + '\n')


@builtin('echo')
@program('echo')
def echo(sh, args, io):
    args, end, codes = args[1:], '\n', False
    if sh.name == 'sh' and sh.world.system.family == 'debian':       # there "sh" is dash: only -n, and \\n always works
        end, args, codes = ('', args[1:], True) if args[:1] == ['-n'] else ('\n', args, True)
    while not codes and args and re.fullmatch(r'-[neE]+', args[0]) or codes and end and args and re.fullmatch(r'-[neE]+', args[0]) and sh.name != 'sh':
        end = '' if 'n' in args[0] else end
        codes = 'e' in args[0] or codes
        args = args[1:]
    text = ' '.join(args)
    if codes:
        cut = re.match(r'((?:[^\\]|\\[^c])*)\\c', text, re.S)
        text, end = unescape(cut[1] if cut else text, True), '' if cut else end
    io.out(text + end)


@builtin('printf')
@program('printf')
def printf(sh, args, io):
    if len(args) < 2:
        io.err('bash: printf: usage: printf [-v var] format [arguments]\n')
        return 2
    args, into = (args[:1] + args[3:], args[2]) if args[1] == '-v' and len(args) > 3 else (args, None)
    form, values, first, out, sh.status = unescape(args[1]), args[2:], True, [], 0

    def one(m):
        if m[4] == '%':
            return '%'
        star = lambda t: str(number(values.pop(0)) if values else 0) if t == '*' else t
        flags, width, places = m[1], star(m[2])[:4], star(m[3])[:3] if m[3] is not None else None
        v = values.pop(0) if values else ''
        size = flags + width + ('.' + places if places is not None else '')
        if m[4] == 'q':
            return re.sub(r'([^\w@%+=:,./-])', r'\\\1', v) or "''"
        if m[4] in 'sbc':
            return ('%' + size.replace('0', '', 1) + 's' if flags[:1] == '0' else '%' + size + 's') % (unescape(v) if m[4] == 'b' else v[:1] if m[4] == 'c' else v)
        try:
            n = ord(v[1]) if v[:1] in ('"', "'") and len(v) > 1 else 0 if not v else float(v[:40]) if m[4] in 'eEfFgG' else int(v[:20], 16 if v[:2].lower() == '0x' else 8 if re.fullmatch('0[0-7]+', v) else 10)
        except ValueError:
            io.err('%s: printf: %s: invalid number\n' % (sh.prefix(), v[:80]))
            n, sh.status = number(v), 1
        return ('%' + size + ('d' if m[4] in 'iu' else m[4])) % (n % (1 << 64) if m[4] in 'xXou' and n < 0 else n)
    while first or values:
        before = len(values)
        out.append(re.sub(r'%([-+ 0#]{0,3})(\*|\d*)(?:\.(\*|\d*))?([sdixXoubcqeEfFgG%])', one, form))
        first = False
        if len(values) == before or len(out) > 5000:
            break
    if into:
        sh.vars[into] = ''.join(out)
    else:
        io.out(''.join(out))
    return sh.status


# =============================== files ====================================

def mode_text(n):
    """-rwxr-xr-x"""
    return letters(n.kind, n.mode)


@functools.lru_cache(300)
def letters(kind, mode):
    s = kind if kind in 'dlcbsp' else '-'
    for shift in (6, 3, 0):
        s += ''.join(c if mode >> shift & b else '-' for c, b in (('r', 4), ('w', 2), ('x', 1)))
    if mode & 0o4000:
        s = s[:3] + ('s' if mode & 0o100 else 'S') + s[4:]
    if mode & 0o2000:
        s = s[:6] + ('s' if mode & 0o10 else 'S') + s[7:]
    return s[:-1] + ('t' if mode & 1 else 'T') if mode & 0o1000 else s


def names_of(sh):
    """({uid: user}, {gid: group}) from the files, so new users have a name too."""
    out = []
    for path in ('/etc/passwd', '/etc/group'):
        node = sh.layer.raw(path)
        text = node.data if node is not None and isinstance(node.data, str) else ''
        out.append({int(p[2]): p[0] for p in (l.split(':') for l in text.splitlines()) if len(p) > 2 and p[2].isdigit()})
    return out


def painted(name, n, sh, path):
    """The colours of "ls --color"."""
    if n.kind == 'l':
        try:
            code = '01;36' if sh.layer.get(path, '/') is not None else '40;31;01'
        except DiskError:
            code = '40;31;01'
    elif n.kind == 'd':
        code = '30;42' if n.mode & 0o1002 == 0o1002 else '34;42' if n.mode & 2 else '01;34'
    elif n.kind in 'cbs':
        code = '01;35' if n.kind == 's' else '40;33;01'
    else:
        code = '37;41' if n.mode & 0o4000 else '01;32' if n.mode & 0o111 else '01;31' if re.search(r'\.(tar|t?gz|zip|bz2|xz|deb|rpm|7z)$', name) else '01;35' if re.search(r'\.(jpe?g|png|gif)$', name) else ''
    return '\x1b[0m\x1b[%sm%s\x1b[0m' % (code, name) if code else name


@program('nano', 'pico', 'rnano', 'vi', 'vim', 'view', 'editor', on='debian redhat')
def edit(sh, args, io):
    from .apps import nano, vi
    names = [a for a in args[1:] if a[:1] not in '-+']
    if not sh.live(io):
        io.err('Error opening terminal: unknown.\n' if 'nano' in args[0] else 'Vim: Warning: Output is not to a terminal\n')
        return 1
    name = names[0] if names else ''
    sh.app = (nano if args[0] in ('nano', 'pico', 'rnano') or args[0] == 'editor' and sh.world.system.name == 'Ubuntu' else vi)(sh, name)


@program('man', 'info', on='debian redhat')
def man(sh, args, io):
    names = [a for a in args[1:] if a[:1] != '-' and not a.isdigit()]
    if not names:
        io.err('What manual page do you want?\nFor example, try \'man man\'.\n')
        return 1
    name = names[-1][:60]
    if not sh.find(name) and name not in sh.builtins:
        io.err('No manual entry for %s\n' % name)
        return 16
    title = '%s(1)' % name.upper()
    text = '%s%s%s\n\nNAME\n       %s - part of the system\n\nSYNOPSIS\n       %s [OPTION]... [FILE]...\n\nDESCRIPTION\n       The full documentation is kept in the package %s-doc, which is not installed.\n\n       -h, --help\n              display this help and exit\n\n       --version\n              output version information and exit\n\nSEE ALSO\n       Full documentation: /usr/share/doc/%s\n' % (
        title, 'User Commands'.center(80 - 2 * len(title)), title, name, name, name, name)
    if sh.live(io):
        from .apps import pager
        sh.app = pager(sh, text, name='Manual page %s(1)' % name, short_ok=False)
        return 0
    io.out(text)


@program('cat', 'zcat', 'less', 'more')
def cat(sh, args, io):
    flags, names = options(args)
    if args[0] == 'zcat':
        return COMMANDS['gzip'](sh, ['gzip', '-dc'] + names, io)
    for a in flags:
        if args[0] == 'cat' and a not in ('n', 'A', 'b', 'e', 'E', 's', 't', 'T', 'u', 'v') and len(a) == 1:
            io.err("cat: invalid option -- '%s'\nTry 'cat --help' for more information.\n" % a)
            return 1
    sh.status, n = 0, 0
    if not names and io.stdin.keys:
        if sh.tty and sh.direct:
            from .apps import cat as talk
            to = io.o if io.o is not sh.normal else None
            sh.app = talk(sh, None if to is None else lambda text: (to.write(text), to.close() if hasattr(to, 'close') else None))
        return 0
    if args[0] in ('less', 'more') and sh.live(io):
        from .apps import pager
        text = ''.join(t for _, t in inputs(sh, names, io, args[0]))
        if text:
            sh.app = pager(sh, text, name=names[0] if names else '', short_ok=args[0] == 'more')
        return sh.status
    for name, text in inputs(sh, names, io, args[0]):
        if flags and args[0] == 'cat':
            if 's' in flags:
                text = re.sub(r'\n{3,}', '\n\n', text)
            if {'A', 'v', 'e', 't'} & set(flags):
                text = re.sub(r'[\x00-\x08\x0b-\x1f\x7f]', lambda m: '^' + chr(ord(m[0]) ^ 64), text)
            if {'A', 'T', 't'} & set(flags):
                text = text.replace('\t', '^I')
            for line in text.splitlines(True):
                show = 'b' in flags and line != '\n' or 'n' in flags and 'b' not in flags
                n += show
                io.out(('%6d\t' % n if show else '') + (line.replace('\n', '$\n') if {'A', 'E', 'e'} & set(flags) else line))
        else:
            io.out(text)
    return sh.status


def walk(sh, name, limit=99, err=None):
    """Every name below a folder, as the visitor would write it."""
    return (shown for shown, _ in below(sh, name, sh.path(name), 0, limit, err))


def below(sh, name, path, depth, limit, err=None):
    """(name as shown, real path). Only the start can be behind a link, so
    nothing below it has to be searched again from the root."""
    yield name, path
    node = sh.layer.raw(path)
    if node is not None and node.kind == 'd' and depth < min(10, limit) and not (path.startswith('/proc/') and depth):
        if not sh.allowed(node, 4):
            if err:
                err(name)
            return
        for x in sh.layer.list(path):
            sh.step(.2)
            yield from below(sh, join(name, x), join(path, x), depth + 1, limit, err)


@program('which', 'whereis')
def which(sh, args, io):
    code = 0
    for a in [a for a in args[1:] if a[:1] != '-']:
        path = sh.find(a)
        if args[0] == 'whereis':
            io.out('%s:%s\n' % (a, ' ' + path if path else ''))
        elif path:
            io.out(path + '\n')
        elif args[0] == 'command' and a in sh.builtins:
            io.out(a + '\n')
        else:
            code = 1
    return code


@program('locate')
def locate(sh, args, io):
    rest = options(args)[1]
    hits = [p for p in sh.world.disk.nodes if rest and rest[0] in p and sh.layer.raw(p) is not None][:300] if sh.uid == 0 else []
    io.out(''.join(p + '\n' for p in hits))
    return 0 if hits else 1


@program('chattr', 'sync', 'renice', 'ionice', 'ldconfig', 'stty', 'mesg', 'tput', 'logger', 'wall', 'write', 'chsh', 'update-rc.d', 'chkconfig', 'cpulimit')
def silent(sh, args, io):
    if args[0] == 'chattr' and any('i' in a for a in args[1:2]):
        sh.event('hide' if args[1:2] == ['+i'] else 'file', **({'how': ' '.join(args)[:120]} if args[1:2] == ['+i'] else {'op': 'chattr', 'path': ' '.join(args[1:])[:200]}))
    if args[0] == 'tput' and len(args) > 1:
        paint = {'cols': '%d\n' % (sh.width or 80), 'lines': '%d\n' % (getattr(sh, 'height', 24) or 24), 'colors': '256\n', 'bold': '\x1b[1m', 'sgr0': '\x1b(B\x1b[m', 'clear': '\x1b[H\x1b[2J\x1b[3J', 'smul': '\x1b[4m', 'rmul': '\x1b[24m', 'rev': '\x1b[7m', 'civis': '\x1b[?25l', 'cnorm': '\x1b[?12l\x1b[?25h', 'el': '\x1b[K'}
        if args[1] in ('setaf', 'setab') and len(args) > 2:
            io.out('\x1b[%d%dm' % (3 if args[1] == 'setaf' else 4, number(args[2]) % 8))
        elif args[1] in paint:
            io.out(paint[args[1]])
        else:
            io.err("tput: unknown terminfo capability '%s'\n" % args[1][:40])
            return 4
    if args[0] == 'stty' and args[1:] == ['size']:
        io.out('%d %d\n' % (getattr(sh, 'height', 24) or 24, sh.width or 80))
    return 0


@program('clear', 'reset')
def clear(sh, args, io):
    io.out('\x1b[H\x1b[2J\x1b[3J' if args[0] == 'clear' else '\x1bc')


@program('lsattr')
def lsattr(sh, args, io):
    for name in options(args)[1] or ['.']:
        n = sh.layer.get(name, sh.cwd)
        path = sh.path(name)
        for f in [join(name, x) for x in sh.layer.list(path)] if n and n.kind == 'd' else [name]:
            io.out('--------------e----- %s\n' % f)


@program('strings')
def strings(sh, args, io):
    for _, text in inputs(sh, options(args, 'n')[1], io, 'strings'):
        io.out(''.join(s + '\n' for s in re.findall(r'[\x20-\x7e]{4,}', text)))


@program('openssl')
def openssl(sh, args, io):
    words = args[1:]
    if words[:1] == ['version']:
        io.out(sh.world.system.openssl + '\n')
    elif words[:1] == ['rand'] and words[-1].isdigit():
        raw = sh.world.rng.randbytes(min(int(words[-1]), 4096))
        io.out(raw.hex() + '\n' if '-hex' in words else b64.b64encode(raw).decode() + '\n')
    elif words[:1] == ['passwd']:
        io.out('$%s$%s$%s\n' % ('6' if '-6' in words else '1', sh.world.hexes('salt', 8), b64.b64encode(hashlib.sha256(words[-1].encode('utf-8', 'surrogateescape')).digest() * 2, b'./').decode()[:86 if '-6' in words else 22]))
    elif words[:1] == ['s_client']:
        sh.event('outward', tool='openssl', target=' '.join(words)[:200])
        sh.delay += 5
        io.err('connect:errno=110\n')
        return 1
    elif words[:1] == ['enc'] and '-d' in words and '-base64' in words:
        return COMMANDS['base64'](sh, ['base64', '-d'], io)


@program('ssh-keygen')
def ssh_keygen(sh, args, io):
    flags, rest = options(args, 'tbfNCP')
    if 'l' in flags or 'y' in flags:
        return 1
    kind = str(flags.get('t', 'rsa'))
    path = sh.path(str(flags.get('f', '~/.ssh/id_' + kind)))
    if sh.layer.raw(posixpath.dirname(path)) is None:
        sh.layer.put(posixpath.dirname(path), Node('d', mode=0o700, uid=sh.uid, gid=sh.uid, mtime=sh.now()))
    note = '%s@%s' % (sh.user, sh.world.host)
    label = 'made:%s:%s' % (sh.ip, path)
    sh.layer.write(path, sh.world.co.private_key(label, note), False, sh.uid)
    sh.layer.change(path, mode=0o600)
    sh.layer.write(path + '.pub', sh.world.co.public_key(label, note) + '\n', False, sh.uid)
    io.out('Generating public/private %s key pair.\nYour identification has been saved in %s\nYour public key has been saved in %s.pub\nThe key fingerprint is:\nSHA256:%s %s\n' % (kind, path, path, hash_text(label), note))


@program('watch')
def watch(sh, args, io):
    flags, rest = options(args[:1] + args[1:], 'n') if '-n' in args[:3] or args[1:2] and args[1][:1] == '-' else ({}, args[1:])
    if rest and sh.live(io):
        from .apps import watch as live
        sh.app = live(sh, rest, float(number(flags.get('n', 2), 2) or 2))
        return 0
    return sh.call(rest, io) if rest else 1


@program('jq', on='nowhere')
def jq(sh, args, io):
    import json
    try:
        io.out(json.dumps(json.loads(io.stdin.all()), indent=2) + '\n')
    except (ValueError, RecursionError):
        io.err('parse error: Invalid numeric literal at line 1, column 5\n')
        return 2


@program('yes')
def yes(sh, args, io):
    line = (' '.join(args[1:])[:200] or 'y') + '\n'
    if sh.live(io):
        from .apps import yes as go_on
        sh.app = go_on(line)
        return 0
    io.out(line * 1000)


@program('sleep', 'usleep')
def sleep(sh, args, io):
    m = re.fullmatch(r'(\d{0,7}(?:\.\d{1,3})?)([smhd]?)', args[1]) if len(args) > 1 else None
    if not m or not m[1]:
        io.err(('sleep: missing operand\n' if len(args) < 2 else 'sleep: invalid time interval ‘%s’\n' % args[1][:40]) + "Try 'sleep --help' for more information.\n")
        return 1
    long = float(m[1]) * {'m': 60, 'h': 3600, 'd': 86400}.get(m[2], 1) / (1 if args[0] == 'sleep' else 1e6)
    if sh.lonely and sh.delay + long > sh.lonely[0]:
        raise sh.stays()
    sh.delay += min(long, 3600)


# ========================= users and passwords ============================

@program('passwd')
def passwd(sh, args, io):
    user = next((a for a in args[1:] if a[:1] != '-'), sh.user)
    if user not in sh.world.users:
        io.err("passwd: user '%s' does not exist\n" % user[:40])
        return 1
    if user != sh.user and sh.uid:
        io.err('passwd: You may not view or modify password information for %s.\n' % user)
        return 1
    if sh.live(io) and io.stdin.keys and not any(a[:1] == '-' for a in args[1:]):
        from .apps import passwd as ask
        sh.app = ask(sh, user)
        return 0
    new = [l.strip() for l in io.stdin.all().splitlines()]
    if new:
        sh.event('password', user=user[:40], new=new[-1][:60])
        io.err('New password: Retype new password: passwd: password updated successfully\n')


@program('chpasswd', at='/usr/sbin')
def chpasswd(sh, args, io):
    for line in io.stdin.all().splitlines()[:20]:
        user, _, new = line.partition(':')
        sh.event('password', user=user[:40], new=new[:60])


@program('useradd', 'adduser', 'userdel', 'deluser', 'usermod', 'groupadd', 'gpasswd', at='/usr/sbin')
def useradd(sh, args, io):
    flags, names = options(args, 'dgGscuMpkea')
    if sh.uid:
        io.err('%s: Permission denied.\n%s: cannot lock /etc/passwd; try again later.\n' % (args[0], args[0]))
        return 1
    if not names:
        return 2
    name, node = names[-1][:32], sh.layer.get('/etc/passwd')
    if args[0] in ('useradd', 'adduser') and node is not None:
        text = node.text(sh)
        if re.search('^%s:' % re.escape(name), text, re.M):
            io.err("%s: user '%s' already exists\n" % (args[0], name))
            return 9
        sh.event('user', name=name)
        uid = 1 + max((int(l.split(':')[2]) for l in text.splitlines() if l.count(':') > 5 and l.split(':')[2].isdigit() and 999 < int(l.split(':')[2]) < 60000), default=1000)
        home, shell = str(flags.get('d', '/home/' + name)), str(flags.get('s', '/bin/bash' if args[0] == 'adduser' or sh.world.system.family == 'redhat' else '/bin/sh'))
        sh.layer.write('/etc/passwd', '%s:x:%s:%d::%s:%s\n' % (name, flags.get('u', uid), uid, home, shell), True)
        sh.layer.write('/etc/group', '%s:x:%d:\n' % (name, uid), True)
        if ('m' in flags or args[0] == 'adduser') and sh.layer.raw(home) is None and sh.layer.raw('/home') is not None:
            sh.layer.put(home, Node('d', uid=uid, gid=uid, mtime=sh.now()))
        if args[0] == 'adduser':
            io.out('Adding user `%s\' ...\nAdding new group `%s\' (%d) ...\nAdding new user `%s\' (%d) with group `%s\' ...\nCreating home directory `%s\' ...\nCopying files from `/etc/skel\' ...\n' % (name, name, uid, name, uid, name, home))
            if sh.live(io) and 'disabled-password' not in flags:
                from .apps import passwd as ask
                sh.app = ask(sh, name)
    elif args[0] in ('userdel', 'deluser') and node is not None:
        sh.event('user', name='-' + name)
        sh.layer.write('/etc/passwd', re.sub('^%s:.*\n' % re.escape(name), '', node.text(sh), flags=re.M))


@program('sudo', on='debian redhat')
def sudo(sh, args, io):
    words, user, login, listing = args[1:], 'root', False, False
    while words and words[0][:1] == '-':
        a = words.pop(0)
        if a in ('-u', '-g', '-p', '-C') and words:
            user = words.pop(0) if a == '-u' else (words.pop(0), user)[1]
        login = login or a in ('-i', '-s', '--login', '-iu')
        listing = listing or a in ('-l', '-ll')
        if a in ('-V', '--version'):
            io.out('Sudo version %s\nSudoers policy plugin version %s\n' % (sh.world.system.sudo, sh.world.system.sudo))
            return 0
    if not words and not login and not listing:
        if '-v' in args or '-k' in args or '-n' in args:
            return 0
        io.err('usage: sudo -h | -K | -k | -V\nusage: sudo -v [-AknS] [-g group] [-h host] [-p prompt] [-u user]\nusage: sudo -l [-AknS] [-g group] [-h host] [-p prompt] [-U user] [-u user] [command]\nusage: sudo [-AbEHknPS] [-r role] [-t type] [-C num] [-g group] [-h host] [-p prompt] [-T timeout] [-u user] [VAR=value] [-i|-s] [<command>]\n')
        return 1
    if user not in sh.world.users:
        io.err('sudo: unknown user: %s\nsudo: unable to initialize policy plugin\n' % user[:40])
        return 1

    def work():
        if listing:
            io.out('Matching Defaults entries for %s on %s:\n    env_reset, mail_badpass, secure_path=/usr/local/sbin\\:/usr/local/bin\\:/usr/sbin\\:/usr/bin\\:/sbin\\:/bin\n\nUser %s may run the following commands on %s:\n    (ALL : ALL) %sALL\n' % (sh.user, sh.world.host, sh.user, sh.world.host, 'NOPASSWD: ' if free(sh) else ''))
            return 0
        while words and '=' in words[0]:
            k, _, v = words.pop(0).partition('=')
            sh.vars[k] = v
        if login or not words:
            return shell_in(sh, words, user, login, io)
        sh.layer.sudo.append((sh.now(), '%8s : TTY=%s ; PWD=%s ; USER=%s ; COMMAND=%s' % (sh.user, 'pts/0' if sh.tty else 'unknown', sh.cwd, user, ' '.join(words)[:200])))
        saved = sh.user, dict(sh.vars), sh.uid, sh.home, sh.gids
        sh.become(user)
        try:
            return sh.call(words, io)
        finally:
            sh.user, sh.vars, sh.uid, sh.home, sh.gids = saved
    direct = sh.live(io) or sh.tty and sh.direct
    if sh.uid and direct and not free(sh) and not getattr(sh, 'trusted', False):
        from .apps import quiet_run, sudo as ask, Sub

        def then():
            text = ' '.join(quote(w) for w in args)
            if listing or not (login or not words or words[0] in ('su', 'bash', 'sh')):
                yield quiet_run(sh, text)
                return 0
            shell_in(sh, words[1:] if words and words[0] == 'su' else [], user, login, io)
            new, sh.next = sh.next, None
            return (yield Sub(new))
        known = sh.guest.passwords if sh.guest else {}
        sh.app = ask(sh, lambda word: known.get((sh.world.role, sh.user)) == word or sh.world.co.password_opens(sh.world.role, sh.user, word, sh.ip), then)
        return 0
    return work()


def free(sh):
    """No password needed: the first user of a cloud image, and deploy on two machines."""
    return sh.uid == 0 or not sh.tty or sh.user == sh.world.system.first_user or (sh.world.role, sh.user) in (('web', 'deploy'), ('build', 'deploy'))


def quote(word):
    return word if re.fullmatch(r'[\w./:=@%+,-]+', word) else "'" + word.replace("'", "'\\''") + "'"


def shell_in(sh, words, user, login, io):
    """Become somebody else until "exit"."""
    from .apps import inner
    if not sh.tty and io.stdin.text and not io.stdin.keys:
        saved = sh.user, dict(sh.vars), sh.uid, sh.home, sh.gids
        sh.become(user)
        try:
            return sh.script(io.stdin.all(), ['bash'], io)
        finally:
            sh.user, sh.vars, sh.uid, sh.home, sh.gids = saved
    if not sh.tty and sh.level:
        return 0
    sh.next = inner(sh, 'bash', user, login)
    return 0


@program('su')
def su(sh, args, io):
    flags, rest = options(args, 'cs')
    login = 'l' in flags or '-' in args or 'login' in flags
    rest = [x for x in rest if x != '-']
    user = rest[0] if rest else 'root'
    if user not in sh.world.users:
        io.err('su: user %s does not exist\n' % user[:40])
        return 1
    if sh.uid != 0:
        if sh.live(io):
            from .apps import inner, su as ask
            sh.app = ask(sh, user, lambda: inner(sh, 'bash', user, login))
            return 0
        sh.delay += 2
        io.err('Password: su: Authentication failure\n')
        return 1
    if 'c' in flags:
        saved = sh.user, dict(sh.vars), sh.uid, sh.home, sh.gids
        sh.become(user)
        try:
            return sh.script(str(flags['c']), ['bash'], io)
        finally:
            sh.user, sh.vars, sh.uid, sh.home, sh.gids = saved
    return shell_in(sh, [], user, login, io)


@program('crontab')
def crontab(sh, args, io):
    flags, rest = options(args, 'u')
    user = str(flags.get('u', sh.user))
    path = ('/var/spool/cron/crontabs/' if sh.world.system.family == 'debian' else '/var/spool/cron/') + user
    node = sh.layer.raw(path)
    if 'l' in flags:
        if node is None:
            io.err('no crontab for %s\n' % user)
            return 1
        io.out(node.text(sh))
    elif 'r' in flags:
        if node is not None:
            sh.layer.remove(path)
    elif 'e' in flags:
        if not sh.live(io):
            io.err('no crontab for %s - using an empty one\n' % user if node is None else '')
            return 1
        from .apps import nano
        draft = '/tmp/crontab.%s/crontab' % ''.join(sh.world.rng.choice('abcdefghjkmnpqrstuvwxyzABCDEFGH') for _ in range(6))
        sh.layer.put(posixpath.dirname(draft), Node('d', mode=0o700, mtime=sh.now()))
        sh.layer.write(draft, node.text(sh) if node is not None else '# Edit this file to introduce tasks to be run by cron.\n# \n# m h  dom mon dow   command\n')
        io.err('no crontab for %s - using an empty one\n' % user if node is None else '')

        def after(text):
            new = sh.layer.raw(draft)
            kept = new.text(sh) if new is not None else ''
            if node is not None and kept == node.text(sh) or node is None and 'command\n' == kept[-8:]:
                return 'crontab: no changes made to crontab\n' if node is not None else 'No modification made\n'
            sh.event('cron', text=kept[:1000])
            sh.layer.write(path, kept)
            return 'crontab: installing new crontab\n'
        sh.app = nano(sh, draft, after)
    else:
        text = io.stdin.all() if not rest or rest[0] == '-' else sh.read(rest[0])
        sh.event('cron', text=text[:1000])
        sh.layer.write(path, text)


@program('bash', 'sh', 'dash', 'rbash')
def bash(sh, args, io):
    flags, rest = options(args, 'c')
    me = args[0].rsplit('/', 1)[-1]
    if '--version' in args:
        io.out('GNU bash, version %s(1)-release (x86_64-pc-linux-gnu)\nCopyright (C) 2019 Free Software Foundation, Inc.\nLicense GPLv3+: GNU GPL version 3 or later <http://gnu.org/licenses/gpl.html>\n' % sh.world.system.bash)
        return 0
    if 'c' in flags:
        return sh.script(str(flags['c']), rest or [me], io)
    if rest and 's' not in flags:
        path = sh.path(rest[0])
        node, text = sh.layer.raw(path), sh.read(rest[0])
        sh.event('run', path=path[:200], kind='script', **({'sha256': node.sums['sha256']} if node is not None and node.sums else {}))
        if text.startswith('\x7fELF'):
            io.err('%s: %s: cannot execute binary file\n' % (rest[0], rest[0]))
            return 126
        return sh.script(text, rest, io)
    if io.stdin.keys and sh.direct:
        from .apps import inner
        sh.next = inner(sh, args[0])
        return 0
    text = io.stdin.all()
    if text.strip():
        return sh.script(text, [me], io)


@program('screen', 'tmux')
def screen(sh, args, io):
    if args[1:2] in (['-ls'], ['-list'], ['ls']):
        io.out('No Sockets found in /run/screen/S-%s.\n\n' % sh.user if args[0] == 'screen' else 'no server running on /tmp/tmux-%d/default\n' % sh.uid)
        return 1
    if '-dmS' in args or '-dm' in args or '-d' in args and args[0] == 'tmux':
        i = next((i for i, a in enumerate(args) if a in ('-dmS', '-dm', '-d')), 1) + (2 if '-dmS' in args else 1)
        if args[i:]:
            sh.inside(('cmd', [], [[('lit', a, True)] for a in args[i:]], []), io)
        return 0
    if sh.live(io):
        from .apps import inner
        io.out('\x1b[H\x1b[2J')
        sh.next = inner(sh, 'bash')


@program('nohup', 'setsid', 'time', 'nice', 'timeout', 'stdbuf', 'strace', 'torsocks', 'proxychains4', 'script')
def wrapper(sh, args, io):
    rest = args[1:]
    while rest and (rest[0][:1] == '-' or args[0] == 'timeout' and re.fullmatch(r'[\d.]+[smh]?', rest[0]) or args[0] == 'nice' and rest[0].lstrip('-').isdigit()):
        rest = rest[1:]
    if args[0] == 'script':
        return bash(sh, ['bash'], io) if not rest or rest == ['/dev/null'] else 0
    if args[0] == 'nohup' and io.o is sh.normal:
        io.err("nohup: ignoring input and appending output to 'nohup.out'\n" if sh.tty else '')
    before = sh.now()
    code = sh.call(rest, io) if rest else 125
    if args[0] == 'time':
        io.err('\nreal\t0m%.3fs\nuser\t0m0.002s\nsys\t0m0.001s\n' % (sh.now() - before + .002))
    return code


@program('busybox')
def busybox(sh, args, io):
    if len(args) > 1:
        if args[1] in COMMANDS:
            return sh.guard(COMMANDS[args[1]], args[1:], io)
        io.err('%s: applet not found\n' % args[1][:80])
        return 127
    io.out('BusyBox v1.30.1 (Ubuntu 1:1.30.1-4ubuntu6.5) multi-call binary.\nBusyBox is copyrighted by many authors between 1998-2015.\nLicensed under GPLv2. See source distribution for detailed\ncopyright notices.\n\nUsage: busybox [function [arguments]...]\n   or: busybox --list[-full]\n')


from .living import hash_text                                # noqa: E402
from . import archives, awk, containers, database, files, gpu, languages, network, own, packages, sums, system, texts   # noqa: E402,F401  (they add their commands)
