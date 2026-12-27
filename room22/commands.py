"""The fake commands.

Each one is a small Python function that prints what a real Ubuntu would
print. To add a command, write a function and put @program over it:

    @program('hello')
    def hello(sh, args, io):
        io.out('hi\\n')

args[0] is the name, io.stdin is what comes from the pipe, and the return
value is the exit code (nothing means 0). When bots try a command that is
missing, the log gets an "unknown" event, so we know what to write next.
"""
import base64 as b64
import hashlib
import posixpath
import re
import time

from .disk import DiskError, Node, join
from .parse import unescape
from .shell import In, Leave, LoopJump, SessionOver
from .world import DOMAIN, KERNEL, KERNEL_BUILD, elf

COMMANDS, PATHS, BUILTINS = {}, [], {}


def program(*names, at='/usr/bin'):
    def keep(func):
        for name in names:
            COMMANDS[name] = func
            PATHS.append((name, at + '/' + name))
        return func
    return keep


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


def inputs(sh, names, io, label):
    """The text of each file, or of the pipe when there is no file."""
    if not names:
        yield '', io.stdin.all()
    for name in names:
        try:
            yield name, io.stdin.all() if name == '-' else sh.read(name)
        except DiskError as e:
            io.err('%s: %s\n' % (label, e))
            sh.status = 1


def number(text, default=0):
    m = re.match(r'[+-]?\d{1,9}', str(text))
    return int(m.group()) if m else default


def human(n):
    for unit in ('', 'K', 'M', 'G', 'T'):
        if n < 1024 or unit == 'T':
            return ('%d%s' % (n, unit)) if n >= 10 or not unit else '%.1f%s' % (n, unit)
        n /= 1024


BOMB = re.compile(r'[+*|}?][^()]*\)+\s*[+*{]')


def matcher(pattern, flags=0):
    """A search pattern typed by a visitor. (a+)+ can take years: refuse it."""
    if BOMB.search(pattern[:300]):
        pattern = re.escape(pattern[:300])
    try:
        return re.compile(pattern[:300], flags)
    except (re.error, OverflowError, RecursionError):
        return re.compile(re.escape(pattern[:300]), flags)


# ======================= inside the shell itself ==========================

@builtin('cd')
def cd(sh, args, io):
    name = args[1] if len(args) > 1 else sh.home
    name = sh.vars.get('OLDPWD', sh.cwd) if name == '-' else name
    path = sh.path(name)
    node = sh.layer.raw(path)
    if node is None or node.kind != 'd' or not sh.allowed(node, 1):
        why = 'No such file or directory' if node is None else 'Not a directory' if node.kind != 'd' else 'Permission denied'
        io.err('%s: cd: %s: %s\n' % (sh.prefix(), name, why))
        return 1
    sh.vars['OLDPWD'], sh.cwd, sh.vars['PWD'] = sh.cwd, path, path


@builtin('pwd')
def pwd(sh, args, io):
    io.out(sh.cwd + '\n')


@builtin('echo')
@program('echo')
def echo(sh, args, io):
    args, end, codes = args[1:], '\n', False
    while args and re.fullmatch(r'-[neE]+', args[0]):
        end = '' if 'n' in args[0] else end
        codes = 'e' in args[0] or codes
        args = args[1:]
    text = ' '.join(args)
    if codes:
        text, cut, _ = text.partition('\\c')
        text, end = unescape(text), '' if cut else end
    io.out(text + end)


@builtin('printf')
@program('printf')
def printf(sh, args, io):
    if len(args) < 2:
        io.err('bash: printf: usage: printf [-v var] format [arguments]\n')
        return 2
    form, values, first = unescape(args[1]), args[2:], True
    while first or values:
        before = len(values)

        def one(m):
            if m[0] == '%%':
                return '%'
            v = values.pop(0) if values else ''
            width = m[2][:4]
            if m[3] in 'dixXou':
                return ('%' + m[1] + width + m[3].replace('i', 'd').replace('u', 'd')) % number(v)
            return ('%' + m[1].replace('0', '') + width + 's') % (unescape(v) if m[3] == 'b' else v)
        io.out(re.sub(r'%([-0]?)(\d*)([sdixXoubc%])', one, form))
        first = False
        if len(values) == before:
            break


@builtin('exit', 'logout')
def leave(sh, args, io):
    sh.status = number(args[1]) & 255 if len(args) > 1 else sh.status
    raise Leave


@builtin('export', 'declare', 'typeset', 'local', 'readonly')
def export(sh, args, io):
    if len(args) == 1:
        for k in sorted(sh.exported):
            io.out('declare -x %s="%s"\n' % (k, sh.vars.get(k, '')))
    for a in args[1:]:
        k, eq, v = a.partition('=')
        if k[:1] != '-':
            sh.exported.add(k)
            if eq:
                sh.vars[k] = v
            if k in ('HISTFILE', 'HISTSIZE'):
                sh.event('hide', how=a[:80])


@builtin('unset')
def unset(sh, args, io):
    for a in args[1:]:
        sh.vars.pop(a, None)
        sh.funcs.pop(a, None)
        if a.startswith('HIST'):
            sh.event('hide', how='unset ' + a[:40])


@builtin('set', 'shopt', 'umask', 'trap', 'alias', 'unalias', 'ulimit', 'hash', 'bind', 'enable', 'disown', 'wait', 'jobs', 'bg', 'fg')
def quiet(sh, args, io):
    if args[0] == 'umask' and len(args) == 1:
        io.out('0022\n')
    elif args[0] == 'ulimit':
        flag = args[1] if len(args) > 1 else ''
        if len(args) < 3 and flag != '-c':
            io.out({'-n': '1024\n', '-u': '63432\n'}.get(flag, 'unlimited\n'))


@builtin(':', 'true')
@program('true')
def true(sh, args, io):
    return 0


@builtin('false')
@program('false')
def false(sh, args, io):
    return 1


@builtin('break', 'continue')
def jump(sh, args, io):
    raise LoopJump(args[0])


@builtin('return')
def back(sh, args, io):
    return number(args[1]) & 255 if len(args) > 1 else sh.status


@builtin('shift')
def shift(sh, args, io):
    sh.args = sh.args[number(args[1], 1) if len(args) > 1 else 1:]


@builtin('read')
def read(sh, args, io):
    flags, names = options(args, 'pntud')
    line = io.stdin.line()
    if line is None:
        return 1
    names = names or ['REPLY']
    bits = line.rstrip('\n').split(None, len(names) - 1) if len(names) > 1 else [line.strip()]
    for i, n in enumerate(names):
        sh.vars[n] = bits[i].strip() if i < len(bits) else ''


@builtin('eval')
def evaluate(sh, args, io):
    return sh.script(' '.join(args[1:]), ['bash'], io)


@builtin('exec', 'command', 'builtin')
def prefixed(sh, args, io):
    if args[0] == 'command' and len(args) > 2 and args[1] in ('-v', '-V'):
        return which(sh, ['command', args[2]], io)
    return sh.call(args[1:], io) if len(args) > 1 else 0


@builtin('.', 'source')
def source(sh, args, io):
    if len(args) < 2:
        return 2
    from .parse import Parser
    sh.step()
    if sh.level > 10:
        raise SessionOver('too deep')
    sh.level += 1
    try:
        return sh.walk(Parser(sh.read(args[1])[:65536]).program(), io)
    finally:
        sh.level -= 1


@builtin('type')
def kind_of(sh, args, io):
    code = 0
    for a in args[1:]:
        path = sh.find(a)
        if a in sh.builtins:
            io.out('%s is a shell builtin\n' % a)
        elif path:
            io.out('%s is %s\n' % (a, path))
        else:
            io.err('%s: type: %s: not found\n' % (sh.prefix(), a))
            code = 1
    return code


@builtin('history')
def history(sh, args, io):
    if '-c' in args:
        sh.history.clear()
        sh.event('hide', how='history -c')
        return
    old = sh.layer.get(sh.home + '/.bash_history')
    lines = (old.text().splitlines() if old else []) + sh.history
    for i, line in enumerate(lines[-500:], 1):
        io.out('%5d  %s\n' % (i, line))


@builtin('kill')
@program('kill', 'pkill', 'killall', 'skill')
def kill(sh, args, io):
    flags, rest = [a for a in args[1:] if a[0:1] == '-'], [a for a in args[1:] if a[0:1] != '-']
    code = 0 if rest else 2
    for a in rest:
        hits = [p for p in processes(sh) if (str(p['pid']) == a if args[0] == 'kill' else a in p['cmd'])]
        if not hits:
            code = 1
            if args[0] == 'kill':
                io.err('%s: kill: (%s) - No such process\n' % (sh.prefix(), a[:20]))
            elif args[0] == 'killall':
                io.err('%s: no process found\n' % a[:60])
        for p in hits:
            if p['pid'] == sh.world.rival:
                sh.event('rival', how=' '.join(args)[:120])
            if p['pid'] > 2:
                sh.layer.dead.add(p['pid'])
    return code


@builtin('test', '[', '[[')
@program('test')
def test(sh, args, io):
    words = args[1:]
    if args[0] in ('[', '[['):
        if not words or words[-1] != {'[': ']', '[[': ']]'}[args[0]]:
            io.err("%s: [: missing `]'\n" % sh.prefix())
            return 2
        words = words[:-1]
    return 0 if check(sh, words) else 1


def check(sh, w, depth=0):
    if depth > 20:
        return False
    for op, join_ in (('-o', any), ('||', any), ('-a', all), ('&&', all)):
        if op in w[1:-1]:
            i = w.index(op, 1)
            return join_([check(sh, w[:i], depth + 1), check(sh, w[i + 1:], depth + 1)])
    if w and w[0] == '!':
        return not check(sh, w[1:], depth + 1)
    if len(w) == 2:
        op, a = w
        if op in ('-z', '-n'):
            return (a == '') == (op == '-z')
        n = sh.layer.get(sh.path(a, op != '-L')) if a else None
        if op in ('-e', '-a'):
            return n is not None
        if op in ('-f', '-d', '-L', '-h', '-c'):
            return n is not None and n.kind == {'-f': 'f', '-d': 'd', '-c': 'c'}.get(op, 'l')
        if op in ('-r', '-w', '-x'):
            bit = {'-r': 4, '-w': 2, '-x': 1}[op]
            return n is not None and (sh.allowed(n, bit) if op != '-x' else bool(n.mode & 0o111))
        if op == '-s':
            return n is not None and n.length() > 0
        return False
    if len(w) == 3:
        a, op, b = w
        if op in ('=', '=='):
            import fnmatch
            return a == b or '*' in b and fnmatch.fnmatchcase(a, b[:200])
        if op == '!=':
            return a != b
        if op == '=~':
            return bool(matcher(b).search(a))
        x, y = number(a), number(b)
        return {'-eq': x == y, '-ne': x != y, '-lt': x < y, '-gt': x > y, '-le': x <= y, '-ge': x >= y}.get(op, False)
    return len(w) == 1 and w[0] != ''


# ============================ who and what ================================

@program('whoami')
def whoami(sh, args, io):
    io.out(sh.user + '\n')


@program('id')
def ident(sh, args, io):
    flags, rest = options(args)
    user = rest[0] if rest else sh.user
    if user not in sh.world.users:
        io.err('id: ‘%s’: no such user\n' % user[:40])
        return 1
    uid = sh.world.users[user][0]
    if 'u' in flags or 'g' in flags:
        io.out((user if 'n' in flags else str(uid)) + '\n')
    else:
        io.out(f'uid={uid}({user}) gid={uid}({user}) groups={uid}({user})\n')


@program('uname')
def uname(sh, args, io):
    flags, _ = options(args)
    parts = [('s', 'kernel-name', 'Linux'), ('n', 'nodename', sh.world.host), ('r', 'kernel-release', KERNEL),
             ('v', 'kernel-version', KERNEL_BUILD), ('m', 'machine', 'x86_64'), ('p', 'processor', 'x86_64'),
             ('i', 'hardware-platform', 'x86_64'), ('o', 'operating-system', 'GNU/Linux')]
    every = 'a' in flags or 'all' in flags
    io.out(' '.join(v for s, l, v in parts if every or s in flags or l in flags or not flags and s == 's') + '\n')


@program('hostname')
def hostname(sh, args, io):
    io.out((sh.world.ip + ' ' if '-I' in args else sh.world.host + '.' + DOMAIN if '-f' in args else sh.world.host) + '\n')


@program('hostnamectl')
def hostnamectl(sh, args, io):
    io.out(f'   Static hostname: {sh.world.host}\n         Icon name: computer-vm\n           Chassis: vm\n    Virtualization: kvm\n'
           f'  Operating System: Ubuntu 20.04.6 LTS\n            Kernel: Linux {KERNEL}\n      Architecture: x86-64\n')


@program('lsb_release')
def lsb_release(sh, args, io):
    io.out('Distributor ID:\tUbuntu\nDescription:\tUbuntu 20.04.6 LTS\nRelease:\t20.04\nCodename:\tfocal\n')


def up_text(sh):
    s = int(sh.now() - sh.world.boot)
    return ' %s up %d days, %2d:%02d,  %s,  load average: 3.92, 3.88, 3.81' % (
        time.strftime('%H:%M:%S', time.gmtime(sh.now())), s // 86400, s % 86400 // 3600, s % 3600 // 60, '1 user' if sh.tty else '0 users')


@program('uptime')
def uptime(sh, args, io):
    if '-p' in args:
        io.out('up %d weeks, %d days\n' % divmod(int(sh.now() - sh.world.boot) // 86400, 7))
    else:
        io.out(up_text(sh) + '\n')


@program('w')
def w(sh, args, io):
    login = time.strftime('%H:%M', time.gmtime(sh.now() - 5))
    io.out(up_text(sh) + '\nUSER     TTY      FROM             LOGIN@   IDLE   JCPU   PCPU WHAT\n'
           + (f'{sh.user:<8} pts/0    {sh.visitor:<16} {login}    0.00s  0.03s  0.00s w\n' if sh.tty else ''))


@program('who', 'users')
def who(sh, args, io):
    if not sh.tty:                  # a single command leaves no line in this list
        return
    io.out(sh.user + '\n' if args[0] == 'users' else
           '%-8s pts/0        %s (%s)\n' % (sh.user, time.strftime('%F %H:%M', time.gmtime(sh.now() - 5)), sh.visitor))


@program('last', 'lastlog')
def last(sh, args, io):
    who_ = [sh.user, sh.world.people[0], sh.world.people[1], 'ubuntu']
    for i, u in enumerate(who_):
        if i == 0 and not sh.tty:
            continue
        far = sh.visitor if i == 0 else sh.world.net + str(7 + i)
        day = time.gmtime(sh.now() - i * 5.3 * 86400)
        end = '  still logged in' if i == 0 else ' - %s  (00:%02d)' % (time.strftime('%H:%M', time.gmtime(sh.now() - i * 5.3 * 86400 + 1260)), 21)
        io.out(f'{u:<8} pts/0        {far:<16} {time.strftime("%a %b %e %H:%M", day)} {end}\n')
    io.out('\nwtmp begins %s\n' % time.strftime('%a %b %e %H:%M:%S %Y', time.gmtime(sh.world.boot)))


@program('date')
def date(sh, args, io):
    form = next((a[1:] for a in args[1:] if a[:1] == '+'), '%a %b %e %H:%M:%S UTC %Y')
    form = re.sub(r'%(?![aAbBcdDeFgGhHIjklmMnpPrRsStTuUVwWxXyYzZ%])', '%%', form[:200])
    io.out(time.strftime(form.replace('%s', str(int(sh.now()))).replace('%P', 'am'), time.gmtime(sh.now())) + '\n')


@program('nproc')
def nproc(sh, args, io):
    io.out('%d\n' % sh.world.cores)


@program('arch')
def arch(sh, args, io):
    io.out('x86_64\n')


@program('lscpu')
def lscpu(sh, args, io):
    name, vendor, family, model, step, mhz, _ = sh.world.cpu
    for k, v in [('Architecture', 'x86_64'), ('CPU op-mode(s)', '32-bit, 64-bit'), ('Byte Order', 'Little Endian'),
                 ('CPU(s)', sh.world.cores), ('On-line CPU(s) list', '0-%d' % (sh.world.cores - 1)), ('Thread(s) per core', 1),
                 ('Core(s) per socket', 1), ('Socket(s)', sh.world.cores), ('Vendor ID', vendor), ('CPU family', family),
                 ('Model', model), ('Model name', name), ('Stepping', step), ('CPU MHz', mhz), ('Hypervisor vendor', 'KVM'),
                 ('Virtualization type', 'full')]:
        io.out('%-33s%s\n' % (k + ':', v))


@program('lspci')
def lspci(sh, args, io):
    io.out('00:00.0 Host bridge: Intel Corporation 440FX - 82441FX PMC [Natoma] (rev 02)\n'
           '00:01.0 ISA bridge: Intel Corporation 82371SB PIIX3 ISA [Natoma/Triton II]\n'
           '00:02.0 VGA compatible controller: Cirrus Logic GD 5446\n'
           '00:03.0 Ethernet controller: Red Hat, Inc. Virtio network device\n')


@program('dmidecode', at='/usr/sbin')
def dmidecode(sh, args, io):
    io.out('KVM\n' if any('product-name' in a for a in args) else 'QEMU\n')


@program('dmesg')
def dmesg(sh, args, io):
    io.out(f'[    0.000000] Linux version {KERNEL} (buildd@lcy02-amd64-031) {KERNEL_BUILD}\n'
           f'[    0.000000] Command line: BOOT_IMAGE=/boot/vmlinuz-{KERNEL} root=UUID={sh.world.uuid} ro\n'
           '[    0.000000] Hypervisor detected: KVM\n[    1.204410] EXT4-fs (vda1): mounted filesystem with ordered data mode.\n')


@program('free')
def free(sh, args, io):
    info = {k.strip(': '): int(v) for k, v in re.findall(r'(\w+):\s+(\d+)', sh.world.meminfo())}
    flags, _ = options(args)
    unit = 1 if 'k' in flags else 1024 if 'm' in flags else 1024 ** 2 if 'g' in flags else 1
    show = (lambda n: human(n * 1024) + 'i' if n else '0B') if 'h' in flags else (lambda n: str(n // unit))
    t, f, a = info['MemTotal'], info['MemFree'], info['MemAvailable']
    c = info['Buffers'] + info['Cached']
    st, sf = info['SwapTotal'], info['SwapFree']
    io.out('              total        used        free      shared  buff/cache   available\n')
    io.out('Mem:    ' + ''.join('%12s' % show(n) for n in (t, t - f - c, f, info['Shmem'], c, a))[1:] + '\n')
    io.out('Swap:   ' + ''.join('%12s' % show(n) for n in (st, st - sf, sf))[1:] + '\n')


@program('df')
def df(sh, args, io):
    flags, _ = options(args)
    g = sh.world.disk_gb * 1024 * 1024
    rows = [('udev', sh.world.mem_kb // 2, 0, '/dev'), ('/dev/vda1', 80 * 1024 * 1024, 31 * 1024 * 1024, '/'),
            ('tmpfs', sh.world.mem_kb // 2, 0, '/dev/shm'), ('/dev/vdb1', g, int(g * .61), '/srv')]
    big = 'h' in flags
    io.out('Filesystem      %s Mounted on\n' % (' Size  Used Avail Use%' if big else '1K-blocks      Used Available Use%'))
    for name, size, used, on in rows:
        nums = (human(size * 1024), human(used * 1024) if used else '0', human((size - used) * 1024)) if big else (size, used, size - used)
        form = '%-15s %5s %5s %5s %3d%% %s\n' if big else '%-15s %9s %9s %9s %3d%% %s\n'
        io.out(form % (name, *nums, used * 100 // size, on))


@program('mount')
def mount(sh, args, io):
    for line in sh.layer.disk.nodes['/proc/mounts'].text().splitlines():
        d, on, kind, opts = line.split()[:4]
        io.out(f'{d} on {on} type {kind} ({opts})\n')


@program('lsblk')
def lsblk(sh, args, io):
    io.out('NAME   MAJ:MIN RM  SIZE RO TYPE MOUNTPOINT\nvda    252:0    0   80G  0 disk \n└─vda1 252:1    0   80G  0 part /\n'
           f'vdb    252:16   0  {sh.world.disk_gb}G  0 disk \n└─vdb1 252:17   0  {sh.world.disk_gb}G  0 part /srv\n')


@program('env', 'printenv')
def env(sh, args, io):
    rest = [a for a in args[1:] if '=' not in a and a != '-i']
    if args[0] == 'env' and rest:
        return sh.call(rest, io)
    for k in sorted(sh.exported) if not rest else rest:
        if k in sh.vars:
            io.out(('%s=%s\n' % (k, sh.vars[k])) if not rest else sh.vars[k] + '\n')


@program('locale')
def locale(sh, args, io):
    io.out('LANG=en_US.UTF-8\nLANGUAGE=\nLC_CTYPE="en_US.UTF-8"\nLC_ALL=\n')


# ============================= processes ==================================

def processes(sh):
    rows = [p for p in sh.world.processes if p['pid'] not in sh.layer.dead]
    now = time.strftime('%H:%M', time.gmtime(sh.now()))
    me = dict(user=sh.user, cpu=0.0, mem=0.0, tty='pts/0' if sh.tty else '?', start=now)
    rows.append(dict(me, pid=sh.pid - 40, vsz=13920, rss=8940, tty='?', stat='Ss', cmd='sshd: %s@%s' % (sh.user, 'pts/0' if sh.tty else 'notty')))
    rows.append(dict(me, pid=sh.pid, vsz=10032, rss=5024, stat='Ss', cmd='-bash'))
    return rows


@program('ps')
def ps(sh, args, io):
    flags = ''.join(args[1:])
    rows = processes(sh)
    now = time.strftime('%H:%M', time.gmtime(sh.now()))
    rows.append(dict(user=sh.user, pid=sh.pid + 7, cpu=0.0, mem=0.0, vsz=10616, rss=3284, tty='pts/0' if sh.tty else '?', stat='R+' if sh.tty else 'R', start=now, cmd=' '.join(args)))
    if 'u' in flags and '-e' not in flags:
        io.out('USER         PID %CPU %MEM    VSZ   RSS TTY      STAT START   TIME COMMAND\n')
        for p in rows:
            mins = '%d:%02d' % (divmod(int(p['cpu'] * 9 + p['mem'] * 3), 60))
            io.out('%-8s %7d %4s %4s %6d %5d %-8s %-4s %5s %6s %s\n' % (
                p['user'], p['pid'], p['cpu'], p['mem'], p['vsz'], p['rss'], p['tty'], p['stat'], p['start'], mins, p['cmd']))
    elif 'e' in flags or 'A' in flags or 'x' in flags:
        io.out('UID          PID    PPID  C STIME TTY          TIME CMD\n' if 'f' in flags else '    PID TTY          TIME CMD\n')
        for p in rows:
            if 'f' in flags:
                io.out('%-8s %7d %7d %2d %5s %-8s 00:00:0%d %s\n' % (p['user'], p['pid'], 1 if p['pid'] > 1 else 0, min(99, p['cpu']), p['start'], p['tty'], p['pid'] % 9, p['cmd']))
            else:
                io.out('%7d %-8s 00:00:0%d %s\n' % (p['pid'], p['tty'], p['pid'] % 9, posixpath.basename(p['cmd'].split()[0]).strip('[]:')))
    else:
        io.out('    PID TTY          TIME CMD\n%7d %-8s 00:00:00 bash\n%7d %-8s 00:00:00 ps\n' % (sh.pid, 'pts/0' if sh.tty else '?', sh.pid + 7, 'pts/0' if sh.tty else '?'))


@program('top', 'htop')
def top(sh, args, io):
    rows = sorted(processes(sh), key=lambda p: -p['cpu'])
    io.out('top -' + up_text(sh) + f'\nTasks: {len(rows) + 92} total,   1 running, {len(rows) + 91} sleeping,   0 stopped,   0 zombie\n'
           '%Cpu(s): 48.7 us,  0.4 sy,  0.0 ni, 50.8 id,  0.1 wa,  0.0 hi,  0.0 si,  0.0 st\n\n'
           '    PID USER      PR  NI    VIRT    RES    SHR S  %CPU  %MEM     TIME+ COMMAND\n')
    for p in rows[:12]:
        io.out('%7d %-8s  20   0 %7d %6d %6d S %5s %5s   0:%02d.31 %s\n' % (
            p['pid'], p['user'], p['vsz'], p['rss'], p['rss'] // 3, p['cpu'], p['mem'], p['pid'] % 60, posixpath.basename(p['cmd'].split()[0])[:15]))


@program('pgrep', 'pidof')
def pgrep(sh, args, io):
    _, rest = options(args)
    hits = [str(p['pid']) for p in processes(sh) if rest and rest[0] in p['cmd']]
    io.out((' ' if args[0] == 'pidof' else '\n').join(hits) + '\n' if hits else '')
    return 0 if hits else 1


# =============================== files ====================================

def mode_text(n):
    s = {'d': 'd', 'l': 'l', 'c': 'c'}.get(n.kind, '-')
    for shift in (6, 3, 0):
        s += ''.join(c if n.mode >> shift & b else '-' for c, b in (('r', 4), ('w', 2), ('x', 1)))
    return s[:-1] + 't' if n.mode & 0o1000 else s


@program('ls', 'dir')
def ls(sh, args, io):
    flags, names = options(args)
    owner = {uid: n for n, (uid, _) in sh.world.users.items()}
    files, folders, code = [], [], 0
    for name in names or ['.']:
        try:
            node = sh.layer.raw(sh.path(name, 'l' not in flags))
        except DiskError:
            node = None
        if node is None:
            io.err("ls: cannot access '%s': No such file or directory\n" % name)
            code = 2
        elif node.kind == 'd' and 'd' not in flags:
            folders.append(name)
        else:
            files.append((name, node))

    def show(items):
        if 't' in flags:
            items.sort(key=lambda x: -x[1].mtime)
        if 'r' in flags:
            items.reverse()
        if 'l' not in flags:
            if items:
                io.out(('  ' if sh.tty and io.o is sh.normal and '1' not in flags else '\n').join(n for n, _ in items) + '\n')
            return
        size = (lambda n: human(n.length())) if 'h' in flags else (lambda n: str(n.length()))
        width = max([len(size(n)) for _, n in items] or [1])
        for name, n in items:
            sh.step()
            old = sh.now() - n.mtime > 180 * 86400
            when = time.strftime('%b %e  %Y' if old else '%b %e %H:%M', time.gmtime(n.mtime))
            who_ = owner.get(n.uid, str(n.uid))
            io.out('%s %d %-4s %-4s %*s %s %s%s\n' % (mode_text(n), 2 if n.kind == 'd' else 1, who_, owner.get(n.gid, who_),
                                                      width, size(n), when, name, ' -> ' + n.text() if n.kind == 'l' else ''))

    show(files)
    todo = [(f, 0) for f in folders]
    title = len(folders) + len(files) > 1 or 'R' in flags
    while todo:
        name, depth = todo.pop(0)
        sh.step()
        path = sh.path(name)
        node = sh.layer.raw(path)
        if not sh.allowed(node, 4):
            io.err("ls: cannot open directory '%s': Permission denied\n" % name)
            code = 2
            continue
        if title:
            io.out('%s:\n' % name)
        inside = [(x, sh.layer.raw(join(path, x))) for x in sh.layer.list(path)]
        if 'a' in flags:
            inside = [('.', node), ('..', sh.layer.raw(posixpath.dirname(path)))] + inside
        elif 'A' not in flags:
            inside = [x for x in inside if x[0][0] != '.']
        if 'l' in flags:
            io.out('total %d\n' % (4 * len(inside)))
        show(inside)
        if 'R' in flags and depth < 6:
            todo = [(join(name, x), depth + 1) for x, n in inside if n.kind == 'd' and x not in ('.', '..')] + todo
        if title and todo:
            io.out('\n')
    return code


@program('cat', 'zcat', 'nl', 'less', 'more')
def cat(sh, args, io):
    flags, names = options(args)
    sh.status, n = 0, 0
    for name, text in inputs(sh, names, io, args[0]):
        if 'n' in flags or args[0] == 'nl':
            for line in text.splitlines(True):
                n += 1
                io.out('%6d\t%s' % (n, line))
        else:
            io.out(text)
    return sh.status


@program('head', 'tail')
def head(sh, args, io):
    args = [args[0]] + ['-n' + a[1:] if re.fullmatch(r'-\d+', a) else a for a in args[1:]]
    flags, names = options(args, 'nc')
    sh.status = 0
    for name, text in inputs(sh, names, io, args[0]):
        if len(names) > 1:
            io.out('==> %s <==\n' % name)
        if 'c' in flags:
            n = number(flags['c'], 1)
            io.out(text[:n] if args[0] == 'head' else text[-abs(n):])
            continue
        lines, raw = text.splitlines(True), str(flags.get('n', 10))
        n = number(raw, 10)
        if args[0] == 'head':
            io.out(''.join(lines[:n]))
        else:
            io.out(''.join(lines[n - 1:] if raw[:1] == '+' else lines[-abs(n):] if n else []))
    return sh.status


@program('wc')
def wc(sh, args, io):
    flags, names = options(args)
    sh.status = 0
    for name, text in inputs(sh, names, io, 'wc'):
        counts = {'l': text.count('\n'), 'w': len(text.split()), 'c': len(text.encode('utf-8', 'surrogateescape'))}
        picked = [str(v) for k, v in counts.items() if k in flags or k == 'c' and 'm' in flags] or ['%7d' % v for v in counts.values()]
        io.out(' '.join(picked + ([name] if name else [])) + '\n')
    return sh.status


@program('grep', 'egrep', 'fgrep')
def grep(sh, args, io):
    flags, rest = options(args, 'eABCm')
    pattern = flags.get('e') or (rest.pop(0) if rest else None)
    if pattern is None:
        io.err('Usage: grep [OPTION]... PATTERNS [FILE]...\n')
        return 2
    if 'F' in flags or args[0] == 'fgrep':
        pattern = re.escape(pattern)
    elif 'E' not in flags and 'P' not in flags and args[0] == 'grep':
        pattern = re.sub(r'\\?[|+?(){}]', lambda m: m[0][1:] if m[0][0] == '\\' else '\\' + m[0], pattern)
    if 'w' in flags:
        pattern = r'\b(?:%s)\b' % pattern
    rx, hits = matcher(pattern, re.I if 'i' in flags else 0), 0
    if ('r' in flags or 'R' in flags) and rest:
        rest = [f for name in rest for f in walk(sh, name) if (sh.layer.get(f, sh.cwd) or Node('x')).kind != 'd'][:300]
    for name, text in inputs(sh, rest, io, 'grep'):
        count = 0
        for i, line in enumerate(text.splitlines(), 1):
            m = rx.search(line[:1000])
            if bool(m) == ('v' in flags):
                continue
            count += 1
            if 'q' in flags or 'c' in flags or 'l' in flags:
                continue
            start = (name + ':' if len(rest) > 1 and 'h' not in flags else '') + ('%d:' % i if 'n' in flags else '')
            for text_ in ([x.group() for x in rx.finditer(line[:1000])] if 'o' in flags and m else [line]):
                io.out(start + text_ + '\n')
        if 'c' in flags:
            io.out('%d\n' % count)
        if 'l' in flags and count:
            io.out(name + '\n')
        hits += count
    return 0 if hits else 1


@program('cut')
def cut(sh, args, io):
    flags, names = options(args, 'dfcb')
    spec = str(flags.get('f') or flags.get('c') or flags.get('b') or '1')
    ranges = []
    for bit in spec.split(',')[:50]:
        a, dash, b = bit.partition('-')
        ranges.append((number(a, 1), number(b, 10 ** 6) if dash else number(a, 1)))
    picked = lambda i: any(a <= i <= b for a, b in ranges)
    d = str(flags.get('d', '\t'))[:1] or '\t'
    for _, text in inputs(sh, names, io, 'cut'):
        for line in text.splitlines():
            if 'f' in flags:
                io.out((d.join(x for i, x in enumerate(line.split(d), 1) if picked(i)) if d in line else line) + '\n')
            else:
                io.out(''.join(x for i, x in enumerate(line, 1) if picked(i)) + '\n')


@program('sort')
def sort(sh, args, io):
    flags, names = options(args, 'tk')
    lines = [l for _, t in inputs(sh, names, io, 'sort') for l in t.splitlines()]
    k = number(flags.get('k', 0))
    field = (lambda l: (l.split()[k - 1:] or [''])[0]) if k else (lambda l: l)
    key = (lambda l: number(field(l).strip())) if 'n' in flags else field
    lines.sort(key=key, reverse='r' in flags)
    if 'u' in flags:
        lines = list(dict.fromkeys(lines))
    io.out(''.join(l + '\n' for l in lines))


@program('uniq')
def uniq(sh, args, io):
    flags, names = options(args)
    last_, n = None, 0
    for line in [l for _, t in inputs(sh, names, io, 'uniq') for l in t.splitlines()] + [None]:
        if line == last_:
            n += 1
            continue
        if last_ is not None:
            io.out(('%7d ' % n if 'c' in flags else '') + last_ + '\n')
        last_, n = line, 1


@program('tr')
def tr(sh, args, io):
    flags, sets = options(args)

    def full(s):
        s = unescape(s).replace('[:space:]', ' \t\n\r').replace('[:upper:]', 'A-Z').replace('[:lower:]', 'a-z').replace('[:digit:]', '0-9')
        return re.sub(r'(.)-(.)', lambda m: ''.join(map(chr, range(ord(m[1]), min(ord(m[2]), ord(m[1]) + 300) + 1))), s[:200])
    a = full(sets[0]) if sets else ''
    b = full(sets[1]) if len(sets) > 1 else ''
    text = io.stdin.all()
    if 'd' in flags:
        text = ''.join(c for c in text if (c in a) == ('c' in flags))
    elif b:
        table = {ord(c): (b[i] if i < len(b) else b[-1]) for i, c in enumerate(a)}
        text = text.translate(table)
    if 's' in flags:
        text = re.sub('([%s])\\1+' % re.escape(b or a or ' '), r'\1', text)
    io.out(text)


@program('rev', 'tac')
def rev(sh, args, io):
    for _, text in inputs(sh, args[1:], io, args[0]):
        lines = text.splitlines()
        io.out(''.join(l + '\n' for l in ([l[::-1] for l in lines] if args[0] == 'rev' else lines[::-1])))


@program('tee')
def tee(sh, args, io):
    flags, names = options(args)
    text = io.stdin.all()
    for n in names:
        sh.store(sh.path(n), text, 'a' in flags)
    io.out(text)


@program('sed')
def sed(sh, args, io):
    flags, rest = options(args, 'e')
    rules = [flags['e']] if 'e' in flags else [rest.pop(0)] if rest else []
    names = rest if 'i' in flags else [None]
    for name in names:
        text = sh.read(name) if name else ''.join(t for _, t in inputs(sh, rest, io, 'sed'))
        for rule in rules[0].split(';')[:20] if rules else []:
            m = re.fullmatch(r'\s*s(.)(.*?)(?<!\\)\1(.*?)(?<!\\)\1([gIip]*)\s*', rule, re.S)
            d = re.fullmatch(r'\s*(?:(\d+)|/(.*)/)([dp])\s*', rule)
            if m:
                rx = matcher(m[2], re.M | (re.I if 'i' in m[4].lower() else 0))
                new = re.sub(r'\\(\d)', r'\\g<\1>', m[3]).replace('&', r'\g<0>')
                try:
                    text = ''.join(rx.sub(new, l, 0 if 'g' in m[4] else 1) for l in text.splitlines(True))
                except (re.error, IndexError):
                    pass
            elif d:
                keep = lambda i, l: (i == int(d[1])) if d[1] else bool(matcher(d[2]).search(l))
                text = ''.join(l for i, l in enumerate(text.splitlines(True), 1) if keep(i, l) == (d[3] == 'p'))
        if name:
            sh.store(sh.path(name), text)
        else:
            io.out(text)


@program('awk', 'gawk', 'mawk')
def awk(sh, args, io):
    """Only the awk that attackers use: [condition] {print $1, "x", $NF}."""
    flags, rest = options(args, 'Fv')
    code = rest.pop(0) if rest else ''
    sep = unescape(str(flags['F'])) if 'F' in flags else None
    m = re.fullmatch(r'\s*(.*?)\s*(?:\{\s*(.*?)\s*;?\s*\})?\s*', code, re.S)
    cond, action = (m[1], m[2]) if m else ('', 'print')
    text = ''.join(t for _, t in inputs(sh, rest, io, 'awk'))
    for nr, line in enumerate(text.splitlines(), 1):
        f = line.split(sep) if sep and sep != ' ' else line.split()

        def value(tok):
            tok = tok.strip()
            if tok[:1] == '"':
                return unescape(tok[1:-1])
            if tok == 'NR' or tok == 'FNR':
                return str(nr)
            if tok == 'NF':
                return str(len(f))
            if tok[:1] == '$':
                n = len(f) if tok == '$NF' else len(f) - 1 if tok == '$(NF-1)' else number(tok[1:], 0)
                return line if n == 0 else f[n - 1] if 0 < n <= len(f) else ''
            return tok if re.fullmatch(r'-?[\d.]+', tok) else ''

        def ok(c):
            if not c:
                return True
            if (r := re.fullmatch(r'(!?)/(.*)/', c)):
                return bool(matcher(r[2]).search(line)) != bool(r[1])
            if (r := re.fullmatch(r'(\S+)\s*(==|!=|>=|<=|>|<|~)\s*(.+)', c)):
                a, b = value(r[1]), value(r[3].strip('/')) if r[2] != '~' else r[3].strip('/')
                if r[2] == '~':
                    return bool(matcher(b).search(a))
                if a.lstrip('-').isdigit() and b.lstrip('-').isdigit():
                    a, b = int(a), int(b)
                return {'==': a == b, '!=': a != b, '>': a > b, '<': a < b, '>=': a >= b, '<=': a <= b}[r[2]]
            return False
        if not ok(cond):
            continue
        for stmt in (action or 'print').split(';')[:10]:
            if (p := re.fullmatch(r'\s*print\s*(.*)', stmt, re.S)):
                cols = [''.join(value(t) for t in re.findall(r'"[^"]*"|\$\(NF-1\)|\$?\w+', col)) for col in p[1].split(',')]
                io.out((' '.join(cols) if p[1].strip() else line) + '\n')
            elif stmt.strip() == 'exit':
                return


def walk(sh, name, depth=0):
    yield name
    path = sh.path(name, depth == 0)
    node = sh.layer.raw(path)
    if node is not None and node.kind == 'd' and depth < 8:
        for x in sh.layer.list(path):
            sh.step()
            yield from walk(sh, join(name, x), depth + 1)


@program('find')
def find(sh, args, io):
    import fnmatch
    i = next((i for i, a in enumerate(args) if i and a[0:1] == '-'), len(args))
    starts, tests, code = args[1:i] or ['.'], args[i:], 0
    opt = {tests[j]: tests[j + 1] for j in range(len(tests) - 1) if tests[j] in ('-name', '-iname', '-type', '-path', '-user')}
    for start in starts:
        if sh.layer.get(start, sh.cwd) is None:
            io.err('find: ‘%s’: No such file or directory\n' % start)
            code = 1
            continue
        for f in list(walk(sh, start)):
            n = sh.layer.raw(sh.path(f, False))
            name = posixpath.basename(f)
            if ('-name' in opt and not fnmatch.fnmatchcase(name, opt['-name'][:200])
                    or '-iname' in opt and not fnmatch.fnmatch(name.lower(), opt['-iname'][:200].lower())
                    or '-type' in opt and n.kind != opt['-type'] or '-path' in opt and not fnmatch.fnmatch(f, opt['-path'][:200])):
                continue
            if '-delete' in tests:
                sh.layer.remove(sh.path(f, False))
            else:
                io.out(f + '\n')
    return code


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
    return 1


@program('stat', 'file')
def stat(sh, args, io):
    _, names = options(args, 'c')
    for name in names:
        n = sh.layer.get(name, sh.cwd)
        if n is None:
            io.err("%s: cannot stat '%s': No such file or directory\n" % (args[0], name))
            return 1
        if args[0] == 'file':
            t = n.text() if n.kind == 'f' else ''
            what = {'d': 'directory', 'c': 'character special', 'l': 'symbolic link'}.get(n.kind) or (
                'ELF 64-bit LSB shared object, x86-64, version 1 (SYSV), dynamically linked, stripped' if t.startswith('\x7fELF')
                else 'empty' if not t else 'Bourne-Again shell script, ASCII text executable' if t.startswith('#!') else 'ASCII text')
            io.out('%s: %s\n' % (name, what))
        else:
            io.out('  File: %s\n  Size: %d\nAccess: (%04o/%s)  Uid: (%5d)   Gid: (%5d)\nModify: %s\n' % (
                name, n.length(), n.mode & 0o7777, mode_text(n), n.uid, n.gid, time.strftime('%F %T.000000000 +0000', time.gmtime(n.mtime))))


@program('mkdir')
def mkdir(sh, args, io):
    flags, names = options(args, 'm')
    code = 0
    for name in names:
        path = sh.path(name)
        try:
            if sh.layer.raw(path) is not None:
                if 'p' in flags:
                    continue
                raise DiskError('File exists')
            made = [path]
            while 'p' in flags and sh.layer.raw(posixpath.dirname(made[0])) is None:
                made.insert(0, posixpath.dirname(made[0]))
            for p in made[:60]:
                sh.layer.put(p, Node('d', mtime=sh.now(), uid=sh.uid, gid=sh.uid))
        except DiskError as e:
            io.err('mkdir: cannot create directory ‘%s’: %s\n' % (name, e))
            code = 1
    return code


@program('rmdir', 'rm', 'unlink', 'shred')
def rm(sh, args, io):
    flags, names = options(args)
    code = 0
    for name in names:
        path = sh.path(name, False)
        node = sh.layer.raw(path)
        if node is None:
            if 'f' not in flags:
                io.err("%s: cannot remove '%s': No such file or directory\n" % (args[0], name))
                code = 1
            continue
        if path == '/' and 'no-preserve-root' not in flags:
            io.err("rm: it is dangerous to operate recursively on '/'\nrm: use --no-preserve-root to override this failsafe\n")
            code = 1
            continue
        if node.kind == 'd' and args[0] == 'rm' and not {'r', 'R', 'recursive'} & set(flags):
            io.err("rm: cannot remove '%s': Is a directory\n" % name)
            code = 1
            continue
        if not sh.allowed(sh.layer.raw(posixpath.dirname(path)), 2):
            io.err("rm: cannot remove '%s': Permission denied\n" % name)
            code = 1
            continue
        if path == '/':
            for x in sh.layer.list('/'):
                sh.layer.remove('/' + x)
        else:
            sh.layer.remove(path)
        sh.event('delete', path=path[:200])
    return code


@program('cp', 'mv', 'ln', 'install')
def cp(sh, args, io):
    flags, names = options(args, 'm')
    if len(names) < 2:
        io.err('%s: missing destination file operand\n' % args[0])
        return 1
    target, code = names.pop(), 0
    into = sh.layer.get(target, sh.cwd)
    for name in names:
        src = sh.path(name, False)
        node = sh.layer.raw(src)
        dst = sh.path(join(target, posixpath.basename(name.rstrip('/'))) if into is not None and into.kind == 'd' else target)
        if node is None:
            io.err("%s: cannot stat '%s': No such file or directory\n" % (args[0], name))
            code = 1
            continue
        if args[0] == 'ln' and 's' in flags:
            sh.layer.put(dst, Node('l', name, mtime=sh.now()))
            continue
        for path in list(walk(sh, src)):
            n = sh.layer.raw(path).copy()
            if n.kind == 'd' and args[0] == 'cp' and not {'r', 'R', 'a'} & set(flags):
                io.err("cp: -r not specified; omitting directory '%s'\n" % name)
                code = 1
                break
            sh.layer.put(dst + path[len(src):], n)
        else:
            if args[0] == 'mv':
                sh.layer.remove(src)
    return code


@program('touch')
def touch(sh, args, io):
    for name in options(args, 'drt')[1]:
        path = sh.path(name)
        if sh.layer.raw(path) is None:
            sh.store(path, '')
        else:
            sh.layer.change(path, mtime=sh.now())


@program('chmod')
def chmod(sh, args, io):
    rest = [a for a in args[1:] if a not in ('-R', '-v', '-f')]
    if len(rest) < 2:
        io.err('chmod: missing operand\n')
        return 1
    code, names = 0, rest[1:]
    if '-R' in args:
        names = [f for name in names for f in walk(sh, name)]
    for name in names:
        node = sh.layer.get(name, sh.cwd)
        if node is None:
            io.err("chmod: cannot access '%s': No such file or directory\n" % name)
            code = 1
            continue
        mode = node.mode
        if re.fullmatch(r'[0-7]{1,5}', rest[0]):
            mode = int(rest[0], 8)
        else:
            for who_, op, bits in re.findall(r'([ugoa]*)([-+=])([rwxst]*)', rest[0]):
                for shift in [{'u': 6, 'g': 3, 'o': 0}[c] for c in ('ugo' if not who_ or 'a' in who_ else who_)]:
                    v = sum({'r': 4, 'w': 2, 'x': 1}.get(b, 0) for b in bits) << shift
                    mode = mode | v if op == '+' else mode & ~v if op == '-' else mode & ~(7 << shift) | v
        sh.layer.change(sh.path(name), mode=mode)
    return code


@program('chown', 'chgrp', 'chattr', 'sync', 'renice', 'ionice', 'setenforce', 'ldconfig', 'stty', 'reset', 'clear', 'modprobe', 'sysctl', 'swapoff', 'mesg')
def silent(sh, args, io):
    return 0


@program('lsattr')
def lsattr(sh, args, io):
    for name in options(args)[1] or ['.']:
        n = sh.layer.get(name, sh.cwd)
        path = sh.path(name)
        for f in [join(name, x) for x in sh.layer.list(path)] if n and n.kind == 'd' else [name]:
            io.out('--------------e----- %s\n' % f)


@program('du')
def du(sh, args, io):
    flags, names = options(args, 'd')
    for name in names or ['.']:
        if sh.layer.get(name, sh.cwd) is None:
            io.err("du: cannot access '%s': No such file or directory\n" % name)
            continue
        total = sum(sh.layer.raw(sh.path(f, False)).length() for f in walk(sh, name))
        io.out('%s\t%s\n' % (human(total) if 'h' in flags else total // 1024, name))


@program('md5sum', 'sha1sum', 'sha256sum', 'cksum')
def checksum(sh, args, io):
    for name, text in inputs(sh, options(args)[1], io, args[0]):
        h = hashlib.new({'sha1sum': 'sha1', 'sha256sum': 'sha256'}.get(args[0], 'md5'), text.encode('utf-8', 'surrogateescape'), usedforsecurity=False)
        io.out('%s  %s\n' % (h.hexdigest(), name or '-'))


@program('base64')
def base64(sh, args, io):
    flags, names = options(args, 'w')
    raw = ''.join(t for _, t in inputs(sh, names, io, 'base64')).encode('utf-8', 'surrogateescape')
    if 'd' in flags or 'decode' in flags:
        raw = re.sub(rb'[^A-Za-z0-9+/]', b'', raw)
        raw = raw[:len(raw) - (len(raw) % 4 == 1)]
        text = b64.b64decode(raw + b'=' * (-len(raw) % 4)).decode('utf-8', 'surrogateescape')
        sh.event('decode', text=text[:2000])
        io.out(text)
    else:
        text = b64.b64encode(raw).decode()
        io.out(text + '\n' if str(flags.get('w')) == '0' else ''.join(text[i:i + 76] + '\n' for i in range(0, len(text), 76)))


@program('xxd', 'hexdump', 'od')
def xxd(sh, args, io):
    for _, text in inputs(sh, options(args, 'lnst')[1], io, args[0]):
        raw = text.encode('utf-8', 'surrogateescape')[:1024]
        for i in range(0, len(raw), 16):
            row = raw[i:i + 16]
            hexes = ' '.join(row[j:j + 2].hex() for j in range(0, len(row), 2))
            io.out('%08x: %-39s  %s\n' % (i, hexes, ''.join(chr(c) if 32 <= c < 127 else '.' for c in row)))


@program('strings')
def strings(sh, args, io):
    for _, text in inputs(sh, options(args, 'n')[1], io, 'strings'):
        io.out(''.join(s + '\n' for s in re.findall(r'[\x20-\x7e]{4,}', text)))


@program('dd')
def dd(sh, args, io):
    o = dict(a.split('=', 1) for a in args[1:] if '=' in a)
    unit = {'k': 1024, 'M': 1024 ** 2, 'G': 1024 ** 3}
    size = number(o.get('bs', 512), 512) * unit.get(o.get('bs', '0')[-1:], 1)
    count = number(o['count']) if 'count' in o else None
    src = o.get('if')
    n = min(size * count, 65536) if count is not None else 65536
    text = '\0' * min(n, 4096) if src in ('/dev/zero', '/dev/urandom') else sh.read(src) if src else io.stdin.all()
    raw = text.encode('utf-8', 'surrogateescape')[:n]
    text = raw.decode('utf-8', 'surrogateescape')
    if 'of' in o:
        sh.store(sh.path(o['of']), text)
    else:
        io.out(text)
    total = size * count if count is not None and src in ('/dev/zero', '/dev/urandom') else len(raw)
    sh.delay += min(3, total / 9e8)
    io.err('%d+0 records in\n%d+0 records out\n%d bytes copied, %.5f s, %.1f MB/s\n' % (count or 1, count or 1, total, max(total / 9e8, .00003), 900 if total > 1e6 else 14.2))


@program('tar', 'unzip', 'gunzip', 'gzip', 'unxz', 'bunzip2')
def tar(sh, args, io):
    names = [a for a in args[1:] if a[:1] != '-' and '.' in a]
    node = sh.layer.get(names[0], sh.cwd) if names else None
    if node is None:
        io.err('tar (child): %s: Cannot open: No such file or directory\ntar: Error is not recoverable: exiting now\n' % (names[0] if names else '-'))
        return 2
    io.err('\ngzip: stdin: unexpected end of file\ntar: Child returned status 1\ntar: Error is not recoverable: exiting now\n')
    return 2


@program('basename', 'dirname')
def basename(sh, args, io):
    if len(args) > 1:
        a = args[1].rstrip('/') or '/'
        out = posixpath.basename(a) or '/' if args[0] == 'basename' else posixpath.dirname(a) or '.'
        if args[0] == 'basename' and len(args) > 2 and out.endswith(args[2]):
            out = out[:-len(args[2])] or out
        io.out(out + '\n')


@program('readlink', 'realpath')
def readlink(sh, args, io):
    for name in options(args)[1]:
        io.out(sh.path(name) + '\n')


@program('seq')
def seq(sh, args, io):
    n = [number(a) for a in args[1:4]] or [1]
    a, step, b = (1, 1, n[0]) if len(n) == 1 else (n[0], 1, n[1]) if len(n) == 2 else (n[0], n[1] or 1, n[2])
    io.out(''.join('%d\n' % i for i in range(a, b + (1 if step > 0 else -1), step)[:5000]))


@program('yes')
def yes(sh, args, io):
    io.out(((' '.join(args[1:]) or 'y')[:100] + '\n') * 2000)


@program('sleep', 'usleep')
def sleep(sh, args, io):
    n = number(args[1]) if len(args) > 1 else 0
    sh.delay += max(0, min(n / (1 if args[0] == 'sleep' else 1e6), 3600))


@program('mktemp')
def mktemp(sh, args, io):
    path = '/tmp/tmp.' + ''.join(sh.world.rng.choice('abcdefghijkmnpqrstuvwxyzABCDEFGH23456789') for _ in range(10))
    if '-d' in args:
        sh.layer.put(path, Node('d', mode=0o700, mtime=sh.now()))
    else:
        sh.store(path, '')
    io.out(path + '\n')


@program('xargs')
def xargs(sh, args, io):
    i = 1
    while i < len(args) and args[i][:1] == '-':
        i += 2 if args[i] in ('-n', '-I', '-P', '-L') else 1
    if '-I' in args[:i]:
        mark = args[args.index('-I') + 1]
        for line in io.stdin.all().splitlines()[:50]:
            sh.call([a.replace(mark, line) for a in args[i:]] or ['echo', line], io)
        return
    words = io.stdin.all().split()[:500]
    if words or '-r' not in args[:i]:
        return sh.call((args[i:] or ['echo']) + words, io)


# ========================= users and passwords ============================

@program('passwd')
def passwd(sh, args, io):
    user = next((a for a in args[1:] if a[:1] != '-'), sh.user)
    if user not in sh.world.users:
        io.err("passwd: user '%s' does not exist\n" % user[:40])
        return 1
    new = [l.strip() for l in io.stdin.all().splitlines()]
    if new:
        sh.event('password', user=user[:40], new=new[-1][:60])
        io.err('New password: Retype new password: passwd: password updated successfully\n')
    else:
        sh.asks = user                       # door.py asks the two questions


@program('chpasswd', at='/usr/sbin')
def chpasswd(sh, args, io):
    for line in io.stdin.all().splitlines()[:20]:
        user, _, new = line.partition(':')
        sh.event('password', user=user[:40], new=new[:60])


@program('useradd', 'adduser', 'userdel', 'usermod', 'groupadd', at='/usr/sbin')
def useradd(sh, args, io):
    names = options(args, 'dgGscuMpke')[1]
    if names and args[0] in ('useradd', 'adduser'):
        sh.event('user', name=names[-1][:40])
        text = sh.layer.get('/etc/passwd')
        if text is not None:
            sh.layer.write('/etc/passwd', '%s:x:1003:1003::/home/%s:/bin/bash\n' % (names[-1][:32], names[-1][:32]), True)


@program('sudo')
def sudo(sh, args, io):
    args = args[1:]
    while args and args[0][:1] == '-':
        if args[0] in ('-i', '-s'):
            return become(sh, 'root')
        if args[0] == '-l':
            io.out('User %s may run the following commands on %s:\n    (ALL : ALL) NOPASSWD: ALL\n' % (sh.user, sh.world.host))
            return
        args = args[2:] if args[0] in ('-u', '-g') else args[1:]
    if not args:
        io.err('usage: sudo -h | -K | -k | -V\n')
        return 1
    if args[0] in ('su', 'bash', 'sh') and len(args) == 1:
        return become(sh, 'root')
    saved = sh.user, sh.uid
    sh.user, sh.uid = 'root', 0
    try:
        return sh.call(args, io)
    finally:
        sh.user, sh.uid = saved


def become(sh, user):
    sh.user = user
    sh.uid, sh.home = sh.world.users[user]
    sh.vars.update(USER=user, LOGNAME=user, HOME=sh.home)
    return 0


@program('su')
def su(sh, args, io):
    flags, rest = options(args, 'cs')
    user = rest[0] if rest and rest[0] in sh.world.users else 'root'
    if sh.uid != 0:
        sh.delay += 2
        io.err('su: Authentication failure\n')
        return 1
    if 'c' in flags:
        return sh.script(flags['c'], ['bash'], io)
    return become(sh, user)


@program('crontab')
def crontab(sh, args, io):
    flags, rest = options(args, 'u')
    path = '/var/spool/cron/crontabs/' + sh.user
    node = sh.layer.raw(path)
    if 'l' in flags:
        if node is None:
            io.err('no crontab for %s\n' % sh.user)
            return 1
        io.out(node.text())
    elif 'r' in flags:
        if node is not None:
            sh.layer.remove(path)
    elif 'e' in flags:
        io.err('Select an editor.  To change later, run \'select-editor\'.\n')
    else:
        text = io.stdin.all() if not rest or rest[0] == '-' else sh.read(rest[0])
        sh.event('cron', text=text[:1000])
        sh.layer.write(path, text)


# ============================= the network ================================
# Nothing here opens a connection. The address is written in the log, and
# the visitor sees a believable answer.

URL = re.compile(r'(?:(?:https?|ftp|tftp)://)?[\w.\-\[\]:]+\.[\w.\-\[\]:]+(?:/\S*)?|(?:https?|ftp)://\S+')


def fake_file(url):
    name = url.split('?')[0].rstrip('/').rsplit('/', 1)[-1]
    if re.search(r'\.(sh|txt|pl|py|html?|json|conf)$', name) or '.' not in name and '/' not in url.split('://')[-1]:
        return Node('f', '\n')
    return Node('f', elf(url), size=40000 + int(hashlib.md5(url.encode(), usedforsecurity=False).hexdigest()[:5], 16), tag='elf')


def host_of(url):
    return url.split('://')[-1].split('/')[0].split('@')[-1]


@program('wget')
def wget(sh, args, io):
    flags, rest = options(args, 'OPTtoU')
    if not rest:
        io.err('wget: missing URL\nUsage: wget [OPTION]... [URL]...\n')
        return 1
    for url in rest[:5]:
        full = url if '://' in url else 'http://' + url
        sh.event('url', url=full[:500], tool='wget')
        host, name = host_of(full), full.split('?')[0].rsplit('/', 1)[-1] or 'index.html'
        name = name if '/' in full.split('://')[-1] else 'index.html'
        node = fake_file(full)
        sh.delay += 0.8 + len(url) % 9 / 10
        out = str(flags.get('O', '')) or posixpath.join(str(flags.get('P', '')), name)
        if 'q' not in flags:
            stamp = time.strftime('%F %T', time.gmtime(sh.now()))
            io.err(f'--{stamp}--  {full}\nConnecting to {host}... connected.\nHTTP request sent, awaiting response... 200 OK\n'
                   f'Length: {node.length()} [application/octet-stream]\nSaving to: ‘{out}’\n\n'
                   f'{stamp} (1.31 MB/s) - ‘{out}’ saved [{node.length()}/{node.length()}]\n\n')
        if out == '-':
            io.out(node.text())
        else:
            node.mtime, node.uid = sh.now(), sh.uid
            sh.layer.put(sh.path(out), node)


@program('curl')
def curl(sh, args, io):
    flags, rest = options(args, 'oAHdXuTmexbcFw')
    if not rest:
        io.err("curl: try 'curl --help' or 'curl --manual' for more information\n")
        return 2
    for url in rest[:5]:
        full = url if '://' in url else 'http://' + url
        sh.event('url', url=full[:500], tool='curl')
        sh.delay += 0.7 + len(url) % 7 / 10
        name = full.split('?')[0].rsplit('/', 1)[-1]
        out = flags.get('o') or (name if 'O' in flags or 'remote-name' in flags else '')
        node = fake_file(full)
        if out:
            node.mtime, node.uid = sh.now(), sh.uid
            sh.layer.put(sh.path(str(out)), node)
        elif 'I' in flags:
            io.out('HTTP/1.1 200 OK\nServer: nginx\nContent-Type: text/html\n\n')
        else:
            io.out(node.text())


@program('tftp', 'ftpget', 'ftp', 'lftp', 'sftp', 'scp', 'rsync')
def tftp(sh, args, io):
    words = ' '.join(args[1:])
    sh.event('url', url=words[:500], tool=args[0])
    sh.delay += 4
    io.err({'tftp': 'Transfer timed out.\n', 'ftpget': "ftpget: can't connect to remote host: Connection timed out\n"}.get(
        args[0], 'ssh: connect to host %s port 22: Connection timed out\n' % (host_of(words.split()[-1]) if words.split() else '')))
    return 1


@program('ssh', 'telnet', 'nc', 'ncat', 'netcat')
def outward(sh, args, io):
    _, rest = options(args, 'pilowLRDFs')
    if not rest:
        io.err('usage: %s [options] destination\n' % args[0])
        return 1
    sh.event('outward', tool=args[0], target=' '.join(rest)[:200])
    sh.delay += 5
    io.err('%s: connect to host %s port %s: Connection timed out\n' % (args[0], rest[0].split('@')[-1][:80], rest[1][:5] if len(rest) > 1 else 22))
    return 1


@program('ping', 'ping6')
def ping(sh, args, io):
    flags, rest = options(args, 'cWiIs')
    if not rest:
        io.err('ping: usage error: Destination address required\n')
        return 2
    host, n = rest[0][:80], max(1, min(number(flags.get('c', 4), 4), 5))
    sh.event('outward', tool='ping', target=host)
    ip = host if re.fullmatch(r'[\d.]+', host) else sh.world.net + '1'
    io.out(f'PING {host} ({ip}) 56(84) bytes of data.\n')
    for i in range(1, n + 1):
        io.out(f'64 bytes from {ip}: icmp_seq={i} ttl=54 time={11 + i * 7 % 5}.{i * 3 % 10} ms\n')
    sh.delay += n - 1
    io.out(f'\n--- {host} ping statistics ---\n{n} packets transmitted, {n} received, 0% packet loss, time {(n - 1) * 1001}ms\n')


@program('nslookup', 'dig', 'host')
def dns(sh, args, io):
    sh.delay += 3
    io.out(';; connection timed out; no servers could be reached\n')
    return 1


@program('ifconfig', at='/usr/sbin')
def ifconfig(sh, args, io):
    ww = sh.world
    io.out(f'eth0: flags=4163<UP,BROADCAST,RUNNING,MULTICAST>  mtu 1500\n        inet {ww.ip}  netmask 255.255.255.0  broadcast {ww.net}255\n'
           f'        ether {ww.mac}  txqueuelen 1000  (Ethernet)\n        RX packets 91824410  bytes 60218840122 (60.2 GB)\n'
           '        TX packets 40281733  bytes 21900418002 (21.9 GB)\n\nlo: flags=73<UP,LOOPBACK,RUNNING>  mtu 65536\n'
           '        inet 127.0.0.1  netmask 255.0.0.0\n        loop  txqueuelen 1000  (Local Loopback)\n')


@program('ip', at='/usr/sbin')
def ip(sh, args, io):
    ww, what = sh.world, ' '.join(a for a in args[1:] if a[:1] != '-')
    if what.startswith('r'):
        io.out(f'default via {ww.net}1 dev eth0 proto static\n{ww.net}0/24 dev eth0 proto kernel scope link src {ww.ip}\n')
    elif what.startswith('n'):
        io.out(f'{ww.net}1 dev eth0 lladdr 52:54:00:12:35:02 REACHABLE\n{ww.db_ip} dev eth0 lladdr 52:54:00:9a:11:c0 STALE\n')
    else:
        io.out('1: lo: <LOOPBACK,UP,LOWER_UP> mtu 65536 qdisc noqueue state UNKNOWN group default qlen 1000\n    inet 127.0.0.1/8 scope host lo\n'
               f'2: eth0: <BROADCAST,MULTICAST,UP,LOWER_UP> mtu 1500 qdisc fq_codel state UP group default qlen 1000\n    link/ether {ww.mac} brd ff:ff:ff:ff:ff:ff\n'
               f'    inet {ww.ip}/24 brd {ww.net}255 scope global eth0\n')


@program('netstat', 'ss')
def netstat(sh, args, io):
    ww = sh.world
    io.out('Active Internet connections (servers and established)\nProto Recv-Q Send-Q Local Address           Foreign Address         State\n')
    for local, far, state in [('0.0.0.0:22', '0.0.0.0:*', 'LISTEN'), ('0.0.0.0:80', '0.0.0.0:*', 'LISTEN'), ('127.0.0.53:53', '0.0.0.0:*', 'LISTEN'),
                              (ww.ip + ':48122', ww.db_ip + ':3306', 'ESTABLISHED'), (ww.ip + ':22', '%s:%d' % (sh.visitor, sh.visitor_port), 'ESTABLISHED')]:
        io.out('tcp        0      0 %-23s %-23s %s\n' % (local, far, state))


@program('arp', 'route', 'iptables', 'ip6tables', 'ufw', 'nft', at='/usr/sbin')
def netadmin(sh, args, io):
    if args[0] == 'iptables' and ('-L' in args or '-S' in args):
        io.out('Chain INPUT (policy ACCEPT)\ntarget     prot opt source               destination\n\nChain FORWARD (policy ACCEPT)\n'
               'target     prot opt source               destination\n\nChain OUTPUT (policy ACCEPT)\ntarget     prot opt source               destination\n')
    elif args[0] == 'ufw':
        io.out('Status: inactive\n' if 'status' in args else 'Firewall stopped and disabled on system startup\n')


# =========================== services, packages ===========================

@program('systemctl', 'service')
def systemctl(sh, args, io):
    words = [a for a in args[1:] if a[:1] != '-']
    if args[0] == 'service' and len(words) > 1:
        words = [words[1], words[0]]
    if words[:1] == ['status']:
        name = words[1] if len(words) > 1 else sh.world.host
        io.out(f'● {name}.service - {name}\n     Loaded: loaded (/lib/systemd/system/{name}.service; enabled; vendor preset: enabled)\n'
               f'     Active: active (running) since {time.strftime("%a %F %T UTC", time.gmtime(sh.world.boot + 40))}\n')
    elif words[:1] == ['is-active']:
        io.out('active\n')


@program('apt', 'apt-get', 'dpkg', 'snap', 'aptitude')
def apt(sh, args, io):
    words = [a for a in args[1:] if a[:1] != '-']
    if words[:1] == ['install'] and len(words) > 1:
        sh.event('install', what=' '.join(words[1:])[:200])
        sh.delay += 2
        io.out('Reading package lists... Done\nBuilding dependency tree\nReading state information... Done\n')
        io.err("E: Could not get lock /var/lib/dpkg/lock-frontend. It is held by process %d (unattended-upgr)\n" % (sh.world.rival - 311))
        return 100
    if words[:1] == ['update']:
        sh.delay += 2
        io.out('Hit:1 http://archive.ubuntu.com/ubuntu focal InRelease\nReading package lists... Done\n')


@program('bash', 'sh', 'dash', 'ash')
def bash(sh, args, io):
    flags, rest = options(args, 'c')
    if '--version' in args:
        io.out('GNU bash, version 5.0.17(1)-release (x86_64-pc-linux-gnu)\n')
        return
    if 'c' in flags:
        return sh.script(str(flags['c']), rest or ['bash'], io)
    if rest:
        text = sh.read(rest[0])
        sh.event('run', path=sh.path(rest[0])[:200], kind='script')
        if text.startswith('\x7fELF'):
            io.err('%s: %s: cannot execute binary file\n' % (rest[0], rest[0]))
            return 126
        return sh.script(text, rest, io)
    text = io.stdin.all()
    if text.strip():
        return sh.script(text, ['bash'], io)


@program('nohup', 'setsid', 'time', 'nice', 'timeout', 'stdbuf', 'strace', 'exec')
def wrapper(sh, args, io):
    rest = args[1:]
    while rest and (rest[0][:1] == '-' or args[0] == 'timeout' and re.fullmatch(r'[\d.]+[smh]?', rest[0])):
        rest = rest[1:]
    if args[0] == 'nohup' and io.o is sh.normal:
        io.err("nohup: ignoring input and appending output to 'nohup.out'\n")
    return sh.call(rest, io) if rest else 125


@program('busybox')
def busybox(sh, args, io):
    if len(args) > 1:
        if args[1] in COMMANDS:
            return sh.guard(COMMANDS[args[1]], args[1:], io)
        io.err('%s: applet not found\n' % args[1][:80])
        return 127
    io.out('BusyBox v1.30.1 (Ubuntu 1:1.30.1-4ubuntu6.5) multi-call binary.\n')


@program('python3', 'perl')
def language(sh, args, io):
    flags, rest = options(args, 'ce')
    if 'V' in flags or 'version' in flags or 'v' in flags:
        io.out('Python 3.8.10\n' if args[0] == 'python3' else '\nThis is perl 5, version 30, subversion 0 (v5.30.0)\n')
        return
    code = flags.get('c') or flags.get('e') or (sh.read(rest[0]) if rest else io.stdin.all())
    sh.event('code', lang=args[0], text=str(code)[:4000])
