"""python3, perl, gcc, git: programs that would run code.

We never run it. We look for the few things visitors really write, such as
os.system("..."), and give those lines to the fake shell.
"""
import re

from .commands import options, program
from .node import DiskError, Node
from . import sums

CALLS = re.compile(r'(?:os\.system|os\.popen|subprocess\.\w+|system|exec|popen|shell_exec|passthru|`)\s*\(?\s*(\[[^\]]*\]|"(?:[^"\\]|\\.)*"|\'(?:[^\'\\]|\\.)*\')')
STRING = re.compile(r'"((?:[^"\\]|\\.)*)"|\'((?:[^\'\\]|\\.)*)\'')


def strings(text):
    return [(a or b).replace('\\n', '\n').replace('\\t', '\t').replace('\\"', '"') for a, b in STRING.findall(text)]


def called(text):
    """The shell lines inside a piece of code."""
    for m in CALLS.finditer(text[:20000]):
        words = strings(m[1])
        if words:
            yield ' '.join(words) if m[1][0] == '[' else words[0]


def python_line(sh, line, names):
    """One line typed at the Python prompt."""
    from .apps import quiet_run
    s, out = line.strip(), ''
    for command in list(called(s))[:5]:
        out += quiet_run(sh, command)
    if out or CALLS.search(s):
        return out + ('0\n' if 'os.system' in s and '=' not in s.split('(')[0] else '')
    if not s or re.match(r'(import|from)\s+[\w.]+', s) or re.match(r'(def|class|for|while|if|try|with)\b', s) or s[0] == '#':
        m = re.match(r'(?:import|from)\s+(\w+)', s)
        if m and m[1] not in KNOWN:
            return 'Traceback (most recent call last):\n  File "<stdin>", line 1, in <module>\nModuleNotFoundError: No module named \'%s\'\n' % m[1]
        return ''
    if (m := re.fullmatch(r'([A-Za-z_]\w*)\s*=(?!=)\s*(.+)', s)):
        if len(names) < 100:
            names[m[1]] = value(m[2], names) or ''
        return ''
    printed = re.fullmatch(r'print\s*\((.*)\)', s, re.S)
    v = value(printed[1] if printed else s, names)
    if v is None:
        name = re.match(r'[A-Za-z_]\w*', s)
        if name and name[0] not in names and name[0] not in KNOWN and '.' not in s.split('(')[0]:
            return 'Traceback (most recent call last):\n  File "<stdin>", line 1, in <module>\nNameError: name \'%s\' is not defined\n' % name[0]
        if not re.search(r'[\w)\]\'"]\s*$', s) or re.search(r'[A-Za-z]\s+[A-Za-z]', re.sub(STRING, '', s)):
            return '  File "<stdin>", line 1\n    %s\n    %s^\nSyntaxError: invalid syntax\n' % (s, ' ' * max(0, len(s) - 1))
        return ''
    text = v
    return (text if printed or re.fullmatch(r'-?[\d.]+', text) and not STRING.fullmatch(s) else "'%s'" % text.replace('\n', '\\n')) + '\n'


KNOWN = set('os sys re time socket subprocess pty json base64 hashlib random math urllib requests platform struct threading string datetime itertools collections functools getpass shutil glob ssl http ctypes select signal'.split())


def value(text, names):
    """A string, a number or a name. None when it is something else."""
    text = text.strip()
    if STRING.fullmatch(text):
        return strings(text)[0]
    if text in names:
        return names[text]
    if re.fullmatch(r'[\d\s+*/%()-]{1,80}', text) and re.search(r'\d', text):
        return str(sums.math(text.replace('//', '/')))
    return None


def told(sh, perl):
    """What people print to learn where they are: expression -> answer."""
    w, s = sh.world, sh.world.system
    if perl:
        a, b, c = s.perl.split('.')
        return {'$^V': 'v' + s.perl, '$]': '%s.%03d%03d' % (a, int(b), int(c)), '$^O': 'linux', '$$': str(sh.current), '$<': str(sh.uid), '$>': str(sh.uid)}
    glibc = {'ubuntu20': '2.29'}.get(s.id, '%d.%d' % s.glibc)
    build = {'ubuntu20': '[GCC 9.4.0]', 'ubuntu22': '[GCC 11.4.0]', 'rocky8': '[GCC 8.5.0 20210514 (Red Hat 8.5.0-22)]'}.get(s.id, '[GCC 10.2.1 20210110]')
    return {'platform.platform()': 'Linux-%s-x86_64-with-glibc%s' % (s.kernel, glibc), 'platform.system()': 'Linux', 'platform.release()': s.kernel, 'platform.version()': s.build, 'platform.machine()': 'x86_64', 'platform.node()': w.host, 'platform.python_version()': s.python, 'platform.processor()': 'x86_64',
            'sys.version': '%s (default, Mar 18 2025, 20:04:55) \n%s' % (s.python, build), 'sys.version_info[0]': s.python[0], 'sys.version_info.major': s.python[0], 'sys.platform': 'linux', 'sys.executable': '/usr/bin/python3', 'os.name': 'posix', 'os.getuid()': str(sh.uid), 'os.geteuid()': str(sh.uid), 'os.getpid()': str(sh.current),
            'os.getcwd()': sh.cwd, 'os.cpu_count()': str(w.cores), 'multiprocessing.cpu_count()': str(w.cores), 'socket.gethostname()': w.host, 'os.uname()[1]': w.host, 'os.uname().nodename': w.host, 'getpass.getuser()': sh.user, 'time.time()': '%.6f' % sh.now(), 'int(time.time())': '%d' % sh.now(),
            'os.uname()': "posix.uname_result(sysname='Linux', nodename='%s', release='%s', version='%s', machine='x86_64')" % (w.host, s.kernel, s.build)}


@program('python3', 'perl', on='debian redhat')
def language(sh, args, io):
    flags, rest = options(args, 'ce')
    perl, s = args[0] == 'perl', sh.world.system
    if 'V' in flags or 'version' in flags or perl and 'v' in flags:
        a, b, c = s.perl.split('.')
        io.out('Python %s\n' % s.python if not perl else '\nThis is perl %s, version %s, subversion %s (v%s) built for x86_64-linux-gnu-thread-multi\n(with 58 registered patches, see perl -V for more detail)\n\nCopyright 1987-2020, Larry Wall\n' % (a, b, c, s.perl))
        return 0
    code = flags.get('c') or flags.get('e')
    if not code and not rest and sh.live(io) and not perl:
        from .apps import python
        sh.app = python(sh)
        return 0
    if not code:
        try:
            code = sh.read(rest[0]) if rest and rest[0] != '-' else io.stdin.all()
        except DiskError as e:
            io.err("%s: can't open file '%s': [Errno 2] No such file or directory\n" % (args[0], rest[0]) if not perl else 'Can\'t open perl script "%s": No such file or directory\n' % rest[0])
            return 2 if 'No such' in str(e) else 1
    code = str(code)
    sh.event('code', lang=args[0], text=code[:4000])
    sh.clues(args[0] + ' code' if 'e' in flags or 'c' in flags or not rest else rest[0], code)
    shell = re.search(r'pty\.spawn\(\s*[\'"\[]+([/\w]+)', code)
    if shell and sh.tty:
        from .apps import inner
        sh.next = inner(sh, shell[1])
        return 0
    far = re.search(r'connect\(\s*\(?\s*[\'"]([\w.-]+)[\'"]\s*,\s*(\d+)', code)
    if far:
        sh.event('outward', tool=args[0], target='%s:%s' % far.groups())
        sh.delay += 6
        io.err('Traceback (most recent call last):\n  File "<string>", line 1, in <module>\nTimeoutError: [Errno 110] Connection timed out\n' if not perl else '')
        return 1
    for command in list(called(code))[:10]:
        sh.script(command, ['sh'], io)
    facts = told(sh, perl)
    for m in re.finditer(r'\bprint\b\s*\(?\s*((?:"(?:[^"\\]|\\.)*"|\'(?:[^\'\\]|\\.)*\')|\$[\^\]$<>]\w?|(?:int\()?[a-z]+\.\w+(?:\(\))?(?:\[\d\]|\.\w+)?\)?)', code[:20000]):
        if m[1][0] in '"\'':
            text = strings(m[1])[0]
            if perl and m[1][0] == '"' and '$' in text:
                text = re.sub(r'\$[\^\]$<>]\w?', lambda v: str(facts.get(v[0], v[0])), text)
            io.out(text + ('\n' if not perl else ''))
        else:
            said = facts.get(m[1], facts.get(m[1][:-1] if m[1][-1] == ')' else '', None))
            io.out('' if said is None else said + ('\n' if not perl else ''))
    found = re.fullmatch(r'\s*print\s*\(?\s*([\d\s+*/%()-]{1,80}?)\)?\s*;?\s*', code)
    if found and re.search(r'\d', found[1]):
        text = found[1] + ')' * (found[1].count('(') - found[1].count(')'))
        io.out(str(sums.math(text)) + ('\n' if not perl else ''))


@program('gcc', 'cc', 'make', on='gpu build nowhere')
def gcc(sh, args, io):
    flags, rest = options(args, 'oIlLDWfOm')
    if 'version' in flags:
        io.out('gcc (Ubuntu 9.4.0-1ubuntu1~20.04.2) 9.4.0\nCopyright (C) 2019 Free Software Foundation, Inc.\n' if args[0] != 'make' else 'GNU Make 4.2.1\n')
        return 0
    if args[0] == 'make':
        if sh.layer.get('Makefile', sh.cwd) is None:
            io.err('make: *** No targets specified and no makefile found.  Stop.\n')
            return 2
        sh.event('code', lang='make', text=sh.read('Makefile')[:4000])
        sh.delay += 2
        io.out("make: Nothing to be done for 'all'.\n")
        return 0
    if not rest:
        io.err('gcc: fatal error: no input files\ncompilation terminated.\n')
        return 1
    for name in rest[:5]:
        try:
            text = sh.read(name)
        except DiskError:
            io.err('gcc: error: %s: No such file or directory\ngcc: fatal error: no input files\ncompilation terminated.\n' % name)
            return 1
        sh.event('code', lang='c', text=text[:4000])
    sh.delay += .6
    from .world import elf
    sh.layer.put(sh.path(str(flags.get('o', 'a.out'))), Node('f', elf(rest[0]), 0o755, sh.uid, sh.uid, sh.now(), size=16696 + len(rest[0]) * 8, tag='elf'))


@program('git', on='web build gpu files nowhere')
def git(sh, args, io):
    words = options(args)[1]
    if '--version' in args:
        io.out('git version %s\n' % sh.world.system.git)
    elif words[:1] == ['clone'] and len(words) > 1:
        sh.event('url', url=words[1][:500], tool='git', name=words[1].rstrip('/').rsplit('/', 1)[-1][:120])
        name = re.sub(r'\.git$', '', words[-1].rstrip('/').rsplit('/', 1)[-1])
        io.err("Cloning into '%s'...\n" % name)
        sh.delay += 5
        io.err("fatal: unable to access '%s': Received HTTP code 403 from proxy after CONNECT\n" % words[1])
        return 128
    elif words[:1] == ['config'] and '-l' in args + ['-l'] * ('--list' in args):
        io.out('user.name=deploy\nuser.email=deploy@borealine.internal\n')
    elif words:
        if sh.layer.get('.git', sh.cwd) is None and sh.layer.get('composer.json', sh.cwd) is None and sh.layer.get('docker-compose.yml', sh.cwd) is None:
            io.err('fatal: not a git repository (or any of the parent directories): .git\n')
            return 128
        io.out({'status': 'On branch main\nYour branch is up to date with \'origin/main\'.\n\nnothing to commit, working tree clean\n', 'branch': '* main\n', 'log': 'commit %s\nAuthor: petra <petra@borealine.internal>\nDate:   Tue Nov 24 09:12:40 2026 +0000\n\n    Fix rounding in customs totals\n' % sh.world.hexes('git', 40),
                'remote': 'origin\tgit@git.borealine.internal:freight/%s.git (fetch)\n' % sh.cwd.rsplit('/', 1)[-1], 'pull': 'Already up to date.\n'}.get(words[0], ''))
    else:
        io.out('usage: git [--version] [--help] [-C <path>] <command> [<args>]\n')
        return 1


@program('php', on='web')
def php(sh, args, io):
    flags, rest = options(args, 'r')
    if 'v' in flags:
        io.out('PHP 7.4.3-4ubuntu2.29 (cli) (built: Mar 25 2025 18:57:03) ( NTS )\nCopyright (c) The PHP Group\nZend Engine v3.4.0, Copyright (c) Zend Technologies\n    with Zend OPcache v7.4.3-4ubuntu2.29, Copyright (c), by Zend Technologies\n')
        return 0
    code = str(flags.get('r') or (sh.read(rest[0]) if rest else io.stdin.all()))
    sh.event('code', lang='php', text=code[:4000])
    if rest[:1] == ['artisan']:
        io.out('Laravel Framework 8.83.27\n')
        return 0
    for command in list(called(code))[:5]:
        sh.script(command, ['sh'], io)
    for m in re.finditer(r'\becho\b\s*("(?:[^"\\]|\\.)*"|\'(?:[^\'\\]|\\.)*\')', code):
        io.out(strings(m[1])[0])


@program('ansible', 'ansible-playbook', on='build')
def ansible(sh, args, io):
    sh.event('outward', tool=args[0], target=' '.join(args[1:])[:200])
    names = [f['host'] for r, f in sorted(sh.world.co.facts.items()) if r in ('web', 'corp', 'db')]
    if '--version' in args:
        io.out('%s 2.10.8\n  config file = None\n  python version = 3.10.12\n' % args[0])
        return 0
    sh.delay += 2
    if args[0] == 'ansible':
        io.out(''.join('%s | SUCCESS => {\n    "changed": false,\n    "ping": "pong"\n}\n' % n for n in names))
        return 0
    io.out('\nPLAY [all] ' + '*' * 60 + '\n\nTASK [Gathering Facts] ' + '*' * 48 + '\n' + ''.join('ok: [%s]\n' % n for n in names))
    for task in ('common : Install base packages', 'common : Set ntp server', 'monitoring : Start exporter'):
        sh.delay += 1
        io.out('\nTASK [%s] ' % task + '*' * max(4, 62 - len(task)) + '\n' + ''.join('ok: [%s]\n' % n for n in names))
    io.out('\nPLAY RECAP ' + '*' * 60 + '\n' + ''.join('%-26s : ok=4    changed=0    unreachable=0    failed=0    skipped=0    rescued=0    ignored=0\n' % n for n in names) + '\n')
