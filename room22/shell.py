"""Pretends to be bash.

It walks through the tree made by parse.py and calls our own Python
functions from commands.py. It never starts a program, never opens a real
file and never opens a network connection. tests/test_safety.py checks that
the code cannot even import the modules that would allow it.

Every visitor has budgets (time, steps, output, memory). When one is used
up, SessionOver ends that visit and nobody else notices.
"""
import contextlib
import fnmatch
import re
import signal
import time

from .disk import DiskError, Node, join
from .parse import Incomplete, Parser, ShellSyntax

MAX_STEPS = 4000             # commands and loop turns in one line
MAX_LOOPS = 200              # turns of one while loop
MAX_OUTPUT = 256 * 1024      # characters one line may print
MAX_TEXT = 64 * 1024         # characters in one variable or pipe
MAX_FIELDS = 2000            # words after $x and * are replaced
MAX_TIME = 0.6               # seconds one line may keep the server busy
MAX_WAIT = 12                # seconds one line may make us wait (sleep, wget)


class SessionOver(Exception):
    pass


class Leave(Exception):
    """The visitor typed exit."""


class LoopJump(Exception):
    def __init__(self, kind):
        self.kind = kind


class In:
    """Text waiting to be read (stdin). Loops share it line by line."""

    def __init__(self, text=''):
        self.text, self.pos = text, 0

    def all(self):
        rest, self.pos = self.text[self.pos:], len(self.text)
        return rest

    def line(self):
        if self.pos >= len(self.text):
            return None
        end = self.text.find('\n', self.pos)
        end = len(self.text) if end < 0 else end + 1
        out, self.pos = self.text[self.pos:end], end
        return out


class Pipe:
    """Collects text inside $(...) or between two commands."""

    def __init__(self):
        self.parts, self.size = [], 0

    def write(self, text):
        self.size += len(text)
        if self.size <= MAX_TEXT:
            self.parts.append(text)

    def text(self):
        return ''.join(self.parts)


class ToFile:
    def __init__(self, shell, path):
        self.shell, self.path = shell, path

    def write(self, text):
        self.shell.store(self.path, text, append=True)


class Screen:
    """What the visitor sees: 1 is normal text, 2 is errors."""

    def __init__(self, shell, fd):
        self.shell, self.fd = shell, fd

    def write(self, text):
        sh = self.shell
        sh.printed += len(text)
        if sh.printed > MAX_OUTPUT:
            raise SessionOver('too much output')
        sh.shown.append((self.fd, text))


class Nowhere:
    def write(self, text):
        pass


class IO:
    """The three standard streams of one command."""

    def __init__(self, stdin, out, err):
        self.stdin, self.o, self.e = stdin, out, err

    def out(self, text):
        self.o.write(text)

    def err(self, text):
        self.e.write(text)


class Shell:
    strict = False                   # the tests turn this on

    def __init__(self, world, layer, user='root', event=None, tty=False, came_from=('192.0.2.1', 40022)):
        from .commands import COMMANDS, BUILTINS
        self.commands, self.builtins = COMMANDS, BUILTINS
        self.world, self.layer, self.user, self.tty = world, layer, user, tty
        self.visitor, port = came_from             # a real server shows visitors their own address
        self.event = event or (lambda kind, /, **data: None)
        self.uid, self.home = world.users.get(user, (1000, '/home/' + user))
        self.cwd = self.home if layer.raw(self.home) else '/'
        self.vars = {'HOME': self.home, 'USER': user, 'LOGNAME': user, 'SHELL': '/bin/bash', 'PWD': self.cwd,
                     'PATH': world_path(), 'LANG': 'en_US.UTF-8', 'SHLVL': '1', 'IFS': ' \t\n'}
        self.vars['SSH_CLIENT'] = '%s %d 22' % came_from
        self.vars['SSH_CONNECTION'] = '%s %d %s 22' % (self.visitor, port, world.ip)
        self.visitor_port = port
        if tty:
            self.vars['TERM'] = 'xterm-256color'
            self.vars['SSH_TTY'] = '/dev/pts/0'
        self.exported = set(self.vars) - {'IFS'}
        self.funcs, self.args, self.name = {}, [], 'bash'
        self.status, self.level, self.delay, self.steps = 0, 0, 0.0, 0
        self.history, self.dead, self.asks = [], set(), None
        self.pid = world.rng.randint(20000, 60000)
        self.fields_used = 0
        self.normal, self.errors = Screen(self, 1), Screen(self, 2)

    # --- one line, from start to finish ----------------------------------
    def run(self, text, stdin=''):
        """Run one line. Returns ([(1 or 2, text)...], seconds to wait first)."""
        self.shown, self.printed, self.steps, self.delay = [], 0, 0, 0.0
        self.fields_used = 0
        self.layer.touched = time.time()
        with time_limit():
            tree = Parser(text[:65536]).program()    # may raise Incomplete
            try:
                self.walk(tree, IO(In(stdin), self.normal, self.errors))
            except LoopJump:
                pass
        return self.shown, min(self.delay, MAX_WAIT)

    def now(self):
        """Our clock moves during a fake sleep, so "sleep 5" looks honest."""
        return time.time() + self.delay

    def step(self):
        self.steps += 1
        if self.steps > MAX_STEPS:
            raise SessionOver('too many steps')

    # --- walking the tree ------------------------------------------------
    def walk(self, node, io):
        self.step()
        return getattr(self, 'do_' + node[0])(node, io)

    def do_list(self, node, io):
        go = True
        for item, op in node[1]:
            if go:
                self.walk(item, io)
                if op == '&':
                    self.pid += self.world.rng.randint(1, 9)
                    if self.tty and self.level == 0:
                        io.err('[1] %d\n' % self.pid)
                    self.status = 0
            go = self.status == 0 if op == '&&' else self.status != 0 if op == '||' else True
        return self.status

    def do_pipe(self, node, io):
        nodes, negate = node[1], node[2]
        stdin = io.stdin
        for n in nodes[:-1]:
            pipe = Pipe()
            self.inside(n, IO(stdin, pipe, io.e))
            stdin = In(pipe.text())
        if len(nodes) > 1:
            self.inside(nodes[-1], IO(stdin, io.o, io.e))
        else:
            self.walk(nodes[0], io)
        if negate:
            self.status = 0 if self.status else 1
        return self.status

    def inside(self, node, io):
        """A part of a pipe or $(...): changes to variables stay inside."""
        self.level += 1
        if self.level > 40:
            raise SessionOver('too deep')
        saved = self.cwd, dict(self.vars), self.args
        try:
            return self.walk(node, io)
        except Leave:
            return self.status
        finally:
            self.cwd, self.vars, self.args = saved
            self.level -= 1

    def do_group(self, node, io):
        return self.walk(node[1], self.redirected(node[2], io))

    def do_if(self, node, io):
        io = self.redirected(node[3], io)
        for test, body in node[1]:
            if self.walk(test, io) == 0:
                return self.walk(body, io)
        self.status = 0
        return self.walk(node[2], io) if node[2] else 0

    def do_for(self, node, io):
        io = self.redirected(node[4], io)
        for value in self.fields(node[2]):
            self.vars[node[1]] = value
            if self.turn(node[3], io):
                break
        return self.status

    def do_while(self, node, io):
        io = self.redirected(node[4], io)
        for _ in range(MAX_LOOPS):
            if (self.walk(node[1], io) == 0) == node[3] or self.turn(node[2], io):
                self.status = 0
                return 0
        raise SessionOver('endless loop')

    def turn(self, body, io):
        try:
            self.walk(body, io)
        except LoopJump as j:
            return j.kind == 'break'
        return False

    def do_func(self, node, io):
        self.funcs[node[1]] = node[2]
        self.status = 0
        return 0

    def do_cmd(self, node, io):
        _, assigns, words, redirects = node
        try:
            io = self.redirected(redirects, io)
        except DiskError as e:
            io.err('%s: %s\n' % (self.prefix(), e))
            self.status = 1
            return 1
        args = self.fields(words)
        values = [(name, self.one(word)) for name, word in assigns]
        if not args:
            self.vars.update(values)
            self.status = self.status if any(p[0] == 'sub' for _, w in assigns for p in w) else 0
            return self.status
        saved = {n: self.vars.get(n) for n, _ in values}
        self.vars.update(values)
        try:
            self.status = self.call(args, io) or 0
        finally:
            for n, v in saved.items():
                self.vars.pop(n, None) if v is None else self.vars.__setitem__(n, v)
        return self.status

    # --- calling a command -----------------------------------------------
    def prefix(self):
        return 'bash' if self.name == 'bash' else self.name + ': line 1'

    def call(self, args, io):
        self.step()
        name = args[0]
        if name in self.funcs:
            saved, self.args = self.args, args[1:]
            self.level += 1
            if self.level > 40:
                raise SessionOver('too deep')
            try:
                return self.walk(self.funcs[name], io)
            finally:
                self.args, self.level = saved, self.level - 1
        if name in self.builtins:
            return self.guard(self.builtins[name], args, io)
        path = self.find(name)
        node = self.layer.get(path) if path else None
        if node is None:
            self.event('unknown', name=name[:80])
            words = 'No such file or directory' if '/' in name else 'command not found'
            io.err('%s: %s: %s\n' % (self.prefix(), name, words))
            return 127
        if node.kind == 'd':
            io.err('%s: %s: Is a directory\n' % (self.prefix(), name))
            return 126
        if not node.mode & 0o111:
            io.err('%s: %s: Permission denied\n' % (self.prefix(), name))
            return 126
        if node.cmd in self.commands:
            return self.guard(self.commands[node.cmd], args, io)
        return self.execute(path, node, args, io)

    def guard(self, func, args, io):
        try:
            return func(self, args, io)
        except DiskError as e:
            io.err('%s: %s\n' % (args[0], e))
            return 1
        except (SessionOver, Leave, LoopJump, ShellSyntax, Incomplete, RecursionError, MemoryError):
            raise
        except Exception as e:               # our own mistake: look like a crash, stay up
            if self.strict:
                raise
            self.event('bug', what='%s: %s: %s' % (args[0][:40], type(e).__name__, str(e)[:120]))
            io.err('Segmentation fault (core dumped)\n')
            return 139

    def execute(self, path, node, args, io):
        """Somebody starts a file they brought. We only pretend."""
        text = node.text()
        self.event('run', path=path[:200], kind='program' if text.startswith('\x7fELF') else 'script')
        if text.startswith('\x7fELF'):
            io.err('%s: %s: cannot execute binary file: Exec format error\n' % (self.prefix(), args[0]))
            return 126
        return self.script(text, args, io)

    def script(self, text, args, io):
        self.level += 1
        if self.level > 12:
            raise SessionOver('too deep')
        saved = self.args, self.name
        self.args, self.name = args[1:], args[0]
        try:
            return self.walk(Parser(text[:65536]).program(), io)
        except (ShellSyntax, Incomplete) as e:
            io.err('%s: %s\n' % (self.prefix(), e or 'syntax error: unexpected end of file'))
            return 2
        except Leave:
            return self.status
        finally:
            self.args, self.name = saved
            self.level -= 1

    def find(self, name):
        if '/' in name:
            path = self.path(name)
            return path if self.layer.raw(path) else None
        for folder in self.vars.get('PATH', '').split(':')[:20]:
            path = self.path(folder.rstrip('/') + '/' + name) if folder else None
            node = self.layer.raw(path) if path else None
            if node is not None and node.kind == 'f' and node.mode & 0o111:
                return path
        return None

    # --- files -----------------------------------------------------------
    def path(self, name, last=True):
        if name == '~' or name.startswith('~/'):
            name = self.home + name[1:]
        return self.layer.resolve(name, self.cwd, last)

    def allowed(self, node, bit):
        if self.uid == 0:
            return True
        shift = 6 if node.uid == self.uid else 3 if node.gid == self.uid else 0
        return bool(node.mode >> shift & bit)

    def read(self, name):
        path = self.path(name)
        node = self.layer.raw(path)
        if node is None:
            raise DiskError('%s: No such file or directory' % name)
        if node.kind == 'd':
            raise DiskError('%s: Is a directory' % name)
        if not self.allowed(node, 4):
            raise DiskError('%s: Permission denied' % name)
        if node.tag == 'bait':
            self.event('bait', path=path)
        return node.text()

    def store(self, path, text, append=False):
        old = self.layer.raw(path)
        parent = self.layer.raw(path.rsplit('/', 1)[0] or '/')
        if not self.allowed(old or parent or Node(), 2):
            raise DiskError('%s: Permission denied' % path)
        self.layer.write(path, text, append, self.uid)
        if text and not (old is not None and old.kind == 'c'):
            self.event('write', path=path[:200], text=text[:4000], size=len(text))

    def redirected(self, redirects, io):
        if not redirects:
            return io
        io = IO(io.stdin, io.o, io.e)
        for fd, op, word in redirects:
            if op == '<<<<':
                io.stdin = In(self.one(word))
                continue
            name = self.one(word)
            if op == '<<<':
                io.stdin = In(name + '\n')
            elif op == '<':
                try:
                    io.stdin = In(self.read(name))
                except DiskError as e:
                    raise e
            elif op in ('>&', '<&') and (name.isdigit() or name == '-'):
                target = Nowhere() if name == '-' else io.o if name == '1' else io.e
                if fd == '2':
                    io.e = target
                else:
                    io.o = target
            else:
                sink = self.sink(name, '>>' in op)
                if op in ('&>', '&>>', '>&'):
                    io.o = io.e = sink
                elif fd == '2':
                    io.e = sink
                elif fd in ('', '1'):
                    io.o = sink
        return io

    def sink(self, name, append):
        path = self.path(name)
        node = self.layer.raw(path)
        if node is not None and node.kind == 'c':
            return Nowhere()
        if node is not None and node.kind == 'd':
            raise DiskError('%s: Is a directory' % name)
        if self.layer.raw(path.rsplit('/', 1)[0] or '/') is None:
            raise DiskError('%s: No such file or directory' % name)
        if node is None or not append:
            try:
                self.store(path, '')
            except DiskError as e:
                raise DiskError('%s: %s' % (name, str(e).rsplit(': ', 1)[-1])) from None
        return ToFile(self, path)

    # --- turning words into arguments ------------------------------------
    def one(self, word):
        """A word as one piece of text (no splitting): x="$y", > file."""
        text = ''.join(self.part(p) for p in word)
        if word and word[0][0] == 'lit' and not word[0][2] and text.startswith('~') and text[1:2] in ('', '/'):
            text = self.home + text[1:]
        return self.short(text)

    def short(self, text):
        if len(text) > MAX_TEXT:
            raise SessionOver('text too long')
        return text

    def fields(self, words):
        out = []
        for word in words:
            out.extend(self.split(word))
            if len(out) > MAX_FIELDS:
                raise SessionOver('too many words')
        return out

    def split(self, word):
        if len(word) == 1 and word[0][0] == 'lit' and not word[0][2]:
            text = word[0][1]
            if '{' in text:
                return [f for t in braces(text) for f in self.glob(self.tilde(t), t)]
            return self.glob(self.tilde(text), text)
        done, now, pattern, some = [], '', '', False
        for i, p in enumerate(word):
            if p[0] == 'var' and p[1] == '@' and p[-1]:
                for j, a in enumerate(self.args):
                    if j:
                        done.append((now, pattern))
                        now = pattern = ''
                    now, pattern, some = now + a, pattern + escape(a), True
                continue
            text = self.short(self.part(p))
            if p[-1]:                                   # quoted: keep as it is
                now, pattern, some = now + text, pattern + escape(text), True
            elif p[0] == 'lit':
                text = self.tilde(text) if i == 0 else text
                now, pattern, some = now + text, pattern + text, True
            else:                                       # split on blanks
                bits = re.split(r'[ \t\n]+', text)
                for j, bit in enumerate(bits):
                    if j and some:
                        done.append((now, pattern))
                        now, pattern, some = '', '', False
                    if bit:
                        now, pattern, some = now + bit, pattern + bit, True
        if some:
            done.append((now, pattern))
        self.fields_used += len(done)
        if self.fields_used > MAX_FIELDS * 4:
            raise SessionOver('too many words')
        return [f for text, pat in done for f in self.glob(text, pat)]

    def tilde(self, text):
        return self.home + text[1:] if text[:1] == '~' and text[1:2] in ('', '/') else text

    def glob(self, text, pattern):
        if not any(c in pattern for c in '*?[') or len(pattern) > 300:
            return [text]
        pattern = self.tilde(pattern)
        found = ['/'] if pattern.startswith('/') else ['']
        for part in [p for p in pattern.split('/') if p]:
            nxt = []
            for base in found:
                if not any(c in part for c in '*?['):
                    path = base + part.replace('\\', '')
                    if self.layer.get(path, self.cwd, False) is not None:
                        nxt.append(path + '/')
                    continue
                folder = self.path(base or '.')
                for name in self.layer.list(folder):
                    self.step()
                    if (name[0] != '.' or part[0] == '.') and fnmatch.fnmatchcase(name, part):
                        nxt.append(base + name + '/')
            found = nxt[:500]
        return [f.rstrip('/') or '/' for f in found] or [text]

    def part(self, p):
        if p[0] == 'lit':
            return p[1]
        if p[0] == 'sub':
            pipe = Pipe()
            self.inside(p[1], IO(In(''), pipe, self.errors))
            return pipe.text().rstrip('\n')
        if p[0] == 'math':
            return str(math(''.join(self.part(q) for q in p[1]), self.vars))
        _, name, op, word, _ = p
        value = self.value(name)
        if op == 'len':
            return str(len(value or ''))
        if op:
            other = ''.join(self.part(q) for q in word)
            empty = not value if op[0] == ':' else value is None
            if op in (':-', '-'):
                return other if empty else value
            if op in (':=', '='):
                if empty:
                    self.vars[name] = value = self.short(other)
                return value
            if op in (':+', '+'):
                return '' if empty else other
            if op in ('%', '%%', '#', '##') and value:
                return trim(value, op, other)
            if op in ('/', '//') and value:
                old, _, new = other.partition('/')
                return self.short(value.replace(old, new, 1 if op == '/' else -1)) if old else value
            if op == ':' and value:
                m = re.fullmatch(r' ?(-?\d{1,6})(?::(\d{1,6}))?', other)
                return value[int(m[1]):][:int(m[2])] if m and m[2] else value[int(m[1]):] if m else value
        return value or ''

    def value(self, name):
        if name == '?':
            return str(self.status)
        if name == '$':
            return str(self.pid)
        if name == '!':
            return str(self.pid + 1)
        if name == '#':
            return str(len(self.args))
        if name in ('@', '*'):
            return ' '.join(self.args)
        if name.isdigit():
            n = int(name)
            return self.name if n == 0 else self.args[n - 1] if n <= len(self.args) else None
        if name == 'RANDOM':
            return str(self.world.rng.randint(0, 32767))
        if name == 'PWD':
            return self.cwd
        if name in ('UID', 'EUID'):
            return str(self.uid)
        if name == 'HOSTNAME':
            return self.world.host
        if name == 'SECONDS':
            return str(int(self.now()) % 1000)
        return self.vars.get(name)


@contextlib.contextmanager
def time_limit():
    """Everything that reads attacker text runs inside this."""
    def too_long(signum, frame):
        raise SessionOver('took too long')
    previous = signal.signal(signal.SIGALRM, too_long)
    signal.setitimer(signal.ITIMER_REAL, MAX_TIME)
    try:
        yield
    except (RecursionError, MemoryError):
        raise SessionOver('too deep') from None
    finally:
        signal.setitimer(signal.ITIMER_REAL, 0)
        signal.signal(signal.SIGALRM, previous)


def finished(text):
    """False when a real shell would show "> " and wait for more."""
    try:
        with time_limit():
            Parser(text).program()
    except Incomplete:
        return False
    except ShellSyntax:
        pass
    return True


def world_path():
    from .world import PATH
    return PATH


def escape(text):
    return re.sub(r'([*?\[])', r'[\1]', text)


def trim(value, op, pattern):
    if len(value) > 4096:
        return value
    rx = re.compile(fnmatch.translate(pattern[:200]))
    cuts = range(len(value) + 1) if op in ('#', '%%') else range(len(value), -1, -1)
    for n in cuts:
        if op[0] == '#' and rx.match(value[:n]):
            return value[n:]
        if op[0] == '%' and rx.match(value[n:]):
            return value[:n]
    return value


def braces(text, left=64):
    m = re.search(r'\{([^{}]*)\}', text)
    if not m or left <= 0:
        return [text]
    span = re.fullmatch(r'(-?\d{1,5})\.\.(-?\d{1,5})', m[1])
    if span:
        a, b = int(span[1]), int(span[2])
        items = [str(n) for n in range(a, b + (1 if b >= a else -1), 1 if b >= a else -1)][:500]
    elif ',' in m[1]:
        items = m[1].split(',')[:100]
    else:
        return [text]
    out = []
    for item in items:
        out.extend(braces(text[:m.start()] + item + text[m.end():], left - 1))
        if len(out) > 1000:
            break
    return out[:1000]


TOKENS = re.compile(r'\s*(\d{1,18}|[A-Za-z_]\w*|\*\*|<<|>>|<=|>=|==|!=|&&|\|\||[-+*/%()<>!&|^~])')
LEVELS = [('||',), ('&&',), ('|',), ('^',), ('&',), ('==', '!='), ('<', '>', '<=', '>='), ('<<', '>>'), ('+', '-'), ('*', '/', '%'), ('**',)]


def math(text, names):
    """$((...)) with 64-bit numbers. Written by hand so it needs no eval."""
    if len(text) > 500:
        return 0
    tokens, i = [], 0
    text = text.strip()
    while i < len(text):
        m = TOKENS.match(text, i)
        if not m:
            return 0
        tokens.append(m[1])
        i = m.end()
    pos = 0

    def wrap(n):
        return (n + 2 ** 63) % 2 ** 64 - 2 ** 63

    def value():
        nonlocal pos
        if pos >= len(tokens):
            return 0
        t = tokens[pos]
        pos += 1
        if t == '(':
            n = level(0)
            pos += 1
            return n
        if t in ('-', '+', '!', '~'):
            n = value()
            return {'-': -n, '+': n, '!': int(not n), '~': ~n}[t]
        if t[0].isdigit():
            return int(t)
        raw = str(names.get(t, '0') or '0')
        return int(raw) if re.fullmatch(r'-?\d{1,18}', raw) else 0

    def level(k):
        nonlocal pos
        if k == len(LEVELS):
            return value()
        a = level(k + 1)
        while pos < len(tokens) and tokens[pos] in LEVELS[k]:
            op = tokens[pos]
            pos += 1
            b = level(k + 1)
            if op in '/%':
                if b == 0:
                    return 0
                q = abs(a) // abs(b) * (1 if (a < 0) == (b < 0) else -1)
                a = q if op == '/' else a - q * b
            elif op == '**':
                a = pow(a, max(0, min(b, 64)))
            else:
                a = {'||': lambda: int(bool(a or b)), '&&': lambda: int(bool(a and b)), '|': lambda: a | b, '^': lambda: a ^ b,
                     '&': lambda: a & b, '==': lambda: int(a == b), '!=': lambda: int(a != b), '<': lambda: int(a < b),
                     '>': lambda: int(a > b), '<=': lambda: int(a <= b), '>=': lambda: int(a >= b), '<<': lambda: a << (b & 63),
                     '>>': lambda: a >> (b & 63), '+': lambda: a + b, '-': lambda: a - b, '*': lambda: a * b}[op]()
            a = wrap(a)
        return a

    return level(0)
