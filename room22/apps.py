"""Programs that talk with the visitor: editors, "top", passwords, "mysql>".

Each one is a generator. It gives the door something to do and gets the
answer back:

    'text'          show this
    Ask('Name: ')   read a line; the answer is the text, or None for Ctrl+D
    Key(3)          read one key, or '' when nothing came in 3 seconds
    Rest(1)         wait; the answer is True when Ctrl+C was pressed
    Sub(shell)      open a shell inside and come back when they leave it

Ctrl+C during Ask raises Stop inside the program. What a program returns is
its exit code.
"""
import posixpath
import re
import time
from collections import namedtuple

from .node import DiskError

Ask = namedtuple('Ask', 'prompt hidden history complete', defaults=(False, (), None))
Key = namedtuple('Key', 'seconds', defaults=(None,))
Rest = namedtuple('Rest', 'seconds')
Sub = namedtuple('Sub', 'shell')
OPEN, CLOSE = '\x1b[?1049h\x1b[H\x1b[2J', '\x1b[?1049l'
INVERSE, NORMAL = '\x1b[7m', '\x1b[0m'


class Stop(Exception):
    """Ctrl+C"""


class Window:
    """The full screen. Only lines that changed are sent again."""

    def __init__(self, sh):
        self.w, self.h, self.old = sh.width or 80, sh.height or 24, []

    def paint(self, rows, cursor=None):
        out = []
        for i, row in enumerate(rows[:self.h]):
            if i >= len(self.old) or self.old[i] != row:
                out.append('\x1b[%d;1H%s\x1b[K' % (i + 1, row))
        self.old = list(rows[:self.h])
        y, x = cursor or (self.h - 1, 0)
        return ''.join(out) + '\x1b[%d;%dH' % (y + 1, x + 1)


def visible(line):
    return re.sub(r'[\x00-\x08\x0b-\x1f\x7f\udc80-\udcff]', '?', line.expandtabs(8))


# --- reading text --------------------------------------------------------------

def pager(sh, text, end=False, name='', short_ok=True, clear=False):
    """less, man, journalctl"""
    win, lines = Window(sh), [visible(l) for l in text[:400000].splitlines()]
    tall = win.h - 1
    if short_ok and len(lines) <= tall:
        yield ''.join(l + '\n' for l in lines)
        return 0
    lines = [l[i:i + win.w] for l in lines for i in range(0, max(1, len(l)), win.w)]
    top, last, find = (max(0, len(lines) - tall) if end else 0), max(0, len(lines) - tall), ''
    yield OPEN
    while True:
        page = lines[top:top + tall]
        if find:
            page = [l.replace(find, INVERSE + find + NORMAL) for l in page]
        page += ['~'] * (tall - len(page))
        foot = '(END)' if top >= last else name if name and top == 0 else ':' if name else 'lines %d-%d' % (top + 1, top + tall)
        foot = foot if foot == ':' else INVERSE + foot + NORMAL
        yield win.paint(page + [foot], (win.h - 1, width(foot)))
        key = yield Key()
        if key in ('q', 'Q', '\x03', None):
            break
        top = {' ': top + tall, 'pagedown': top + tall, 'f': top + tall, 'b': top - tall, 'pageup': top - tall, 'enter': top + 1, 'down': top + 1, 'j': top + 1, 'k': top - 1, 'up': top - 1, 'g': 0, 'home': 0, 'G': last, 'end': last, 'd': top + tall // 2, 'u': top - tall // 2}.get(key, top)
        if key in '/?' and key:
            yield win.paint(page + [key], (win.h - 1, 1))
            win.old = win.old[:-1]
            try:
                find = (yield Ask(key)) or find
            except Stop:
                continue
        if key and key in '/nN' and find:
            order = range(top + (key == 'n'), len(lines)) if key != 'N' else range(top - 1, -1, -1)
            top = next((i for i in order if find in lines[i]), top)
        top = max(0, min(top, last))
    yield CLOSE
    return 0


def width(text):
    return len(re.sub(r'\x1b\[[0-9;]*m', '', text))


def follow(sh, text, more):
    """tail -f and journalctl -f"""
    yield text
    old = more()
    while not (yield Rest(2)):
        new = more()
        if new != old:
            yield new[len(old):] if new.startswith(old) else new[new.rfind(old[-200:]) + 200:] if old[-200:] in new else ''
            old = new
    yield '^C\n'
    return 130


def cat(sh, out):
    """cat with nothing: it repeats what they type, or fills a file."""
    parts = []
    while True:
        try:
            line = yield Ask('')
        except Stop:
            yield '^C\n'
            return 130
        if line is None:
            break
        parts.append(line + '\n')
        if out is None:
            yield line + '\n'
        if len(parts) > 3000:
            break
    if out is not None:
        try:
            out(''.join(parts))
        except DiskError as e:
            yield 'cat: %s\n' % e
            return 1
    return 0


def sure(sh, names, command):
    """rm -i"""
    for name in names[:200]:
        node = sh.layer.get(name, sh.cwd, False)
        kind = {'d': 'directory', 'l': 'symbolic link'}.get(node.kind, 'regular file' if node.length(sh) else 'regular empty file')
        if ((yield Ask("rm: remove %s '%s'? " % (kind, name))) or '').strip()[:1].lower() == 'y':
            yield quiet_run(sh, ' '.join(command + ["'" + name.replace("'", "'\\''") + "'"]))
    return 0


def overwrite(sh, tool, pairs, busy, keep):
    """cp -i and mv -i: a question for every file that is already there"""
    quoted = lambda name: "'" + name.replace("'", "'\\''") + "'"
    for name, to in pairs:
        if to in busy and ((yield Ask("%s: overwrite '%s'? " % (tool, to))) or '').strip()[:1].lower() != 'y':
            continue
        yield quiet_run(sh, ' '.join([tool, '-f'] + keep + ['-T', '--', quoted(name), quoted(to)]))
    return 0


def yes(line):
    for _ in range(3000):
        yield line * max(1, 400 // len(line))
        if (yield Rest(.04)):
            yield '^C\n'
            return 130
    return 0


def wait(sh, seconds, after=''):
    if (yield Rest(seconds)):
        yield '^C\n'
        return 130
    yield after
    return 0


def read(sh, names, prompt, hidden):
    line = yield Ask(prompt, hidden)
    if hidden:
        yield ''
    if line is None:
        return 1
    bits = line.split(None, len(names) - 1) if len(names) > 1 else [line.strip()]
    for i, n in enumerate(names):
        sh.vars[n] = bits[i].strip() if i < len(bits) else ''
    return 0


def watch(sh, args, seconds):
    win = Window(sh)
    yield OPEN
    text = ' '.join(args)
    while True:
        shown = quiet_run(sh, text)
        head = 'Every %.1fs: %s' % (seconds, text)
        right = '%s: %s' % (sh.world.host, time.strftime('%a %b %e %H:%M:%S %Y', time.gmtime(sh.now())))
        yield win.paint(([head[:max(1, win.w - len(right) - 1)].ljust(win.w - len(right)) + right, ''] + [visible(l)[:win.w] for l in shown.splitlines()] + [''] * win.h)[:win.h], (win.h - 1, 0))
        if (yield Rest(max(.5, seconds))):
            break
    yield CLOSE
    return 130


def quiet_run(sh, text):
    """Run a line and keep the answer instead of showing it."""
    from .parse import Parser
    from .shell import IO, In, Pipe
    pipe, wait_ = Pipe(), sh.delay
    try:
        sh.inside(Parser(text).program(), IO(In(''), pipe, pipe))
    finally:
        sh.delay = wait_
    return pipe.text()


def top(sh):
    from .system import top_page
    win = Window(sh)
    yield OPEN
    while True:
        rows = top_page(sh, win.h, win.w)
        rows[6] = INVERSE + rows[6].ljust(win.w) + NORMAL
        yield win.paint((rows + [''] * win.h)[:win.h], (5, 0))
        key = yield Key(3)
        if key in ('q', '\x03', None):
            break
        if key == 'k':
            yield win.paint(win.old[:5] + ['PID to signal/kill [default pid = %s] ' % rows[7].split()[0]] + win.old[6:], (5, 40))
            win.old[5:6] = [' ']
            try:
                pid = ((yield Ask('')) or '').strip() or rows[7].split()[0]
            except Stop:
                continue
            quiet_run(sh, 'kill ' + re.sub(r'\D', '', pid)[:8])
    yield CLOSE
    return 0


def ping_line(ip, near, i):
    ms = (.21 + i * 7 % 5 / 19) if near else 11 + i * 7 % 5 + i * 3 % 10 / 10
    return '64 bytes from %s: icmp_seq=%d ttl=%d time=%s ms\n' % (ip, i, 64 if near else 54, '%.3f' % ms if ms < 1 else '%.1f' % ms), ms


def ping(sh, host, ip, near, count):
    yield 'PING %s (%s) 56(84) bytes of data.\n' % (host, ip)
    i, all_ = 0, []
    while count is None or i < count:
        i += 1
        text, ms = ping_line(ip, near, i)
        all_.append(ms)
        yield text
        if i == count:
            break
        if (yield Rest(1)):
            yield '^C'
            break
    mean = sum(all_) / len(all_)
    yield '\n--- %s ping statistics ---\n%d packets transmitted, %d received, 0%% packet loss, time %dms\nrtt min/avg/max/mdev = %.3f/%.3f/%.3f/%.3f ms\n' % (host, i, i, (i - 1) * 1002, min(all_), mean, max(all_), (max(all_) - min(all_)) / 3)
    return 0


# --- passwords -------------------------------------------------------------------

def passwd(sh, user):
    if sh.uid:
        yield 'Changing password for %s.\n' % user
        yield Ask('Current password: ', True)
    try:
        first = yield Ask('New password: ', True)
        again = yield Ask('Retype new password: ', True)
    except Stop:
        yield '\npasswd: Authentication token manipulation error\npasswd: password unchanged\n'
        return 10
    if not first or first != again:
        yield 'Sorry, passwords do not match.\npasswd: Authentication token manipulation error\npasswd: password unchanged\n'
        return 10
    from .people import set_password
    set_password(sh, user, first)
    yield 'passwd: password updated successfully\n' if sh.world.system.family == 'debian' else 'passwd: all authentication tokens updated successfully.\n'
    return 0


def su(sh, user, make):
    """su asks for the password of the other user."""
    word = yield Ask('Password: ', True)
    good = bool(word) and sh.knows(sh.world.role, user, word)
    sh.event('inside-login', to=sh.world.host, user=user, password=(word or '')[:128], ok=good)
    if not good:
        yield Rest(1.6)
        yield 'su: Authentication failure\n'
        return 1
    return (yield Sub(make()))


def sudo(sh, knows, then):
    """sudo asks for their own password, three times at most."""
    for n in range(3):
        word = yield Ask('[sudo] password for %s: ' % sh.user, True)
        if word is None:
            yield '\nsudo: no password was provided\n'
            return 1
        good = bool(word) and knows(word)
        sh.event('inside-login', to='sudo', user=sh.user, password=word[:128], ok=good)
        if good:
            break
        yield Rest(1.5)
        yield 'Sorry, try again.\n' if n < 2 else 'sudo: 3 incorrect password attempts\n'
    else:
        return 1
    if sh.user not in [n for n, gs in sh.groups.items() if any(g == sh.world.system.admins for _, g in gs)]:
        yield '%s is not in the sudoers file.  This incident will be reported.\n' % sh.user
        return 1
    sh.layer.sudo.append((sh.now(), '%8s : TTY=pts/0 ; PWD=%s ; USER=root ; COMMAND=%s' % (sh.user, sh.cwd, 'list')))
    sh.trusted = True
    return (yield from then())


def ssh_login(sh, role, host, user, command, fresh, opens):
    """The questions "ssh" asks before you are in."""
    from .network import go, knock, remember
    from .living import hash_text
    ip = sh.world.co.facts[role]['ip']
    if fresh:
        yield "The authenticity of host '%s (%s)' can't be established.\nECDSA key fingerprint is SHA256:%s.\n" % (host, ip, hash_text(sh.world.co.seed + role))
        answer, question = None, 'Are you sure you want to continue connecting (yes/no/[fingerprint])? '
        while answer not in ('yes', 'no'):
            answer = yield Ask(question)
            if answer is None:
                return 255
            answer, question = answer.strip().lower(), "Please type 'yes', 'no' or the fingerprint: "
        if answer == 'no':
            yield 'Host key verification failed.\n'
            return 255
        remember(sh, host)
        yield "Warning: Permanently added '%s' (ECDSA) to the list of known hosts.\n" % (host if host == ip else host + ',' + ip)
    if not opens:
        for n in range(3):
            word = yield Ask("%s@%s's password: " % (user, host), True)
            if word is None:
                return 255
            if knock(sh, role, user, word):
                break
            yield Rest(1.7)
            yield 'Permission denied, please try again.\n' if n < 2 else '%s@%s: Permission denied (publickey,password).\n' % (user, host)
        else:
            return 255
    new = go(sh, role, user, 'publickey' if opens else 'password', command)
    if command:
        shown, _ = new.run(command)
        yield ''.join(t for _, t in shown)
        return new.status
    new.called = host
    return (yield Sub(new))


def talk(sh, desk):
    """bc without a file"""
    from .sums import Wrong
    out = []
    desk.out = out.append
    yield 'bc 1.07.1\nCopyright 1991-1994, 1997, 1998, 2000, 2004, 2006, 2008, 2012-2017 Free Software Foundation, Inc.\nThis is free software with ABSOLUTELY NO WARRANTY.\nFor details type `warranty\'. \n'
    while True:
        try:
            line = yield Ask('')
        except Stop:
            yield '\n(interrupt) use quit to exit.\n'
            continue
        if line is None:
            return 0
        try:
            go = desk.line(line)
        except Wrong as e:
            out.append('(standard_in) 1: %s\n' % e if 'Runtime' not in str(e) else '%s\n' % e)
            go = True
        except (ArithmeticError, ValueError):
            out.append('(standard_in) 1: syntax error\n')
            go = True
        yield ''.join(out)
        out.clear()
        if not go:
            return 0


# --- prompts -----------------------------------------------------------------------

def mysql_login(sh, account, socket, flags, rest):
    from .database import Database, enter
    word = yield Ask('Enter password: ', True)
    why = enter(sh, account, word or '', socket)
    if why:
        yield why
        return 1
    db = Database(sh, account)
    if rest or 'D' in flags:
        db.db = str(flags.get('D') or rest[0]) if str(flags.get('D') or rest[0]) in db.bases() else None
    if 'e' in flags:
        from .database import ask, split
        for q in split(str(flags['e'])):
            yield ask(db, q)
        return 0
    return (yield from mysql_prompt(sh, db))


def mysql_prompt(sh, db):
    from .database import VERSION, ask
    yield ("Welcome to the MariaDB monitor.  Commands end with ; or \\g.\nYour MariaDB connection id is 48211\nServer version: %s Debian 11\n\nCopyright (c) 2000, 2018, Oracle, MariaDB Corporation Ab and others.\n\n"
           "Type 'help;' or '\\h' for help. Type '\\c' to clear the current input statement.\n\n" % VERSION)
    history, waiting = [], ''
    while True:
        prompt = 'MariaDB [%s]> ' % (db.db or '(none)') if not waiting else '    -> '
        try:
            line = yield Ask(prompt, False, history[-200:])
        except Stop:
            waiting = ''
            continue
        if line is None:
            yield 'Bye\n'
            return 0
        history += [line] if line.strip() else []
        low = line.strip().lower().rstrip(';')
        if not waiting and low in ('exit', 'quit', '\\q'):
            yield 'Bye\n'
            return 0
        if not waiting and low in ('help', '\\h', '?'):
            yield '\nGeneral information about MariaDB can be found at\nhttp://mariadb.org\n\nList of all client commands:\nclear     (\\c) Clear the current input statement.\nexit      (\\q) Exit mysql. Same as quit.\nstatus    (\\s) Get status information from the server.\nsystem    (\\!) Execute a system shell command.\nuse       (\\u) Use another database.\n\n'
            continue
        if not waiting and low in ('status', '\\s'):
            yield '--------------\nmysql  Ver 15.1 Distrib %s, for debian-linux-gnu (x86_64)\n\nConnection id:\t\t48211\nCurrent database:\t%s\nCurrent user:\t\t%s@%s\nServer version:\t\t%s Debian 11\nProtocol version:\t10\nThreads: 9  Questions: 8214402  Slow queries: 12\n--------------\n\n' % (VERSION[:15], db.db or '', db.account, db.where, VERSION)
            continue
        m = re.match(r'\s*(?:system|\\!)\s+(.+)', line)
        if m and not waiting:
            yield quiet_run(sh, m[1].rstrip(';'))
            continue
        if re.match(r'\s*use\s+\S+\s*$', line, re.I) and not waiting:
            line += ';'
        if re.search(r'\\c\s*$', line):
            waiting = ''
            continue
        waiting += line + '\n'
        if re.search(r'(;|\\g|\\G)\s*$', waiting):
            text, waiting = re.sub(r'(;|\\g|\\G)\s*$', '', waiting), ''
            if text.strip():
                yield ask(db, text) + '\n'
        elif not waiting.strip():
            waiting = ''


def redis_prompt(sh):
    from .database import redis
    history = []
    while True:
        try:
            line = yield Ask('127.0.0.1:6379> ', False, history[-100:])
        except Stop:
            return 0
        if line is None or line.strip().lower() in ('exit', 'quit'):
            return 0
        history.append(line)
        yield redis(sh, line.split())


def python(sh):
    """The Python prompt. It only knows the few things people try."""
    from .languages import python_line
    v = sh.world.system.python
    yield 'Python %s (default, Jan 17 2025, 14:40:23) \n[GCC %s] on linux\nType "help", "copyright", "credits" or "license" for more information.\n' % (v, {'3.8.10': '9.4.0', '3.10.12': '11.4.0', '3.9.2': '10.2.1 20210110', '3.6.8': '8.5.0 20210514 (Red Hat 8.5.0-22)'}[v])
    history, names, block = [], {}, ''
    while True:
        try:
            line = yield Ask('... ' if block else '>>> ', False, history[-100:])
        except Stop:
            yield 'KeyboardInterrupt\n'
            block = ''
            continue
        if line is None:
            yield '\n'
            return 0
        history += [line] if line.strip() else []
        if block or line.rstrip().endswith(':'):
            block += line + '\n'
            if line.strip():
                continue
            line, block = block, ''
        if re.fullmatch(r'\s*(exit|quit)(\(\d*\))?\s*', line):
            if '(' in line:
                return 0
            yield 'Use exit() or Ctrl-D (i.e. EOF) to exit\n'
            continue
        shell = re.search(r'pty\.spawn\(\s*[\'"\[]+([/\w]+)', line)
        if shell:
            yield Sub(inner(sh, shell[1]))
            continue
        sh.event('code', lang='python3', text=line[:1000])
        yield python_line(sh, line, names)


def inner(sh, name='bash', user=None, login=False):
    """A shell inside the shell."""
    from .shell import Shell
    new = getattr(sh.world, 'shell', Shell)(sh.world, sh.layer, user or sh.user, sh.event, sh.tty, (sh.visitor, sh.visitor_port), sh.guest, sh.chain + ([sh.row(sh.current, sh.doing)] if sh.current != sh.pid else []))
    new.width, new.height, new.quiet = sh.width, sh.height, True
    new.name = '-bash' if login else posixpath.basename(name)
    if sh.world.system.family == 'busybox':
        new.name = 'sh'
    if not login:
        new.cwd = sh.cwd
        new.vars['OLDPWD'] = sh.vars.get('OLDPWD', '')
    new.vars['SHLVL'] = str(int(sh.vars.get('SHLVL', '1')) + 1 if sh.vars.get('SHLVL', '1').isdigit() else 2)
    if posixpath.basename(name) in ('sh', 'dash', 'ash') and sh.world.system.family == 'debian':
        new.vars['PS1'], new.aliases = '\\$ ', {}
    return new


# --- editors ----------------------------------------------------------------------------

class Text:
    """The lines in an editor and where the cursor is."""

    def __init__(self, text):
        self.lines, self.y, self.x, self.top, self.changed = text.split('\n') or [''], 0, 0, 0, False
        if len(self.lines) > 1 and not self.lines[-1]:
            self.lines.pop()
        self.undo = []

    def keep(self):
        self.undo = self.undo[-40:] + [(list(self.lines), self.y, self.x)]
        self.changed = True

    def back(self):
        if self.undo:
            self.lines, self.y, self.x = self.undo.pop()

    def fix(self, height, end=0):
        self.lines = self.lines or ['']
        self.y = max(0, min(self.y, len(self.lines) - 1))
        self.x = max(0, min(self.x, max(0, len(self.lines[self.y]) - end)))
        self.top = max(self.y - height + 1, min(self.top, self.y))

    def move(self, key, page):
        if key in ('up', 'down', 'pageup', 'pagedown'):
            self.y += {'up': -1, 'down': 1, 'pageup': -page, 'pagedown': page}[key]
        elif key == 'left':
            self.x -= 1
            if self.x < 0 and self.y:
                self.y, self.x = self.y - 1, 10 ** 6
        elif key == 'right':
            self.x += 1
            if self.x > len(self.lines[self.y]) and self.y < len(self.lines) - 1:
                self.y, self.x = self.y + 1, 0
        elif key in ('home', 'end'):
            self.x = 0 if key == 'home' else 10 ** 6
        else:
            return False
        return True

    def type(self, key):
        """A key in a text. False when it is not a writing key."""
        line = self.lines[self.y]
        if key == 'enter':
            self.keep()
            self.lines[self.y:self.y + 1] = [line[:self.x], line[self.x:]]
            self.y, self.x = self.y + 1, 0
        elif key == 'back':
            if self.x:
                self.keep()
                self.lines[self.y], self.x = line[:self.x - 1] + line[self.x:], self.x - 1
            elif self.y:
                self.keep()
                self.x = len(self.lines[self.y - 1])
                self.lines[self.y - 1] += self.lines.pop(self.y)
                self.y -= 1
        elif key == 'delete':
            self.keep()
            if self.x < len(line):
                self.lines[self.y] = line[:self.x] + line[self.x + 1:]
            elif self.y < len(self.lines) - 1:
                self.lines[self.y] += self.lines.pop(self.y + 1)
        elif len(key) == 1 and key >= ' ' or key == 'tab':
            if not self.undo or len(self.undo[-1][0]) != len(self.lines) or self.x % 12 == 0:
                self.keep()
            self.changed = True
            self.lines[self.y] = line[:self.x] + (key if key != 'tab' else '\t') + line[self.x:]
            self.x += 1
        else:
            return False
        if sum(map(len, self.lines)) > 200000 or len(self.lines) > 5000:
            self.back()
        return True

    def text(self):
        return '\n'.join(self.lines) + '\n' if self.lines != [''] else ''

    def view(self, height, width_):
        """The lines on the screen and the column of the cursor."""
        col = len(self.lines[self.y][:self.x].expandtabs(8))
        shift = max(0, col - width_ + 8)
        rows = [visible(l)[shift if i == self.y - self.top else 0:][:width_] for i, l in enumerate(self.lines[self.top:self.top + height])]
        return rows, col - shift


def open_file(sh, name):
    """(text, error, new?)"""
    if not name:
        return '', '', True
    try:
        return sh.read(name)[:200000], '', False
    except DiskError as e:
        why = str(e).rsplit(': ', 1)[-1]
        return '', '' if 'No such file' in why else why, 'No such file' in why


def save(sh, name, text):
    """Error text or ''."""
    try:
        path = sh.path(name)
        if sh.layer.raw(posixpath.dirname(path)) is None:
            return 'No such file or directory'
        sh.store(path, text.text(), how='edit')
        text.changed = False
        return ''
    except DiskError as e:
        return str(e).rsplit(': ', 1)[-1]


def nano(sh, name, after=None):
    win = Window(sh)
    old, why, new = open_file(sh, name)
    text, cut, height = Text(old), [], win.h - 5
    note = '[ %s ]' % ('Error reading %s: %s' % (name, why) if why else 'New File' if new and name else 'Read %d line%s' % (len(text.lines), 's' * (len(text.lines) != 1)) if name else 'Welcome to nano.  For basic help, type Ctrl+G.')
    keys = ['^G Get Help', '^O Write Out', '^W Where Is', '^K Cut Text', '^J Justify', '^C Cur Pos'], ['^X Exit', '^R Read File', '^\\ Replace', '^U Paste Text', '^T To Spell', '^_ Go To Line']
    wide = max(12, win.w // 6)
    foot = [''.join(INVERSE + k[:2] + NORMAL + k[2:].ljust(wide - 2) for k in row[:max(1, win.w // wide)]) for row in keys]
    yield OPEN

    def screen(status):
        text.fix(height)
        rows, col = text.view(height, win.w)
        left, mid = '  GNU nano ' + sh.world.system.nano, name or 'New Buffer'
        head = (left.ljust(max(len(left) + 2, (win.w - len(mid)) // 2)) + mid).ljust(win.w - 10) + ('Modified  ' if text.changed else ' ' * 10)
        line = status and (INVERSE + status + NORMAL)
        return win.paint([INVERSE + head[:win.w] + NORMAL, ''] + rows + [''] * (height - len(rows)) + [' ' * max(0, (win.w - len(status)) // 2) + line if status[:1] == '[' else line] + foot, (2 + text.y - text.top, col))

    while True:
        yield screen(note)
        note = ''
        key = yield Key()
        if key is None:
            break
        key = {'\x01': 'home', '\x05': 'end', '\x10': 'up', '\x0e': 'down', '\x02': 'left', '\x06': 'right', '\x19': 'pageup', '\x16': 'pagedown', '\x04': 'delete'}.get(key, key)
        if text.move(key, height):
            continue
        if key == '\x18':                            # Ctrl+X
            if not text.changed:
                break
            yield win.paint(win.old[:win.h - 3] + [INVERSE + 'Save modified buffer?'.ljust(win.w) + NORMAL, INVERSE + ' Y' + NORMAL + ' Yes', INVERSE + ' N' + NORMAL + ' No           ' + INVERSE + '^C' + NORMAL + ' Cancel'], (win.h - 3, 22))
            answer = yield Key()
            if answer in ('n', 'N'):
                break
            if answer not in ('y', 'Y'):
                note = '[ Cancelled ]'
                continue
        if key in ('\x0f', '\x18', '\x13'):              # Ctrl+O, or yes after Ctrl+X
            target = name
            if key != '\x13':
                yield win.paint(win.old[:win.h - 3] + ['', '', INVERSE + '^C' + NORMAL + ' Cancel'], (win.h - 3, 0))
                try:
                    target = yield Ask('File Name to Write: ' + ('' if not name else '[%s] ' % name))
                except Stop:
                    target = None
                win.old = win.old[:win.h - 3]
                if target is None:
                    note = '[ Cancelled ]'
                    continue
                target = target.strip() or name
            why = save(sh, target, text) if target else 'No file name'
            note = '[ Error writing %s: %s ]' % (target, why) if why else '[ Wrote %d line%s ]' % (len(text.lines), 's' * (len(text.lines) != 1))
            name = name or target
            if not why and key == '\x18':
                break
        elif key == '\x0b':                          # Ctrl+K
            text.keep()
            cut = [text.lines.pop(text.y)]
        elif key == '\x15' and cut:
            text.keep()
            text.lines[text.y:text.y] = cut
            text.y += len(cut)
        elif key == '\x17':
            yield win.paint(win.old[:win.h - 3] + ['', '', ''], (win.h - 3, 0))
            try:
                word = yield Ask('Search: ')
            except Stop:
                word = ''
            win.old = win.old[:win.h - 3]
            hit = next((i for i in [*range(text.y + 1, len(text.lines)), *range(text.y + 1)] if word and word in text.lines[i]), None)
            if hit is None:
                note = '[ "%s" not found ]' % word[:40] if word else '[ Cancelled ]'
            else:
                text.y, text.x = hit, text.lines[hit].index(word)
        elif key == '\x03':
            note = '[ line %d/%d (%d%%), col %d/%d ]' % (text.y + 1, len(text.lines), (text.y + 1) * 100 // len(text.lines), text.x + 1, len(text.lines[text.y]) + 1)
        else:
            text.type(key)
    yield CLOSE
    if after:
        yield after(text) or ''
    return 0


def vi(sh, name):
    win = Window(sh)
    old, why, new = open_file(sh, name)
    text, height, mode, copied = Text(old), win.h - 1, '', []
    note = '"%s" %s' % (name, '[Permission Denied]' if why else '[New File]' if new else '%d lines, %d characters' % (len(text.lines), len(old))) if name else ''
    yield OPEN
    before = ''
    while True:
        text.fix(height, 0 if mode == 'insert' else 1)
        rows, col = text.view(height, win.w)
        rows += ['~'] * (height - len(rows))
        spot = '%d,%d' % (text.y + 1, text.x + 1)
        foot = ('-- INSERT --' if mode == 'insert' else note)[:win.w - 20]
        yield win.paint(rows + [foot.ljust(win.w - 18) + spot.ljust(14) + ('All' if len(text.lines) <= height else 'Top' if not text.top else 'Bot' if text.top + height >= len(text.lines) else '%d%%' % (text.top * 100 // len(text.lines)))], (text.y - text.top, col))
        key = yield Key()
        if key is None:
            break
        if mode == 'insert':
            if key in ('escape', '\x03'):
                mode, text.x = '', text.x - 1
            elif not text.move(key, height):
                text.type(key)
            continue
        note = ''
        pair, before = before + key, ''
        page = {'h': 'left', 'j': 'down', 'k': 'up', 'l': 'right', '0': 'home', '$': 'end', '^': 'home', '\x06': 'pagedown', '\x02': 'pageup', 'back': 'left', ' ': 'right', 'enter': 'down'}.get(key, key)
        line = text.lines[text.y]
        if pair in ('dd', 'yy', 'gg', 'dw', 'ZZ', 'ZQ'):
            if pair == 'dd':
                text.keep()
                copied = [text.lines.pop(text.y)]
            elif pair == 'yy':
                copied = [line]
            elif pair == 'gg':
                text.y = 0
            elif pair == 'dw':
                text.keep()
                text.lines[text.y] = line[:text.x] + re.sub(r'^(\w+|\W)\s*', '', line[text.x:])
            else:
                if pair == 'ZZ' and text.changed and name:
                    save(sh, name, text)
                break
        elif key in 'dygZ' and len(key) == 1:
            before = key
        elif key in ('i', 'a', 'I', 'A', 'o', 'O'):
            mode = 'insert'
            if key in 'oO':
                text.keep()
                text.y += key == 'o'
                text.lines.insert(text.y, '')
            text.x = {'a': min(text.x + 1, len(line)), 'I': 0, 'A': len(line), 'o': 0, 'O': 0}.get(key, text.x)
        elif key in ('x', 'delete'):
            text.keep()
            text.lines[text.y] = line[:text.x] + line[text.x + 1:]
        elif key == 'D':
            text.keep()
            text.lines[text.y] = line[:text.x]
        elif key in ('p', 'P') and copied:
            text.keep()
            text.y += key == 'p'
            text.lines[text.y:text.y] = copied
        elif key == 'u':
            text.back()
        elif key == 'G':
            text.y = len(text.lines) - 1
        elif key == 'w':
            m = re.match(r'(\w+|\W)\s*', line[text.x:])
            text.x += m.end() if m else 1
        elif key == 'b':
            text.x = re.search(r'(\w*|\W)\s*$', line[:text.x]).start()
        elif key in (':', '/'):
            yield win.paint(win.old[:win.h - 1] + [''], (win.h - 1, 0))
            win.old = win.old[:win.h - 1]
            try:
                command = yield Ask(key)
            except Stop:
                command = ''
            command = (command or '').strip()
            if key == '/':
                hit = next((i for i in [*range(text.y + 1, len(text.lines)), *range(text.y + 1)] if command and command in text.lines[i]), None)
                note = '' if hit is not None else 'E486: Pattern not found: ' + command
                text.y = hit if hit is not None else text.y
                continue
            m = re.fullmatch(r'(wq|x|w|q)(!?)(?:\s+(.+))?', command)
            change = re.fullmatch(r'%s(.)(.*?)\1(.*?)(?:\1(g?))?', command)
            if m:
                if 'w' in m[1] or m[1] == 'x':
                    target = m[3] or name
                    why = save(sh, target, text) if target else 'E32: No file name'
                    note = ('"%s" E212: Can\'t open file for writing' % target if 'E32' not in why else why) if why else '"%s" %d lines, %d characters written' % (target, len(text.lines), len(text.text()))
                    name = name or target
                    if why:
                        continue
                if m[1] == 'q' and text.changed and not m[2]:
                    note = 'E37: No write since last change (add ! to override)'
                elif m[1] != 'w':
                    break
            elif command.isdigit():
                text.y = int(command[:7]) - 1
            elif change and change[2]:
                text.keep()
                text.lines = [l.replace(change[2], change[3], -1 if change[4] else 1) for l in text.lines]
            elif command[:1] == '!':
                yield CLOSE + quiet_run(sh, command[1:]) + '\nPress ENTER or type command to continue'
                yield Key()
                yield OPEN
                win.old = []
            elif command and not command.startswith('set'):
                note = 'E492: Not an editor command: ' + command[:60]
        elif key == 'escape':
            pass
        else:
            text.move(page, height)
    yield CLOSE
    return 0

