"""The room: what visitors share, and one visitor sitting at the fake shell.

A person and a program are treated the same way, but we watch how the keys
arrive. A person gets more time, because they are the interesting ones.
"""
import asyncio
import base64
import codecs
import collections
import functools
import hashlib
import hmac
import logging
import re
import time

import asyncssh

from .apps import Ask, Key, Rest, Stop, Sub
from .own import past
from .disk import Guest
from .families import shape
from .greet import greeting, owner_comes_home
from .keyboard import Editor, Rhythm, complete, next_key
from .parse import Incomplete, ShellSyntax
from .ring import Ring
from .shell import MAX_WAIT, HangUp, Leave, SessionOver, Shell
from .transfer import Drop, TooMuch, scp, sftp

DEFAULTS = {
    'listen': '127.0.0.1', 'port': 2222,
    'front': 'files',                        # the machine visitors enter: files, web, db or gpu
    'max_visits': 60, 'max_per_ip': 6,       # people inside at the same time
    'idle': 120, 'longest': 900,             # seconds, for a program
    'idle_person': 600, 'longest_person': 3600,
    'max_commands': 1000,
    'public_ip': None, 'public_owner': None,             # what "curl ifconfig.me" answers; hidden in recordings
    'owner_visits': True,                    # an administrator logs in when a person stays long
    'shared': True,                          # attackers find, and can remove, what others left (ring.py)
    'never_let_in': [],                      # your own addresses
    'telnet_port': 0,                        # a second door for Telnet, 0 is off (with systemd: room22-telnet.socket)
    'tunnels': True,                         # say yes to tunnels, and answer ourselves: nothing leaves (tunnel.py)
    'keep_samples': False,                   # keep the files attackers bring (always: size and hashes)
    # for the storage program (vault.py)
    'events_per_day': 80 << 20, 'casts_per_day': 60 << 20, 'keep_days': 60, 'sample_size': 8 << 20, 'samples_per_day': 64 << 20, 'samples_total': 256 << 20,
}
COMMON = re.compile(r'pass|admin|root|user|test|qwer|asdf|zxc|abc|1234?|111|000|ubuntu|debian|linux|server|welcome|login|changeme|'
                    r'letmein|deploy|backup|oracle|guest|hello|love|secret|master|20[12]\d|p@ss|zaq', re.I)
# Commands that read what the visitor sends. After a pipe they read the pipe: then we must not wait,
# because a real server answers "echo root:x|chpasswd|bash" at once.
NEEDS_STDIN = re.compile(r'(?:^|[;&({]|\|\|)\s*(?:sudo\s+|nohup\s+|exec\s+)*(?:cat\s*(?:$|[>|;&)]|-(?:\s|$))|(?:ba|da)?sh\s*(?:$|-s)|tee\b|dd\b(?![^|;&]*\bif=)|base64\s+(?:-d|--decode|-di)\s*(?:$|[>|;&)])'
                         r'|tar\s+(?!-?\w*c)(?:[^|;&]*f\s*-(?:\s|$)|(?!\S*f)-?\w*x\w*(?![^|;&]*\s-?\w*f\s*[\w./]))|(?:ch)?passwd\b|crontab\s+-\s*(?:$|[;&|)])|read\b|gunzip\s*(?:$|[>|;&)-])|gzip\s+-d\w*\s*(?:$|[>|;&)])|while\s+read\b|python3?\s*(?:$|-(?:\s|$))|perl\s*$)')
KEY = re.compile(r'((?:ssh|ecdsa|sk)-[\w@.\-]{3,60})\s+(AAAA[0-9A-Za-z+/=]{20,2000})[ \t]*([^\s"\']{0,80})')
LETTERS = re.compile(r'[^\x00-\x1f\x7f]+')
TO_SHELL = 2 << 20                           # bytes of an upload a command can read
OWNER_AFTER = 240, 12                        # seconds and commands before the administrator comes


class Gone(Exception):
    """The visit is over. The text says why."""


class Room:
    """Everything the visitors share."""

    def __init__(self, company, line, settings):
        self.co, self.line, self.set = company, line, settings
        self.inside, self.per_ip = 0, {}
        self.tries, self.welcome = {}, {}        # ip -> attempts, ip -> {user: the password that works}
        self.known = {}                          # the same for the router behind the Telnet door
        self.guests, self.planted, self.told = {}, {}, set()
        self.shelf = collections.deque()         # whole uploaded files, the oldest first
        self.received = [0, 0]                   # day, bytes uploaded by everybody
        self.age, self.saved = time.time(), 0
        self.ring = Ring(company.seed, self.guests, self.planted, self.welcome) if settings.get('shared') else None

    def save(self, now=False):
        """Give the state of the ring to the storage program, not too often."""
        if self.ring and self.ring.dirty and (now or time.time() - self.saved > 20):
            self.saved = time.time()
            self.line.send({'k': 'ring', 'state': self.ring.state()})

    @property
    def front(self):
        """Rebuilt once a day, so last night's backup is really from last night."""
        if time.time() - self.age > 86400:
            self.co.fresh()
            self.forget()
            self.age = time.time()
        return self.co.machine(self.co.front)

    @property
    def router(self):
        return self.front and self.co.machine('router')      # as old as the others

    def guest(self, ip):
        """The same visitor finds their own files again when they return."""
        front = self.front
        now = time.time()
        for old in [k for k, g in self.guests.items() if now - g.touched > 86400]:
            self.forget(old)
        while len(self.guests) >= 48 and ip not in self.guests:
            self.forget(min(self.guests, key=lambda k: self.guests[k].touched))
        guest = self.guests.get(ip) or self.guests.setdefault(ip, Guest(self.co, ip, self.ring))
        guest.layer(front)
        return guest

    def forget(self, ip=None):
        """The files of one visitor, or of all, are gone from memory. Their traces stay."""
        if self.ring:
            self.ring.loosen(ip)
        self.guests.clear() if ip is None else self.guests.pop(ip, None)

    def is_full(self, ip, role=None):
        """Nobody comes in: too many people, or an address we never want."""
        return ip in self.set['never_let_in'] or self.inside >= self.set['max_visits'] or self.per_ip.get(ip, 0) >= self.set['max_per_ip'] or self.is_down(ip, role)

    def is_down(self, ip, role=None):
        """They restarted the machine a moment ago: it does not answer yet."""
        guest = self.guests.get(ip)
        layer = guest and guest.layers.get(role or self.co.front)
        return bool(layer and layer.boot and layer.boot > time.time())

    def everyone(self, ip):
        """{user: (number, home)} on the front machine: the usual ones, and those that attackers made."""
        w, guest = self.front, self.guests.get(ip)
        layer = guest and guest.layers.get(self.co.front)
        if layer:
            return layer.people(w)[0]
        return {**w.users, **{name: (uid, '/home/' + name) for name, uid in self.ring.users(self.co.front).items()}} if self.ring else w.users

    def lets_in(self, ip, user, password):
        return not self.why_not(ip, user, password)

    def why_not(self, ip, user, password):
        """Weak passwords work after a few tries, like on a badly kept server.
        If any password worked at once, attackers would know it is a trap.

        '' when the door opens. If not, one word for our own log:
        changed  it was right, but somebody gave this user a new password
        other    this address already found another password, and a user has one
        nobody   there is no such user
        strong   nobody guesses this one
        early    good enough, but not after so few tries
        """
        front, accounts = self.co.front, self.ring.accounts if self.ring else None
        users = self.everyone(ip)
        if user not in users:
            self.count_try(ip)
            return 'nobody'
        said = accounts.says(front, user, password, ip) if accounts else None
        known = self.welcome.get(ip, {})
        if said is None and user in known:       # a real user has one password, not many
            said = known[user] == password
            if not said:
                return 'other'
        if said is False:
            return 'changed'
        if not said and not self.co.password_opens(front, user, password, ip):      # or did they find it inside?
            no = self.weak(ip, user, password, user in self.front.users and self.front.users[user][1].startswith(('/root', '/home/')))
            if no:
                return no
            if len(self.welcome) > 5000:
                self.welcome.clear()
            self.welcome.setdefault(ip, {})[user] = password
        if accounts:
            accounts.was_opened(front, user, password, ip)
        return ''

    def weak(self, ip, user, password, real):
        """One more try. '' when this password is bad enough, and they tried long enough."""
        tries = self.count_try(ip)
        need = 1 + hmac.new(self.co.seed.encode(), ip.encode(), hashlib.sha256).digest()[0] % 3
        if not (real and 0 < len(password) <= 24 and (password == user or len(password) <= 6 or COMMON.search(password))):
            return 'strong'
        return 'early' if tries < need else ''

    def why_not_router(self, ip, user, password):
        """The same rules for the Telnet door. The router has its own users and passwords."""
        known = self.known.get(ip, {})
        if user in known:
            return '' if known[user] == password else 'other'
        no = self.weak(ip, user, password, True) if user in self.router.users else 'nobody'
        if no == 'nobody':
            self.count_try(ip)
        if not no:
            if len(self.known) > 5000:
                self.known.clear()
            self.known.setdefault(ip, {})[user] = password
        return no

    def count_try(self, ip):
        if len(self.tries) > 20000:
            self.tries.clear()
        self.tries[ip] = self.tries.get(ip, 0) + 1
        return self.tries[ip]

    def new_password(self, visit, guest, role, user, new, known=True):
        """A visitor gave a user a new password. In the ring it counts for everybody,
        except when they already changed too many: then only for themselves."""
        front = role == self.co.front
        everybody = bool(self.ring) and self.ring.accounts.change(role, user, new if known else None, visit.ip, visit.id)
        if everybody:
            for other in self.guests.values():
                other.passwords.pop((role, user), None)
            for ip in [ip for ip, users in self.welcome.items() if front and user in users]:
                self.welcome[ip].pop(user)
            self.ring.changed()
        if known:
            guest.passwords[role, user] = new
            if front:
                self.welcome.setdefault(visit.ip, {})[user] = new
        else:                                                # only a hash: the first password they use is right
            guest.passwords.pop((role, user), None)
            self.welcome.get(visit.ip, {}).pop(user, None)
        return everybody

    def lock_user(self, visit, guest, role, user, opened=False):
        """passwd -l: for the one who did it. We want to see the others."""
        if opened:
            guest.passwords.pop((role, user), None)
            self.welcome.get(visit.ip, {}).pop(user, None)
        else:
            guest.passwords[role, user] = None
            if role == self.co.front:
                self.welcome.setdefault(visit.ip, {})[user] = None

    def passed_on(self, visit, user, password):
        """Every visitor reads other passwords in our files. When one of them
        comes from a new address, somebody gave it away, or sold it."""
        made = self.co.came_from(password)
        if made and made[1] != visit.ip and len(self.told) < 5000 and (password, visit.ip) not in self.told:
            self.told.add((password, visit.ip))
            visit.event('shared', user=user[:64], what=made[0], first=made[1])

    def remember_login(self, ip, user, how, ok):
        """The visitor finds their own attempts in our auth.log, like on a real server."""
        guest = self.guests.get(ip)
        if ok and guest is None:
            guest = self.guest(ip)
            wrong = min(self.tries.get(ip, 1) - 1, 5)
            guest.layer(self.front).logins += [(time.time() - 3 * (wrong - i), ip, user[:32], how, False) for i in range(wrong)]
        if guest:
            logins = guest.layer(self.front).logins
            logins.append((time.time(), ip, user[:32], how, ok))
            del logins[:-60]

    def notice_keys(self, visit, text):
        """An attacker leaves their own key to come back later. That key will work."""
        for kind, blob, note in KEY.findall(text)[:5]:
            if len(self.planted) < 500:
                self.planted[blob] = visit.ip
            visit.event('key', kind=kind, print=hashlib.sha256(blob.encode()).hexdigest()[:32], note=note)

    telnet = None                            # the second door, when it is open
    tunnels = 0                              # open at this moment

    def warm_up(self):
        """Do everything once, so that no module and no file is missing after the lock."""
        import encodings.idna, encodings.latin_1, encodings.unicode_escape, linecache, stringprep, traceback, unicodedata   # noqa: E401,F401
        for role in self.co.facts:
            self.co.machine(role)
        guest = Guest(self.co, '192.0.2.9')
        for role in (*self.co.facts, 'router'):
            w = self.co.machine(role)
            sh = (w.shell if role == 'router' else Shell)(w, guest.layer(w), 'root', lambda kind, /, **data: None, True, ('192.0.2.9', 40000), guest)
            for line in ('id; ps aux; ls -la /etc | sort | head -3; python3 -c "print(1)"; echo x | base64 | md5sum; systemctl status cron; mysql -e "show tables"; diff /etc/hosts /etc/passwd',
                         'nvidia-smi; crontab -l; who; uptime; cp /bin/true /tmp/xmrig; chmod +x /tmp/xmrig; /tmp/xmrig -o a.example:1 & sleep 1; pkill xmrig; tar xzf /tmp/no.tgz; unzip /tmp/no.zip',
                         'find / -name "*.conf"; tar czf /tmp/a.tgz /etc; curl http://192.0.2.7/x; top -bn1; dpkg -l; rpm -qa; docker ps; apt list; date; cal; nope'):
                try:
                    sh.run(line)
                except (SessionOver, HangUp, Leave):
                    pass


def to_bytes(text):
    try:
        return text.encode('utf-8', 'surrogateescape')
    except UnicodeEncodeError:
        return text.encode('utf-8', 'replace')


def recall(line, before):
    """!!, !$, !5 and !ssh: old commands, like bash. None when there is no such command."""
    if '!' not in line or "'" in line:
        return line
    lost = []

    def one(m):
        w = m[1]
        found = before[-1] if w == '!' and before else before[-1].split()[-1] if w == '$' and before and before[-1].split() else before[int(w) - 1] if w.isdigit() and 0 < int(w) <= len(before) else \
            before[int(w)] if w[:1] == '-' and int(w) >= -len(before) else next((b for b in reversed(before) if b.startswith(w)), None) if w[0].isalpha() else None
        if found is None:
            lost.append('!' + w)
        return found or ''
    out = re.sub(r'(?<![\\\[$])!(!|\$|-?\d{1,4}|[a-zA-Z][\w./-]*)', one, line)
    return line if out == line else (lost[0], None) if lost else out


def one_line(text):
    """A loop typed on five lines is one line in the history, like in bash."""
    if '\n' not in text or '<<' in text or text.count("'") % 2 or text.count('"') % 2:
        return text
    lines = [l.strip() for l in text.split('\n') if l.strip()]
    return ''.join(l + (' ' if re.search(r'(^|[\s;])(do|then|else|in)$|[|&{(\\;]$', l) else '; ') for l in lines[:-1]) + lines[-1] if lines else text


class Session:
    """One visitor sitting at the fake shell."""

    def __init__(self, room, process):
        self.room, self.p = room, process
        conn = process.channel.get_connection()
        self.visit = conn.get_extra_info('visit')
        self.guest = room.guest(self.visit.ip)
        self.tty = process.term_type is not None              # some clients send an empty name
        w = room.front if self.visit.client != 'telnet' else room.router
        self.sh = (Shell if self.visit.client != 'telnet' else w.console)(w, self.guest.layer(w), self.visit.user or 'root', self.note, self.tty, conn.get_extra_info('peername')[:2], self.guest)
        self.home = self.sh
        self.editor, self.rhythm = Editor(), Rhythm()
        self.typed, self.at, self.eof, self.lines = '', 0, False, set()
        self.guest.visit, self.guest.note = self.visit.id, self.visit.event
        self.decoder = codecs.getincrementaldecoder('utf-8')('surrogateescape')
        self.began = time.time()

    # --- what happened ---------------------------------------------------------
    def note(self, kind, /, **data):
        sh = self.sh
        if sh.world is not self.home.world:
            data['on'] = sh.world.label
        if kind == 'password' and not data.get('failed') and data['user'] in sh.users:
            if not sh.world.box and (data['new'] or data.get('hash')):
                data['all'] = self.room.new_password(self.visit, self.guest, sh.world.role, data['user'], data['new'], bool(data['new']))
        elif kind == 'lock' and not sh.world.box:
            self.room.lock_user(self.visit, self.guest, sh.world.role, data['user'], data.get('open', False))
        self.visit.event(kind, **data)
        if kind == 'write' and 'authorized_keys' in data['path']:
            self.room.notice_keys(self.visit, data['text'])

    def judge(self):
        """Person or program? The first certain answer counts."""
        if self.visit.person is None:
            person, why = self.rhythm.verdict(self.editor.used)
            if person is not None:
                self.visit.person = self.guest.person = person
                self.visit.event('person', yes=person, why=why)

    def script(self):
        """The same long list of commands from another address is the same program, so the same gang."""
        lines = {shape(x) for x in self.lines} if self.visit.person is not True and len(self.lines) >= 9 else ()
        long = sorted(x for x in lines if len(x) >= 30)              # everybody types "sh" or "enable", and not each time
        return 'script:' + hashlib.sha256('\n'.join(long).encode('utf-8', 'replace')).hexdigest()[:32] if len(lines) >= 9 and len(long) >= 3 else ''

    def throw_out(self):
        """Another attacker killed this shell. The connection closes, like on a real server."""
        self.visit.why = 'thrown out by another attacker'
        self.visit.event('thrown')
        asyncio.get_running_loop().call_soon(self.p.channel.get_connection().abort)

    def left(self):
        """Seconds this visit may still take."""
        return self.began + self.room.set['longest_person' if self.visit.person else 'longest'] - time.time()

    # --- keys and screen ---------------------------------------------------------
    async def show(self, text, fd=1):
        if not text:
            return
        self.visit.frame('o', text)
        data = to_bytes(text)
        if self.tty:
            data = re.sub(rb'(?<!\r)\n', b'\r\n', data)
        await self.send(data, self.p.stderr if fd == 2 and not self.tty else self.p.stdout)

    async def send(self, data, stream=None):
        stream = stream or self.p.stdout
        try:
            stream.write(data)
            await asyncio.wait_for(stream.drain(), 30)
        except (OSError, TimeoutError):
            raise Gone('hung up') from None

    async def more(self, seconds):
        """Wait for new keys. False when nothing came in time."""
        try:
            data = await asyncio.wait_for(self.p.stdin.read(32768), max(.001, seconds))
        except TimeoutError:
            return False
        except asyncssh.TerminalSizeChanged as e:
            self.size(e.width, e.height)
            return True
        except asyncssh.BreakReceived:
            data = b'\x03'
        except asyncssh.SignalReceived as e:
            if e.signal != 'INT':
                raise Gone('left') from None
            data = b'\x03'
        if not data:
            self.eof = True
            return True
        new = self.decoder.decode(data)
        self.rhythm.note(new, time.monotonic())
        self.typed, self.at = self.typed[self.at:] + new, 0
        if len(self.typed) > 1 << 20:
            raise Gone('limit')
        return True

    def size(self, width=None, height=None):
        """The window of their terminal."""
        width, height = min(max(width or 80, 40), 300), min(max(height or 24, 12), 120)
        self.editor.width = width
        sh = self.sh
        sh.width, sh.height = width, height
        return width, height

    async def key(self, seconds=None):
        """The next key. '' when nothing came in time, None when they are gone."""
        idle = self.room.set['idle_person' if self.visit.person else 'idle']
        end = time.monotonic() + (idle if seconds is None else seconds)
        while True:
            if self.at < len(self.typed):
                key, self.at = next_key(self.typed, self.at)
                if key is None:                              # half of an arrow key: the rest comes at once
                    if not await self.more(.06):
                        self.at += 1
                        return 'escape'
                elif key:
                    return key
                continue
            if self.eof:
                return None
            wait = min(end - time.monotonic(), self.left())
            if self.left() <= 0:
                raise Gone('time')
            if wait <= 0:
                if seconds is None:
                    raise Gone('idle')
                return ''
            await self.more(wait)

    async def rest(self, seconds):
        """Do nothing for a while. True when they press Ctrl+C."""
        end = time.monotonic() + seconds
        while True:
            i = self.typed.find('\x03', self.at)
            if i >= 0:
                self.at = i + 1
                return True
            wait = min(end - time.monotonic(), self.left())
            if wait <= 0:
                if self.left() <= 0:
                    raise Gone('time')
                return False
            if self.eof:
                if self.tty:
                    raise Gone('hung up')
                await asyncio.sleep(wait)
                return False
            await self.more(wait)

    async def ask(self, q):
        """Let them write one line. None for Ctrl+D, Stop for Ctrl+C."""
        if not self.tty:
            return await self.plain_line()
        ed = self.editor
        await self.show(ed.start(q.prompt, q.history, q.complete, q.hidden))
        simple = self.sh.simple and q.complete is not None
        if simple and self.sh.begun:                         # after "show ?" the router writes "show " again
            await self.show(ed.put(self.sh.begun))
            self.sh.begun = ''
        while True:
            run = LETTERS.match(self.typed, self.at) if ed.plain() else None
            if run and len(run[0]) > 1:                      # many letters at once: a program, or a paste
                self.at = run.end()
                await self.show(ed.put(run[0]))
                continue
            key = await self.key()
            if key is None:
                return None
            if simple and key == '?':                        # a router answers this key at once
                self.sh.begun = ed.text
                await self.show(ed.put('?') + ed.finish())
                self.judge()
                return ed.text
            with self.sh.limit():
                out, done = ed.feed(key)
            await self.show(out)
            if done:
                self.judge()
                if done[0] == 'break':
                    raise Stop
                return done[1] if done[0] == 'line' else None

    async def plain_line(self):
        """Without a terminal nothing is shown: we only cut the text into lines."""
        while True:
            i = self.typed.find('\n', self.at)
            if i >= 0:
                line, self.at = self.typed[self.at:i], i + 1
                return line.rstrip('\r')
            if self.eof:
                line, self.at = self.typed[self.at:], len(self.typed)
                return line or None
            if self.left() <= 0:
                raise Gone('time')
            if not await self.more(min(self.room.set['idle'], self.left())):
                raise Gone('idle')

    # --- programs that use the keyboard --------------------------------------------
    async def play(self, program, sh):
        """See apps.py: do what the program asks, until it ends."""
        answer, stop = None, False
        try:
            while True:
                try:
                    with sh.limit():
                        step = program.throw(Stop()) if stop else program.send(answer)
                except StopIteration as e:
                    return e.value or 0
                except Stop:
                    return 130
                answer, stop = None, False
                if isinstance(step, str):
                    await self.show(step)
                elif isinstance(step, Ask):
                    try:
                        answer = await self.ask(step)
                    except Stop:
                        stop = True
                elif isinstance(step, Key):
                    answer = await self.key(step.seconds)
                elif isinstance(step, Rest):
                    answer = await self.rest(step.seconds)
                elif isinstance(step, Sub):
                    answer = await self.live_in(step.shell)
        finally:
            program.close()

    async def live_in(self, new):
        """A shell inside the shell: su, ssh to another machine, docker exec."""
        old, self.sh = self.sh, new
        away = new.world is not old.world and not new.world.box
        new.layer.shell = new
        self.size(old.width, old.height)
        try:
            await self.keyboard(new)
            if away:
                await self.show('Connection to %s closed.\n' % new.called)
            return new.status
        except HangUp:
            if not away:
                raise
            await self.show('Connection to %s closed by remote host.\nConnection to %s closed.\n' % (new.called, new.called))
            return 255
        finally:
            self.sh, old.layer.shell = old, old
            old.width, old.height = new.width, new.height

    # --- lines -----------------------------------------------------------------------
    async def flush(self, sh):
        """Show what was printed, at the moment a real server would show it.
        True when they press Ctrl+C in between."""
        out, wait = sh.taken()
        gone, short = 0.0, 1.0
        if wait > MAX_WAIT and not self.visit.person:
            short = MAX_WAIT / wait                          # a program does not get to sleep for an hour
        bits, fd = [], 1
        for f, text, t in out + [(0, '', wait)]:
            if t - gone > .02 or f != fd:
                await self.show(''.join(bits), fd)
                bits = []
                if t - gone > .02:
                    if await self.rest((t - gone) * short):
                        await self.show('^C\n' if self.tty else '')
                        return True
                    gone = t
            bits.append(text)
            fd = f or fd
        return False

    async def do(self, sh, line, stdin='', keys=False):
        """Run one line and show the answer."""
        v = self.visit
        v.commands += 1
        if len(self.lines) < 80:
            self.lines.add(line.strip()[:400])
        v.frame('m', line.strip()[:4000])
        self.note('command', text=line.strip()[:4000], n=v.commands, **({'as': sh.user} if sh.user != (v.user or 'root') else {}))
        if v.commands > self.room.set['max_commands']:
            raise Gone('limit')
        if self.left() <= 0:
            raise Gone('time')
        v.running += 1
        try:
            await self.work(sh, line, stdin, keys)
        finally:
            v.running -= 1
            if self.room.ring:
                self.room.ring.sync(self.guest)              # what others can find from now on
                self.room.save()

    async def work(self, sh, line, stdin, keys):
        v = self.visit
        try:
            for _ in sh.pieces(line, stdin, keys):
                stopped = await self.flush(sh)
                app, new, sh.app, sh.next = sh.app, sh.next, None, None
                if stopped:
                    sh.status = 130
                    break
                if app:
                    sh.status = await self.play(app, sh)
                if new:
                    sh.status = await self.live_in(new)
            await self.flush(sh)
        except ShellSyntax as e:
            sh.status = 2
            await self.show(sh.wrong(e, bool(self.p.command)), 2)
        except (Leave, HangUp):
            await self.flush(sh)
            raise
        except SessionOver as e:
            await self.flush(sh)
            v.event('limit', why=str(e))
            if str(e) == 'endless loop' and await self.rest(min(90, self.left())):      # a real one hangs until they press Ctrl+C
                sh.status = 130
                return await self.show('^C\n' if self.tty else '')
            await self.show('-bash: fork: retry: Resource temporarily unavailable\n' if sh.world.role != 'router' else "sh: can't fork: Resource temporarily unavailable\n", 2)
            await self.rest(.3)
            raise Gone('limit') from None

    async def keyboard(self, sh):
        """Somebody types line by line."""
        if self.tty and not sh.quiet:
            await self.show(greeting(sh))
            await self.homeless(sh)
        self.size(sh.width, sh.height)
        waiting, bye = '', 'logout\n' if sh.name == '-bash' and not sh.world.box else 'exit\n' if not sh.world.box else ''
        came, count = time.time(), 0
        while True:
            if self.visit.person and self.room.set['owner_visits'] and time.time() - came > OWNER_AFTER[0] and count >= OWNER_AFTER[1] and not sh.layer.owner and not sh.world.box:
                await self.show(owner_comes_home(sh))
            sh.steps = 0
            try:
                line = await self.ask(Ask('> ' if waiting else sh.prompt(), False, past(sh) + sh.history, functools.partial(complete, sh) if not sh.simple else sh.words))
            except Stop:
                waiting, sh.status = '', 130
                continue
            if line is None:
                await self.show(bye if self.tty else '')
                return
            if not waiting and self.tty and sh.world.role != 'router':
                new = recall(line, past(sh) + sh.history)
                if isinstance(new, tuple):
                    await self.show('-bash: %s: event not found\n' % new[0])
                    continue
                if new != line:
                    await self.show(new + '\n')
                    line = new
            waiting += line + '\n'
            if len(waiting) > 65536:
                raise Gone('limit')
            if not waiting.strip():
                waiting = ''
                continue
            if sh.unfinished(waiting) and not (self.eof and not self.tty):
                continue
            text, waiting = waiting.rstrip('\n'), ''
            old = one_line(text)
            if line[:1] != ' ' and (not sh.history or sh.history[-1] != old):
                sh.history.append(old)
                del sh.history[:-500]
            count += 1
            try:
                await self.do(sh, text, keys=self.tty)
            except Leave:
                await self.show(bye if self.tty else '')
                return
            except Incomplete:
                sh.status = 2

    async def upload(self):
        """cat > file: everything that comes in belongs to the command."""
        command = self.p.command
        name = re.search(r'(?:>\s*|\bof=|\btee\s+)([^\s;&|<>"\']+)', command)
        drop = Drop(self.room, self.visit, name[1] if name else '', 'stdin')
        while not self.eof:
            try:
                data = await asyncio.wait_for(self.p.stdin.read(32768), 3)
            except (TimeoutError, asyncssh.TerminalSizeChanged):
                break
            except (asyncssh.BreakReceived, asyncssh.SignalReceived):
                break
            if not data:
                self.eof = True
            elif not drop.add(data):
                break
        return drop

    async def homeless(self, sh):
        """What a real server says when somebody deleted the home folder."""
        if not sh.world.box and sh.layer.raw(sh.home) is None:
            await self.show('Could not chdir to home directory %s: No such file or directory\n' % sh.home, 2)

    async def single(self):
        """ssh host "command": one line, then goodbye."""
        await self.homeless(self.sh)
        stdin, drop = '', None
        command = self.p.command
        if NEEDS_STDIN.search(command) and not self.tty:
            drop = await self.upload()
            stdin = bytes((drop.whole.data or drop.sums.head)[:TO_SHELL]).decode('utf-8', 'surrogateescape')
            self.sh.brought = stdin, drop                    # "tar xz -" looks into all of it
        try:
            self.sh.last = True
            await self.do(self.sh, command, stdin, keys=self.tty)
        except Incomplete:
            await self.show('bash: -c: line 1: syntax error: unexpected end of file\n', 2)
            self.sh.status = 1
        except Leave:
            pass
        finally:
            if drop and drop.sums.size:
                facts = drop.close()
                size = len(to_bytes(stdin))
                for node in list(self.sh.layer.mine.values()):       # the file on the fake disk is this one
                    if node is not None and node.kind == 'f' and node.data and isinstance(node.data, str) and (node.data == stdin or len(node.data) > 1000 and node.length() == size and stdin.startswith(node.data)):
                        node.size, node.sums, node.data = facts['size'], facts, stdin[:65536]
                if len(stdin) > 1000 and re.search(r'\bbase64\s+(-d|--decode|-di|-id)\b', command):
                    self.unwrapped(drop, stdin)

    def unwrapped(self, drop, stdin):
        """base64 -d > file: the file behind the text gets its own size and hashes."""
        text = bytes(drop.whole.data or b'').translate(None, b'\r\n \t')
        try:
            raw = base64.b64decode(text[:len(text) // 4 * 4])
        except ValueError:
            return
        for path, node in list(self.sh.layer.mine.items()):
            if node is not None and node.kind == 'f' and isinstance(node.data, str) and len(node.data) > 500 and raw.startswith(to_bytes(node.data[:4000])):
                new = Drop(self.room, self.visit, path, 'base64', node)
                for i in range(0, len(raw), 65536):
                    if not new.add(raw[i:i + 65536]):
                        break
                return new.close()

    async def files(self):
        """sftp and scp."""
        idle = self.room.set['idle']

        async def read(n):
            if self.left() <= 0:
                raise Gone('time')
            while True:
                try:
                    return await asyncio.wait_for(self.p.stdin.readexactly(n), idle)
                except TimeoutError:
                    raise Gone('idle') from None
                except asyncssh.TerminalSizeChanged:
                    continue
        if self.p.subsystem:
            self.visit.event('subsystem', name='sftp')
            await sftp(self.room, self.visit, self.sh, read, self.send)
        else:
            self.visit.commands += 1
            self.visit.frame('m', self.p.command[:4000])
            self.visit.event('command', text=self.p.command[:4000], n=self.visit.commands)
            self.sh.status = await scp(self.room, self.visit, self.sh, self.p.command, read, self.send)


async def enter(room, process):
    """The door is open: this is one session of a visit."""
    s = Session(room, process)
    v = s.visit
    v.sessions += 1
    if v.sessions > 40:
        process.exit(1)
        return
    if s.tty:
        v.width, v.height = s.size(*process.term_size[:2])
    if room.ring:
        room.ring.arrive(s)
    try:
        if process.subsystem or re.match(r'scp\s+(-\w+\s+)*-\w*[tf]\w*\s', process.command or ''):
            await s.files()
        elif process.command:
            await s.single()
        else:
            await s.keyboard(s.sh)
        v.why = v.why or ('left' if not process.command and not process.subsystem else 'done')
    except Gone as e:
        v.why = str(e)
        if v.why == 'idle' and s.tty:
            try:
                await s.show('\x07timed out waiting for input: auto-logout\n')
            except Gone:
                pass
    except HangUp as e:
        v.why = str(e)
        asyncio.get_running_loop().call_later(.2, process.channel.get_connection().abort)
    except TooMuch as e:
        v.why = str(e)
        process.channel.get_connection().abort()
    except SessionOver as e:
        v.why = 'limit'
        v.event('limit', why=str(e))
    except asyncio.IncompleteReadError:
        v.why = 'done'
    except (ConnectionError, asyncssh.Error):
        v.why = 'hung up'
    except Exception as e:                                   # our own mistake: write it down, stay up
        v.event('bug', what='%s: %s' % (type(e).__name__, str(e)[:200]))
        logging.exception('visit %s', v.id)
    finally:
        s.judge()
        if room.ring:
            script = s.script()
            if script:
                room.ring.join(v.ip, script)
            room.ring.leave(s)
            room.save(True)
        try:
            process.exit(s.home.status & 255)
        except (OSError, asyncssh.Error):
            pass
