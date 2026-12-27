"""The door: a real SSH server in front of the fake shell.

AsyncSSH does the encryption. This file decides who gets in, hands every
command to shell.py and refuses everything that could reach outside.
"""
import asyncio
import ctypes.util
import hashlib
import hmac
import json
import logging
import os
import re
import socket
import time


def find_nettle(name):
    """AsyncSSH looks for the "nettle" library by starting another program.
    The locked room forbids that, so we try the names of the file ourselves."""
    for file in ('libnettle.so.9', 'libnettle.so.8') if name == 'nettle' else ():
        try:
            ctypes.CDLL(file)
            return file
        except OSError:
            pass


_search = ctypes.util.find_library
ctypes.util.find_library = find_nettle
import asyncssh                                              # noqa: E402
ctypes.util.find_library = _search

from .commands import PATHS
from .disk import Layer
from .parse import Incomplete, ShellSyntax
from .record import Log, Visit
from .shell import Leave, SessionOver, Shell, finished
from .world import BANNER, KERNEL, World

# The same lists, in the same order, as OpenSSH 8.2 on Ubuntu 20.04. Tools
# recognise a server by them, so the library's own defaults would give us away.
KEX = ['curve25519-sha256', 'curve25519-sha256@libssh.org', 'ecdh-sha2-nistp256', 'ecdh-sha2-nistp384', 'ecdh-sha2-nistp521',
       'diffie-hellman-group-exchange-sha256', 'diffie-hellman-group16-sha512', 'diffie-hellman-group18-sha512', 'diffie-hellman-group14-sha256']
CIPHERS = ['chacha20-poly1305@openssh.com', 'aes128-ctr', 'aes192-ctr', 'aes256-ctr', 'aes128-gcm@openssh.com', 'aes256-gcm@openssh.com']
MACS = ['umac-64-etm@openssh.com', 'umac-128-etm@openssh.com', 'hmac-sha2-256-etm@openssh.com', 'hmac-sha2-512-etm@openssh.com',
        'hmac-sha1-etm@openssh.com', 'umac-64@openssh.com', 'umac-128@openssh.com', 'hmac-sha2-256', 'hmac-sha2-512', 'hmac-sha1']

# Two of them need the nettle library. Without it we still work, but a careful
# scanner can see that we are not OpenSSH.
_known = {name.decode() for name in asyncssh.mac.get_mac_algs()}
MISSING = [name for name in MACS if name not in _known]
MACS = [name for name in MACS if name in _known]

HOST_KEYS = ['rsa-sha2-512', 'rsa-sha2-256', 'ssh-rsa', 'ecdsa-sha2-nistp256', 'ssh-ed25519']

COMMON = re.compile(r'pass|admin|root|user|test|qwer|asdf|zxc|abc|1234?|111|000|ubuntu|debian|linux|server|welcome|login|changeme|'
                    r'letmein|deploy|backup|oracle|guest|hello|love|secret|master|20[12]\d|p@ss|zaq', re.I)
NEEDS_STDIN = re.compile(r'(^|[;&|]\s*)\s*(cat\s*($|>|\|)|(ba|da)?sh\s*($|-s)|tee|dd\s|base64\s+-d|tar\s.*-|(ch)?passwd|crontab\s+-\s*$|read\b)')
KEY = re.compile(r'((?:ssh|ecdsa|sk)-[\w@.\-]{3,60})\s+(AAAA[0-9A-Za-z+/=]{20,2000})[ \t]*([^\s"\']{0,80})')

DEFAULTS = {
    'listen': '127.0.0.1', 'port': 2222,
    'max_visits': 60, 'max_per_ip': 6,       # people inside at the same time
    'idle': 120, 'longest': 900,             # seconds
    'max_commands': 300,
    'never_let_in': [],                      # your own addresses
}


class Room:
    """Everything the visitors share."""

    def __init__(self, folder, settings=None):
        self.folder = folder
        self.set = {**DEFAULTS, **(settings or {})}
        with open(os.path.join(folder, 'seed.json'), encoding='utf-8') as f:
            seed = json.load(f)
        self.seed, self.boot = seed['seed'], seed['boot']
        self.log = Log(folder)
        self.inside, self.per_ip = 0, {}
        self.tries, self.welcome = {}, {}        # ip -> attempts, ip -> {user: the password that works}
        self.layers, self.planted = {}, {}
        self.world, self.world_age = None, 0
        self.fresh_world()

    def fresh_world(self):
        """Rebuild once a day, so last night's backup is really from last night."""
        if self.world is None or time.time() - self.world_age > 86400:
            self.world = World(self.seed, self.boot, PATHS)
            self.world_age = time.time()
            self.layers.clear()

    def layer(self, ip):
        """The same visitor finds their own files again when they return."""
        self.fresh_world()
        now = time.time()
        for old in [k for k, l in self.layers.items() if now - l.touched > 86400]:
            del self.layers[old]
        while len(self.layers) >= 48:
            del self.layers[min(self.layers, key=lambda k: self.layers[k].touched)]
        return self.layers.setdefault(ip, Layer(self.world.disk))

    def lets_in(self, ip, user, password):
        """Weak passwords work after a few tries, like on a badly kept server.

        If any password worked at once, attackers would know it is a trap.
        """
        known = self.welcome.get(ip, {})
        if user in known:                        # a real user has one password, not many
            return known[user] == password
        if len(self.tries) > 20000:
            self.tries.clear()
        self.tries[ip] = self.tries.get(ip, 0) + 1
        need = 1 + hmac.new(self.seed.encode(), ip.encode(), hashlib.sha256).digest()[0] % 3
        real = user in self.world.users and self.world.users[user][1].startswith(('/root', '/home/'))
        weak = 0 < len(password) <= 24 and (password == user or len(password) <= 6 or bool(COMMON.search(password)))
        if not (real and weak and self.tries[ip] >= need):
            return False
        if len(self.welcome) > 5000:
            self.welcome.clear()
        self.welcome.setdefault(ip, {})[user] = password
        return True

    def notice_keys(self, visit, text):
        """A bot leaves its own key to come back later. That key will work."""
        for kind, blob, note in KEY.findall(text)[:5]:
            if len(self.planted) < 500:
                self.planted[blob] = visit.ip
            visit.event('key', kind=kind, print=hashlib.sha256(blob.encode()).hexdigest()[:32], note=note)


class Door(asyncssh.SSHServer):
    def __init__(self, room):
        self.room, self.visit, self.counted, self.wrong = room, None, False, 0

    def connection_made(self, conn):
        self.conn = conn
        room, ip = self.room, (conn.get_extra_info('peername') or ('?', 0))[0].replace('::ffff:', '')
        if ip in room.set['never_let_in'] or room.inside >= room.set['max_visits'] or room.per_ip.get(ip, 0) >= room.set['max_per_ip']:
            conn.abort()
            return
        self.ip, self.counted = ip, True
        room.inside += 1
        room.per_ip[ip] = room.per_ip.get(ip, 0) + 1
        self.visit = Visit(room.log, ip, 0)
        conn.set_extra_info(visit=self.visit)
        # Nobody stays for ever, even without typing anything.
        self.alarm = asyncio.get_running_loop().call_later(room.set['longest'] + 60, conn.abort)
        speak_like_openssh(conn)

    def connection_lost(self, exc):
        if self.counted:
            self.alarm.cancel()
            self.room.inside -= 1
            self.room.per_ip[self.ip] -= 1
            if self.room.per_ip[self.ip] <= 0:
                del self.room.per_ip[self.ip]
            self.visit.finish(type(exc).__name__ if exc else '')

    # --- who gets in -----------------------------------------------------
    def begin_auth(self, username):
        v = self.visit
        v.client = (self.conn.get_extra_info('client_version') or '')[:120]
        v.hassh = hassh(getattr(self.conn, '_client_kexinit', b''))
        v.event('knock', client=v.client, hassh=v.hassh)
        return True

    def password_auth_supported(self):
        return True

    def public_key_auth_supported(self):
        return True

    async def validate_password(self, username, password):
        good = self.room.lets_in(self.ip, username, password)
        self.visit.event('login', user=username[:64], password=password[:128], ok=good)
        if good:
            self.visit.user, self.visit.password = username[:64], password[:128]
            return True
        self.wrong += 1
        await asyncio.sleep(1.4 + os.urandom(1)[0] / 255)      # a real server is slow to say no
        if self.wrong >= 6:
            self.conn.disconnect(asyncssh.DISC_PROTOCOL_ERROR, 'Too many authentication failures')
        return False

    def validate_public_key(self, username, key):
        blob = key.export_public_key('openssh').split()[1].decode()
        good = blob in self.room.planted and username in self.room.world.users
        self.visit.event('login', user=username[:64], key=hashlib.sha256(blob.encode()).hexdigest()[:32], ok=good)
        if good:
            self.visit.user = username[:64]
        return good

    # --- no way out ------------------------------------------------------
    def connection_requested(self, dest_host, dest_port, orig_host, orig_port):
        self.visit.event('tunnel', to='%s:%s' % (dest_host[:200], dest_port))
        return False

    def server_requested(self, listen_host, listen_port):
        self.visit.event('tunnel', to='listen %s:%s' % (listen_host[:200], listen_port))
        return False

    def unix_connection_requested(self, dest_path):
        self.visit.event('tunnel', to=dest_path[:200])
        return False

    def unix_server_requested(self, listen_path):
        self.visit.event('tunnel', to='listen ' + listen_path[:200])
        return False


def speak_like_openssh(conn):
    """The few places where the library differs from a real OpenSSH."""
    original = conn._recv_version

    def first_line():
        end = conn._inpbuf.find(b'\n')
        line = bytes(conn._inpbuf[:end])
        if end >= 0 and not line.startswith((b'SSH-2.0-', b'SSH-1.99-')):
            old = re.match(rb'SSH-\d+\.\d+-', line)
            conn._transport.write(b'Protocol major versions differ.\r\n' if old else b'Invalid SSH identification string.\r\n')
        return original()
    conn._recv_handler = first_line
    conn._server_host_key_algs = [k.encode() for k in HOST_KEYS]      # the library adds names nobody else uses
    conn._get_extra_kex_algs = lambda: [b'kex-strict-s-v00@openssh.com']


def hassh(packet):
    """A fingerprint of the visitor's SSH program: md5 of what it offers."""
    try:
        i, lists = 17, []
        for _ in range(8):
            n = int.from_bytes(packet[i:i + 4], 'big')
            lists.append(packet[i + 4:i + 4 + n].decode('ascii'))
            i += 4 + n
        offer = ';'.join([lists[0], lists[2], lists[4], lists[6]])
        return hashlib.md5(offer.encode(), usedforsecurity=False).hexdigest() if lists[0] else None
    except (UnicodeDecodeError, IndexError):
        return None


class Session:
    """One visitor sitting at the fake shell."""

    def __init__(self, room, process):
        self.room, self.p = room, process
        self.visit = process.channel.get_connection().get_extra_info('visit')
        self.tty = bool(process.term_type)
        self.shell = Shell(room.world, room.layer(self.visit.ip), self.visit.user or 'root', self.note, self.tty,
                           process.channel.get_connection().get_extra_info('peername')[:2])
        self.deadline = time.time() + room.set['longest']

    def note(self, kind, /, **data):
        self.visit.event(kind, **data)
        if kind == 'write' and 'authorized_keys' in data['path']:
            self.room.notice_keys(self.visit, data['text'])
        if kind == 'password' and data['new'] and data['user'] in self.room.world.users:
            self.room.welcome.setdefault(self.visit.ip, {})[data['user']] = data['new']

    async def show(self, text, fd=1):
        self.visit.frame('o', text)
        stream = self.p.stderr if fd == 2 and not self.tty else self.p.stdout
        stream.write(text)
        await asyncio.wait_for(stream.drain(), 20)

    async def do(self, line, stdin=''):
        """Run a line and show the answer. False means the visit is over."""
        v = self.visit
        v.commands += 1
        v.frame('m', line.strip()[:4000])
        v.event('command', text=line.strip()[:4000], n=v.commands)
        if v.commands > self.room.set['max_commands'] or time.time() > self.deadline:
            v.event('limit', why='commands or time')
            return False
        going = True
        try:
            shown, wait = self.shell.run(line, stdin)
        except ShellSyntax as e:
            shown, wait, self.shell.status = [(2, 'bash: -c: line 0: %s\n' % e if self.p.command else 'bash: %s\n' % e)], 0, 2
        except Leave:
            shown, wait, going = self.shell.shown + ([(1, 'logout\n')] if self.tty else []), 0, False
        except SessionOver as e:
            v.event('limit', why=str(e))
            shown, wait, going = [(2, 'bash: fork: retry: Resource temporarily unavailable\n')], .3, False
        if wait:
            await asyncio.sleep(wait)
        joined = []
        for fd, text in shown:
            if joined and joined[-1][0] == fd:
                joined[-1][1].append(text)
            else:
                joined.append((fd, [text]))
        for fd, bits in joined:
            await self.show(''.join(bits), fd)
        if self.shell.asks and self.tty:
            await self.new_password()
        self.shell.asks = None
        return going

    async def new_password(self):
        answers = []
        self.p.channel.set_echo(False)
        for question in ('New password: ', 'Retype new password: '):
            await self.show(question)
            answers.append((await self.line()).strip())
            await self.show('\n')
        self.p.channel.set_echo(True)
        same = answers[0] == answers[1] and answers[0]
        if same:
            self.note('password', user=self.shell.asks, new=answers[0][:60])
        await self.show('passwd: password updated successfully\n' if same else 'Sorry, passwords do not match.\npasswd: Authentication token manipulation error\n')

    async def line(self):
        left = max(1, min(self.room.set['idle'], self.deadline - time.time()))
        return await asyncio.wait_for(self.p.stdin.readline(), left)

    def prompt(self):
        s = self.shell
        cwd = '~' + s.cwd[len(s.home):] if s.cwd == s.home or s.cwd.startswith(s.home + '/') else s.cwd
        return '%s@%s:%s%s ' % (s.user, self.room.world.host, cwd, '#' if s.uid == 0 else '$')

    def welcome(self):
        w, now = self.room.world, time.time()
        return (f'Welcome to Ubuntu 20.04.6 LTS (GNU/Linux {KERNEL} x86_64)\n\n * Documentation:  https://help.ubuntu.com\n'
                ' * Management:     https://landscape.canonical.com\n * Support:        https://ubuntu.com/pro\n\n'
                f'  System load:  3.92               Processes:             {len(w.processes) + 94}\n'
                f'  Usage of /:   38.8% of 78.24GB   Users logged in:       0\n  Memory usage: 41%                IPv4 address for eth0: {w.ip}\n\n\n'
                f'{w.rng.randint(90, 180)} updates can be applied immediately.\n\nNew release \'22.04.5 LTS\' available.\nRun \'do-release-upgrade\' to upgrade to it.\n\n\n'
                f'*** System restart required ***\nLast login: {time.strftime("%a %b %e %H:%M:%S %Y", time.gmtime(now - 97000))} from {w.net}7\n')

    async def keyboard(self):
        """Somebody types line by line."""
        if self.tty:
            await self.show(self.welcome())
        waiting = ''
        while True:
            if self.tty:
                await self.show('> ' if waiting else self.prompt())
            try:
                line = await self.line()
            except asyncssh.BreakReceived:
                waiting = ''
                await self.show('^C\n')
                continue
            except asyncssh.TerminalSizeChanged:
                continue
            except asyncssh.SignalReceived:
                return
            if not line:
                if self.tty:
                    await self.show('logout\n')
                return
            if self.tty:
                self.visit.frame('o', line)              # what they typed was on screen too
            waiting += line
            if len(waiting) > 65536:
                return
            if not waiting.strip():
                waiting = ''
                continue
            if not finished(waiting):
                continue
            text, waiting = waiting, ''
            self.shell.history.append(text.strip())
            if not await self.do(text):
                return

    async def single(self):
        """ssh host "command": one line, then goodbye."""
        stdin = ''
        if NEEDS_STDIN.search(self.p.command):
            while len(stdin) < 256 * 1024:
                try:
                    more = await asyncio.wait_for(self.p.stdin.read(16384), 3)
                except (asyncio.TimeoutError, asyncssh.BreakReceived, asyncssh.TerminalSizeChanged, asyncssh.SignalReceived):
                    break
                if not more:
                    break
                stdin += more
            if stdin:
                self.visit.event('stdin', size=len(stdin), sha256=hashlib.sha256(stdin.encode('utf-8', 'surrogateescape')).hexdigest(), start=stdin[:200])
        try:
            await self.do(self.p.command, stdin)
        except Incomplete:
            await self.show('bash: -c: line 1: syntax error: unexpected end of file\n', 2)
            self.shell.status = 1


async def enter(room, process):
    s = Session(room, process)
    v = s.visit
    v.sessions += 1
    if v.sessions > 40:
        process.exit(1)
        return
    v.width, v.height = (min(max(n, d // 2), 300) for n, d in zip(process.term_size[:2], (80, 24))) if s.tty else (80, 24)
    try:
        if process.subsystem:
            v.event('subsystem', name=process.subsystem[:40])
            s.shell.status = 1
        elif process.command:
            await s.single()
        else:
            await s.keyboard()
    except SessionOver as e:
        v.event('limit', why=str(e))
    except (asyncio.TimeoutError, ConnectionError, asyncssh.Error):
        pass
    except Exception as e:                                   # our own mistake: write it down, stay up
        v.event('bug', what='%s: %s' % (type(e).__name__, str(e)[:200]))
        logging.exception('visit %s', v.id)
    finally:
        try:
            process.exit(s.shell.status)
        except (OSError, asyncssh.Error):
            pass


async def serve(folder, settings=None, ready=None):
    asyncssh.set_log_level(logging.CRITICAL)
    room = Room(folder, settings)
    where = dict(host=room.set['listen'], port=room.set['port'])
    if int(os.environ.get('LISTEN_FDS', 0)) == 1:            # systemd opened the door for us
        where = dict(sock=socket.socket(fileno=3))
    # Read our own keys once. Checking the RSA key again for every visitor
    # took 0.2 s each time, enough for a few bots to slow everything down.
    asyncssh.set_default_skip_rsa_key_validation(True)
    keys = [asyncssh.read_private_key(os.path.join(folder, 'keys', k)) for k in ('rsa', 'ecdsa', 'ed25519')]
    server = await asyncssh.listen(
        **where, config=None, server_factory=lambda: Door(room), process_factory=lambda p: enter(room, p), server_host_keys=keys,
        server_version=BANNER, kex_algs=KEX, encryption_algs=CIPHERS, mac_algs=MACS, compression_algs=['none', 'zlib@openssh.com'],
        signature_algs=['ssh-ed25519', 'ssh-rsa', 'rsa-sha2-256', 'rsa-sha2-512', 'ecdsa-sha2-nistp256', 'ecdsa-sha2-nistp384', 'ecdsa-sha2-nistp521'],
        send_server_host_keys=True,
        login_timeout=60, allow_scp=False, sftp_factory=None, agent_forwarding=False,
        x11_forwarding=False, gss_host=None, encoding='utf-8', errors='surrogateescape', max_line_length=16384, line_history=100)
    room.log.event('open', version=__import__('room22').__version__)
    if ready:
        ready(server, room)
    await server.wait_closed()
