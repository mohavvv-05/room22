"""The door: a real SSH server in front of the fake company.

AsyncSSH does the encryption. This file decides who gets in and refuses
everything that could reach outside. What visitors do inside is in room.py.
"""
import asyncio
import ctypes
import ctypes.util
import gc
import hashlib
import json
import logging
import os
import re
import socket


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
from .company import Company
from .record import Line, Visit
from .room import DEFAULTS, Room, enter
from .tunnel import nowhere
from . import telnet

# The same lists, in the same order, as OpenSSH 8.2 (Ubuntu 20.04) and 8.4
# (Debian 11). Tools recognise a server by them, so the library's own
# defaults would give us away. That is also why only the machines with these
# two versions can stand at the front: the others are reached from inside.
FRONTS = ('files', 'web', 'db', 'gpu')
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

TUNNELS, AT_ONCE, ALL_AT_ONCE = 40, 8, 60     # tunnels of one visit, at the same time, and of everybody
WINDOW = 32 * 1024
HOST_KEYS = ['rsa-sha2-512', 'rsa-sha2-256', 'ssh-rsa', 'ecdsa-sha2-nistp256', 'ssh-ed25519']



class Door(asyncssh.SSHServer):
    def __init__(self, room):
        self.room, self.visit, self.counted, self.wrong, self.keys = room, None, False, 0, {}

    def connection_made(self, conn):
        self.conn = conn
        room, ip = self.room, (conn.get_extra_info('peername') or ('?', 0))[0].replace('::ffff:', '')
        if room.is_full(ip):
            conn.abort()
            return
        self.ip, self.counted = ip, True
        room.inside += 1
        room.per_ip[ip] = room.per_ip.get(ip, 0) + 1
        self.visit = Visit(room.line, ip, room.set['public_ip'])
        conn.set_extra_info(visit=self.visit)
        # Nobody stays for ever, even without typing anything.
        self.alarm = asyncio.get_running_loop().call_later(room.set['longest_person'] + 60, conn.abort)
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

    def kbdint_auth_supported(self):
        return False                             # Ubuntu and Debian switch it off, so the question is "root@host's password:"

    async def validate_password(self, username, password):
        no = self.room.why_not(self.ip, username, password)
        good = not no
        self.visit.tries += 1
        self.visit.event('login', user=username[:64], password=password[:128], ok=good, **({'no': no} if no else {}))
        self.room.passed_on(self.visit, username, password)
        self.room.remember_login(self.ip, username, 'password', good)
        if good:
            self.visit.user, self.visit.password = username[:64], password[:128]
            return True
        await asyncio.sleep(1.4 + os.urandom(1)[0] / 255)      # a real server is slow to say no
        self.refused()
        return False

    def refused(self):
        """Six wrong tries, passwords and keys together: a real server hangs up then."""
        self.wrong += 1
        if self.wrong >= 6:
            self.conn.disconnect(asyncssh.DISC_PROTOCOL_ERROR, 'Too many authentication failures')

    def validate_public_key(self, username, key):
        blob = key.export_public_key('openssh').split()[1].decode()
        if (username, blob) in self.keys:                    # first they ask if we know it, then they sign: one try, not two
            return self.keys[username, blob]
        ring, known = self.room.ring, username in self.room.everyone(self.ip)
        good = known and (ring.opens(blob, username) if ring else blob in self.room.planted)
        self.keys[username, blob] = good
        self.visit.tries += 1
        self.visit.event('login', user=username[:64], key=hashlib.sha256(blob.encode()).hexdigest()[:32], ok=good,
                         **({} if good else {'no': 'nobody' if not known else 'removed' if blob in self.room.planted else 'no key'}))
        if good:
            self.visit.user = username[:64]
            self.room.remember_login(self.ip, username, 'publickey', True)
        else:
            self.refused()
        return good

    # --- inside ------------------------------------------------------------
    def session_requested(self):
        return Process(lambda p: enter(self.room, p), None, 3, False)

    # --- no way out ------------------------------------------------------
    def connection_requested(self, dest_host, dest_port, orig_host, orig_port):
        v = self.visit
        v.event('tunnel', to='%s:%s' % (dest_host[:200], dest_port))
        v.tunnels += 1
        room = self.room
        if not room.set['tunnels'] or v.tunnels > TUNNELS or v.open_tunnels >= AT_ONCE or room.tunnels >= ALL_AT_ONCE:
            return False

        async def end(reader, writer):
            v.open_tunnels += 1
            room.tunnels += 1
            try:
                await nowhere(v, dest_host, dest_port, reader, writer, room.set['public_ip'] or '192.0.2.1')
            finally:
                v.open_tunnels -= 1
                room.tunnels -= 1
        # A small window: whoever pushes a lot of data has to wait, so many tunnels cannot fill the memory
        return self.conn.create_tcp_channel(window=WINDOW), end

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


class Process(asyncssh.SSHServerProcess):
    """The library refuses "sftp" when we do not use its own sftp server. We have ours."""

    def subsystem_requested(self, subsystem):
        return subsystem == 'sftp'

    def session_started(self):
        stdin, stdout, stderr = asyncssh.SSHReader(self, self._chan), asyncssh.SSHWriter(self, self._chan), asyncssh.SSHWriter(self, self._chan, asyncssh.EXTENDED_DATA_STDERR)
        self._conn.create_task(self._start_process(stdin, stdout, stderr), stdin.logger)


def gifts():
    """The open doors and files systemd gave us, by name."""
    n, names = int(os.environ.get('LISTEN_FDS', 0)), os.environ.get('LISTEN_FDNAMES', '').split(':')
    return {(names[i] if i < len(names) else ''): 3 + i for i in range(n)}


def open_room(folder, settings=None):
    """Read everything we need from the disk, once. After this the disk can be locked."""
    given = os.environ.get('CREDENTIALS_DIRECTORY')          # systemd shows us only these few files
    where = (lambda *p: os.path.join(given, '_'.join(p))) if given else (lambda *p: os.path.join(folder, *p))
    if given and os.path.exists(where('settings')):
        import tomllib
        with open(where('settings'), 'rb') as f:
            settings = {**tomllib.load(f), **(settings or {})}
    unknown = set(settings or {}) - set(DEFAULTS)
    if unknown:
        raise SystemExit('room22.toml: unknown setting: ' + ', '.join(sorted(unknown)))
    settings = {**DEFAULTS, **(settings or {})}
    if settings['front'] not in FRONTS:
        raise SystemExit('room22.toml: front must be one of: ' + ', '.join(FRONTS))
    with open(where('seed') if given else where('seed.json'), encoding='utf-8') as f:
        seed = json.load(f)
    # Read our own keys once. Checking the RSA key again for every visitor
    # took 0.2 s each time, enough for a few attackers to slow everything down.
    asyncssh.set_default_skip_rsa_key_validation(True)
    keys = [asyncssh.read_private_key(where('keys', k)) for k in ('rsa', 'ecdsa', 'ed25519')]
    pipe = gifts().get('line')
    if pipe is None:
        from .vault import Vault                             # no storage program: we write ourselves
        line = Line(vault=Vault(folder, settings))
    else:
        line = Line(pipe=pipe)
    public = [k.export_public_key('openssh').decode().strip() for k in keys]
    room = Room(Company(seed['seed'], seed['boot'], PATHS, settings['front'], settings['public_ip'], settings['public_owner'], public), line, settings)
    if room.ring:                                            # who was here before we started again?
        try:
            with open(where('ring') if given else where('ring.json'), encoding='utf-8') as f:
                room.ring.load(json.loads(f.read(1 << 19) or '{}'))
        except (OSError, ValueError, TypeError, AttributeError, KeyError) as e:
            room.ring.wipe()
            if not isinstance(e, FileNotFoundError):
                line.event('ring-lost', why=type(e).__name__)
    return room, keys


async def serve(folder, settings=None, ready=None, locked=False):
    asyncssh.set_log_level(logging.CRITICAL)
    room, keys = open_room(folder, settings)
    door = gifts().get('door', gifts().get('room22.socket'))
    sock = socket.socket(fileno=door) if door is not None else socket.create_server((room.set['listen'], room.set['port']), backlog=64)
    room.line.loop = asyncio.get_running_loop()
    server = await asyncssh.listen(
        sock=sock, config=None, server_factory=lambda: Door(room), server_host_keys=keys, line_editor=False, encoding=None,
        server_version=room.front.system.ssh.removeprefix('SSH-2.0-'), kex_algs=KEX, encryption_algs=CIPHERS, mac_algs=MACS, compression_algs=['none', 'zlib@openssh.com'],
        signature_algs=['ssh-ed25519', 'ssh-rsa', 'rsa-sha2-256', 'rsa-sha2-512', 'ecdsa-sha2-nistp256', 'ecdsa-sha2-nistp384', 'ecdsa-sha2-nistp521'],
        send_server_host_keys=True, login_timeout=60, agent_forwarding=False, x11_forwarding=False, gss_host=None)
    second = gifts().get('telnet')
    if second is not None or room.set['telnet_port'] and door is None:           # -1: any free port, for the tests
        room.telnet = await telnet.serve(room, socket.socket(fileno=second) if second is not None else socket.create_server((room.set['listen'], max(0, room.set['telnet_port'])), backlog=32))
    shut = 0
    if locked:
        from .lock import lock
        room.warm_up()                                       # nothing may be read from the disk later
        gc.collect()
        gc.freeze()                                          # the fake machines stay: do not search them again and again
        shut = lock()
    room.line.event('open', version=__import__('room22').__version__, front=room.set['front'], landlock=shut, mac=not MISSING)
    if ready:
        ready(server, room)
    await server.wait_closed()
