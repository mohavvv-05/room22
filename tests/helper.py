"""Starts Room 22 on a private port, in a temporary folder, for the tests."""
import asyncio
import json
import os
import random
import re
import signal
import sys
import tempfile
import time

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import asyncssh                                              # noqa: E402

from room22 import door                                      # noqa: E402
from room22.commands import PATHS                            # noqa: E402
from room22.company import Company                           # noqa: E402
from room22.disk import Guest                                # noqa: E402
from room22.shell import Shell                               # noqa: E402

Shell.strict = True                                          # our own mistakes must stop the test
COMPANY = Company('test', 1.785e9, PATHS)


def make_folder(folder, seed='test'):
    os.mkdir(folder + '/keys')
    for name, kind in (('rsa', 'ssh-rsa'), ('ecdsa', 'ecdsa-sha2-nistp256'), ('ed25519', 'ssh-ed25519')):
        asyncssh.generate_private_key(kind).write_private_key(folder + '/keys/' + name)
    with open(folder + '/seed.json', 'w') as f:
        json.dump({'seed': seed, 'boot': 1.785e9}, f)


class Lab:
    def __init__(self, **settings):
        self.settings = {'port': 0, 'max_per_ip': 100, **settings}

    async def __aenter__(self):
        self.tmp = tempfile.TemporaryDirectory(prefix='room22-')
        self.folder = self.tmp.name
        make_folder(self.folder)
        up = asyncio.Event()

        def ready(server, room):
            self.server, self.room, self.port = server, room, server.get_port()
            up.set()
        self.task = asyncio.create_task(door.serve(self.folder, self.settings, ready))
        await asyncio.wait({asyncio.create_task(up.wait()), self.task}, timeout=20, return_when=asyncio.FIRST_COMPLETED)
        if self.task.done():
            self.task.result()
        return self

    async def __aexit__(self, *_):
        self.server.close()
        await asyncio.sleep(.1)
        self.task.cancel()
        self.tmp.cleanup()

    def connect(self, user='root', password='123456', ip=None, **kw):
        return asyncssh.connect('127.0.0.1', self.port, username=user, password=password, known_hosts=None, local_addr=(ip, 0) if ip else None,
                                client_keys=kw.pop('client_keys', None), config=None, agent_path=None, **kw)

    async def login(self, user='root', password='123456', **kw):
        """Try like an attacker: the door only opens after a few attempts."""
        for _ in range(4):
            try:
                return await self.connect(user, password, **kw)
            except asyncssh.PermissionDenied:
                pass
        raise AssertionError('the door never opened')

    def events(self, kind=None):
        out = []
        for name in sorted(os.listdir(self.folder)):
            if name.startswith('events-'):
                with open(os.path.join(self.folder, name), encoding='utf-8') as f:
                    out += [json.loads(line) for line in f]
        return [e for e in out if kind is None or e['ev'] == kind]


def worked():
    """Processor time that this program really got. time.process_time() also counts
    what the owner of the big machine gave to other customers ("steal" in top)."""
    left = signal.getitimer(signal.ITIMER_VIRTUAL)[0]
    if not left:
        signal.setitimer(signal.ITIMER_VIRTUAL, left := 9e5)
    return 9e5 - left


class Screen:
    """A very small terminal: what a person would really see."""

    def __init__(self, width=100, height=30):
        self.w, self.h = width, height
        self.rows, self.x, self.y, self.left = [[' '] * width for _ in range(height)], 0, 0, ''
        self.other = None

    def feed(self, text):
        text, self.left = self.left + text, ''
        i = 0
        while i < len(text):
            c = text[i]
            if c == '\x1b':
                m = re.compile(r'\x1b(\[([?\d;]*)([A-Za-z@])|[^\[])').match(text, i)
                if not m:
                    self.left = text[i:]
                    return
                i = m.end()
                if m[3]:
                    self.code(m[3], m[2])
                continue
            i += 1
            if c == '\n':
                self.y += 1
            elif c == '\r':
                self.x = 0
            elif c == '\b':
                self.x = max(0, self.x - 1)
            elif c >= ' ':
                if self.x >= self.w:
                    self.x, self.y = 0, self.y + 1
                    self.scroll()
                self.rows[self.y][self.x] = c
                self.x += 1
            self.scroll()

    def scroll(self):
        while self.y >= self.h:
            self.rows.append([' '] * self.w)
            self.rows.pop(0)
            self.y -= 1

    def code(self, kind, args):
        if args.startswith('?'):
            if args == '?1049' and kind == 'h':
                self.other = [list(r) for r in self.rows], self.x, self.y
            elif args == '?1049' and self.other:
                self.rows, self.x, self.y = self.other
            return
        n = [int(a) if a else 0 for a in args.split(';')] if args else []
        one = max(1, n[0]) if n else 1
        if kind == 'H':
            self.y, self.x = (n[0] or 1) - 1 if n else 0, (n[1] or 1) - 1 if len(n) > 1 else 0
        elif kind == 'A':
            self.y = max(0, self.y - one)
        elif kind == 'B':
            self.y = min(self.h - 1, self.y + one)
        elif kind == 'C':
            self.x = min(self.w - 1, min(self.x, self.w - 1) + one)
        elif kind == 'D':
            self.x = max(0, self.x - one)
        elif kind == 'K':
            self.rows[self.y][self.x:] = [' '] * (self.w - self.x)
        elif kind == 'J' and (not n or n[0] == 0):
            self.rows[self.y][self.x:] = [' '] * (self.w - self.x)
            for r in range(self.y + 1, self.h):
                self.rows[r] = [' '] * self.w
        elif kind == 'J' and n[0] == 2:
            self.rows = [[' '] * self.w for _ in range(self.h)]

    def lines(self):
        return [''.join(r).rstrip() for r in self.rows]

    def text(self):
        return '\n'.join(self.lines()).rstrip('\n')

    def line(self):
        """The line with the cursor, up to the cursor, and the whole line."""
        row = ''.join(self.rows[self.y])
        return row[:self.x], row.rstrip()


class Person:
    """Somebody at a keyboard: types key by key and looks at the screen."""

    def __init__(self, conn, width=100, height=30, gap=.012):
        self.conn, self.screen, self.gap, self.all = conn, Screen(width, height), gap, ''
        self.ended = False                                   # the server hung up

    async def __aenter__(self):
        self.p = await self.conn.create_process(term_type='xterm-256color', term_size=(self.screen.w, self.screen.h), encoding='utf-8', errors='replace')
        await self.wait()
        return self

    async def __aexit__(self, *_):
        self.p.close()

    async def wait(self, quiet=.12, most=8):
        """Until nothing new comes."""
        end, got = time.time() + most, False
        while time.time() < end:
            try:
                text = await asyncio.wait_for(self.p.stdout.read(65536), quiet if got else 1.0)
            except TimeoutError:
                if got:
                    return
                got = True
                continue
            if not text:
                self.ended = True
                return
            got = True
            self.all += text
            self.screen.feed(text)

    async def type(self, *keys, until=None, most=8):
        """Each argument is typed, and then we wait for the answer."""
        for text in keys:
            start = len(self.all)
            for key in re.findall(r'\x1b\[[\d;]*[A-Za-z~]|\x1bO.|.', text, re.S):
                self.p.stdin.write(key)
                await asyncio.sleep(self.gap * random.uniform(.4, 2))
            await self.wait(most=most)
            end = time.time() + most
            while until and not re.search(until, self.all[start:]) and time.time() < end:
                await self.wait(most=1)
        return self.all[start:]


def plain(text):
    return re.sub(r'\x1b\[[0-9;?]*[A-Za-z]', '', text).replace('\r', '')


def sit(role='files', user='root', tty=False, ip='198.51.100.7', company=COMPANY):
    """A shell on one of the machines, without SSH. Returns the shell; its events are in .log"""
    w, guest, log = company.machine(role), Guest(company, ip), []
    sh = getattr(w, 'shell', Shell)(w, guest.layer(w), user, lambda kind, /, **data: log.append((kind, data)), tty, (ip, 40022), guest)
    sh.log, sh.width = log, 120
    return sh


def say(sh, line, stdin=''):
    return ''.join(t for _, t in sh.run(line, stdin)[0])
