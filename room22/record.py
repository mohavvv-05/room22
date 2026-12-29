"""Writes down what happens, on the side of the front door.

A visit collects its own picture (what was on the screen, and when) and sends
it to the storage program at the end. Events go at once. See vault.py for the
files. The .cast format is the open "asciicast v2", so other players read it.
"""
import errno
import json
import os
import time
from collections import deque

ONE_CAST = 400 * 1024                # characters of one visit
WAITING = 16 * 1024 * 1024           # bytes we keep when the storage program is slow
QUIET = {'file', 'look', 'bait'}     # the same one is written only once per visit
ONCE = {'key', 'unknown', 'gap', 'clue', 'inside', 'lock', 'service', 'firewall', 'small', 'empty'}     # these too: a script says everything twice
MOST_QUIET, MOST = 300, 3000


def clean(text):
    """Make text from an attacker safe to store: no broken characters."""
    return text.encode('utf-8', 'replace').decode('utf-8')


class Line:
    """The way to the storage program: a pipe, or the vault itself when there is none."""

    def __init__(self, pipe=None, vault=None):
        self.pipe, self.vault = pipe, vault
        self.queue, self.size, self.lost, self.loop = deque(), 0, 0, None
        if pipe is not None:
            os.set_blocking(pipe, False)

    def send(self, message):
        text = json.dumps(message)
        if self.vault:
            self.vault.take(text)
            self.vault.flush()
            return
        data = text.encode() + b'\n'
        if self.size + len(data) > (WAITING if message['k'] != 'sample' else WAITING // 2):    # a big upload cannot push out the rest
            self.lost += 1                       # never wait: visitors would notice
            return
        self.queue.append(data)
        self.size += len(data)
        if len(self.queue) == 1:
            self.push()

    def push(self):
        while self.queue:
            data = self.queue[0]
            try:
                n = os.write(self.pipe, data)
            except OSError as e:
                if e.errno not in (errno.EAGAIN, errno.EINTR):
                    self.queue.clear()
                    self.size = 0
                    return
                n = 0
            self.size -= n
            if n < len(data):
                self.queue[0] = data[n:]
                if self.loop:
                    self.loop.call_later(.02, self.push)
                return
            self.queue.popleft()
        if self.lost:
            lost, self.lost = self.lost, 0
            self.event('lost', lines=lost)

    def event(self, kind, /, **data):
        self.send({'k': 'event', 't': round(time.time(), 3), 'ev': kind, **data})


class Visit:
    """One connection, from the knock on the door to the goodbye."""

    def __init__(self, line, ip, hide=None):
        self.line, self.ip, self.hide = line, ip, hide
        self.id = os.urandom(5).hex()
        self.started = time.time()
        self.user = self.password = self.client = self.hassh = self.why = None
        self.frames, self.size, self.commands, self.sessions = [], 0, 0, 0
        self.seen, self.count, self.tries, self.received, self.sent = set(), 0, 0, 0, 0
        self.width, self.height = 80, 24
        self.person, self.tunnels, self.open_tunnels = None, 0, 0
        self.done, self.running = False, 0       # running: commands that work at this moment

    def card(self):
        return {'id': self.id, 'ip': self.ip, 'user': clean(self.user or ''), 'password': clean(self.password or ''),
                'client': self.client, 'hassh': self.hassh, 'person': self.person}

    def safe(self, text):
        """No broken characters, and never the real address of this server."""
        return clean(text.replace(self.hide, '192.0.2.1') if self.hide else text)

    def event(self, kind, /, **data):
        if kind in QUIET or kind in ONCE:
            key = kind, *map(str, data.values())
            if key in self.seen or kind in QUIET and len(self.seen) >= MOST_QUIET:
                return
            if len(self.seen) < MOST:
                self.seen.add(key)
        if self.done and kind != 'close':        # they are gone, but their script goes on
            data['late'] = True
        self.count += 1
        if self.count > MOST and kind != 'close':
            return
        self.line.event(kind, id=self.id, ip=self.ip, **{k: self.safe(v) if isinstance(v, str) else v for k, v in data.items()})

    def frame(self, kind, text):
        """kind is o (shown on screen) or m (a full command)."""
        if text and self.size < ONE_CAST:
            text = self.safe(text)[:ONE_CAST - self.size]
            self.size += len(text)
            now = round(time.time() - self.started, 3)
            last = self.frames[-1] if self.frames else None
            if last and kind == last[1] == 'o' and now - last[0] < .004:
                last[2] += text                  # one moment on the screen is one frame
            else:
                self.frames.append([now, kind, text])

    def finish(self, why=''):
        if self.done:
            return
        self.done = True
        if self.commands:
            self.line.send({'k': 'cast', 'id': self.id, 'frames': self.frames, 'head': {
                'version': 2, 'width': self.width, 'height': self.height, 'timestamp': int(self.started), 'room22': self.card()}})
        self.event('close', seconds=round(time.time() - self.started, 1), commands=self.commands, tries=self.tries,
                   why=self.why or ('hung up' if self.user else 'never got in'), **({'error': why[:60]} if why else {}), **({'busy': True} if self.running else {}))
