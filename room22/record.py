"""Writes down what happens.

  events-2026-12-27.jsonl   one line per event: a login, a command, a file
  casts/2026-12-27/ID.cast  the whole visit with its timing, to replay it

The .cast format is the open "asciicast v2", so other players can read it.
There is a daily limit, so a flood of bots can never fill the disk.
"""
import json
import os
import re
import time

EVENT_LIMIT = 40 * 1024 * 1024       # bytes per day
CAST_LIMIT = 60 * 1024 * 1024
ONE_CAST = 200 * 1024
KEEP_DAYS = 60


def clean(text):
    """Make text from an attacker safe to store: no broken characters."""
    return text.encode('utf-8', 'replace').decode('utf-8')


class Log:
    def __init__(self, folder):
        self.folder, self.day, self.file = folder, None, None
        os.makedirs(os.path.join(folder, 'casts'), mode=0o750, exist_ok=True)

    def _open(self):
        day = time.strftime('%F', time.gmtime())
        if day != self.day:
            if self.file:
                self.file.close()
            path = os.path.join(self.folder, 'events-%s.jsonl' % day)
            self.file = open(path, 'a', encoding='utf-8')
            self.day, self.used, self.cast_used, self.full = day, os.path.getsize(path), 0, False
            os.makedirs(os.path.join(self.folder, 'casts', day), mode=0o750, exist_ok=True)
            self._tidy()

    def _tidy(self):
        oldest = time.strftime('%F', time.gmtime(time.time() - KEEP_DAYS * 86400))
        for name in os.listdir(self.folder):
            if re.fullmatch(r'events-\d{4}-\d\d-\d\d\.jsonl', name) and name[7:17] < oldest:
                os.remove(os.path.join(self.folder, name))
        root = os.path.join(self.folder, 'casts')
        for day in os.listdir(root):
            if re.fullmatch(r'\d{4}-\d\d-\d\d', day) and day < oldest:
                for name in os.listdir(os.path.join(root, day)):
                    os.remove(os.path.join(root, day, name))
                os.rmdir(os.path.join(root, day))

    def event(self, kind, /, **data):
        self._open()
        if self.used > EVENT_LIMIT:
            if not self.full:
                self.full = True
                self.file.write(json.dumps({'t': round(time.time(), 3), 'ev': 'log-full'}) + '\n')
                self.file.flush()
            return
        line = json.dumps({'t': round(time.time(), 3), 'ev': kind, **{k: clean(v) if isinstance(v, str) else v for k, v in data.items()}})
        self.used += len(line) + 1
        self.file.write(line + '\n')
        self.file.flush()

    def cast(self, visit):
        self._open()
        head = {'version': 2, 'width': visit.width, 'height': visit.height, 'timestamp': int(visit.started), 'room22': visit.card()}
        text = json.dumps(head) + '\n' + ''.join(json.dumps(f) + '\n' for f in visit.frames)
        if self.cast_used + len(text) > CAST_LIMIT:
            return
        self.cast_used += len(text)
        with open(os.path.join(self.folder, 'casts', self.day, visit.id + '.cast'), 'w', encoding='utf-8') as f:
            f.write(text)


class Visit:
    """One connection, from the knock on the door to the goodbye."""

    def __init__(self, log, ip, port):
        self.log, self.ip, self.port = log, ip, port
        self.id = os.urandom(5).hex()
        self.started = time.time()
        self.user = self.password = self.client = self.hassh = self.key = None
        self.frames, self.size, self.commands, self.sessions = [], 0, 0, 0
        self.width, self.height = 80, 24
        self.done = False

    def card(self):
        return {'id': self.id, 'ip': self.ip, 'user': clean(self.user or ''), 'password': clean(self.password or ''),
                'client': self.client, 'hassh': self.hassh}

    def event(self, kind, /, **data):
        self.log.event(kind, id=self.id, ip=self.ip, **data)

    def frame(self, kind, text):
        """kind is o (shown on screen), i (typed) or m (a full command)."""
        if text and self.size < ONE_CAST:
            text = clean(text)[:ONE_CAST - self.size]
            self.size += len(text)
            self.frames.append([round(time.time() - self.started, 3), kind, text])

    def finish(self, why=''):
        if self.done:
            return
        self.done = True
        if self.commands:
            self.log.cast(self)
        self.event('close', seconds=round(time.time() - self.started, 1), commands=self.commands, why=why[:100])
