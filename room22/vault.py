"""The storage program. It runs on its own, away from the visitors.

The front door has no access to the disk at all. It writes one line of JSON
for each thing that happens into a pipe, and this program reads the other
end. So somebody who breaks out of the fake shell, and even takes over the
front door, can still not read, change or delete what is already written.

Nothing in a line is trusted: names are checked, sizes are limited, hashes
are counted again, and the time is ours.

  events-2026-12-27.jsonl   one line for each event
  casts/2026-12-27/ID.cast  the whole visit with its timing, to replay it
  samples/SHA256.r22        a file an attacker brought, if you want to keep them
  ring.json                 what attackers left for each other, so a restart changes nothing
  rings.json                the last persons who came in, for the bell (bell.py)

A sample is packed and scrambled, so nothing can start it by accident.
"""
import base64
import hashlib
import json
import os
import re
import signal
import sys
import time
import zlib

from .crowd import Crowd

LONGEST_LINE = 4 * 1024 * 1024
BIGGEST_RING = 256 * 1024
KINDS = re.compile(r'[a-z][a-z-]{1,19}')
IDS = re.compile(r'[0-9a-f]{10}')
MAGIC, SCRAMBLE = b'ROOM22 SAMPLE 1\n', 0x5a
SWAP = bytes(i ^ SCRAMBLE for i in range(256))

LIMITS = {'events_per_day': 80 * 1024 * 1024, 'casts_per_day': 60 * 1024 * 1024, 'keep_days': 60,
          'keep_samples': False, 'sample_size': 8 * 1024 * 1024, 'samples_per_day': 64 * 1024 * 1024, 'samples_total': 256 * 1024 * 1024}


class Vault:
    def __init__(self, folder, settings=None):
        self.folder, self.set = folder, {k: (settings or {}).get(k, v) for k, v in LIMITS.items()}
        self.day, self.file, self.coming, self.bad, self.crowd = None, None, {}, 0, None
        for name in ('casts', 'samples'):
            os.makedirs(os.path.join(folder, name), mode=0o750, exist_ok=True)
        self.rings = []
        self.stored = sum(e.stat().st_size for e in os.scandir(os.path.join(folder, 'samples')))

    # --- one line from the front door ---------------------------------------
    def take(self, line):
        """Handle one line. Returns False when it makes no sense."""
        try:
            m = json.loads(line)
            kind = m.pop('k')
            {'event': self.event, 'cast': self.cast, 'sample': self.sample, 'ring': self.ring}[kind](**m)
            return True
        except (ValueError, TypeError, KeyError, AttributeError, RecursionError):
            self.bad += 1
            if self.bad < 100:
                self.write({'t': round(time.time(), 3), 'ev': 'bad-line', 'size': len(line)})
            return False

    def today(self):
        day = time.strftime('%F', time.gmtime())
        if day != self.day:
            if self.file:
                self.file.close()
            path = os.path.join(self.folder, 'events-%s.jsonl' % day)
            self.file = open(path, 'a', encoding='utf-8')
            casts = os.path.join(self.folder, 'casts', day)
            os.makedirs(casts, mode=0o750, exist_ok=True)
            self.day, self.used, self.sample_used, self.full = day, os.path.getsize(path), 0, False
            self.cast_used = sum(e.stat().st_size for e in os.scandir(casts))        # not zero after a restart
            old, self.crowd = self.crowd, Crowd(self.set['events_per_day'])
            if self.used:
                with open(path, encoding='utf-8', errors='replace') as f:
                    self.crowd.load(f)
            for e in old.sums(time.time(), True) if old else ():
                self.write(e)
            self.tidy()

    def tidy(self):
        """Remove what is too old. Only our own file names are touched."""
        oldest = time.strftime('%F', time.gmtime(time.time() - self.set['keep_days'] * 86400))
        for name in os.listdir(self.folder):
            if re.fullmatch(r'events-\d{4}-\d\d-\d\d\.jsonl', name) and name[7:17] < oldest:
                os.remove(os.path.join(self.folder, name))
        root = os.path.join(self.folder, 'casts')
        for day in os.listdir(root):
            if re.fullmatch(r'\d{4}-\d\d-\d\d', day) and day < oldest:
                for name in os.listdir(os.path.join(root, day)):
                    os.remove(os.path.join(root, day, name))
                os.rmdir(os.path.join(root, day))

    def write(self, data):
        self.today()
        if self.used > self.set['events_per_day'] * (1.05 if data['ev'] == 'repeat' else 1):       # a short count still fits
            if self.full:
                return
            self.full, data = True, {'t': round(time.time(), 3), 'ev': 'log-full'}
        text = json.dumps(data)
        self.used += len(text) + 1
        self.file.write(text + '\n')

    def event(self, t, ev, **data):
        now = time.time()
        if not isinstance(t, (int, float)) or not now - 60 < t < now + 5:
            t = now                                          # the door does not decide what time it is
        if not KINDS.fullmatch(ev) or 'id' in data and not IDS.fullmatch(data['id']):
            raise ValueError('strange event')
        self.today()
        for e in self.crowd.take({'t': round(t, 3), 'ev': ev, **data}, self.used) + self.crowd.sums(now):
            self.write(e)
        if ev == 'person' and data.get('yes') is True and 'id' in data:
            self.rings = self.rings[-19:] + [{'t': round(now, 3), 'id': data['id']}]
            self.replace('rings.json', self.rings)

    def ring(self, state):
        """The state of the ring, for the next start and for the website."""
        if not isinstance(state, dict) or len(json.dumps(state)) > BIGGEST_RING:
            raise ValueError('strange ring')
        self.replace('ring.json', {**state, 't': round(time.time())})

    def replace(self, name, data):
        """Write a new file and swap it, so nobody ever reads half of it."""
        path = os.path.join(self.folder, name)
        with open(path + '.new', 'w', encoding='utf-8') as f:
            json.dump(data, f)
        os.replace(path + '.new', path)

    def cast(self, id, head, frames):
        self.today()
        if not IDS.fullmatch(id) or not isinstance(frames, list):
            raise ValueError('strange recording')
        if not self.crowd.cast(id, head, frames, self.set['casts_per_day']):
            return
        text = json.dumps(head) + '\n' + ''.join(json.dumps(f) + '\n' for f in frames)
        if self.cast_used + len(text) > self.set['casts_per_day']:
            return
        self.cast_used += len(text)
        with open(os.path.join(self.folder, 'casts', self.day, id + '.cast'), 'w', encoding='utf-8') as f:
            f.write(text)

    # --- samples -------------------------------------------------------------
    def sample(self, id, up, data='', end=False, whole=False):
        """A piece of an uploaded file. It stays in memory until it is complete."""
        if not self.set['keep_samples'] or not IDS.fullmatch(up) or not IDS.fullmatch(id):
            return
        self.today()
        for old in [k for k, v in self.coming.items() if time.time() - v[2] > 900][:4] + ([min(self.coming, key=lambda k: self.coming[k][2])] if len(self.coming) > 3 and up not in self.coming else []):
            self.coming.pop(old, None)
        packer, parts, _, size, sums = self.coming.pop(up, None) or (zlib.compressobj(6), [], 0, 0, hashlib.sha256())
        raw = base64.b64decode(data, validate=True)
        size += len(raw)
        if size > self.set['sample_size']:
            return
        sums.update(raw)
        parts.append(packer.compress(raw))
        if not end:
            self.coming[up] = packer, parts, time.time(), size, sums
        elif whole and size:
            self.keep(b''.join(parts) + packer.flush(), sums.hexdigest(), size, id)

    def keep(self, packed, name, size, id):
        path = os.path.join(self.folder, 'samples', name + '.r22')
        new = not os.path.exists(path)
        if new:
            if self.sample_used + len(packed) > self.set['samples_per_day'] or self.stored + len(packed) > self.set['samples_total']:
                self.write({'t': round(time.time(), 3), 'ev': 'samples-full', 'id': id, 'sha256': name})
                return
            self.sample_used += len(packed)
            self.stored += len(packed)
            with open(os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o400), 'wb') as f:
                f.write(MAGIC + packed.translate(SWAP))
        self.write({'t': round(time.time(), 3), 'ev': 'sample', 'id': id, 'sha256': name, 'size': size, 'new': new})

    def flush(self):
        if self.file:
            self.file.flush()

    def close(self):
        """The front door is gone. Write down what was only counted so far."""
        for e in self.crowd.sums(time.time(), True) if self.crowd else ():
            self.write(e)
        self.flush()


def unpack(path):
    """The original bytes of a sample. Only for "room22 sample SHA FILE"."""
    with open(path, 'rb') as f:
        raw = f.read()
    if not raw.startswith(MAGIC):
        raise ValueError('not a sample')
    return zlib.decompress(raw[len(MAGIC):].translate(SWAP))


def run(folder, settings, pipe):
    """Read the pipe until the end of time."""
    from .lock import lock
    vault = Vault(folder, settings)
    vault.today()
    os.set_blocking(pipe, True)
    signal.signal(signal.SIGTERM, lambda *_: sys.exit(0))          # systemd stops us: the counts still go on the disk
    lock(folder)
    try:
        listen(vault, pipe)
    finally:
        vault.close()


def listen(vault, pipe):
    left = b''
    while True:
        data = os.read(pipe, 1 << 20)
        if not data:
            break
        lines = (left + data).split(b'\n')
        left = lines.pop()
        if len(left) > LONGEST_LINE:
            left = b''
        for line in lines:
            if line:
                vault.take(line)
        vault.flush()
