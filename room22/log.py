"""Reads the log of events, also when it is very big.

One busy night wrote 350,000 lines. All of them together do not fit in the
memory of a small server, and "room22 visits" said nothing for minutes. So
nobody here keeps the whole log: we read line by line, only the kinds of
events that a command needs, and the newest visits from the end of the file.
"""
import glob
import json
import mmap
import os
import re
import sys
import time
from collections import deque

from .families import LONG, SHORT, add, begin

BLOCK = 1 << 22


def files(folder, days):
    return sorted(glob.glob(os.path.join(folder, 'events-*.jsonl')))[-days:]


class Progress:
    """"Reading the log: 40%", only for a person at a terminal, and only when it takes long."""
    def __init__(self, whole):
        self.whole, self.done, self.next, self.shown = max(1, whole), 0, time.monotonic() + .7, False

    def step(self, size):
        self.done += size
        if time.monotonic() > self.next and sys.stderr.isatty():
            self.next, self.shown = time.monotonic() + .3, True
            sys.stderr.write('\r\x1b[2mReading the log: %d%%\x1b[0m\x1b[K' % min(99, self.done * 100 // self.whole))
            sys.stderr.flush()

    def end(self):
        if self.shown:
            self.shown = False
            sys.stderr.write('\r\x1b[K')
            sys.stderr.flush()


def parsed(line):
    try:
        e = json.loads(line)
        return e if isinstance(e, dict) and 'ev' in e else None
    except ValueError:
        return None                                          # a line cut in half by a power loss


def ordered(line):
    """The same line with its first words in our order: t, ev, id, ip. None if it is not about a visit."""
    e = parsed(line)
    if not e or not all(isinstance(e.get(k), str) for k in ('ev', 'id', 'ip')) or not isinstance(e.get('t'), (int, float)):
        return None
    return json.dumps({'t': e['t'], 'ev': e['ev'], 'id': e['id'], 'ip': e['ip'], **e}).encode() + b'\n'


def events(folder, days=7, kinds=(), visits=None):
    """One event after the other, the oldest first. kinds: only these. visits: only these IDs.

    An attacker cannot fake a kind: a quote that they type is written as \\" in the log."""
    if visits is not None and not visits:
        return
    paths = files(folder, days)
    bar = Progress(sum(os.path.getsize(p) for p in paths))
    want = b'"id": "(?:%s)"' % '|'.join(map(re.escape, visits)).encode() if visits else b'"ev": "(?:%s)"' % '|'.join(map(re.escape, kinds)).encode() if kinds else b''
    try:
        for path in paths:
            with open(path, 'rb') as f:
                if not want:
                    while part := f.readlines(1 << 20):
                        yield from filter(None, map(parsed, part))
                        bar.step(sum(map(len, part)))
                    continue
                size = os.fstat(f.fileno()).st_size
                if not size:
                    continue
                with mmap.mmap(f.fileno(), size, access=mmap.ACCESS_READ) as m:
                    at, find = 0, re.compile(want)
                    while at < size:
                        stop = m.find(b'\n', min(size, at + BLOCK)) + 1 or size
                        last = at
                        for hit in find.finditer(m, at, stop):
                            if hit.start() < last:
                                continue
                            begin, last = m.rfind(b'\n', 0, hit.start()) + 1, m.find(b'\n', hit.end()) + 1 or size
                            e = parsed(m[begin:last])
                            if e and (e.get('id') in visits if visits else e['ev'] in kinds):
                                yield e
                        bar.step(stop - at)
                        at = stop
    finally:
        bar.end()


HEAD = re.compile(rb'"ev": "([\w-]+)", "id": "([0-9a-f]{10})"')


def backwards(folder, days, word=b''):
    """(kind, visit, line) from the newest to the oldest. The disk is slow, so whoever has enough can stop."""
    paths = files(folder, days)
    bar = Progress(sum(os.path.getsize(p) for p in paths))
    try:
        for path in reversed(paths):
            with open(path, 'rb') as f:
                end, rest = os.fstat(f.fileno()).st_size, b''
                while end:
                    begin = max(0, end - BLOCK)
                    f.seek(begin)
                    raw = f.read(end - begin) + rest
                    cut = raw.find(b'\n') + 1 if begin else 0
                    rest, size, end = raw[:cut], end - begin, begin
                    for line in reversed(raw[cut:].splitlines()) if word in raw else ():
                        if word not in line:
                            continue
                        m = HEAD.search(line) or HEAD.search(ordered(line) or b'')
                        if m:
                            yield m[1], m[2], line
                    bar.step(size)
    finally:
        bar.end()


def together(visits_):
    return [e for v in reversed(visits_) for e in map(parsed, reversed(v)) if e]


def newest(folder, days=7, many=40):
    """The events of the last visits in which somebody typed or sent something."""
    waiting, busy, found = {}, set(), []                     # lines of visits whose beginning we did not see yet
    for kind, id_, line in backwards(folder, days):
        waiting.setdefault(id_, []).append(line)
        if kind in (b'command', b'upload'):
            busy.add(id_)
        elif kind == b'knock':                               # the first line of every visit
            lines = waiting.pop(id_)
            if id_ in busy:
                found.append(lines)
                if len(found) >= many:
                    return together(found)
    return together(found + [lines for id_, lines in waiting.items() if id_ in busy])


def one(folder, days, begins):
    """The events of the newest visit whose ID begins like this."""
    if not re.fullmatch(r'[0-9a-f]{1,10}', begins or ''):
        return []
    whole, lines = None, []
    for kind, id_, line in backwards(folder, days, b'"id": "' + begins.encode()):
        whole = whole or id_
        if id_ == whole and id_.startswith(begins.encode()):
            lines.append(line)
            if kind == b'knock':
                break
    return together([lines])


DULL = {b'knock', b'login', b'heard', b'close'}


def every(folder, days=7):
    """(visit, its events, how many like it) for all visits. Only at the end you know them all, and they are not in order.

    On a busy day most visits are the same: a knock, a wrong password, goodbye. To unpack every one of them
    takes minutes, so we only count them, and unpack the last one of each sort."""
    here, over, clock, sorts = {}, (deque(), deque()), 0, {}

    def unpacked(lines):
        own = [e for e in map(parsed, lines) if e]
        v = begin(own[0]) if own else None
        for e in own:
            add(v, e)
        return v, own
    paths = files(folder, days)
    bar = Progress(sum(os.path.getsize(p) for p in paths))
    try:
        for path in paths:
            with open(path, 'rb') as f:
                while part := f.readlines(1 << 20):
                    for line in part:
                        p = line.split(b'"', 15)                 # {"t": 1.5, "ev": "knock", "id": "0123456789", "ip": "198.18.7.9", ...
                        if len(p) < 16 or p[3] != b'ev' or p[7] != b'id' or p[11] != b'ip':
                            line = ordered(line) if b'"id": ' in line else None
                            if line is None:
                                continue                         # written by the storage program, or cut in half
                            p = line.split(b'"', 15)
                        kind, id_, more = p[5], p[9], p[15]
                        row = here.get(id_)
                        if row is None and kind not in DULL and b'"late": true' in more:
                            continue                             # the rest of a visit that was only counted
                        if row is None:
                            row = here[id_] = [[p[13]], []]
                        if type(row) is list and kind in DULL and not (kind == b'login' and b'"ok": true' in more):
                            row[1].append(line)
                            if kind == b'knock':
                                row[0].append(more)
                            elif kind == b'login':
                                row[0].append(more[more.rfind(b'"no": '):] if b'"no": ' in more else b'?')
                        else:
                            if type(row) is list:                # somebody got in
                                row = here[id_] = unpacked(row[1] + [line])
                                if row[0] is None:
                                    del here[id_]
                                    continue
                            else:
                                e = parsed(line)
                                if e:
                                    add(row[0], e)
                                    row[1].append(e)
                        if kind == b'close':
                            clock = max(clock, float(p[2][2:-2]))
                            over[type(row) is tuple].append((clock, id_))
                            for line_, wait in zip(over, (SHORT, LONG)):
                                while line_ and line_[0][0] < clock - wait:
                                    gone = here.pop(line_.popleft()[1], None)
                                    if type(gone) is tuple:
                                        yield *gone, 1
                                    elif gone:
                                        sort = sorts.setdefault(tuple(gone[0]), [0, None])
                                        sort[0] += 1
                                        sort[1] = gone[1]
                    bar.step(sum(map(len, part)))
    finally:
        bar.end()
    for row in here.values():
        v, own = row if type(row) is tuple else unpacked(row[1])
        if v:
            yield v, own, 1
    for n, lines in sorts.values():
        v, own = unpacked(lines)
        if v:
            yield v, own, n
