"""Opens an archive that an attacker brought, in memory, and only looks.

Many attackers bring all their tools in one packed file. If we cannot open
it, they get "not found" for everything inside and leave. So we read it the
way "tar" does, but nothing is written to a disk and nothing is started. For
each file inside we keep its name, its size, its hashes and only its start.

A packed file of a few bytes can hold gigabytes, so there is a limit on
everything: how much we unpack, how long it may take, how many files, how
much we remember.
"""
import base64
import re
import time
import zlib
from _bz2 import BZ2Decompressor         # only the part that works in memory
from _lzma import LZMADecompressor, LZMAError

from .lookat import Sums
from .node import Node

MOST_OUT = 48 << 20                  # unpacked bytes we look at
MOST_FILES = 300
SCRIPT, PROGRAM = 48 * 1024, 2048    # bytes we remember of each file
PIECE = 256 * 1024
SECONDS = 1.5                        # of processor time for one archive. A real kit of 8 MB needs half a second
MEMORY = 48 << 20                    # an xz file may ask for more, then we say no


class Loose:
    """Unpacks piece by piece and stops at the limit."""

    def __init__(self, raw):
        self.raw, self.out, self.left = raw, 0, b''
        head = bytes(raw[:6])
        self.tool = zlib.decompressobj(31) if head[:2] == b'\x1f\x8b' else BZ2Decompressor() if head[:3] == b'BZh' else \
            LZMADecompressor(memlimit=MEMORY) if head == b'\xfd7zXZ\0' else None
        self.at, self.rest, self.end = 0, b'', time.process_time() + SECONDS

    def read(self, n):
        """n bytes, or fewer at the end."""
        while len(self.left) < n and self.out < MOST_OUT and time.process_time() < self.end:
            more = self.piece()
            if not more:
                break
            self.out += len(more)
            self.left += more
        out, self.left = self.left[:n], self.left[n:]
        return out

    def piece(self):
        if self.tool is None:
            self.at += PIECE
            return bytes(self.raw[self.at - PIECE:self.at])
        while not self.tool.eof:
            gz = hasattr(self.tool, 'unconsumed_tail')
            if not (self.tool.unconsumed_tail if gz else not self.tool.needs_input):
                self.rest = bytes(self.raw[self.at:self.at + 65536])
                self.at += 65536
                if not self.rest:
                    return b''
            elif gz:
                self.rest = self.tool.unconsumed_tail
            else:
                self.rest = b''
            more = self.tool.decompress(self.rest, PIECE)
            if more:
                return more
        return b''


def known(chunks, mode, mtime, kind='f', link=''):
    """The Node of one file inside: its start, and what we learned about it."""
    if kind != 'f':
        return Node(kind, link, mode, mtime=mtime)
    sums = Sums()
    for data in chunks:
        sums.add(data)
    facts = sums.facts()
    keep = SCRIPT if facts['kind'] in ('script', 'text', 'ssh key', 'key') else PROGRAM
    n = Node('f', sums.head[:keep].decode('utf-8', 'surrogateescape'), mode, mtime=mtime, size=facts['size'])
    n.sums = facts
    return n


def tar(raw):
    """[(name, Node), ...] of a tar file, packed or not. None when it is no tar file."""
    f, out, long_name = Loose(raw), [], None
    said = lambda b: b.split(b'\0')[0].decode('utf-8', 'surrogateescape')
    while len(out) < MOST_FILES:
        h = f.read(512)
        if len(h) < 512 or not h.strip(b'\0'):
            break
        try:
            num = lambda a, b: int(h[a:b].strip(b' \0') or b'0', 8)
            mode, size, mtime = num(100, 108), num(124, 136), num(136, 148)
            if num(148, 156) != sum(h[:148]) + 256 + sum(h[156:]):
                raise ValueError
        except ValueError:
            break
        name, kind = said(h[:100]), h[156:157]
        if h[257:263] == b'ustar\0' and h[345:346] != b'\0':
            name = said(h[345:500]) + '/' + name
        pad = -size % 512

        def body(left=size):
            while left > 0:
                data = f.read(min(left, PIECE))
                if not data:
                    return
                left -= len(data)
                yield data
        if kind in b'Lxg' and kind:
            text = b''.join(body()) if size < 65536 else b''
            long_name = said(text) if kind == b'L' else long_name
        else:
            what = {b'5': 'd', b'2': 'l'}.get(kind, 'f')
            node = known(body(), mode & 0o7777, mtime, what, said(h[157:257]))
            if what == 'f' and node.size != size:            # we have only the start of this one: its hash means nothing
                node.size, node.sums = size, None
            out.append(((long_name or name).rstrip('/')[:300], node))
            long_name = None
        f.read(pad)
    return out or None


def unzip(raw):
    """The same for a zip file: its list is at the end, each file stands on its own."""
    raw = bytes(raw)
    num = lambda at, n: int.from_bytes(raw[at:at + n], 'little')
    end = raw.rfind(b'PK\5\6', max(0, len(raw) - 66000))
    if end < 0:
        return None
    at, out, left, stop = num(end + 16, 4), [], MOST_OUT, time.process_time() + SECONDS
    while raw[at:at + 4] == b'PK\1\2' and len(out) < MOST_FILES and time.process_time() < stop:
        flags, how, packed, size, long, extra, note = num(at + 8, 2), num(at + 10, 2), num(at + 20, 4), num(at + 24, 4), num(at + 28, 2), num(at + 30, 2), num(at + 32, 2)
        mode, start = num(at + 40, 2) & 0o777, num(at + 42, 4)
        name = raw[at + 46:at + 46 + long].decode('utf-8', 'surrogateescape')[:300]
        at += 46 + long + extra + note
        left -= size
        if flags & 1 or left < 0 or how not in (0, 8):       # with a password, too big, or packed in a rare way
            return None
        if name[-1:] == '/':
            out.append((name.rstrip('/'), Node('d', '', mode or 0o755)))
            continue
        start += 30 + num(start + 26, 2) + num(start + 28, 2)

        def body(data=raw[start:start + packed], tool=zlib.decompressobj(-15) if how else None, rest=size):
            while rest > 0 and data and time.process_time() < stop:
                part, data = (tool.decompress(data, min(PIECE, rest)), tool.unconsumed_tail) if tool else (data[:PIECE], data[PIECE:])
                if not part:
                    return
                rest -= len(part)
                yield part
        out.append((name, known(body(), mode or 0o644, 0)))
    return out or None


def inside(node, tool='tar'):
    """What is in this uploaded file? We look once and remember the answer."""
    facts = node.sums or {}
    whole = facts.get('whole')
    if 'inside' in facts:
        return facts['inside']
    raw = whole.data if whole is not None and whole.data is not None else None
    if raw is None:                                          # no room for all of it any more: its start
        raw = str(node.data).encode('utf-8', 'surrogateescape')
    facts['part'] = len(raw) < facts['size']
    try:
        found = unzip(raw) if tool == 'unzip' else tar(raw)
    except (zlib.error, LZMAError, OSError, EOFError, ValueError):
        found = None
    facts['inside'] = found
    return found


# --- what the texts in a kit tell us --------------------------------------------
HOST = r'(?<![\w.-])[\w-]{1,60}(?:\.[\w-]{1,60}){1,6}'       # short and with a start, so that a long text costs little
POOL = re.compile(r'(?:stratum\+?\w{0,6}://|"url"\s{0,9}:\s{0,9}"|(?:^|\s)-o\s{1,9}|--url[= ])\s{0,9}([\w-]{1,60}(?:\.[\w-]{1,60}){1,6}:\d{2,5})', re.M)
WALLET = re.compile(r'\b([48][0-9AB][1-9A-HJ-NP-Za-km-z]{93}|bc1[ac-hj-np-z02-9]{25,60}|0x[0-9a-fA-F]{40})\b')
IRC = re.compile(r'(%s(?::|[ \t]{1,4})66[67]\d)\b' % HOST)
ORDERS = re.compile(r'\$(?:servidor|server|servers)\s{0,4}=\s{0,4}["\']([\w.:-]{4,90})["\']', re.I)      # the usual names in a Perl chat bot
FAR = re.compile(r'(?:https?|ftp|tftp)://[^\s"\'<>|;)]{4,200}')
KILLS = re.compile(r'\b(?:kill|pkill|killall|grep|netstat|ss|lsof|iptables)\b')
HIDDEN = re.compile(r'(?<![A-Za-z0-9+/])[A-Za-z0-9+/]{40,}={0,2}')


READ = 64 * 1024                     # so much of each text


def opened(text, deep=2):
    """The text, and what is hidden in it as base64."""
    out = [text]
    for m in list(HIDDEN.finditer(text))[:20] if deep else ():
        try:
            inner = base64.b64decode(m[0][:len(m[0]) // 4 * 4]).decode('utf-8')
        except ValueError:
            continue
        if inner.isprintable() or sum(c.isprintable() or c in '\n\t\r' for c in inner) > len(inner) * .97:
            out.append(opened(inner, deep - 1))
    return '\n'.join(out)[:96 * 1024]


def clues(text):
    """{'pools': [...], 'wallets': [...], ...}: where the money and the orders go.

    A line that looks for other people's programs to stop them ("grep
    pool.example:3333 | xargs kill") names the enemies of this attacker.
    """
    text = opened(text[:READ])
    own = '\n'.join(l for l in text.split('\n') if not KILLS.search(l[:2000]))
    out = {'pools': POOL.findall(own), 'wallets': WALLET.findall(own), 'chat': IRC.findall(own) + ORDERS.findall(own), 'links': FAR.findall(own)}
    return {k: sorted(set(v))[:8] for k, v in out.items() if v}
