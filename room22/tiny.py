"""Very small programs of attackers: read, never started.

Some attackers send a program of a few hundred bytes before they bring the
real thing. It only says a word. A server that says nothing back is a trap.
Others send a small one that only fetches the big one.

So here is a processor made of Python. It takes the program as numbers and
does with a list of numbers what each instruction says. The real processor
never sees one byte of it. A program can only touch the world by asking the
system for something, and every question ends here, in the fake world: it
prints on the visitor's screen, it reads and writes the fake disk, and the
address it wants to call goes in the log. Nothing is ever called.

There are limits for the size, the memory and the number of instructions.
What this processor does not know, it says so ("room22 gaps"), and then the
program only stands in "ps", like the big ones.
"""
import re
import time
from hashlib import shake_128

from .node import DiskError, Node

MOST = 8192                          # bytes of a file that we read like this
STEPS = 40000                        # instructions of one start
TIME = .25                           # seconds of processor time of one start: less than one line may use
SPACE = 1 << 20                      # bytes of memory for one program
SAID = 65536                         # bytes it may print, send or write
PATIENCE = 10                        # seconds of sleep; after that it is a program that stays

MASK = {1: 0xff, 2: 0xffff, 4: 0xffffffff, 8: (1 << 64) - 1, 16: (1 << 128) - 1}
SIGNALS = {4: 'Illegal instruction', 5: 'Trace/breakpoint trap', 6: 'Aborted', 7: 'Bus error', 8: 'Floating point exception', 9: 'Killed', 11: 'Segmentation fault', 13: '', 15: 'Terminated', 14: 'Alarm clock', 31: 'Bad system call'}
DUMPS = {4, 5, 6, 7, 8, 11, 31}
BEFORE = frozenset((0x66, 0x67, 0xf2, 0xf3, 0x2e, 0x3e, 0x26, 0x36, 0xf0, 0x64, 0x65))      # bytes that only change the next instruction


class Done(Exception):
    """The program is over: ('exit', number), ('signal', number) or ('stays', why)."""

    def __init__(self, how, what):
        self.how, self.what = how, what


class Beyond(Exception):
    """An instruction that we do not know."""


def signed(v, n):
    return v - (1 << 8 * n) if v >> 8 * n - 1 & 1 else v


class Cpu:
    """Registers, flags and memory of one program, all of them plain numbers."""

    def __init__(self, wide):
        self.wide, self.all, self.word = wide, MASK[8 if wide else 4], 8 if wide else 4
        self.r, self.x, self.pc = [0] * 16, [0] * 16, 0
        self.c = self.z = self.s = self.o = False
        self.low, self.down, self.steps, self.used = 1, False, 0, 0
        self.parts, self.last, self.here = [], (0, b'', False), (0, b'', False)
        self.system = None

    def twin(self):
        """fork: the same program a second time."""
        t = Cpu(self.wide)
        for k in ('c', 'z', 's', 'o', 'low', 'down', 'pc', 'used', 'steps'):
            setattr(t, k, getattr(self, k))
        t.r, t.x, t.parts = self.r[:], self.x[:], [(a, bytearray(b), w) for a, b, w in self.parts]
        return t

    # --- memory -----------------------------------------------------------
    def room(self, start, data, size, write=True):
        size = max(size, len(data))
        self.used += size
        if self.used > SPACE:
            raise Beyond('more than 1 MB of memory')
        self.parts.insert(0, (start, bytearray(data) + bytes(size - len(data)), write))      # a later one lies on top
        self.last = self.here = (0, b'', False)

    def at(self, a, n):
        m = self.last
        if a < m[0] or a + n > m[0] + len(m[1]):
            m = self.last = self.find(a, n)
        return m[1], a - m[0]

    def find(self, a, n):
        for m in self.parts:
            if m[0] <= a and a + n <= m[0] + len(m[1]):
                return m
        raise Done('signal', 11)

    def load(self, a, n):
        b, i = self.at(a, n)
        return int.from_bytes(b[i:i + n], 'little')

    def store(self, a, v, n):
        b, i = self.at(a, n)
        if not self.last[2]:
            raise Done('signal', 11)
        b[i:i + n] = (v & MASK[n]).to_bytes(n, 'little')

    def bytes(self, a, n):
        """Up to n bytes for a system call. None when the address is wrong."""
        try:
            b, i = self.at(a & self.all, max(1, n))
        except Done:
            return None
        return bytes(b[i:i + n])

    def fill(self, a, data):
        try:
            b, i = self.at(a & self.all, max(1, len(data)))
        except Done:
            return False
        if self.last[2]:
            b[i:i + len(data)] = data
        return self.last[2]

    def text(self, a, most=4096):
        """The words at an address, up to the zero."""
        m = self.find(a & self.all, 1)
        i = (a & self.all) - m[0]
        end = m[1].find(b'\0', i, i + most)
        return bytes(m[1][i:end if end >= 0 else i + most])

    # --- reading an instruction ---------------------------------------------
    def next(self, n=1, sign=False):
        m, a = self.here, self.pc
        if a < m[0] or a + n > m[0] + len(m[1]):
            m = self.here = self.find(a, n)
        i = a - m[0]
        self.pc = a + n
        return m[1][i] if n == 1 and not sign else int.from_bytes(m[1][i:i + n], 'little', signed=sign)

    def modrm(self, more=0):
        """Which register, and which register or address. more: bytes that still come after it."""
        m, r = self.next(), self.r
        mod, self.reg, rm = m >> 6, m >> 3 & 7 | self.R, m & 7
        if mod == 3:
            self.rm, self.ea = rm | self.B, None
            return
        if rm == 4:
            sib = self.next()
            index, base = sib >> 3 & 7 | self.X, sib & 7
            a = r[index] << (sib >> 6) if index != 4 else 0
            a += self.next(4, True) if base == 5 and not mod else r[base | self.B]
        elif rm == 5 and not mod:
            a = self.next(4, True)
            if self.wide:
                a += self.pc + more
        else:
            a = r[rm | self.B]
        if mod:
            a += self.next(1 if mod == 1 else 4, True)
        self.ea = a & (MASK[4] if self.short else self.all)

    def reg_get(self, i, n):
        if n == 1 and 4 <= i < 8 and not self.rex:
            return self.r[i - 4] >> 8 & 0xff                 # ah, ch, dh, bh
        return self.r[i] & MASK[n]

    def reg_put(self, i, v, n):
        if n >= 4:
            self.r[i] = v & MASK[n]
        elif n == 1 and 4 <= i < 8 and not self.rex:
            self.r[i - 4] = self.r[i - 4] & ~0xff00 | (v & 0xff) << 8
        else:
            self.r[i] = self.r[i] & ~MASK[n] | v & MASK[n]

    def get(self, n):
        return self.reg_get(self.rm, n) if self.ea is None else self.load(self.ea, n)

    def put(self, v, n):
        if self.ea is None:
            self.reg_put(self.rm, v, n)
        else:
            self.store(self.ea, v, n)

    def push(self, v, n=0):
        n = n or self.word
        self.r[4] = self.r[4] - n & self.all
        self.store(self.r[4], v, n)

    def pop(self, n=0):
        n = n or self.word
        v = self.load(self.r[4], n)
        self.r[4] = self.r[4] + n & self.all
        return v

    # --- sums ---------------------------------------------------------------
    def flags(self, v, n):
        self.z, self.s, self.low = v == 0, bool(v >> 8 * n - 1 & 1), v & 0xff
        return v

    def alu(self, op, a, b, n):
        """add or adc sbb and sub xor cmp"""
        top = 8 * n - 1
        if op in (0, 2):
            v = a + b + (op == 2 and self.c)
            self.c, v = v > MASK[n], v & MASK[n]
            self.o = bool(((a ^ v) & (b ^ v)) >> top & 1)
        elif op in (3, 5, 7):
            v = a - b - (op == 3 and self.c)
            self.c, v = v < 0, v & MASK[n]
            self.o = bool(((a ^ b) & (a ^ v)) >> top & 1)
        else:
            v = a | b if op == 1 else a & b if op == 4 else a ^ b
            self.c = self.o = False
        return self.flags(v, n)

    def count(self, v, by, n):
        """inc and dec: the carry stays."""
        carry = self.c
        v = self.alu(0 if by > 0 else 5, v, 1, n)
        self.c = carry
        return v

    def true(self, cc):
        k = cc >> 1 & 7
        v = (self.o, self.c, self.z, self.c or self.z, self.s, not bin(self.low).count('1') & 1, self.s != self.o, self.z or self.s != self.o)[k]
        return bool(v) != bool(cc & 1)

    def shift(self, op, v, by, n):
        """rol ror rcl rcr shl shr sal sar"""
        bits, by = 8 * n, by & (63 if n == 8 else 31)
        if not by:
            return v
        if op in (0, 1):
            by %= bits
            if op == 1:
                by = -by % bits
            v = (v << by | v >> bits - by) & MASK[n] if by else v
            if op == 0:
                self.c = bool(v & 1)
                self.o = bool(v >> bits - 1 & 1) != self.c
            else:
                self.c = bool(v >> bits - 1 & 1)
                self.o = bool(v >> bits - 1 & 1) != bool(v >> bits - 2 & 1)
            return v
        if op in (2, 3):
            by %= bits + 1
            w = v | self.c << bits
            by = by if op == 2 else -by % (bits + 1)
            w = (w << by | w >> bits + 1 - by) & (1 << bits + 1) - 1
            self.c, v = bool(w >> bits & 1), w & MASK[n]
            self.o = bool(v >> bits - 1 & 1) != (self.c if op == 2 else bool(v >> bits - 2 & 1))
            return v
        if op == 5:
            self.c, self.o, v = bool(v >> by - 1 & 1), bool(v >> bits - 1 & 1), v >> by
        elif op == 7:
            w = signed(v, n)
            self.c, self.o, v = bool(w >> by - 1 & 1), False, w >> by & MASK[n]
        else:
            w = v << by
            self.c, v = bool(w >> bits & 1), w & MASK[n]
            self.o = bool(v >> bits - 1 & 1) != self.c
        return self.flags(v, n)

    # --- one instruction ------------------------------------------------------
    def run(self, most):
        until, step = time.process_time() + TIME, self.step
        while self.steps < most and time.process_time() < until:
            for _ in range(500):
                self.steps += 1
                step()
        raise Done('stays', 'it works for a long time')

    def step(self):
        r, wide, begin = self.r, self.wide, self.pc
        n, rep = 4, 0
        self.rex = self.R = self.X = self.B = 0
        self.short = False
        op = self.next()
        while op in BEFORE:
            if op == 0x66:
                n = 2
            elif op == 0x67:
                self.short = True
                if not wide:
                    raise Beyond('67')
            elif op in (0xf2, 0xf3):
                rep = op
            elif op in (0x64, 0x65):
                raise Beyond('%02x' % op)
            op = self.next()
            if self.pc - begin > 14:
                raise Done('signal', 11)
        if wide and op & 0xf0 == 0x40:
            self.rex = op
            self.R, self.X, self.B = (op & 4) << 1, (op & 2) << 2, (op & 1) << 3
            if op & 8:
                n = 8
            op = self.next()
        half = 2 if n == 2 else 4                            # a number inside the instruction has at most 4 bytes

        if op < 0x40 and op & 7 < 6:                         # add or adc sbb and sub xor cmp
            kind, form = op >> 3, op & 7
            if not form & 1:
                n = 1
            if form < 4:
                self.modrm()
                a, b = self.get(n), self.reg_get(self.reg, n)
                if form < 2:
                    v = self.alu(kind, a, b, n)
                    if kind != 7:
                        self.put(v, n)
                else:
                    v = self.alu(kind, b, a, n)
                    if kind != 7:
                        self.reg_put(self.reg, v, n)
            else:
                v = self.alu(kind, r[0] & MASK[n], self.next(1 if n == 1 else half, True) & MASK[n], n)
                if kind != 7:
                    self.reg_put(0, v, n)
        elif op == 0x0f:
            self.long(self.next(), n, rep)
        elif 0x40 <= op < 0x50:                              # inc, dec (32 bits)
            i = op & 7
            self.reg_put(i, self.count(r[i] & MASK[n], 1 if op < 0x48 else -1, n), n)
        elif 0x50 <= op < 0x58:
            self.push(r[op & 7 | self.B], 2 if n == 2 else 0)
        elif op < 0x60:
            v = self.pop(2 if n == 2 else 0)
            self.reg_put(op & 7 | self.B, v, 2 if n == 2 else self.word)
        elif op == 0x60 and not wide:
            sp = r[4]
            for i in range(8):
                self.push(sp if i == 4 else r[i])
        elif op == 0x61 and not wide:
            for i in range(7, -1, -1):
                v = self.pop()
                if i != 4:
                    r[i] = v
        elif op == 0x63 and wide:
            self.modrm()
            self.reg_put(self.reg, signed(self.get(4), 4), n)
        elif op in (0x68, 0x6a):
            self.push(self.next(half if op == 0x68 else 1, True), 2 if n == 2 else 0)
        elif op in (0x69, 0x6b):
            size = half if op == 0x69 else 1
            self.modrm(size)
            self.reg_put(self.reg, self.times(self.get(n), self.next(size, True) & MASK[n], n), n)
        elif 0x70 <= op < 0x80:
            to = self.next(1, True)
            if self.true(op):
                self.pc = self.pc + to & self.all
        elif op in (0x80, 0x81, 0x83):
            size = half if op == 0x81 else 1
            if op == 0x80:
                n = 1
            self.modrm(size)
            v, kind = self.next(size, True) & MASK[n], self.reg & 7
            v = self.alu(kind, self.get(n), v, n)
            if kind != 7:
                self.put(v, n)
        elif op in (0x84, 0x85):
            n = n if op & 1 else 1
            self.modrm()
            self.alu(4, self.get(n), self.reg_get(self.reg, n), n)
        elif op in (0x86, 0x87):
            n = n if op & 1 else 1
            self.modrm()
            a, b = self.get(n), self.reg_get(self.reg, n)
            self.put(b, n)
            self.reg_put(self.reg, a, n)
        elif op in (0x88, 0x89):
            n = n if op & 1 else 1
            self.modrm()
            self.put(self.reg_get(self.reg, n), n)
        elif op in (0x8a, 0x8b):
            n = n if op & 1 else 1
            self.modrm()
            self.reg_put(self.reg, self.get(n), n)
        elif op == 0x8d:
            self.modrm()
            if self.ea is None:
                raise Done('signal', 4)
            self.reg_put(self.reg, self.ea, n)
        elif op == 0x8f:
            v = self.pop(2 if n == 2 else 0)
            self.modrm()
            self.put(v, 2 if n == 2 else self.word)
        elif 0x90 <= op < 0x98:
            i = op & 7 | self.B
            if i:
                a, b = r[0] & MASK[n], r[i] & MASK[n]
                self.reg_put(0, b, n)
                self.reg_put(i, a, n)
        elif op == 0x98:
            self.reg_put(0, signed(r[0] & MASK[n // 2], n // 2), n)
        elif op == 0x99:
            self.reg_put(2, -(r[0] >> 8 * n - 1 & 1), n)
        elif op == 0x9c:
            self.push(self.c | 2 | (not bin(self.low).count('1') & 1) << 2 | self.z << 6 | self.s << 7 | 0x200 | self.down << 10 | self.o << 11)
        elif op == 0x9d:
            v = self.pop()
            self.c, self.z, self.s, self.down, self.o, self.low = bool(v & 1), bool(v & 64), bool(v & 128), bool(v & 1024), bool(v & 2048), 0 if v & 4 else 1
        elif 0xa0 <= op < 0xa4:
            n = n if op & 1 else 1
            a = self.next(self.word)
            if op < 0xa2:
                self.reg_put(0, self.load(a, n), n)
            else:
                self.store(a, r[0], n)
        elif 0xa4 <= op < 0xb0 and op not in (0xa8, 0xa9):
            self.string(op, n if op & 1 else 1, rep)
        elif op in (0xa8, 0xa9):
            n = n if op & 1 else 1
            self.alu(4, r[0] & MASK[n], self.next(1 if n == 1 else half, True) & MASK[n], n)
        elif 0xb0 <= op < 0xb8:
            self.reg_put(op & 7 | self.B, self.next(), 1)
        elif 0xb8 <= op < 0xc0:
            self.reg_put(op & 7 | self.B, self.next(n), n)
        elif op in (0xc0, 0xc1, 0xd0, 0xd1, 0xd2, 0xd3):
            n = n if op & 1 else 1
            self.modrm(op < 0xd0)
            by = self.next() if op < 0xd0 else 1 if op < 0xd2 else r[1] & 0xff
            self.put(self.shift(self.reg & 7, self.get(n), by, n), n)
        elif op in (0xc2, 0xc3):
            drop = self.next(2) if op == 0xc2 else 0
            self.pc = self.pop()
            r[4] = r[4] + drop & self.all
        elif op in (0xc6, 0xc7):
            n = n if op & 1 else 1
            size = 1 if n == 1 else half
            self.modrm(size)
            self.put(self.next(size, True), n)
        elif op == 0xc9:
            r[4] = r[5]
            r[5] = self.pop()
        elif op == 0xcc:
            raise Done('signal', 5)
        elif op == 0xcd:
            if self.next() != 0x80:
                raise Done('signal', 11)
            v = self.system.call(self, r[0] & MASK[4], [r[i] & MASK[4] for i in (3, 1, 2, 6, 7, 5)], False)
            r[0] = v & (self.all if wide else MASK[4])
        elif op in (0xe0, 0xe1, 0xe2, 0xe3):
            to, wrap = self.next(1, True), MASK[4] if self.short else self.all
            if op != 0xe3:
                r[1] = r[1] - 1 & wrap
            if op == 0xe3 and not r[1] & wrap or op != 0xe3 and r[1] and (op == 0xe2 or self.z == (op == 0xe1)):
                self.pc = self.pc + to & self.all
        elif op in (0xe8, 0xe9, 0xeb):
            to = self.next(1 if op == 0xeb else 4, True)
            if op == 0xe8:
                self.push(self.pc)
            self.pc = self.pc + to & self.all
        elif op in (0xf6, 0xf7):
            self.group(n if op & 1 else 1, half)
        elif op == 0xf4:
            raise Done('signal', 11)
        elif op == 0xf5:
            self.c = not self.c
        elif op in (0xf8, 0xf9):
            self.c = op == 0xf9
        elif op in (0xfc, 0xfd):
            self.down = op == 0xfd
        elif op in (0xfe, 0xff):
            n = n if op & 1 else 1
            self.modrm()
            kind = self.reg & 7
            if kind < 2:
                self.put(self.count(self.get(n), -1 if kind else 1, n), n)
            elif n == 1 or kind in (3, 5, 7):
                raise Beyond('%02x /%d' % (op, kind))
            else:
                v = self.get(2 if n == 2 and kind == 6 else self.word)
                if kind == 6:
                    self.push(v, 2 if n == 2 else 0)
                else:
                    if kind == 2:
                        self.push(self.pc)
                    self.pc = v
        else:
            raise Beyond('%02x' % op)

    def times(self, a, b, n):
        v = signed(a, n) * signed(b, n)
        out = v & MASK[n]
        self.c = self.o = signed(out, n) != v
        return out

    def group(self, n, half):
        """test, not, neg, mul, imul, div, idiv"""
        r, here = self.r, self.pc
        size = (1 if n == 1 else half) if self.next() >> 3 & 7 < 2 else 0
        self.pc = here
        self.modrm(size)
        kind, a = self.reg & 7, self.get(n)
        if kind < 2:
            self.alu(4, a, self.next(size, True) & MASK[n], n)
        elif kind == 2:
            self.put(~a, n)
        elif kind == 3:
            self.put(self.alu(5, 0, a, n), n)
        elif kind < 6:
            b = r[0] & MASK[n]
            v = a * b if kind == 4 else signed(a, n) * signed(b, n)
            if n == 1:
                self.reg_put(0, v, 2)
            else:
                self.reg_put(0, v, n)
                self.reg_put(2, v >> 8 * n, n)
            self.c = self.o = v >> 8 * n != 0 if kind == 4 else signed(v & MASK[n], n) != v
        else:
            top = r[0] & 0xffff if n == 1 else (r[2] & MASK[n]) << 8 * n | r[0] & MASK[n]
            if not a:
                raise Done('signal', 8)
            if kind == 7:
                top, a = signed(top, 2 * n), signed(a, n)
                q = abs(top) // abs(a) * (1 if (top < 0) == (a < 0) else -1)
                if not -(1 << 8 * n - 1) <= q < 1 << 8 * n - 1:
                    raise Done('signal', 8)
            else:
                q = top // a
                if q > MASK[n]:
                    raise Done('signal', 8)
            rest = top - q * a
            if n == 1:
                self.reg_put(0, (rest & 0xff) << 8 | q & 0xff, 2)
            else:
                self.reg_put(0, q, n)
                self.reg_put(2, rest, n)

    def string(self, op, n, rep):
        """movs, cmps, stos, lods, scas, with or without "rep" """
        r, kind, by, wrap = self.r, op & 0xfe, -n if self.down else n, MASK[4] if self.short else self.all
        turns = r[1] & wrap if rep else 1
        while turns:
            if kind == 0xa4:
                self.store(r[7] & wrap, self.load(r[6] & wrap, n), n)
            elif kind == 0xa6:
                self.alu(7, self.load(r[6] & wrap, n), self.load(r[7] & wrap, n), n)
            elif kind == 0xaa:
                self.store(r[7] & wrap, r[0], n)
            elif kind == 0xac:
                self.reg_put(0, self.load(r[6] & wrap, n), n)
            else:
                self.alu(7, r[0] & MASK[n], self.load(r[7] & wrap, n), n)
            if kind in (0xa4, 0xa6, 0xac):
                r[6] = r[6] + by & wrap
            if kind != 0xac:
                r[7] = r[7] + by & wrap
            turns -= 1
            if rep:
                r[1] = turns
                self.steps += 1
                if kind in (0xa6, 0xae) and self.z != (rep == 0xf3):
                    break
                if not turns & 1023 and self.steps > 2 * STEPS:
                    raise Done('stays', 'it works for a long time')

    def long(self, op, n, rep):
        """The instructions that begin with 0f."""
        r = self.r
        if op == 0x05 and self.wide:
            r[1], r[11] = self.pc, 0x202
            r[0] = self.system.call(self, r[0] & MASK[4], [r[i] for i in (7, 6, 2, 10, 8, 9)], True) & self.all
        elif op == 0x0b:
            raise Done('signal', 4)
        elif 0x80 <= op < 0x90:
            to = self.next(4, True)
            if self.true(op):
                self.pc = self.pc + to & self.all
        elif 0x90 <= op < 0xa0:
            self.modrm()
            self.put(self.true(op), 1)
        elif 0x40 <= op < 0x50:
            self.modrm()
            v = self.get(n)
            self.reg_put(self.reg, v if self.true(op) else self.reg_get(self.reg, n), n)
        elif op in (0xb6, 0xb7, 0xbe, 0xbf):
            self.modrm()
            size = 1 + (op & 1)
            v = self.get(size)
            self.reg_put(self.reg, v if op < 0xb8 else signed(v, size), n)
        elif op == 0xaf:
            self.modrm()
            self.reg_put(self.reg, self.times(self.reg_get(self.reg, n), self.get(n), n), n)
        elif op in (0x1e, 0x1f, 0x18, 0x0d):                 # does nothing, in many lengths
            self.modrm()
        elif op == 0x31:
            v = int(self.system.sh.now() * 2.4e9) + self.steps * 40
            r[0], r[2] = v & MASK[4], v >> 32 & MASK[4]
        elif op == 0xa2:
            r[0], r[3], r[1], r[2] = self.system.cpuid(r[0] & MASK[4])
        elif 0xc8 <= op < 0xd0:
            i = op & 7 | self.B
            self.reg_put(i, int.from_bytes((r[i] & MASK[n]).to_bytes(n, 'little'), 'big'), n)
        elif op in (0xa3, 0xab, 0xb3, 0xbb, 0xba):
            self.modrm(op == 0xba)
            kind = self.reg & 7 if op == 0xba else (op >> 3 & 3) + 4
            if kind < 4:
                raise Beyond('0f ba /%d' % kind)
            bit = self.next() if op == 0xba else signed(self.reg_get(self.reg, n), n)
            if self.ea is not None and op != 0xba:
                self.ea = self.ea + (bit >> 3 + (n > 2) + (n > 4)) * n & self.all if n > 2 else self.ea + (bit >> 4) * 2 & self.all
            bit &= 8 * n - 1
            v = self.get(n)
            self.c = bool(v >> bit & 1)
            if kind > 4:
                self.put(v | 1 << bit if kind == 5 else v & ~(1 << bit) if kind == 6 else v ^ 1 << bit, n)
        elif op in (0xbc, 0xbd):
            self.modrm()
            v = self.get(n)
            if rep == 0xf3:                                  # tzcnt, lzcnt
                out = 8 * n if not v else (v & -v).bit_length() - 1 if op == 0xbc else 8 * n - v.bit_length()
                self.c, self.z = not v, not out
                self.reg_put(self.reg, out, n)
            else:
                self.z = not v
                if v:
                    self.reg_put(self.reg, (v & -v).bit_length() - 1 if op == 0xbc else v.bit_length() - 1, n)
        elif op in (0xc0, 0xc1):
            n = n if op & 1 else 1
            self.modrm()
            a, b = self.get(n), self.reg_get(self.reg, n)
            v = self.alu(0, a, b, n)
            self.reg_put(self.reg, a, n)
            self.put(v, n)
        elif op in (0xb0, 0xb1):
            n = n if op & 1 else 1
            self.modrm()
            a, b = self.get(n), self.reg_get(self.reg, n)
            self.alu(7, r[0] & MASK[n], a, n)
            if self.z:
                self.put(b, n)
            else:
                self.reg_put(0, a, n)
        elif op in (0x10, 0x11, 0x28, 0x29, 0x6f, 0x7f, 0x57, 0xef) and rep != 0xf2 and not (rep and op < 0x60):       # 16 bytes at once: copy, and xor
            self.modrm()
            if op in (0x6f, 0x7f, 0xef) and n != 2 and not rep:
                raise Beyond('0f %02x' % op)                 # the old MMX registers
            if op in (0x11, 0x29, 0x7f):
                if self.ea is None:
                    self.x[self.rm] = self.x[self.reg]
                else:
                    self.store(self.ea, self.x[self.reg], 16)
            else:
                v = self.x[self.rm] if self.ea is None else self.load(self.ea, 16)
                self.x[self.reg] = v ^ self.x[self.reg] if op in (0x57, 0xef) else v
        else:
            raise Beyond('0f %02x' % op)


# --- what a program can ask the system ------------------------------------------

CALLS64 = {0: 'read', 1: 'write', 2: 'open', 3: 'close', 4: 'stat', 5: 'fstat', 6: 'stat', 7: 'poll', 8: 'lseek', 9: 'mmap', 10: 'fine', 11: 'fine', 12: 'brk', 13: 'fine', 14: 'fine', 16: 'ioctl', 20: 'writev', 21: 'access', 23: 'poll', 24: 'fine', 32: 'dup', 33: 'dup2', 34: 'pause',
           35: 'nanosleep', 37: 'fine', 39: 'getpid', 41: 'socket', 42: 'connect', 43: 'accept', 44: 'sendto', 45: 'read', 48: 'fine', 49: 'fine', 50: 'fine', 54: 'fine', 56: 'fork', 57: 'fork', 58: 'fork', 59: 'execve', 60: 'exit', 61: 'wait', 62: 'kill', 63: 'uname', 72: 'fine', 79: 'getcwd', 80: 'chdir',
           85: 'creat', 87: 'unlink', 89: 'readlink', 90: 'chmod', 91: 'fine', 95: 'fine', 96: 'gettimeofday', 99: 'sysinfo', 101: 'ptrace', 102: 'getuid', 104: 'getuid', 105: 'setuid', 106: 'setuid', 107: 'getuid', 108: 'getuid', 110: 'getppid', 112: 'getpid', 157: 'fine', 158: 'fine', 186: 'getpid', 201: 'time',
           218: 'getpid', 228: 'clock_gettime', 230: 'clock_nanosleep', 231: 'exit', 257: 'openat', 263: 'unlinkat', 268: 'fchmodat', 273: 'fine', 288: 'accept', 292: 'dup2', 302: 'fine', 318: 'getrandom', 334: 'fine'}
CALLS32 = {1: 'exit', 2: 'fork', 3: 'read', 4: 'write', 5: 'open', 6: 'close', 7: 'wait', 8: 'creat', 10: 'unlink', 11: 'execve', 12: 'chdir', 13: 'time', 15: 'chmod', 19: 'lseek', 20: 'getpid', 23: 'setuid', 24: 'getuid', 26: 'ptrace', 27: 'fine', 29: 'pause', 33: 'access', 37: 'kill', 41: 'dup', 45: 'brk', 46: 'setuid',
           47: 'getuid', 48: 'fine', 49: 'getuid', 50: 'getuid', 54: 'ioctl', 55: 'fine', 60: 'fine', 63: 'dup2', 64: 'getppid', 66: 'getpid', 78: 'gettimeofday', 85: 'readlink', 90: 'oldmmap', 91: 'fine', 94: 'fine', 102: 'socketcall', 114: 'wait', 116: 'sysinfo', 120: 'fork', 122: 'uname', 125: 'fine', 142: 'poll',
           146: 'writev', 158: 'fine', 162: 'nanosleep', 168: 'poll', 172: 'fine', 174: 'fine', 175: 'fine', 183: 'getcwd', 190: 'fork', 192: 'mmap', 195: 'stat', 196: 'stat', 197: 'fstat', 199: 'getuid', 200: 'getuid', 201: 'getuid', 202: 'getuid', 213: 'setuid', 214: 'setuid', 221: 'fine', 224: 'getpid', 243: 'fine',
           252: 'exit', 258: 'getpid', 265: 'clock_gettime', 267: 'clock_nanosleep', 295: 'openat', 301: 'unlinkat', 306: 'fchmodat', 330: 'dup2', 355: 'getrandom', 359: 'socket', 361: 'fine', 362: 'connect', 363: 'fine', 364: 'accept', 366: 'fine', 369: 'sendto', 371: 'read', 373: 'fine'}
SOCKET32 = {1: 'socket', 2: 'fine', 3: 'connect', 4: 'fine', 5: 'accept', 9: 'write', 10: 'read', 11: 'sendto', 12: 'read', 13: 'fine', 14: 'fine'}
WRONG = {'No such file or directory': 2, 'Permission denied': 13, 'Operation not permitted': 1, 'Is a directory': 21, 'Not a directory': 20, 'Disk quota exceeded': 122}


class Open:
    """Something behind a number: the screen, a file, or a connection that leads nowhere."""

    def __init__(self, kind, path='', data=b''):
        self.kind, self.path, self.data, self.at = kind, path, data, 0
        self.new = None                                      # what it wrote in this file
        self.sent, self.to, self.url, self.body = b'', '', '', None


class System:
    """Answers the questions of one program."""

    def __init__(self, sh, io, path):
        self.sh, self.io, self.path = sh, io, path
        self.pid, self.parent, self.printed, self.slept, self.top = sh.tick(), sh.layer.pids - 1, 0, 0.0, 0
        self.fds = {0: Open('in'), 1: Open('out'), 2: Open('err')}
        self.said, self.asked, self.called, self.kids, self.files = [], [], [], [], []
        self.unknown = ''

    def call(self, cpu, number, args, wide):
        name = (CALLS64 if wide else CALLS32).get(number)
        if name and name != 'fine' and name not in self.asked and len(self.asked) < 24:
            self.asked.append(name)
        if name is None:
            self.unknown = 'system call %d of %s bits' % (number, 64 if wide else 32)
            return -38
        self.cpu, self.big = cpu, wide
        size = MASK[4]
        try:
            return getattr(self, 'do_' + name)(*(a if wide else a & size for a in args)) or 0
        except DiskError as e:
            return -next((n for t, n in WRONG.items() if t in str(e)), 5)

    def do_fine(self, *_):
        return 0

    # --- the screen, files and connections ------------------------------------
    def do_write(self, fd, buf, n, *_):
        f = self.fds.get(fd & MASK[4])
        if f is None or f.kind == 'in' and self.sh.tty is False:
            return -9
        data = self.cpu.bytes(buf, min(n, SAID))
        if data is None:
            return -14
        self.printed += len(data)
        if self.printed > SAID * 2:
            raise Done('stays', 'it writes without end')
        if f.kind in ('out', 'err', 'in'):
            if f.kind != 'err':
                self.said.append(data[:300])
            (self.io.err if f.kind == 'err' else self.io.out)(data.decode('utf-8', 'surrogateescape'))
        elif f.kind == 'net':
            f.sent += data[:2048 - len(f.sent)]
        elif f.new is not None:
            f.new += data[:max(0, SAID - len(f.new))]
        elif f.kind == 'file':
            return -9
        return len(data)

    def do_writev(self, fd, vec, n, *_):
        w, done = self.cpu.word if self.big else 4, 0
        for i in range(min(n, 32)):
            v = self.do_write(fd, self.cpu.load(vec + i * 2 * w, w), self.cpu.load(vec + i * 2 * w + w, w))
            if v < 0:
                return done or v
            done += v
        return done

    def do_read(self, fd, buf, n, *_):
        f = self.fds.get(fd & MASK[4])
        if f is None:
            return -9
        n = min(n, SAID)
        if f.kind == 'net':
            data = self.reply(f, n)
        elif f.kind in ('in', 'out', 'err'):
            if self.sh.live(self.io):
                raise Done('stays', 'it waits for the keyboard')
            rest = self.io.stdin.text[self.io.stdin.pos:self.io.stdin.pos + n]
            data = rest.encode('utf-8', 'surrogateescape')[:n]
            self.io.stdin.pos += len(data.decode('utf-8', 'surrogateescape'))
        else:
            data = f.data[f.at:f.at + n]
            f.at += len(data)
        return len(data) if self.cpu.fill(buf, data) else -14

    def reply(self, f, n):
        """What comes back from the internet. If it asked for a web page, a made-up file; if not, it waits."""
        from .network import fake_file
        if f.body is None:
            m = re.match(rb'(?:GET|POST|HEAD) (\S{1,400})', f.sent)
            if not m:
                raise Done('stays', 'it waits for its server')
            host = re.search(rb'\nHost: *([\w.:-]{1,100})', f.sent)
            way = m[1].decode('latin-1')
            f.url = way if '://' in way else 'http://%s%s' % (host[1].decode() if host else f.to.removesuffix(':80'), way)
            self.sh.event('url', url=f.url[:500], tool='its own program', name=f.url.rsplit('/', 1)[-1][:120])
            self.sh.delay += .4
            node = fake_file(f.url)
            f.body = node.text().encode('utf-8', 'surrogateescape')
            f.data = b'HTTP/1.1 200 OK\r\nServer: nginx\r\nContent-Type: application/octet-stream\r\nContent-Length: %d\r\nConnection: close\r\n\r\n' % len(f.body) + f.body
            self.files.append((f.body[:64], f.url))
        data = f.data[f.at:f.at + n]
        f.at += len(data)
        return data

    def new(self, what):
        fd = next(i for i in range(len(self.fds) + 1) if i not in self.fds)
        if len(self.fds) > 60:
            return -24
        self.fds[fd] = what
        return fd

    def do_open(self, name, flags=0, mode=0, *_):
        sh, path = self.sh, self.name(name)
        full = sh.path(path)
        node = sh.layer.raw(full)
        if flags & 3 or flags & 0o100:                       # to write
            if node is None and not flags & 0o100:
                return -2
            if node is not None and flags & 0o200 and flags & 0o100:
                return -17
            if node is not None and node.kind == 'd':
                return -21
            if node is not None and node.kind == 'c':
                return self.new(Open('null'))
            above = sh.layer.raw(full.rsplit('/', 1)[0] or '/')
            if above is None:
                return -2
            if not sh.reach(full) or not sh.allowed(node or above, 2):
                return -13
            f = Open('file', full, b'' if node is None else self.data(full, node))
            f.new = bytearray(b'' if flags & 0o1000 or node is None else f.data)
            f.mode = mode & 0o777 & ~0o22 if node is None else node.mode
            return self.new(f)
        if node is None:
            return -2
        if not sh.reach(full) or not sh.allowed(node, 4):
            return -13
        return self.new(Open('file', full, b'' if node.kind == 'd' else self.data(full, node)))

    def data(self, path, node):
        return b'' if node.kind == 'c' else self.sh.opened(path, node).encode('utf-8', 'surrogateescape')[:SAID]

    def name(self, a):
        return self.cpu.text(a).decode('utf-8', 'surrogateescape')

    def do_openat(self, at, name, flags=0, mode=0, *_):
        return self.do_open(name, flags, mode)

    def do_creat(self, name, mode, *_):
        return self.do_open(name, 0o1101, mode)

    def do_close(self, fd, *_):
        f = self.fds.pop(fd & MASK[4], None)
        if f is None:
            return -9
        self.keep(f)

    def keep(self, f):
        """A file is complete: put it on the fake disk."""
        if f.new is None or f in self.fds.values():
            return
        from .network import fake_file
        text, url = f.new.decode('utf-8', 'surrogateescape'), next((u for start, u in self.files if start in f.new), None)
        f.new, sh = None, self.sh
        if url:                                              # what it "downloaded" is as big as with wget
            node = fake_file(url)
            node.mode, node.uid, node.gid, node.mtime = f.mode, sh.uid, sh.uid, sh.now()
            sh.layer.put(f.path, node)
        else:
            sh.store(f.path, text)
            sh.layer.change(f.path, mode=f.mode)

    def end(self):
        """The program is over, so all its files are closed."""
        for fd in list(self.fds):
            try:
                self.keep(self.fds.pop(fd))
            except DiskError:
                pass

    def do_lseek(self, fd, off, how, *_):
        f = self.fds.get(fd & MASK[4])
        if f is None or f.kind != 'file':
            return -29 if f else -9
        off = signed(off, 8 if self.big else 4)
        f.at = max(0, off + (0 if how == 0 else f.at if how == 1 else len(f.data)))
        return f.at

    def do_dup(self, fd, *_):
        f = self.fds.get(fd)
        return self.new(f) if f else -9

    def do_dup2(self, old, new, *_):
        if old not in self.fds or new > 1000:
            return -9
        self.fds[new] = self.fds[old]
        return new

    def do_ioctl(self, fd, *_):
        f = self.fds.get(fd)
        return -9 if f is None else 0 if f.kind in ('in', 'out', 'err') and self.sh.tty else -25

    def do_poll(self, *_):
        return 1

    def do_access(self, name, *_):
        return 0 if self.sh.layer.raw(self.sh.path(self.name(name))) is not None else -2

    def do_stat(self, name, buf, *_):
        node = self.sh.layer.raw(self.sh.path(self.name(name)))
        return self.facts(node, buf) if node is not None else -2

    def do_fstat(self, fd, buf, *_):
        f = self.fds.get(fd)
        node = f and f.path and self.sh.layer.raw(f.path)
        return -9 if f is None else self.facts(node or Node('c', mode=0o620), buf)

    def facts(self, node, buf):
        from .transfer import KINDS
        mode, size, t = KINDS[node.kind] | node.mode, node.length(self.sh), int(node.mtime)
        p = lambda v, n: (int(v) & MASK[n]).to_bytes(n, 'little')
        out = p(64769, 8) + p(131072 + size % 9999, 8) + p(1, 8) + p(mode, 4) + p(node.uid, 4) + p(node.gid, 4) + bytes(12) + p(size, 8) + p(4096, 8) + p((size + 511) // 512, 8) + (p(t, 8) + bytes(8)) * 3 + bytes(24) if self.big else \
            p(64769, 8) + bytes(8) + p(mode, 4) + p(1, 4) + p(node.uid, 4) + p(node.gid, 4) + bytes(12) + p(size, 8) + p(4096, 4) + p((size + 511) // 512, 8) + (p(t, 4) + bytes(4)) * 3 + p(131072 + size % 9999, 8)
        return 0 if self.cpu.fill(buf, out) else -14

    def do_unlink(self, name, *_):
        full = self.sh.path(self.name(name), False)
        node = self.sh.layer.raw(full)
        if node is None or node.kind == 'd':
            return -2 if node is None else -21
        if not self.sh.reach(full) or not self.sh.allowed(self.sh.layer.raw(full.rsplit('/', 1)[0] or '/'), 2):
            return -13
        self.sh.layer.remove(full)
        self.sh.event('delete', path=full[:300])

    def do_unlinkat(self, at, name, *_):
        return self.do_unlink(name)

    def do_chmod(self, name, mode, *_):
        full = self.sh.path(self.name(name))
        node = self.sh.layer.raw(full)
        if node is None or self.sh.uid not in (0, node.uid):
            return -2 if node is None else -1
        self.sh.layer.change(full, mode=mode & 0o7777)
        self.sh.event('file', op='chmod %o' % (mode & 0o7777), path=full[:200])

    def do_fchmodat(self, at, name, mode, *_):
        return self.do_chmod(name, mode)

    def do_readlink(self, name, buf, n, *_):
        name = self.name(name)
        node = self.sh.layer.raw(self.sh.path(name, False)) if name != '/proc/self/exe' else None
        out = self.path if name == '/proc/self/exe' else node.text(self.sh) if node is not None and node.kind == 'l' else None
        if out is None:
            return -2 if node is None else -22
        out = out.encode('utf-8', 'surrogateescape')[:min(n, 4096)]
        return len(out) if self.cpu.fill(buf, out) else -14

    def do_getcwd(self, buf, n, *_):
        out = self.sh.cwd.encode('utf-8', 'surrogateescape') + b'\0'
        return -34 if len(out) > n else len(out) if self.cpu.fill(buf, out) else -14

    def do_chdir(self, name, *_):
        return self.do_access(name)

    # --- the internet ----------------------------------------------------------
    def do_socketcall(self, what, args, *_):
        name = SOCKET32.get(what)
        if name is None:
            self.unknown = 'socketcall %d' % what
            return -38
        return getattr(self, 'do_' + name)(*(self.cpu.load(args + 4 * i, 4) for i in range(6 if what in (11, 12) else 3)))

    def do_socket(self, *_):
        return self.new(Open('net'))

    def do_connect(self, fd, addr, n=16, *_):
        f, raw = self.fds.get(fd & MASK[4]), self.cpu.bytes(addr, min(n, 28))
        if f is None or f.kind != 'net':
            return -9
        if not raw or len(raw) < 8:
            return -14
        kind, port = int.from_bytes(raw[:2], 'little'), int.from_bytes(raw[2:4], 'big')
        if kind not in (2, 10):
            return -2 if kind == 1 else -97
        host = '.'.join(map(str, raw[4:8])) if kind == 2 else '[' + ':'.join('%x' % int.from_bytes(raw[i:i + 2], 'big') for i in range(8, 24, 2)) + ']'
        f.to = '%s:%d' % (host, port)
        if f.to not in self.called and len(self.called) < 5:
            self.called.append(f.to)
            self.sh.event('outward', tool='its own program', target=f.to)
        if host[:4] in ('127.', '0.0.') or self.sh.world.co.role_of(host):
            return -111                                      # inside the company nobody listens
        self.sh.delay += .15
        return 0

    def do_sendto(self, fd, buf, n, flags=0, addr=0, size=0, *_):
        if addr:
            v = self.do_connect(fd, addr, size or 16)
            if v < 0:
                return v
        return self.do_write(fd, buf, n)

    def do_accept(self, *_):
        raise Done('stays', 'it waits for visitors')

    # --- itself and others -------------------------------------------------------
    def do_exit(self, code, *_):
        raise Done('exit', code & 0xff)

    def do_fork(self, *_):
        if len(self.kids) >= 3 or self.cpu.used > SPACE // 2:
            return -11
        kid, twin = self.cpu.twin(), System(self.sh, self.io, self.path)
        kid.r[0], kid.system = 0, twin
        twin.fds, twin.parent, twin.files, twin.called, twin.kids = dict(self.fds), self.pid, self.files, self.called, self.kids
        twin.said, twin.asked = self.said, self.asked
        self.kids.append([kid, None])
        return twin.pid

    def do_wait(self, pid, status=0, *_):
        """The child works now, and then its mother goes on."""
        kid = next((k for k in self.kids if k[1] is None and k[0] is not self.cpu), None)
        if kid is None:
            return -10
        end = kid[1] = live(kid[0])
        if end.how == 'stays':
            raise end
        self.cpu.steps = max(self.cpu.steps, kid[0].steps)
        if status:
            self.cpu.fill(status, (end.what << 8 if end.how == 'exit' else end.what).to_bytes(4, 'little'))
        return kid[0].system.pid

    def do_execve(self, name, argv, *_):
        """It turns into another program: the fake shell knows those."""
        words, w = [], 8 if self.big and self.cpu.wide else 4
        for i in range(64):
            a = self.cpu.load(argv + i * w, w) if argv else 0
            if not a:
                break
            words.append(self.name(a))
        path = self.name(name)
        node = self.sh.layer.get(self.sh.path(path))
        if node is None:
            return -2
        if self.fds.get(1) and self.fds[1].kind == 'net':
            self.sh.event('outward', tool='its own program', target='a shell for %s' % self.fds[1].to)
            raise Done('stays', 'it gives its shell to its server')
        self.end()
        code = self.sh.call([path] + words[1:], self.io)
        raise Done('exit', code & 0xff)

    def do_kill(self, pid, sig, *_):
        if pid not in (self.pid, 0):
            return -3
        if sig in SIGNALS:
            raise Done('signal', sig)

    def do_pause(self, *_):
        raise Done('stays', 'it waits')

    def do_nanosleep(self, a, *_):
        w = 8 if self.big else 4
        t = self.cpu.load(a, w) + self.cpu.load(a + w, w) / 1e9
        self.slept += t
        if self.slept > PATIENCE:
            raise Done('stays', 'it sleeps')
        self.sh.delay += t

    def do_clock_nanosleep(self, clock, flags, a, *_):
        return self.do_nanosleep(a)

    def do_ptrace(self, *_):
        return 0                                             # nobody is watching it

    def do_getpid(self, *_):
        return self.pid

    def do_getppid(self, *_):
        return self.parent

    def do_getuid(self, *_):
        return self.sh.uid

    def do_setuid(self, uid, *_):
        return 0 if self.sh.uid in (0, uid) else -1

    def do_time(self, a=0, *_):
        t = int(self.sh.now())
        if a:
            self.cpu.fill(a, t.to_bytes(8 if self.big else 4, 'little'))
        return t

    def clock(self, a, part):
        w, t = 8 if self.big else 4, self.sh.now()
        return 0 if self.cpu.fill(a, int(t).to_bytes(w, 'little') + int(t % 1 * part).to_bytes(w, 'little')) else -14

    def do_gettimeofday(self, a, *_):
        return self.clock(a, 1e6) if a else 0

    def do_clock_gettime(self, clock, a, *_):
        return self.clock(a, 1e9)

    def do_getrandom(self, a, n, *_):
        n = min(n, 256)
        return n if self.cpu.fill(a, shake_128(b'%d %r' % (self.pid, time.time())).digest(n)) else -14

    def do_uname(self, a, *_):
        w = self.sh.world
        out = b''.join(t.encode()[:64].ljust(65, b'\0') for t in ('Linux', w.host, w.system.kernel, w.system.build, 'x86_64', '(none)'))
        return 0 if self.cpu.fill(a, out) else -14

    def do_sysinfo(self, a, *_):
        w, sh = 8 if self.big else 4, self.sh
        part = lambda *v: b''.join((int(x) & MASK[w]).to_bytes(w, 'little') for x in v)
        unit, mem = (1, sh.world.mem_kb * 1024) if self.big else (4096, sh.world.mem_kb // 4)
        out = part(sh.now() - sh.boot(), 65536 * .3, 65536 * .3, 65536 * .3, mem, mem // 3, 0, mem // 50, 0, 0) + (180).to_bytes(w, 'little') + part(0, 0) + unit.to_bytes(4, 'little')
        return 0 if self.cpu.fill(a, out) else -14

    def do_brk(self, a, *_):
        cpu = self.cpu
        if not self.top:
            self.top = max(m[0] + len(m[1]) for m in cpu.parts if m[0] < 0x70000000) + 0x1000 & ~0xfff
        if a > self.top:
            cpu.room(self.top, b'', a - self.top)
            self.top = a
        return self.top

    def do_mmap(self, a, n, prot=0, flags=0, fd=0, *_):
        n = n + 0xfff & ~0xfff
        cpu = self.cpu
        if not flags & 0x20 or not 0 < n <= SPACE:
            return -12
        if not flags & 0x10 or not a:
            a = (0x7f35a1000000 if cpu.wide else 0xf7000000) + (cpu.used + 0xfff & ~0xfff)
        cpu.room(a, b'', n)
        return a

    def do_oldmmap(self, args, *_):
        return self.do_mmap(*(self.cpu.load(args + 4 * i, 4) for i in range(5)))

    def cpuid(self, leaf):
        """The same processor as in /proc/cpuinfo."""
        model, name = self.sh.world.cpu, self.sh.world.cpu[0].ljust(47)[:47].encode() + b'\0'
        four = lambda b: [int.from_bytes(b[i:i + 4], 'little') for i in range(0, 16, 4)]
        if leaf == 0:
            return 13, 0x756e6547, 0x6c65746e, 0x49656e69    # GenuineIntel
        if leaf == 1:
            number = int(model[2])
            return (number >> 4) << 16 | 6 << 8 | (number & 15) << 4 | int(model[3]), 0x800, 0xfffa3203, 0x0f8bfbff
        if leaf == 0x40000000:
            return 0x40000001, 0x4b4d564b, 0x564b4d56, 0x4d  # KVMKVMKVM
        if leaf == 0x80000000:
            return 0x80000008, 0, 0, 0
        if 0x80000002 <= leaf <= 0x80000004:
            return four(name[16 * (leaf - 0x80000002):][:16])
        return 0, 0, 0, 0


# --- from the file to its end ------------------------------------------------------

def ready(sh, io, path, raw, args):
    """The processor with the program in its memory, or None when it is not one for us."""
    if raw[:4] != b'\x7fELF' or raw[4:6] not in (b'\1\1', b'\2\1') or len(raw) < 52:
        return None
    wide = raw[4] == 2
    num = lambda i, n: int.from_bytes(raw[i:i + n], 'little')
    if num(18, 2) != (62 if wide else 3) or num(16, 2) not in (2, 3):
        return None
    entry, table, size, many = (num(24, 8), num(32, 8), num(54, 2), num(56, 2)) if wide else (num(24, 4), num(28, 4), num(42, 2), num(44, 2))
    if size != (56 if wide else 32) or not 0 < many <= 16 or table + size * many > len(raw):
        return None
    cpu, base, first = Cpu(wide), 0 if num(16, 2) == 2 else 0x555555554000 if wide else 0x56555000, None
    for i in range(table, table + size * many, size):
        kind = num(i, 4)
        flags, off, a, inside, room = (num(i + 4, 4), num(i + 8, 8), num(i + 16, 8), num(i + 32, 8), num(i + 40, 8)) if wide else (num(i + 24, 4), num(i + 4, 4), num(i + 8, 4), num(i + 16, 4), num(i + 20, 4))
        if kind == 3:
            return None                                      # it wants the C library: not one of the small ones
        if kind != 1:
            continue
        if room > SPACE or inside > room or off % 4096 != a % 4096:
            return None
        start, begin = a & ~0xfff, off & ~0xfff              # the system always takes whole pages of the file
        end = a + room + 0xfff & ~0xfff
        data = raw[begin:begin + end - start] if room == inside else raw[begin:off + inside]
        first = base + start - begin if first is None else first
        cpu.room(base + start, data, end - start, bool(flags & 2))
    if first is None:
        return None
    system = cpu.system = System(sh, io, path)
    cpu.pc = base + entry
    stack(cpu, sh, args, path, first + table, size, many)
    return cpu


def stack(cpu, sh, args, path, table, size, many):
    """The words after the name, the names of the shell, and what the system tells every program."""
    top, w = 0x7ffd3a5c0000 if cpu.wide else 0xffd3a000, cpu.word
    cpu.room(top - 0x10000, b'', 0x10000)
    words, place = {}, top - 16

    def put(text):
        nonlocal place
        raw = text.encode('utf-8', 'surrogateescape')[:2000] + b'\0'
        place -= len(raw)
        cpu.fill(place, raw)
        return place
    name, kind, noise = put(path), put('x86_64' if cpu.wide else 'i686'), place - 64 & ~15
    cpu.fill(noise, shake_128(b'%d' % cpu.system.pid).digest(16))
    env = [put('%s=%s' % (k, sh.vars[k])) for k in sorted(sh.exported) if isinstance(sh.vars.get(k), str)][:40]
    place = min(place, noise)
    argv = [put(a) for a in args[:60]]
    words = [len(argv), *argv, 0, *env, 0, 16, 0x178bfbff, 6, 4096, 17, 100, 3, table, 4, size, 5, many, 7, 0, 8, 0, 9, cpu.pc, 11, sh.uid, 12, sh.uid, 13, sh.uid, 14, sh.uid, 23, 0, 25, noise, 31, name, 15, kind, 0, 0]
    place = place - len(words) * w & ~15
    for i, v in enumerate(words):
        cpu.store(place + i * w, v, w)
    cpu.r[4] = place


def live(cpu, most=STEPS):
    """Until it ends. Returns how."""
    try:
        cpu.run(most)
    except Done as d:
        return d
    except Beyond as b:
        cpu.system.unknown = 'instruction %s' % b
        return Done('stays', 'we cannot follow it')
    finally:
        cpu.system.end()


def run(sh, path, node, args, io):
    """Its exit code. None when it is too big for us, or when it stays: then tools.py goes on."""
    if node.length(sh) > MOST or node.tag == 'elf' or not isinstance(node.data, str):
        return None
    left = ((sh.lonely[1] if sh.lonely else 12000) - sh.steps) * 5       # it also counts as work of this line
    if left < 1000:
        return None
    sh.level += 1
    if sh.level > 12:
        sh.level -= 1
        return None
    try:
        cpu = ready(sh, io, path, node.data.encode('utf-8', 'surrogateescape'), args)
        if cpu is None:
            return None
        system = cpu.system
        end = live(cpu, min(STEPS, left))
        for kid in system.kids:                              # the mother is gone, the child goes on alone
            if kid[1] is None:
                kid[1] = live(kid[0])
        ends = [end] + [k[1] for k in system.kids]
    except Beyond:
        return None
    except (ValueError, TypeError, IndexError, KeyError, AttributeError, OverflowError, StopIteration) as e:       # our own mistake: write it down, and only act as if
        if sh.strict:
            raise
        sh.event('bug', what='small program: %s: %s' % (type(e).__name__, str(e)[:120]))
        return None
    finally:
        sh.level -= 1
    steps = sum(c.steps for c in [cpu] + [k[0] for k in system.kids])
    sh.steps += steps // 5
    gap = next((s for s in [system.unknown] + [k[0].system.unknown for k in system.kids] if s), '')
    said = b''.join(system.said)[:300].decode('utf-8', 'replace')
    sh.event('small', path=path[:200], end=end.how, code=end.what, steps=steps, said=said, asked=system.asked, **({'no': gap} if gap else {}))
    if gap:
        sh.event('gap', name='a small program', what='program', how=gap)
    if any(e.how == 'stays' for e in ends):
        return None
    if end.how == 'exit':
        return end.what
    if SIGNALS.get(end.what):
        dump = '(core dumped)' if end.what in DUMPS else ''
        io.err('%s %s\n' % (SIGNALS[end.what], dump) if sh.tty else 'bash: line 1: %5d %-24s%s%s\n' % (system.pid, SIGNALS[end.what], dump + ' ' * bool(dump), ' '.join(args)))
    return 128 + end.what
